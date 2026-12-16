#![forbid(unsafe_code)]

//! XML-Enc encryption.
//!
//! Takes a template with an empty `<EncryptedData>` element and fills
//! in the `<CipherValue>` with the encrypted data.

use crate::context::EncContext;
use bergshamra_core::{algorithm, ns, Error};
use uppsala::{Document, NodeId, XmlWriter};
use zeroize::Zeroizing;

/// Encrypt XML data using a template.
///
/// The template must contain an `<EncryptedData>` element with an empty
/// `<CipherValue>`. The target data (either an element or content to
/// encrypt) is provided separately.
///
/// Returns the XML document with `<EncryptedData>` populated.
pub fn encrypt(ctx: &EncContext, template_xml: &str, data: &[u8]) -> Result<String, Error> {
    let doc = uppsala::parse(template_xml).map_err(|e| Error::XmlParse(e.to_string()))?;

    // Find EncryptedData element
    let enc_data_id = find_element(&doc, ns::ENC, ns::node::ENCRYPTED_DATA)
        .ok_or_else(|| Error::MissingElement("EncryptedData".into()))?;

    // Read EncryptionMethod
    let enc_method_id = find_child_element(&doc, enc_data_id, ns::ENC, ns::node::ENCRYPTION_METHOD)
        .ok_or_else(|| Error::MissingElement("EncryptionMethod".into()))?;
    let enc_uri = doc
        .element(enc_method_id)
        .unwrap()
        .get_attribute(ns::attr::ALGORITHM)
        .ok_or_else(|| Error::MissingAttribute("Algorithm on EncryptionMethod".into()))?;

    let cipher_alg = bergshamra_crypto::cipher::from_uri(enc_uri)?;

    // Replace empty CipherValue in EncryptedData using node range
    let cipher_data_id = find_child_element(&doc, enc_data_id, ns::ENC, ns::node::CIPHER_DATA)
        .ok_or_else(|| Error::MissingElement("CipherData".into()))?;
    let cipher_value_id = find_child_element(&doc, cipher_data_id, ns::ENC, ns::node::CIPHER_VALUE)
        .ok_or_else(|| Error::MissingElement("CipherValue".into()))?;

    // Direct ML-KEM key encapsulation generates (kem_ciphertext, shared_secret)
    // instead of wrapping a caller-supplied CEK. Handle it before generating a
    // random session key so the encapsulated shared secret is used directly as
    // the content-encryption key.
    if let Some((ek_node_id, ek_uri, ek_cv_id)) = find_ml_kem_encrypted_key(&doc, enc_data_id)? {
        let expected_cek_len = cek_length_for_algorithm(enc_uri)?;
        let (kem_ciphertext, key_bytes) =
            encapsulate_ml_kem_key(ctx, &doc, ek_node_id, ek_uri, expected_cek_len)?;

        let ciphertext = cipher_alg.encrypt(&key_bytes, data)?;

        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let cipher_b64 = engine.encode(&ciphertext);
        let ek_b64 = engine.encode(&kem_ciphertext);

        let ed_cv_range = doc.node_range(cipher_value_id).unwrap();
        let ek_cv_range = doc.node_range(ek_cv_id).unwrap();
        let ed_replacement = format_cipher_value_replacement(
            &template_xml[ed_cv_range.start..ed_cv_range.end],
            &cipher_b64,
        );
        let ek_replacement = format_cipher_value_replacement(
            &template_xml[ek_cv_range.start..ek_cv_range.end],
            &ek_b64,
        );

        let mut replacements = vec![(ed_cv_range, ed_replacement), (ek_cv_range, ek_replacement)];
        replacements.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));

        let mut result = template_xml.to_owned();
        for (range, replacement) in replacements {
            result.replace_range(range, &replacement);
        }
        return Ok(result);
    }

    // Resolve encryption key
    let key_bytes = Zeroizing::new(resolve_encryption_key(ctx, &doc, enc_data_id, enc_uri)?);

    // Encrypt the data
    let ciphertext = cipher_alg.encrypt(&key_bytes, data)?;

    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let cipher_b64 = engine.encode(&ciphertext);

    let cv_range = doc.node_range(cipher_value_id).unwrap();
    let replacement =
        format_cipher_value_replacement(&template_xml[cv_range.start..cv_range.end], &cipher_b64);

    let mut result = String::with_capacity(template_xml.len() + cipher_b64.len());
    result.push_str(&template_xml[..cv_range.start]);
    result.push_str(&replacement);
    result.push_str(&template_xml[cv_range.end..]);

    // Handle EncryptedKey if present
    result = encrypt_session_key(ctx, &result, enc_uri, &key_bytes)?;

    Ok(result)
}

/// Extract the borrowed opening-tag prefix and whether a closing `>` must be
/// appended (true for self-closing tags like `<k:CipherValue xmlns:k="..."/>`).
fn open_tag_parts(raw_xml: &str) -> (&str, bool) {
    let mut quote: Option<u8> = None;
    for (i, &b) in raw_xml.as_bytes().iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => {
                let inner = &raw_xml[..i];
                return if let Some(before_slash) = inner.strip_suffix('/') {
                    (before_slash.trim_end(), true)
                } else {
                    (&raw_xml[..=i], false)
                };
            }
            None => {}
        }
    }
    (raw_xml, false)
}

/// Format a `<CipherValue>` replacement element containing `content_b64` in a
/// single pre-sized allocation, preserving the original opening tag (including
/// any prefix, attributes, and local namespace declarations such as
/// `xmlns:k="..."` or `xmlns="..."`).
fn format_cipher_value_replacement(cv_xml: &str, content_b64: &str) -> String {
    let (open_slice, needs_gt) = open_tag_parts(cv_xml);
    let prefix = extract_prefix(cv_xml, "CipherValue");
    let close_len = if prefix.is_empty() {
        14
    } else {
        prefix.len() + 15
    };
    let mut out = String::with_capacity(
        open_slice.len() + usize::from(needs_gt) + content_b64.len() + close_len,
    );
    out.push_str(open_slice);
    if needs_gt {
        out.push('>');
    }
    out.push_str(content_b64);
    out.push_str("</");
    if !prefix.is_empty() {
        out.push_str(prefix);
        out.push(':');
    }
    out.push_str("CipherValue>");
    out
}

/// Inspect `<EncryptedData><ds:KeyInfo>` for a direct ML-KEM `<EncryptedKey>`.
///
/// Fails closed if an ML-KEM `<EncryptedKey>` appears alongside any other
/// `<EncryptedKey>` under the same `<KeyInfo>`, because each ML-KEM
/// encapsulation yields an independent random shared secret and cannot directly
/// share one CEK across multiple recipients.
fn find_ml_kem_encrypted_key<'a>(
    doc: &'a Document<'a>,
    enc_data_id: NodeId,
) -> Result<Option<(NodeId, &'a str, NodeId)>, Error> {
    let Some(ki_id) = find_child_element(doc, enc_data_id, ns::DSIG, ns::node::KEY_INFO) else {
        return Ok(None);
    };

    let mut encrypted_key_count: usize = 0;
    let mut ml_kem_ek: Option<(NodeId, &'a str, NodeId)> = None;

    for child_id in doc.children(ki_id) {
        let Some(elem) = doc.element(child_id) else {
            continue;
        };
        let child_ns = elem.name.namespace_uri.as_deref().unwrap_or("");
        let child_local = &*elem.name.local_name;
        if child_ns != ns::ENC || child_local != ns::node::ENCRYPTED_KEY {
            continue;
        }
        encrypted_key_count += 1;

        let Some(ek_method_id) =
            find_child_element(doc, child_id, ns::ENC, ns::node::ENCRYPTION_METHOD)
        else {
            continue;
        };
        let Some(ek_uri) = doc
            .element(ek_method_id)
            .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
        else {
            continue;
        };

        if bergshamra_crypto::kem::is_ml_kem_uri(ek_uri) {
            if ml_kem_ek.is_some() {
                return Err(Error::Crypto(
                    "multi-recipient encryption with direct ML-KEM EncryptedKey is not supported"
                        .into(),
                ));
            }
            let cipher_data_id = find_child_element(doc, child_id, ns::ENC, ns::node::CIPHER_DATA)
                .ok_or_else(|| Error::MissingElement("CipherData on EncryptedKey".into()))?;
            let cipher_value_id =
                find_child_element(doc, cipher_data_id, ns::ENC, ns::node::CIPHER_VALUE)
                    .ok_or_else(|| Error::MissingElement("CipherValue on EncryptedKey".into()))?;
            let cv_text = doc.text_content_deep(cipher_value_id);
            if !cv_text.trim().is_empty() {
                return Err(Error::Crypto(
                    "ML-KEM EncryptedKey template must have an empty CipherValue".into(),
                ));
            }
            ml_kem_ek = Some((child_id, ek_uri, cipher_value_id));
        }
    }

    if ml_kem_ek.is_some() && encrypted_key_count > 1 {
        return Err(Error::Crypto(
            "multi-recipient encryption with direct ML-KEM EncryptedKey is not supported".into(),
        ));
    }

    Ok(ml_kem_ek)
}

/// Encapsulate a fresh ML-KEM shared secret to the recipient key referenced by
/// `ek_node_id` and size it to `expected_cek_len` bytes for content encryption.
///
/// Both the intermediate 32-byte FIPS 203 shared secret and the returned CEK
/// are held in [`Zeroizing`] buffers so secret key material is wiped on drop.
#[cfg(feature = "post-quantum")]
fn encapsulate_ml_kem_key(
    ctx: &EncContext,
    doc: &Document<'_>,
    ek_node_id: NodeId,
    ek_uri: &str,
    expected_cek_len: usize,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let variant = bergshamra_crypto::kem::variant_from_uri(ek_uri)?;
    let public_key = resolve_encrypted_key_ml_kem(ctx, doc, ek_node_id, variant)?;
    let (kem_ciphertext, shared_secret) = bergshamra_crypto::kem::encapsulate(ek_uri, &public_key)?;
    let cek =
        bergshamra_crypto::kem::derive_cek_from_shared_secret(&shared_secret, expected_cek_len)?;
    Ok((kem_ciphertext, cek))
}

#[cfg(not(feature = "post-quantum"))]
fn encapsulate_ml_kem_key(
    _ctx: &EncContext,
    _doc: &Document<'_>,
    _ek_node_id: NodeId,
    ek_uri: &str,
    _expected_cek_len: usize,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    Err(Error::UnsupportedAlgorithm(format!(
        "ML-KEM requires the post-quantum feature: {ek_uri}"
    )))
}

/// Resolve the recipient ML-KEM public key for an `<EncryptedKey>` element.
///
/// Lookup order:
/// 1. `<ds:KeyName>` inside `<EncryptedKey><ds:KeyInfo>` — strictly matched by
///    name and exact [`kryptering::MlKemVariant`] (fails closed if missing or mismatched).
/// 2. Inline `<dsig11:DEREncodedKeyValue>` — decoded as SPKI DER and checked
///    against the exact parameter set.
/// 3. Fallback to [`bergshamra_keys::KeysManager::find_ml_kem`] for the variant
///    when neither hint is present.
#[cfg(feature = "post-quantum")]
fn resolve_encrypted_key_ml_kem(
    ctx: &EncContext,
    doc: &Document<'_>,
    enc_key_id: NodeId,
    variant: kryptering::MlKemVariant,
) -> Result<kryptering::SoftwareKey, Error> {
    let expected_alg =
        kryptering::KeyAlgorithm::PostQuantum(kryptering::PqAlgorithm::MlKem(variant));

    if let Some(ki_id) = find_child_element(doc, enc_key_id, ns::DSIG, ns::node::KEY_INFO) {
        if let Some(key_name_id) = find_child_element(doc, ki_id, ns::DSIG, ns::node::KEY_NAME) {
            let name = doc.text_content_deep(key_name_id);
            let name = name.trim();
            if !name.is_empty() {
                let key = ctx
                    .keys_manager
                    .find_by_name(name)
                    .ok_or_else(|| Error::KeyNotFound(format!("ML-KEM key '{name}' not found")))?;
                if key.data.algorithm() != expected_alg {
                    return Err(Error::Key(format!(
                        "key '{name}' has algorithm {}, expected {}",
                        key.algorithm_name(),
                        variant.name()
                    )));
                }
                return required_software_key(key);
            }
        }

        if find_child_element(doc, ki_id, ns::DSIG11, ns::node::DER_ENCODED_KEY_VALUE).is_some() {
            let key = bergshamra_keys::keyinfo::extract_key_value(ki_id, doc).ok_or_else(|| {
                Error::Key(format!(
                    "failed to parse inline DEREncodedKeyValue for {}",
                    variant.name()
                ))
            })?;
            if key.data.algorithm() != expected_alg {
                return Err(Error::Key(format!(
                    "inline DEREncodedKeyValue has algorithm {}, expected {}",
                    key.algorithm_name(),
                    variant.name()
                )));
            }
            return required_software_key(&key);
        }
    }

    let key = ctx
        .keys_manager
        .find_ml_kem(variant)
        .ok_or_else(|| Error::Key(format!("no {} key for EncryptedKey", variant.name())))?;
    required_software_key(key)
}

/// Resolve the encryption key — either from the manager or generate a session key.
fn resolve_encryption_key(
    ctx: &EncContext,
    doc: &Document<'_>,
    enc_data_id: NodeId,
    enc_uri: &str,
) -> Result<Vec<u8>, Error> {
    // Check KeyInfo for a key name
    let key_info = find_child_element(doc, enc_data_id, ns::DSIG, ns::node::KEY_INFO);

    if let Some(ki_id) = key_info {
        // Capture the last DerivedKey derivation failure. Silently swallowing
        // these used to let the encrypt path fall through to the KeyName /
        // first-key fallbacks, surfacing downstream as misleading errors
        // ("expected 32 byte key, got 8") rather than the actual PBKDF2 /
        // ConcatKDF failure.
        let mut last_derived_error = None;
        for child_id in doc.children(ki_id) {
            let elem = match doc.element(child_id) {
                Some(e) => e,
                None => continue,
            };
            let child_ns = elem.name.namespace_uri.as_deref().unwrap_or("");
            let child_local = &*elem.name.local_name;

            if child_ns == ns::DSIG && child_local == ns::node::KEY_NAME {
                let name = doc.text_content_deep(child_id);
                let name = name.trim();
                if !name.is_empty() {
                    if let Some(key) = ctx.keys_manager.find_by_name(name) {
                        if let Some(bytes) = key.symmetric_key_bytes() {
                            return Ok(bytes.to_vec());
                        }
                    }
                }
            }

            // Check for EncryptedKey — we need a session key
            if child_ns == ns::ENC && child_local == ns::node::ENCRYPTED_KEY {
                // Generate a random session key of the right size
                return generate_session_key(enc_uri);
            }

            // Check for DerivedKey (ConcatKDF / PBKDF2)
            if child_ns == ns::ENC11 && child_local == ns::node::DERIVED_KEY {
                match crate::decrypt::resolve_derived_key(ctx, doc, child_id, enc_uri) {
                    Ok(key) => return Ok(key),
                    Err(e) => last_derived_error = Some(e),
                }
            }
        }
        // A structurally-present DerivedKey whose derivation failed must
        // surface as an error rather than cascade into the KeyName / first-key
        // fallback below.
        if let Some(e) = last_derived_error {
            return Err(e);
        }
    }

    // Fallback: try first symmetric key
    let key = ctx.keys_manager.first_key()?;
    if let Some(bytes) = key.symmetric_key_bytes() {
        Ok(bytes.to_vec())
    } else {
        // Generate a session key
        generate_session_key(enc_uri)
    }
}

/// Determine the content-encryption key size in bytes for the given cipher URI.
fn cek_length_for_algorithm(enc_uri: &str) -> Result<usize, Error> {
    match enc_uri {
        algorithm::AES128_CBC | algorithm::AES128_GCM => Ok(16),
        algorithm::AES192_CBC | algorithm::AES192_GCM => Ok(24),
        algorithm::AES256_CBC | algorithm::AES256_GCM => Ok(32),
        algorithm::TRIPLEDES_CBC => Ok(24),
        _ => Err(Error::UnsupportedAlgorithm(format!(
            "cannot determine key size for: {enc_uri}"
        ))),
    }
}

/// Generate a random session key for the given cipher algorithm.
fn generate_session_key(enc_uri: &str) -> Result<Vec<u8>, Error> {
    let key_size = cek_length_for_algorithm(enc_uri)?;
    kryptering::random_bytes(key_size).map_err(map_kryptering_err)
}

/// Encrypt the session key into any EncryptedKey elements in the template.
fn encrypt_session_key(
    ctx: &EncContext,
    xml: &str,
    _data_enc_uri: &str,
    session_key: &[u8],
) -> Result<String, Error> {
    let doc = uppsala::parse(xml).map_err(|e| Error::XmlParse(e.to_string()))?;

    // Find EncryptedKey elements
    let mut result = xml.to_owned();
    for node_id in doc.descendants(doc.root()) {
        let elem = match doc.element(node_id) {
            Some(e) => e,
            None => continue,
        };
        if &*elem.name.local_name != ns::node::ENCRYPTED_KEY
            || elem.name.namespace_uri.as_deref().unwrap_or("") != ns::ENC
        {
            continue;
        }

        // Read EncryptionMethod on EncryptedKey
        let enc_method_id =
            match find_child_element(&doc, node_id, ns::ENC, ns::node::ENCRYPTION_METHOD) {
                Some(m) => m,
                None => continue,
            };
        let enc_uri = match doc
            .element(enc_method_id)
            .unwrap()
            .get_attribute(ns::attr::ALGORITHM)
        {
            Some(u) => u,
            None => continue,
        };

        // Check if CipherValue is empty
        let cipher_data_id = match find_child_element(&doc, node_id, ns::ENC, ns::node::CIPHER_DATA)
        {
            Some(cd) => cd,
            None => continue,
        };
        let cipher_value_id =
            match find_child_element(&doc, cipher_data_id, ns::ENC, ns::node::CIPHER_VALUE) {
                Some(cv) => cv,
                None => continue,
            };
        let cv_text = doc.text_content_deep(cipher_value_id);
        let cv_text = cv_text.trim();
        if !cv_text.is_empty() {
            continue; // Already filled
        }

        // Encrypt the session key
        let encrypted_key_bytes = match enc_uri {
            algorithm::RSA_PKCS1 | algorithm::RSA_OAEP | algorithm::RSA_OAEP_ENC11 => {
                if let Some(ref hsm_encryptor) = ctx.hsm_encryptor {
                    ctx.ensure_hsm_encryptor_matches(enc_uri)?;
                    hsm_encryptor
                        .encrypt(session_key)
                        .map_err(map_kryptering_err)?
                } else {
                    // Software path
                    let oaep_params = read_oaep_params(&doc, enc_method_id);
                    let transport = bergshamra_crypto::keytransport::from_uri_with_params(
                        enc_uri,
                        oaep_params,
                    )?;
                    // Look for KeyName in this EncryptedKey's KeyInfo to select the
                    // correct RSA key (important for multi-recipient encryption).
                    let rsa_key = resolve_encrypted_key_rsa(ctx, &doc, node_id)?;
                    let public_key = required_software_key(rsa_key)?;
                    transport.encrypt(&public_key, session_key)?
                }
            }
            algorithm::KW_AES128 | algorithm::KW_AES192 | algorithm::KW_AES256 => {
                if let Some(ref hsm_wrapper) = ctx.hsm_key_wrapper {
                    ctx.ensure_hsm_key_wrapper_matches(enc_uri)?;
                    hsm_wrapper.wrap(session_key).map_err(map_kryptering_err)?
                } else {
                    // Software path
                    let kw = bergshamra_crypto::keywrap::from_uri(enc_uri)?;
                    let expected_kek_size = match enc_uri {
                        algorithm::KW_AES128 => 16,
                        algorithm::KW_AES192 => 24,
                        algorithm::KW_AES256 => 32,
                        _ => 0,
                    };
                    // Check for ECDH-ES key agreement (AgreementMethod in KeyInfo)
                    if let Some(kek) =
                        resolve_agreement_method_encrypt(ctx, &doc, node_id, expected_kek_size)?
                    {
                        // Fill in OriginatorKeyInfo's KeyValue with the originator's public key
                        result = fill_originator_key_value(ctx, &doc, node_id, &result)?;
                        kw.wrap(&kek, session_key)?
                    } else {
                        let aes_key = ctx
                            .keys_manager
                            .find_aes_by_size(expected_kek_size)
                            .or_else(|| ctx.keys_manager.find_aes())
                            .ok_or_else(|| Error::Key("no AES key for key wrap".into()))?;
                        let kek_bytes = aes_key
                            .symmetric_key_bytes()
                            .ok_or_else(|| Error::Key("AES key has no bytes".into()))?;
                        kw.wrap(kek_bytes, session_key)?
                    }
                }
            }
            algorithm::KW_TRIPLEDES => {
                let kw = bergshamra_crypto::keywrap::from_uri(enc_uri)?;
                let des_key = ctx
                    .keys_manager
                    .find_des3()
                    .or_else(|| ctx.keys_manager.first_key().ok())
                    .ok_or_else(|| Error::Key("no key for 3DES key wrap".into()))?;
                let kek_bytes = des_key
                    .symmetric_key_bytes()
                    .ok_or_else(|| Error::Key("no symmetric key for 3DES key wrap".into()))?;
                kw.wrap(kek_bytes, session_key)?
            }
            // Regular cipher (AES-CBC/GCM, 3DES-CBC) used to encrypt key material
            algorithm::AES128_CBC
            | algorithm::AES192_CBC
            | algorithm::AES256_CBC
            | algorithm::AES128_GCM
            | algorithm::AES192_GCM
            | algorithm::AES256_GCM
            | algorithm::TRIPLEDES_CBC => {
                let cipher = bergshamra_crypto::cipher::from_uri(enc_uri)?;
                let kek_bytes = resolve_encrypted_key_kek(ctx, &doc, node_id)?;
                cipher.encrypt(&kek_bytes, session_key)?
            }
            _ => {
                return Err(Error::UnsupportedAlgorithm(format!(
                    "EncryptedKey method: {enc_uri}"
                )))
            }
        };

        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let ek_b64 = engine.encode(&encrypted_key_bytes);

        // Replace the empty CipherValue for this EncryptedKey
        // Use text replacement based on the element's byte range
        let cv_range = doc.node_range(cipher_value_id).unwrap();
        let cv_xml = &xml[cv_range.start..cv_range.end];

        // Build the replacement preserving the original tag's prefix and
        // local namespace declarations.
        let replacement = format_cipher_value_replacement(cv_xml, &ek_b64);

        result = result.replacen(cv_xml, &replacement, 1);
    }

    Ok(result)
}

/// Resolve the key-encryption key (KEK) for an EncryptedKey that uses a regular cipher.
fn resolve_encrypted_key_kek(
    ctx: &EncContext,
    doc: &Document<'_>,
    enc_key_id: NodeId,
) -> Result<Vec<u8>, Error> {
    if let Some(ki_id) = find_child_element(doc, enc_key_id, ns::DSIG, ns::node::KEY_INFO) {
        // Try KeyName lookup
        if let Some(key_name_id) = find_child_element(doc, ki_id, ns::DSIG, ns::node::KEY_NAME) {
            let name = doc.text_content_deep(key_name_id);
            let name = name.trim();
            if !name.is_empty() {
                if let Some(key) = ctx.keys_manager.find_by_name(name) {
                    if let Some(bytes) = key.symmetric_key_bytes() {
                        return Ok(bytes.to_vec());
                    }
                }
            }
        }
    }
    // Fallback: try first symmetric key from manager
    let key = ctx.keys_manager.first_key()?;
    key.symmetric_key_bytes()
        .map(|b| b.to_vec())
        .ok_or_else(|| Error::Key("no symmetric key for EncryptedKey cipher encryption".into()))
}

/// Resolve the RSA public key for an EncryptedKey element.
/// Checks KeyName inside the EncryptedKey's KeyInfo to find the correct key
/// (needed for multi-recipient encryption where each EncryptedKey targets a different key).
fn resolve_encrypted_key_rsa<'a>(
    ctx: &'a EncContext,
    doc: &Document<'_>,
    enc_key_id: NodeId,
) -> Result<&'a bergshamra_keys::Key, Error> {
    if let Some(ki_id) = find_child_element(doc, enc_key_id, ns::DSIG, ns::node::KEY_INFO) {
        if let Some(key_name_id) = find_child_element(doc, ki_id, ns::DSIG, ns::node::KEY_NAME) {
            let name = doc.text_content_deep(key_name_id);
            let name = name.trim();
            if !name.is_empty() {
                if let Some(key) = ctx.keys_manager.find_by_name(name) {
                    if key.data.algorithm() == kryptering::KeyAlgorithm::Rsa {
                        return Ok(key);
                    }
                }
            }
        }
    }
    // Fallback: first RSA key
    ctx.keys_manager
        .find_rsa()
        .ok_or_else(|| Error::Key("no RSA key for EncryptedKey".into()))
}

/// Resolve KEK via key agreement (ECDH-ES or DH-ES) for encryption.
///
/// Returns `Ok(Some(kek))` if AgreementMethod is present in the EncryptedKey's KeyInfo,
/// `Ok(None)` if no AgreementMethod found, or `Err` on failure.
fn resolve_agreement_method_encrypt(
    ctx: &EncContext,
    doc: &Document<'_>,
    enc_key_id: NodeId,
    kek_len: usize,
) -> Result<Option<Vec<u8>>, Error> {
    let ki_id = match find_child_element(doc, enc_key_id, ns::DSIG, ns::node::KEY_INFO) {
        Some(ki) => ki,
        None => return Ok(None),
    };

    let agreement_id = match find_child_element(doc, ki_id, ns::ENC, ns::node::AGREEMENT_METHOD) {
        Some(a) => a,
        None => return Ok(None),
    };

    let agreement_alg = doc
        .element(agreement_id)
        .unwrap()
        .get_attribute(ns::attr::ALGORITHM)
        .unwrap_or("");

    // For encryption, we use:
    //   originator's PRIVATE key + recipient's PUBLIC key -> shared secret
    // Then derive KEK from the shared secret via ConcatKDF or PBKDF2.

    // Resolve originator private key (by name in OriginatorKeyInfo)
    let originator_key = resolve_originator_key(ctx, doc, agreement_id)?;

    // Resolve recipient public key (by name in RecipientKeyInfo)
    let recipient_key = resolve_recipient_public_key(ctx, doc, agreement_id)?;

    let shared_secret = match agreement_alg {
        algorithm::ECDH_ES => {
            // Get recipient's public key bytes (SEC1 uncompressed point)
            let recipient_public_bytes = recipient_key
                .ec_public_key_bytes()
                .ok_or_else(|| Error::Key("recipient key has no EC public key bytes".into()))?;

            let curve = match originator_key.data.algorithm() {
                kryptering::KeyAlgorithm::Ec(curve) if originator_key.has_private_key() => curve,
                _ => {
                    return Err(Error::Key("originator key is not an EC private key".into()));
                }
            };
            let private_key = required_software_key(originator_key)?;
            bergshamra_crypto::keyagreement::ecdh(curve, &recipient_public_bytes, &private_key)?
        }
        algorithm::DH_ES => {
            // Finite-field DH: shared_secret = recipient_public ^ originator_private mod p
            let originator = originator_key
                .dh_parameters()?
                .ok_or_else(|| Error::Key("originator must be a DH private key".into()))?;
            let recipient = recipient_key
                .dh_parameters()?
                .ok_or_else(|| Error::Key("recipient must be a DH public key".into()))?;
            if originator.subgroup_order().is_none() {
                return Err(Error::Key(
                    "DH subgroup order q is required for DH-ES".into(),
                ));
            }
            let private_key = required_software_key(originator_key)?;
            bergshamra_crypto::keyagreement::dh_compute(recipient.public_key(), &private_key)?
        }
        _ => {
            return Err(Error::UnsupportedAlgorithm(format!(
                "key agreement: {agreement_alg}"
            )));
        }
    };

    // Apply KDF to derive KEK
    let kdf_method_id = find_child_element(
        doc,
        agreement_id,
        ns::ENC11,
        ns::node::KEY_DERIVATION_METHOD,
    );
    let kek = match kdf_method_id {
        Some(kdm_id) => {
            let kdf_uri = doc
                .element(kdm_id)
                .unwrap()
                .get_attribute(ns::attr::ALGORITHM)
                .unwrap_or("");
            match kdf_uri {
                algorithm::CONCAT_KDF => {
                    let params = crate::decrypt::parse_concat_kdf_params(doc, kdm_id)?;
                    bergshamra_crypto::kdf::concat_kdf(&shared_secret, kek_len, &params)?
                }
                algorithm::PBKDF2 => {
                    let params = crate::decrypt::parse_pbkdf2_params(
                        doc,
                        kdm_id,
                        kek_len,
                        ctx.max_pbkdf2_iterations,
                    )?;
                    bergshamra_crypto::kdf::pbkdf2_derive(&shared_secret, &params)?
                }
                _ => {
                    return Err(Error::UnsupportedAlgorithm(format!(
                        "key derivation: {kdf_uri}"
                    )));
                }
            }
        }
        None => shared_secret[..kek_len.min(shared_secret.len())].to_vec(),
    };

    Ok(Some(kek))
}

/// Resolve the originator's private key from AgreementMethod (EC or DH, for encryption).
fn resolve_originator_key<'a>(
    ctx: &'a EncContext,
    doc: &Document<'_>,
    agreement_id: NodeId,
) -> Result<&'a bergshamra_keys::key::Key, Error> {
    if let Some(oki_id) =
        find_child_element(doc, agreement_id, ns::ENC, ns::node::ORIGINATOR_KEY_INFO)
    {
        if let Some(key_name_id) = find_child_element(doc, oki_id, ns::DSIG, ns::node::KEY_NAME) {
            let name = doc.text_content_deep(key_name_id);
            let name = name.trim();
            if !name.is_empty() {
                if let Some(key) = ctx.keys_manager.find_by_name(name) {
                    return Ok(key);
                }
            }
        }
    }
    // Fallback: first DH key with private, then EC key with a private key
    if let Some(dh_key) = ctx.keys_manager.find_dh() {
        if dh_key.has_private_key() {
            return Ok(dh_key);
        }
    }
    ctx.keys_manager
        .find_ec_p256()
        .filter(|key| key.has_private_key())
        .or_else(|| {
            ctx.keys_manager
                .find_ec_p384()
                .filter(|key| key.has_private_key())
        })
        .or_else(|| {
            ctx.keys_manager
                .find_ec_p521()
                .filter(|key| key.has_private_key())
        })
        .ok_or_else(|| Error::Key("no private key for key agreement originator".into()))
}

fn required_software_key(
    key: &bergshamra_keys::key::Key,
) -> Result<kryptering::SoftwareKey, Error> {
    key.software_key()?.ok_or_else(|| {
        Error::Key(format!(
            "{} key has no software representation",
            key.algorithm_name()
        ))
    })
}

/// Resolve the recipient's public key from AgreementMethod (EC or DH, for encryption).
fn resolve_recipient_public_key<'a>(
    ctx: &'a EncContext,
    doc: &Document<'_>,
    agreement_id: NodeId,
) -> Result<&'a bergshamra_keys::key::Key, Error> {
    if let Some(rki_id) =
        find_child_element(doc, agreement_id, ns::ENC, ns::node::RECIPIENT_KEY_INFO)
    {
        if let Some(key_name_id) = find_child_element(doc, rki_id, ns::DSIG, ns::node::KEY_NAME) {
            let name = doc.text_content_deep(key_name_id);
            let name = name.trim();
            if !name.is_empty() {
                if let Some(key) = ctx.keys_manager.find_by_name(name) {
                    return Ok(key);
                }
            }
        }
    }
    Err(Error::Key(
        "no public key for key agreement recipient".into(),
    ))
}

/// Fill in the empty `<dsig:KeyValue/>` in OriginatorKeyInfo with the originator's EC public key.
fn fill_originator_key_value(
    ctx: &EncContext,
    doc: &Document<'_>,
    enc_key_id: NodeId,
    xml: &str,
) -> Result<String, Error> {
    let ki_id = match find_child_element(doc, enc_key_id, ns::DSIG, ns::node::KEY_INFO) {
        Some(ki) => ki,
        None => return Ok(xml.to_owned()),
    };
    let agreement_id = match find_child_element(doc, ki_id, ns::ENC, ns::node::AGREEMENT_METHOD) {
        Some(a) => a,
        None => return Ok(xml.to_owned()),
    };
    let oki_id = match find_child_element(doc, agreement_id, ns::ENC, ns::node::ORIGINATOR_KEY_INFO)
    {
        Some(oki) => oki,
        None => return Ok(xml.to_owned()),
    };
    let key_value_id = match find_child_element(doc, oki_id, ns::DSIG, ns::node::KEY_VALUE) {
        Some(kv) => kv,
        None => return Ok(xml.to_owned()),
    };

    // Get the originator's key and generate KeyValue XML
    let originator_key = resolve_originator_key(ctx, doc, agreement_id)?;
    let kv_xml_content = originator_key
        .data
        .to_key_value_xml("")
        .ok_or_else(|| Error::Key("originator key has no KeyValue XML representation".into()))?;

    // Build the prefix for KeyValue tag from the template
    let kv_range = doc.node_range(key_value_id).unwrap();
    let kv_xml = &xml[kv_range.start..kv_range.end];
    let prefix = extract_prefix(kv_xml, "KeyValue");

    let tag = pname(prefix, "KeyValue");
    let mut w = XmlWriter::new();
    w.start_element(&tag, &[]);
    w.raw(&kv_xml_content);
    w.end_element(&tag);
    let replacement = w.into_string();

    Ok(xml.replacen(kv_xml, &replacement, 1))
}

/// Build a prefixed element name like `"xenc:Foo"` or just `"Foo"`.
fn pname(prefix: &str, local: &str) -> String {
    if prefix.is_empty() {
        local.to_string()
    } else {
        format!("{prefix}:{local}")
    }
}

/// Extract namespace prefix from an element tag like "<xenc:CipherValue...>"
fn extract_prefix<'a>(xml_fragment: &'a str, local_name: &str) -> &'a str {
    let trimmed = xml_fragment.trim_start_matches('<');
    let name_end = trimmed
        .find(|c: char| c.is_ascii_whitespace() || c == '/' || c == '>')
        .unwrap_or(trimmed.len());
    let qname = &trimmed[..name_end];
    if let Some((prefix, local)) = qname.split_once(':') {
        if local == local_name {
            return prefix;
        }
    }
    ""
}

/// Read RSA-OAEP parameters from EncryptionMethod child elements.
fn read_oaep_params(
    doc: &Document<'_>,
    enc_method_id: NodeId,
) -> bergshamra_crypto::keytransport::OaepParams {
    let mut params = bergshamra_crypto::keytransport::OaepParams::default();

    for child_id in doc.children(enc_method_id) {
        let elem = match doc.element(child_id) {
            Some(e) => e,
            None => continue,
        };
        let local = &*elem.name.local_name;
        let child_ns = elem.name.namespace_uri.as_deref().unwrap_or("");

        if local == ns::node::DIGEST_METHOD && (child_ns == ns::DSIG || child_ns == ns::ENC) {
            if let Some(alg) = elem.get_attribute(ns::attr::ALGORITHM) {
                params.digest_uri = Some(alg.to_owned());
            }
        }
        if local == ns::node::RSA_MGF && (child_ns == ns::ENC11 || child_ns == ns::ENC) {
            if let Some(alg) = elem.get_attribute(ns::attr::ALGORITHM) {
                params.mgf_uri = Some(alg.to_owned());
            }
        }
        if local == ns::node::RSA_OAEP_PARAMS {
            let text = doc.text_content_deep(child_id);
            let clean: String = text.trim().chars().filter(|c| !c.is_whitespace()).collect();
            if !clean.is_empty() {
                use base64::Engine;
                let engine = base64::engine::general_purpose::STANDARD;
                if let Ok(bytes) = engine.decode(&clean) {
                    params.oaep_params = Some(bytes);
                }
            }
        }
    }

    params
}

// -- Helper functions --

fn find_element(doc: &Document<'_>, ns_uri: &str, local_name: &str) -> Option<NodeId> {
    for id in doc.descendants(doc.root()) {
        if let Some(elem) = doc.element(id) {
            if &*elem.name.local_name == local_name
                && elem.name.namespace_uri.as_deref().unwrap_or("") == ns_uri
            {
                return Some(id);
            }
        }
    }
    None
}

fn find_child_element(
    doc: &Document<'_>,
    parent_id: NodeId,
    ns_uri: &str,
    local_name: &str,
) -> Option<NodeId> {
    for child_id in doc.children(parent_id) {
        if let Some(elem) = doc.element(child_id) {
            if &*elem.name.local_name == local_name
                && elem.name.namespace_uri.as_deref().unwrap_or("") == ns_uri
            {
                return Some(child_id);
            }
        }
    }
    None
}

/// Convert a `kryptering::Error` to a `bergshamra_core::Error`.
fn map_kryptering_err(e: kryptering::Error) -> Error {
    match e {
        kryptering::Error::Crypto(s) => Error::Crypto(s),
        err @ kryptering::Error::UnsupportedAlgorithm { .. } => {
            Error::UnsupportedAlgorithm(err.to_string())
        }
        kryptering::Error::Key(s) => Error::Key(s),
        kryptering::Error::Io(e) => Error::Io(e),
        #[allow(unreachable_patterns)]
        other => Error::Crypto(other.to_string()),
    }
}
