#![forbid(unsafe_code)]

//! XML-Enc decryption.
//!
//! Processing order per spec:
//! 1. Parse `<EncryptedData>`, register ID attributes
//! 2. Read `<EncryptionMethod>` URI
//! 3. Read `<KeyInfo>` to resolve decryption key (may involve `<EncryptedKey>`)
//! 4. Read `<CipherData>`: `<CipherValue>` (Base64 inline) or `<CipherReference>`
//! 5. Decrypt using resolved key and algorithm
//! 6. Replace `<EncryptedData>` with plaintext depending on Type attribute

mod carried;

use crate::context::EncContext;
use bergshamra_core::{algorithm, ns, Error};
use std::collections::{HashMap, HashSet};
use uppsala::{Document, NodeId};
use zeroize::Zeroizing;

/// Decrypt an XML document containing `<EncryptedData>`.
///
/// Returns the decrypted XML document as a string.
pub fn decrypt(ctx: &EncContext, xml: &str) -> Result<String, Error> {
    let bytes = decrypt_to_bytes(ctx, xml)?;
    String::from_utf8(bytes)
        .map_err(|e| Error::Decryption(format!("plaintext is not valid UTF-8: {e}")))
}

/// Decrypt an XML document containing `<EncryptedData>`.
///
/// Returns the raw decrypted bytes, supporting non-UTF-8 content.
pub fn decrypt_to_bytes(ctx: &EncContext, xml: &str) -> Result<Vec<u8>, Error> {
    decrypt_document(ctx, xml, None)
}

/// Decrypt one direct EncryptedData child of an authenticated, self-contained XML wrapper.
///
/// The caller must verify the entire wrapper and supply trusted, exact Recipient values.
/// Only sibling EncryptedKeys and keys in sibling ds:KeyInfo elements participate.
/// A ReferenceList, if present, must contain one local DataReference to this data.
/// Returns bytes with the same replacement semantics as [`decrypt_to_bytes`].
///
/// # Errors
/// Returns an error for missing or ambiguous matches, competing key sources,
/// cipher references, direct ML-KEM, malformed XML or decryption failure.
pub fn decrypt_with_carried_key(
    ctx: &EncContext,
    authenticated_xml: &str,
    recipients: &[&str],
) -> Result<Vec<u8>, Error> {
    decrypt_document(ctx, authenticated_xml, Some(recipients))
}

fn decrypt_document(
    ctx: &EncContext,
    xml: &str,
    recipients: Option<&[&str]>,
) -> Result<Vec<u8>, Error> {
    let doc = uppsala::parse(xml).map_err(|e| Error::XmlParse(e.to_string()))?;

    // Build ID map
    let mut id_attrs: Vec<&str> = vec!["Id", "ID", "id", "AssertionID"];
    let extra: Vec<&str> = ctx.id_attrs.iter().map(|s| s.as_str()).collect();
    id_attrs.extend(extra);
    let (id_map, ambiguous_ids) = build_id_map(&doc, &id_attrs);

    let (enc_data_id, carried_key) = match recipients {
        Some(allowed) => {
            let (data, key) = carried::select(&doc, allowed, &ambiguous_ids)?;
            (data, Some(key))
        }
        None => (
            find_element(&doc, ns::ENC, ns::node::ENCRYPTED_DATA)
                .ok_or_else(|| Error::MissingElement("EncryptedData".into()))?,
            None,
        ),
    };

    // Read Type attribute (Element or Content)
    let enc_type = doc
        .element(enc_data_id)
        .unwrap()
        .get_attribute(ns::attr::TYPE)
        .unwrap_or("");

    // Read EncryptionMethod
    let enc_method_id = find_child_element(&doc, enc_data_id, ns::ENC, ns::node::ENCRYPTION_METHOD)
        .ok_or_else(|| Error::MissingElement("EncryptionMethod".into()))?;
    let enc_uri = doc
        .element(enc_method_id)
        .unwrap()
        .get_attribute(ns::attr::ALGORITHM)
        .ok_or_else(|| Error::MissingAttribute("Algorithm on EncryptionMethod".into()))?;

    // Resolve decryption key
    let key_bytes = match carried_key {
        Some(key) => {
            decrypt_encrypted_key(ctx, &doc, key, &id_map, key_length_for_algorithm(enc_uri))?
        }
        None => resolve_decryption_key(ctx, &doc, enc_data_id, &id_map, &ambiguous_ids, enc_uri)?,
    };

    // Read CipherData/CipherValue
    let cipher_data_id = find_child_element(&doc, enc_data_id, ns::ENC, ns::node::CIPHER_DATA)
        .ok_or_else(|| Error::MissingElement("CipherData".into()))?;

    let cipher_bytes = read_cipher_data(ctx, &doc, cipher_data_id, &id_map)?;

    // Truncate the session key to the cipher's expected size if it's longer.
    // xmlsec1 may wrap a larger key than the EncryptionMethod requires
    // (e.g. --session-key aes-256 with aes128-gcm EncryptionMethod).
    let expected_key_size = key_length_for_algorithm(enc_uri);
    let effective_key = if key_bytes.len() > expected_key_size && expected_key_size > 0 {
        &key_bytes[..expected_key_size]
    } else {
        key_bytes.as_slice()
    };

    // Decrypt
    let cipher_alg = bergshamra_crypto::cipher::from_uri(enc_uri)?;
    let plaintext = cipher_alg.decrypt(effective_key, &cipher_bytes)?;

    // Replace EncryptedData with plaintext
    let result = replace_encrypted_data_bytes(xml, &doc, enc_data_id, enc_type, &plaintext)?;

    // If the document declares a non-UTF-8 encoding (e.g., ISO-8859-1),
    // convert the UTF-8 output to that encoding. The decrypted content from
    // the cipher is always UTF-8 (xmlsec1/libxml2 stores UTF-8 internally),
    // but the original document may use a different encoding.
    Ok(maybe_convert_encoding(&result))
}

/// If the output declares `encoding="ISO-8859-1"` (or similar Latin-1 variant),
/// convert UTF-8 bytes to Latin-1. Returns the input unchanged if no conversion needed.
fn maybe_convert_encoding(data: &[u8]) -> Vec<u8> {
    // Quick check: look for encoding declaration in the first ~200 bytes
    let header = &data[..data.len().min(200)];
    let header_str = match std::str::from_utf8(header) {
        Ok(s) => s,
        Err(_) => return data.to_vec(),
    };
    let header_lower = header_str.to_lowercase();
    if !header_lower.contains("encoding=\"iso-8859-1\"")
        && !header_lower.contains("encoding='iso-8859-1'")
    {
        return data.to_vec();
    }
    // Convert UTF-8 -> ISO-8859-1
    utf8_to_latin1(data)
}

/// Convert UTF-8 bytes to ISO-8859-1. Characters in U+0080..U+00FF become
/// single bytes. Characters outside U+0000..U+00FF are passed through as-is
/// (they can't be represented in Latin-1 but we preserve them for safety).
fn utf8_to_latin1(data: &[u8]) -> Vec<u8> {
    let s = match std::str::from_utf8(data) {
        Ok(s) => s,
        Err(_) => return data.to_vec(),
    };
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        if (ch as u32) <= 0xFF {
            out.push(ch as u8);
        } else {
            // Can't represent in Latin-1; encode as UTF-8 bytes
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf);
            out.extend_from_slice(encoded.as_bytes());
        }
    }
    out
}

/// Resolve the decryption key from KeyInfo or EncryptedKey.
fn resolve_decryption_key(
    ctx: &EncContext,
    doc: &Document<'_>,
    enc_data_id: NodeId,
    id_map: &HashMap<String, NodeId>,
    ambiguous_ids: &HashSet<String>,
    enc_uri: &str,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let expected_key_size = key_length_for_algorithm(enc_uri);
    let key_info_id = find_child_element(doc, enc_data_id, ns::DSIG, ns::node::KEY_INFO);

    if let Some(ki_id) = key_info_id {
        // The direct KEM establishes the content key. Propagate every failure
        // before a sibling DerivedKey or KeyName can supply a different key.
        if let Some((id, _)) =
            crate::encrypt::direct_ml_kem_recipient(doc, doc.children_iter(ki_id))?
        {
            return decrypt_encrypted_key(ctx, doc, id, id_map, expected_key_size);
        }

        // Legacy transports allow trying multiple recipients.
        let mut last_ek_error = None;
        // Capture the last DerivedKey error too. Silently swallowing derivation
        // failures used to fall through to the KeyName lookup below, which
        // returned the raw master-key bytes and surfaced far downstream as
        // misleading errors like "expected 32 byte key, got 8" (the underlying
        // PBKDF2 / ConcatKDF failure stayed invisible).
        let mut last_derived_error = None;
        for child_id in doc.children(ki_id) {
            let elem = match doc.element(child_id) {
                Some(e) => e,
                None => continue,
            };
            let child_ns = elem.name.namespace_uri.as_deref().unwrap_or("");
            let child_local = &*elem.name.local_name;

            if child_ns == ns::ENC && child_local == ns::node::ENCRYPTED_KEY {
                match decrypt_encrypted_key(ctx, doc, child_id, id_map, expected_key_size) {
                    Ok(key) => return Ok(key),
                    Err(e) => {
                        last_ek_error = Some(e);
                    }
                }
            }

            // Try DerivedKey (ConcatKDF / PBKDF2)
            if child_ns == ns::ENC11 && child_local == ns::node::DERIVED_KEY {
                match resolve_derived_key(ctx, doc, child_id, enc_uri) {
                    Ok(key) => return Ok(Zeroizing::new(key)),
                    Err(e) => {
                        last_derived_error = Some(e);
                    }
                }
            }
        }

        let mut targets = Vec::new();
        let mut seen = HashSet::new();
        for child_id in doc.children(ki_id) {
            let elem = match doc.element(child_id) {
                Some(e) => e,
                None => continue,
            };
            let child_ns = elem.name.namespace_uri.as_deref().unwrap_or("");
            let child_local = &*elem.name.local_name;

            if targets.is_empty() && child_ns == ns::DSIG && child_local == ns::node::KEY_NAME {
                let name = doc.text_content_deep(child_id);
                let name = name.trim();
                if !name.is_empty() {
                    if let Some(key) = ctx.keys_manager.find_by_name(name) {
                        if let Some(bytes) = key.symmetric_key_bytes() {
                            return Ok(Zeroizing::new(bytes.to_vec()));
                        }
                    }
                }
            }

            if child_ns != ns::DSIG || child_local != ns::node::RETRIEVAL_METHOD {
                continue;
            }
            if !elem
                .get_attribute(ns::attr::TYPE)
                .is_some_and(|ty| ty.contains("EncryptedKey"))
            {
                continue;
            }
            let Some(id) = elem
                .get_attribute(ns::attr::URI)
                .and_then(|uri| uri.strip_prefix('#'))
            else {
                continue;
            };
            if ambiguous_ids.contains(id) {
                return Err(Error::InvalidUri(format!(
                    "ambiguous EncryptedKey reference #{id}"
                )));
            }
            let Some(&target_id) = id_map.get(id) else {
                continue;
            };
            if elem.get_attribute(ns::attr::TYPE)
                != Some("http://www.w3.org/2001/04/xmlenc#EncryptedKey")
                || id.is_empty()
                || elem
                    .attributes
                    .iter()
                    .any(|a| a.name.namespace_uri.is_some())
                || doc
                    .children_iter(child_id)
                    .any(|node| doc.element(node).is_some())
                || !doc
                    .element(target_id)
                    .is_some_and(|target| target.matches_name_ns(ns::ENC, ns::node::ENCRYPTED_KEY))
            {
                return Err(Error::InvalidUri(format!(
                    "invalid EncryptedKey reference #{id}"
                )));
            }
            if seen.insert(target_id) {
                targets.push(target_id);
            }
        }

        crate::encrypt::direct_ml_kem_recipient(doc, targets.iter().copied())?;
        for target_id in targets {
            match decrypt_encrypted_key(ctx, doc, target_id, id_map, expected_key_size) {
                Ok(key) => return Ok(key),
                Err(error) => last_ek_error = Some(error),
            }
        }

        // If we tried EncryptedKey elements but all failed, return the last error.
        if let Some(e) = last_ek_error {
            return Err(e);
        }
        // Same for DerivedKey: a structurally-present DerivedKey whose derivation
        // failed must surface as an error, not cascade into a KeyName fallback
        // that silently uses the wrong key.
        if let Some(e) = last_derived_error {
            return Err(e);
        }
    }

    // Fallback: try first symmetric key in the manager
    let key = ctx.keys_manager.first_key()?;
    if let Some(bytes) = key.symmetric_key_bytes() {
        Ok(Zeroizing::new(bytes.to_vec()))
    } else {
        Err(Error::Key("no suitable decryption key found".into()))
    }
}

/// Decrypt an <EncryptedKey> element to get the session key.
fn decrypt_encrypted_key(
    ctx: &EncContext,
    doc: &Document<'_>,
    enc_key_id: NodeId,
    id_map: &HashMap<String, NodeId>,
    expected_key_size: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    // Read EncryptionMethod on EncryptedKey
    let enc_method_id =
        find_child_element(doc, enc_key_id, ns::ENC, ns::node::ENCRYPTION_METHOD)
            .ok_or_else(|| Error::MissingElement("EncryptionMethod on EncryptedKey".into()))?;
    let enc_uri = doc
        .element(enc_method_id)
        .unwrap()
        .get_attribute(ns::attr::ALGORITHM)
        .ok_or_else(|| {
            Error::MissingAttribute("Algorithm on EncryptedKey EncryptionMethod".into())
        })?;

    // Read CipherData/CipherValue
    let cipher_data_id = find_child_element(doc, enc_key_id, ns::ENC, ns::node::CIPHER_DATA)
        .ok_or_else(|| Error::MissingElement("CipherData on EncryptedKey".into()))?;
    let cipher_bytes = read_cipher_data(ctx, doc, cipher_data_id, id_map)?;

    // Determine key unwrap method
    match enc_uri {
        // RSA key transport
        algorithm::RSA_PKCS1 | algorithm::RSA_OAEP | algorithm::RSA_OAEP_ENC11 => {
            if let Some(ref hsm_decryptor) = ctx.hsm_decryptor {
                ctx.ensure_hsm_decryptor_matches(enc_uri)?;
                hsm_decryptor
                    .decrypt(&cipher_bytes)
                    .map(Zeroizing::new)
                    .map_err(map_kryptering_err)
            } else {
                // Software path
                let oaep_params = read_oaep_params(doc, enc_method_id);
                let transport =
                    bergshamra_crypto::keytransport::from_uri_with_params(enc_uri, oaep_params)?;
                // Prefer RSA private key; fall back to first RSA key
                let rsa_key = ctx
                    .keys_manager
                    .find_rsa_private()
                    .or_else(|| ctx.keys_manager.find_rsa())
                    .ok_or_else(|| Error::Key("no RSA key for EncryptedKey decryption".into()))?;
                let private_key = required_software_key(rsa_key)?;
                if !private_key.has_private_key() {
                    return Err(Error::Key(
                        "RSA private key required for key transport".into(),
                    ));
                }
                transport
                    .decrypt(&private_key, &cipher_bytes)
                    .map(Zeroizing::new)
            }
        }

        // ML-KEM (FIPS 203) direct key encapsulation
        algorithm::ML_KEM_512 | algorithm::ML_KEM_768 | algorithm::ML_KEM_1024 => {
            decrypt_ml_kem_encrypted_key(
                ctx,
                doc,
                enc_key_id,
                enc_uri,
                &cipher_bytes,
                expected_key_size,
            )
        }

        // AES Key Wrap -- select key by expected size, or derive via ECDH-ES
        algorithm::KW_AES128 | algorithm::KW_AES192 | algorithm::KW_AES256 => {
            if let Some(ref hsm_unwrapper) = ctx.hsm_key_unwrapper {
                ctx.ensure_hsm_key_unwrapper_matches(enc_uri)?;
                hsm_unwrapper
                    .unwrap(&cipher_bytes)
                    .map(Zeroizing::new)
                    .map_err(map_kryptering_err)
            } else {
                // Software path
                let kw = bergshamra_crypto::keywrap::from_uri(enc_uri)?;
                let expected_kek_size = match enc_uri {
                    algorithm::KW_AES128 => 16,
                    algorithm::KW_AES192 => 24,
                    algorithm::KW_AES256 => 32,
                    _ => 0,
                };
                // Try ECDH-ES key agreement first
                if let Some(kek) =
                    resolve_agreement_method_kek(ctx, doc, enc_key_id, expected_kek_size)?
                {
                    return kw.unwrap(&kek, &cipher_bytes).map(Zeroizing::new);
                }
                let aes_key = find_aes_kek(ctx, doc, enc_key_id, expected_kek_size)
                    .ok_or_else(|| Error::Key("no AES key for key unwrap".into()))?;
                let kek_bytes = aes_key
                    .symmetric_key_bytes()
                    .ok_or_else(|| Error::Key("AES key has no bytes".into()))?;
                kw.unwrap(kek_bytes, &cipher_bytes).map(Zeroizing::new)
            }
        }

        // 3DES Key Wrap
        algorithm::KW_TRIPLEDES => {
            let kw = bergshamra_crypto::keywrap::from_uri(enc_uri)?;
            let des_key = ctx
                .keys_manager
                .find_des3()
                .or_else(|| ctx.keys_manager.first_key().ok())
                .ok_or_else(|| Error::Key("no symmetric key for 3DES key unwrap".into()))?;
            let kek_bytes = des_key
                .symmetric_key_bytes()
                .ok_or_else(|| Error::Key("no symmetric key for 3DES key unwrap".into()))?;
            kw.unwrap(kek_bytes, &cipher_bytes).map(Zeroizing::new)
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
            let kek_bytes = resolve_encrypted_key_kek(ctx, doc, enc_key_id)?;
            cipher
                .decrypt(&kek_bytes, &cipher_bytes)
                .map(Zeroizing::new)
        }

        _ => Err(Error::UnsupportedAlgorithm(format!(
            "EncryptedKey method: {enc_uri}"
        ))),
    }
}

/// Decapsulate an ML-KEM `<EncryptedKey>` ciphertext and derive the content
/// encryption key sized to `expected_key_size` bytes.
///
/// Resolves the recipient private key strictly by `<ds:KeyName>` when present
/// (verifying both exact [`kryptering::MlKemVariant`] and private-key presence)
/// or falls back to [`bergshamra_keys::KeysManager::find_ml_kem_private`].
///
/// Per FIPS 203 §7.3, a tampered ciphertext of valid length does not fail
/// decapsulation directly; instead it yields a pseudorandom secret so the
/// subsequent authenticated cipher (e.g. AES-GCM) rejects decryption.
#[cfg(feature = "post-quantum")]
fn decrypt_ml_kem_encrypted_key(
    ctx: &EncContext,
    doc: &Document<'_>,
    enc_key_id: NodeId,
    enc_uri: &str,
    cipher_bytes: &[u8],
    expected_key_size: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let variant = bergshamra_crypto::kem::variant_from_uri(enc_uri)?;
    let expected_alg =
        kryptering::KeyAlgorithm::PostQuantum(kryptering::PqAlgorithm::MlKem(variant));

    let kem_key = if let Some(ki_id) =
        find_child_element(doc, enc_key_id, ns::DSIG, ns::node::KEY_INFO)
    {
        if let Some(key_name_id) = find_child_element(doc, ki_id, ns::DSIG, ns::node::KEY_NAME) {
            let name = doc.text_content_deep(key_name_id);
            let name = name.trim();
            if !name.is_empty() {
                let key = ctx.keys_manager.find_by_name(name).ok_or_else(|| {
                    Error::KeyNotFound(format!("ML-KEM private key '{name}' not found"))
                })?;
                if key.data.algorithm() != expected_alg {
                    return Err(Error::Key(format!(
                        "key '{name}' has algorithm {}, expected {}",
                        key.algorithm_name(),
                        variant.name()
                    )));
                }
                if !key.has_private_key() {
                    return Err(Error::Key(format!(
                        "key '{name}' has no {} private key material",
                        variant.name()
                    )));
                }
                Some(key)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let kem_key = match kem_key {
        Some(key) => key,
        None => ctx
            .keys_manager
            .find_ml_kem_private(variant)
            .ok_or_else(|| {
                Error::Key(format!(
                    "no {} private key for EncryptedKey decryption",
                    variant.name()
                ))
            })?,
    };

    let private_key = required_software_key(kem_key)?;
    if !private_key.has_private_key() {
        return Err(Error::Key(format!(
            "{} private key required for key decapsulation",
            variant.name()
        )));
    }
    let shared_secret = bergshamra_crypto::kem::decapsulate(enc_uri, &private_key, cipher_bytes)?;
    bergshamra_crypto::kem::derive_cek_from_shared_secret(&shared_secret, expected_key_size)
}

#[cfg(not(feature = "post-quantum"))]
fn decrypt_ml_kem_encrypted_key(
    _ctx: &EncContext,
    _doc: &Document<'_>,
    _enc_key_id: NodeId,
    enc_uri: &str,
    _cipher_bytes: &[u8],
    _expected_key_size: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    Err(Error::UnsupportedAlgorithm(format!(
        "ML-KEM requires the post-quantum feature: {enc_uri}"
    )))
}

pub(crate) fn find_aes_kek<'a>(
    ctx: &'a EncContext,
    doc: &Document<'_>,
    enc_key_id: NodeId,
    size: usize,
) -> Option<&'a bergshamra_keys::Key> {
    let name = find_child_element(doc, enc_key_id, ns::DSIG, ns::node::KEY_INFO)
        .and_then(|info| find_child_element(doc, info, ns::DSIG, ns::node::KEY_NAME))
        .map(|id| doc.text_content_deep(id));
    let named = name.as_deref().map(str::trim).and_then(|name| {
        ctx.keys_manager.keys().find(|key| {
            key.name.as_deref() == Some(name)
                && key.data.algorithm() == kryptering::KeyAlgorithm::Aes
                && key
                    .symmetric_key_bytes()
                    .is_some_and(|bytes| bytes.len() == size)
        })
    });
    named
        .or_else(|| ctx.keys_manager.find_aes_by_size(size))
        .or_else(|| ctx.keys_manager.find_aes())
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
        .ok_or_else(|| Error::Key("no symmetric key for EncryptedKey cipher decryption".into()))
}

/// Resolve KEK via key agreement (ECDH-ES or DH-ES) in EncryptedKey KeyInfo.
///
/// Returns `Ok(Some(kek))` if an AgreementMethod was found and key agreement succeeded,
/// `Ok(None)` if no AgreementMethod is present, or `Err` on failure.
fn resolve_agreement_method_kek(
    ctx: &EncContext,
    doc: &Document<'_>,
    enc_key_id: NodeId,
    kek_len: usize,
) -> Result<Option<Vec<u8>>, Error> {
    let ki_id = match find_child_element(doc, enc_key_id, ns::DSIG, ns::node::KEY_INFO) {
        Some(ki) => ki,
        None => return Ok(None),
    };

    // Look for <AgreementMethod> (in xenc namespace)
    let agreement_id = match find_child_element(doc, ki_id, ns::ENC, ns::node::AGREEMENT_METHOD) {
        Some(a) => a,
        None => return Ok(None),
    };

    let agreement_alg = doc
        .element(agreement_id)
        .unwrap()
        .get_attribute(ns::attr::ALGORITHM)
        .unwrap_or("");

    // Extract originator's public key from <OriginatorKeyInfo>
    let originator_ki_id =
        find_child_element(doc, agreement_id, ns::ENC, ns::node::ORIGINATOR_KEY_INFO)
            .ok_or_else(|| Error::MissingElement("OriginatorKeyInfo".into()))?;

    // Compute shared secret based on agreement algorithm
    let shared_secret = match agreement_alg {
        algorithm::ECDH_ES => {
            let originator_public_bytes = extract_ec_public_key_bytes(doc, originator_ki_id)?;
            let recipient_key = resolve_recipient_key(ctx, doc, agreement_id)?;

            let curve = match recipient_key.data.algorithm() {
                kryptering::KeyAlgorithm::Ec(curve) if recipient_key.has_private_key() => curve,
                _ => {
                    return Err(Error::Key("recipient key is not an EC private key".into()));
                }
            };
            let private_key = required_software_key(recipient_key)?;
            bergshamra_crypto::keyagreement::ecdh(curve, &originator_public_bytes, &private_key)?
        }
        algorithm::DH_ES => {
            // Finite-field Diffie-Hellman key agreement
            let originator_dh = extract_dh_public_key_from_xml(doc, originator_ki_id)?;
            let recipient_key = resolve_recipient_key(ctx, doc, agreement_id)?;

            let recipient = recipient_key
                .dh_parameters()?
                .ok_or_else(|| Error::Key("recipient key is not a DH private key".into()))?;
            if recipient.subgroup_order().is_none() {
                return Err(Error::Key(
                    "DH subgroup order q is required for DH-ES".into(),
                ));
            }
            let private_key = required_software_key(recipient_key)?;
            bergshamra_crypto::keyagreement::dh_compute(&originator_dh.public_key, &private_key)?
        }
        algorithm::X25519 => {
            // X25519 key agreement (ECDH over Curve25519)
            let originator_public_bytes = extract_ec_public_key_bytes(doc, originator_ki_id)?;
            if originator_public_bytes.len() != 32 {
                return Err(Error::Key(format!(
                    "X25519 public key must be 32 bytes, got {}",
                    originator_public_bytes.len()
                )));
            }
            let recipient_key = resolve_recipient_key(ctx, doc, agreement_id)?;

            if recipient_key.data.algorithm() != kryptering::KeyAlgorithm::X25519
                || !recipient_key.has_private_key()
            {
                return Err(Error::Key(
                    "recipient key is not an X25519 private key".into(),
                ));
            }
            let private_key = required_software_key(recipient_key)?;
            bergshamra_crypto::keyagreement::x25519(&originator_public_bytes, &private_key)?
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
                    let params = parse_concat_kdf_params(doc, kdm_id)?;
                    bergshamra_crypto::kdf::concat_kdf(&shared_secret, kek_len, &params)?
                }
                algorithm::PBKDF2 => {
                    let params =
                        parse_pbkdf2_params(doc, kdm_id, kek_len, ctx.max_pbkdf2_iterations)?;
                    bergshamra_crypto::kdf::pbkdf2_derive(&shared_secret, &params)?
                }
                algorithm::HKDF => {
                    let params = parse_hkdf_params(doc, kdm_id, kek_len)?;
                    bergshamra_crypto::kdf::hkdf_derive(&shared_secret, kek_len, &params)?
                }
                _ => {
                    return Err(Error::UnsupportedAlgorithm(format!(
                        "key derivation: {kdf_uri}"
                    )));
                }
            }
        }
        None => {
            // No KDF -- use raw shared secret (truncated to kek_len)
            shared_secret[..kek_len.min(shared_secret.len())].to_vec()
        }
    };

    Ok(Some(kek))
}

/// Extract raw EC public key bytes (SEC1 uncompressed point) from a KeyInfo-like element.
fn extract_ec_public_key_bytes(doc: &Document<'_>, key_info_id: NodeId) -> Result<Vec<u8>, Error> {
    // Look for <KeyValue><ECKeyValue><PublicKey>
    let key_value_id = find_child_element(doc, key_info_id, ns::DSIG, ns::node::KEY_VALUE)
        .ok_or_else(|| Error::MissingElement("KeyValue in OriginatorKeyInfo".into()))?;

    let ec_kv_id = doc
        .children(key_value_id)
        .into_iter()
        .find(|&child_id| {
            if let Some(elem) = doc.element(child_id) {
                &*elem.name.local_name == ns::node::EC_KEY_VALUE
                    && (elem.name.namespace_uri.as_deref().unwrap_or("") == ns::DSIG11
                        || elem.name.namespace_uri.as_deref().unwrap_or("") == ns::DSIG)
            } else {
                false
            }
        })
        .ok_or_else(|| Error::MissingElement("ECKeyValue".into()))?;

    let public_key_id = doc
        .children(ec_kv_id)
        .into_iter()
        .find(|&child_id| {
            if let Some(elem) = doc.element(child_id) {
                &*elem.name.local_name == ns::node::PUBLIC_KEY
            } else {
                false
            }
        })
        .ok_or_else(|| Error::MissingElement("PublicKey in ECKeyValue".into()))?;

    let public_key_b64 = doc.text_content_deep(public_key_id);
    if public_key_b64.trim().is_empty() {
        return Err(Error::MissingElement("PublicKey in ECKeyValue".into()));
    }

    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    engine
        .decode(public_key_b64.trim().replace(['\n', '\r', ' '], ""))
        .map_err(|e| Error::Base64(format!("EC PublicKey: {e}")))
}

/// Resolve the recipient's private key from AgreementMethod (EC or DH).
fn resolve_recipient_key<'a>(
    ctx: &'a EncContext,
    doc: &Document<'_>,
    agreement_id: NodeId,
) -> Result<&'a bergshamra_keys::key::Key, Error> {
    // Try RecipientKeyInfo -> KeyName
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

    // Fallback: try first DH key, then X25519 key, then EC key with a private key
    if let Some(dh_key) = ctx.keys_manager.find_dh() {
        if dh_key.has_private_key() {
            return Ok(dh_key);
        }
    }
    if let Some(x25519_key) = ctx.keys_manager.find_x25519() {
        if x25519_key.has_private_key() {
            return Ok(x25519_key);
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
        .ok_or_else(|| Error::Key("no private key for key agreement".into()))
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

/// Parsed DH public key parameters from XML DHKeyValue.
struct DhPublicKeyXml {
    public_key: Vec<u8>,
}

/// Extract DH public key bytes from a KeyInfo element containing DHKeyValue.
///
/// Looks for `<KeyValue><DHKeyValue><Public>...</Public></DHKeyValue></KeyValue>`.
/// The P, G, Q parameters are also in the DHKeyValue but we don't need them here
/// (they come from the recipient's stored key).
fn extract_dh_public_key_from_xml(
    doc: &Document<'_>,
    key_info_id: NodeId,
) -> Result<DhPublicKeyXml, Error> {
    let key_value_id = find_child_element(doc, key_info_id, ns::DSIG, ns::node::KEY_VALUE)
        .ok_or_else(|| Error::MissingElement("KeyValue in OriginatorKeyInfo".into()))?;

    let dh_kv_id = doc
        .children(key_value_id)
        .into_iter()
        .find(|&child_id| {
            if let Some(elem) = doc.element(child_id) {
                &*elem.name.local_name == ns::node::DH_KEY_VALUE
                    && (elem.name.namespace_uri.as_deref().unwrap_or("") == ns::ENC
                        || elem.name.namespace_uri.as_deref().unwrap_or("") == ns::DSIG)
            } else {
                false
            }
        })
        .ok_or_else(|| Error::MissingElement("DHKeyValue".into()))?;

    let public_id = doc
        .children(dh_kv_id)
        .into_iter()
        .find(|&child_id| {
            if let Some(elem) = doc.element(child_id) {
                &*elem.name.local_name == "Public"
            } else {
                false
            }
        })
        .ok_or_else(|| Error::MissingElement("Public in DHKeyValue".into()))?;

    let public_b64 = doc.text_content_deep(public_id);
    if public_b64.trim().is_empty() {
        return Err(Error::MissingElement("Public in DHKeyValue".into()));
    }

    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let public_key = engine
        .decode(public_b64.trim().replace(['\n', '\r', ' '], ""))
        .map_err(|e| Error::Base64(format!("DH Public: {e}")))?;

    Ok(DhPublicKeyXml { public_key })
}

/// Resolve a DerivedKey element to get the encryption key via ConcatKDF or PBKDF2.
pub(crate) fn resolve_derived_key(
    ctx: &EncContext,
    doc: &Document<'_>,
    derived_key_id: NodeId,
    enc_uri: &str,
) -> Result<Vec<u8>, Error> {
    // Get the master key name
    let master_key_name =
        find_child_element(doc, derived_key_id, ns::ENC11, ns::node::MASTER_KEY_NAME)
            .map(|id| {
                let t = doc.text_content_deep(id);
                t.trim().to_owned()
            })
            .unwrap_or_default();

    // Look up master key in keys manager
    let master_key_bytes = if !master_key_name.is_empty() {
        if let Some(key) = ctx.keys_manager.find_by_name(&master_key_name) {
            key.symmetric_key_bytes()
                .map(|b| b.to_vec())
                .ok_or_else(|| {
                    Error::Key(format!(
                        "master key '{}' has no symmetric data",
                        master_key_name
                    ))
                })?
        } else {
            return Err(Error::KeyNotFound(format!(
                "master key '{}' not found",
                master_key_name
            )));
        }
    } else {
        // Fall back to first key
        let key = ctx.keys_manager.first_key()?;
        key.symmetric_key_bytes()
            .map(|b| b.to_vec())
            .ok_or_else(|| Error::Key("no master key for DerivedKey".into()))?
    };

    // Parse KeyDerivationMethod
    let kd_method_id = find_child_element(
        doc,
        derived_key_id,
        ns::ENC11,
        ns::node::KEY_DERIVATION_METHOD,
    )
    .ok_or_else(|| Error::MissingElement("KeyDerivationMethod".into()))?;
    let kd_alg = doc
        .element(kd_method_id)
        .unwrap()
        .get_attribute(ns::attr::ALGORITHM)
        .ok_or_else(|| Error::MissingAttribute("Algorithm on KeyDerivationMethod".into()))?;

    // Determine key length from the encryption algorithm
    let key_len = key_length_for_algorithm(enc_uri);

    match kd_alg {
        algorithm::CONCAT_KDF => {
            let params = parse_concat_kdf_params(doc, kd_method_id)?;
            bergshamra_crypto::kdf::concat_kdf(&master_key_bytes, key_len, &params)
        }
        algorithm::PBKDF2 => {
            let params =
                parse_pbkdf2_params(doc, kd_method_id, key_len, ctx.max_pbkdf2_iterations)?;
            bergshamra_crypto::kdf::pbkdf2_derive(&master_key_bytes, &params)
        }
        _ => Err(Error::UnsupportedAlgorithm(format!(
            "key derivation method: {kd_alg}"
        ))),
    }
}

/// Determine the required key length in bytes for an encryption algorithm.
fn key_length_for_algorithm(uri: &str) -> usize {
    match uri {
        algorithm::AES128_CBC | algorithm::AES128_GCM => 16,
        algorithm::AES192_CBC | algorithm::AES192_GCM => 24,
        algorithm::AES256_CBC | algorithm::AES256_GCM => 32,
        algorithm::TRIPLEDES_CBC => 24,
        _ => 32, // default
    }
}

/// Parse ConcatKDF parameters from a KeyDerivationMethod element.
pub(crate) fn parse_concat_kdf_params(
    doc: &Document<'_>,
    kd_method_id: NodeId,
) -> Result<bergshamra_crypto::kdf::ConcatKdfParams, Error> {
    let mut params = bergshamra_crypto::kdf::ConcatKdfParams::default();

    let concat_params_id =
        find_child_element(doc, kd_method_id, ns::ENC11, ns::node::CONCAT_KDF_PARAMS);
    if let Some(cp_id) = concat_params_id {
        let cp_elem = doc.element(cp_id).unwrap();
        // Parse hex-encoded attributes.
        // Per NIST SP 800-56A, the first byte is a padding indicator (00 = byte-aligned).
        // xmlsec strips this leading byte before using the data.
        if let Some(alg_id) = cp_elem.get_attribute("AlgorithmID") {
            params.algorithm_id = hex_decode_strip_pad(alg_id).ok();
        }
        if let Some(party_u) = cp_elem.get_attribute("PartyUInfo") {
            params.party_u_info = hex_decode_strip_pad(party_u).ok();
        }
        if let Some(party_v) = cp_elem.get_attribute("PartyVInfo") {
            params.party_v_info = hex_decode_strip_pad(party_v).ok();
        }
        // DigestMethod child
        if let Some(dm_id) = find_child_element(doc, cp_id, ns::DSIG, ns::node::DIGEST_METHOD) {
            params.digest_uri = doc
                .element(dm_id)
                .unwrap()
                .get_attribute(ns::attr::ALGORITHM)
                .map(|s| s.to_owned());
        }
    }

    Ok(params)
}

/// Parse PBKDF2 parameters from a KeyDerivationMethod element.
///
/// `expected_key_len` is the key length in bytes that the algorithm consuming
/// the derived key needs. `max_iterations` comes from [`EncContext`] and caps
/// the XML-controlled `<IterationCount>` before any PBKDF2 work is started.
///
/// # Errors
///
/// Returns [`Error::MissingElement`] when `<KeyLength>` is absent, and
/// [`Error::XmlStructure`] when the XML requests zero iterations, a count
/// above the configured policy maximum, or a `<KeyLength>` that is not a
/// number or differs from `expected_key_len` (XML Encryption 1.1 §5.4.2).
pub(crate) fn parse_pbkdf2_params(
    doc: &Document<'_>,
    kd_method_id: NodeId,
    expected_key_len: usize,
    max_iterations: u32,
) -> Result<bergshamra_crypto::kdf::Pbkdf2Params, Error> {
    let pbkdf2_params_id =
        find_child_element(doc, kd_method_id, ns::ENC11, ns::node::PBKDF2_PARAMS)
            .ok_or_else(|| Error::MissingElement("PBKDF2-params".into()))?;

    // Salt
    let salt_id = find_child_element(doc, pbkdf2_params_id, ns::ENC11, ns::node::PBKDF2_SALT)
        .ok_or_else(|| Error::MissingElement("Salt in PBKDF2-params".into()))?;
    let specified_id = find_child_element(doc, salt_id, ns::ENC11, ns::node::PBKDF2_SALT_SPECIFIED)
        .ok_or_else(|| Error::MissingElement("Specified in Salt".into()))?;
    let salt_b64 = doc.text_content_deep(specified_id);
    let salt_b64 = salt_b64.trim();
    let salt = {
        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let clean: String = salt_b64.chars().filter(|c| !c.is_whitespace()).collect();
        engine
            .decode(&clean)
            .map_err(|e| Error::Base64(format!("PBKDF2 salt: {e}")))?
    };

    // IterationCount
    let iter_count_id = find_child_element(
        doc,
        pbkdf2_params_id,
        ns::ENC11,
        ns::node::PBKDF2_ITERATION_COUNT,
    )
    .ok_or_else(|| Error::MissingElement("IterationCount in PBKDF2-params".into()))?;
    let iter_text = doc.text_content_deep(iter_count_id);
    let iteration_count: u32 = iter_text
        .trim()
        .parse()
        .map_err(|_| Error::XmlStructure("invalid IterationCount".into()))?;
    validate_pbkdf2_iteration_count(iteration_count, max_iterations)?;

    // KeyLength
    let key_length_id = find_child_element(
        doc,
        pbkdf2_params_id,
        ns::ENC11,
        ns::node::PBKDF2_KEY_LENGTH,
    )
    .ok_or_else(|| Error::MissingElement("KeyLength in PBKDF2-params".into()))?;
    let key_length: usize = doc
        .text_content_deep(key_length_id)
        .trim()
        .parse()
        .map_err(|_| Error::XmlStructure("invalid KeyLength".into()))?;
    if key_length != expected_key_len {
        return Err(Error::XmlStructure(format!(
            "PBKDF2 KeyLength {key_length} does not match expected key length {expected_key_len}"
        )));
    }

    // PRF (pseudo-random function)
    let prf_id = find_child_element(doc, pbkdf2_params_id, ns::ENC11, ns::node::PBKDF2_PRF)
        .ok_or_else(|| Error::MissingElement("PRF in PBKDF2-params".into()))?;
    let prf_uri = doc
        .element(prf_id)
        .unwrap()
        .get_attribute(ns::attr::ALGORITHM)
        .ok_or_else(|| Error::MissingAttribute("Algorithm on PRF".into()))?
        .to_owned();

    Ok(bergshamra_crypto::kdf::Pbkdf2Params {
        prf_uri,
        salt,
        iteration_count,
        key_length,
    })
}

fn validate_pbkdf2_iteration_count(iteration_count: u32, max_iterations: u32) -> Result<(), Error> {
    if iteration_count == 0 {
        return Err(Error::XmlStructure(
            "PBKDF2 IterationCount must be at least 1".into(),
        ));
    }
    if iteration_count > max_iterations {
        return Err(Error::XmlStructure(format!(
            "PBKDF2 IterationCount {iteration_count} exceeds configured maximum {max_iterations}"
        )));
    }
    Ok(())
}

/// Parse HKDF parameters from a KeyDerivationMethod element.
///
/// HKDFParams is in the `http://www.w3.org/2001/04/xmldsig-more#` namespace.
/// Structure:
/// ```xml
/// <dsig-more:HKDFParams xmlns:dsig-more="http://www.w3.org/2001/04/xmldsig-more#">
///   <dsig-more:PRF Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>
///   <dsig-more:Salt><dsig-more:Specified>base64...</dsig-more:Specified></dsig-more:Salt>
///   <dsig-more:Info>base64...</dsig-more:Info>
///   <dsig-more:KeyLength>128</dsig-more:KeyLength>
/// </dsig-more:HKDFParams>
/// ```
pub(crate) fn parse_hkdf_params(
    doc: &Document<'_>,
    kd_method_id: NodeId,
    default_key_len: usize,
) -> Result<bergshamra_crypto::kdf::HkdfParams, Error> {
    // Try to find HKDFParams in DSIG_MORE namespace first, fall back to any-namespace match
    let hkdf_params_id =
        find_child_element(doc, kd_method_id, ns::DSIG_MORE, ns::node::HKDF_PARAMS)
            .or_else(|| find_child_element_any_ns(doc, kd_method_id, ns::node::HKDF_PARAMS))
            .ok_or_else(|| Error::MissingElement("HKDFParams".into()))?;

    // PRF (pseudo-random function) — default is HMAC-SHA256
    let prf_uri = find_child_element(doc, hkdf_params_id, ns::DSIG_MORE, ns::node::HKDF_PRF)
        .or_else(|| find_child_element_any_ns(doc, hkdf_params_id, ns::node::HKDF_PRF))
        .and_then(|prf_id| {
            doc.element(prf_id)
                .unwrap()
                .get_attribute(ns::attr::ALGORITHM)
                .map(|s| s.to_owned())
        })
        .unwrap_or_else(|| algorithm::HMAC_SHA256.to_owned());

    // Salt (optional)
    let salt = find_child_element(doc, hkdf_params_id, ns::DSIG_MORE, ns::node::HKDF_SALT)
        .or_else(|| find_child_element_any_ns(doc, hkdf_params_id, ns::node::HKDF_SALT))
        .and_then(|salt_id| {
            find_child_element(doc, salt_id, ns::DSIG_MORE, ns::node::HKDF_SALT_SPECIFIED)
                .or_else(|| find_child_element_any_ns(doc, salt_id, ns::node::HKDF_SALT_SPECIFIED))
        })
        .and_then(|specified_id| {
            let b64 = doc.text_content_deep(specified_id);
            let b64 = b64.trim();
            if b64.is_empty() {
                return None;
            }
            use base64::Engine;
            let engine = base64::engine::general_purpose::STANDARD;
            let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
            engine.decode(&clean).ok()
        });

    // Info (optional)
    let info = find_child_element(doc, hkdf_params_id, ns::DSIG_MORE, ns::node::HKDF_INFO)
        .or_else(|| find_child_element_any_ns(doc, hkdf_params_id, ns::node::HKDF_INFO))
        .and_then(|info_id| {
            let b64 = doc.text_content_deep(info_id);
            let b64 = b64.trim();
            if b64.is_empty() {
                return None;
            }
            use base64::Engine;
            let engine = base64::engine::general_purpose::STANDARD;
            let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
            engine.decode(&clean).ok()
        });

    // KeyLength (in bits, optional — default to kek_len * 8)
    let key_length_bits = find_child_element(
        doc,
        hkdf_params_id,
        ns::DSIG_MORE,
        ns::node::HKDF_KEY_LENGTH,
    )
    .or_else(|| find_child_element_any_ns(doc, hkdf_params_id, ns::node::HKDF_KEY_LENGTH))
    .and_then(|kl_id| {
        let text = doc.text_content_deep(kl_id);
        text.trim().parse::<u32>().ok()
    })
    .unwrap_or((default_key_len * 8) as u32);

    Ok(bergshamra_crypto::kdf::HkdfParams {
        prf_uri: Some(prf_uri),
        salt,
        info,
        key_length_bits,
    })
}

/// Decode a hex string.
fn hex_decode(s: &str) -> Result<Vec<u8>, Error> {
    let s = s.trim();
    let hex_str = s.strip_prefix("0x").unwrap_or(s);
    // Ensure even length
    let hex_str = if !hex_str.len().is_multiple_of(2) {
        format!("0{hex_str}")
    } else {
        hex_str.to_owned()
    };
    (0..hex_str.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex_str[i..i + 2], 16)
                .map_err(|_| Error::Other(format!("invalid hex: {s}")))
        })
        .collect()
}

/// Decode a hex string and strip the NIST SP 800-56A padding indicator byte.
/// The first byte indicates how many bits in the last byte are padding (00 = byte-aligned).
fn hex_decode_strip_pad(s: &str) -> Result<Vec<u8>, Error> {
    let bytes = hex_decode(s)?;
    if bytes.len() > 1 {
        Ok(bytes[1..].to_vec())
    } else {
        Ok(bytes)
    }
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

        // DigestMethod (in dsig namespace)
        if local == ns::node::DIGEST_METHOD && (child_ns == ns::DSIG || child_ns == ns::ENC) {
            if let Some(alg) = elem.get_attribute(ns::attr::ALGORITHM) {
                params.digest_uri = Some(alg.to_owned());
            }
        }
        // MGF (in xmlenc11 namespace)
        if local == ns::node::RSA_MGF && (child_ns == ns::ENC11 || child_ns == ns::ENC) {
            if let Some(alg) = elem.get_attribute(ns::attr::ALGORITHM) {
                params.mgf_uri = Some(alg.to_owned());
            }
        }
        // OAEPparams (in xmlenc namespace)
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

/// Read CipherData -- extract CipherValue (Base64) or CipherReference.
fn read_cipher_data(
    ctx: &EncContext,
    doc: &Document<'_>,
    cipher_data_id: NodeId,
    id_map: &HashMap<String, NodeId>,
) -> Result<Vec<u8>, Error> {
    // Try CipherValue first
    if let Some(cipher_value_id) =
        find_child_element(doc, cipher_data_id, ns::ENC, ns::node::CIPHER_VALUE)
    {
        let b64_text = doc.text_content_deep(cipher_value_id);
        let b64_text = b64_text.trim();
        let clean: String = b64_text.chars().filter(|c| !c.is_whitespace()).collect();

        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        return engine
            .decode(&clean)
            .map_err(|e| Error::Base64(format!("CipherValue: {e}")));
    }

    // CipherReference: resolve URI and apply transforms
    if let Some(cipher_ref_id) =
        find_child_element(doc, cipher_data_id, ns::ENC, ns::node::CIPHER_REFERENCE)
    {
        if ctx.disable_cipher_reference {
            return Err(Error::Other(
                "CipherReference resolution is disabled".into(),
            ));
        }
        return resolve_cipher_reference(doc, cipher_ref_id, id_map);
    }

    Err(Error::MissingElement(
        "CipherValue or CipherReference".into(),
    ))
}

/// Resolve a CipherReference element to get cipher bytes.
fn resolve_cipher_reference(
    doc: &Document<'_>,
    cipher_ref_id: NodeId,
    id_map: &HashMap<String, NodeId>,
) -> Result<Vec<u8>, Error> {
    let uri = doc
        .element(cipher_ref_id)
        .unwrap()
        .get_attribute(ns::attr::URI)
        .ok_or_else(|| Error::MissingAttribute("URI on CipherReference".into()))?;

    // Resolve same-document URI reference
    let data = if uri.is_empty() {
        // URI="" means the whole document -- transforms will select specific content
        // Collect all text content from all nodes
        let mut text = String::new();
        for node_id in doc.descendants(doc.root()) {
            if let Some(t) = doc.text_content(node_id) {
                text.push_str(t);
            }
        }
        text.into_bytes()
    } else if let Some(id) = uri.strip_prefix('#') {
        // Look up by ID
        let &target_id = id_map
            .get(id)
            .ok_or_else(|| Error::InvalidUri(format!("cannot resolve CipherReference #{id}")))?;
        // Verify that the target is valid
        if doc.node_kind(target_id).is_none() {
            return Err(Error::InvalidUri(format!(
                "cannot resolve CipherReference #{id}"
            )));
        }
        // Collect all text content from the target element
        collect_text_content(doc, target_id).into_bytes()
    } else {
        return Err(Error::UnsupportedAlgorithm(format!(
            "CipherReference with non-fragment URI not supported: {uri}"
        )));
    };

    // Apply transforms if present
    let transforms_id = find_child_element(doc, cipher_ref_id, ns::ENC, ns::node::TRANSFORMS)
        .or_else(|| find_child_element(doc, cipher_ref_id, ns::DSIG, ns::node::TRANSFORMS));

    let mut result = data;
    if let Some(transforms_id) = transforms_id {
        for child_id in doc.children(transforms_id) {
            let elem = match doc.element(child_id) {
                Some(e) => e,
                None => continue,
            };
            if &*elem.name.local_name != ns::node::TRANSFORM {
                continue;
            }
            let alg = elem.get_attribute(ns::attr::ALGORITHM).unwrap_or("");
            match alg {
                algorithm::BASE64 => {
                    use base64::Engine;
                    let engine = base64::engine::general_purpose::STANDARD;
                    let text = String::from_utf8_lossy(&result);
                    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                    result = engine.decode(&clean).map_err(|e| {
                        Error::Base64(format!("CipherReference base64 transform: {e}"))
                    })?;
                }
                algorithm::XPATH => {
                    // XPath transform for CipherReference: evaluate XPath on the
                    // document and collect matching text content.
                    result = apply_cipher_ref_xpath(doc, child_id)?;
                }
                _ => {
                    return Err(Error::UnsupportedAlgorithm(format!(
                        "CipherReference transform: {alg}"
                    )));
                }
            }
        }
    }

    Ok(result)
}

/// Apply an XPath transform for CipherReference.
///
/// Supports the pattern:
///   `self::text()[parent::PREFIX:ELEM[@Id="VALUE"]]`
/// which selects text nodes whose parent element matches the given
/// namespace-qualified name and has Id=VALUE.
fn apply_cipher_ref_xpath(doc: &Document<'_>, transform_id: NodeId) -> Result<Vec<u8>, Error> {
    // Get the XPath expression text
    let xpath_id = doc
        .children(transform_id)
        .into_iter()
        .find(|&child_id| {
            if let Some(elem) = doc.element(child_id) {
                &*elem.name.local_name == "XPath"
            } else {
                false
            }
        })
        .ok_or_else(|| Error::MissingElement("XPath in CipherReference transform".into()))?;
    let xpath_text = doc.text_content_deep(xpath_id);
    let xpath_text = xpath_text.trim();

    // Parse: self::text()[parent::PREFIX:ELEM[@Id="VALUE"]]
    // A simple regex-style parser for this specific pattern
    if let Some(rest) = xpath_text.strip_prefix("self::text()[parent::") {
        if let Some(rest) = rest.strip_suffix(']') {
            // rest = PREFIX:ELEM[@Id="VALUE"]
            // Split off the predicate
            if let Some(bracket_pos) = rest.find('[') {
                let name_part = &rest[..bracket_pos]; // PREFIX:ELEM
                let pred_part = &rest[bracket_pos..]; // [@Id="VALUE"]

                // Parse the element name (PREFIX:LOCAL)
                let (prefix, local_name) = if let Some(colon_pos) = name_part.find(':') {
                    (&name_part[..colon_pos], &name_part[colon_pos + 1..])
                } else {
                    ("", name_part)
                };

                // Resolve prefix to namespace URI using the XPath element's namespace declarations
                let ns_uri = if prefix.is_empty() {
                    ""
                } else {
                    resolve_prefix_on_element(doc, xpath_id, prefix).unwrap_or("")
                };

                // Parse predicate: [@Id="VALUE"] or [@Id='VALUE']
                let id_value = parse_attr_predicate(pred_part, "Id");

                for node_id in doc.descendants(doc.root()) {
                    let elem = match doc.element(node_id) {
                        Some(e) => e,
                        None => continue,
                    };
                    let node_ns = elem.name.namespace_uri.as_deref().unwrap_or("");
                    let node_local = &*elem.name.local_name;
                    if node_ns == ns_uri && node_local == local_name {
                        if let Some(id_val) = id_value {
                            if doc.get_attribute_exact(node_id, None, "Id") != Some(id_val) {
                                continue;
                            }
                        }
                        return Ok(collect_text_content(doc, node_id).into_bytes());
                    }
                }

                return Err(Error::Transform(format!(
                    "CipherReference XPath: no matching element for {xpath_text}"
                )));
            }
        }
    }

    Err(Error::UnsupportedAlgorithm(format!(
        "CipherReference XPath expression not supported: {xpath_text}"
    )))
}

/// Resolve a namespace prefix by walking up the element's ancestors looking at
/// namespace declarations. This replaces roxmltree's `lookup_namespace_uri`.
fn resolve_prefix_on_element<'a>(
    doc: &'a Document<'_>,
    node_id: NodeId,
    prefix: &str,
) -> Option<&'a str> {
    let mut current = Some(node_id);
    while let Some(nid) = current {
        if let Some(elem) = doc.element(nid) {
            if let Some((_, uri)) = elem
                .namespace_declarations
                .iter()
                .find(|(p, _)| &**p == prefix)
            {
                return Some(uri);
            }
        }
        current = doc.parent(nid);
    }
    None
}

/// Parse a simple attribute predicate like `[@Id="VALUE"]` or `[@Id='VALUE']`.
/// Returns the attribute value if matched.
fn parse_attr_predicate<'a>(pred: &'a str, attr_name: &str) -> Option<&'a str> {
    // Expected format: [@Name="Value"] or [@Name='Value']
    let inner = pred.strip_prefix("[@")?.strip_suffix(']')?;
    let rest = inner.strip_prefix(attr_name)?.strip_prefix('=')?;
    // Handle both single and double quotes
    if let Some(val) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(val);
    }
    if let Some(val) = rest.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(val);
    }
    None
}

/// Collect all text content from a node and its descendants.
fn collect_text_content(doc: &Document<'_>, node_id: NodeId) -> String {
    doc.text_content_deep(node_id)
}

/// Replace the <EncryptedData> element in the XML string with the decrypted plaintext (bytes).
fn replace_encrypted_data_bytes(
    xml: &str,
    doc: &Document<'_>,
    enc_data_id: NodeId,
    enc_type: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    // When Type is not Element or Content (e.g., MimeType="text/plain" with no Type,
    // or any non-XML type), the plaintext is opaque data -- return it as-is.
    let is_xml_type =
        enc_type.is_empty() || enc_type.ends_with("#Element") || enc_type.ends_with("#Content");
    if !is_xml_type {
        return Ok(plaintext.to_vec());
    }

    // If no Type is specified but EncryptedData has a MimeType that's not XML,
    // treat the plaintext as opaque data.
    if enc_type.is_empty() {
        let mime = doc
            .element(enc_data_id)
            .unwrap()
            .get_attribute("MimeType")
            .unwrap_or("");
        if !mime.is_empty() && !mime.contains("xml") {
            return Ok(plaintext.to_vec());
        }
    }

    let range = doc.node_range(enc_data_id).unwrap();
    let start = range.start;
    let end = range.end;

    // Check if plaintext looks like XML (starts with '<' after trimming whitespace)
    let plaintext_str = std::str::from_utf8(plaintext).ok();
    let plaintext_trimmed = plaintext_str.map(|s| s.trim_start()).unwrap_or("");
    let plaintext_is_xml = plaintext_trimmed.starts_with('<');
    let plaintext_has_decl = plaintext_trimmed.starts_with("<?xml");

    let output_bytes = if plaintext_is_xml {
        // Normalize XML line endings per XML spec section 2.11:
        // CRLF -> LF, standalone CR -> LF
        let normalized = normalize_line_endings(plaintext);
        normalize_empty_elements(&normalized)
    } else {
        plaintext.to_vec()
    };

    // Check if EncryptedData is the root element
    let before = xml[..start].trim();
    let after = xml[end..].trim();
    let before_is_decl = before.is_empty() || is_xml_prolog(before);
    if before_is_decl && after.is_empty() {
        if plaintext_is_xml && !plaintext_has_decl {
            // Prepend XML declaration (matching xmlsec1/libxml2 behavior).
            // Only when the plaintext doesn't already have one.
            let mut result = Vec::new();
            if before.starts_with("<?xml") {
                result.extend_from_slice(before.as_bytes());
            } else {
                result.extend_from_slice(b"<?xml version=\"1.0\"?>");
            }
            result.push(b'\n');
            result.extend_from_slice(&output_bytes);
            if !output_bytes.ends_with(b"\n") {
                result.push(b'\n');
            }
            return Ok(result);
        }
        return Ok(output_bytes);
    }

    let mut result = Vec::with_capacity(xml.len());
    result.extend_from_slice(&xml.as_bytes()[..start]);
    result.extend_from_slice(&output_bytes);
    result.extend_from_slice(&xml.as_bytes()[end..]);

    // Normalize the surrounding document: the encrypted XML may have " />"
    // where the original had "/>" and "<tag></tag>" where the original had "<tag/>".
    Ok(normalize_empty_elements(&result))
}

/// Normalize XML line endings per XML spec section 2.11.
/// Converts CRLF -> LF and standalone CR -> LF.
fn normalize_line_endings(data: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'\r' {
            result.push(b'\n');
            // Skip the LF in a CRLF pair
            if i + 1 < data.len() && data[i + 1] == b'\n' {
                i += 1;
            }
        } else {
            result.push(data[i]);
        }
        i += 1;
    }
    result
}

/// Write each empty element as `<tag .../>`, the form xmlsec1/libxml2
/// serializes: `<tag ...></tag>` and `<tag ... />` both become `<tag .../>`.
///
/// Only those tags change. Text, attribute values, CDATA sections, comments
/// and processing instructions are copied byte for byte. Data that uppsala
/// does not parse as an XML document is returned unchanged.
fn normalize_empty_elements(data: &[u8]) -> Vec<u8> {
    let Ok(xml) = std::str::from_utf8(data) else {
        return data.to_vec();
    };
    let mut parser = uppsala::PullParser::with_namespace_aware(xml, false);
    let mut result = Vec::with_capacity(data.len());
    let mut copied = 0;
    let mut open_tag = None;

    loop {
        match parser.next_event() {
            Ok(Some(uppsala::PullEvent::StartElement {
                byte_start,
                byte_end,
                ..
            })) => open_tag = Some(byte_start..byte_end),
            Ok(Some(uppsala::PullEvent::EndElement {
                byte_start,
                byte_end,
                ..
            })) => {
                let Some(tag) = open_tag.take() else {
                    continue;
                };
                let self_closing = byte_start == tag.start;
                let end_tag_follows = byte_start == tag.end;
                if !self_closing && !end_tag_follows {
                    continue;
                }
                let name_and_attributes = xml[tag.clone()]
                    .trim_end_matches(['/', '>'])
                    .trim_end_matches([' ', '\t', '\r', '\n']);
                result.extend_from_slice(&data[copied..tag.start]);
                result.extend_from_slice(name_and_attributes.as_bytes());
                result.extend_from_slice(b"/>");
                copied = byte_end;
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => return data.to_vec(),
        }
    }

    result.extend_from_slice(&data[copied..]);
    result
}

/// Check if a string is just an XML prolog (optional XML declaration + optional DOCTYPE).
fn is_xml_prolog(s: &str) -> bool {
    let mut rest = s;
    // Skip optional XML declaration
    if rest.starts_with("<?xml") {
        if let Some(end) = rest.find("?>") {
            rest = rest[end + 2..].trim();
        } else {
            return false;
        }
    }
    // Skip optional DOCTYPE declaration
    if rest.starts_with("<!DOCTYPE") {
        // DOCTYPE may have an internal subset: <!DOCTYPE name [ ... ]>
        if let Some(bracket_pos) = rest.find('[') {
            if let Some(close_pos) = rest[bracket_pos..].find("]>") {
                rest = rest[bracket_pos + close_pos + 2..].trim();
            } else {
                return false;
            }
        } else if let Some(close_pos) = rest.find('>') {
            rest = rest[close_pos + 1..].trim();
        } else {
            return false;
        }
    }
    // After removing XML decl and DOCTYPE, nothing should remain
    rest.is_empty()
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

/// Find a child element by local name, ignoring namespace.
///
/// Used as a fallback when the exact namespace is uncertain (e.g., HKDFParams
/// may appear with or without a namespace declaration).
fn find_child_element_any_ns(
    doc: &Document<'_>,
    parent_id: NodeId,
    local_name: &str,
) -> Option<NodeId> {
    for child_id in doc.children(parent_id) {
        if let Some(elem) = doc.element(child_id) {
            if &*elem.name.local_name == local_name {
                return Some(child_id);
            }
        }
    }
    None
}

fn build_id_map(
    doc: &Document<'_>,
    attr_names: &[&str],
) -> (HashMap<String, NodeId>, HashSet<String>) {
    let matcher = bergshamra_xml::document::IdAttrMatcher::new(attr_names.iter().copied());
    let mut map = HashMap::new();
    let mut ambiguous = HashSet::new();
    for node_id in doc.descendants(doc.root()) {
        let Some(elem) = doc.element(node_id) else {
            continue;
        };
        let mut first_values: Vec<(&str, &str)> = Vec::new();
        for attr in &elem.attributes {
            let local = attr.name.local_name.as_ref();
            let value = attr.value.as_ref();
            if !matcher.matches(attr.name.namespace_uri.as_deref(), local) {
                continue;
            }
            if let Some(&(_, first)) = first_values.iter().find(|(name, _)| *name == local) {
                if value != first {
                    ambiguous.insert(first.to_owned());
                    ambiguous.insert(value.to_owned());
                }
                continue;
            }
            first_values.push((local, value));
            if map
                .insert(value.to_owned(), node_id)
                .is_some_and(|prior| prior != node_id)
            {
                ambiguous.insert(value.to_owned());
            }
        }
    }
    map.retain(|id, _| !ambiguous.contains(id));
    (map, ambiguous)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal PBKDF2 `KeyDerivationMethod` and parse it for a
    /// 16-byte key.
    ///
    /// Parser tests use this fixture to exercise the iteration and key length
    /// rules without running the full XML Encryption key-resolution flow.
    /// `key_length` of `None` leaves the `KeyLength` element out.
    fn parse_pbkdf2_params_for(
        iteration_count: &str,
        key_length: Option<&str>,
        max_iterations: u32,
    ) -> Result<bergshamra_crypto::kdf::Pbkdf2Params, Error> {
        let key_length_element = key_length
            .map(|value| format!("<xenc11:KeyLength>{value}</xenc11:KeyLength>"))
            .unwrap_or_default();
        let xml = format!(
            r#"<xenc11:KeyDerivationMethod
                    xmlns:xenc11="http://www.w3.org/2009/xmlenc11#"
                    xmlns:dsig-more="http://www.w3.org/2001/04/xmldsig-more#"
                    Algorithm="{pbkdf2}">
                  <xenc11:PBKDF2-params>
                    <xenc11:Salt>
                      <xenc11:Specified>AQIDBA==</xenc11:Specified>
                    </xenc11:Salt>
                    <xenc11:IterationCount>{iteration_count}</xenc11:IterationCount>
                    {key_length_element}
                    <xenc11:PRF Algorithm="{hmac_sha256}"/>
                  </xenc11:PBKDF2-params>
                </xenc11:KeyDerivationMethod>"#,
            pbkdf2 = algorithm::PBKDF2,
            hmac_sha256 = algorithm::HMAC_SHA256,
        );
        let doc = uppsala::parse(&xml).unwrap();
        let root = doc.document_element().unwrap();
        parse_pbkdf2_params(&doc, root, 16, max_iterations)
    }

    /// Build a minimal `DerivedKey` document that reaches the PBKDF2 branch in
    /// `resolve_derived_key`.
    ///
    /// The regression test uses this to verify that the runtime decrypt path
    /// forwards the context's PBKDF2 iteration cap into the shared parser.
    fn derived_key_xml_for_pbkdf2_iteration(iteration_count: &str) -> String {
        format!(
            r#"<xenc11:DerivedKey
                    xmlns:xenc11="http://www.w3.org/2009/xmlenc11#"
                    xmlns:dsig-more="http://www.w3.org/2001/04/xmldsig-more#">
                  <xenc11:KeyDerivationMethod Algorithm="{pbkdf2}">
                    <xenc11:PBKDF2-params>
                      <xenc11:Salt>
                        <xenc11:Specified>AQIDBA==</xenc11:Specified>
                      </xenc11:Salt>
                      <xenc11:IterationCount>{iteration_count}</xenc11:IterationCount>
                      <xenc11:KeyLength>16</xenc11:KeyLength>
                      <xenc11:PRF Algorithm="{hmac_sha256}"/>
                    </xenc11:PBKDF2-params>
                  </xenc11:KeyDerivationMethod>
                </xenc11:DerivedKey>"#,
            pbkdf2 = algorithm::PBKDF2,
            hmac_sha256 = algorithm::HMAC_SHA256,
        )
    }

    #[test]
    fn test_read_cipher_data_base64() {
        // Simple test with a CipherValue element
        let xml = r#"<xenc:CipherData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
            <xenc:CipherValue>SGVsbG8gV29ybGQ=</xenc:CipherValue>
        </xenc:CipherData>"#;
        let doc = uppsala::parse(xml).unwrap();
        let (id_map, _) = build_id_map(&doc, &["Id", "ID", "id"]);
        let root = doc.document_element().unwrap();
        let ctx = EncContext::new(bergshamra_keys::KeysManager::new());
        let result = read_cipher_data(&ctx, &doc, root, &id_map).unwrap();
        assert_eq!(result, b"Hello World");
    }

    /// The configured PBKDF2 iteration cap is inclusive.
    ///
    /// A document requesting exactly the configured maximum remains valid, so
    /// deployments can choose a policy limit without rejecting boundary values.
    #[test]
    fn parse_pbkdf2_params_accepts_iteration_at_policy_limit() {
        let params = parse_pbkdf2_params_for("4096", Some("16"), 4096).unwrap();

        assert_eq!(params.iteration_count, 4096);
        assert_eq!(params.key_length, 16);
    }

    /// A zero PBKDF2 iteration count is invalid.
    ///
    /// Rejecting zero avoids accepting XML that asks for no password-stretching
    /// work and keeps the parser behavior explicit.
    #[test]
    fn parse_pbkdf2_params_rejects_zero_iteration_count() {
        let err = parse_pbkdf2_params_for("0", Some("16"), 4096).unwrap_err();

        assert!(err
            .to_string()
            .contains("PBKDF2 IterationCount must be at least 1"));
    }

    /// PBKDF2 iteration counts above the configured cap are rejected.
    ///
    /// This is the direct parser guard for XML-controlled CPU work before any
    /// backend PBKDF2 computation can start.
    #[test]
    fn parse_pbkdf2_params_rejects_iteration_above_policy_limit() {
        let err = parse_pbkdf2_params_for("4097", Some("16"), 4096).unwrap_err();

        assert!(err
            .to_string()
            .contains("PBKDF2 IterationCount 4097 exceeds configured maximum 4096"));
    }

    /// PBKDF2 `KeyLength` is mandatory and must equal the key length the
    /// consuming algorithm needs, so the parser rejects any other value
    /// before PBKDF2 runs.
    ///
    /// See XML Encryption 1.1 §5.4.2:
    /// <https://www.w3.org/TR/xmlenc-core1/#sec-PBKDF2>
    #[test]
    fn parse_pbkdf2_params_rejects_key_length_other_than_expected() {
        let cases = [
            (
                Some("32"),
                "PBKDF2 KeyLength 32 does not match expected key length 16",
            ),
            (
                Some("8"),
                "PBKDF2 KeyLength 8 does not match expected key length 16",
            ),
            (Some("abc"), "invalid KeyLength"),
            (None, "KeyLength in PBKDF2-params"),
        ];

        for (key_length, expected) in cases {
            let err = parse_pbkdf2_params_for("1", key_length, 4096).unwrap_err();

            assert!(
                err.to_string().contains(expected),
                "KeyLength {key_length:?}: {err}"
            );
        }
    }

    /// Regression for the `DerivedKey` decrypt path, which used to truncate
    /// a longer PBKDF2 output to the cipher key and decrypt anyway.
    ///
    /// The input is the W3C interop vector with `KeyLength` 64 instead of 32
    /// for aes256-cbc.
    #[test]
    fn decrypt_rejects_derived_key_pbkdf2_key_length_longer_than_cipher_key() {
        let xml =
            include_str!("../../../test-data/xmlenc11-interop-2012/dkey-example-PBKDF2-crypto.xml")
                .replace(
                    "<xenc11:KeyLength>32</xenc11:KeyLength>",
                    "<xenc11:KeyLength>64</xenc11:KeyLength>",
                );
        let mut keys = bergshamra_keys::KeysManager::new();
        keys.add_key(
            bergshamra_keys::Key::new(
                bergshamra_keys::KeyData::from_symmetric_bytes(
                    kryptering::KeyAlgorithm::Hmac,
                    include_bytes!("../../../test-data/xmlenc11-interop-2012/dkey-pbkdf2.bin"),
                )
                .unwrap(),
                bergshamra_keys::KeyUsage::Any,
            )
            .with_name("dkey-pbkdf2"),
        );

        let err = decrypt_to_bytes(&EncContext::new(keys), &xml).unwrap_err();

        assert!(
            err.to_string()
                .contains("PBKDF2 KeyLength 64 does not match expected key length 32"),
            "{err}"
        );
    }

    /// Regression for the XML Encryption `DerivedKey` decrypt path.
    ///
    /// The parser-level tests prove the policy guard works in isolation. This
    /// test proves `resolve_derived_key` passes `EncContext`'s cap into that
    /// parser, preventing a future refactor from bypassing the configured
    /// PBKDF2 work limit.
    #[test]
    fn resolve_derived_key_rejects_pbkdf2_iteration_above_context_limit() {
        let xml = derived_key_xml_for_pbkdf2_iteration("4097");
        let doc = uppsala::parse(&xml).unwrap();
        let root = doc.document_element().unwrap();

        // No MasterKeyName is needed: the resolver falls back to the first
        // configured symmetric key before parsing the KeyDerivationMethod.
        let mut keys = bergshamra_keys::KeysManager::new();
        keys.add_key(bergshamra_keys::Key::new(
            bergshamra_keys::KeyData::from_symmetric_bytes(
                kryptering::KeyAlgorithm::Aes,
                &[0x42; 32],
            )
            .unwrap(),
            bergshamra_keys::KeyUsage::Any,
        ));
        let ctx = EncContext::new(keys).with_max_pbkdf2_iterations(4096);

        // Regression check: the runtime DerivedKey path must enforce the
        // context policy before invoking backend PBKDF2.
        let err = resolve_derived_key(&ctx, &doc, root, algorithm::AES128_CBC).unwrap_err();

        assert!(err
            .to_string()
            .contains("PBKDF2 IterationCount 4097 exceeds configured maximum 4096"));
    }

    /// Encrypt `plaintext` as an `EncryptedData` element, put it at `{ENC}`
    /// in `host`, and return what `decrypt` makes of that document.
    fn encrypt_and_decrypt(host: &str, plaintext: &str) -> String {
        let mut keys = bergshamra_keys::KeysManager::new();
        keys.add_key(bergshamra_keys::Key::new(
            bergshamra_keys::KeyData::from_symmetric_bytes(
                kryptering::KeyAlgorithm::Aes,
                &[0x42; 32],
            )
            .unwrap(),
            bergshamra_keys::KeyUsage::Any,
        ));
        let ctx = EncContext::new(keys);
        let template = format!(
            r#"<xenc:EncryptedData xmlns:xenc="{enc}" Type="{element}"><xenc:EncryptionMethod Algorithm="{aes}"/><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>"#,
            enc = ns::ENC,
            element = ns::ENC_TYPE_ELEMENT,
            aes = algorithm::AES256_CBC,
        );
        let encrypted = crate::encrypt::encrypt(&ctx, &template, plaintext.as_bytes()).unwrap();
        decrypt(&ctx, &host.replace("{ENC}", &encrypted)).unwrap()
    }

    /// Decryption returns the character data it decrypted (XML Encryption
    /// 1.1 §4.5.2; XML 1.0 §2.4, §2.7) and writes empty elements as `<a/>`,
    /// like the xmlsec1 output in the interop vectors.
    #[test]
    fn decrypt_keeps_character_data_and_collapses_empty_elements() {
        let cases = [
            ("<v><![CDATA[<b></b>]]></v>", "<v><![CDATA[<b></b>]]></v>"),
            ("<v><![CDATA[<b />]]></v>", "<v><![CDATA[<b />]]></v>"),
            ("<v><!-- <b></b> --></v>", "<v><!-- <b></b> --></v>"),
            ("<v>alice></v>", "<v>alice></v>"),
            ("<g><g x='1'/></g>", "<g><g x='1'/></g>"),
            (r#"<v><b x="1"></b><c /></v>"#, r#"<v><b x="1"/><c/></v>"#),
        ];
        for (plaintext, expected) in cases {
            assert_eq!(
                encrypt_and_decrypt("{ENC}", plaintext),
                format!("<?xml version=\"1.0\"?>\n{expected}\n"),
                "plaintext {plaintext:?}"
            );
        }
    }

    /// The document around `EncryptedData` was never encrypted, so its
    /// character data comes back as it was.
    #[test]
    fn decrypt_keeps_character_data_outside_encrypted_data() {
        assert_eq!(
            encrypt_and_decrypt("<doc><note>alice></note>{ENC}</doc>", "<x/>"),
            "<doc><note>alice></note><x/></doc>"
        );
    }
}
