#![forbid(unsafe_code)]

//! XML-DSig signature creation.
//!
//! Signs an XML document using a template with empty DigestValue/SignatureValue.

use crate::context::{
    local_reference_relative_path, read_existing_relative_file, url_map_matches, DsigContext,
};
use bergshamra_c14n::C14nMode;
use bergshamra_core::{algorithm, ns, Error};
use bergshamra_crypto::digest;
use bergshamra_xml::nodeset::NodeSet;
use std::borrow::Cow;
use std::collections::HashMap;
use uppsala::{Document, NodeId, QName, XmlWriter};

/// Sign an XML template document.
///
/// The template must contain a `<Signature>` element with empty
/// `<DigestValue>` and `<SignatureValue>` elements.
///
/// Returns the signed XML document as a string.
///
/// This convenience wrapper borrows `template_xml` and clones it into an owned
/// string before signing. Use [`sign_owned`] when the caller can transfer
/// ownership and wants to avoid that initial clone.
///
/// # Errors
///
/// Returns an error when the template is malformed, required DSig elements are
/// missing, an algorithm is unsupported, key material cannot be resolved, a
/// transform fails, or the final signature cannot be produced.
pub fn sign(ctx: &DsigContext, template_xml: &str) -> Result<String, Error> {
    sign_owned(ctx, template_xml.to_owned())
}

/// Sign an owned XML template document without cloning the full template first.
///
/// This is useful for bindings that construct a template string immediately
/// before signing and can transfer ownership into the signer.
///
/// The function fills each empty `<DigestValue>` in document order and then
/// signs the updated `<SignedInfo>`. The document is reparsed after each digest
/// replacement so later same-document references see earlier digest values, as
/// required by XML-DSig template signing.
///
/// Same-document fallback transforms borrow this owned string instead of
/// cloning it, and empty `<DigestValue>` / `<SignatureValue>` replacements are
/// applied in place after the parsed document is dropped. This keeps peak memory
/// lower for large templates while preserving the same returned XML.
///
/// # Errors
///
/// Returns an error when parsing, reference resolution, transform execution,
/// digesting, key resolution, or signature generation fails.
pub fn sign_owned(ctx: &DsigContext, result_xml: String) -> Result<String, Error> {
    sign_owned_with_target(
        ctx,
        result_xml,
        |doc| find_element(doc, ns::DSIG, ns::node::SIGNATURE),
        false,
    )
}

/// Restricts KeyInfo placeholder population to one subtree of the freshly
/// parsed document. `None` searches the whole document.
type KeyInfoScope<'f> = Option<&'f dyn Fn(&Document<'_>) -> Option<NodeId>>;

/// Node below which a KeyInfo population helper looks for placeholders, or
/// `None` when the scope names a node that is not in `doc`.
fn key_info_search_root(doc: &Document<'_>, scope: KeyInfoScope<'_>) -> Option<NodeId> {
    match scope {
        Some(locate) => locate(doc),
        None => Some(doc.root()),
    }
}

/// Locate the same template after each reparse, since inserting a digest can shift node IDs.
///
/// With `scope_key_info_to_target`, KeyInfo placeholders (X509Data, KeyValue,
/// DEREncodedKeyValue, EncryptedKey) are only filled inside the target
/// Signature. Callers that insert their own Signature into a payload must set
/// it: population runs after the digests are computed, so filling a
/// placeholder that belongs to the payload would change signed bytes.
fn sign_owned_with_target(
    ctx: &DsigContext,
    mut result_xml: String,
    signature_target: impl Fn(&Document<'_>) -> Option<NodeId>,
    scope_key_info_to_target: bool,
) -> Result<String, Error> {
    // When an HMAC signature's <KeyInfo> carries an empty ML-KEM <EncryptedKey>,
    // encapsulate and populate its <CipherValue> BEFORE computing any
    // <Reference> digests so templates referencing #EK or its <KeyInfo>
    // ancestor digest the populated encapsulation ciphertext. The loop runs
    // once in the common non-ML-KEM case and restarts once after populating
    // the ML-KEM <CipherValue>.
    let mut ml_kem_hmac_secret: Option<zeroize::Zeroizing<Vec<u8>>> = None;
    let mut id_attrs: Vec<&str> = vec!["Id", "ID", "id", "AssertionID"];
    let extra: Vec<&str> = ctx.id_attrs.iter().map(|s| s.as_str()).collect();
    id_attrs.extend(extra);

    let (c14n_mode, inclusive_prefixes, sig_method_uri, ref_count) = loop {
        let doc = uppsala::parse(&result_xml).map_err(|e| Error::XmlParse(e.to_string()))?;

        // Build ID map
        let initial_id_map = build_id_map(&doc, &id_attrs)?;

        // Find Signature element
        let sig_node =
            signature_target(&doc).ok_or_else(|| Error::MissingElement("Signature".into()))?;
        let signed_info = find_child_element(&doc, sig_node, ns::DSIG, ns::node::SIGNED_INFO)
            .ok_or_else(|| Error::MissingElement("SignedInfo".into()))?;

        // Read CanonicalizationMethod
        let c14n_method = find_child_element(
            &doc,
            signed_info,
            ns::DSIG,
            ns::node::CANONICALIZATION_METHOD,
        )
        .ok_or_else(|| Error::MissingElement("CanonicalizationMethod".into()))?;
        let c14n_uri = doc
            .element(c14n_method)
            .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
            .ok_or_else(|| Error::MissingAttribute("Algorithm on CanonicalizationMethod".into()))?
            .to_owned();
        let c14n_mode = C14nMode::from_uri(&c14n_uri)
            .ok_or_else(|| Error::UnsupportedAlgorithm(format!("C14N: {c14n_uri}")))?;
        let inclusive_prefixes = read_inclusive_prefixes(&doc, c14n_method);

        // Read SignatureMethod
        let sig_method =
            find_child_element(&doc, signed_info, ns::DSIG, ns::node::SIGNATURE_METHOD)
                .ok_or_else(|| Error::MissingElement("SignatureMethod".into()))?;
        let sig_method_uri = doc
            .element(sig_method)
            .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
            .ok_or_else(|| Error::MissingAttribute("Algorithm on SignatureMethod".into()))?
            .to_owned();

        // Fail fast before reference digest computation and C14N if an injected
        // HSM signer does not match the template's <SignatureMethod>.
        if let Some(ref hsm_signer) = ctx.hsm_signer {
            ensure_hsm_signer_matches(hsm_signer.as_ref(), &sig_method_uri)?;
        }

        // Populate ML-KEM <EncryptedKey><CipherValue> before computing Reference
        // digests so references to #EK or <KeyInfo> cover the ciphertext.
        if ml_kem_hmac_secret.is_none()
            && bergshamra_crypto::sign::is_hmac_algorithm(&sig_method_uri)
        {
            if let Some((ek_node_id, ek_uri, ek_cv_id)) =
                find_ml_kem_encrypted_key_for_sig(&doc, sig_node)?
            {
                let (kem_ciphertext, shared_secret) =
                    encapsulate_ml_kem_for_hmac(ctx, &doc, ek_node_id, ek_uri)?;
                use base64::Engine as _;
                let kem_b64 = base64::engine::general_purpose::STANDARD.encode(&kem_ciphertext);
                let ek_cv_range = doc
                    .node_range(ek_cv_id)
                    .ok_or_else(|| Error::XmlStructure("missing CipherValue byte range".into()))?;
                let ek_replacement =
                    format_cipher_value_element_range(&result_xml, &ek_cv_range, &kem_b64);
                drop(doc);
                result_xml.replace_range(ek_cv_range, &ek_replacement);
                ml_kem_hmac_secret = Some(shared_secret);
                continue;
            }
        }

        // Process each Reference to compute digests.
        // Reuse the initial parsed document for `ref_idx == 0` (nothing has been
        // modified yet!), and only re-parse for subsequent references so they see
        // earlier DigestValues.
        let ref_count = find_child_elements(&doc, signed_info, ns::DSIG, ns::node::REFERENCE).len();

        // Handle ref_idx == 0 using the already-parsed `doc` before dropping it.
        let mut first_ref_replacement: Option<(Option<ElementReplacement>, bool, String)> = None;
        if ref_count > 0 {
            let cur_refs = find_child_elements(&doc, signed_info, ns::DSIG, ns::node::REFERENCE);
            let reference = cur_refs[0];
            let uri = doc
                .element(reference)
                .and_then(|e| e.get_attribute(ns::attr::URI))
                .unwrap_or("");
            if !uri.starts_with("cid:") {
                let digest_method =
                    find_child_element(&doc, reference, ns::DSIG, ns::node::DIGEST_METHOD)
                        .ok_or_else(|| Error::MissingElement("DigestMethod".into()))?;
                let digest_uri = doc
                    .element(digest_method)
                    .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
                    .ok_or_else(|| Error::MissingAttribute("Algorithm on DigestMethod".into()))?;
                let transforms_node =
                    find_child_element(&doc, reference, ns::DSIG, ns::node::TRANSFORMS);

                let fast_digest = reference_node_set_for_fast(&doc, &initial_id_map, uri)?
                    .and_then(|(node_set, resolved_node)| {
                        try_fast_reference_digest(
                            &doc,
                            sig_node,
                            node_set,
                            resolved_node,
                            transforms_node,
                            digest_uri,
                        )
                        .transpose()
                    })
                    .transpose()?;

                let computed = if let Some(computed) = fast_digest {
                    computed
                } else {
                    let mut data = if uri.is_empty() {
                        let ns = NodeSet::all_without_comments(&doc);
                        bergshamra_transforms::TransformData::xml_borrowed(&result_xml, Some(ns))
                    } else if let Some(fragment) =
                        bergshamra_xml::xpath::parse_same_document_ref(uri)
                    {
                        if fragment == "xpointer(/)" {
                            bergshamra_transforms::TransformData::xml_borrowed(&result_xml, None)
                        } else {
                            let is_xpointer =
                                bergshamra_xml::xpath::parse_xpointer_id(fragment).is_some();
                            let frag_id = bergshamra_xml::xpath::parse_xpointer_id(fragment)
                                .unwrap_or(fragment);
                            let resolved_id =
                                bergshamra_xml::xpath::resolve_id(&doc, &initial_id_map, frag_id)?;
                            let ns = if is_xpointer {
                                NodeSet::tree_with_comments(resolved_id, &doc)
                            } else {
                                NodeSet::tree_without_comments(resolved_id, &doc)
                            };
                            bergshamra_transforms::TransformData::xml_borrowed(
                                &result_xml,
                                Some(ns),
                            )
                        }
                    } else {
                        let mut resolved = None;
                        for (map_url, file_path) in &ctx.url_maps {
                            if url_map_matches(uri, map_url) {
                                let bytes = std::fs::read(file_path).map_err(|e| {
                                    Error::Other(format!("url-map {file_path}: {e}"))
                                })?;
                                resolved =
                                    Some(bergshamra_transforms::TransformData::Binary(bytes));
                                break;
                            }
                        }
                        if resolved.is_none() {
                            if let Some(bytes) =
                                read_signing_relative_reference_uri(uri, ctx.base_dir.as_deref())?
                            {
                                resolved =
                                    Some(bergshamra_transforms::TransformData::Binary(bytes));
                            }
                        }
                        resolved
                            .ok_or_else(|| Error::InvalidUri(format!("unsupported URI: {uri}")))?
                    };

                    if let Some(transforms_id) = transforms_node {
                        for t_node in doc.children(transforms_id) {
                            let is_transform = doc
                                .element(t_node)
                                .is_some_and(|e| &*e.name.local_name == ns::node::TRANSFORM);
                            if !is_transform {
                                continue;
                            }
                            let t_uri = doc
                                .element(t_node)
                                .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
                                .unwrap_or("");
                            data = crate::verify::apply_transform(
                                t_uri, data, t_node, sig_node, &doc,
                            )?;
                        }
                    }

                    let bytes = data.to_binary()?;
                    let computed = digest::digest(digest_uri, &bytes)?;
                    drop(bytes);
                    computed
                };

                use base64::Engine;
                let digest_b64 = base64::engine::general_purpose::STANDARD.encode(&computed);
                let mut needs_digest_fallback = false;
                let digest_replacement = if let Some(digest_value_id) =
                    find_child_element(&doc, reference, ns::DSIG, ns::node::DIGEST_VALUE)
                {
                    let digest_value_text = doc.text_content_deep(digest_value_id);
                    if digest_value_text.trim().is_empty() {
                        empty_element_replacement(&result_xml, &doc, digest_value_id, "DigestValue")
                    } else {
                        None
                    }
                } else {
                    needs_digest_fallback = true;
                    None
                };
                first_ref_replacement =
                    Some((digest_replacement, needs_digest_fallback, digest_b64));
            }
        }
        drop(doc);
        // DigestValue and SignatureValue inserts are small. Reserving after the
        // initial parse keeps later in-place replacements from reallocating while a
        // document tree is live.
        result_xml.reserve(4096);

        if let Some((digest_replacement, needs_digest_fallback, digest_b64)) = first_ref_replacement
        {
            if let Some(replacement) = digest_replacement {
                replace_element_in_place(&mut result_xml, replacement, &digest_b64);
            } else if needs_digest_fallback {
                replace_first_empty_element_in_place(&mut result_xml, "DigestValue", &digest_b64);
            }
        }

        break (c14n_mode, inclusive_prefixes, sig_method_uri, ref_count);
    };

    for ref_idx in 1..ref_count {
        // Re-parse current state so same-document refs see filled DigestValues
        let cur_doc = uppsala::parse(&result_xml).map_err(|e| Error::XmlParse(e.to_string()))?;
        let cur_id_map = build_id_map(&cur_doc, &id_attrs)?;
        let cur_sig =
            signature_target(&cur_doc).ok_or_else(|| Error::MissingElement("Signature".into()))?;
        let cur_signed_info =
            find_child_element(&cur_doc, cur_sig, ns::DSIG, ns::node::SIGNED_INFO)
                .ok_or_else(|| Error::MissingElement("SignedInfo".into()))?;
        let cur_refs =
            find_child_elements(&cur_doc, cur_signed_info, ns::DSIG, ns::node::REFERENCE);
        let reference = cur_refs[ref_idx];

        let uri = cur_doc
            .element(reference)
            .and_then(|e| e.get_attribute(ns::attr::URI))
            .unwrap_or("");

        // Skip cid: URIs — these reference MIME attachments outside the XML document
        // (common in WS-Security). Digests are pre-computed by the caller.
        // See docs/adr/0002-cid-uri-scheme-skip.md
        if uri.starts_with("cid:") {
            continue;
        }

        let digest_method =
            find_child_element(&cur_doc, reference, ns::DSIG, ns::node::DIGEST_METHOD)
                .ok_or_else(|| Error::MissingElement("DigestMethod".into()))?;
        let digest_uri = cur_doc
            .element(digest_method)
            .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
            .ok_or_else(|| Error::MissingAttribute("Algorithm on DigestMethod".into()))?;

        let transforms_node =
            find_child_element(&cur_doc, reference, ns::DSIG, ns::node::TRANSFORMS);

        // The common enveloped-signature + C14N case can be digested directly
        // from the parsed document. Any transform chain outside that narrow
        // shape returns `None` and is handled by the generic pipeline below.
        let fast_digest = reference_node_set_for_fast(&cur_doc, &cur_id_map, uri)?
            .and_then(|(node_set, resolved_node)| {
                try_fast_reference_digest(
                    &cur_doc,
                    cur_sig,
                    node_set,
                    resolved_node,
                    transforms_node,
                    digest_uri,
                )
                .transpose()
            })
            .transpose()?;

        let computed = if let Some(computed) = fast_digest {
            computed
        } else {
            // Resolve reference and apply the generic transform pipeline.
            let mut data = if uri.is_empty() {
                // Per W3C spec: URI="" selects whole document without comments
                let ns = NodeSet::all_without_comments(&cur_doc);
                bergshamra_transforms::TransformData::xml_borrowed(&result_xml, Some(ns))
            } else if let Some(fragment) = bergshamra_xml::xpath::parse_same_document_ref(uri) {
                if fragment == "xpointer(/)" {
                    bergshamra_transforms::TransformData::xml_borrowed(&result_xml, None)
                } else {
                    let is_xpointer = bergshamra_xml::xpath::parse_xpointer_id(fragment).is_some();
                    let frag_id =
                        bergshamra_xml::xpath::parse_xpointer_id(fragment).unwrap_or(fragment);
                    let resolved_id =
                        bergshamra_xml::xpath::resolve_id(&cur_doc, &cur_id_map, frag_id)?;
                    let ns = if is_xpointer {
                        NodeSet::tree_with_comments(resolved_id, &cur_doc)
                    } else {
                        NodeSet::tree_without_comments(resolved_id, &cur_doc)
                    };
                    bergshamra_transforms::TransformData::xml_borrowed(&result_xml, Some(ns))
                }
            } else {
                // Try url-map for external URIs. Mappings are exact except for
                // a same-resource `#fragment` suffix.
                let mut resolved = None;
                for (map_url, file_path) in &ctx.url_maps {
                    if url_map_matches(uri, map_url) {
                        let bytes = std::fs::read(file_path)
                            .map_err(|e| Error::Other(format!("url-map {file_path}: {e}")))?;
                        resolved = Some(bergshamra_transforms::TransformData::Binary(bytes));
                        break;
                    }
                }
                // Match verifier behavior for local detached files: URI
                // schemes are not local paths, and any local path candidate
                // must pass the same absolute/traversal checks.
                if resolved.is_none() {
                    if let Some(bytes) =
                        read_signing_relative_reference_uri(uri, ctx.base_dir.as_deref())?
                    {
                        resolved = Some(bergshamra_transforms::TransformData::Binary(bytes));
                    }
                }
                resolved.ok_or_else(|| Error::InvalidUri(format!("unsupported URI: {uri}")))?
            };

            if let Some(transforms_id) = transforms_node {
                for t_node in cur_doc.children(transforms_id) {
                    let is_transform = cur_doc
                        .element(t_node)
                        .is_some_and(|e| &*e.name.local_name == ns::node::TRANSFORM);
                    if !is_transform {
                        continue;
                    }
                    let t_uri = cur_doc
                        .element(t_node)
                        .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
                        .unwrap_or("");
                    data = crate::verify::apply_transform(t_uri, data, t_node, cur_sig, &cur_doc)?;
                }
            }

            let bytes = data.to_binary()?;
            let computed = digest::digest(digest_uri, &bytes)?;
            drop(bytes);
            computed
        };

        use base64::Engine;
        let engine = base64::engine::general_purpose::STANDARD;
        let digest_b64 = engine.encode(&computed);

        // Capture replacement metadata while the parsed document is live, then
        // drop it before mutating `result_xml`. This avoids allocating a second
        // document-sized XML string while the DOM still holds the first one.
        let mut needs_digest_fallback = false;
        let digest_replacement = if let Some(digest_value_id) =
            find_child_element(&cur_doc, reference, ns::DSIG, ns::node::DIGEST_VALUE)
        {
            let digest_value_text = cur_doc.text_content_deep(digest_value_id);
            if digest_value_text.trim().is_empty() {
                empty_element_replacement(&result_xml, &cur_doc, digest_value_id, "DigestValue")
            } else {
                None
            }
        } else {
            needs_digest_fallback = true;
            None
        };
        drop(cur_doc);

        if let Some(replacement) = digest_replacement {
            replace_element_in_place(&mut result_xml, replacement, &digest_b64);
        } else if needs_digest_fallback {
            replace_first_empty_element_in_place(&mut result_xml, "DigestValue", &digest_b64);
        }
    }

    // Now canonicalize SignedInfo and compute signature
    // Re-parse the updated XML
    let updated_doc = uppsala::parse(&result_xml).map_err(|e| Error::XmlParse(e.to_string()))?;
    let updated_sig =
        signature_target(&updated_doc).ok_or_else(|| Error::MissingElement("Signature".into()))?;
    let updated_signed_info =
        find_child_element(&updated_doc, updated_sig, ns::DSIG, ns::node::SIGNED_INFO)
            .ok_or_else(|| Error::MissingElement("SignedInfo".into()))?;

    let signed_info_ns = NodeSet::tree_without_comments(updated_signed_info, &updated_doc);
    let c14n_signed_info = bergshamra_c14n::canonicalize_doc(
        &updated_doc,
        c14n_mode,
        Some(&signed_info_ns),
        &inclusive_prefixes,
    )?;

    // Sign
    let signature = if let Some(ref hsm_signer) = ctx.hsm_signer {
        // HSM signer path — key material stays on the HSM.
        // Algorithm compatibility with `sig_method_uri` was already verified
        // fail-fast before reference digest computation.
        hsm_signer
            .sign(&c14n_signed_info)
            .map_err(crate::map_kryptering_err)?
    } else {
        // Re-find sig_method in the updated doc for PQ context / HMAC length extraction
        let updated_sig_method = find_child_element(
            &updated_doc,
            updated_signed_info,
            ns::DSIG,
            ns::node::SIGNATURE_METHOD,
        )
        .ok_or_else(|| Error::MissingElement("SignatureMethod".into()))?;

        let signing_key = if let Some(ref shared_secret) = ml_kem_hmac_secret {
            kryptering::SoftwareKey::from_symmetric_bytes(
                kryptering::KeyAlgorithm::Hmac,
                shared_secret,
            )
            .map_err(crate::map_kryptering_err)?
        } else {
            // Software key path (existing behaviour)
            let key_ref = ctx.keys_manager.first_key()?;
            key_ref
                .to_signing_key()?
                .ok_or_else(|| Error::Key("no signing key".into()))?
        };

        // Extract PQ context string for ML-DSA/SLH-DSA signing
        let pq_context: Option<Vec<u8>> =
            if bergshamra_crypto::sign::is_pq_algorithm(&sig_method_uri) {
                let ctx_node = find_child_element(
                    &updated_doc,
                    updated_sig_method,
                    ns::XMLSEC_PQ,
                    ns::node::MLDSA_CONTEXT_STRING,
                )
                .or_else(|| {
                    find_child_element(
                        &updated_doc,
                        updated_sig_method,
                        ns::XMLSEC_PQ,
                        ns::node::SLHDSA_CONTEXT_STRING,
                    )
                });
                if let Some(cn) = ctx_node {
                    let b64_text = updated_doc.text_content_deep(cn);
                    let b64 = b64_text.trim();
                    if b64.is_empty() {
                        None
                    } else {
                        use base64::Engine as _;
                        let engine = base64::engine::general_purpose::STANDARD;
                        let decoded = engine
                            .decode(b64)
                            .map_err(|e| Error::Base64(format!("PQ context string: {e}")))?;
                        Some(decoded)
                    }
                } else {
                    None
                }
            } else {
                None
            };

        let sig_alg = bergshamra_crypto::sign::from_uri_with_context(&sig_method_uri, pq_context)?;
        let mut sig = sig_alg.sign(&signing_key, &c14n_signed_info)?;

        // Truncate HMAC output if HMACOutputLength is specified
        if bergshamra_crypto::sign::is_hmac_algorithm(&sig_method_uri) {
            if let Some(hmac_len_id) = find_child_element(
                &updated_doc,
                updated_sig_method,
                ns::DSIG,
                ns::node::HMAC_OUTPUT_LENGTH,
            ) {
                let len_text_owned = updated_doc.text_content_deep(hmac_len_id);
                let len_text = len_text_owned.trim();
                if let Ok(bits) = len_text.parse::<usize>() {
                    if bits.is_multiple_of(8) {
                        let bytes = bits / 8;
                        if bytes < sig.len() {
                            sig.truncate(bytes);
                        }
                    }
                }
            }
        }

        sig
    };

    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let sig_b64 = engine.encode(&signature);
    drop(c14n_signed_info);

    // Replace empty SignatureValue
    let mut needs_signature_fallback = false;
    let signature_replacement = if let Some(sig_value_id) = find_child_element(
        &updated_doc,
        updated_sig,
        ns::DSIG,
        ns::node::SIGNATURE_VALUE,
    ) {
        let sig_value_text = updated_doc.text_content_deep(sig_value_id);
        if sig_value_text.trim().is_empty() {
            empty_element_replacement(&result_xml, &updated_doc, sig_value_id, "SignatureValue")
        } else {
            None
        }
    } else {
        needs_signature_fallback = true;
        None
    };
    drop(updated_doc);

    let used_ml_kem_hmac = ml_kem_hmac_secret.is_some();
    if let Some(replacement) = signature_replacement {
        replace_element_in_place(&mut result_xml, replacement, &sig_b64);
    } else if needs_signature_fallback {
        replace_first_empty_element_in_place(&mut result_xml, "SignatureValue", &sig_b64);
    }

    // Populate KeyInfo elements from the software key (skipped for HSM signers
    // because the key material lives on the HSM and is not available here, and
    // skipped for ML-KEM-encapsulated HMAC signatures because the ephemeral
    // shared secret was already populated into <EncryptedKey>).
    if ctx.hsm_signer.is_none() && !used_ml_kem_hmac {
        let key = ctx.keys_manager.first_key()?;

        let scope: KeyInfoScope<'_> = if scope_key_info_to_target {
            Some(&signature_target)
        } else {
            None
        };

        // Populate empty X509Data with certificate(s) from the signing key
        if !key.x509_chain.is_empty() {
            result_xml = populate_x509_data(&result_xml, &key.x509_chain, scope)?;
        }

        // Populate empty KeyValue with the public key
        result_xml = populate_key_value(&result_xml, &key.data, scope)?;

        // Populate empty DEREncodedKeyValue with SPKI DER
        result_xml = populate_der_encoded_key_value(&result_xml, &key.data, scope)?;

        // Encrypt session key into EncryptedKey elements with empty CipherValue
        result_xml = encrypt_session_key_in_template(&result_xml, key, &ctx.keys_manager, scope)?;
    }

    Ok(result_xml)
}

/// Options for building a standard enveloped XML-DSig template directly inside
/// an already parsed document.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EnvelopedSignatureOptions<'a> {
    /// Raw ID value to reference. `None` signs the whole document with URI="".
    pub reference_id: Option<&'a str>,
    /// SignatureMethod algorithm URI.
    pub signature_method: &'a str,
    /// DigestMethod algorithm URI.
    pub digest_method: &'a str,
    /// CanonicalizationMethod algorithm URI.
    pub c14n_method: &'a str,
    /// Optional pre-built `<ds:KeyInfo>` fragment.
    ///
    /// Empty `<ds:X509Data/>`, `<ds:KeyValue/>`, `<dsig11:DEREncodedKeyValue/>`
    /// and `EncryptedKey` placeholders in it are filled from the signing key,
    /// identically on the streaming path and the DOM fallback.
    ///
    /// Because the enveloped builders always emit
    /// `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`, any
    /// prefix used in `key_info_xml` must be `ds`, declared on the document
    /// element (`root_ns_decls`), or declared locally inside `key_info_xml`.
    /// Callers extracting `<KeyInfo>` from an existing template whose
    /// `<Signature>` carries a non-`ds` prefix or signature-local `xmlns`
    /// declarations (for example `<sig:Signature xmlns:sig="...">`) should
    /// preserve those bindings on `key_info_xml` or fall back to DOM signing
    /// ([`sign`] / [`sign_owned`] / [`sign_document`]).
    pub key_info_xml: Option<&'a str>,
}

impl Default for EnvelopedSignatureOptions<'_> {
    fn default() -> Self {
        Self {
            reference_id: None,
            signature_method: algorithm::RSA_SHA256,
            digest_method: algorithm::SHA256,
            c14n_method: algorithm::EXC_C14N,
            key_info_xml: None,
        }
    }
}

impl<'a> EnvelopedSignatureOptions<'a> {
    /// Build enveloped-signature options with explicit algorithms and optional
    /// KeyInfo XML.
    pub fn new(
        reference_id: Option<&'a str>,
        signature_method: &'a str,
        digest_method: &'a str,
        c14n_method: &'a str,
        key_info_xml: Option<&'a str>,
    ) -> Self {
        Self {
            reference_id,
            signature_method,
            digest_method,
            c14n_method,
            key_info_xml,
        }
    }
}

/// Build a signed `<ds:Signature>` XML fragment directly from a precomputed
/// reference digest without parsing or touching the payload document.
///
/// `root_ns_decls` carries the document element's own namespace declarations
/// `(prefix, uri)`, and `root_xml_attrs` carries the document element's own
/// `xml:*` attributes `(local_name, value)` (for example `("lang", "en")`) so
/// inclusive C14N of `<ds:SignedInfo>` sees the exact same ancestor namespace
/// and `xml:*` attribute context as inside the full document.
///
/// Callers providing custom KeyInfo must also check its IDs against payload IDs
/// other than the supplied reference ID and the root XML attributes, and ensure
/// `key_info_xml` does not depend on namespace declarations that existed only
/// on a caller's original `<Signature>` element (since this builder always
/// generates `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`).
pub fn build_enveloped_signature_from_digest(
    ctx: &DsigContext,
    digest_bytes: &[u8],
    root_ns_decls: &[(String, String)],
    root_xml_attrs: &[(String, String)],
    options: EnvelopedSignatureOptions<'_>,
) -> Result<String, Error> {
    let sig_method = validate_signature_method(options.signature_method)?;
    if let Some(ref hsm_signer) = ctx.hsm_signer {
        ensure_hsm_signer_matches(hsm_signer.as_ref(), sig_method)?;
    }
    let dig_method = validate_digest_method(options.digest_method)?;
    let c14n = validate_c14n_method(options.c14n_method)?;
    let c14n_mode = C14nMode::from_uri(c14n)
        .ok_or_else(|| Error::UnsupportedAlgorithm(format!("C14N: {c14n}")))?;
    let ref_uri = match options.reference_id {
        Some("") => {
            return Err(Error::InvalidUri(
                "reference_id must be a non-empty ID value; pass None to sign the whole document"
                    .into(),
            ));
        }
        Some(id) if id.starts_with('#') => {
            return Err(Error::InvalidUri(
                "reference_id must be a raw ID value without a leading '#'".into(),
            ));
        }
        Some(id) => format!("#{}", escape_xml_attr(id)),
        None => String::new(),
    };
    let key_info = options
        .key_info_xml
        .unwrap_or("<ds:KeyInfo><ds:X509Data/></ds:KeyInfo>");

    use base64::Engine;
    let digest_b64 = base64::engine::general_purpose::STANDARD.encode(digest_bytes);

    // Build the `<ds:Signature>` template with DigestValue already populated,
    // wrapped with only the root namespace declarations referenced by the
    // template so wide root start tags are never sent through uppsala's
    // duplicate-attribute check (ADR-0015). Remaining root namespace
    // declarations and `xml:*` attributes are attached programmatically to
    // `<_bwrap>` in O(N) time so SignedInfo C14N sees the exact same ancestor
    // environment as inside the full document.
    let mut sig_xml = String::with_capacity(key_info.len() + 1024);
    sig_xml.push_str(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
<ds:SignedInfo>\
<ds:CanonicalizationMethod Algorithm=\"",
    );
    sig_xml.push_str(c14n);
    sig_xml.push_str(
        "\"/>\
<ds:SignatureMethod Algorithm=\"",
    );
    sig_xml.push_str(sig_method);
    sig_xml.push_str(
        "\"/>\
<ds:Reference URI=\"",
    );
    sig_xml.push_str(&ref_uri);
    sig_xml.push_str(
        "\">\
<ds:Transforms>\
<ds:Transform Algorithm=\"",
    );
    sig_xml.push_str(algorithm::ENVELOPED_SIGNATURE);
    sig_xml.push_str(
        "\"/>\
<ds:Transform Algorithm=\"",
    );
    sig_xml.push_str(c14n);
    sig_xml.push_str(
        "\"/>\
</ds:Transforms>\
<ds:DigestMethod Algorithm=\"",
    );
    sig_xml.push_str(dig_method);
    sig_xml.push_str(
        "\"/>\
<ds:DigestValue>",
    );
    sig_xml.push_str(&digest_b64);
    sig_xml.push_str(
        "</ds:DigestValue>\
</ds:Reference>\
</ds:SignedInfo>\
<ds:SignatureValue></ds:SignatureValue>",
    );
    sig_xml.push_str(key_info);
    sig_xml.push_str("</ds:Signature>");

    let validated_xml_attrs = crate::wrapper::validate_root_xml_attrs(root_xml_attrs)
        .map_err(crate::wrapper::WrapperError::into_error)?;
    let prepared = crate::wrapper::prepare_wrapped_signature(&sig_xml, root_ns_decls).map_err(
        |e| match e {
            crate::wrapper::WrapperError::InvalidRootNs(msg) => Error::XmlStructure(msg),
            other => other.into_error(),
        },
    )?;
    let mut sig_doc = crate::wrapper::parse_prepared_wrapper(&prepared.wrapped_xml, &[], &[])
        .map_err(|e| {
            Error::XmlParse(format!("generated signature template: {}", e.into_error()))
        })?;
    let inline_ns_count = sig_doc
        .document_element()
        .and_then(|root| sig_doc.element(root))
        .map_or(0, |el| el.namespace_declarations.len());
    crate::wrapper::attach_wrapper_context(
        &mut sig_doc,
        &prepared.extra_ns_decls,
        &validated_xml_attrs,
    )
    .map_err(crate::wrapper::WrapperError::into_error)?;
    let mut id_attrs: Vec<&str> = vec!["Id", "ID", "id", "AssertionID"];
    id_attrs.extend(ctx.id_attrs.iter().map(String::as_str));
    let ids = build_id_map(&sig_doc, &id_attrs)?;
    let wrap_root = sig_doc
        .document_element()
        .ok_or_else(|| Error::MissingElement("wrapper root".into()))?;
    if let Some(id) = options.reference_id {
        if ids.get(id).is_some_and(|&owner| owner != wrap_root) {
            return Err(Error::XmlStructure(format!("duplicate ID: {id}")));
        }
    }
    let sig_node = find_child_element(&sig_doc, wrap_root, ns::DSIG, ns::node::SIGNATURE)
        .ok_or_else(|| Error::MissingElement("Signature".into()))?;
    let signed_info = find_child_element(&sig_doc, sig_node, ns::DSIG, ns::node::SIGNED_INFO)
        .ok_or_else(|| Error::MissingElement("SignedInfo".into()))?;
    let ml_kem_hmac_secret =
        populate_ml_kem_encrypted_key_document(ctx, &mut sig_doc, sig_node, sig_method)?;

    let signed_info_ns = NodeSet::tree_without_comments(signed_info, &sig_doc);
    let c14n_signed_info = bergshamra_c14n::canonicalize_doc(
        &sig_doc,
        c14n_mode,
        Some(&signed_info_ns),
        &[] as &[&str],
    )?;

    let signature = if let Some(ref hsm_signer) = ctx.hsm_signer {
        // Algorithm compatibility with `sig_method` was already verified
        // fail-fast at the start of this function.
        hsm_signer
            .sign(&c14n_signed_info)
            .map_err(crate::map_kryptering_err)?
    } else {
        let signing_key = if let Some(ref shared_secret) = ml_kem_hmac_secret {
            kryptering::SoftwareKey::from_symmetric_bytes(
                kryptering::KeyAlgorithm::Hmac,
                shared_secret,
            )
            .map_err(crate::map_kryptering_err)?
        } else {
            let key_ref = ctx.keys_manager.first_key()?;
            key_ref
                .to_signing_key()?
                .ok_or_else(|| Error::Key("no signing key".into()))?
        };
        let sig_alg = bergshamra_crypto::sign::from_uri_with_context(sig_method, None)?;
        sig_alg.sign(&signing_key, &c14n_signed_info)?
    };

    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&signature);
    let sig_value_id = find_child_element(&sig_doc, sig_node, ns::DSIG, ns::node::SIGNATURE_VALUE)
        .ok_or_else(|| Error::MissingElement("SignatureValue".into()))?;
    replace_element_text(&mut sig_doc, sig_value_id, sig_b64);

    let compact = uppsala::XmlWriteOptions::compact();
    if ctx.hsm_signer.is_none() && ml_kem_hmac_secret.is_none() {
        let key = ctx.keys_manager.first_key()?;
        if !key.x509_chain.is_empty() {
            populate_x509_data_document(&mut sig_doc, sig_node, &key.x509_chain);
        }

        // Fill the same KeyInfo placeholders as the DOM template signer
        // (`sign_owned_with_target`), so the output of `sign_enveloped_xml`
        // does not depend on whether the payload took the streaming path or
        // the DOM fallback. Only the wrapper holding the Signature is
        // re-parsed, and only when such a placeholder is present.
        //
        // `populate_x509_data_document` above only fills a childless
        // `<X509Data/>`. An X509Data holding child templates
        // (`<X509Certificate/>`, `<X509SubjectName/>`, `<X509IssuerSerial/>`,
        // `<X509SKI/>`) is filled by the string helper the DOM signer uses.
        let has_chain = !key.x509_chain.is_empty();
        let has_key_placeholder = sig_doc.descendants(sig_node).into_iter().any(|id| {
            sig_doc.element(id).is_some_and(|elem| {
                let ns_uri = elem.name.namespace_uri.as_deref().unwrap_or("");
                let local = &*elem.name.local_name;
                (local == ns::node::KEY_VALUE && ns_uri == ns::DSIG)
                    || (local == ns::node::DER_ENCODED_KEY_VALUE && ns_uri == ns::DSIG11)
                    || (local == "EncryptedKey" && (ns_uri == ns::ENC || ns_uri.is_empty()))
                    || (has_chain
                        && local == ns::node::X509_DATA
                        && ns_uri == ns::DSIG
                        && sig_doc
                            .children(id)
                            .iter()
                            .any(|&child| sig_doc.element(child).is_some()))
            })
        });
        if has_key_placeholder {
            // Strip unreferenced root namespaces and root xml:* attributes from
            // `<_bwrap>` before serializing/reparsing for KeyInfo placeholder
            // expansion (SignedInfo is already signed), so a wide root never
            // gets reparsed here either.
            if let Some(el) = sig_doc.element_mut(wrap_root) {
                el.namespace_declarations.truncate(inline_ns_count);
                el.attributes.clear();
            }
            // The wrapper holds nothing but the generated Signature, so the
            // helpers need no narrower scope here.
            let mut wrapper_xml = sig_doc.node_to_xml_with_options(wrap_root, &compact);
            if has_chain {
                wrapper_xml = populate_x509_data(&wrapper_xml, &key.x509_chain, None)?;
            }
            wrapper_xml = populate_key_value(&wrapper_xml, &key.data, None)?;
            wrapper_xml = populate_der_encoded_key_value(&wrapper_xml, &key.data, None)?;
            wrapper_xml =
                encrypt_session_key_in_template(&wrapper_xml, key, &ctx.keys_manager, None)?;
            let filled = uppsala::parse(&wrapper_xml)
                .map_err(|e| Error::XmlParse(format!("populated signature template: {e}")))?;
            let filled_root = filled
                .document_element()
                .ok_or_else(|| Error::MissingElement("wrapper root".into()))?;
            let filled_sig =
                find_child_element(&filled, filled_root, ns::DSIG, ns::node::SIGNATURE)
                    .ok_or_else(|| Error::MissingElement("Signature".into()))?;
            return Ok(filled.node_to_xml_with_options(filled_sig, &compact));
        }
    }

    Ok(sig_doc.node_to_xml_with_options(sig_node, &compact))
}

/// Build an enveloped `<ds:Signature>` as the document element's first child
/// and sign raw XML text with streaming canonicalization whenever possible.
///
/// For standard Exclusive or Inclusive 1.0 C14N targeting the whole document or
/// the document element's ID, this streams `xml` directly through C14N into a
/// pipelined hardware-accelerated digest (without constructing a full DOM),
/// builds and signs only the small `<ds:Signature>` fragment, and splices it
/// into the output string with a single allocation. Non-standard shapes (such
/// as C14N 1.1, non-root `reference_id`, or `<!DOCTYPE`) fall back cleanly to
/// the DOM template signer, which targets the inserted child even when the
/// document element is itself a DSig Signature.
pub fn sign_enveloped_xml(
    ctx: &DsigContext,
    xml: &str,
    options: EnvelopedSignatureOptions<'_>,
) -> Result<String, Error> {
    let sig_method = validate_signature_method(options.signature_method)?;
    if let Some(ref hsm_signer) = ctx.hsm_signer {
        // Reject algorithm mismatch before streaming C14N and hashing the payload.
        ensure_hsm_signer_matches(hsm_signer.as_ref(), sig_method)?;
    }
    let dig_method = validate_digest_method(options.digest_method)?;
    let c14n = validate_c14n_method(options.c14n_method)?;
    let c14n_mode = C14nMode::from_uri(c14n)
        .ok_or_else(|| Error::UnsupportedAlgorithm(format!("C14N: {c14n}")))?;
    match options.reference_id {
        Some("") => {
            return Err(Error::InvalidUri(
                "reference_id must be a non-empty ID value; pass None to sign the whole document"
                    .into(),
            ));
        }
        Some(id) if id.starts_with('#') => {
            return Err(Error::InvalidUri(
                "reference_id must be a raw ID value without a leading '#'".into(),
            ));
        }
        _ => {}
    }

    if matches!(
        c14n_mode,
        C14nMode::Exclusive
            | C14nMode::ExclusiveWithComments
            | C14nMode::Inclusive
            | C14nMode::InclusiveWithComments
    ) {
        let mut id_attrs: Vec<&str> = vec!["Id", "ID", "id", "AssertionID"];
        id_attrs.extend(ctx.id_attrs.iter().map(String::as_str));

        // If custom KeyInfo XML is supplied, extract its IDs so the streaming
        // duplicate-ID detector checks them against the payload. If KeyInfo
        // cannot be parsed standalone (e.g. inherits prefixes from the payload
        // root or is malformed) or already contains duplicate IDs, fall back
        // to DOM signing so the full spliced document is parsed and checked.
        let mut key_info_ids: Vec<String> = Vec::new();
        let mut can_stream = true;
        if let Some(ki_xml) = options.key_info_xml {
            let mut ki_wrapped = String::with_capacity(ki_xml.len() + 72);
            ki_wrapped.push_str("<_bwrap xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">");
            ki_wrapped.push_str(ki_xml);
            ki_wrapped.push_str("</_bwrap>");
            match uppsala::parse(&ki_wrapped)
                .ok()
                .and_then(|ki_doc| build_id_map(&ki_doc, &id_attrs).ok())
            {
                Some(ki_map) => {
                    key_info_ids.extend(ki_map.into_keys());
                }
                None => {
                    can_stream = false;
                }
            }
        }

        if can_stream {
            let initial_ids: Vec<&str> = key_info_ids.iter().map(String::as_str).collect();
            let stream_opts = bergshamra_c14n::stream::StreamOptions {
                mode: c14n_mode,
                inclusive_prefixes: &[],
                // Both URI="" and bare URI="#id" strip comments before C14N.
                emit_comments: false,
                include_top_level_misc: options.reference_id.is_none(),
                skip_range: None,
                id_attrs: &id_attrs,
                initial_ids: &initial_ids,
                expected_root_id: options.reference_id,
            };

            let (digest_bytes, stream_res) = crate::digest_sink::compute_digest_streaming(
                dig_method,
                xml.len(),
                |sink| bergshamra_c14n::stream::try_stream_canonicalize(xml, &stream_opts, sink),
                |sink| bergshamra_c14n::stream::try_stream_canonicalize(xml, &stream_opts, sink),
            )?;

            if let Some(info) = stream_res {
                if let Some(dup) = info.duplicate_id {
                    return Err(Error::XmlStructure(format!("duplicate ID: {dup}")));
                }
                if info.root_is_self_closing {
                    return Err(Error::XmlStructure(
                        "cannot envelope-sign a self-closing root element".into(),
                    ));
                }
                let root_id_ok = options.reference_id.is_none() || info.root_id_matched;
                if root_id_ok {
                    let sig_xml = build_enveloped_signature_from_digest(
                        ctx,
                        &digest_bytes,
                        &info.root_ns_decls,
                        &info.root_xml_attrs,
                        options,
                    )?;
                    let mut out = String::with_capacity(xml.len() + sig_xml.len());
                    out.push_str(&xml[..info.root_start_tag_end]);
                    out.push_str(&sig_xml);
                    out.push_str(&xml[info.root_start_tag_end..]);
                    return Ok(out);
                }
            }
        }
    }

    // Parse the template in its payload context so inherited namespaces resolve.
    let ref_uri = match options.reference_id {
        Some(id) => format!("#{}", escape_xml_attr(id)),
        None => String::new(),
    };
    let key_info = options
        .key_info_xml
        .unwrap_or("<ds:KeyInfo><ds:X509Data/></ds:KeyInfo>");
    let signature = format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
<ds:SignedInfo>\
<ds:CanonicalizationMethod Algorithm=\"{c14n}\"/>\
<ds:SignatureMethod Algorithm=\"{sig_method}\"/>\
<ds:Reference URI=\"{ref_uri}\">\
<ds:Transforms>\
<ds:Transform Algorithm=\"{enveloped}\"/>\
<ds:Transform Algorithm=\"{c14n}\"/>\
</ds:Transforms>\
<ds:DigestMethod Algorithm=\"{dig_method}\"/>\
<ds:DigestValue></ds:DigestValue>\
</ds:Reference>\
</ds:SignedInfo>\
<ds:SignatureValue></ds:SignatureValue>\
{key_info}\
</ds:Signature>",
        enveloped = algorithm::ENVELOPED_SIGNATURE,
    );
    let offset = root_start_tag_end_pull(xml)?;
    let mut template = String::with_capacity(xml.len() + signature.len());
    template.push_str(&xml[..offset]);
    template.push_str(&signature);
    template.push_str(&xml[offset..]);
    // The inserted template is the first child even when the root is itself a
    // Signature. KeyInfo population is scoped to it so placeholders that are
    // part of the (already digested) payload stay untouched.
    sign_owned_with_target(
        ctx,
        template,
        |doc| doc.first_child(doc.document_element()?),
        true,
    )
}

fn root_start_tag_end_pull(xml: &str) -> Result<usize, Error> {
    let mut parser = uppsala::PullParser::new(xml);
    while let Some(event) = parser
        .next_event()
        .map_err(|e| Error::XmlParse(e.to_string()))?
    {
        if let uppsala::PullEvent::StartElement {
            byte_start,
            byte_end,
            ..
        } = event
        {
            let next = parser
                .next_event()
                .map_err(|e| Error::XmlParse(e.to_string()))?;
            if matches!(
                next,
                Some(uppsala::PullEvent::EndElement {
                    byte_start: end_start,
                    ..
                }) if end_start == byte_start
            ) {
                return Err(Error::XmlStructure(
                    "cannot envelope-sign a self-closing root element".into(),
                ));
            }
            return Ok(byte_end);
        }
    }
    Err(Error::XmlStructure(
        "document has no root element to sign".into(),
    ))
}

/// Build a standard enveloped `<ds:Signature>` as the document element's first
/// child, then sign it in place.
///
/// This is the document-native companion to bindings that already hold an
/// `uppsala::Document`: it avoids serializing the caller's tree and reparsing it
/// just to add and fill the signature template.
pub fn sign_enveloped_document(
    ctx: &DsigContext,
    doc: &mut Document<'_>,
    options: EnvelopedSignatureOptions<'_>,
) -> Result<(), Error> {
    sign_enveloped_document_with_node(ctx, doc, options).map(|_| ())
}

/// Like [`sign_enveloped_document`], additionally returning the [`NodeId`] of
/// the `<ds:Signature>` element that was inserted and signed.
///
/// Bindings that mirror the document in another DOM use the node to serialize
/// just the signature fragment instead of the whole signed document.
pub fn sign_enveloped_document_with_node(
    ctx: &DsigContext,
    doc: &mut Document<'_>,
    options: EnvelopedSignatureOptions<'_>,
) -> Result<NodeId, Error> {
    let sig_method = validate_signature_method(options.signature_method)?;
    if let Some(ref hsm_signer) = ctx.hsm_signer {
        // Reject algorithm mismatch before mutating `doc` with a Signature node.
        ensure_hsm_signer_matches(hsm_signer.as_ref(), sig_method)?;
    }
    let dig_method = validate_digest_method(options.digest_method)?;
    let c14n = validate_c14n_method(options.c14n_method)?;
    let ref_uri = match options.reference_id {
        Some("") => {
            return Err(Error::InvalidUri(
                "reference_id must be a non-empty ID value; pass None to sign the whole document"
                    .into(),
            ));
        }
        Some(id) if id.starts_with('#') => {
            return Err(Error::InvalidUri(
                "reference_id must be a raw ID value without a leading '#'".into(),
            ));
        }
        Some(id) => format!("#{}", escape_xml_attr(id)),
        None => String::new(),
    };
    let key_info = options
        .key_info_xml
        .unwrap_or("<ds:KeyInfo><ds:X509Data/></ds:KeyInfo>");

    let signature = format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
<ds:SignedInfo>\
<ds:CanonicalizationMethod Algorithm=\"{c14n}\"/>\
<ds:SignatureMethod Algorithm=\"{sig_method}\"/>\
<ds:Reference URI=\"{ref_uri}\">\
<ds:Transforms>\
<ds:Transform Algorithm=\"{enveloped}\"/>\
<ds:Transform Algorithm=\"{c14n}\"/>\
</ds:Transforms>\
<ds:DigestMethod Algorithm=\"{dig_method}\"/>\
<ds:DigestValue></ds:DigestValue>\
</ds:Reference>\
</ds:SignedInfo>\
<ds:SignatureValue></ds:SignatureValue>\
{key_info}\
</ds:Signature>",
        enveloped = algorithm::ENVELOPED_SIGNATURE,
    );

    let root = doc
        .document_element()
        .ok_or_else(|| Error::MissingElement("document element".into()))?;
    let root_ns_decls: Vec<(String, String)> = doc
        .element(root)
        .map(|el| {
            el.namespace_declarations
                .iter()
                .map(|(pfx, uri)| (pfx.to_string(), uri.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let (sig_doc, sig_root) = if root_ns_decls.is_empty() {
        let sig_doc = uppsala::parse(&signature)
            .map_err(|e| Error::XmlParse(format!("generated signature template: {e}")))?;
        let sig_root = sig_doc
            .document_element()
            .ok_or_else(|| Error::MissingElement("Signature".into()))?;
        (sig_doc, sig_root)
    } else {
        let prepared = crate::wrapper::prepare_wrapped_signature(&signature, &root_ns_decls)
            .map_err(|e| match e {
                crate::wrapper::WrapperError::InvalidRootNs(msg) => Error::XmlStructure(msg),
                other => other.into_error(),
            })?;
        let sig_doc = crate::wrapper::parse_prepared_wrapper(&prepared.wrapped_xml, &[], &[])
            .map_err(|e| {
                Error::XmlParse(format!("generated signature template: {}", e.into_error()))
            })?;
        let wrap_root = sig_doc
            .document_element()
            .ok_or_else(|| Error::MissingElement("wrapper root".into()))?;
        let sig_root = find_child_element(&sig_doc, wrap_root, ns::DSIG, ns::node::SIGNATURE)
            .ok_or_else(|| Error::MissingElement("Signature".into()))?;
        (sig_doc, sig_root)
    };
    let imported_sig = doc
        .import_subtree(&sig_doc, sig_root)
        .ok_or_else(|| Error::XmlStructure("cannot import generated Signature template".into()))?;
    if let Some(first_child) = doc.first_child(root) {
        doc.insert_before(root, imported_sig, first_child);
    } else {
        doc.append_child(root, imported_sig);
    }

    // Sign the node we inserted, not whichever `<ds:Signature>` happens to
    // come first in document order: the document element itself could be a
    // Signature, and the returned node must be the one that was populated.
    sign_document_node(ctx, doc, imported_sig)?;
    Ok(imported_sig)
}

/// Sign a parsed XML template document in place.
///
/// The document must contain a `<Signature>` skeleton with empty
/// `<DigestValue>` and `<SignatureValue>` elements; the first `<ds:Signature>`
/// in document order is signed. Use [`sign_document_node`] to target a
/// specific signature. Common same-document C14N transform chains are
/// processed directly against the live DOM. Less common transform chains
/// serialize the current DOM only for that transform pipeline, preserving
/// behavior while still avoiding the caller-visible serialize/parse round
/// trip.
pub fn sign_document(ctx: &DsigContext, doc: &mut Document<'_>) -> Result<(), Error> {
    let sig_node = find_element(doc, ns::DSIG, ns::node::SIGNATURE)
        .ok_or_else(|| Error::MissingElement("Signature".into()))?;
    sign_document_node(ctx, doc, sig_node)
}

/// Sign the `<ds:Signature>` skeleton at `sig_node` in place.
///
/// This is the signing core behind [`sign_document`]; it takes the target
/// node instead of searching for one, so callers that inserted a signature
/// themselves, or that hold a document with several signatures, sign exactly
/// the element they mean to. `sig_node` must be a `<ds:Signature>` element
/// with empty `<DigestValue>` and `<SignatureValue>` children.
pub fn sign_document_node(
    ctx: &DsigContext,
    doc: &mut Document<'_>,
    sig_node: NodeId,
) -> Result<(), Error> {
    let is_signature = doc.element(sig_node).is_some_and(|e| {
        e.name.local_name.as_ref() == ns::node::SIGNATURE
            && e.name.namespace_uri.as_deref() == Some(ns::DSIG)
    });
    if !is_signature {
        return Err(Error::XmlStructure(format!(
            "node {sig_node:?} is not a {{{}}}{} element",
            ns::DSIG,
            ns::node::SIGNATURE
        )));
    }
    // A Signature that was imported or created but never attached is not
    // part of the document: canonicalizing its SignedInfo as a document
    // subset would traverse from the root, find nothing, and happily sign an
    // empty message. Reject it before any digest is computed.
    if element_path(doc, sig_node).is_none() {
        return Err(Error::XmlStructure(format!(
            "node {sig_node:?} is a Signature element that is not attached to the document"
        )));
    }

    let mut id_attrs: Vec<&str> = vec!["Id", "ID", "id", "AssertionID"];
    let extra: Vec<&str> = ctx.id_attrs.iter().map(|s| s.as_str()).collect();
    id_attrs.extend(extra);
    let id_map = build_id_map(doc, &id_attrs)?;

    let signed_info = find_child_element(doc, sig_node, ns::DSIG, ns::node::SIGNED_INFO)
        .ok_or_else(|| Error::MissingElement("SignedInfo".into()))?;

    let c14n_method = find_child_element(
        doc,
        signed_info,
        ns::DSIG,
        ns::node::CANONICALIZATION_METHOD,
    )
    .ok_or_else(|| Error::MissingElement("CanonicalizationMethod".into()))?;
    let c14n_uri = doc
        .element(c14n_method)
        .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
        .ok_or_else(|| Error::MissingAttribute("Algorithm on CanonicalizationMethod".into()))?
        .to_owned();
    let c14n_mode = C14nMode::from_uri(&c14n_uri)
        .ok_or_else(|| Error::UnsupportedAlgorithm(format!("C14N: {c14n_uri}")))?;
    let inclusive_prefixes = read_inclusive_prefixes(doc, c14n_method);

    let sig_method = find_child_element(doc, signed_info, ns::DSIG, ns::node::SIGNATURE_METHOD)
        .ok_or_else(|| Error::MissingElement("SignatureMethod".into()))?;
    let sig_method_uri = doc
        .element(sig_method)
        .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
        .ok_or_else(|| Error::MissingAttribute("Algorithm on SignatureMethod".into()))?
        .to_owned();

    // Fail fast before reference digest computation and C14N if an injected
    // HSM signer does not match the template's <SignatureMethod>.
    if let Some(ref hsm_signer) = ctx.hsm_signer {
        ensure_hsm_signer_matches(hsm_signer.as_ref(), &sig_method_uri)?;
    }

    // Populate ML-KEM <EncryptedKey><CipherValue> before computing Reference
    // digests so templates referencing #EK or its <KeyInfo> ancestor cover the
    // encapsulation ciphertext.
    let ml_kem_hmac_secret =
        populate_ml_kem_encrypted_key_document(ctx, doc, sig_node, &sig_method_uri)?;

    let references = find_child_elements(doc, signed_info, ns::DSIG, ns::node::REFERENCE);
    for reference in references {
        let uri = doc
            .element(reference)
            .and_then(|e| e.get_attribute(ns::attr::URI))
            .unwrap_or("")
            .to_owned();
        if uri.starts_with("cid:") {
            continue;
        }

        let digest_method = find_child_element(doc, reference, ns::DSIG, ns::node::DIGEST_METHOD)
            .ok_or_else(|| Error::MissingElement("DigestMethod".into()))?;
        let digest_uri = doc
            .element(digest_method)
            .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
            .ok_or_else(|| Error::MissingAttribute("Algorithm on DigestMethod".into()))?
            .to_owned();
        let transforms_node = find_child_element(doc, reference, ns::DSIG, ns::node::TRANSFORMS);

        let fast_digest = reference_node_set_for_fast(doc, &id_map, &uri)?
            .and_then(|(node_set, resolved_node)| {
                try_fast_reference_digest(
                    doc,
                    sig_node,
                    node_set,
                    resolved_node,
                    transforms_node,
                    &digest_uri,
                )
                .transpose()
            })
            .transpose()?;

        let computed = if let Some(computed) = fast_digest {
            computed
        } else {
            compute_reference_digest_via_transform_pipeline(
                ctx,
                doc,
                sig_node,
                &id_attrs,
                &uri,
                transforms_node,
                &digest_uri,
            )?
        };

        use base64::Engine;
        let digest_b64 = base64::engine::general_purpose::STANDARD.encode(&computed);
        let digest_value_id = find_child_element(doc, reference, ns::DSIG, ns::node::DIGEST_VALUE)
            .ok_or_else(|| Error::MissingElement("DigestValue".into()))?;
        let digest_value_text = doc.text_content_deep(digest_value_id);
        if digest_value_text.trim().is_empty() {
            replace_element_text(doc, digest_value_id, digest_b64);
        }
    }

    let signed_info_ns = NodeSet::tree_without_comments(signed_info, doc);
    let c14n_signed_info = bergshamra_c14n::canonicalize_doc(
        doc,
        c14n_mode,
        Some(&signed_info_ns),
        &inclusive_prefixes,
    )?;

    let signature = if let Some(ref hsm_signer) = ctx.hsm_signer {
        // Algorithm compatibility with `sig_method_uri` was already verified
        // fail-fast before reference digest computation.
        hsm_signer
            .sign(&c14n_signed_info)
            .map_err(crate::map_kryptering_err)?
    } else {
        let signing_key = if let Some(ref shared_secret) = ml_kem_hmac_secret {
            kryptering::SoftwareKey::from_symmetric_bytes(
                kryptering::KeyAlgorithm::Hmac,
                shared_secret,
            )
            .map_err(crate::map_kryptering_err)?
        } else {
            let key_ref = ctx.keys_manager.first_key()?;
            key_ref
                .to_signing_key()?
                .ok_or_else(|| Error::Key("no signing key".into()))?
        };

        let pq_context: Option<Vec<u8>> =
            if bergshamra_crypto::sign::is_pq_algorithm(&sig_method_uri) {
                let ctx_node = find_child_element(
                    doc,
                    sig_method,
                    ns::XMLSEC_PQ,
                    ns::node::MLDSA_CONTEXT_STRING,
                )
                .or_else(|| {
                    find_child_element(
                        doc,
                        sig_method,
                        ns::XMLSEC_PQ,
                        ns::node::SLHDSA_CONTEXT_STRING,
                    )
                });
                if let Some(cn) = ctx_node {
                    let b64_text = doc.text_content_deep(cn);
                    let b64 = b64_text.trim();
                    if b64.is_empty() {
                        None
                    } else {
                        use base64::Engine as _;
                        let decoded = base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .map_err(|e| Error::Base64(format!("PQ context string: {e}")))?;
                        Some(decoded)
                    }
                } else {
                    None
                }
            } else {
                None
            };

        let sig_alg = bergshamra_crypto::sign::from_uri_with_context(&sig_method_uri, pq_context)?;
        let mut sig = sig_alg.sign(&signing_key, &c14n_signed_info)?;

        if bergshamra_crypto::sign::is_hmac_algorithm(&sig_method_uri) {
            if let Some(hmac_len_id) =
                find_child_element(doc, sig_method, ns::DSIG, ns::node::HMAC_OUTPUT_LENGTH)
            {
                let len_text_owned = doc.text_content_deep(hmac_len_id);
                let len_text = len_text_owned.trim();
                if let Ok(bits) = len_text.parse::<usize>() {
                    if bits.is_multiple_of(8) {
                        let bytes = bits / 8;
                        if bytes < sig.len() {
                            sig.truncate(bytes);
                        }
                    }
                }
            }
        }
        sig
    };

    use base64::Engine;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&signature);
    let sig_value_id = find_child_element(doc, sig_node, ns::DSIG, ns::node::SIGNATURE_VALUE)
        .ok_or_else(|| Error::MissingElement("SignatureValue".into()))?;
    let sig_value_text = doc.text_content_deep(sig_value_id);
    if sig_value_text.trim().is_empty() {
        replace_element_text(doc, sig_value_id, sig_b64);
    }

    if ctx.hsm_signer.is_none() && ml_kem_hmac_secret.is_none() {
        let key = ctx.keys_manager.first_key()?;
        if !key.x509_chain.is_empty() {
            populate_x509_data_document(doc, sig_node, &key.x509_chain);
        }
    }

    Ok(())
}

/// Ordinal path of element `id` from the document root.
///
/// Each entry is the number of preceding *element* siblings at that level.
/// Only elements are counted because a serialize/parse round trip can merge
/// adjacent text nodes or drop nothing but never changes element structure,
/// so the path resolves to the same element in a re-parsed copy. Returns
/// `None` for a detached node.
fn element_path(doc: &Document<'_>, id: NodeId) -> Option<Vec<usize>> {
    let mut path = Vec::new();
    let mut current = id;
    while let Some(parent) = doc.parent(current) {
        let ordinal = doc
            .children(parent)
            .into_iter()
            .take_while(|&child| child != current)
            .filter(|&child| doc.element(child).is_some())
            .count();
        path.push(ordinal);
        current = parent;
    }
    if current != doc.root() {
        return None;
    }
    path.reverse();
    Some(path)
}

/// Resolve an [`element_path`] in `doc`.
fn resolve_element_path(doc: &Document<'_>, path: &[usize]) -> Option<NodeId> {
    let mut current = doc.root();
    for &ordinal in path {
        current = doc
            .children(current)
            .into_iter()
            .filter(|&child| doc.element(child).is_some())
            .nth(ordinal)?;
    }
    Some(current)
}

/// Find the element in `snapshot` that corresponds to `id` in `live`.
///
/// `snapshot` must be a parse of `live`'s current serialization. The result
/// is checked to carry the same expanded name as the original so a structural
/// mismatch surfaces as an error instead of a wrong-node digest.
fn remap_node_into_snapshot(
    live: &Document<'_>,
    id: NodeId,
    snapshot: &Document<'_>,
) -> Result<NodeId, Error> {
    let path = element_path(live, id).ok_or_else(|| {
        Error::XmlStructure(format!(
            "node {id:?} is detached from the document being signed"
        ))
    })?;
    let mapped = resolve_element_path(snapshot, &path).ok_or_else(|| {
        Error::XmlStructure(format!(
            "node {id:?} has no counterpart in the serialized document (path {path:?})"
        ))
    })?;
    let same_name = match (live.element(id), snapshot.element(mapped)) {
        (Some(a), Some(b)) => {
            a.name.local_name == b.name.local_name && a.name.namespace_uri == b.name.namespace_uri
        }
        _ => false,
    };
    if !same_name {
        return Err(Error::XmlStructure(format!(
            "node {id:?} maps to a different element after serialization (path {path:?})"
        )));
    }
    Ok(mapped)
}

/// Generic transform-pipeline fallback for a `<Reference>` digest.
///
/// The transforms in `bergshamra-transforms` and `verify::apply_transform`
/// each parse the serialized XML into their own arena, so every `NodeId` they
/// receive must belong to that arena rather than to the live, possibly
/// mutated, document. A signature inserted by the caller typically has a high
/// index in the live arena and a low one after re-parsing; passing the live
/// index would make the enveloped transform remove the wrong node or none.
/// This function therefore parses the serialized text once, remaps the
/// signature and transform elements into that snapshot by element path, and
/// derives node sets and the ID map from the snapshot. All parses of the same
/// text assign the same indexes, which is what the transforms already rely
/// on.
#[allow(clippy::too_many_arguments)]
fn compute_reference_digest_via_transform_pipeline(
    ctx: &DsigContext,
    live_doc: &Document<'_>,
    live_sig_node: NodeId,
    id_attrs: &[&str],
    uri: &str,
    live_transforms_node: Option<NodeId>,
    digest_uri: &str,
) -> Result<Vec<u8>, Error> {
    let current_xml = live_doc.to_xml();
    let snapshot = uppsala::parse(&current_xml).map_err(|e| {
        Error::XmlParse(format!(
            "re-parsing the serialized document for the transform pipeline: {e}"
        ))
    })?;
    let doc = &snapshot;
    let sig_node = remap_node_into_snapshot(live_doc, live_sig_node, doc)?;
    let transforms_node = live_transforms_node
        .map(|node| remap_node_into_snapshot(live_doc, node, doc))
        .transpose()?;
    let id_map = &build_id_map(doc, id_attrs)?;

    let mut data = if uri.is_empty() {
        let ns = NodeSet::all_without_comments(doc);
        bergshamra_transforms::TransformData::xml_borrowed(&current_xml, Some(ns))
    } else if let Some(fragment) = bergshamra_xml::xpath::parse_same_document_ref(uri) {
        if fragment == "xpointer(/)" {
            bergshamra_transforms::TransformData::xml_borrowed(&current_xml, None)
        } else {
            let is_xpointer = bergshamra_xml::xpath::parse_xpointer_id(fragment).is_some();
            let frag_id = bergshamra_xml::xpath::parse_xpointer_id(fragment).unwrap_or(fragment);
            let resolved_id = bergshamra_xml::xpath::resolve_id(doc, id_map, frag_id)?;
            let ns = if is_xpointer {
                NodeSet::tree_with_comments(resolved_id, doc)
            } else {
                NodeSet::tree_without_comments(resolved_id, doc)
            };
            bergshamra_transforms::TransformData::xml_borrowed(&current_xml, Some(ns))
        }
    } else {
        let mut resolved = None;
        for (map_url, file_path) in &ctx.url_maps {
            if url_map_matches(uri, map_url) {
                let bytes = std::fs::read(file_path)
                    .map_err(|e| Error::Other(format!("url-map {file_path}: {e}")))?;
                resolved = Some(bergshamra_transforms::TransformData::Binary(bytes));
                break;
            }
        }
        if resolved.is_none() {
            if let Some(bytes) = read_signing_relative_reference_uri(uri, ctx.base_dir.as_deref())?
            {
                resolved = Some(bergshamra_transforms::TransformData::Binary(bytes));
            }
        }
        resolved.ok_or_else(|| Error::InvalidUri(format!("unsupported URI: {uri}")))?
    };

    if let Some(transforms_id) = transforms_node {
        for t_node in doc.children(transforms_id) {
            let is_transform = doc
                .element(t_node)
                .is_some_and(|e| &*e.name.local_name == ns::node::TRANSFORM);
            if !is_transform {
                continue;
            }
            let t_uri = doc
                .element(t_node)
                .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
                .unwrap_or("");
            data = crate::verify::apply_transform(t_uri, data, t_node, sig_node, doc)?;
        }
    }

    let bytes = data.to_binary()?;
    digest::digest(digest_uri, &bytes)
}

fn replace_element_text(doc: &mut Document<'_>, element: NodeId, content: String) {
    for child in doc.children(element) {
        doc.detach(child);
    }
    let text = doc.create_text(content);
    doc.append_child(element, text);
}

/// Fill the empty `<X509Data>` inside `sig_node`'s own `<KeyInfo>` with the
/// signing key's certificate chain.
///
/// Only the target signature's direct `<KeyInfo>`/`<X509Data>` is considered.
/// A document-wide search for the first `<X509Data>` would, in a document
/// with several signatures, either leave the target without its certificate
/// (an earlier container is already populated) or modify another
/// signature's container. The population runs after the digests were
/// computed, so with a whole-document enveloped reference that modification
/// lands inside the just-signed bytes and invalidates the new signature.
fn populate_x509_data_document(doc: &mut Document<'_>, sig_node: NodeId, x509_chain: &[Vec<u8>]) {
    let Some(key_info_id) = find_child_element(doc, sig_node, ns::DSIG, ns::node::KEY_INFO) else {
        return;
    };
    let Some(x509_data_id) = find_child_element(doc, key_info_id, ns::DSIG, ns::node::X509_DATA)
    else {
        return;
    };

    let has_element_children = doc
        .children(x509_data_id)
        .iter()
        .any(|&child| doc.element(child).is_some());
    if has_element_children {
        return;
    }

    for child in doc.children(x509_data_id) {
        doc.detach(child);
    }

    use base64::Engine;
    let prefix = doc
        .element(x509_data_id)
        .and_then(|elem| elem.name.prefix.as_ref().map(|p| p.to_string()));
    for cert_der in x509_chain {
        let cert_b64 = base64::engine::general_purpose::STANDARD.encode(cert_der);
        let qname = match prefix.as_deref() {
            Some(prefix) => QName::full(
                Cow::Owned(prefix.to_string()),
                Cow::Borrowed(ns::DSIG),
                Cow::Borrowed(ns::node::X509_CERTIFICATE),
            ),
            None => QName::with_namespace(
                Cow::Borrowed(ns::DSIG),
                Cow::Borrowed(ns::node::X509_CERTIFICATE),
            ),
        };
        let cert_node = doc.create_element(qname);
        let text_node = doc.create_text(cert_b64);
        doc.append_child(cert_node, text_node);
        doc.append_child(x509_data_id, cert_node);
    }
}

/// Verify that an injected HSM signer's algorithm matches the declared
/// `<SignatureMethod>` URI.
///
/// The comparison is alias-aware (e.g., W3C vs xmlsec ML-DSA identifiers refer
/// to the same algorithm while the emitted document preserves the template's
/// declared URI). Called fail-fast before expensive canonicalization and
/// reference digesting so misconfigured signers fail without hashing payloads.
#[inline]
fn ensure_hsm_signer_matches(
    hsm_signer: &dyn kryptering::Signer,
    sig_method_uri: &str,
) -> Result<(), Error> {
    if !bergshamra_crypto::sign::uri_matches_algorithm(sig_method_uri, hsm_signer.algorithm()) {
        let signer_uri = bergshamra_crypto::sign::kryptering_algorithm_uri(hsm_signer.algorithm());
        return Err(Error::UnsupportedAlgorithm(format!(
            "HSM signer algorithm {:?} (URI {}) does not match the template's SignatureMethod {sig_method_uri}",
            hsm_signer.algorithm(),
            signer_uri.unwrap_or("<unmapped>"),
        )));
    }
    Ok(())
}

fn validate_signature_method(uri: &str) -> Result<&str, Error> {
    bergshamra_crypto::sign::from_uri(uri)?;
    Ok(uri)
}

fn validate_digest_method(uri: &str) -> Result<&str, Error> {
    bergshamra_crypto::digest::from_uri(uri)?;
    Ok(uri)
}

fn validate_c14n_method(uri: &str) -> Result<&str, Error> {
    if bergshamra_c14n::C14nMode::from_uri(uri).is_some() {
        Ok(uri)
    } else {
        Err(Error::UnsupportedAlgorithm(format!(
            "canonicalization algorithm: {uri}"
        )))
    }
}

fn escape_xml_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Read local detached bytes for signing when `uri` is a safe relative path.
///
/// This mirrors verifier local-file fallback so signing cannot accidentally
/// digest a local file for a scheme URI such as `urn:payload`, nor use absolute
/// paths or parent traversal that verification would later reject.
fn read_signing_relative_reference_uri(
    uri: &str,
    base_dir: Option<&str>,
) -> Result<Option<Vec<u8>>, Error> {
    let Some(path) = local_reference_relative_path(uri)? else {
        return Ok(None);
    };

    if let Some(base) = base_dir {
        if let Some(data) = read_existing_relative_file(std::path::Path::new(base), path, uri)? {
            return Ok(Some(data));
        }
    }

    let cwd = std::env::current_dir().map_err(|e| Error::Other(format!("current dir: {e}")))?;
    read_existing_relative_file(&cwd, path, uri)
}

// Re-use helpers from verify module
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
    parent: NodeId,
    ns_uri: &str,
    local_name: &str,
) -> Option<NodeId> {
    for id in doc.children(parent) {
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

fn find_child_elements(
    doc: &Document<'_>,
    parent: NodeId,
    ns_uri: &str,
    local_name: &str,
) -> Vec<NodeId> {
    doc.children(parent)
        .into_iter()
        .filter(|&id| {
            doc.element(id).is_some_and(|elem| {
                &*elem.name.local_name == local_name
                    && elem.name.namespace_uri.as_deref().unwrap_or("") == ns_uri
            })
        })
        .collect()
}

/// Build the ID map for `doc`, validating node QNames in the same walk.
///
/// ID attributes are matched by local name regardless of prefix (plus
/// `xml:id`); see `bergshamra_xml::document::IdAttrMatcher` and ADR 0014.
fn build_id_map(doc: &Document<'_>, attr_names: &[&str]) -> Result<HashMap<String, NodeId>, Error> {
    let matcher = bergshamra_xml::document::IdAttrMatcher::new(attr_names.iter().copied());
    bergshamra_xml::document::build_id_map_with_matcher(doc, &matcher, true)
}

/// Fast-path selected node-set plus the resolved same-document node, when known.
type FastReferenceNodeSet = (Option<NodeSet>, Option<NodeId>);

/// Resolve a reference URI into the node-set shape and optional resolved target
/// node used by the signing fast path.
///
/// Returns:
///
/// - `Ok(None)` when the URI is not a same-document reference and must use the
///   generic pipeline.
/// - `Ok(Some((None, None)))` for `#xpointer(/)`, which means "the whole parsed
///   document" and therefore no subset node set.
/// - `Ok(Some((Some(node_set), resolved_node)))` for empty URI, bare `#id`, and
///   `#xpointer(id(...))` references that the fast path can canonicalize.
fn reference_node_set_for_fast(
    doc: &Document<'_>,
    id_map: &HashMap<String, NodeId>,
    uri: &str,
) -> Result<Option<FastReferenceNodeSet>, Error> {
    if uri.is_empty() {
        return Ok(Some((Some(NodeSet::all_without_comments(doc)), None)));
    }

    let Some(fragment) = bergshamra_xml::xpath::parse_same_document_ref(uri) else {
        return Ok(None);
    };

    if fragment == "xpointer(/)" {
        return Ok(Some((None, None)));
    }

    let is_xpointer = bergshamra_xml::xpath::parse_xpointer_id(fragment).is_some();
    let frag_id = bergshamra_xml::xpath::parse_xpointer_id(fragment).unwrap_or(fragment);
    let resolved_id = bergshamra_xml::xpath::resolve_id(doc, id_map, frag_id)?;
    let node_set = if is_xpointer {
        NodeSet::tree_with_comments(resolved_id, doc)
    } else {
        NodeSet::tree_without_comments(resolved_id, doc)
    };
    Ok(Some((Some(node_set), Some(resolved_id))))
}

/// Canonicalization mode, InclusiveNamespaces PrefixList, and selected node-set.
type FastC14nParams = (C14nMode, Vec<String>, Option<NodeSet>);

/// Compute a reference digest through the fast C14N path.
///
/// Returns `Ok(None)` when the transform list contains anything other than the
/// supported fast-path sequence. The caller must then run the generic transform
/// pipeline to preserve full XML-DSig behavior.
fn try_fast_reference_digest(
    doc: &Document<'_>,
    sig_node: NodeId,
    node_set: Option<NodeSet>,
    resolved_node: Option<NodeId>,
    transforms_node: Option<NodeId>,
    digest_uri: &str,
) -> Result<Option<Vec<u8>>, Error> {
    let Some((c14n_mode, inclusive_prefixes, node_set)) =
        fast_reference_c14n_params(doc, sig_node, node_set, transforms_node)?
    else {
        return Ok(None);
    };

    let size_hint = crate::digest_sink::reference_digest_size_hint(doc, resolved_node);
    let (digest_bytes, ()) = crate::digest_sink::compute_digest_streaming(
        digest_uri,
        size_hint,
        |sink| {
            bergshamra_c14n::canonicalize_doc_to(
                doc,
                c14n_mode,
                node_set.as_ref(),
                &inclusive_prefixes,
                sink,
            )
        },
        |sink| {
            bergshamra_c14n::canonicalize_doc_to(
                doc,
                c14n_mode,
                node_set.as_ref(),
                &inclusive_prefixes,
                sink,
            )
        },
    )?;
    Ok(Some(digest_bytes))
}

/// Parse the fast-path transform list and return canonicalization parameters.
///
/// The fast path accepts only:
///
/// - zero or one enveloped-signature transform before C14N
/// - zero or one C14N transform
///
/// Any other transform, missing algorithm URI, duplicate C14N transform, or
/// enveloped-signature after C14N returns `Ok(None)` so the caller can fall
/// back to generic transform execution.
fn fast_reference_c14n_params(
    doc: &Document<'_>,
    sig_node: NodeId,
    mut node_set: Option<NodeSet>,
    transforms_node: Option<NodeId>,
) -> Result<Option<FastC14nParams>, Error> {
    let mut c14n_mode = C14nMode::Inclusive;
    let mut inclusive_prefixes = Vec::new();
    let mut saw_c14n = false;

    if let Some(transforms_id) = transforms_node {
        for t_node in doc.children(transforms_id) {
            let is_transform = doc
                .element(t_node)
                .is_some_and(|e| &*e.name.local_name == ns::node::TRANSFORM);
            if !is_transform {
                continue;
            }
            let Some(t_uri) = doc
                .element(t_node)
                .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
            else {
                return Ok(None);
            };

            match t_uri {
                algorithm::ENVELOPED_SIGNATURE => {
                    if saw_c14n {
                        return Ok(None);
                    }
                    let ns = node_set.get_or_insert_with(|| NodeSet::all(doc));
                    remove_subtree_from_node_set(sig_node, doc, ns);
                }
                algorithm::C14N
                | algorithm::C14N_WITH_COMMENTS
                | algorithm::C14N11
                | algorithm::C14N11_WITH_COMMENTS
                | algorithm::EXC_C14N
                | algorithm::EXC_C14N_WITH_COMMENTS => {
                    if saw_c14n {
                        return Ok(None);
                    }
                    c14n_mode = C14nMode::from_uri(t_uri)
                        .ok_or_else(|| Error::UnsupportedAlgorithm(format!("C14N: {t_uri}")))?;
                    inclusive_prefixes = read_inclusive_prefixes(doc, t_node);
                    saw_c14n = true;
                }
                _ => return Ok(None),
            }
        }
    }

    Ok(Some((c14n_mode, inclusive_prefixes, node_set)))
}

/// Remove a node and all descendants from `node_set`.
///
/// This implements the enveloped-signature transform for the fast path. It uses
/// [`NodeSet::remove_id`], so it works for both normal and inverted node sets.
fn remove_subtree_from_node_set(id: NodeId, doc: &Document<'_>, node_set: &mut NodeSet) {
    node_set.remove_id(id);
    for child in doc.children(id) {
        remove_subtree_from_node_set(child, doc, node_set);
    }
}

/// Byte range and tag name needed to replace an empty XML element.
struct ElementReplacement {
    /// Byte range of the parsed element in the current XML string.
    range: std::ops::Range<usize>,
    /// Qualified tag name to write back, preserving the original namespace
    /// prefix when the template used one.
    tag: String,
}

/// Locate an empty element by parsed node id without allocating replacement XML.
///
/// The returned range is valid only for the exact `xml` string that was parsed
/// into `doc`. Callers must finish using `doc`, drop it, and then apply the
/// replacement before reparsing or making additional range-based edits.
fn empty_element_replacement(
    xml: &str,
    doc: &Document<'_>,
    id: NodeId,
    local_name: &str,
) -> Option<ElementReplacement> {
    let range = doc.node_range(id)?;
    let original = &xml[range.clone()];
    let prefix = extract_tag_prefix(original, local_name);
    let tag = pname(prefix, local_name);
    Some(ElementReplacement { range, tag })
}

/// Replace an element range in-place with `<tag>new_content</tag>`.
///
/// This allocates only the small replacement fragment, then lets `String`
/// shift the existing buffer. The caller is responsible for ensuring no parsed
/// `Document` still borrows `xml`.
fn replace_element_in_place(xml: &mut String, replacement: ElementReplacement, new_content: &str) {
    let mut w = XmlWriter::new();
    w.start_element(&replacement.tag, &[]);
    w.text(new_content);
    w.end_element(&replacement.tag);
    let replacement_xml = w.into_string();
    xml.replace_range(replacement.range, &replacement_xml);
}

/// Replace the first empty element in-place.
///
/// This is the fallback for unusual templates where the caller did not locate
/// the exact parsed node first. It still avoids returning a second full XML
/// string: the document is parsed only to find the range, then the mutation is
/// applied after that parse result has gone out of scope.
fn replace_first_empty_element_in_place(
    xml: &mut String,
    local_name: &str,
    new_content: &str,
) -> bool {
    // Use uppsala to find the element's byte range for accurate replacement
    let replacement = if let Ok(doc) = uppsala::parse(xml.as_str()) {
        let mut replacement = None;
        for id in doc.descendants(doc.root()) {
            let elem = match doc.element(id) {
                Some(e) => e,
                None => continue,
            };
            if &*elem.name.local_name != local_name {
                continue;
            }
            // Check if this is a dsig element (or unnamespaced)
            let elem_ns = elem.name.namespace_uri.as_deref().unwrap_or("");
            if !elem_ns.is_empty() && elem_ns != ns::DSIG {
                continue;
            }
            // Check if content is empty or whitespace-only
            let text = doc.text_content_deep(id);
            if !text.trim().is_empty() {
                continue;
            }
            // Found an empty element — replace it
            replacement = empty_element_replacement(xml, &doc, id, local_name);
            break;
        }
        replacement
    } else {
        None
    };

    if let Some(replacement) = replacement {
        replace_element_in_place(xml, replacement, new_content);
        true
    } else {
        false
    }
}

/// Build a prefixed element name like `"ds:Foo"` or just `"Foo"`.
fn pname(prefix: &str, local: &str) -> String {
    if prefix.is_empty() {
        local.to_string()
    } else {
        format!("{prefix}:{local}")
    }
}

/// Extract namespace prefix from a raw XML tag fragment like `<ds:SignatureValue/>`.
fn extract_tag_prefix<'a>(xml_fragment: &'a str, local_name: &str) -> &'a str {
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

/// Extract the opening tag from a raw XML fragment, preserving all attributes
/// and namespace declarations. Converts self-closing `/>` to `>`.
///
/// E.g. `<dsig11:Foo xmlns:dsig11="..."/>` → `<dsig11:Foo xmlns:dsig11="...">`
fn extract_open_tag(raw_xml: &str) -> String {
    let (slice, needs_gt) = open_tag_parts(raw_xml);
    if needs_gt {
        let mut s = String::with_capacity(slice.len() + 1);
        s.push_str(slice);
        s.push('>');
        s
    } else {
        slice.to_string()
    }
}

/// Populate empty `<X509Data/>` element in the signed XML with certificates.
///
/// Handles two cases:
/// 1. `<X509Data/>` (self-closing, no children) — inserts X509Certificate elements
/// 2. `<X509Data>` with empty child template elements like `<X509SubjectName/>`,
///    `<X509IssuerSerial/>`, `<X509SKI/>`, `<X509Certificate/>` — populates each
fn populate_x509_data(
    xml: &str,
    x509_chain: &[Vec<u8>],
    scope: KeyInfoScope<'_>,
) -> Result<String, Error> {
    let doc = uppsala::parse(xml).map_err(|e| Error::XmlParse(e.to_string()))?;
    let Some(search_root) = key_info_search_root(&doc, scope) else {
        return Ok(xml.to_owned());
    };

    // Find X509Data element in KeyInfo
    let x509_data_id = doc.descendants(search_root).into_iter().find(|&id| {
        doc.element(id).is_some_and(|elem| {
            &*elem.name.local_name == ns::node::X509_DATA
                && elem.name.namespace_uri.as_deref().unwrap_or("") == ns::DSIG
        })
    });

    let x509_data_id = match x509_data_id {
        Some(id) => id,
        None => return Ok(xml.to_owned()),
    };

    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;

    // Check if empty (no child elements) — simple case
    let has_children = doc
        .children(x509_data_id)
        .iter()
        .any(|&c| doc.element(c).is_some());
    if !has_children {
        // Build X509Certificate elements
        let x509_range = doc.node_range(x509_data_id).unwrap();
        let prefix = extract_tag_prefix(&xml[x509_range.start..x509_range.end], "X509Data");
        let cert_tag = pname(prefix, "X509Certificate");

        let mut cw = XmlWriter::new();
        for cert_der in x509_chain {
            let cert_b64 = engine.encode(cert_der);
            cw.start_element(&cert_tag, &[]);
            cw.text(&cert_b64);
            cw.end_element(&cert_tag);
        }
        let certs_xml = cw.into_string();

        let data_tag = if !prefix.is_empty() {
            let orig = &xml[x509_range.start..x509_range.end];
            let ns_decl = format!("xmlns:{prefix}=");
            if orig.contains(&ns_decl) {
                "X509Data".to_string()
            } else {
                pname(prefix, "X509Data")
            }
        } else {
            "X509Data".to_string()
        };
        let mut w = XmlWriter::new();
        w.start_element(&data_tag, &[]);
        w.raw(&certs_xml);
        w.end_element(&data_tag);
        let replacement = w.into_string();

        let mut result = String::with_capacity(xml.len() + certs_xml.len());
        result.push_str(&xml[..x509_range.start]);
        result.push_str(&replacement);
        result.push_str(&xml[x509_range.end..]);
        return Ok(result);
    }

    // Template case: X509Data has child elements that need populating
    // Parse the first certificate to extract subject, issuer, serial, SKI
    let first_cert_der = match x509_chain.first() {
        Some(c) => c,
        None => return Ok(xml.to_owned()),
    };

    let cert_info = extract_x509_info(first_cert_der);

    // Process child elements — replace each empty one with populated content
    let mut result = xml.to_owned();
    // Process in reverse order of byte offset so replacements don't shift ranges
    let mut children_to_process: Vec<NodeId> = doc
        .children(x509_data_id)
        .into_iter()
        .filter(|&c| doc.element(c).is_some())
        .collect();
    children_to_process.sort_by(|a, b| {
        let ra = doc.node_range(*a).unwrap();
        let rb = doc.node_range(*b).unwrap();
        rb.start.cmp(&ra.start)
    });

    for child_id in children_to_process {
        let elem = doc.element(child_id).unwrap();
        let name = &*elem.name.local_name;
        let child_text = doc.text_content_deep(child_id);
        if !child_text.trim().is_empty() {
            continue; // Already has content
        }

        let child_range = doc.node_range(child_id).unwrap();
        let raw = &result[child_range.start..child_range.end];
        let prefix = extract_tag_prefix(raw, name);

        let replacement = match name {
            "X509Certificate" => {
                // Emit the full certificate chain (leaf + any intermediates +
                // root present on the signing key), one <X509Certificate> per
                // cert, so a verifier configured with only the root anchor can
                // still build the path. A single <X509Certificate/> placeholder
                // is expanded into N sibling elements.
                let tag = pname(prefix, "X509Certificate");
                let mut w = XmlWriter::new();
                for cert_der in x509_chain {
                    let cert_b64 = engine.encode(cert_der);
                    w.start_element(&tag, &[]);
                    w.text(&cert_b64);
                    w.end_element(&tag);
                }
                w.into_string()
            }
            "X509SubjectName" => {
                if let Some(ref subj) = cert_info.subject_name {
                    let tag = pname(prefix, "X509SubjectName");
                    let mut w = XmlWriter::new();
                    w.start_element(&tag, &[]);
                    w.text(subj);
                    w.end_element(&tag);
                    w.into_string()
                } else {
                    continue;
                }
            }
            "X509IssuerSerial" => {
                if let (Some(ref issuer), Some(ref serial)) =
                    (&cert_info.issuer_name, &cert_info.serial_number)
                {
                    let serial_tag = pname(prefix, "X509IssuerSerial");
                    let issuer_tag = pname(prefix, "X509IssuerName");
                    let num_tag = pname(prefix, "X509SerialNumber");
                    let mut w = XmlWriter::new();
                    w.start_element(&serial_tag, &[]);
                    w.start_element(&issuer_tag, &[]);
                    w.text(issuer);
                    w.end_element(&issuer_tag);
                    w.start_element(&num_tag, &[]);
                    w.text(serial);
                    w.end_element(&num_tag);
                    w.end_element(&serial_tag);
                    w.into_string()
                } else {
                    continue;
                }
            }
            "X509SKI" => {
                if let Some(ref ski_b64) = cert_info.ski_b64 {
                    let tag = pname(prefix, "X509SKI");
                    let mut w = XmlWriter::new();
                    w.start_element(&tag, &[]);
                    w.text(ski_b64);
                    w.end_element(&tag);
                    w.into_string()
                } else {
                    continue;
                }
            }
            _ => continue, // X509CRL and others — skip
        };

        let mut new_result = String::with_capacity(result.len() + replacement.len());
        new_result.push_str(&result[..child_range.start]);
        new_result.push_str(&replacement);
        new_result.push_str(&result[child_range.end..]);
        result = new_result;
    }

    Ok(result)
}

/// Extracted X.509 certificate info for template population.
struct X509Info {
    subject_name: Option<String>,
    issuer_name: Option<String>,
    serial_number: Option<String>,
    ski_b64: Option<String>,
}

/// Extract X.509 info from a DER-encoded certificate.
fn extract_x509_info(cert_der: &[u8]) -> X509Info {
    use der::Decode;
    use x509_cert::Certificate;

    let cert = match Certificate::from_der(cert_der) {
        Ok(c) => c,
        Err(_) => {
            return X509Info {
                subject_name: None,
                issuer_name: None,
                serial_number: None,
                ski_b64: None,
            }
        }
    };

    let subject_name = Some(format_rdn_sequence(&cert.tbs_certificate.subject));
    let issuer_name = Some(format_rdn_sequence(&cert.tbs_certificate.issuer));
    let serial_number = Some(format_serial(&cert.tbs_certificate.serial_number));

    // Extract SKI from extensions
    let ski_b64 = extract_ski(&cert);

    X509Info {
        subject_name,
        issuer_name,
        serial_number,
        ski_b64,
    }
}

/// Format an X.500 Name (RDN sequence) as a comma-separated string.
/// Uses the RFC 2253 / xmlsec convention.
fn format_rdn_sequence(name: &x509_cert::name::Name) -> String {
    use der::oid::db::rfc4519;
    use std::fmt::Write;

    let mut parts = Vec::new();
    for rdn in name.0.iter() {
        for atv in rdn.0.iter() {
            let oid = &atv.oid;
            let prefix = if *oid == rfc4519::CN {
                "CN"
            } else if *oid == rfc4519::O {
                "O"
            } else if *oid == rfc4519::OU {
                "OU"
            } else if *oid == rfc4519::C {
                "C"
            } else if *oid == rfc4519::ST {
                "ST"
            } else if *oid == rfc4519::L {
                "L"
            } else if *oid == rfc4519::SERIAL_NUMBER {
                "serialNumber"
            } else {
                // Use OID dot notation for unknown types
                let mut s = String::new();
                let _ = write!(s, "{oid}");
                parts.push(s);
                continue;
            };

            // Decode the value - try UTF8String, then PrintableString, then raw bytes
            let val = decode_atv_value(&atv.value);
            parts.push(format!("{prefix}={val}"));
        }
    }

    // xmlsec outputs in reverse order (most specific first)
    parts.reverse();
    parts.join(",")
}

/// Decode an AttributeValue (ASN.1 Any) to a string.
fn decode_atv_value(val: &der::Any) -> String {
    use der::Decode;

    // Try UTF8String
    if let Ok(s) = der::asn1::Utf8StringRef::from_der(val.value()) {
        return s.as_str().to_string();
    }
    // Try PrintableString
    if let Ok(s) = der::asn1::PrintableStringRef::from_der(val.value()) {
        return s.as_str().to_string();
    }
    // Try IA5String
    if let Ok(s) = der::asn1::Ia5StringRef::from_der(val.value()) {
        return s.as_str().to_string();
    }
    // Fall back to raw UTF-8 interpretation of the value bytes
    String::from_utf8_lossy(val.value()).to_string()
}

/// Format serial number as a decimal string.
fn format_serial(serial: &x509_cert::serial_number::SerialNumber) -> String {
    // SerialNumber is an ASN.1 INTEGER — get the raw bytes
    let bytes = serial.as_bytes();

    // Convert big-endian bytes to decimal
    if bytes.is_empty() {
        return "0".to_string();
    }

    // Check if negative (high bit set)
    let is_negative = bytes[0] & 0x80 != 0;
    if is_negative {
        // Two's complement — rare for serial numbers but handle it
        return format_negative_serial(bytes);
    }

    // Positive: convert bytes to decimal
    let mut result = Vec::new();
    let mut remainder = bytes.to_vec();

    // Simple big-integer division
    loop {
        let (quotient, rem) = big_divmod(&remainder, 10);
        result.push(b'0' + rem);
        if quotient.is_empty() || (quotient.len() == 1 && quotient[0] == 0) {
            break;
        }
        remainder = quotient;
    }

    result.reverse();
    String::from_utf8(result).unwrap_or_else(|_| "0".to_string())
}

fn format_negative_serial(bytes: &[u8]) -> String {
    // Negate the two's complement and prepend minus sign
    let mut negated = bytes.to_vec();
    let mut carry = true;
    for b in negated.iter_mut().rev() {
        *b = !*b;
        if carry {
            let (val, c) = b.overflowing_add(1);
            *b = val;
            carry = c;
        }
    }
    let result = format_serial_bytes(&negated);
    format!("-{result}")
}

fn format_serial_bytes(bytes: &[u8]) -> String {
    let mut result = Vec::new();
    let mut remainder = bytes.to_vec();
    loop {
        let (quotient, rem) = big_divmod(&remainder, 10);
        result.push(b'0' + rem);
        if quotient.is_empty() || (quotient.len() == 1 && quotient[0] == 0) {
            break;
        }
        remainder = quotient;
    }
    result.reverse();
    String::from_utf8(result).unwrap_or_else(|_| "0".to_string())
}

/// Divide a big-endian byte array by a small divisor, return (quotient, remainder).
fn big_divmod(bytes: &[u8], divisor: u8) -> (Vec<u8>, u8) {
    let mut quotient = Vec::with_capacity(bytes.len());
    let mut rem: u16 = 0;
    for &b in bytes {
        rem = rem * 256 + b as u16;
        quotient.push((rem / divisor as u16) as u8);
        rem %= divisor as u16;
    }
    // Strip leading zeros
    while quotient.len() > 1 && quotient[0] == 0 {
        quotient.remove(0);
    }
    (quotient, rem as u8)
}

/// Extract Subject Key Identifier from certificate extensions.
fn extract_ski(cert: &x509_cert::Certificate) -> Option<String> {
    use base64::Engine;
    use der::Decode;

    let extensions = cert.tbs_certificate.extensions.as_ref()?;
    for ext in extensions.iter() {
        // SKI OID: 2.5.29.14
        if ext.extn_id == der::oid::db::rfc5280::ID_CE_SUBJECT_KEY_IDENTIFIER {
            // The value is an OCTET STRING wrapping an OCTET STRING
            let octet = der::asn1::OctetString::from_der(ext.extn_value.as_bytes()).ok()?;
            return Some(base64::engine::general_purpose::STANDARD.encode(octet.as_bytes()));
        }
    }
    None
}

/// Populate an empty `<KeyValue/>` element with the signing key's public key.
fn populate_key_value(
    xml: &str,
    key_data: &bergshamra_keys::key::KeyData,
    scope: KeyInfoScope<'_>,
) -> Result<String, Error> {
    let doc = uppsala::parse(xml).map_err(|e| Error::XmlParse(e.to_string()))?;
    let Some(search_root) = key_info_search_root(&doc, scope) else {
        return Ok(xml.to_owned());
    };

    let kv_id = doc.descendants(search_root).into_iter().find(|&id| {
        doc.element(id).is_some_and(|elem| {
            &*elem.name.local_name == ns::node::KEY_VALUE
                && elem.name.namespace_uri.as_deref().unwrap_or("") == ns::DSIG
        })
    });

    let kv_id = match kv_id {
        Some(id) => id,
        None => return Ok(xml.to_owned()),
    };

    // Only populate if empty
    if doc
        .children(kv_id)
        .iter()
        .any(|&c| doc.element(c).is_some())
    {
        return Ok(xml.to_owned());
    }
    let text = doc.text_content_deep(kv_id);
    if !text.trim().is_empty() {
        return Ok(xml.to_owned());
    }

    let kv_range = doc.node_range(kv_id).unwrap();
    let prefix = extract_tag_prefix(&xml[kv_range.start..kv_range.end], "KeyValue");
    let inner_xml = match key_data.to_key_value_xml(prefix) {
        Some(xml_fragment) => xml_fragment,
        None => return Ok(xml.to_owned()),
    };

    let tag = pname(prefix, "KeyValue");
    let mut w = XmlWriter::new();
    w.start_element(&tag, &[]);
    w.raw(&inner_xml);
    w.end_element(&tag);
    let replacement = w.into_string();

    let mut result = String::with_capacity(xml.len() + replacement.len());
    result.push_str(&xml[..kv_range.start]);
    result.push_str(&replacement);
    result.push_str(&xml[kv_range.end..]);
    Ok(result)
}

/// Populate an empty `<DEREncodedKeyValue/>` element with the SPKI DER of the signing key.
fn populate_der_encoded_key_value(
    xml: &str,
    key_data: &bergshamra_keys::key::KeyData,
    scope: KeyInfoScope<'_>,
) -> Result<String, Error> {
    let doc = uppsala::parse(xml).map_err(|e| Error::XmlParse(e.to_string()))?;
    let Some(search_root) = key_info_search_root(&doc, scope) else {
        return Ok(xml.to_owned());
    };

    let dek_id = doc.descendants(search_root).into_iter().find(|&id| {
        doc.element(id).is_some_and(|elem| {
            &*elem.name.local_name == ns::node::DER_ENCODED_KEY_VALUE
                && elem.name.namespace_uri.as_deref().unwrap_or("") == ns::DSIG11
        })
    });

    let dek_id = match dek_id {
        Some(id) => id,
        None => return Ok(xml.to_owned()),
    };

    // Only populate if empty
    if doc
        .children(dek_id)
        .iter()
        .any(|&c| doc.element(c).is_some())
    {
        return Ok(xml.to_owned());
    }
    let text = doc.text_content_deep(dek_id);
    if !text.trim().is_empty() {
        return Ok(xml.to_owned());
    }

    let spki_der = match key_data.to_spki_der() {
        Some(der) => der,
        None => return Ok(xml.to_owned()),
    };

    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&spki_der);

    // Reconstruct the element with the base64 content, preserving namespace declarations.
    let dek_range = doc.node_range(dek_id).unwrap();
    let raw_tag = &xml[dek_range.start..dek_range.end];
    let prefix = extract_tag_prefix(raw_tag, ns::node::DER_ENCODED_KEY_VALUE);

    // Extract the opening tag with all its attributes/xmlns declarations
    let open_tag = extract_open_tag(raw_tag);
    let closing_tag = if prefix.is_empty() {
        "</DEREncodedKeyValue>".to_string()
    } else {
        format!("</{prefix}:DEREncodedKeyValue>")
    };
    let replacement = format!("{open_tag}{b64}{closing_tag}");

    let mut result = String::with_capacity(xml.len() + replacement.len());
    result.push_str(&xml[..dek_range.start]);
    result.push_str(&replacement);
    result.push_str(&xml[dek_range.end..]);
    Ok(result)
}

fn read_inclusive_prefixes(doc: &Document<'_>, node: NodeId) -> Vec<String> {
    for child in doc.children(node) {
        if let Some(elem) = doc.element(child) {
            if &*elem.name.local_name == ns::node::INCLUSIVE_NAMESPACES {
                if let Some(prefix_list) = elem.get_attribute(ns::attr::PREFIX_LIST) {
                    return prefix_list
                        .split_whitespace()
                        .map(|s| s.to_owned())
                        .collect();
                }
            }
        }
    }
    Vec::new()
}

/// Encrypt a session key into empty EncryptedKey CipherValue in the signed template.
///
/// When `--session-key` is used, the template may contain `<EncryptedKey>` elements
/// with empty `<CipherValue>`. This function encrypts the session key (used for signing)
/// using the key wrap algorithm and wrapping key specified in each EncryptedKey.
fn encrypt_session_key_in_template(
    xml: &str,
    signing_key: &bergshamra_keys::Key,
    manager: &bergshamra_keys::KeysManager,
    scope: KeyInfoScope<'_>,
) -> Result<String, Error> {
    // Only relevant for symmetric signing keys (HMAC)
    let session_bytes = match signing_key.symmetric_key_bytes() {
        Some(b) => b.to_vec(),
        None => return Ok(xml.to_owned()),
    };

    let doc = uppsala::parse(xml).map_err(|e| Error::XmlParse(e.to_string()))?;

    // Find EncryptedKey elements with empty CipherValue
    let mut replacements: Vec<(std::ops::Range<usize>, String)> = Vec::new();
    let Some(search_root) = key_info_search_root(&doc, scope) else {
        return Ok(xml.to_owned());
    };

    for node_id in doc.descendants(search_root) {
        let elem = match doc.element(node_id) {
            Some(e) => e,
            None => continue,
        };
        let ns_uri = elem.name.namespace_uri.as_deref().unwrap_or("");
        let local = &*elem.name.local_name;

        if local != "EncryptedKey" || (ns_uri != ns::ENC && !ns_uri.is_empty()) {
            continue;
        }

        // Check for empty CipherValue
        let cv_id = match find_descendant_element_by_local(&doc, node_id, "CipherValue") {
            Some(id) => id,
            None => continue,
        };
        let cv_text = doc.text_content_deep(cv_id);
        if !cv_text.trim().is_empty() {
            continue; // Already filled
        }

        // Get EncryptionMethod algorithm
        let enc_method = match find_child_element(&doc, node_id, ns::ENC, "EncryptionMethod") {
            Some(id) => id,
            None => continue,
        };
        let alg_uri = match doc
            .element(enc_method)
            .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
        {
            Some(u) => u,
            None => continue,
        };

        // Find the wrapping key via KeyName in EncryptedKey's KeyInfo
        let ki = find_child_element(&doc, node_id, ns::DSIG, ns::node::KEY_INFO);
        let wrap_key = if let Some(ki_id) = ki {
            let key_name_id = find_child_element(&doc, ki_id, ns::DSIG, ns::node::KEY_NAME);
            if let Some(kn_id) = key_name_id {
                let name = doc.text_content_deep(kn_id);
                let name = name.trim();
                if name.is_empty() {
                    None
                } else {
                    manager.find_by_name(name)
                }
            } else {
                None
            }
        } else {
            None
        };

        let wrap_key = match wrap_key {
            Some(k) => k,
            None => continue,
        };

        let kek_bytes = match wrap_key.symmetric_key_bytes() {
            Some(b) => b,
            None => continue,
        };

        // Perform key wrapping
        let kw = bergshamra_crypto::keywrap::from_uri(alg_uri)?;
        let wrapped = kw.wrap(kek_bytes, &session_bytes)?;

        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&wrapped);

        // Record range of CipherValue to replace
        let cv_range = doc.node_range(cv_id).unwrap();
        replacements.push((
            cv_range.clone(),
            format_cipher_value_element_range(xml, &cv_range, &b64),
        ));
    }

    if replacements.is_empty() {
        return Ok(xml.to_owned());
    }

    // Apply replacements in reverse order (to preserve offsets)
    let mut result = xml.to_owned();
    replacements.sort_by_key(|r| std::cmp::Reverse(r.0.start));
    for (range, replacement) in replacements {
        result.replace_range(range, &replacement);
    }

    Ok(result)
}

/// If `sig_method_uri` is HMAC and `sig_node`'s `<KeyInfo>` carries an empty
/// ML-KEM `<EncryptedKey>`, encapsulate a fresh shared secret to the
/// recipient's ML-KEM public key, populate `<CipherValue>` in place, and
/// return the 32-byte shared secret.
fn populate_ml_kem_encrypted_key_document(
    ctx: &DsigContext,
    doc: &mut Document<'_>,
    sig_node: NodeId,
    sig_method_uri: &str,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, Error> {
    if !bergshamra_crypto::sign::is_hmac_algorithm(sig_method_uri) {
        return Ok(None);
    }
    let (ek_cv_id, kem_ciphertext, shared_secret) = {
        let Some((ek_node_id, ek_uri, ek_cv_id)) =
            find_ml_kem_encrypted_key_for_sig(doc, sig_node)?
        else {
            return Ok(None);
        };
        let (kem_ciphertext, shared_secret) =
            encapsulate_ml_kem_for_hmac(ctx, doc, ek_node_id, ek_uri)?;
        (ek_cv_id, kem_ciphertext, shared_secret)
    };
    use base64::Engine as _;
    let kem_b64 = base64::engine::general_purpose::STANDARD.encode(&kem_ciphertext);
    replace_element_text(doc, ek_cv_id, kem_b64);
    Ok(Some(shared_secret))
}

/// Inspect `<Signature><ds:KeyInfo>` for a direct ML-KEM `<EncryptedKey>` used
/// to encapsulate an ephemeral HMAC signing key.
///
/// Fails closed if multiple `<EncryptedKey>` elements are present alongside an
/// ML-KEM `<EncryptedKey>` (each encapsulation produces a fresh random secret).
fn find_ml_kem_encrypted_key_for_sig<'a>(
    doc: &'a Document<'a>,
    sig_node: NodeId,
) -> Result<Option<(NodeId, &'a str, NodeId)>, Error> {
    let Some(ki_id) = find_child_element(doc, sig_node, ns::DSIG, ns::node::KEY_INFO) else {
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
        if child_local != ns::node::ENCRYPTED_KEY {
            continue;
        }
        if child_ns == ns::ENC {
            encrypted_key_count += 1;
        }

        let Some(enc_method) =
            find_child_element(doc, child_id, ns::ENC, ns::node::ENCRYPTION_METHOD)
        else {
            continue;
        };
        let Some(alg_uri) = doc
            .element(enc_method)
            .and_then(|e| e.get_attribute(ns::attr::ALGORITHM))
        else {
            continue;
        };

        if bergshamra_crypto::kem::is_ml_kem_uri(alg_uri) {
            // Reject malformed templates before any fallback to a manager key.
            if child_ns != ns::ENC {
                return Err(Error::XmlStructure(
                    "ML-KEM EncryptedKey requires the XML Encryption namespace".into(),
                ));
            }
            if ml_kem_ek.is_some() {
                return Err(Error::Crypto(
                    "multi-recipient signing with direct ML-KEM EncryptedKey is not supported"
                        .into(),
                ));
            }
            let cipher_data = find_child_element(doc, child_id, ns::ENC, ns::node::CIPHER_DATA)
                .ok_or_else(|| Error::MissingElement("CipherData on EncryptedKey".into()))?;
            let cv_id = find_child_element(doc, cipher_data, ns::ENC, ns::node::CIPHER_VALUE)
                .ok_or_else(|| Error::MissingElement("CipherValue on EncryptedKey".into()))?;
            if !doc.text_content_deep(cv_id).trim().is_empty() {
                return Err(Error::Crypto(
                    "ML-KEM EncryptedKey template must have an empty CipherValue".into(),
                ));
            }
            ml_kem_ek = Some((child_id, alg_uri, cv_id));
        }
    }

    if ml_kem_ek.is_some() && encrypted_key_count > 1 {
        return Err(Error::Crypto(
            "multi-recipient signing with direct ML-KEM EncryptedKey is not supported".into(),
        ));
    }

    Ok(ml_kem_ek)
}

/// Resolve the recipient ML-KEM public key from an `<EncryptedKey>` inside
/// `<ds:KeyInfo>` and encapsulate a fresh 32-byte shared secret to use as the
/// ephemeral HMAC signing key.
///
/// Lookup order matches XML-Enc: strict non-empty `<ds:KeyName>` match, inline
/// `<dsig11:DEREncodedKeyValue>`, or fallback `KeysManager::find_ml_kem`.
#[cfg(feature = "post-quantum")]
fn encapsulate_ml_kem_for_hmac(
    ctx: &DsigContext,
    doc: &Document<'_>,
    enc_key_id: NodeId,
    ek_uri: &str,
) -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>), Error> {
    // An injected signer cannot consume the ephemeral HMAC key. Check here
    // so string, document and streaming callers all reject the combination.
    if ctx.hsm_signer.is_some() {
        return Err(Error::UnsupportedAlgorithm(
            "ML-KEM key establishment cannot be used with an HSM signer".into(),
        ));
    }
    let variant = bergshamra_crypto::kem::variant_from_uri(ek_uri)?;
    let public_key = resolve_ml_kem_public_key_for_hmac(ctx, doc, enc_key_id, variant)?;
    bergshamra_crypto::kem::encapsulate(ek_uri, &public_key)
}

#[cfg(feature = "post-quantum")]
fn resolve_ml_kem_public_key_for_hmac(
    ctx: &DsigContext,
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
                return key
                    .software_key()?
                    .ok_or_else(|| Error::Key("ML-KEM key has no software representation".into()));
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
            return key
                .software_key()?
                .ok_or_else(|| Error::Key("ML-KEM key has no software representation".into()));
        }
    }

    let key = ctx
        .keys_manager
        .find_ml_kem(variant)
        .ok_or_else(|| Error::Key(format!("no {} key for EncryptedKey", variant.name())))?;
    key.software_key()?
        .ok_or_else(|| Error::Key("ML-KEM key has no software representation".into()))
}

#[cfg(not(feature = "post-quantum"))]
fn encapsulate_ml_kem_for_hmac(
    _ctx: &DsigContext,
    _doc: &Document<'_>,
    _enc_key_id: NodeId,
    ek_uri: &str,
) -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>), Error> {
    Err(Error::UnsupportedAlgorithm(format!(
        "ML-KEM requires the post-quantum feature: {ek_uri}"
    )))
}

/// Format a CipherValue element replacement preserving its tag structure.
fn format_cipher_value_element_range(
    xml: &str,
    range: &std::ops::Range<usize>,
    b64_content: &str,
) -> String {
    let raw_tag = &xml[range.start..range.end];
    let (open_slice, needs_gt) = open_tag_parts(raw_tag);
    let prefix = extract_tag_prefix(raw_tag, "CipherValue");
    let close_len = if prefix.is_empty() {
        14
    } else {
        prefix.len() + 15
    };
    let mut out = String::with_capacity(
        open_slice.len() + usize::from(needs_gt) + 11 + b64_content.len() + 9 + close_len,
    );
    out.push_str(open_slice);
    if needs_gt {
        out.push('>');
    }
    out.push_str("\n          ");
    out.push_str(b64_content);
    out.push_str("\n        </");
    if !prefix.is_empty() {
        out.push_str(prefix);
        out.push(':');
    }
    out.push_str("CipherValue>");
    out
}

/// Find a descendant element by local name (any namespace).
fn find_descendant_element_by_local(
    doc: &Document<'_>,
    node_id: NodeId,
    local_name: &str,
) -> Option<NodeId> {
    for desc in doc.descendants(node_id) {
        if let Some(elem) = doc.element(desc) {
            if &*elem.name.local_name == local_name {
                return Some(desc);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_digest_sink_preserves_mixed_write_order() {
        use crate::digest_sink::BufferedDigestSink;
        use bergshamra_c14n::C14nSink;

        let prefix = vec![b'a'; BufferedDigestSink::BUFFER_CAPACITY - 1];
        let large = vec![b'c'; BufferedDigestSink::BUFFER_CAPACITY + 17];
        let suffix = vec![b'd'; BufferedDigestSink::BUFFER_CAPACITY];
        let mut expected_input = prefix.clone();
        expected_input.push(b'b');
        expected_input.extend_from_slice(&large);
        expected_input.extend_from_slice(&suffix);
        expected_input.push(b'e');

        let mut sink = BufferedDigestSink::new(algorithm::SHA256).unwrap();
        sink.write(&prefix);
        sink.write_byte(b'b');
        sink.write(&large);
        sink.write(&suffix);
        sink.write_byte(b'e');

        let actual = sink.finalize().unwrap();
        let expected = digest::digest(algorithm::SHA256, &expected_input).unwrap();
        assert_eq!(actual, expected);
    }

    /// Runtime-owned directory for signing resolver fixtures.
    ///
    /// The tests create local files whose names affect URI resolution, so each
    /// test gets an isolated directory that is removed automatically.
    struct TestDir {
        path: std::path::PathBuf,
    }

    impl TestDir {
        /// Create a unique temporary directory.
        fn new() -> Self {
            let base_nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock must be after unix epoch")
                .as_nanos();
            for attempt in 0..100_u32 {
                let path = std::env::temp_dir().join(format!(
                    "bergshamra-dsig-sign-reference-{pid}-{base_nonce}-{attempt}",
                    pid = std::process::id()
                ));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self { path },
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => {
                        panic!(
                            "temporary signing fixture directory {} must be creatable: {err}",
                            path.display()
                        );
                    }
                }
            }

            panic!("temporary signing fixture directory path must be unique after retries");
        }

        /// Return a child path inside this temporary directory.
        fn join(&self, name: &str) -> std::path::PathBuf {
            self.path.join(name)
        }

        /// Return the temporary directory path as UTF-8 for `base_dir`.
        fn as_str(&self) -> &str {
            self.path
                .to_str()
                .expect("temporary signing fixture directory must be valid UTF-8")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// Build a key manager with one HMAC key for compact signing regressions.
    fn hmac_keys_manager() -> bergshamra_keys::KeysManager {
        let mut keys = bergshamra_keys::KeysManager::new();
        keys.add_key(bergshamra_keys::Key::new(
            bergshamra_keys::KeyData::from_symmetric_bytes(
                kryptering::KeyAlgorithm::Hmac,
                b"signing-reference-secret",
            )
            .unwrap(),
            bergshamra_keys::KeyUsage::Any,
        ));
        keys
    }

    /// Create a permissive signing context backed by the test HMAC key.
    fn hmac_signing_context() -> DsigContext {
        DsigContext::new_permissive(hmac_keys_manager())
    }

    /// Minimal detached-reference signing template for resolver tests.
    ///
    /// The empty digest and signature values force `sign_owned` to resolve the
    /// `Reference URI`, compute the digest, and then produce a real HMAC
    /// `SignatureValue`.
    fn detached_reference_template(uri: &str) -> String {
        format!(
            r#"<Root xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:Signature>
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="{c14n}"/>
      <ds:SignatureMethod Algorithm="{hmac_sha256}"/>
      <ds:Reference URI="{uri}">
        <ds:DigestMethod Algorithm="{sha256}"/>
        <ds:DigestValue></ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue></ds:SignatureValue>
  </ds:Signature>
</Root>"#,
            c14n = algorithm::EXC_C14N,
            hmac_sha256 = algorithm::HMAC_SHA256,
            sha256 = algorithm::SHA256,
        )
    }

    #[cfg(unix)]
    #[test]
    fn sign_owned_rejects_scheme_uri_local_file_fallback() {
        // A scheme URI such as `urn:...` must not be interpreted as a local file
        // just because a same-named file exists under `base_dir`.
        let dir = TestDir::new();
        let uri = "urn:bergshamra:payload";
        std::fs::write(dir.join(uri), b"detached bytes")
            .expect("same-named scheme fixture must be writable");
        let ctx = hmac_signing_context().with_base_dir(dir.as_str());

        let err = sign_owned(&ctx, detached_reference_template(uri))
            .expect_err("scheme URI without an explicit URL map must not use local fallback");
        match err {
            Error::InvalidUri(message) => assert!(
                message.contains("unsupported URI"),
                "unexpected scheme URI error: {message}"
            ),
            other => panic!("unexpected scheme URI error: {other:?}"),
        }
    }

    #[test]
    fn sign_owned_allows_scheme_uri_from_explicit_url_map() {
        // Explicit maps remain the supported way to sign detached bytes for
        // external URI schemes.
        let dir = TestDir::new();
        let payload_path = dir.join("payload.txt");
        std::fs::write(&payload_path, b"detached bytes")
            .expect("mapped detached payload must be writable");
        let uri = "urn:bergshamra:payload";
        let mut ctx = hmac_signing_context();
        ctx.add_url_map(
            uri,
            payload_path
                .to_str()
                .expect("mapped detached payload path must be valid UTF-8"),
        );

        let signed = sign_owned(&ctx, detached_reference_template(uri))
            .expect("explicit URL map should allow signing scheme URI bytes");
        assert!(
            !signed.contains("<ds:DigestValue></ds:DigestValue>"),
            "signing must fill the mapped detached reference digest"
        );
        assert!(
            !signed.contains("<ds:SignatureValue></ds:SignatureValue>"),
            "signing must fill the HMAC signature value"
        );
    }

    #[test]
    fn sign_owned_rejects_parent_directory_relative_file_uri() {
        // Signing uses the same traversal guard as verification, so a template
        // cannot sign bytes that verification would reject as `..` traversal.
        let dir = TestDir::new();
        let base_dir = dir.join("base");
        std::fs::create_dir(&base_dir).expect("base directory fixture must be creatable");
        std::fs::write(dir.join("payload.txt"), b"detached bytes")
            .expect("outside payload fixture must be writable");
        let base_dir = base_dir
            .to_str()
            .expect("base directory fixture must be valid UTF-8")
            .to_owned();
        let ctx = hmac_signing_context().with_base_dir(base_dir);

        let err = sign_owned(&ctx, detached_reference_template("../payload.txt"))
            .expect_err("parent traversal Reference URI must not sign local bytes");
        match err {
            Error::InvalidUri(message) => assert!(
                message.contains("parent-directory Reference URI not allowed"),
                "unexpected traversal error: {message}"
            ),
            other => panic!("unexpected traversal error: {other:?}"),
        }
    }

    #[test]
    fn sign_enveloped_document_mutates_and_verifies_document() {
        let ctx = hmac_signing_context();
        let mut doc = uppsala::parse(r#"<Root ID="abc"><Data>hello</Data></Root>"#)
            .expect("test XML must parse")
            .into_static();
        let options = EnvelopedSignatureOptions::new(
            Some("abc"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );

        sign_enveloped_document(&ctx, &mut doc, options)
            .expect("document-native enveloped signing should succeed");

        let signed = doc.to_xml();
        assert!(signed.contains("<ds:Signature"));
        assert!(!signed.contains("<ds:DigestValue></ds:DigestValue>"));
        assert!(!signed.contains("<ds:SignatureValue></ds:SignatureValue>"));

        let result = crate::verify::verify_document(&ctx, &doc)
            .expect("document-native verify should not error");
        assert!(result.is_valid(), "signed document must verify: {result:?}");
    }

    /// Regression: a `<SignatureMethod>` using the W3C
    /// `2026/08/xmldsig-more#ml-dsa-*` identifier (as published by real
    /// metadata feeds) must sign and verify like the xmlsec identifier, and
    /// the signed output must keep the identifier the template declared.
    #[cfg(feature = "post-quantum")]
    #[test]
    fn w3c_ml_dsa_signature_method_signs_and_verifies() {
        let p12 = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-data/keys/ml-dsa/ml-dsa-44-key.p12"
        );
        let Ok(data) = std::fs::read(p12) else {
            eprintln!("skipping test: {p12} not found");
            return;
        };
        let mut key = bergshamra_keys::loader::load_pkcs12(&data, "secret123")
            .expect("ML-DSA-44 PKCS#12 must load");
        key.usage = bergshamra_keys::KeyUsage::Any;
        let mut keys = bergshamra_keys::KeysManager::new();
        keys.add_key(key);
        let ctx = DsigContext::new_permissive(keys);

        let template = w3c_pq_template(algorithm::ML_DSA_44_W3C);

        let signed = sign(&ctx, &template).expect("W3C ML-DSA-44 identifier must sign");
        assert!(
            signed.contains(algorithm::ML_DSA_44_W3C),
            "signed output must keep the W3C identifier: {signed}"
        );
        assert!(!signed.contains(algorithm::ML_DSA_44));
        let result = crate::verify::verify(&ctx, &signed).expect("verify must not error");
        assert!(
            result.is_valid(),
            "W3C ML-DSA-44 signature must verify: {result:?}"
        );

        // Tampering with the signed content must still be detected.
        let tampered = signed.replace("<Data>hello</Data>", "<Data>HELLO</Data>");
        let result = crate::verify::verify(&ctx, &tampered).expect("verify must not error");
        assert!(
            !result.is_valid(),
            "tampered W3C ML-DSA-44 signature must fail"
        );
    }

    /// Regression: a `<SignatureMethod>` using the W3C
    /// `2026/08/xmldsig-more#slh-dsa-sha2-*` identifier (as published by the
    /// eduID Luxembourg SLH-DSA feed) must sign and verify like the xmlsec
    /// identifier and keep the declared identifier in the output. The fast
    /// 128f parameter set keeps the test quick; the URI dispatch for all six
    /// SHA2 sets is covered in bergshamra-crypto.
    #[cfg(feature = "post-quantum")]
    #[test]
    fn w3c_slh_dsa_signature_method_signs_and_verifies() {
        let p12 = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-data/keys/slh-dsa/slh-dsa-sha2-128f-key.p12"
        );
        let Ok(data) = std::fs::read(p12) else {
            eprintln!("skipping test: {p12} not found");
            return;
        };
        let mut key = bergshamra_keys::loader::load_pkcs12(&data, "secret123")
            .expect("SLH-DSA-SHA2-128f PKCS#12 must load");
        key.usage = bergshamra_keys::KeyUsage::Any;
        let mut keys = bergshamra_keys::KeysManager::new();
        keys.add_key(key);
        let ctx = DsigContext::new_permissive(keys);

        let signed = sign(&ctx, &w3c_pq_template(algorithm::SLH_DSA_SHA2_128F_W3C))
            .expect("W3C SLH-DSA-SHA2-128f identifier must sign");
        assert!(signed.contains(algorithm::SLH_DSA_SHA2_128F_W3C));
        assert!(!signed.contains(algorithm::SLH_DSA_SHA2_128F));
        let result = crate::verify::verify(&ctx, &signed).expect("verify must not error");
        assert!(
            result.is_valid(),
            "W3C SLH-DSA-SHA2-128f signature must verify: {result:?}"
        );

        let tampered = signed.replace("<Data>hello</Data>", "<Data>HELLO</Data>");
        let result = crate::verify::verify(&ctx, &tampered).expect("verify must not error");
        assert!(!result.is_valid(), "tampered SLH-DSA signature must fail");

        // A different SHA2 parameter set under the W3C spelling is a key
        // mismatch, not an unsupported algorithm.
        let other = w3c_pq_template(algorithm::SLH_DSA_SHA2_128S_W3C);
        let err = sign(&ctx, &other).expect_err("128f key must not sign a 128s template");
        assert!(!matches!(err, Error::UnsupportedAlgorithm(_)), "{err:?}");
    }

    /// Load the test-data ML-DSA-44 key as a kryptering software key for
    /// injected signer and verifier tests.
    #[cfg(feature = "post-quantum")]
    fn ml_dsa_44_software_key() -> Option<bergshamra_crypto::sign::SigningKey> {
        let p12 = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-data/keys/ml-dsa/ml-dsa-44-key.p12"
        );
        let Ok(data) = std::fs::read(p12) else {
            eprintln!("skipping test: {p12} not found");
            return None;
        };
        let key = bergshamra_keys::loader::load_pkcs12(&data, "secret123")
            .expect("ML-DSA-44 PKCS#12 must load");
        Some(
            key.to_signing_key()
                .expect("ML-DSA-44 key must convert")
                .expect("ML-DSA-44 key must carry private material"),
        )
    }

    /// Enveloped signature template over `<Root ID="abc">` declaring the
    /// given signature method identifier.
    #[cfg(feature = "post-quantum")]
    fn w3c_pq_template(sig: &str) -> String {
        format!(
            r##"<Root ID="abc"><Data>hello</Data><ds:Signature xmlns:ds="{dsig}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{c14n}"/><ds:SignatureMethod Algorithm="{sig}"/><ds:Reference URI="#abc"><ds:Transforms><ds:Transform Algorithm="{env}"/><ds:Transform Algorithm="{c14n}"/></ds:Transforms><ds:DigestMethod Algorithm="{digest}"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue></ds:Signature></Root>"##,
            dsig = ns::DSIG,
            c14n = algorithm::EXC_C14N,
            sig = sig,
            env = algorithm::ENVELOPED_SIGNATURE,
            digest = algorithm::SHA256,
        )
    }

    /// Regression: the injected signer and verifier paths compared the
    /// declared `SignatureMethod` URI with the canonical xmlsec spelling, so
    /// a template using the W3C ML-DSA identifier was rejected as an
    /// algorithm mismatch by the signer and reported invalid by the
    /// verifier. Both must accept the alias, keep the declared identifier in
    /// the output, and still reject a different parameter set.
    #[cfg(feature = "post-quantum")]
    #[test]
    fn w3c_ml_dsa_identifier_works_with_injected_signer_and_verifier() {
        use kryptering::{MlDsaVariant as M, SignatureAlgorithm as S};

        let Some(key) = ml_dsa_44_software_key() else {
            return;
        };
        let signer = kryptering::SoftwareSigner::new(S::MlDsa(M::MlDsa44), key.clone())
            .expect("software ML-DSA-44 signer");
        let sign_ctx = DsigContext::new_permissive(bergshamra_keys::KeysManager::new())
            .with_hsm_signer(Box::new(signer));
        let verifier = kryptering::SoftwareVerifier::new(S::MlDsa(M::MlDsa44), key.clone())
            .expect("software ML-DSA-44 verifier");
        let verify_ctx = DsigContext::new_permissive(bergshamra_keys::KeysManager::new())
            .with_hsm_verifier(Box::new(verifier));

        // Text signing path.
        let signed = sign(&sign_ctx, &w3c_pq_template(algorithm::ML_DSA_44_W3C))
            .expect("injected ML-DSA-44 signer must accept the W3C identifier");
        assert!(signed.contains(algorithm::ML_DSA_44_W3C));
        assert!(!signed.contains(algorithm::ML_DSA_44));
        let result = crate::verify::verify(&verify_ctx, &signed).expect("verify must not error");
        assert!(
            result.is_valid(),
            "injected verifier must accept the W3C identifier: {result:?}"
        );

        // Document-native signing path.
        let mut doc = uppsala::parse(&w3c_pq_template(algorithm::ML_DSA_44_W3C))
            .expect("template must parse")
            .into_static();
        sign_document(&sign_ctx, &mut doc)
            .expect("document-native injected signing must accept the W3C identifier");
        let result = crate::verify::verify_document(&verify_ctx, &doc)
            .expect("verify_document must not error");
        assert!(
            result.is_valid(),
            "document-native signature must verify: {result:?}"
        );

        // A different parameter set is still a mismatch on both sides.
        let other = w3c_pq_template(algorithm::ML_DSA_44_W3C)
            .replace(algorithm::ML_DSA_44_W3C, algorithm::ML_DSA_65_W3C);
        let err = sign(&sign_ctx, &other)
            .expect_err("ML-DSA-44 signer must reject an ML-DSA-65 template");
        assert!(matches!(err, Error::UnsupportedAlgorithm(_)), "{err:?}");
        let relabelled = signed.replace(algorithm::ML_DSA_44_W3C, algorithm::ML_DSA_65_W3C);
        let result =
            crate::verify::verify(&verify_ctx, &relabelled).expect("verify must not error");
        assert!(
            !result.is_valid(),
            "relabelled parameter set must not verify"
        );
    }

    #[test]
    fn sign_enveloped_document_with_node_returns_populated_signature_node() {
        let ctx = hmac_signing_context();
        let mut doc = uppsala::parse(r#"<Root ID="abc"><Data>hello</Data></Root>"#)
            .expect("test XML must parse")
            .into_static();
        let options = EnvelopedSignatureOptions::new(
            Some("abc"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );

        let sig_node = sign_enveloped_document_with_node(&ctx, &mut doc, options)
            .expect("document-native enveloped signing should succeed");

        // The returned node is the ds:Signature element that was inserted as
        // the first child of the document element.
        let element = doc
            .element(sig_node)
            .expect("returned node must be an element");
        assert_eq!(element.name.local_name.as_ref(), ns::node::SIGNATURE);
        assert_eq!(element.name.namespace_uri.as_deref(), Some(ns::DSIG));
        let root = doc.document_element().expect("document element");
        assert_eq!(doc.parent(sig_node), Some(root));
        assert_eq!(doc.first_child(root), Some(sig_node));
        assert_eq!(
            find_element(&doc, ns::DSIG, ns::node::SIGNATURE),
            Some(sig_node),
            "the returned node must be the only Signature in the document"
        );

        // The fragment serialized from that node alone is the populated
        // signature, which is what bindings splice into their own DOM.
        let fragment = doc.node_to_xml(sig_node);
        assert!(fragment.starts_with("<ds:Signature"));
        assert!(fragment.ends_with("</ds:Signature>"));
        assert!(!fragment.contains("<ds:DigestValue></ds:DigestValue>"));
        assert!(!fragment.contains("<ds:SignatureValue></ds:SignatureValue>"));
        assert!(!fragment.contains("<Root"));

        let result = crate::verify::verify_document(&ctx, &doc)
            .expect("document-native verify should not error");
        assert!(result.is_valid(), "signed document must verify: {result:?}");
    }

    /// Signing targets the inserted child, while first-signature verification targets the root.
    #[test]
    fn enveloped_xml_preserves_signature_targets() {
        let ctx = hmac_signing_context();
        for (name, binding) in [("s:Signature", "xmlns:s"), ("Signature", "xmlns")] {
            let payload = format!(
                "<{name} {binding}='{ns}'><Data Id='d'/></{name}>",
                ns = ns::DSIG
            );
            // The child ID forces DOM signing. A whole-document reference exercises streaming.
            for reference in [Some("d"), None] {
                let options = EnvelopedSignatureOptions::new(
                    reference,
                    algorithm::HMAC_SHA256,
                    algorithm::SHA256,
                    algorithm::EXC_C14N,
                    None,
                );
                let signed = sign_enveloped_xml(&ctx, &payload, options).unwrap();
                let results = crate::verify::verify_all(&ctx, &signed).unwrap();
                assert_eq!(results.len(), 2);
                assert!(!results[0].is_valid());
                assert!(results[1].is_valid());
                assert!(
                    matches!(crate::verify::verify(&ctx, &signed), Err(Error::MissingElement(name)) if name == "SignedInfo")
                );
            }
        }
    }

    /// Character validity applies even when reference processing discards comments.
    #[test]
    fn excluded_comments_require_xml_characters() {
        let ctx = hmac_signing_context();
        let options = EnvelopedSignatureOptions::new(
            None,
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );
        let payload = "<r><!--valid--></r>";
        let signed = sign_enveloped_xml(&ctx, payload, options.clone()).unwrap();
        assert!(crate::verify::verify(&ctx, &signed).unwrap().is_valid());
        for invalid in ["\0", "\u{ffff}"] {
            assert!(matches!(
                sign_enveloped_xml(&ctx, &payload.replace("valid", invalid), options.clone()),
                Err(Error::XmlParse(_))
            ));
            assert!(matches!(
                crate::verify::verify(
                    &ctx,
                    &signed.replace("<!--valid-->", &format!("<!--{invalid}-->"))
                ),
                Err(Error::XmlParse(_))
            ));
            assert!(matches!(
                bergshamra_c14n::canonicalize(
                    &payload.replace("valid", invalid),
                    C14nMode::Exclusive,
                    None,
                    &[] as &[&str]
                ),
                Err(Error::XmlParse(_))
            ));
        }
    }

    #[test]
    fn sign_enveloped_document_with_node_signs_inserted_node_not_first_signature() {
        // The document element is itself a ds:Signature, so a lookup-based
        // core would find it first (and fail on its missing SignedInfo) while
        // the inserted skeleton stayed empty. The node-targeted core must sign
        // the node it returns.
        let ctx = hmac_signing_context();
        let mut doc = uppsala::parse(
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="outer"><Data ID="abc">hello</Data></ds:Signature>"#,
        )
        .expect("test XML must parse")
        .into_static();
        let options = EnvelopedSignatureOptions::new(
            Some("abc"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );

        let sig_node = sign_enveloped_document_with_node(&ctx, &mut doc, options)
            .expect("the inserted Signature must be signed even behind an earlier one");

        let root = doc.document_element().expect("document element");
        assert_ne!(sig_node, root, "the returned node must be the inserted one");
        assert_eq!(doc.parent(sig_node), Some(root));
        assert_eq!(
            find_element(&doc, ns::DSIG, ns::node::SIGNATURE),
            Some(root),
            "the pre-existing Signature still comes first in document order"
        );

        let fragment = doc.node_to_xml(sig_node);
        assert!(!fragment.contains("<ds:DigestValue></ds:DigestValue>"));
        assert!(!fragment.contains("<ds:SignatureValue></ds:SignatureValue>"));
        assert!(
            !fragment.contains("ID=\"outer\""),
            "fragment must be the inserted signature only"
        );
    }

    #[test]
    fn sign_document_node_keeps_inserted_signature_identity_through_transform_fallback() {
        // An XPath transform is outside the fast path, so this reference goes
        // through the generic pipeline, which serializes and re-parses the
        // document. The enveloped-pattern XPath is executed with the Signature
        // node's index; the inserted signature has a high index in the live
        // arena and a low one after re-parsing, so a stale index removes the
        // wrong subtree and the digest does not verify.
        let ctx = hmac_signing_context();
        let template = r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><ds:XPath>not(ancestor-or-self::ds:Signature)</ds:XPath></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue></ds:Signature>"#;
        let body = r#"<Data ID="abc">hello</Data><More>world</More>"#;

        let mut doc = uppsala::parse(&format!("<Root>{body}</Root>"))
            .expect("test XML must parse")
            .into_static();
        let sig_doc = uppsala::parse(template).expect("template must parse");
        let sig_root = sig_doc.document_element().expect("template root");
        let inserted = doc
            .import_subtree(&sig_doc, sig_root)
            .expect("import must succeed");
        let root = doc.document_element().expect("document element");
        let first = doc.first_child(root).expect("Root has children");
        doc.insert_before(root, inserted, first);
        assert!(
            inserted.index() > first.index(),
            "the inserted node must sit above the original nodes in the arena"
        );

        sign_document_node(&ctx, &mut doc, inserted)
            .expect("signing the inserted node through the generic pipeline must succeed");

        let signed = doc.to_xml();
        let result = crate::verify::verify(&ctx, &signed)
            .expect("verification of the serialized result must not error");
        assert!(result.is_valid(), "signed document must verify: {result:?}");

        // The same template signed from text is the ground truth: the digest
        // over the same content must be byte-identical.
        let from_text = sign(&ctx, &format!("<Root>{template}{body}</Root>"))
            .expect("text-path signing must succeed");
        let digest_of = |xml: &str| {
            let start =
                xml.find("<ds:DigestValue>").expect("DigestValue") + "<ds:DigestValue>".len();
            let end = xml[start..]
                .find("</ds:DigestValue>")
                .expect("DigestValue end")
                + start;
            xml[start..end].to_owned()
        };
        assert_eq!(digest_of(&signed), digest_of(&from_text));
    }

    #[test]
    fn element_path_round_trips_through_serialization() {
        let mut doc = uppsala::parse("<Root><!-- c --><A/>text<B><C/><D/></B></Root>")
            .expect("test XML must parse")
            .into_static();
        let root = doc.document_element().expect("document element");
        let b = doc
            .children(root)
            .into_iter()
            .nth(3)
            .expect("<B> is the fourth child");
        let d = doc.children(b).into_iter().nth(1).expect("<D>");
        assert_eq!(element_path(&doc, d), Some(vec![0, 1, 1]));

        // Mutate so the live arena no longer matches a fresh parse.
        let extra = doc.create_element(QName::local("Z"));
        doc.insert_before(root, extra, doc.first_child(root).expect("first child"));
        let serialized = doc.to_xml();
        let snapshot = uppsala::parse(&serialized).expect("serialized output must parse");
        let mapped = remap_node_into_snapshot(&doc, d, &snapshot).expect("remap must succeed");
        assert_ne!(mapped, d, "indexes differ once the arena was mutated");
        assert_eq!(
            snapshot.element(mapped).map(|e| e.name.local_name.as_ref()),
            Some("D")
        );
        assert_eq!(element_path(&snapshot, mapped), Some(vec![0, 2, 1]));

        let detached = doc.create_element(QName::local("Loose"));
        assert_eq!(element_path(&doc, detached), None);
        assert!(remap_node_into_snapshot(&doc, detached, &snapshot).is_err());
    }

    /// RSA-2048 key with its certificate attached, from the xmlsec test keys.
    fn rsa_cert_signing_context() -> DsigContext {
        let base = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-data/keys/rsa/");
        let key_pem = std::fs::read(format!("{base}rsa-2048-key.pem"))
            .expect("test-data RSA private key PEM must be readable");
        let cert_der = std::fs::read(format!("{base}rsa-2048-cert.der"))
            .expect("test-data RSA certificate must be readable");
        let mut key = bergshamra_keys::loader::load_rsa_private_pem(&key_pem)
            .expect("unencrypted PKCS#8 RSA PEM must load");
        key.usage = bergshamra_keys::KeyUsage::Any;
        key.x509_chain = vec![cert_der];
        let mut keys = bergshamra_keys::KeysManager::new();
        keys.add_key(key);
        DsigContext::new_permissive(keys)
    }

    fn x509_data_of(doc: &Document<'_>, sig: NodeId) -> NodeId {
        let key_info = find_child_element(doc, sig, ns::DSIG, ns::node::KEY_INFO)
            .expect("KeyInfo under Signature");
        find_child_element(doc, key_info, ns::DSIG, ns::node::X509_DATA)
            .expect("X509Data under KeyInfo")
    }

    #[test]
    fn sign_document_node_populates_only_the_target_signatures_x509_data() {
        // Two enveloped signature skeletons with empty X509Data containers.
        // Signing the second must fill the second container and leave the
        // first untouched: the first lies inside the whole-document reference
        // just digested, so touching it after the fact would invalidate the
        // signature, and the target would be left without its certificate.
        let ctx = rsa_cert_signing_context();
        let skeleton = |id: &str| {
            format!(
                r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="{id}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{exc}"/><ds:SignatureMethod Algorithm="{rsa}"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="{env}"/><ds:Transform Algorithm="{exc}"/></ds:Transforms><ds:DigestMethod Algorithm="{sha}"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data></ds:X509Data></ds:KeyInfo></ds:Signature>"#,
                exc = algorithm::EXC_C14N,
                rsa = algorithm::RSA_SHA256,
                env = algorithm::ENVELOPED_SIGNATURE,
                sha = algorithm::SHA256,
            )
        };
        let xml = format!(
            "<Root>{}<Data>hello</Data>{}</Root>",
            skeleton("first"),
            skeleton("second")
        );
        let mut doc = uppsala::parse(&xml)
            .expect("test XML must parse")
            .into_static();
        let signatures = doc.get_elements_by_tag_name(ns::node::SIGNATURE);
        assert_eq!(signatures.len(), 2);
        let (first, second) = (signatures[0], signatures[1]);

        sign_document_node(&ctx, &mut doc, second).expect("signing the second skeleton");

        let is_cert = |doc: &Document<'_>, id: NodeId| {
            doc.element(id).is_some_and(|e| {
                e.name.local_name.as_ref() == ns::node::X509_CERTIFICATE
                    && e.name.namespace_uri.as_deref() == Some(ns::DSIG)
            })
        };
        let target = x509_data_of(&doc, second);
        assert!(
            doc.children(target).into_iter().any(|c| is_cert(&doc, c)),
            "the target signature's X509Data must receive the certificate"
        );
        let other = x509_data_of(&doc, first);
        assert!(
            doc.children(other)
                .into_iter()
                .all(|c| doc.element(c).is_none()),
            "the other signature's X509Data must stay untouched"
        );

        let results = crate::verify::verify_all(&ctx, &doc.to_xml())
            .expect("verify_all must not fail at document level");
        assert_eq!(results.len(), 2);
        assert!(
            results[1].is_valid(),
            "the signed second signature must verify: {:?}",
            results[1]
        );
        assert!(
            !results[0].is_valid(),
            "the unsigned first skeleton is not valid"
        );
    }

    #[test]
    fn sign_document_node_leaves_an_already_populated_target_x509_data_alone() {
        let ctx = rsa_cert_signing_context();
        let xml = format!(
            r#"<Root><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{exc}"/><ds:SignatureMethod Algorithm="{rsa}"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="{env}"/><ds:Transform Algorithm="{exc}"/></ds:Transforms><ds:DigestMethod Algorithm="{sha}"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509SubjectName>CN=preset</ds:X509SubjectName></ds:X509Data></ds:KeyInfo></ds:Signature><Data>hello</Data></Root>"#,
            exc = algorithm::EXC_C14N,
            rsa = algorithm::RSA_SHA256,
            env = algorithm::ENVELOPED_SIGNATURE,
            sha = algorithm::SHA256,
        );
        let mut doc = uppsala::parse(&xml)
            .expect("test XML must parse")
            .into_static();
        let sig = doc.get_elements_by_tag_name(ns::node::SIGNATURE)[0];
        sign_document_node(&ctx, &mut doc, sig).expect("signing must succeed");
        let x509_data = x509_data_of(&doc, sig);
        let children: Vec<String> = doc
            .children(x509_data)
            .into_iter()
            .filter_map(|c| doc.element(c).map(|e| e.name.local_name.to_string()))
            .collect();
        assert_eq!(children, vec!["X509SubjectName".to_string()]);
    }

    #[test]
    fn sign_document_node_rejects_detached_signature_node() {
        // Imported but never attached: the node is a well-formed Signature,
        // yet it is unreachable from the document root. Signing it would
        // canonicalize an empty SignedInfo subset and produce a signature
        // over nothing that can never verify once attached.
        let ctx = hmac_signing_context();
        let mut doc = uppsala::parse(r#"<Root ID="abc"><Data>hello</Data></Root>"#)
            .expect("test XML must parse")
            .into_static();
        let template = r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue></ds:Signature>"#;
        let sig_doc = uppsala::parse(template).expect("template must parse");
        let sig_root = sig_doc.document_element().expect("template root");
        let detached = doc
            .import_subtree(&sig_doc, sig_root)
            .expect("import must succeed");
        assert_eq!(doc.parent(detached), None);
        let before = doc.to_xml();

        let err = sign_document_node(&ctx, &mut doc, detached)
            .expect_err("a detached Signature must be rejected");
        assert!(
            matches!(err, Error::XmlStructure(ref m) if m.contains("not attached")),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            doc.to_xml(),
            before,
            "a rejected target must not modify the document"
        );
        let digest_value = doc
            .descendants(detached)
            .into_iter()
            .find(|&id| {
                doc.element(id)
                    .is_some_and(|e| e.name.local_name.as_ref() == ns::node::DIGEST_VALUE)
            })
            .expect("detached skeleton keeps its DigestValue");
        assert!(
            doc.text_content_deep(digest_value).trim().is_empty(),
            "no digest may be written into the detached skeleton"
        );

        // The same skeleton signs and verifies once attached.
        let root = doc.document_element().expect("document element");
        let first = doc.first_child(root).expect("first child");
        doc.insert_before(root, detached, first);
        sign_document_node(&ctx, &mut doc, detached).expect("attached skeleton signs");
        let result = crate::verify::verify(&ctx, &doc.to_xml()).expect("verify");
        assert!(
            result.is_valid(),
            "attached signature must verify: {result:?}"
        );
    }

    #[test]
    fn sign_document_node_rejects_non_signature_node() {
        let ctx = hmac_signing_context();
        let mut doc = uppsala::parse(r#"<Root ID="abc"><Data>hello</Data></Root>"#)
            .expect("test XML must parse")
            .into_static();
        let root = doc.document_element().expect("document element");

        let err = sign_document_node(&ctx, &mut doc, root)
            .expect_err("a non-Signature target must be rejected");
        assert!(
            matches!(err, Error::XmlStructure(ref m) if m.contains("Signature")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn sign_enveloped_document_accepts_borrowed_input_document() {
        // Regression guard: the document-native signing entry points are
        // lifetime-generic so zero-copy callers can sign in place. The
        // document here borrows a runtime String, so this test fails to
        // compile if a `Document<'static>` requirement is reintroduced in
        // `sign_enveloped_document` or, transitively, `sign_document`.
        let ctx = hmac_signing_context();
        let xml = String::from(r#"<Root ID="abc"><Data>hello</Data></Root>"#);
        let mut doc = uppsala::parse(&xml).expect("test XML must parse");
        let options = EnvelopedSignatureOptions::new(
            Some("abc"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );

        sign_enveloped_document(&ctx, &mut doc, options)
            .expect("signing a document that borrows its input should succeed");

        let signed = doc.to_xml();
        assert!(signed.contains("<ds:Signature"));
        assert!(!signed.contains("<ds:DigestValue></ds:DigestValue>"));
        assert!(!signed.contains("<ds:SignatureValue></ds:SignatureValue>"));

        let result = crate::verify::verify_document(&ctx, &doc)
            .expect("document-native verify should not error");
        assert!(
            result.is_valid(),
            "signed borrowed document must verify: {result:?}"
        );
    }

    #[test]
    fn build_enveloped_signature_from_digest_preserves_inherited_xml_attrs_inclusive() {
        // Direct callers of build_enveloped_signature_from_digest using
        // Inclusive C14N must reproduce ancestor xml:* attributes (like
        // xml:lang="en") so SignedInfo canonicalizes identically when inserted
        // under the root element.
        let ctx = hmac_signing_context();
        let xml = r#"<Root xmlns="urn:example" xml:lang="en" Id="r1"><Data>hello</Data></Root>"#;
        let doc = uppsala::parse(xml).expect("valid XML");
        let root = doc.document_element().unwrap();
        let subset = NodeSet::tree_without_comments(root, &doc);
        let c14n = bergshamra_c14n::canonicalize_doc(
            &doc,
            C14nMode::Inclusive,
            Some(&subset),
            &[] as &[&str],
        )
        .expect("c14n");
        let digest = bergshamra_crypto::digest::digest(algorithm::SHA256, &c14n).expect("digest");

        let options = EnvelopedSignatureOptions::new(
            Some("r1"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::C14N,
            None,
        );
        let sig_xml = build_enveloped_signature_from_digest(
            &ctx,
            &digest,
            &[(String::new(), "urn:example".to_owned())],
            &[("lang".to_owned(), "en".to_owned())],
            options.clone(),
        )
        .expect("build signature fragment");

        let insert_at = xml.find('>').unwrap() + 1;
        let signed = format!("{}{}{}", &xml[..insert_at], sig_xml, &xml[insert_at..]);
        let res = crate::verify::verify(&ctx, &signed).expect("verify");
        assert!(
            res.is_valid(),
            "inclusive C14N fragment with inherited xml:lang must verify: {res:?}"
        );

        // sign_enveloped_xml must also sign and verify cleanly with Inclusive C14N + xml:lang.
        let signed_via_stream = sign_enveloped_xml(&ctx, xml, options).expect("sign_enveloped_xml");
        let res2 = crate::verify::verify(&ctx, &signed_via_stream).expect("verify streamed");
        assert!(
            res2.is_valid(),
            "sign_enveloped_xml with Inclusive C14N + xml:lang must verify: {res2:?}"
        );
    }

    #[test]
    fn fragment_builder_checks_key_info_against_reference_id() {
        let ctx = hmac_signing_context();
        let options = EnvelopedSignatureOptions::new(
            Some("payload"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::C14N,
            Some(r#"<ds:KeyInfo Id="payload"/>"#),
        );
        let digest = [0; 32];
        assert!(matches!(
            build_enveloped_signature_from_digest(&ctx, &digest, &[], &[], options.clone()),
            Err(Error::XmlStructure(msg)) if msg == "duplicate ID: payload"
        ));
        let attrs = [("id".to_owned(), "payload".to_owned())];
        let distinct = EnvelopedSignatureOptions {
            key_info_xml: Some(r#"<ds:KeyInfo Id="other"/>"#),
            ..options
        };
        build_enveloped_signature_from_digest(&ctx, &digest, &[], &attrs, distinct)
            .expect("the payload root may own the referenced xml:id");
    }

    #[test]
    fn sign_enveloped_xml_rejects_duplicate_ids_in_custom_key_info() {
        let mut ctx = hmac_signing_context();
        ctx.add_id_attr("wsu:Id");

        // 1. Custom KeyInfo ID collides with payload root ID.
        let xml = r#"<Root Id="r"><Data>hello</Data></Root>"#;
        let opts_collide = EnvelopedSignatureOptions::new(
            Some("r"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            Some(r#"<ds:KeyInfo Id="r"/>"#),
        );
        let err = sign_enveloped_xml(&ctx, xml, opts_collide)
            .expect_err("payload/KeyInfo duplicate ID must be rejected");
        assert!(
            matches!(err, Error::XmlStructure(ref m) if m.contains("duplicate ID: r")),
            "expected duplicate ID error, got: {err:?}"
        );

        // 2. Duplicate IDs within custom KeyInfo itself.
        let opts_internal_dup = EnvelopedSignatureOptions::new(
            Some("r"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            Some(r#"<ds:KeyInfo Id="k"><ds:KeyName Id="k">name</ds:KeyName></ds:KeyInfo>"#),
        );
        let err2 = sign_enveloped_xml(&ctx, xml, opts_internal_dup)
            .expect_err("duplicate IDs inside KeyInfo must be rejected");
        assert!(
            matches!(err2, Error::XmlStructure(ref m) if m.contains("duplicate ID: k")),
            "expected duplicate ID error, got: {err2:?}"
        );

        // 3. Qualified ID in KeyInfo inheriting namespace prefix from payload root.
        let wsu_xml = r#"<Root xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="r"><Data>hello</Data></Root>"#;
        let opts_wsu_collide = EnvelopedSignatureOptions::new(
            Some("r"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            Some(r#"<ds:KeyInfo wsu:Id="r"/>"#),
        );
        let err3 = sign_enveloped_xml(&ctx, wsu_xml, opts_wsu_collide)
            .expect_err("inherited-prefix wsu:Id collision in KeyInfo must be rejected");
        assert!(
            matches!(err3, Error::XmlStructure(ref m) if m.contains("duplicate ID: r")),
            "expected duplicate ID error, got: {err3:?}"
        );

        // 4. Distinct custom KeyInfo ID succeeds and verifies cleanly.
        let opts_ok = EnvelopedSignatureOptions::new(
            Some("r"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            Some(r#"<ds:KeyInfo Id="ki-1"><ds:KeyName>my-key</ds:KeyName></ds:KeyInfo>"#),
        );
        let signed = sign_enveloped_xml(&ctx, xml, opts_ok).expect("distinct KeyInfo ID signs");
        let res = crate::verify::verify(&ctx, &signed).expect("verify");
        assert!(res.is_valid(), "distinct KeyInfo ID must verify: {res:?}");
    }

    #[test]
    fn sign_enveloped_xml_rejects_malformed_xml_decl_and_qname() {
        let ctx = hmac_signing_context();
        let options = EnvelopedSignatureOptions::new(
            None,
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );
        for bad in [
            "<?xml garbage?><Root><Data>hello</Data></Root>",
            r#"<Root xmlns:p="urn:p"><p:1bad/></Root>"#,
            r#"<Root xmlns:1bad="urn:p"><Data>hello</Data></Root>"#,
        ] {
            let err = sign_enveloped_xml(&ctx, bad, options.clone())
                .expect_err("malformed XML must not be signed");
            assert!(
                matches!(err, Error::XmlParse(_)),
                "expected XmlParse error for {bad}, got: {err:?}"
            );
        }
    }

    #[test]
    fn sign_enveloped_xml_supports_registered_qualified_wsu_id() {
        let mut ctx = hmac_signing_context();
        ctx.add_id_attr("wsu:Id");
        let xml = r#"<soap:Body xmlns:soap="urn:soap" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="body-1"><Data>hello</Data></soap:Body>"#;
        let options = EnvelopedSignatureOptions::new(
            Some("body-1"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );
        let signed = sign_enveloped_xml(&ctx, xml, options.clone()).expect("sign wsu:Id");
        let res = crate::verify::verify(&ctx, &signed).expect("verify wsu:Id");
        assert!(res.is_valid(), "wsu:Id signature must verify: {res:?}");

        // Duplicate wsu:Id in payload must be rejected during signing.
        let dup_xml = r#"<soap:Body xmlns:soap="urn:soap" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="body-1"><Data wsu:Id="body-1">hello</Data></soap:Body>"#;
        let err = sign_enveloped_xml(&ctx, dup_xml, options)
            .expect_err("duplicate wsu:Id must be rejected");
        assert!(
            matches!(err, Error::XmlStructure(ref m) if m.contains("duplicate ID: body-1")),
            "expected duplicate ID error, got: {err:?}"
        );
    }

    const WSU_NS: &str =
        "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";

    /// Regression (differential review 2026-12-09, finding 1): a prefixed
    /// `wsu:Id` is an ID attribute without registration, so it resolves as a
    /// reference target on both the streaming path and the DOM fallback.
    #[test]
    fn unregistered_prefixed_id_resolves_as_reference_target() {
        let ctx = hmac_signing_context();
        let options = EnvelopedSignatureOptions::new(
            Some("b"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );
        // The DOCTYPE forces the DOM signer and the DOM verifier.
        for prolog in ["", "<!DOCTYPE r>"] {
            let xml = format!(r#"{prolog}<r xmlns:wsu="{WSU_NS}" wsu:Id="b"><d>x</d></r>"#);
            let signed = sign_enveloped_xml(&ctx, &xml, options.clone())
                .unwrap_or_else(|e| panic!("sign with prolog {prolog:?}: {e}"));
            let res = crate::verify::verify(&ctx, &signed).expect("verify");
            assert!(res.is_valid(), "prolog {prolog:?}: {res:?}");
        }
    }

    /// Regression (differential review 2026-12-09, finding 1): `Id="a"` on the
    /// signed element and `wsu:Id="a"` on another element is a duplicate ID
    /// for signing and for verification, on the streaming and DOM paths, with
    /// nothing registered. A WS-Security consumer would otherwise be free to
    /// resolve `a` to the second element.
    #[test]
    fn unregistered_prefixed_id_collides_with_unprefixed_id() {
        let ctx = hmac_signing_context();
        let options = EnvelopedSignatureOptions::new(
            Some("a"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );
        let is_dup = |res: Result<_, Error>| matches!(res, Err(Error::XmlStructure(ref m)) if m.contains("duplicate ID: a"));

        for prolog in ["", "<!DOCTYPE r>"] {
            let clean = format!(r#"{prolog}<r xmlns:wsu="{WSU_NS}" Id="a"><d>x</d></r>"#);
            let signed = sign_enveloped_xml(&ctx, &clean, options.clone()).expect("sign clean");
            assert!(crate::verify::verify(&ctx, &signed)
                .expect("verify clean")
                .is_valid());

            // Verification: an added element claims the same value via wsu:Id.
            let wrapped = signed.replace("<d>x</d>", r#"<d>x</d><x wsu:Id="a"/>"#);
            assert_ne!(wrapped, signed);
            assert!(
                is_dup(crate::verify::verify(&ctx, &wrapped).map(|_| ())),
                "verify must reject duplicate (prolog {prolog:?})"
            );

            // Signing: the same payload shape is refused up front.
            let dup = clean.replace("<d>x</d>", r#"<d>x</d><x wsu:Id="a"/>"#);
            assert!(
                is_dup(sign_enveloped_xml(&ctx, &dup, options.clone()).map(|_| ())),
                "sign must reject duplicate (prolog {prolog:?})"
            );
        }
    }

    /// A qualified registration matches on the local name, so a document that
    /// binds the namespace to a different prefix is handled the same way.
    #[test]
    fn registered_qualified_id_is_independent_of_document_prefix() {
        let mut ctx = hmac_signing_context();
        ctx.add_id_attr("wsu:Ref");
        let options = EnvelopedSignatureOptions::new(
            Some("b"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );
        for prolog in ["", "<!DOCTYPE r>"] {
            let xml = format!(r#"{prolog}<r xmlns:u="{WSU_NS}" u:Ref="b"><d>x</d></r>"#);
            let signed = sign_enveloped_xml(&ctx, &xml, options.clone()).expect("sign");
            assert!(crate::verify::verify(&ctx, &signed)
                .expect("verify")
                .is_valid());

            let dup = xml.replace("<d>x</d>", r#"<d Ref="b">x</d>"#);
            let err = sign_enveloped_xml(&ctx, &dup, options.clone())
                .expect_err("duplicate across prefixes must be rejected");
            assert!(
                matches!(err, Error::XmlStructure(ref m) if m.contains("duplicate ID: b")),
                "got: {err:?}"
            );
        }
    }

    /// Regression (differential review 2026-12-09, finding 3): KeyInfo
    /// placeholders are filled the same way whether `sign_enveloped_xml`
    /// streams the payload or falls back to the DOM signer.
    #[test]
    fn sign_enveloped_xml_fills_key_info_placeholders_on_both_paths() {
        let ctx = rsa_cert_signing_context();
        let key_info = r#"<ds:KeyInfo><ds:KeyValue/><dsig11:DEREncodedKeyValue xmlns:dsig11="http://www.w3.org/2009/xmldsig11#"/><ds:X509Data/></ds:KeyInfo>"#;
        let options = EnvelopedSignatureOptions::new(
            None,
            algorithm::RSA_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            Some(key_info),
        );
        let key_info_of = |signed: &str| {
            let start = signed.find("<ds:KeyInfo").expect("KeyInfo start");
            let end = signed.find("</ds:KeyInfo>").expect("KeyInfo end");
            signed[start..end].to_owned()
        };

        let streamed = sign_enveloped_xml(&ctx, "<r><d/></r>", options.clone()).expect("stream");
        let fallback =
            sign_enveloped_xml(&ctx, "<!DOCTYPE r><r><d/></r>", options).expect("DOM fallback");

        for (label, signed) in [("streaming", &streamed), ("DOM fallback", &fallback)] {
            let ki = key_info_of(signed);
            assert!(ki.contains("RSAKeyValue"), "{label}: KeyValue empty: {ki}");
            assert!(
                !ki.contains("DEREncodedKeyValue/>")
                    && !ki.contains("></dsig11:DEREncodedKeyValue"),
                "{label}: DEREncodedKeyValue empty: {ki}"
            );
            assert!(
                ki.contains("X509Certificate"),
                "{label}: X509Data empty: {ki}"
            );
            let res = crate::verify::verify(&ctx, signed).expect("verify");
            assert!(res.is_valid(), "{label}: {res:?}");
        }
        assert_eq!(
            key_info_of(&streamed),
            key_info_of(&fallback),
            "both paths must emit the same KeyInfo"
        );
    }

    /// Regression (PR #58 review): the DOM fallback of `sign_enveloped_xml`
    /// fills KeyInfo placeholders only inside the Signature it inserted.
    /// Population runs after the reference digest is computed, so filling a
    /// placeholder owned by the payload would invalidate the new signature.
    #[test]
    fn sign_enveloped_xml_fallback_leaves_payload_key_info_placeholders_alone() {
        let ctx = rsa_cert_signing_context();
        let body = format!(
            r#"<r xmlns:ds="{dsig}"><ds:KeyValue/><ds:X509Data/><ds:X509Data><ds:X509Certificate/></ds:X509Data><dsig11:DEREncodedKeyValue xmlns:dsig11="{dsig11}"/><d/></r>"#,
            dsig = ns::DSIG,
            dsig11 = ns::DSIG11,
        );
        let without_signature = |signed: &str| {
            let start = signed.find("<ds:Signature").expect("Signature start");
            let end =
                signed.find("</ds:Signature>").expect("Signature end") + "</ds:Signature>".len();
            format!("{}{}", &signed[..start], &signed[end..])
        };

        for key_info in [
            // Default KeyInfo: the generated Signature has no KeyValue or
            // DEREncodedKeyValue, so the first such placeholder in document
            // order belongs to the payload.
            None,
            // No placeholder of any kind in the generated Signature.
            Some("<ds:KeyInfo><ds:KeyName>signer</ds:KeyName></ds:KeyInfo>"),
        ] {
            let options = EnvelopedSignatureOptions::new(
                None,
                algorithm::RSA_SHA256,
                algorithm::SHA256,
                algorithm::EXC_C14N,
                key_info,
            );
            for (label, prolog) in [("streaming", ""), ("DOM fallback", "<!DOCTYPE r>")] {
                let payload = format!("{prolog}{body}");
                let signed = sign_enveloped_xml(&ctx, &payload, options.clone())
                    .unwrap_or_else(|e| panic!("{label} {key_info:?}: {e}"));
                assert_eq!(
                    without_signature(&signed),
                    payload,
                    "{label} {key_info:?}: payload modified after digesting"
                );
                let res = crate::verify::verify(&ctx, &signed).expect("verify");
                assert!(res.is_valid(), "{label} {key_info:?}: {res:?}");
            }
        }
    }

    /// Regression (PR #58 review): an X509Data that holds child templates is
    /// filled by the streaming path exactly as by the DOM fallback.
    #[test]
    fn sign_enveloped_xml_fills_x509_child_templates_on_both_paths() {
        let ctx = rsa_cert_signing_context();
        let key_info_of = |signed: &str| {
            let start = signed.find("<ds:KeyInfo").expect("KeyInfo start");
            let end = signed.find("</ds:KeyInfo>").expect("KeyInfo end");
            signed[start..end].to_owned()
        };
        let text_of = |ki: &str, tag: &str| -> Option<String> {
            let open = format!("<ds:{tag}>");
            let start = ki.find(&open)? + open.len();
            let end = start + ki[start..].find(&format!("</ds:{tag}>"))?;
            Some(ki[start..end].trim().to_owned())
        };

        for key_info in [
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo>",
            "<ds:KeyInfo><ds:X509Data><ds:X509SubjectName/><ds:X509IssuerSerial/><ds:X509SKI/><ds:X509Certificate/></ds:X509Data></ds:KeyInfo>",
        ] {
            let options = EnvelopedSignatureOptions::new(
                None,
                algorithm::RSA_SHA256,
                algorithm::SHA256,
                algorithm::EXC_C14N,
                Some(key_info),
            );
            let streamed =
                sign_enveloped_xml(&ctx, "<r><d/></r>", options.clone()).expect("stream");
            let fallback =
                sign_enveloped_xml(&ctx, "<!DOCTYPE r><r><d/></r>", options).expect("DOM fallback");

            for (label, signed) in [("streaming", &streamed), ("DOM fallback", &fallback)] {
                let ki = key_info_of(signed);
                let cert = text_of(&ki, "X509Certificate");
                assert!(
                    cert.as_deref().is_some_and(|c| c.starts_with("MII")),
                    "{label}: X509Certificate empty: {ki}"
                );
                if key_info.contains("X509SubjectName") {
                    assert!(
                        text_of(&ki, "X509SubjectName").is_some_and(|v| !v.is_empty()),
                        "{label}: X509SubjectName empty: {ki}"
                    );
                    assert!(
                        text_of(&ki, "X509IssuerName").is_some_and(|v| !v.is_empty())
                            && text_of(&ki, "X509SerialNumber").is_some_and(|v| !v.is_empty()),
                        "{label}: X509IssuerSerial empty: {ki}"
                    );
                }
                let res = crate::verify::verify(&ctx, signed).expect("verify");
                assert!(res.is_valid(), "{label}: {res:?}");
            }
            assert_eq!(
                key_info_of(&streamed),
                key_info_of(&fallback),
                "both paths must emit the same KeyInfo"
            );
        }
    }

    /// Regression (gamlastan PR #101 review comment #1): streaming enveloped
    /// signing must enforce `uppsala::parser::DEFAULT_MAX_DEPTH` (128) so it
    /// never signs deeply nested documents that DOM parsers reject.
    #[test]
    fn sign_enveloped_xml_enforces_max_element_depth() {
        let ctx = hmac_signing_context();
        let max_depth = uppsala::parser::DEFAULT_MAX_DEPTH as usize;
        let build_doc = |total_depth: usize| {
            let inner = total_depth - 1;
            let mut xml = String::from(r#"<Root Id="r1">"#);
            for _ in 0..inner {
                xml.push_str("<a>");
            }
            xml.push_str("ok");
            for _ in 0..inner {
                xml.push_str("</a>");
            }
            xml.push_str("</Root>");
            xml
        };

        let options = EnvelopedSignatureOptions::new(
            Some("r1"),
            algorithm::HMAC_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            None,
        );

        let at_cap = build_doc(max_depth);
        let signed = sign_enveloped_xml(&ctx, &at_cap, options.clone())
            .expect("depth == DEFAULT_MAX_DEPTH must be accepted");
        assert!(crate::verify::verify(&ctx, &signed).unwrap().is_valid());

        let over_cap = build_doc(max_depth + 1);
        let err = sign_enveloped_xml(&ctx, &over_cap, options)
            .expect_err("depth > DEFAULT_MAX_DEPTH must be rejected on streaming sign");
        assert!(
            matches!(err, Error::XmlParse(ref m) if m.contains("maximum depth")),
            "expected maximum-depth XmlParse error, got: {err:?}"
        );
    }

    /// Regression (gamlastan PR #101 review comment #2):
    /// 1. Templates with signature-local namespace bindings (such as
    ///    `<sig:Signature xmlns:sig="..."><sig:KeyInfo>`) sign and verify
    ///    cleanly on the DOM template signer when `sig` is not on the root.
    /// 2. When `sig` is declared on the document root, `sign_enveloped_xml`,
    ///    `build_enveloped_signature_from_digest`, and `sign_enveloped_document`
    ///    all resolve `<sig:KeyInfo><sig:X509Data/></sig:KeyInfo>` consistently.
    #[test]
    fn sign_handles_custom_signature_prefix_and_root_key_info_namespace() {
        let ctx = rsa_cert_signing_context();

        // 1. Signature-local prefix (`sig` not declared on `<Root>`).
        let template = concat!(
            r#"<Root Id="r1">"#,
            r#"<sig:Signature xmlns:sig="http://www.w3.org/2000/09/xmldsig#">"#,
            r#"<sig:SignedInfo>"#,
            r#"<sig:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<sig:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
            r##"<sig:Reference URI="#r1">"##,
            r#"<sig:Transforms>"#,
            r#"<sig:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>"#,
            r#"<sig:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"</sig:Transforms>"#,
            r#"<sig:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
            r#"<sig:DigestValue/>"#,
            r#"</sig:Reference>"#,
            r#"</sig:SignedInfo>"#,
            r#"<sig:SignatureValue/>"#,
            r#"<sig:KeyInfo><sig:X509Data/></sig:KeyInfo>"#,
            r#"</sig:Signature>"#,
            r#"<Data>hello</Data>"#,
            r#"</Root>"#,
        );
        let signed_dom = sign(&ctx, template).expect("DOM sign with sig:Signature must succeed");
        assert!(signed_dom.contains("<sig:Signature"));
        assert!(signed_dom.contains("<sig:X509Certificate>"));
        assert!(crate::verify::verify(&ctx, &signed_dom).unwrap().is_valid());

        // 2. Root-declared `sig` prefix inherited by custom `key_info_xml`.
        let root_xml = r#"<Root xmlns:sig="http://www.w3.org/2000/09/xmldsig#" Id="r1"><Data>hello</Data></Root>"#;
        let options = EnvelopedSignatureOptions::new(
            Some("r1"),
            algorithm::RSA_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            Some("<sig:KeyInfo><sig:X509Data/></sig:KeyInfo>"),
        );

        let signed_xml = sign_enveloped_xml(&ctx, root_xml, options.clone())
            .expect("sign_enveloped_xml with root-bound KeyInfo prefix");
        assert!(signed_xml.contains("<sig:X509Certificate>"));
        assert!(crate::verify::verify(&ctx, &signed_xml).unwrap().is_valid());

        let mut doc = uppsala::parse(root_xml).expect("parse root_xml");
        sign_enveloped_document(&ctx, &mut doc, options.clone())
            .expect("sign_enveloped_document with root-bound KeyInfo prefix");
        let signed_doc_xml = doc.to_xml();
        assert!(signed_doc_xml.contains("<sig:X509Certificate>"));
        assert!(crate::verify::verify(&ctx, &signed_doc_xml)
            .unwrap()
            .is_valid());

        let parsed = uppsala::parse(root_xml).expect("parse root_xml");
        let root = parsed.document_element().unwrap();
        let subset = NodeSet::tree_without_comments(root, &parsed);
        let c14n = bergshamra_c14n::canonicalize_doc(
            &parsed,
            C14nMode::Exclusive,
            Some(&subset),
            &[] as &[&str],
        )
        .expect("c14n");
        let digest = bergshamra_crypto::digest::digest(algorithm::SHA256, &c14n).expect("digest");
        let sig_frag = build_enveloped_signature_from_digest(
            &ctx,
            &digest,
            &[(
                "sig".to_owned(),
                "http://www.w3.org/2000/09/xmldsig#".to_owned(),
            )],
            &[],
            options,
        )
        .expect("build_enveloped_signature_from_digest with root-bound KeyInfo prefix");
        assert!(sig_frag.contains("<sig:X509Certificate>"));
        let insert_at = root_xml.find('>').unwrap() + 1;
        let spliced = format!(
            "{}{}{}",
            &root_xml[..insert_at],
            sig_frag,
            &root_xml[insert_at..]
        );
        assert!(crate::verify::verify(&ctx, &spliced).unwrap().is_valid());
    }

    /// Concurrent XML signing with a shared HSM signer across both patterns:
    /// (A) sharing one `Arc<DsigContext>` across threads (zero per-request allocation)
    /// and (B) attaching `Arc::clone(&signer)` to per-request contexts via
    /// `with_shared_hsm_signer`, plus fail-fast algorithm mismatch rejection.
    #[test]
    fn shared_hsm_signer_concurrent_xml_signing_and_fail_fast_mismatch() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingSoftwareSigner {
            inner: kryptering::SoftwareSigner,
            calls: AtomicUsize,
        }

        impl kryptering::Signer for CountingSoftwareSigner {
            fn algorithm(&self) -> kryptering::SignatureAlgorithm {
                self.inner.algorithm()
            }

            fn sign(&self, data: &[u8]) -> kryptering::Result<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.inner.sign(data)
            }
        }

        let key = kryptering::SoftwareKey::from_symmetric_bytes(
            kryptering::KeyAlgorithm::Hmac,
            b"0123456789abcdef0123456789abcdef",
        )
        .expect("HMAC key");
        let alg = kryptering::SignatureAlgorithm::Hmac(kryptering::HashAlgorithm::Sha256);
        let shared_signer = Arc::new(CountingSoftwareSigner {
            inner: kryptering::SoftwareSigner::new(alg, key.clone()).expect("HMAC signer"),
            calls: AtomicUsize::new(0),
        });
        let shared_verifier =
            Arc::new(kryptering::SoftwareVerifier::new(alg, key).expect("HMAC verifier"));

        let shared_ctx = Arc::new(
            DsigContext::new(bergshamra_keys::KeysManager::new())
                .with_shared_hsm_signer(Arc::clone(&shared_signer))
                .with_shared_hsm_verifier(Arc::clone(&shared_verifier)),
        );

        // Fail-fast: algorithm mismatch on `sign_enveloped_xml` must reject
        // before calling the signer (and before streaming a bad payload).
        let mismatch_opts = EnvelopedSignatureOptions::new(
            None,
            algorithm::RSA_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            Some("<ds:KeyInfo/>"),
        );
        let err = sign_enveloped_xml(&shared_ctx, "<NotEvenValidXml", mismatch_opts)
            .expect_err("algorithm mismatch must fail fast before parsing/streaming");
        assert!(
            matches!(err, Error::UnsupportedAlgorithm(_)),
            "expected UnsupportedAlgorithm, got {err:?}"
        );
        assert_eq!(shared_signer.calls.load(Ordering::SeqCst), 0);

        // Pattern A: 4 threads sharing one `Arc<DsigContext>` via `sign_enveloped_xml`.
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let ctx = Arc::clone(&shared_ctx);
            handles.push(std::thread::spawn(move || {
                let doc_id = format!("doc-{tid}");
                let xml = format!(r#"<Doc Id="{doc_id}"><Payload>thread-{tid}</Payload></Doc>"#);
                let opts = EnvelopedSignatureOptions::new(
                    Some(&doc_id),
                    algorithm::HMAC_SHA256,
                    algorithm::SHA256,
                    algorithm::EXC_C14N,
                    Some("<ds:KeyInfo/>"),
                );
                let signed = sign_enveloped_xml(&ctx, &xml, opts).expect("enveloped sign");
                let res = crate::verify::verify(&ctx, &signed).expect("verify");
                assert!(res.is_valid(), "thread {tid} signature invalid: {res:?}");
            }));
        }
        for h in handles {
            h.join().expect("thread panicked");
        }

        // Pattern B: 4 threads creating per-request `DsigContext`s sharing one
        // `Arc<CountingSoftwareSigner>` via `with_shared_hsm_signer`.
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let signer = Arc::clone(&shared_signer);
            let verifier = Arc::clone(&shared_verifier);
            handles.push(std::thread::spawn(move || {
                let ctx = DsigContext::new(bergshamra_keys::KeysManager::new())
                    .with_shared_hsm_signer(signer)
                    .with_shared_hsm_verifier(verifier);
                let req_id = format!("req-{tid}");
                let xml =
                    format!(r#"<Doc Id="{req_id}"><Payload>per-request-{tid}</Payload></Doc>"#);
                let opts = EnvelopedSignatureOptions::new(
                    Some(&req_id),
                    algorithm::HMAC_SHA256,
                    algorithm::SHA256,
                    algorithm::EXC_C14N,
                    Some("<ds:KeyInfo/>"),
                );
                let signed = sign_enveloped_xml(&ctx, &xml, opts).expect("enveloped sign");
                let res = crate::verify::verify(&ctx, &signed).expect("verify");
                assert!(res.is_valid(), "req {tid} signature invalid: {res:?}");
            }));
        }
        for h in handles {
            h.join().expect("thread panicked");
        }

        assert_eq!(shared_signer.calls.load(Ordering::SeqCst), 8);
    }

    /// Regression: `sign_enveloped_document_with_node` must validate an injected
    /// HSM signer's algorithm before mutating the caller's document or invoking
    /// the signer.
    #[test]
    fn sign_enveloped_document_with_node_mismatch_leaves_document_unchanged() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingSigner {
            alg: kryptering::SignatureAlgorithm,
            calls: AtomicUsize,
        }

        impl kryptering::Signer for CountingSigner {
            fn algorithm(&self) -> kryptering::SignatureAlgorithm {
                self.alg
            }

            fn sign(&self, _data: &[u8]) -> kryptering::Result<Vec<u8>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                unreachable!("mismatched signer must never be invoked")
            }
        }

        let signer = Arc::new(CountingSigner {
            alg: kryptering::SignatureAlgorithm::Hmac(kryptering::HashAlgorithm::Sha256),
            calls: AtomicUsize::new(0),
        });
        let ctx = DsigContext::new(bergshamra_keys::KeysManager::new())
            .with_shared_hsm_signer(Arc::clone(&signer));

        let mut doc = uppsala::parse(r#"<Root Id="r1"><Data>unchanged</Data></Root>"#)
            .expect("parse document");
        let before = doc.to_xml();

        let mismatch_opts = EnvelopedSignatureOptions::new(
            Some("r1"),
            algorithm::RSA_SHA256,
            algorithm::SHA256,
            algorithm::EXC_C14N,
            Some("<ds:KeyInfo/>"),
        );
        let err = sign_enveloped_document_with_node(&ctx, &mut doc, mismatch_opts)
            .expect_err("mismatched HSM signer must fail fast");
        assert!(
            matches!(err, Error::UnsupportedAlgorithm(_)),
            "expected UnsupportedAlgorithm, got {err:?}"
        );
        assert_eq!(
            doc.to_xml(),
            before,
            "document must remain unchanged when HSM signer algorithm mismatches"
        );
        assert_eq!(signer.calls.load(Ordering::SeqCst), 0);
    }
}
