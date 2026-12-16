//! End-to-end, negative security, and `xmlsec` 1.3.12 interop tests for
//! XML-DSig HMAC signatures with ML-KEM (FIPS 203) `<xenc:EncryptedKey>`.

#![cfg(all(feature = "post-quantum", feature = "rustcrypto"))]

use crate::{sign, verify, DsigContext, VerifyResult};
use base64::Engine as _;
use bergshamra_core::{algorithm, Error};
use bergshamra_keys::{loader, Key, KeysManager};
use kryptering::MlKemVariant;
use std::path::Path;

fn public_only_from(priv_key: &Key) -> Key {
    let spki = priv_key.to_spki_der().expect("SPKI DER");
    loader::load_spki_der(&spki).expect("load SPKI DER")
}

fn build_hmac_ml_kem_template(kem_uri: &str, ek_key_info: &str) -> String {
    format!(
        r##"<?xml version="1.0" encoding="UTF-8"?>
<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
  <SignedInfo>
    <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
    <SignatureMethod Algorithm="{hmac_uri}"/>
    <Reference URI="#object">
      <DigestMethod Algorithm="{sha256_uri}"/>
      <DigestValue/>
    </Reference>
  </SignedInfo>
  <SignatureValue/>
  <KeyInfo>
    <enc:EncryptedKey Id="EK" xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
      <enc:EncryptionMethod Algorithm="{kem_uri}"/>
      {ek_key_info}
      <enc:CipherData>
        <enc:CipherValue/>
      </enc:CipherData>
    </enc:EncryptedKey>
  </KeyInfo>
  <Object Id="object">hello post-quantum HMAC</Object>
</Signature>"##,
        hmac_uri = algorithm::HMAC_SHA256,
        sha256_uri = algorithm::SHA256,
    )
}

fn flip_first_ek_ciphertext_byte(xml: &str) -> String {
    let open = xml
        .find("<enc:CipherValue>")
        .expect("enc:CipherValue open tag");
    let content_start = open + "<enc:CipherValue>".len();
    let close = xml[content_start..]
        .find("</enc:CipherValue>")
        .expect("enc:CipherValue close tag")
        + content_start;

    let clean: String = xml[content_start..close]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let engine = base64::engine::general_purpose::STANDARD;
    let mut bytes = engine.decode(&clean).expect("decode CipherValue");
    bytes[0] ^= 0x01;
    let tampered = engine.encode(&bytes);

    let mut out = String::with_capacity(xml.len());
    out.push_str(&xml[..content_start]);
    out.push_str(&tampered);
    out.push_str(&xml[close..]);
    out
}

#[test]
fn ml_kem_hmac_sign_and_verify_all_variants() {
    for (variant, kem_uri) in [
        (MlKemVariant::MlKem512, algorithm::ML_KEM_512),
        (MlKemVariant::MlKem768, algorithm::ML_KEM_768),
        (MlKemVariant::MlKem1024, algorithm::ML_KEM_1024),
    ] {
        let priv_key = loader::generate_ml_kem_key(variant)
            .expect("generate ML-KEM key")
            .with_name("hmac-recipient");
        let pub_key = public_only_from(&priv_key).with_name("hmac-recipient");

        // Sign using only the recipient's ML-KEM public key (no pre-supplied HMAC key)
        let mut sign_mgr = KeysManager::new();
        sign_mgr.add_key(pub_key);
        let tmpl = build_hmac_ml_kem_template(
            kem_uri,
            "<KeyInfo><KeyName>hmac-recipient</KeyName></KeyInfo>",
        );
        let signed = sign::sign(&DsigContext::new_permissive(sign_mgr), &tmpl)
            .unwrap_or_else(|e| panic!("sign {kem_uri}: {e}"));

        // Verify using the recipient's ML-KEM private key
        let mut verify_mgr = KeysManager::new();
        verify_mgr.add_key(priv_key);
        let result = verify::verify(&DsigContext::new_permissive(verify_mgr.clone()), &signed)
            .unwrap_or_else(|e| panic!("verify {kem_uri}: {e}"));
        assert!(
            matches!(result, VerifyResult::Valid { .. }),
            "{kem_uri}: expected valid signature, got {result:?}"
        );

        // Tampered ML-KEM ciphertext -> FIPS 203 implicit rejection -> wrong HMAC key -> Invalid
        let tampered = flip_first_ek_ciphertext_byte(&signed);
        let tampered_result = verify::verify(&DsigContext::new_permissive(verify_mgr), &tampered)
            .expect("verify tampered should return VerifyResult::Invalid");
        assert!(
            matches!(tampered_result, VerifyResult::Invalid { .. }),
            "{kem_uri}: tampered ML-KEM ciphertext must yield VerifyResult::Invalid, got {tampered_result:?}"
        );
    }
}

#[test]
fn ml_kem_hmac_xmlsec_1_3_12_interop_verify_and_roundtrip() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-data"));
    let dsig_dir = root.join("aleksey-xmldsig-01");
    let keys_dir = root.join("keys/ml-kem");

    for (slug, key_name) in [
        ("ml-kem-512", "TestKeyName-ml-kem-512"),
        ("ml-kem-768", "TestKeyName-ml-kem-768"),
        ("ml-kem-1024", "TestKeyName-ml-kem-1024"),
    ] {
        let signed_xml = std::fs::read_to_string(
            dsig_dir.join(format!("enveloping-sha256-hmac-sha256-kt-{slug}.xml")),
        )
        .unwrap_or_else(|e| panic!("read {slug}.xml: {e}"));
        let tmpl_xml = std::fs::read_to_string(
            dsig_dir.join(format!("enveloping-sha256-hmac-sha256-kt-{slug}.tmpl")),
        )
        .unwrap_or_else(|e| panic!("read {slug}.tmpl: {e}"));

        let priv_key = loader::load_key_file(&keys_dir.join(format!("{slug}-key.pem")))
            .unwrap_or_else(|e| panic!("load {slug}-key.pem: {e}"))
            .with_name(key_name);
        let pub_key = loader::load_key_file(&keys_dir.join(format!("{slug}-pubkey.pem")))
            .unwrap_or_else(|e| panic!("load {slug}-pubkey.pem: {e}"))
            .with_name(key_name);

        // 1. Verify genuine xmlsec 1.3.12 ML-KEM HMAC signature
        let mut verify_mgr = KeysManager::new();
        verify_mgr.add_key(priv_key.clone());
        let res = verify::verify(&DsigContext::new_permissive(verify_mgr), &signed_xml)
            .unwrap_or_else(|e| panic!("{slug}: verify xmlsec vector failed: {e}"));
        assert!(
            matches!(res, VerifyResult::Valid { .. }),
            "{slug}: xmlsec vector did not verify: {res:?}"
        );

        // 2. Sign the genuine xmlsec template using public-only key and verify with private key
        let mut sign_mgr = KeysManager::new();
        sign_mgr.add_key(pub_key);
        let our_signed = sign::sign(&DsigContext::new_permissive(sign_mgr), &tmpl_xml)
            .unwrap_or_else(|e| panic!("{slug}: sign xmlsec template failed: {e}"));

        let mut verify_mgr2 = KeysManager::new();
        verify_mgr2.add_key(priv_key);
        let res2 = verify::verify(&DsigContext::new_permissive(verify_mgr2), &our_signed)
            .unwrap_or_else(|e| panic!("{slug}: verify our signed doc failed: {e}"));
        assert!(
            matches!(res2, VerifyResult::Valid { .. }),
            "{slug}: round-trip signature did not verify: {res2:?}"
        );
    }
}

#[test]
fn ml_kem_hmac_multi_recipient_fails_closed() {
    let k1 = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate k1")
        .with_name("r1");
    let k2 = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate k2")
        .with_name("r2");

    let mut mgr = KeysManager::new();
    mgr.add_key(k1);
    mgr.add_key(k2);

    let tmpl = format!(
        r##"<?xml version="1.0" encoding="UTF-8"?>
<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
  <SignedInfo>
    <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
    <SignatureMethod Algorithm="{hmac_uri}"/>
    <Reference URI="#object">
      <DigestMethod Algorithm="{sha256_uri}"/>
      <DigestValue/>
    </Reference>
  </SignedInfo>
  <SignatureValue/>
  <KeyInfo>
    <enc:EncryptedKey Id="EK1" xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
      <enc:EncryptionMethod Algorithm="{kem_uri}"/>
      <KeyInfo><KeyName>r1</KeyName></KeyInfo>
      <enc:CipherData><enc:CipherValue/></enc:CipherData>
    </enc:EncryptedKey>
    <enc:EncryptedKey Id="EK2" xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
      <enc:EncryptionMethod Algorithm="{kem_uri}"/>
      <KeyInfo><KeyName>r2</KeyName></KeyInfo>
      <enc:CipherData><enc:CipherValue/></enc:CipherData>
    </enc:EncryptedKey>
  </KeyInfo>
  <Object Id="object">multi recipient</Object>
</Signature>"##,
        hmac_uri = algorithm::HMAC_SHA256,
        sha256_uri = algorithm::SHA256,
        kem_uri = algorithm::ML_KEM_768,
    );

    assert!(
        matches!(
            sign::sign(&DsigContext::new_permissive(mgr), &tmpl),
            Err(Error::Crypto(_))
        ),
        "multi-recipient ML-KEM HMAC template must fail closed"
    );
}

#[test]
fn ml_kem_key_rejected_as_direct_signature_method_key() {
    let kem_key = loader::generate_ml_kem_key(MlKemVariant::MlKem768).expect("generate key");

    for sig_uri in [
        algorithm::ML_KEM_768,
        algorithm::RSA_SHA256,
        algorithm::ML_DSA_65_W3C,
        algorithm::HMAC_SHA256,
    ] {
        let mut mgr = KeysManager::new();
        mgr.add_key(kem_key.clone());
        let tmpl = format!(
            r##"<?xml version="1.0" encoding="UTF-8"?>
<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
  <SignedInfo>
    <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
    <SignatureMethod Algorithm="{sig_uri}"/>
    <Reference URI="#object">
      <DigestMethod Algorithm="{sha256_uri}"/>
      <DigestValue/>
    </Reference>
  </SignedInfo>
  <SignatureValue/>
  <Object Id="object">cannot sign directly with ML-KEM</Object>
</Signature>"##,
            sha256_uri = algorithm::SHA256,
        );
        assert!(
            sign::sign(&DsigContext::new_permissive(mgr), &tmpl).is_err(),
            "ML-KEM key must be rejected when used directly for SignatureMethod {sig_uri}"
        );
    }
}

/// Regression test: a present ML-KEM `<EncryptedKey>` whose unwrap fails
/// (unknown KeyName, wrong variant, truncated ciphertext, or multi-recipient)
/// MUST propagate the error fail-closed in BOTH verification paths (`verify`
/// fast path and `verify_document` / `verify_all` general path) rather than
/// falling back to an HMAC key loaded first in `KeysManager`.
#[test]
fn ml_kem_hmac_verify_fails_closed_without_falling_back_to_manager_hmac_key() {
    let hmac_key = loader::load_hmac_key(b"fallback-hmac-secret-32-bytes!!!")
        .expect("HMAC key")
        .with_name("hmac-fallback");
    let ml_kem_512 = loader::generate_ml_kem_key(MlKemVariant::MlKem512)
        .expect("ML-KEM-512")
        .with_name("wrong-variant");
    let ml_kem_768 = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("ML-KEM-768")
        .with_name("recipient-768");

    // First produce a genuinely valid HMAC-SHA256 signature under `hmac_key`
    // (no <KeyInfo> yet) so that if verification wrongly fell back to
    // `manager.first_key()`, it WOULD return `VerifyResult::Valid`!
    let base_tmpl = format!(
        r##"<?xml version="1.0" encoding="UTF-8"?>
<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
  <SignedInfo>
    <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
    <SignatureMethod Algorithm="{hmac_uri}"/>
    <Reference URI="#object">
      <DigestMethod Algorithm="{sha256_uri}"/>
      <DigestValue/>
    </Reference>
  </SignedInfo>
  <SignatureValue/>
  <Object Id="object">forged fallback check</Object>
</Signature>"##,
        hmac_uri = algorithm::HMAC_SHA256,
        sha256_uri = algorithm::SHA256,
    );
    let mut sign_mgr = KeysManager::new();
    sign_mgr.add_key(hmac_key.clone());
    let hmac_signed =
        sign::sign(&DsigContext::new_permissive(sign_mgr), &base_tmpl).expect("sign with HMAC");

    let dummy_full_ct_b64 = base64::engine::general_purpose::STANDARD.encode([0x42u8; 1088]);
    let truncated_ct_b64 = base64::engine::general_purpose::STANDARD.encode([0x42u8; 16]);

    let cases = [
        (
            "unknown KeyName",
            format!(
                r#"<KeyInfo>
    <enc:EncryptedKey Id="EK" xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
      <enc:EncryptionMethod Algorithm="{kem_uri}"/>
      <KeyInfo><KeyName>does-not-exist</KeyName></KeyInfo>
      <enc:CipherData><enc:CipherValue>{dummy_full_ct_b64}</enc:CipherValue></enc:CipherData>
    </enc:EncryptedKey>
  </KeyInfo>"#,
                kem_uri = algorithm::ML_KEM_768,
            ),
        ),
        (
            "wrong variant KeyName",
            format!(
                r#"<KeyInfo>
    <enc:EncryptedKey Id="EK" xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
      <enc:EncryptionMethod Algorithm="{kem_uri}"/>
      <KeyInfo><KeyName>wrong-variant</KeyName></KeyInfo>
      <enc:CipherData><enc:CipherValue>{dummy_full_ct_b64}</enc:CipherValue></enc:CipherData>
    </enc:EncryptedKey>
  </KeyInfo>"#,
                kem_uri = algorithm::ML_KEM_768,
            ),
        ),
        (
            "truncated ciphertext",
            format!(
                r#"<KeyInfo>
    <enc:EncryptedKey Id="EK" xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
      <enc:EncryptionMethod Algorithm="{kem_uri}"/>
      <KeyInfo><KeyName>recipient-768</KeyName></KeyInfo>
      <enc:CipherData><enc:CipherValue>{truncated_ct_b64}</enc:CipherValue></enc:CipherData>
    </enc:EncryptedKey>
  </KeyInfo>"#,
                kem_uri = algorithm::ML_KEM_768,
            ),
        ),
        (
            "multi-recipient ML-KEM",
            format!(
                r#"<KeyInfo>
    <enc:EncryptedKey Id="EK1" xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
      <enc:EncryptionMethod Algorithm="{kem_uri}"/>
      <KeyInfo><KeyName>recipient-768</KeyName></KeyInfo>
      <enc:CipherData><enc:CipherValue>{dummy_full_ct_b64}</enc:CipherValue></enc:CipherData>
    </enc:EncryptedKey>
    <enc:EncryptedKey Id="EK2" xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
      <enc:EncryptionMethod Algorithm="{kem_uri}"/>
      <KeyInfo><KeyName>recipient-768</KeyName></KeyInfo>
      <enc:CipherData><enc:CipherValue>{dummy_full_ct_b64}</enc:CipherValue></enc:CipherData>
    </enc:EncryptedKey>
  </KeyInfo>"#,
                kem_uri = algorithm::ML_KEM_768,
            ),
        ),
    ];

    // Place the matching HMAC key FIRST in the manager, followed by ML-KEM keys.
    let mut verify_mgr = KeysManager::new();
    verify_mgr.add_key(hmac_key);
    verify_mgr.add_key(ml_kem_512);
    verify_mgr.add_key(ml_kem_768);

    for (label, key_info_xml) in cases {
        let injected = hmac_signed.replacen(
            "<Object Id=\"object\">",
            &format!("{key_info_xml}\n  <Object Id=\"object\">"),
            1,
        );

        let ctx = DsigContext::new_permissive(verify_mgr.clone());
        assert!(
            verify::verify(&ctx, &injected).is_err(),
            "{label}: verify() fast path must fail closed and not fall back to manager HMAC key"
        );

        let doc = uppsala::parse(&injected).expect("parse injected xml");
        assert!(
            verify::verify_document(&ctx, &doc).is_err(),
            "{label}: verify_document() general path must fail closed and not fall back to manager HMAC key"
        );

        let all = verify::verify_all(&ctx, &injected).expect("verify_all returns per-sig results");
        assert_eq!(all.len(), 1);
        assert!(
            matches!(all[0], VerifyResult::Invalid { .. }),
            "{label}: verify_all() must report Invalid, got {:?}",
            all[0]
        );
    }
}

/// Regression test: an HMAC key derived from an inline ML-KEM `<EncryptedKey>`
/// must be rejected when trust anchors are configured (with
/// `trusted_keys_only = false`, `insecure = false`, and
/// `allow_raw_inline_keyinfo_with_trust_anchors = false`) across BOTH
/// verification paths, and accepted only when the caller explicitly opts in.
#[test]
fn ml_kem_hmac_enforces_trust_anchor_policy_on_both_verify_paths() {
    let priv_key = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate ML-KEM-768")
        .with_name("recipient");
    let pub_key = public_only_from(&priv_key).with_name("recipient");

    let mut sign_mgr = KeysManager::new();
    sign_mgr.add_key(pub_key);
    let tmpl = build_hmac_ml_kem_template(
        algorithm::ML_KEM_768,
        "<KeyInfo><KeyName>recipient</KeyName></KeyInfo>",
    );
    let signed = sign::sign(&DsigContext::new_permissive(sign_mgr), &tmpl).expect("sign");

    let ca_der = std::fs::read(
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-data")).join("keys/cacert.der"),
    )
    .expect("read cacert.der");

    let mut verify_mgr = KeysManager::new();
    verify_mgr.add_key(priv_key);
    verify_mgr.add_trusted_cert(ca_der);

    let doc = uppsala::parse(&signed).expect("parse signed xml");

    // 1. Trust anchors configured, default rejection of raw/inline-derived keys:
    //    both verify() fast path and verify_document() general path MUST reject.
    let anchored_ctx = DsigContext::new_permissive(verify_mgr.clone());
    assert!(
        matches!(verify::verify(&anchored_ctx, &signed), Err(Error::Key(_))),
        "verify() fast path must reject inline-derived ML-KEM HMAC key when trust anchors are configured"
    );
    assert!(
        matches!(
            verify::verify_document(&anchored_ctx, &doc),
            Err(Error::Key(_))
        ),
        "verify_document() general path must reject inline-derived ML-KEM HMAC key when trust anchors are configured"
    );

    // 2. Explicit opt-in via allow_raw_inline_keyinfo_with_trust_anchors = true:
    //    both verification paths accept the signature.
    let opt_in_ctx = DsigContext::new_permissive(verify_mgr.clone())
        .with_allow_raw_inline_keyinfo_with_trust_anchors(true);
    assert!(
        matches!(
            verify::verify(&opt_in_ctx, &signed).expect("verify with opt-in"),
            VerifyResult::Valid { .. }
        ),
        "verify() should accept ML-KEM HMAC with explicit opt-in"
    );
    assert!(
        matches!(
            verify::verify_document(&opt_in_ctx, &doc).expect("verify_document with opt-in"),
            VerifyResult::Valid { .. }
        ),
        "verify_document() should accept ML-KEM HMAC with explicit opt-in"
    );

    // 3. trusted_keys_only = true (DsigContext::new): inline EncryptedKey ignored -> fails.
    let strict_ctx = DsigContext::new(verify_mgr);
    assert!(
        verify::verify(&strict_ctx, &signed).is_err(),
        "trusted_keys_only must not accept inline ML-KEM EncryptedKey"
    );
    assert!(
        verify::verify_document(&strict_ctx, &doc).is_err(),
        "trusted_keys_only verify_document must not accept inline ML-KEM EncryptedKey"
    );
}

/// Regression test: document-native signing APIs (`sign_document`,
/// `sign_enveloped_document`, `sign_enveloped_document_with_node`) and
/// `sign_enveloped_xml` support direct ML-KEM `<EncryptedKey>` HMAC signing.
#[test]
fn ml_kem_hmac_document_native_and_enveloped_signing_apis() {
    let priv_key = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate ML-KEM-768")
        .with_name("doc-recipient");
    let pub_key = public_only_from(&priv_key).with_name("doc-recipient");

    let mut sign_mgr = KeysManager::new();
    sign_mgr.add_key(pub_key);
    let sign_ctx = DsigContext::new_permissive(sign_mgr);

    let mut verify_mgr = KeysManager::new();
    verify_mgr.add_key(priv_key);
    let verify_ctx = DsigContext::new_permissive(verify_mgr);

    // 1. sign_document on an enveloping template
    let tmpl = build_hmac_ml_kem_template(
        algorithm::ML_KEM_768,
        "<KeyInfo><KeyName>doc-recipient</KeyName></KeyInfo>",
    );
    let mut doc = uppsala::parse(&tmpl).expect("parse template");
    sign::sign_document(&sign_ctx, &mut doc).expect("sign_document with ML-KEM");
    assert!(
        matches!(
            verify::verify_document(&verify_ctx, &doc).expect("verify_document"),
            VerifyResult::Valid { .. }
        ),
        "sign_document output must verify via verify_document"
    );
    let serialized = doc.to_xml();
    assert!(
        matches!(
            verify::verify(&verify_ctx, &serialized).expect("verify serialized"),
            VerifyResult::Valid { .. }
        ),
        "sign_document output must verify via verify"
    );

    // 2. sign_enveloped_document & sign_enveloped_document_with_node
    let key_info_xml = format!(
        r#"<ds:KeyInfo><enc:EncryptedKey Id='EK' xmlns:enc="http://www.w3.org/2001/04/xmlenc#"><enc:EncryptionMethod Algorithm="{kem_uri}"/><ds:KeyInfo><ds:KeyName>doc-recipient</ds:KeyName></ds:KeyInfo><enc:CipherData><enc:CipherValue/></enc:CipherData></enc:EncryptedKey></ds:KeyInfo>"#,
        kem_uri = algorithm::ML_KEM_768,
    );
    let opts = sign::EnvelopedSignatureOptions {
        signature_method: algorithm::HMAC_SHA256,
        digest_method: algorithm::SHA256,
        c14n_method: algorithm::EXC_C14N,
        reference_id: Some("payload-1"),
        key_info_xml: Some(&key_info_xml),
    };

    let payload = r#"<Payload Id="payload-1"><Body>document-native ML-KEM</Body></Payload>"#;
    let mut env_doc = uppsala::parse(payload).expect("parse payload");
    sign::sign_enveloped_document(&sign_ctx, &mut env_doc, opts.clone())
        .expect("sign_enveloped_document with ML-KEM");
    assert!(
        matches!(
            verify::verify_document(&verify_ctx, &env_doc).expect("verify enveloped doc"),
            VerifyResult::Valid { .. }
        ),
        "sign_enveloped_document output must verify"
    );
    assert!(
        matches!(
            verify::verify(&verify_ctx, &env_doc.to_xml()).expect("verify enveloped xml"),
            VerifyResult::Valid { .. }
        ),
        "sign_enveloped_document serialized output must verify"
    );

    let mut env_doc2 = uppsala::parse(payload).expect("parse payload");
    let sig_node = sign::sign_enveloped_document_with_node(&sign_ctx, &mut env_doc2, opts.clone())
        .expect("sign_enveloped_document_with_node with ML-KEM");
    assert!(env_doc2.element(sig_node).is_some());
    assert!(
        matches!(
            verify::verify_document(&verify_ctx, &env_doc2).expect("verify enveloped doc2"),
            VerifyResult::Valid { .. }
        ),
        "sign_enveloped_document_with_node output must verify"
    );

    // The streaming builder serializes the signature fragment, normalizing
    // attribute quotes. The DOM fallback splices into the original template.
    let env_xml = sign::sign_enveloped_xml(&sign_ctx, payload, opts.clone())
        .expect("sign_enveloped_xml with ML-KEM");
    assert!(
        env_xml.contains(r#"Id="EK""#),
        "expected streaming signature builder"
    );
    let duplicate = payload.replace("<Body>", r#"<Body Id="EK">"#);
    assert!(matches!(
        sign::sign_enveloped_xml(&sign_ctx, &duplicate, opts),
        Err(Error::XmlStructure(msg)) if msg.contains("duplicate ID")
    ));
    assert!(
        matches!(
            verify::verify(&verify_ctx, &env_xml).expect("verify sign_enveloped_xml"),
            VerifyResult::Valid { .. }
        ),
        "sign_enveloped_xml output must verify"
    );
}

/// Regression test: `<EncryptedKey><CipherValue>` must be populated BEFORE
/// computing `<Reference>` digests so templates containing `Reference URI="#EK"`
/// or `Reference URI="#KI"` produce signatures whose reference digests verify.
#[test]
fn ml_kem_hmac_populates_cipher_value_before_reference_digests() {
    let priv_key = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate ML-KEM-768")
        .with_name("digest-recipient");
    let pub_key = public_only_from(&priv_key).with_name("digest-recipient");

    let mut sign_mgr = KeysManager::new();
    sign_mgr.add_key(pub_key);
    let sign_ctx = DsigContext::new_permissive(sign_mgr);

    let mut verify_mgr = KeysManager::new();
    verify_mgr.add_key(priv_key);
    let verify_ctx = DsigContext::new_permissive(verify_mgr);

    for ref_uri in ["#EK", "#KI"] {
        let tmpl = format!(
            r##"<?xml version="1.0" encoding="UTF-8"?>
<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">
  <SignedInfo>
    <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
    <SignatureMethod Algorithm="{hmac_uri}"/>
    <Reference URI="#object">
      <DigestMethod Algorithm="{sha256_uri}"/>
      <DigestValue/>
    </Reference>
    <Reference URI="{ref_uri}">
      <DigestMethod Algorithm="{sha256_uri}"/>
      <DigestValue/>
    </Reference>
  </SignedInfo>
  <SignatureValue/>
  <KeyInfo Id="KI">
    <enc:EncryptedKey Id="EK" xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
      <enc:EncryptionMethod Algorithm="{kem_uri}"/>
      <KeyInfo><KeyName>digest-recipient</KeyName></KeyInfo>
      <enc:CipherData>
        <enc:CipherValue/>
      </enc:CipherData>
    </enc:EncryptedKey>
  </KeyInfo>
  <Object Id="object">referenced encrypted key</Object>
</Signature>"##,
            hmac_uri = algorithm::HMAC_SHA256,
            sha256_uri = algorithm::SHA256,
            kem_uri = algorithm::ML_KEM_768,
        );

        // String-based signing path
        let signed = sign::sign(&sign_ctx, &tmpl)
            .unwrap_or_else(|e| panic!("sign with Reference {ref_uri}: {e}"));
        assert!(
            matches!(
                verify::verify(&verify_ctx, &signed).expect("verify string-signed"),
                VerifyResult::Valid { .. }
            ),
            "string-signed template referencing {ref_uri} must verify"
        );

        // Document-native signing path
        let mut doc = uppsala::parse(&tmpl).expect("parse template");
        sign::sign_document(&sign_ctx, &mut doc)
            .unwrap_or_else(|e| panic!("sign_document with Reference {ref_uri}: {e}"));
        assert!(
            matches!(
                verify::verify_document(&verify_ctx, &doc).expect("verify doc-signed"),
                VerifyResult::Valid { .. }
            ),
            "document-signed template referencing {ref_uri} must verify"
        );
    }
}

/// Regression test: an empty `<KeyName/>` inside `<EncryptedKey><KeyInfo>` must
/// be treated as absent so inline `<dsig11:DEREncodedKeyValue>` is preferred
/// over manager fallback (matching XML-Enc).
#[test]
fn ml_kem_hmac_empty_key_name_uses_inline_der_encoded_key_value() {
    let target_priv = loader::generate_ml_kem_key(MlKemVariant::MlKem768).expect("target key");
    let other_priv = loader::generate_ml_kem_key(MlKemVariant::MlKem768).expect("other key");
    let target_spki_b64 = base64::engine::general_purpose::STANDARD
        .encode(target_priv.to_spki_der().expect("SPKI DER"));

    let tmpl = build_hmac_ml_kem_template(
        algorithm::ML_KEM_768,
        &format!(
            r#"<KeyInfo><KeyName/><dsig11:DEREncodedKeyValue xmlns:dsig11="http://www.w3.org/2009/xmldsig11#">{target_spki_b64}</dsig11:DEREncodedKeyValue></KeyInfo>"#
        ),
    );

    let mut target_verify_mgr = KeysManager::new();
    target_verify_mgr.add_key(target_priv);
    let target_verify_ctx = DsigContext::new_permissive(target_verify_mgr);

    let mut other_verify_mgr = KeysManager::new();
    other_verify_mgr.add_key(other_priv.clone());
    let other_verify_ctx = DsigContext::new_permissive(other_verify_mgr);

    // Case 1: empty KeysManager -> must succeed using inline DEREncodedKeyValue
    let empty_sign_ctx = DsigContext::new_permissive(KeysManager::new());
    let signed_empty = sign::sign(&empty_sign_ctx, &tmpl)
        .expect("empty KeyName with inline DEREncodedKeyValue should sign with empty manager");
    assert!(matches!(
        verify::verify(&target_verify_ctx, &signed_empty).expect("verify"),
        VerifyResult::Valid { .. }
    ));

    // Case 2: manager has another same-variant key -> must still encapsulate to
    // the inline recipient key, NOT the manager key.
    let mut other_sign_mgr = KeysManager::new();
    other_sign_mgr.add_key(other_priv);
    let other_sign_ctx = DsigContext::new_permissive(other_sign_mgr);
    let signed_with_other = sign::sign(&other_sign_ctx, &tmpl)
        .expect("empty KeyName with inline DEREncodedKeyValue should prefer inline key");
    assert!(matches!(
        verify::verify(&target_verify_ctx, &signed_with_other).expect("verify target"),
        VerifyResult::Valid { .. }
    ));
    assert!(matches!(
        verify::verify(&other_verify_ctx, &signed_with_other).expect("verify other"),
        VerifyResult::Invalid { .. }
    ));

    // Case 3: document-native path with empty KeyName + inline key
    let mut doc = uppsala::parse(&tmpl).expect("parse template");
    sign::sign_document(&other_sign_ctx, &mut doc)
        .expect("sign_document with empty KeyName + inline key");
    assert!(matches!(
        verify::verify_document(&target_verify_ctx, &doc).expect("verify doc target"),
        VerifyResult::Valid { .. }
    ));
}

/// Regression test: locally-declared namespace prefix on `<k:CipherValue xmlns:k="..."/>`
/// inside an ML-KEM XML-DSig template is preserved so verification finds it.
#[test]
fn ml_kem_hmac_preserves_local_namespace_on_cipher_value() {
    let priv_key = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate ML-KEM-768")
        .with_name("local-ns-recipient");
    let pub_key = public_only_from(&priv_key).with_name("local-ns-recipient");

    let tmpl = format!(
        r##"<?xml version="1.0" encoding="UTF-8"?>
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <ds:SignedInfo>
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
    <ds:SignatureMethod Algorithm="{hmac_uri}"/>
    <ds:Reference URI="#object">
      <ds:DigestMethod Algorithm="{sha256_uri}"/>
      <ds:DigestValue/>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue/>
  <ds:KeyInfo>
    <xenc:EncryptedKey Id="EK" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
      <xenc:EncryptionMethod Algorithm="{kem_uri}"/>
      <ds:KeyInfo><ds:KeyName>local-ns-recipient</ds:KeyName></ds:KeyInfo>
      <xenc:CipherData>
        <k:CipherValue xmlns:k="http://www.w3.org/2001/04/xmlenc#"/>
      </xenc:CipherData>
    </xenc:EncryptedKey>
  </ds:KeyInfo>
  <ds:Object Id="object">local ns payload</ds:Object>
</ds:Signature>"##,
        hmac_uri = algorithm::HMAC_SHA256,
        sha256_uri = algorithm::SHA256,
        kem_uri = algorithm::ML_KEM_768,
    );

    let mut sign_mgr = KeysManager::new();
    sign_mgr.add_key(pub_key);
    let signed = sign::sign(&DsigContext::new_permissive(sign_mgr), &tmpl).expect("sign");
    assert!(signed.contains(r#"<k:CipherValue xmlns:k="http://www.w3.org/2001/04/xmlenc#">"#));
    assert!(signed.contains("</k:CipherValue>"));

    let mut verify_mgr = KeysManager::new();
    verify_mgr.add_key(priv_key);
    assert!(matches!(
        verify::verify(&DsigContext::new_permissive(verify_mgr), &signed).expect("verify"),
        VerifyResult::Valid { .. }
    ));
}

/// Returns a named recipient that can sign and verify the same test template.
fn ml_kem_recipient_context() -> DsigContext {
    let mut keys = KeysManager::new();
    keys.add_key(
        loader::generate_ml_kem_key(MlKemVariant::MlKem768)
            .expect("generate ML-KEM-768")
            .with_name("recipient"),
    );
    DsigContext::new_permissive(keys)
}

/// A split name must match in full, even if the first text node is blank.
#[test]
fn ml_kem_hmac_matches_complete_key_name() {
    let ctx = ml_kem_recipient_context();
    let template = build_hmac_ml_kem_template(
        algorithm::ML_KEM_768,
        "<KeyInfo><KeyName>recipient</KeyName></KeyInfo>",
    );
    let signed = sign::sign(&ctx, &template).expect("sign");
    for name in [" <!--split-->unknown", "recipient<![CDATA[-other]]>"] {
        let xml = signed.replace(">recipient<", &format!(">{name}<"));
        let doc = uppsala::parse(&xml).expect("parse split name");
        assert!(matches!(
            verify::verify(&ctx, &xml),
            Err(Error::KeyNotFound(_))
        ));
        assert!(matches!(
            verify::verify_document(&ctx, &doc),
            Err(Error::KeyNotFound(_))
        ));
    }
    let split = signed.replace(">recipient<", ">reci<!--split--><![CDATA[pient]]><");
    assert!(verify::verify(&ctx, &split).expect("split name").is_valid());
}

/// Comments and CDATA may split the base64 data but cannot hide a suffix.
#[test]
fn ml_kem_hmac_decodes_complete_cipher_value() {
    let ctx = ml_kem_recipient_context();
    let template = build_hmac_ml_kem_template(algorithm::ML_KEM_768, "");
    let signed = sign::sign(&ctx, &template).expect("sign");
    let start = signed.find("<enc:CipherValue>").expect("ciphertext") + "<enc:CipherValue>".len();
    let start = signed.len() - signed[start..].trim_start().len();
    let mut split = signed.clone();
    split.insert_str(start + 7, "]]>");
    split.insert_str(start + 3, "<!--split--><![CDATA[");
    let doc = uppsala::parse(&split).expect("parse split ciphertext");
    assert!(verify::verify(&ctx, &split)
        .expect("split ciphertext")
        .is_valid());
    assert!(verify::verify_document(&ctx, &doc)
        .expect("split ciphertext")
        .is_valid());

    let invalid = signed.replace("</enc:CipherValue>", "<!--split-->!</enc:CipherValue>");
    let doc = uppsala::parse(&invalid).expect("parse trailing content");
    assert!(matches!(
        verify::verify(&ctx, &invalid),
        Err(Error::Base64(_))
    ));
    assert!(matches!(
        verify::verify_document(&ctx, &doc),
        Err(Error::Base64(_))
    ));
}

/// A configured signer owns a fixed HMAC key and cannot use the fresh KEM secret.
#[test]
fn ml_kem_hmac_rejects_injected_signer_only_for_kem_templates() {
    let key =
        kryptering::SoftwareKey::from_symmetric_bytes(kryptering::KeyAlgorithm::Hmac, &[7; 32])
            .expect("HMAC key");
    let signer = kryptering::SoftwareSigner::new(
        kryptering::SignatureAlgorithm::Hmac(kryptering::HashAlgorithm::Sha256),
        key,
    )
    .expect("HMAC signer");
    let ctx = ml_kem_recipient_context().with_hsm_signer(Box::new(signer));
    let template = build_hmac_ml_kem_template(algorithm::ML_KEM_768, "");
    let mut doc = uppsala::parse(&template).expect("parse template");
    assert!(matches!(
        sign::sign(&ctx, &template),
        Err(Error::UnsupportedAlgorithm(_))
    ));
    assert!(matches!(
        sign::sign_document(&ctx, &mut doc),
        Err(Error::UnsupportedAlgorithm(_))
    ));

    let mut plain = template.clone();
    plain.replace_range(
        plain.find("<KeyInfo>").expect("KeyInfo")..plain.find("<Object").expect("Object"),
        "",
    );
    sign::sign(&ctx, &plain).expect("plain HMAC with injected signer");
    let mut doc = uppsala::parse(&plain).expect("parse plain template");
    sign::sign_document(&ctx, &mut doc).expect("plain HMAC document with injected signer");
}

/// An unqualified parent cannot identify a recipient for XML Encryption.
#[test]
fn ml_kem_hmac_requires_encrypted_key_namespace() {
    let ctx = ml_kem_recipient_context();
    let template = build_hmac_ml_kem_template(algorithm::ML_KEM_768, "")
        .replace("<enc:EncryptedKey ", r#"<EncryptedKey xmlns="" "#)
        .replace("</enc:EncryptedKey>", "</EncryptedKey>");
    let mut doc = uppsala::parse(&template).expect("parse template");
    assert!(matches!(
        sign::sign(&ctx, &template),
        Err(Error::XmlStructure(_))
    ));
    assert!(matches!(
        sign::sign_document(&ctx, &mut doc),
        Err(Error::XmlStructure(_))
    ));
}

/// Only the direct XML Encryption CipherData/CipherValue can hold the encapsulation.
#[test]
fn ml_kem_hmac_ignores_extension_cipher_values() {
    let ctx = ml_kem_recipient_context();
    let template = build_hmac_ml_kem_template(
        algorithm::ML_KEM_768,
        r#"<KeyInfo xmlns:ext="urn:extension"><ext:CipherValue/><enc:CipherValue/></KeyInfo>"#,
    );
    let signed = sign::sign(&ctx, &template).expect("sign");
    assert!(signed.contains("<ext:CipherValue/><enc:CipherValue/>"));
    assert!(verify::verify(&ctx, &signed).expect("verify").is_valid());
    let mut doc = uppsala::parse(&template).expect("parse template");
    sign::sign_document(&ctx, &mut doc).expect("sign document");
    assert!(verify::verify_document(&ctx, &doc)
        .expect("verify document")
        .is_valid());

    let missing = template.replace("<enc:CipherValue/>", "<CipherValue/>");
    assert!(matches!(
        sign::sign(&ctx, &missing),
        Err(Error::MissingElement(_))
    ));
}
