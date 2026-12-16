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
