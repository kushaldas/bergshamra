//! End-to-end, negative security, and `xmlsec` 1.3.12 interop tests for
//! ML-KEM (FIPS 203) `<xenc:EncryptedKey>` key transport.

#![cfg(all(feature = "post-quantum", feature = "rustcrypto"))]

use crate::{decrypt, encrypt, EncContext};
use base64::Engine as _;
use bergshamra_core::{algorithm, Error};
use bergshamra_keys::{loader, Key, KeysManager};
use kryptering::MlKemVariant;
use std::path::Path;

/// Build a minimal `<EncryptedData>` template using a direct ML-KEM `<EncryptedKey>`.
fn build_ml_kem_template(
    enc_type: &str,
    data_alg: &str,
    kem_alg: &str,
    ek_key_info: &str,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<EncryptedData Id="ED" Type="{enc_type}" xmlns="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <EncryptionMethod Algorithm="{data_alg}"/>
  <ds:KeyInfo>
    <EncryptedKey Id="EK">
      <EncryptionMethod Algorithm="{kem_alg}"/>
      {ek_key_info}
      <CipherData>
        <CipherValue/>
      </CipherData>
    </EncryptedKey>
  </ds:KeyInfo>
  <CipherData>
    <CipherValue/>
  </CipherData>
</EncryptedData>"#
    )
}

/// Extract a public-only key handle from a generated ML-KEM key pair.
fn public_only_from(priv_key: &Key) -> Key {
    let spki = priv_key.to_spki_der().expect("SPKI DER");
    loader::load_spki_der(&spki).expect("load SPKI DER")
}

/// Flip the first byte inside the `<EncryptedKey>`'s `<CipherValue>` while
/// preserving its exact FIPS 203 ciphertext length.
fn flip_first_ek_ciphertext_byte(xml: &str) -> String {
    let ek_start = xml.find("<EncryptedKey").expect("EncryptedKey");
    let cv_open = xml[ek_start..].find("<CipherValue>").expect("CipherValue") + ek_start;
    let content_start = cv_open + "<CipherValue>".len();
    let cv_close = xml[content_start..]
        .find("</CipherValue>")
        .expect("closing CipherValue")
        + content_start;

    let clean: String = xml[content_start..cv_close]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let engine = base64::engine::general_purpose::STANDARD;
    let mut bytes = engine.decode(&clean).expect("decode EK CipherValue");
    bytes[0] ^= 0x80;
    let tampered_b64 = engine.encode(&bytes);

    let mut out = String::with_capacity(xml.len());
    out.push_str(&xml[..content_start]);
    out.push_str(&tampered_b64);
    out.push_str(&xml[cv_close..]);
    out
}

/// Replace the `<EncryptedKey>`'s `<CipherValue>` with arbitrary raw bytes.
fn replace_ek_ciphertext_bytes(xml: &str, replacement_bytes: &[u8]) -> String {
    let ek_start = xml.find("<EncryptedKey").expect("EncryptedKey");
    let cv_open = xml[ek_start..].find("<CipherValue>").expect("CipherValue") + ek_start;
    let content_start = cv_open + "<CipherValue>".len();
    let cv_close = xml[content_start..]
        .find("</CipherValue>")
        .expect("closing CipherValue")
        + content_start;

    let engine = base64::engine::general_purpose::STANDARD;
    let b64 = engine.encode(replacement_bytes);

    let mut out = String::with_capacity(xml.len() + b64.len());
    out.push_str(&xml[..content_start]);
    out.push_str(&b64);
    out.push_str(&xml[cv_close..]);
    out
}

#[test]
fn ml_kem_roundtrip_all_variants_and_ciphers() {
    let cases = [
        (
            MlKemVariant::MlKem512,
            algorithm::ML_KEM_512,
            algorithm::AES128_GCM,
            "http://www.w3.org/2001/04/xmlenc#Content",
            "<Secret>AES-128-GCM via ML-KEM-512</Secret>",
        ),
        (
            MlKemVariant::MlKem768,
            algorithm::ML_KEM_768,
            algorithm::AES192_GCM,
            "http://www.w3.org/2001/04/xmlenc#Element",
            "<Secret>AES-192-GCM via ML-KEM-768</Secret>",
        ),
        (
            MlKemVariant::MlKem1024,
            algorithm::ML_KEM_1024,
            algorithm::AES256_GCM,
            "http://www.w3.org/2001/04/xmlenc#Content",
            "<Secret>AES-256-GCM via ML-KEM-1024</Secret>",
        ),
        (
            MlKemVariant::MlKem768,
            algorithm::ML_KEM_768,
            algorithm::AES256_CBC,
            "http://www.w3.org/2001/04/xmlenc#Element",
            "<Secret>AES-256-CBC via ML-KEM-768</Secret>",
        ),
    ];

    for (variant, kem_uri, data_alg, enc_type, plaintext) in cases {
        let priv_key = loader::generate_ml_kem_key(variant)
            .expect("generate ML-KEM key")
            .with_name("recipient");
        let pub_key = public_only_from(&priv_key).with_name("recipient");

        // Encrypt using public-only key resolved via <KeyName>
        let mut enc_mgr = KeysManager::new();
        enc_mgr.add_key(pub_key);
        let enc_ctx = EncContext::new(enc_mgr);

        let tmpl = build_ml_kem_template(
            enc_type,
            data_alg,
            kem_uri,
            "<ds:KeyInfo><ds:KeyName>recipient</ds:KeyName></ds:KeyInfo>",
        );
        let encrypted =
            encrypt::encrypt(&enc_ctx, &tmpl, plaintext.as_bytes()).expect("ML-KEM encrypt");

        // Decrypt using private key resolved via <KeyName>
        let mut dec_mgr = KeysManager::new();
        dec_mgr.add_key(priv_key);
        let dec_ctx = EncContext::new(dec_mgr);

        let decrypted = decrypt::decrypt(&dec_ctx, &encrypted).expect("ML-KEM decrypt");
        let body = decrypted
            .strip_prefix("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
            .unwrap_or(&decrypted)
            .trim();
        assert_eq!(
            body, plaintext,
            "round-trip mismatch for {kem_uri} + {data_alg}"
        );
    }
}

#[test]
fn ml_kem_encrypt_with_inline_der_encoded_key_value_and_fallback_decrypt() {
    let priv_key = loader::generate_ml_kem_key(MlKemVariant::MlKem768).expect("generate key");
    let spki_b64 =
        base64::engine::general_purpose::STANDARD.encode(priv_key.to_spki_der().expect("SPKI DER"));

    // Encrypt with an empty KeysManager: public key comes solely from inline <DEREncodedKeyValue>
    let enc_ctx = EncContext::new(KeysManager::new());
    let key_info = format!(
        r#"<ds:KeyInfo><dsig11:DEREncodedKeyValue xmlns:dsig11="http://www.w3.org/2009/xmldsig11#">{spki_b64}</dsig11:DEREncodedKeyValue></ds:KeyInfo>"#
    );
    let tmpl = build_ml_kem_template(
        "http://www.w3.org/2001/04/xmlenc#Content",
        algorithm::AES256_GCM,
        algorithm::ML_KEM_768,
        &key_info,
    );
    let plaintext = "inline DEREncodedKeyValue payload";
    let encrypted = encrypt::encrypt(&enc_ctx, &tmpl, plaintext.as_bytes())
        .expect("encrypt with inline DEREncodedKeyValue");

    // Decrypt using unnamed private key via KeysManager::find_ml_kem_private fallback
    let mut dec_mgr = KeysManager::new();
    dec_mgr.add_key(priv_key);
    let dec_ctx = EncContext::new(dec_mgr);
    let decrypted = decrypt::decrypt(&dec_ctx, &encrypted).expect("decrypt with fallback");
    assert_eq!(decrypted, plaintext);
}

#[test]
fn ml_kem_decrypt_via_retrieval_method() {
    let priv_key = loader::generate_ml_kem_key(MlKemVariant::MlKem768).expect("generate key");
    let pub_key = public_only_from(&priv_key);

    // First encrypt normally so we get a valid ML-KEM EncryptedKey + EncryptedData pair
    let mut enc_mgr = KeysManager::new();
    enc_mgr.add_key(pub_key);
    let tmpl = build_ml_kem_template(
        "http://www.w3.org/2001/04/xmlenc#Content",
        algorithm::AES256_GCM,
        algorithm::ML_KEM_768,
        "",
    );
    let plaintext = "retrieval-method payload";
    let encrypted =
        encrypt::encrypt(&EncContext::new(enc_mgr), &tmpl, plaintext.as_bytes()).expect("encrypt");

    // Extract the <EncryptedKey> and <EncryptedData>'s <CipherValue>, then place
    // <EncryptedKey> as a sibling referenced via <ds:RetrievalMethod URI="#EK">
    let ek_start = encrypted.find("<EncryptedKey").unwrap();
    let ek_end = encrypted.find("</EncryptedKey>").unwrap() + "</EncryptedKey>".len();
    let ek_xml = &encrypted[ek_start..ek_end];

    let ed_cv_start = encrypted[ek_end..].find("<CipherValue>").unwrap() + ek_end;
    let ed_cv_end = encrypted[ed_cv_start..].find("</CipherValue>").unwrap()
        + ed_cv_start
        + "</CipherValue>".len();
    let ed_cv_xml = &encrypted[ed_cv_start..ed_cv_end];

    let doc_xml = format!(
        r##"<Root xmlns="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  {ek_xml}
  <EncryptedData Id="ED" Type="http://www.w3.org/2001/04/xmlenc#Content">
    <EncryptionMethod Algorithm="{alg}"/>
    <ds:KeyInfo>
      <ds:RetrievalMethod URI="#EK" Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey"/>
    </ds:KeyInfo>
    <CipherData>{ed_cv_xml}</CipherData>
  </EncryptedData>
</Root>"##,
        alg = algorithm::AES256_GCM,
    );

    let mut dec_mgr = KeysManager::new();
    dec_mgr.add_key(priv_key);
    let decrypted =
        decrypt::decrypt(&EncContext::new(dec_mgr), &doc_xml).expect("decrypt via RetrievalMethod");
    assert!(decrypted.contains(plaintext), "got: {decrypted}");
}

#[test]
fn ml_kem_xmlsec_1_3_12_interop_decrypt_and_roundtrip() {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-data"));
    let enc_dir = root.join("aleksey-xmlenc-01");
    let keys_dir = root.join("keys/ml-kem");

    let vectors = [
        (
            "enc-aes128gcm-kt-ml-kem-512",
            "ml-kem-512",
            "TestKeyName-ml-kem-512",
        ),
        (
            "enc-aes192gcm-kt-ml-kem-768",
            "ml-kem-768",
            "TestKeyName-ml-kem-768",
        ),
        (
            "enc-aes256gcm-kt-ml-kem-1024",
            "ml-kem-1024",
            "TestKeyName-ml-kem-1024",
        ),
        (
            "enc-aes256-kt-ml-kem-512",
            "ml-kem-512",
            "TestKeyName-ml-kem-512",
        ),
        (
            "enc-aes256-kt-ml-kem-768",
            "ml-kem-768",
            "TestKeyName-ml-kem-768",
        ),
        (
            "enc-aes256-kt-ml-kem-1024",
            "ml-kem-1024",
            "TestKeyName-ml-kem-1024",
        ),
    ];

    for (vector_name, key_slug, key_name) in vectors {
        let encrypted_xml = std::fs::read_to_string(enc_dir.join(format!("{vector_name}.xml")))
            .unwrap_or_else(|e| panic!("read {vector_name}.xml: {e}"));
        let expected_plain = std::fs::read_to_string(enc_dir.join(format!("{vector_name}.data")))
            .unwrap_or_else(|e| panic!("read {vector_name}.data: {e}"));
        let template_xml = std::fs::read_to_string(enc_dir.join(format!("{vector_name}.tmpl")))
            .unwrap_or_else(|e| panic!("read {vector_name}.tmpl: {e}"));

        let priv_key = loader::load_key_file(&keys_dir.join(format!("{key_slug}-key.pem")))
            .unwrap_or_else(|e| panic!("load {key_slug}-key.pem: {e}"))
            .with_name(key_name);
        let pub_key = loader::load_key_file(&keys_dir.join(format!("{key_slug}-pubkey.pem")))
            .unwrap_or_else(|e| panic!("load {key_slug}-pubkey.pem: {e}"))
            .with_name(key_name);

        // 1. Decrypt the genuine xmlsec 1.3.12 ciphertext
        let mut dec_mgr = KeysManager::new();
        dec_mgr.add_key(priv_key.clone());
        let decrypted = decrypt::decrypt(&EncContext::new(dec_mgr), &encrypted_xml)
            .unwrap_or_else(|e| panic!("{vector_name}: decrypt xmlsec vector failed: {e}"));
        assert_eq!(
            decrypted.trim(),
            expected_plain.trim(),
            "{vector_name}: decrypted plaintext differs from xmlsec reference"
        );

        // 2. Encrypt using the genuine xmlsec template with public-only key, then decrypt
        let mut enc_mgr = KeysManager::new();
        enc_mgr.add_key(pub_key);
        let re_encrypted = encrypt::encrypt(
            &EncContext::new(enc_mgr),
            &template_xml,
            expected_plain.as_bytes(),
        )
        .unwrap_or_else(|e| panic!("{vector_name}: encrypt with template failed: {e}"));

        let mut dec_mgr2 = KeysManager::new();
        dec_mgr2.add_key(priv_key);
        let roundtripped = decrypt::decrypt(&EncContext::new(dec_mgr2), &re_encrypted)
            .unwrap_or_else(|e| panic!("{vector_name}: decrypt roundtrip failed: {e}"));
        assert_eq!(roundtripped, expected_plain);
    }
}

#[test]
fn ml_kem_negative_tampered_and_malformed_ciphertexts() {
    let priv_key = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate ML-KEM-768")
        .with_name("recipient");
    let pub_key = public_only_from(&priv_key).with_name("recipient");

    let mut enc_mgr = KeysManager::new();
    enc_mgr.add_key(pub_key);
    let tmpl = build_ml_kem_template(
        "http://www.w3.org/2001/04/xmlenc#Content",
        algorithm::AES256_GCM,
        algorithm::ML_KEM_768,
        "<ds:KeyInfo><ds:KeyName>recipient</ds:KeyName></ds:KeyInfo>",
    );
    let encrypted =
        encrypt::encrypt(&EncContext::new(enc_mgr), &tmpl, b"sensitive data").expect("encrypt");

    let mut dec_mgr = KeysManager::new();
    dec_mgr.add_key(priv_key);
    let dec_ctx = EncContext::new(dec_mgr);

    // 1. Bit flip inside well-sized ciphertext: FIPS 203 implicit rejection yields
    //    a pseudorandom CEK, so AES-GCM tag verification MUST fail cleanly.
    let tampered = flip_first_ek_ciphertext_byte(&encrypted);
    assert!(
        decrypt::decrypt(&dec_ctx, &tampered).is_err(),
        "tampered ML-KEM ciphertext must fail AES-GCM authentication"
    );

    // 2. Truncated ML-KEM ciphertext -> rejected with Error::Crypto
    let truncated = replace_ek_ciphertext_bytes(&encrypted, &[0u8; 1087]);
    assert!(
        matches!(
            decrypt::decrypt(&dec_ctx, &truncated),
            Err(Error::Crypto(_))
        ),
        "truncated ML-KEM ciphertext must return Error::Crypto"
    );

    // 3. Oversized ML-KEM ciphertext -> rejected with Error::Crypto
    let oversized = replace_ek_ciphertext_bytes(&encrypted, &[0u8; 1089]);
    assert!(
        matches!(
            decrypt::decrypt(&dec_ctx, &oversized),
            Err(Error::Crypto(_))
        ),
        "oversized ML-KEM ciphertext must return Error::Crypto"
    );
}

#[test]
fn ml_kem_negative_wrong_variant_public_only_decrypt_and_bad_key_name() {
    let priv512 = loader::generate_ml_kem_key(MlKemVariant::MlKem512)
        .expect("generate ML-KEM-512")
        .with_name("k512");
    let priv768 = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate ML-KEM-768")
        .with_name("k768");
    let pub768 = public_only_from(&priv768).with_name("k768");
    let aes_key = loader::load_aes_key(&[0x11u8; 32])
        .expect("AES key")
        .with_name("not-ml-kem");

    let tmpl_768_named = build_ml_kem_template(
        "http://www.w3.org/2001/04/xmlenc#Content",
        algorithm::AES256_GCM,
        algorithm::ML_KEM_768,
        "<ds:KeyInfo><ds:KeyName>k768</ds:KeyName></ds:KeyInfo>",
    );

    // Wrong variant on encrypt (ML-KEM-512 key named "k768" for ML-KEM-768 template)
    let mut wrong_var_enc_mgr = KeysManager::new();
    wrong_var_enc_mgr.add_key(priv512.clone().with_name("k768"));
    assert!(
        encrypt::encrypt(&EncContext::new(wrong_var_enc_mgr), &tmpl_768_named, b"x").is_err(),
        "wrong ML-KEM variant must be rejected on encrypt"
    );

    // Wrong <KeyName> on encrypt (must not fall back to another key)
    let mut missing_name_mgr = KeysManager::new();
    missing_name_mgr.add_key(priv768.clone().with_name("different-name"));
    assert!(
        matches!(
            encrypt::encrypt(&EncContext::new(missing_name_mgr), &tmpl_768_named, b"x"),
            Err(Error::KeyNotFound(_))
        ),
        "unknown KeyName must fail closed on encrypt"
    );

    // Non-ML-KEM key with matching <KeyName> on encrypt
    let tmpl_non_kem = build_ml_kem_template(
        "http://www.w3.org/2001/04/xmlenc#Content",
        algorithm::AES256_GCM,
        algorithm::ML_KEM_768,
        "<ds:KeyInfo><ds:KeyName>not-ml-kem</ds:KeyName></ds:KeyInfo>",
    );
    let mut non_kem_mgr = KeysManager::new();
    non_kem_mgr.add_key(aes_key.clone());
    assert!(
        encrypt::encrypt(&EncContext::new(non_kem_mgr), &tmpl_non_kem, b"x").is_err(),
        "non-ML-KEM key with matching KeyName must be rejected on encrypt"
    );

    // Produce a valid ML-KEM-768 ciphertext for decrypt negative tests
    let mut ok_enc_mgr = KeysManager::new();
    ok_enc_mgr.add_key(pub768.clone());
    let encrypted = encrypt::encrypt(&EncContext::new(ok_enc_mgr), &tmpl_768_named, b"payload")
        .expect("encrypt");

    // Public-only ML-KEM key on decrypt -> rejected
    let mut pub_dec_mgr = KeysManager::new();
    pub_dec_mgr.add_key(pub768);
    assert!(
        decrypt::decrypt(&EncContext::new(pub_dec_mgr), &encrypted).is_err(),
        "public-only ML-KEM key must be rejected on decrypt"
    );

    // Wrong variant on decrypt (ML-KEM-512 key named "k768") -> rejected
    let mut wrong_var_dec_mgr = KeysManager::new();
    wrong_var_dec_mgr.add_key(priv512.with_name("k768"));
    assert!(
        decrypt::decrypt(&EncContext::new(wrong_var_dec_mgr), &encrypted).is_err(),
        "wrong ML-KEM variant must be rejected on decrypt"
    );

    // Wrong <KeyName> on decrypt -> rejected
    let mut wrong_name_dec_mgr = KeysManager::new();
    wrong_name_dec_mgr.add_key(priv768.with_name("other-name"));
    assert!(
        matches!(
            decrypt::decrypt(&EncContext::new(wrong_name_dec_mgr), &encrypted),
            Err(Error::KeyNotFound(_))
        ),
        "unknown KeyName must fail closed on decrypt"
    );

    // Non-ML-KEM key with matching <KeyName> on decrypt -> rejected
    let mut non_kem_dec_mgr = KeysManager::new();
    non_kem_dec_mgr.add_key(aes_key.with_name("k768"));
    assert!(
        decrypt::decrypt(&EncContext::new(non_kem_dec_mgr), &encrypted).is_err(),
        "non-ML-KEM key with matching KeyName must be rejected on decrypt"
    );
}

#[test]
fn ml_kem_negative_multi_recipient_template_fails_closed() {
    let k1 = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate k1")
        .with_name("r1");
    let k2 = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate k2")
        .with_name("r2");

    let mut mgr = KeysManager::new();
    mgr.add_key(k1);
    mgr.add_key(k2);
    let ctx = EncContext::new(mgr);

    let multi_ml_kem_tmpl = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<EncryptedData Id="ED" Type="http://www.w3.org/2001/04/xmlenc#Content" xmlns="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <EncryptionMethod Algorithm="{data_alg}"/>
  <ds:KeyInfo>
    <EncryptedKey Id="EK1">
      <EncryptionMethod Algorithm="{kem_alg}"/>
      <ds:KeyInfo><ds:KeyName>r1</ds:KeyName></ds:KeyInfo>
      <CipherData><CipherValue/></CipherData>
    </EncryptedKey>
    <EncryptedKey Id="EK2">
      <EncryptionMethod Algorithm="{kem_alg}"/>
      <ds:KeyInfo><ds:KeyName>r2</ds:KeyName></ds:KeyInfo>
      <CipherData><CipherValue/></CipherData>
    </EncryptedKey>
  </ds:KeyInfo>
  <CipherData><CipherValue/></CipherData>
</EncryptedData>"#,
        data_alg = algorithm::AES256_GCM,
        kem_alg = algorithm::ML_KEM_768,
    );

    assert!(
        matches!(
            encrypt::encrypt(&ctx, &multi_ml_kem_tmpl, b"secret"),
            Err(Error::Crypto(_))
        ),
        "multi-recipient direct ML-KEM template must fail closed"
    );

    // Also reject a mixed template (one ML-KEM + one AES-KW EncryptedKey)
    let mixed_tmpl = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<EncryptedData Id="ED" Type="http://www.w3.org/2001/04/xmlenc#Content" xmlns="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <EncryptionMethod Algorithm="{data_alg}"/>
  <ds:KeyInfo>
    <EncryptedKey Id="EK1">
      <EncryptionMethod Algorithm="{kem_alg}"/>
      <ds:KeyInfo><ds:KeyName>r1</ds:KeyName></ds:KeyInfo>
      <CipherData><CipherValue/></CipherData>
    </EncryptedKey>
    <EncryptedKey Id="EK2">
      <EncryptionMethod Algorithm="{kw_alg}"/>
      <CipherData><CipherValue/></CipherData>
    </EncryptedKey>
  </ds:KeyInfo>
  <CipherData><CipherValue/></CipherData>
</EncryptedData>"#,
        data_alg = algorithm::AES256_GCM,
        kem_alg = algorithm::ML_KEM_768,
        kw_alg = algorithm::KW_AES256,
    );

    assert!(
        matches!(
            encrypt::encrypt(&ctx, &mixed_tmpl, b"secret"),
            Err(Error::Crypto(_))
        ),
        "mixed ML-KEM + AES-KW multi-recipient template must fail closed"
    );
    for template in [&multi_ml_kem_tmpl, &mixed_tmpl] {
        assert!(matches!(
            decrypt::decrypt(&ctx, template),
            Err(Error::Crypto(msg)) if msg.contains("multi-recipient")
        ));
    }
}

/// Regression test: in a prefixed template without a default namespace, a
/// `<CipherValue>` with a locally declared namespace (such as
/// `<k:CipherValue xmlns:k="http://www.w3.org/2001/04/xmlenc#"/>` or
/// `<CipherValue xmlns="http://www.w3.org/2001/04/xmlenc#"/>`) MUST preserve
/// its namespace declaration so decryption can locate it in the XML-Enc
/// namespace.
#[test]
fn ml_kem_preserves_local_namespace_declaration_on_cipher_value() {
    let priv_key = loader::generate_ml_kem_key(MlKemVariant::MlKem768)
        .expect("generate ML-KEM-768")
        .with_name("prefixed-recipient");
    let pub_key = public_only_from(&priv_key).with_name("prefixed-recipient");

    let mut enc_mgr = KeysManager::new();
    enc_mgr.add_key(pub_key);
    let enc_ctx = EncContext::new(enc_mgr);

    let mut dec_mgr = KeysManager::new();
    dec_mgr.add_key(priv_key);
    let dec_ctx = EncContext::new(dec_mgr);

    let tmpl = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<xenc:EncryptedData Id="ED" Type="http://www.w3.org/2001/04/xmlenc#Content" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <xenc:EncryptionMethod Algorithm="{data_alg}"/>
  <ds:KeyInfo>
    <xenc:EncryptedKey Id="EK">
      <xenc:EncryptionMethod Algorithm="{kem_alg}"/>
      <ds:KeyInfo><ds:KeyName>prefixed-recipient</ds:KeyName></ds:KeyInfo>
      <xenc:CipherData>
        <k:CipherValue xmlns:k="http://www.w3.org/2001/04/xmlenc#"/>
      </xenc:CipherData>
    </xenc:EncryptedKey>
  </ds:KeyInfo>
  <xenc:CipherData>
    <CipherValue xmlns="http://www.w3.org/2001/04/xmlenc#"/>
  </xenc:CipherData>
</xenc:EncryptedData>"#,
        data_alg = algorithm::AES256_GCM,
        kem_alg = algorithm::ML_KEM_768,
    );

    let plaintext = "prefixed template with locally-declared CipherValue namespaces";
    let encrypted =
        encrypt::encrypt(&enc_ctx, &tmpl, plaintext.as_bytes()).expect("encrypt prefixed template");
    assert!(
        encrypted.contains(r#"<k:CipherValue xmlns:k="http://www.w3.org/2001/04/xmlenc#">"#),
        "expected preserved local k:CipherValue namespace declaration, got:\n{encrypted}"
    );
    assert!(
        encrypted.contains("</k:CipherValue>"),
        "expected matching </k:CipherValue>, got:\n{encrypted}"
    );
    assert!(
        encrypted.contains(r#"<CipherValue xmlns="http://www.w3.org/2001/04/xmlenc#">"#),
        "expected preserved local default namespace declaration, got:\n{encrypted}"
    );

    let decrypted = decrypt::decrypt(&dec_ctx, &encrypted).expect("decrypt prefixed template");
    assert_eq!(decrypted, plaintext);
}

/// A usable symmetric key must never mask a direct ML-KEM unwrap error,
/// regardless of its position in KeyInfo.
#[test]
fn ml_kem_decryption_rejects_key_name_and_derived_key_fallbacks() {
    let mut keys = KeysManager::new();
    keys.add_key(
        loader::load_aes_key(&[7; 32])
            .expect("AES key")
            .with_name("aes"),
    );
    let ctx = EncContext::new(keys);
    let derived = format!(
        r#"<DerivedKey xmlns="http://www.w3.org/2009/xmlenc11#">
          <KeyDerivationMethod Algorithm="{}"/>
          <MasterKeyName>aes</MasterKeyName>
        </DerivedKey>"#,
        algorithm::CONCAT_KDF
    );
    let kem = format!(
        r#"<EncryptedKey>
          <EncryptionMethod Algorithm="{}"/>
          <ds:KeyInfo><ds:KeyName>missing</ds:KeyName></ds:KeyInfo>
          <CipherData><CipherValue>AA==</CipherValue></CipherData>
        </EncryptedKey>"#,
        algorithm::ML_KEM_768
    );
    for alternative in ["<ds:KeyName>aes</ds:KeyName>", &derived] {
        let template = format!(
            r#"<EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
              <EncryptionMethod Algorithm="{}"/>
              <ds:KeyInfo>{alternative}</ds:KeyInfo>
              <CipherData><CipherValue/></CipherData>
            </EncryptedData>"#,
            algorithm::AES256_GCM
        );
        let encrypted = encrypt::encrypt(&ctx, &template, b"payload").expect("encrypt");
        assert_eq!(
            decrypt::decrypt(&ctx, &encrypted).expect("control"),
            "payload"
        );
        for both in [format!("{kem}{alternative}"), format!("{alternative}{kem}")] {
            let xml = encrypted.replace(alternative, &both);
            assert!(
                matches!(decrypt::decrypt(&ctx, &xml), Err(Error::KeyNotFound(msg)) if msg.contains("missing"))
            );
            let malformed = xml.replace("AA==", "!");
            assert!(matches!(
                decrypt::decrypt(&ctx, &malformed),
                Err(Error::Base64(_))
            ));
        }
    }
}
