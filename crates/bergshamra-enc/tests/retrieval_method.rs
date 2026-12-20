use bergshamra_enc::{decrypt::decrypt, EncContext};
use bergshamra_keys::{Key, KeyData, KeyUsage, KeysManager};
use kryptering::KeyAlgorithm;

fn context() -> EncContext {
    let mut jed = Key::new(
        KeyData::from_symmetric_bytes(KeyAlgorithm::Aes, b"abcdefghijklmnopqrstuvwxyz012345")
            .unwrap(),
        KeyUsage::Any,
    );
    jed.name = Some("jed".into());
    let mut keys = KeysManager::new();
    keys.add_key(jed);
    EncContext::new(keys)
}

fn document(ids: &[&str]) -> String {
    let methods: String = ids.iter().map(|id| format!(
        r##"<RetrievalMethod Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey" URI="#{id}"/>"##
    )).collect();
    include_str!(
        "../../../test-data/merlin-xmlenc-five/encrypt-element-aes256-cbc-carried-kw-aes256.xml"
    )
    .replace("<KeyName>Foo Key</KeyName>", &methods)
    .replace("<CarriedKeyName>Foo Key</CarriedKeyName>", "")
    .replace(
        "Recipient=\"someone else\"",
        "Id=\"ek-ned\" Recipient=\"someone else\"",
    )
    .replace("Recipient=\"you\"", "Id=\"ek-jed\" Recipient=\"you\"")
}

#[test]
fn decrypt_tries_each_retrieval_method_encrypted_key() {
    let plaintext = decrypt(&context(), &document(&["ek-ned", "ek-jed"])).unwrap();
    assert!(
        plaintext.contains("<Number>1234 567890 12345</Number>"),
        "{plaintext}"
    );
}

#[test]
fn rejects_ambiguous_or_transformed_references() {
    let xml = document(&["ek-ned", "ek-jed"]);
    for invalid in [
        xml.replace("<Items>", "<Items Id=\"ek-jed\">"),
        xml.replace(
            r#"Id="ek-ned""#,
            r#"xmlns:p="urn:test" p:Id="other" Id="ek-ned""#,
        ),
        xml.replace(
            "<Items>",
            r#"<Items xmlns:p="urn:test" p:Id="other" Id="ek-jed">"#,
        ),
        xml.replace(
            "URI=\"#ek-jed\"/>",
            "URI=\"#ek-jed\"><Transforms/></RetrievalMethod>",
        ),
        xml.replace("#EncryptedKey\"", "#EncryptedKeySuffix\""),
    ] {
        assert!(matches!(
            decrypt(&context(), &invalid),
            Err(bergshamra_core::Error::InvalidUri(_))
        ));
    }
}

#[test]
fn failed_retrieval_does_not_use_a_raw_key() {
    let xml = document(&["ek-ned"]).replacen("</KeyInfo>", "<KeyName>jed</KeyName></KeyInfo>", 1);
    assert!(matches!(
        decrypt(&context(), &xml),
        Err(bergshamra_core::Error::Crypto(_))
    ));
}

#[test]
fn retrieval_attempts_each_target_once_until_success() {
    use bergshamra_core::algorithm::KW_AES256;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CountingUnwrapper(Arc<AtomicUsize>);

    impl kryptering::KeyWrapper for CountingUnwrapper {
        fn wrap(&self, _: &[u8]) -> Result<Vec<u8>, kryptering::Error> {
            unreachable!()
        }

        fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, kryptering::Error> {
            self.0.fetch_add(1, Ordering::Relaxed);
            bergshamra_crypto::keywrap::from_uri(KW_AES256)
                .unwrap()
                .unwrap(b"abcdefghijklmnopqrstuvwxyz012345", wrapped)
                .map_err(|err| kryptering::Error::Crypto(err.to_string()))
        }
    }

    let names: Vec<_> = (0..17).map(|i| format!("ned-{i}")).collect();
    let failed: Vec<_> = names.iter().map(String::as_str).collect();
    for (position, expected_calls) in [(Some(0), 1), (Some(17), 18), (None, 17)] {
        let mut ids = failed.clone();
        if let Some(index) = position {
            ids.insert(index, "ek-jed");
        }
        ids.extend_from_within(..);
        let xml = document(&ids);
        let start = xml.find("<EncryptedKey ").unwrap();
        let end = xml.find("</EncryptedKey>").unwrap() + "</EncryptedKey>".len();
        let ned = &xml[start..end];
        let keys: String = names
            .iter()
            .map(|name| ned.replace("ek-ned", name))
            .collect();
        let calls = Arc::new(AtomicUsize::new(0));
        let ctx = context()
            .with_hsm_key_unwrapper(Box::new(CountingUnwrapper(calls.clone())), &[KW_AES256]);
        let result = decrypt(&ctx, &xml.replace(ned, &keys));
        assert_eq!(calls.load(Ordering::Relaxed), expected_calls);
        if position.is_some() {
            assert!(result
                .unwrap()
                .contains("<Number>1234 567890 12345</Number>"));
        } else {
            assert!(matches!(result, Err(bergshamra_core::Error::Crypto(_))));
        }
    }
}

#[test]
fn rejects_mixed_direct_ml_kem_recipients_in_either_order() {
    for ids in [["ek-ned", "ek-jed"], ["ek-jed", "ek-ned"]] {
        let xml = document(&ids).replacen(
            "http://www.w3.org/2001/04/xmlenc#kw-aes256",
            bergshamra_core::algorithm::ML_KEM_768,
            1,
        );
        assert!(matches!(
            decrypt(&context(), &xml),
            Err(bergshamra_core::Error::Crypto(message)) if message.contains("multi-recipient")
        ));
    }
}
