use bergshamra_enc::{
    decrypt::{decrypt, decrypt_with_carried_key},
    encrypt::encrypt,
    EncContext,
};
use bergshamra_keys::{Key, KeyData, KeyUsage, KeysManager};
use kryptering::KeyAlgorithm;

const JED: (&str, &[u8]) = ("jed", b"abcdefghijklmnopqrstuvwxyz012345");
const OTHER: (&str, &[u8]) = ("other", &[7; 32]);

fn context_with(named_keys: &[(&str, &[u8])]) -> EncContext {
    let mut keys = KeysManager::new();
    for (name, bytes) in named_keys {
        let mut key = Key::new(
            KeyData::from_symmetric_bytes(KeyAlgorithm::Aes, bytes).unwrap(),
            KeyUsage::Any,
        );
        key.name = Some((*name).into());
        keys.add_key(key);
    }
    EncContext::new(keys)
}

fn context() -> EncContext {
    context_with(&[JED])
}

const MERLIN: &str = include_str!(
    "../../../test-data/merlin-xmlenc-five/encrypt-element-aes256-cbc-carried-kw-aes256.xml"
);

fn document(ids: &[&str]) -> String {
    let methods: String = ids.iter().map(|id| format!(
        r##"<RetrievalMethod Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey" URI="#{id}"/>"##
    )).collect();
    MERLIN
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

#[test]
fn selects_one_merlin_recipient_only_when_requested() {
    let ctx = context();
    assert!(decrypt(&ctx, MERLIN).is_err());
    let plaintext = decrypt_with_carried_key(&ctx, MERLIN, &["alias", "you"]).unwrap();
    assert!(String::from_utf8(plaintext)
        .unwrap()
        .contains("<Number>1234 567890 12345</Number>"));
    for recipients in [&[][..], &["other"], &["you", "someone else"]] {
        assert!(matches!(
            decrypt_with_carried_key(&ctx, MERLIN, recipients),
            Err(bergshamra_core::Error::Key(_))
        ));
    }
}

#[test]
fn binds_sibling_keys_to_the_authenticated_wrapper_and_data() {
    let xml = MERLIN
        .replace(
            "  <KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n    <EncryptedKey",
            "  <EncryptedKey",
        )
        .replace("  </KeyInfo>\n</PurchaseOrder>", "</PurchaseOrder>")
        .replace("<EncryptedData ", "<EncryptedData Id=\"data\" ")
        .replace(
            "<CarriedKeyName>",
            r##"<ReferenceList><DataReference URI="#data"/></ReferenceList><CarriedKeyName>"##,
        );
    let ctx = context();
    let decrypt = |input: &str| decrypt_with_carried_key(&ctx, input, &["you"]);
    assert!(decrypt(&xml).is_ok());
    for invalid in [
        xml.replace("#data", "#other"),
        xml.replace("#data", "https://example.org/#data"),
        xml.replace("<Items>", "<Items ID=\"data\">"),
        xml.replace("Id=\"data\"", "xmlns:p=\"urn:test\" p:Id=\"data\""),
        xml.replace("<EncryptedKey ", "<Other><EncryptedKey ")
            .replace("</EncryptedKey>", "</EncryptedKey></Other>"),
        xml.replace(
            "<Items>",
            "<EncryptedData xmlns=\"http://www.w3.org/2001/04/xmlenc#\"/><Items>",
        ),
    ] {
        assert!(decrypt(&invalid).is_err(), "{invalid}");
    }
}

#[test]
fn rejects_ambiguous_or_unmatched_carried_keys() {
    let ctx = context();
    for invalid in [
        MERLIN.replace("Recipient=\"you\"", ""),
        MERLIN.replace(
            "Recipient=\"you\"",
            "xmlns:p=\"urn:test\" p:Recipient=\"you\"",
        ),
        MERLIN.replace("someone else", "you"),
        MERLIN.replace("<KeyName>Foo Key", "<KeyName> Foo Key"),
        MERLIN.replace("Foo Key", " "),
        MERLIN.replace(
            "<CarriedKeyName>",
            "<CarriedKeyName>other</CarriedKeyName><CarriedKeyName>",
        ),
        MERLIN.replace("<KeyName>Foo Key", "<KeyName>jed</KeyName><KeyName>Foo Key"),
        MERLIN.replace("<KeyName>Foo Key", "<KeyName><nested>Foo</nested> Key"),
        MERLIN.replace(
            "<KeyName>Foo Key",
            "<RetrievalMethod URI=\"#key\"/><KeyName>Foo Key",
        ),
    ] {
        assert!(
            matches!(
                decrypt_with_carried_key(&ctx, &invalid, &["you"]),
                Err(bergshamra_core::Error::Key(_))
            ),
            "{invalid}"
        );
    }
}

#[test]
fn unwraps_with_the_named_aes_key_among_keys_of_the_same_size() {
    let ctx = context_with(&[OTHER, JED]);
    let plaintext = decrypt_with_carried_key(&ctx, MERLIN, &["you"]).unwrap();
    assert!(String::from_utf8(plaintext)
        .unwrap()
        .contains("<Number>1234 567890 12345</Number>"));
    assert!(decrypt(&ctx, &document(&["ek-jed"])).is_ok());
}

#[test]
fn unwraps_with_a_key_of_the_right_size_when_the_name_does_not_match() {
    let unnamed_match = context_with(&[("alias", JED.1)]);
    let wrong_size = context_with(&[("jed", &[7; 16]), ("alias", JED.1)]);
    for ctx in [unnamed_match, wrong_size] {
        assert!(decrypt_with_carried_key(&ctx, MERLIN, &["you"]).is_ok());
    }
}

#[test]
fn wraps_with_the_named_aes_key_among_keys_of_the_same_size() {
    let template = r#"<EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element"><EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><EncryptedKey xmlns="http://www.w3.org/2001/04/xmlenc#"><EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes256"/><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><KeyName>jed</KeyName></KeyInfo><CipherData><CipherValue/></CipherData></EncryptedKey></KeyInfo><CipherData><CipherValue/></CipherData></EncryptedData>"#;
    let encrypted = encrypt(
        &context_with(&[OTHER, JED]),
        template,
        b"<secret>value</secret>",
    )
    .unwrap();
    assert!(decrypt(&context(), &encrypted)
        .unwrap()
        .contains("<secret>value</secret>"));
}

#[test]
fn matches_id_attributes_by_local_name() {
    let xml = document(&["ek-jed"]);
    let mut ctx = context();
    ctx.add_id_attr("p:Ref");

    let repeated = xml.replace(
        r#"Id="ek-jed""#,
        r#"xmlns:p="urn:test" Id="ek-jed" p:Id="ek-jed""#,
    );
    assert!(decrypt(&ctx, &repeated).is_ok());

    let duplicate = xml.replace("<Items>", r#"<Items xmlns:q="urn:test" q:Ref="ek-jed">"#);
    assert!(matches!(
        decrypt(&ctx, &duplicate),
        Err(bergshamra_core::Error::InvalidUri(_))
    ));
}

const MERLIN_CIPHER_REFERENCE: &str =
    include_str!("../../../test-data/merlin-xmlenc-five/encrypt-element-aes192-cbc-ref.xml");

fn cipher_reference_context() -> EncContext {
    let mut ctx = context_with(&[("jeb", b"abcdefghijklmnopqrstuvwx")]);
    ctx.add_id_attr("p:Ref");
    ctx
}

#[test]
fn rejects_an_ambiguous_cipher_reference() {
    let ctx = cipher_reference_context();
    let start = MERLIN_CIPHER_REFERENCE.find("<Transform xmlns=").unwrap();
    let end = MERLIN_CIPHER_REFERENCE.find("</Transform>").unwrap() + "</Transform>".len();
    let xml = MERLIN_CIPHER_REFERENCE
        .replace(&MERLIN_CIPHER_REFERENCE[start..end], "")
        .replace("URI=\"\"", "URI=\"#example1\"");
    let with_later_ref = |value: &str| {
        xml.replace(
            "</PurchaseOrder>",
            &format!(r#"<Note xmlns:q="urn:test" q:Ref="{value}"/></PurchaseOrder>"#),
        )
    };
    assert!(decrypt(&ctx, &with_later_ref("unrelated")).is_ok());
    assert!(matches!(
        decrypt(&ctx, &with_later_ref("example1")),
        Err(bergshamra_core::Error::InvalidUri(_))
    ));
}

#[test]
fn cipher_reference_xpath_requires_the_named_attribute() {
    let ctx = cipher_reference_context();
    assert!(decrypt(&ctx, MERLIN_CIPHER_REFERENCE).is_ok());
    let earlier_qualified_id = MERLIN_CIPHER_REFERENCE.replace(
        "<Items>",
        r#"<CipherValue xmlns="http://www.example.org/repository" xmlns:q="urn:test" q:Id="example1">!</CipherValue><Items>"#,
    );
    assert!(decrypt(&ctx, &earlier_qualified_id).is_ok());
    let xml = MERLIN_CIPHER_REFERENCE.replace(
        "repository\" Id=\"example1\"",
        "repository\" xmlns:q=\"urn:test\" q:Ref=\"example1\"",
    );
    assert_ne!(xml, MERLIN_CIPHER_REFERENCE);
    assert!(matches!(
        decrypt(&ctx, &xml),
        Err(bergshamra_core::Error::Transform(_))
    ));
}
