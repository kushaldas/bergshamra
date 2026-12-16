#![forbid(unsafe_code)]

//! Post-quantum ML-KEM (FIPS 203) key encapsulation for XML Security.
//!
//! Maps W3C `draft-eastlake-rfc9231bis-xmlsec-uris` (§3.6.9) algorithm URIs to
//! [`kryptering`] KEM operations and handles shared-secret sizing for XML-Enc
//! content-encryption keys and XML-DSig HMAC keys.
//!
//! # Implicit rejection
//!
//! Per FIPS 203 §7.3, decapsulation of a well-sized tampered ciphertext does
//! not return an error — it deterministically returns a pseudorandom 32-byte
//! secret derived from the decapsulation key's rejection seed `z`. Callers must
//! rely on authenticated content encryption (e.g. AES-GCM) or HMAC verification
//! to detect tampering.

use bergshamra_core::{algorithm, Error};
use zeroize::Zeroizing;

#[cfg(feature = "post-quantum")]
use crate::map_kryptering_err;

/// Return `true` if `uri` is one of the W3C ML-KEM algorithm URIs.
pub fn is_ml_kem_uri(uri: &str) -> bool {
    matches!(
        uri,
        algorithm::ML_KEM_512 | algorithm::ML_KEM_768 | algorithm::ML_KEM_1024
    )
}

/// Map a W3C ML-KEM algorithm URI to its [`kryptering::MlKemVariant`].
#[cfg(feature = "post-quantum")]
pub fn variant_from_uri(uri: &str) -> Result<kryptering::MlKemVariant, Error> {
    match uri {
        algorithm::ML_KEM_512 => Ok(kryptering::MlKemVariant::MlKem512),
        algorithm::ML_KEM_768 => Ok(kryptering::MlKemVariant::MlKem768),
        algorithm::ML_KEM_1024 => Ok(kryptering::MlKemVariant::MlKem1024),
        _ => Err(Error::UnsupportedAlgorithm(format!(
            "ML-KEM algorithm: {uri}"
        ))),
    }
}

/// Map a [`kryptering::MlKemVariant`] to its canonical W3C algorithm URI.
#[cfg(feature = "post-quantum")]
pub fn uri_for_variant(variant: kryptering::MlKemVariant) -> &'static str {
    match variant {
        kryptering::MlKemVariant::MlKem512 => algorithm::ML_KEM_512,
        kryptering::MlKemVariant::MlKem768 => algorithm::ML_KEM_768,
        kryptering::MlKemVariant::MlKem1024 => algorithm::ML_KEM_1024,
    }
}

/// Encapsulate a fresh shared secret to an ML-KEM recipient public key.
///
/// Returns `(ciphertext, shared_secret)` where `ciphertext` is the FIPS 203
/// encapsulation ciphertext (768, 1088, or 1568 bytes) and `shared_secret` is
/// the 32-byte uniform shared secret wrapped in [`Zeroizing`].
#[cfg(feature = "post-quantum")]
pub fn encapsulate(
    uri: &str,
    public_key: &kryptering::SoftwareKey,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    use kryptering::Encapsulator as _;

    let variant = variant_from_uri(uri)?;
    let encapsulator = kryptering::SoftwareEncapsulator::new(variant, public_key.clone())
        .map_err(map_kryptering_err)?;
    encapsulator.encapsulate().map_err(map_kryptering_err)
}

/// Encapsulate stub when compiled without the `post-quantum` feature.
#[cfg(not(feature = "post-quantum"))]
pub fn encapsulate(
    uri: &str,
    _public_key: &kryptering::SoftwareKey,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    Err(Error::UnsupportedAlgorithm(format!(
        "ML-KEM requires the post-quantum feature: {uri}"
    )))
}

/// Decapsulate an ML-KEM ciphertext with the recipient's private key.
///
/// Validates exact ciphertext length for the variant before decapsulating.
/// Returns the 32-byte shared secret wrapped in [`Zeroizing`].
#[cfg(feature = "post-quantum")]
pub fn decapsulate(
    uri: &str,
    private_key: &kryptering::SoftwareKey,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    use kryptering::Decapsulator as _;

    let variant = variant_from_uri(uri)?;
    let decapsulator = kryptering::SoftwareDecapsulator::new(variant, private_key.clone())
        .map_err(map_kryptering_err)?;
    decapsulator
        .decapsulate(ciphertext)
        .map_err(map_kryptering_err)
}

/// Decapsulate stub when compiled without the `post-quantum` feature.
#[cfg(not(feature = "post-quantum"))]
pub fn decapsulate(
    uri: &str,
    _private_key: &kryptering::SoftwareKey,
    _ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    Err(Error::UnsupportedAlgorithm(format!(
        "ML-KEM requires the post-quantum feature: {uri}"
    )))
}

/// Derive a content-encryption or HMAC key of `expected_len` bytes from a
/// 32-byte FIPS 203 ML-KEM shared secret.
///
/// Per `xmlsec` 1.3.12 (`src/openssl/kt_mlkem.c`, `src/xmlenc.c`), the uniform
/// 32-byte FIPS 203 shared secret is prefix-truncated to 16 bytes (AES-128),
/// 24 bytes (AES-192 / 3DES), or used in full at 32 bytes (AES-256 / HMAC).
/// Passing `expected_len == 0` returns the full shared secret. Requesting more
/// bytes than `shared_secret.len()` fails closed with [`Error::Crypto`].
pub fn derive_cek_from_shared_secret(
    shared_secret: &[u8],
    expected_len: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if shared_secret.is_empty() {
        return Err(Error::Crypto(
            "ML-KEM shared secret must not be empty".into(),
        ));
    }
    if expected_len == 0 {
        return Ok(Zeroizing::new(shared_secret.to_vec()));
    }
    if expected_len > shared_secret.len() {
        return Err(Error::Crypto(format!(
            "requested key size ({expected_len} bytes) exceeds ML-KEM shared secret size ({} bytes)",
            shared_secret.len()
        )));
    }
    Ok(Zeroizing::new(shared_secret[..expected_len].to_vec()))
}

/// Generate a fresh ML-KEM key pair for the requested parameter set.
#[cfg(feature = "post-quantum")]
pub fn generate_key(variant: kryptering::MlKemVariant) -> Result<kryptering::SoftwareKey, Error> {
    kryptering::generate_ml_kem(variant).map_err(map_kryptering_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_ml_kem_uri_recognizes_all_three_variants() {
        assert!(is_ml_kem_uri(algorithm::ML_KEM_512));
        assert!(is_ml_kem_uri(algorithm::ML_KEM_768));
        assert!(is_ml_kem_uri(algorithm::ML_KEM_1024));
        assert!(!is_ml_kem_uri(algorithm::RSA_OAEP));
        assert!(!is_ml_kem_uri(algorithm::ML_DSA_65_W3C));
        assert!(!is_ml_kem_uri(
            "http://www.w3.org/2026/08/xmldsig-more#ml-kem-256"
        ));
    }

    #[test]
    fn derive_cek_from_shared_secret_sizing_and_bounds() {
        let ss: Vec<u8> = (0u8..32).collect();

        let k16 = derive_cek_from_shared_secret(&ss, 16).expect("16-byte CEK");
        assert_eq!(k16.as_slice(), &ss[..16]);

        let k24 = derive_cek_from_shared_secret(&ss, 24).expect("24-byte CEK");
        assert_eq!(k24.as_slice(), &ss[..24]);

        let k32 = derive_cek_from_shared_secret(&ss, 32).expect("32-byte CEK");
        assert_eq!(k32.as_slice(), &ss[..32]);

        let k_full = derive_cek_from_shared_secret(&ss, 0).expect("0 returns full shared secret");
        assert_eq!(k_full.as_slice(), &ss[..32]);

        assert!(
            matches!(
                derive_cek_from_shared_secret(&ss, 33),
                Err(Error::Crypto(_))
            ),
            "expected > 32 bytes to fail closed with Error::Crypto"
        );
        assert!(
            matches!(
                derive_cek_from_shared_secret(&[], 16),
                Err(Error::Crypto(_))
            ),
            "empty shared secret must fail closed"
        );
    }

    #[cfg(feature = "post-quantum")]
    #[test]
    fn variant_uri_mapping_roundtrip_and_unknown_rejection() {
        use kryptering::MlKemVariant;

        for (uri, variant) in [
            (algorithm::ML_KEM_512, MlKemVariant::MlKem512),
            (algorithm::ML_KEM_768, MlKemVariant::MlKem768),
            (algorithm::ML_KEM_1024, MlKemVariant::MlKem1024),
        ] {
            assert_eq!(variant_from_uri(uri).unwrap(), variant);
            assert_eq!(uri_for_variant(variant), uri);
        }

        assert!(matches!(
            variant_from_uri("http://example.invalid/ml-kem"),
            Err(Error::UnsupportedAlgorithm(_))
        ));
    }

    #[cfg(all(feature = "post-quantum", feature = "rustcrypto"))]
    #[test]
    fn ml_kem_roundtrip_all_variants() {
        use kryptering::MlKemVariant;

        for (variant, expected_ct_len) in [
            (MlKemVariant::MlKem512, 768usize),
            (MlKemVariant::MlKem768, 1088usize),
            (MlKemVariant::MlKem1024, 1568usize),
        ] {
            let uri = uri_for_variant(variant);
            let key = generate_key(variant).expect("generate ML-KEM key");
            let spki = key.export_spki_der().expect("export SPKI");
            let pub_only = kryptering::SoftwareKey::from_post_quantum_der(
                kryptering::PqAlgorithm::MlKem(variant),
                None,
                &spki,
            )
            .expect("import public-only key");

            // Public-only key encapsulates
            let (ct, ss_enc) = encapsulate(uri, &pub_only).expect("encapsulate");
            assert_eq!(ct.len(), expected_ct_len);
            assert_eq!(ss_enc.len(), 32);

            // Private key decapsulates to the same shared secret
            let ss_dec = decapsulate(uri, &key, &ct).expect("decapsulate");
            assert_eq!(ss_enc.as_slice(), ss_dec.as_slice());

            // Public-only key is rejected for decapsulation
            assert!(
                decapsulate(uri, &pub_only, &ct).is_err(),
                "public-only key must be rejected for decapsulate"
            );

            // Truncated ciphertext rejected
            assert!(
                decapsulate(uri, &key, &ct[..ct.len() - 1]).is_err(),
                "truncated ciphertext must be rejected"
            );

            // Oversized ciphertext rejected
            let mut oversized = ct.clone();
            oversized.push(0x00);
            assert!(
                decapsulate(uri, &key, &oversized).is_err(),
                "oversized ciphertext must be rejected"
            );

            // Tampered well-sized ciphertext exercises FIPS 203 implicit rejection
            let mut tampered = ct.clone();
            tampered[0] ^= 0x01;
            let ss_tampered = decapsulate(uri, &key, &tampered)
                .expect("implicit rejection returns pseudorandom 32-byte secret");
            assert_eq!(ss_tampered.len(), 32);
            assert_ne!(
                ss_tampered.as_slice(),
                ss_enc.as_slice(),
                "tampered ciphertext must not recover original shared secret"
            );
        }
    }

    #[cfg(all(feature = "post-quantum", feature = "rustcrypto"))]
    #[test]
    fn ml_kem_variant_mismatch_rejected() {
        use kryptering::MlKemVariant;

        let key512 = generate_key(MlKemVariant::MlKem512).expect("generate ML-KEM-512");
        assert!(
            encapsulate(algorithm::ML_KEM_768, &key512).is_err(),
            "ML-KEM-512 key must be rejected for ML-KEM-768 URI"
        );
        let (ct512, _) = encapsulate(algorithm::ML_KEM_512, &key512).expect("encapsulate 512");
        let key768 = generate_key(MlKemVariant::MlKem768).expect("generate ML-KEM-768");
        assert!(
            decapsulate(algorithm::ML_KEM_512, &key768, &ct512).is_err(),
            "ML-KEM-768 key must be rejected for ML-KEM-512 URI"
        );
    }

    #[cfg(not(feature = "post-quantum"))]
    #[test]
    fn ml_kem_disabled_without_post_quantum_feature() {
        let dummy = kryptering::SoftwareKey::from_symmetric_bytes(
            kryptering::KeyAlgorithm::Aes,
            &[0u8; 16],
        )
        .expect("dummy key");
        assert!(matches!(
            encapsulate(algorithm::ML_KEM_768, &dummy),
            Err(Error::UnsupportedAlgorithm(_))
        ));
        assert!(matches!(
            decapsulate(algorithm::ML_KEM_768, &dummy, &[0u8; 1088]),
            Err(Error::UnsupportedAlgorithm(_))
        ));
    }
}
