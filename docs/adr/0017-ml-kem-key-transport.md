# ADR-0017: ML-KEM (FIPS 203) Direct `<xenc:EncryptedKey>` Key Transport

**Date:** 2026-12-15
**Status:** Accepted
**Deciders:** Kushal Das
**Related:** `draft-eastlake-rfc9231bis-xmlsec-uris` (§3.6.9), NIST FIPS 203, `xmlsec` 1.3.12, `kryptering 0.8.3`

---

## Context

NIST standardized **ML-KEM** (Module-Lattice-Based Key-Encapsulation Mechanism)
in **FIPS 203** (August 2024) with three parameter sets: `ML-KEM-512` (NIST
security category 1), `ML-KEM-768` (category 3), and `ML-KEM-1024` (category 5).

In the XML Security ecosystem:

- **`draft-eastlake-rfc9231bis-xmlsec-uris-11` §3.6.9** defines W3C algorithm
  identifiers for ML-KEM key encapsulation under the
  `http://www.w3.org/2026/08/xmldsig-more#` namespace.
- **`xmlsec` 1.3.12** implements direct ML-KEM `<xenc:EncryptedKey>` transport
  for both XML Encryption (content encryption with AES-128/192/256-GCM and
  AES-128/192/256-CBC) and XML Digital Signatures (ephemeral HMAC-SHA256
  signing keys carried in `<ds:KeyInfo><xenc:EncryptedKey>`).
- **`kryptering 0.8.3`** exposes `MlKemVariant`, `KemAlgorithm::MlKem`,
  `SoftwareEncapsulator`, `SoftwareDecapsulator`, and `generate_ml_kem` on the
  `rustcrypto` + `post-quantum` backend, while returning deterministic
  `Error::UnsupportedAlgorithm` stubs on the `aws-lc` / `fips` providers.

Bergshamra already supports post-quantum signatures (ML-DSA / FIPS 204 and
SLH-DSA / FIPS 205). Adding ML-KEM completes post-quantum confidentiality and
symmetric key establishment with wire-level `xmlsec` 1.3.12 interoperability.

## Decision

1. **W3C `2026/08/xmldsig-more` algorithm URIs.**
   Add three constants in `bergshamra-core::algorithm`:
   - `ML_KEM_512`: `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512` (800 B ek, 768 B ct, 32 B ss)
   - `ML_KEM_768`: `http://www.w3.org/2026/08/xmldsig-more#ml-kem-768` (1184 B ek, 1088 B ct, 32 B ss)
   - `ML_KEM_1024`: `http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024` (1568 B ek, 1568 B ct, 32 B ss)

2. **Direct `<xenc:EncryptedKey>` key transport and CEK sizing.**
   ML-KEM is carried inside `<xenc:EncryptedKey>` with `<EncryptionMethod Algorithm="...#ml-kem-{512,768,1024}"/>` and the raw FIPS 203 ciphertext base64-encoded in `<CipherData><CipherValue>`.
   Because FIPS 203 encapsulation generates `(ciphertext, shared_secret)` rather
   than encrypting a caller-supplied CEK, `bergshamra-enc::encrypt` encapsulates
   first and uses the derived secret directly as the CEK:
   - AES-128-GCM / AES-128-CBC (16 B): first 16 bytes of the 32-byte shared secret.
   - AES-192-GCM / AES-192-CBC / 3DES-CBC (24 B): first 24 bytes of the 32-byte shared secret.
   - AES-256-GCM / AES-256-CBC (32 B): full 32-byte shared secret.
   - Requested key size > 32 bytes: fail closed with `Error::Crypto`.

3. **Key encoding support in `bergshamra-keys`.**
   Support all standard FIPS 203 / LAMPS / OpenSSL key formats under
   `rustcrypto` + `post-quantum` (OIDs `2.16.840.1.101.3.4.4.{1,2,3}`):
   - LAMPS seed-only `[0]` CHOICE PKCS#8 PEM/DER (via `ml-kem`'s `DecodePrivateKey`).
   - OpenSSL `SEQUENCE { OCTET STRING(64-byte seed), OCTET STRING(expanded dk) }` PKCS#8 PEM/DER.
     The loader requires exactly two fields and compares the entire expanded key
     in constant time against the key derived from the seed.
   - Encrypted PKCS#8 PEM/DER (PBES2 decryption feeding into the same parser).
   - Standard SPKI public keys (PEM, DER, and inline `<dsig11:DEREncodedKeyValue>`).
   - Key generation via `bergshamra_keys::loader::generate_ml_kem_key` and typed lookup via `KeysManager::{find_ml_kem, find_ml_kem_private}`.

4. **XML-DSig HMAC with ML-KEM `<EncryptedKey>`.**
   Support `<ds:KeyInfo><xenc:EncryptedKey>` carrying an ML-KEM-encapsulated
   32-byte ephemeral HMAC key across both string-based (`sign`,
   `sign_enveloped_xml`, `build_enveloped_signature_from_digest`) and
   document-native (`sign_document`, `sign_document_node`,
   `sign_enveloped_document`, `sign_enveloped_document_with_node`) signing APIs
   as well as both `bergshamra-dsig::verify` paths, matching `xmlsec` 1.3.12's
   `enveloping-sha256-hmac-sha256-kt-ml-kem-{512,768,1024}` suite. Encapsulation
   and `<CipherValue>` population run before the `<Reference>` digest pass so
   signatures covering `<EncryptedKey>` or `<KeyInfo>` digest the populated
   ciphertext. Enveloped signing can stream the payload because the enveloped
   transform excludes the signature, including its ciphertext. An injected HSM
   signer cannot use the fresh shared secret, so signing rejects that combination.
   ML-KEM keys and URIs are rejected as an XML-DSig `<SignatureMethod>`.

5. **Provider isolation.**
   The `ml-kem` crate in `bergshamra-keys` is gated exclusively behind the
   `rustcrypto` feature (alongside `ml-dsa` and `slh-dsa`). Builds selecting
   `aws-lc` or `fips` pull zero RustCrypto primitive crates, and ML-KEM
   operations fail deterministically with `Error::UnsupportedAlgorithm`.

## Security Considerations

- **FIPS 203 §7.3 implicit rejection:** ML-KEM decapsulation never returns a
  cryptographic error for a well-sized tampered ciphertext; instead, it
  deterministically returns a pseudorandom 32-byte secret derived from the
  private key's rejection seed `z` in constant time. **Authenticated content
  encryption (AES-GCM) is strongly recommended** so tampering is detected via
  AEAD tag verification. Using unauthenticated AES-CBC with ML-KEM exposes
  deployments to padding-oracle differentiation if decryption errors are leaked.
  For XML-DSig, HMAC verification over `<SignedInfo>` detects ciphertext-only
  corruption cleanly, because implicit rejection yields an unrelated HMAC key,
  **but it does not authenticate the sender** (see below).
- **No sender authentication from ML-KEM + HMAC alone:** Anyone possessing the
  recipient's ML-KEM *public* key can generate a fresh encapsulation
  `(ciphertext, shared_secret)`, recompute all `<Reference>` digests, and
  compute a matching HMAC over `<SignedInfo>`. Verifying an ML-KEM
  `<EncryptedKey>` HMAC signature therefore proves only internal consistency
  with a recipient-decapsulatable ephemeral key (supporting `xmlsec` 1.3.12
  interoperability), **not** the identity of the sender. Deployments that
  require sender authentication or non-repudiation **must** pair this transport
  with an independent sender-authenticating signature (such as ML-DSA, SLH-DSA,
  ECDSA, Ed25519, or RSA validated against trusted keys or X.509 trust anchors)
  or an independently authenticated channel.
- **Trust-anchor policy and fail-closed XML-DSig verification:**
  - When a `<ds:KeyInfo>` contains an ML-KEM `<xenc:EncryptedKey>`, any unwrap
    failure (missing/unknown or mismatched `<ds:KeyName>`, wrong parameter set,
    missing private key material, truncated/oversized ciphertext, malformed
    XML/base64, or multiple `<EncryptedKey>` siblings) propagates as an error
    rather than falling back to another key in `KeysManager`.
  - Because the derived HMAC key comes from document-supplied encapsulation
    ciphertext with no sender certificate chain, Bergshamra tracks its
    inline-derived provenance across both verification paths. When X.509 trust
    anchors are configured on `DsigContext` (with `trusted_keys_only = false`
    and `insecure = false`), the derived HMAC key is rejected by default under
    the same policy as raw inline `<KeyValue>` / `<DEREncodedKeyValue>` keys
    (ADR-0007) unless the caller explicitly opts in via
    `allow_raw_inline_keyinfo_with_trust_anchors = true`. Under
    `trusted_keys_only = true` (`DsigContext::new`), inline `<EncryptedKey>`
    elements are ignored completely.
- **Exact ciphertext length validation:** Ciphertexts are checked against the
  exact FIPS 203 length (768, 1088, or 1568 bytes) before decapsulation;
  truncated or oversized ciphertexts fail closed with `Error::Crypto`.
- **Strict parameter-set binding and `<KeyName>` matching:** Keys are checked
  against the exact `MlKemVariant` declared in `<EncryptionMethod>`. When an
  explicit `<ds:KeyName>` is present inside `<EncryptedKey><ds:KeyInfo>`,
  missing or mismatched keys fail closed rather than falling back to another
  key in `KeysManager`.
- **Multi-recipient fail-closed:** Because each ML-KEM encapsulation produces
  an independent random shared secret, multiple `<xenc:EncryptedKey>` siblings
  cannot share one CEK or HMAC key directly. Templates containing an ML-KEM
  `<EncryptedKey>` alongside any other `<EncryptedKey>` fail closed on
  `encrypt()`, `decrypt()`, and `sign()`. During decryption a direct ML-KEM
  recipient takes precedence over sibling `KeyName` and `DerivedKey` elements.
  Any decapsulation error ends key resolution.
- **Secret zeroization:** Private seeds, 32-byte shared secrets, and derived
  CEKs / ephemeral HMAC keys are held in `zeroize::Zeroizing<Vec<u8>>` buffers
  and wiped on drop.

## Alternatives Considered

### Mandatory KDF (`<xenc11:KeyDerivationMethod>` / HKDF / ConcatKDF) vs. direct prefix truncation

Direct prefix truncation of the 32-byte uniform FIPS 203 shared secret (which
is already derived via SHAKE256 inside FIPS 203 Algorithms 20/21) was chosen to
match `xmlsec` 1.3.12 wire behavior (`src/openssl/kt_mlkem.c`). Adding explicit
KEM + KDF + AES-KW composition for multi-recipient encryption remains an
additive, non-breaking follow-up once a standard XML profile is finalized.

### `<xenc:AgreementMethod>` vs. `<xenc:EncryptedKey>`

`<xenc:EncryptedKey>` was chosen per `draft-eastlake-rfc9231bis-xmlsec-uris`
§3.6.9 and `xmlsec` 1.3.12, because KEM encapsulation is a one-pass asymmetric
encapsulation to a static recipient public key rather than a two-party DH key
agreement.

### Silently reusing the first ciphertext for multi-recipient templates

Rejected. Reusing one recipient's ciphertext for a second recipient produces
undecryptable output, and encapsulating separately produces incompatible CEKs.
Failing closed prevents silent data loss or misdirected encryption.

## Consequences

### Positive

- Full wire-level interoperability with `xmlsec` 1.3.12 + OpenSSL for all
  three FIPS 203 parameter sets across both XML-Enc and XML-DSig HMAC.
- Clean separation of KEM primitives in `bergshamra-crypto::kem` delegating to
  `kryptering 0.8.3`, keeping `aws-lc` and `fips` builds completely free of
  `ml-kem`.
- Fail-closed guarantees on multi-recipient templates, variant mismatches,
  malformed seeds/ciphertexts, and direct-signing misuse.

### Neutral

- Direct multi-recipient ML-KEM encryption is out of scope until a standard
  KEM + KDF + AES-KW XML Encryption profile is adopted.
- AWS-LC / FIPS / PKCS#11 ML-KEM support awaits upstream provider support in
  `kryptering`.

## Location

- `Cargo.toml`
- `crates/bergshamra-core/src/algorithm.rs`
- `crates/bergshamra-crypto/src/kem.rs`
- `crates/bergshamra-crypto/src/sign.rs`
- `crates/bergshamra-keys/src/loader.rs`
- `crates/bergshamra-keys/src/alternate/loader.rs`
- `crates/bergshamra-keys/src/manager.rs`
- `crates/bergshamra-enc/src/encrypt.rs`
- `crates/bergshamra-enc/src/decrypt.rs`
- `crates/bergshamra-enc/src/ml_kem_tests.rs`
- `crates/bergshamra-dsig/src/sign.rs`
- `crates/bergshamra-dsig/src/verify.rs`
- `crates/bergshamra-dsig/src/ml_kem_tests.rs`
