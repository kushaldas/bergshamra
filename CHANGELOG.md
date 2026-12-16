# Changelog

## Unreleased

### Added

- **Post-quantum ML-KEM (FIPS 203) key encapsulation** on the `rustcrypto` +
  `post-quantum` provider for `ML-KEM-512`, `ML-KEM-768`, and `ML-KEM-1024`,
  achieving wire-level interoperability with
  `draft-eastlake-rfc9231bis-xmlsec-uris` (§3.6.9) and `xmlsec` 1.3.12:
  - Added `algorithm::ML_KEM_512`, `ML_KEM_768`, and `ML_KEM_1024` URIs in
    `bergshamra-core`.
  - Added `bergshamra_crypto::kem` (`is_ml_kem_uri`, `variant_from_uri`,
    `uri_for_variant`, `encapsulate`, `decapsulate`,
    `derive_cek_from_shared_secret`, `generate_key`) with `Zeroizing` secret
    handling and `#[cfg(not(feature = "post-quantum"))]` stubs; extended
    `PqAlgorithm` with `MlKem512`/`MlKem768`/`MlKem1024`.
  - Added ML-KEM key loading in `bergshamra-keys` for LAMPS `[0]` seed-only
    PKCS#8, OpenSSL `SEQUENCE { seed, expanded }` PKCS#8, encrypted PKCS#8
    (PBES2), SPKI PEM/DER, and inline `<dsig11:DEREncodedKeyValue>`, plus
    `generate_ml_kem_key` and `KeysManager::{find_ml_kem, find_ml_kem_private}`.
  - Added direct `<xenc:EncryptedKey>` ML-KEM encapsulation and decapsulation
    in `bergshamra-enc` (for AES-128/192/256-GCM, AES-128/192/256-CBC, and
    3DES-CBC) with fail-closed multi-recipient rejection and strict `<KeyName>`
    and parameter-set checks.
  - Added XML-DSig `<ds:KeyInfo><xenc:EncryptedKey>` ML-KEM HMAC key
    encapsulation and decapsulation in `bergshamra-dsig`.
  - Documented design and security considerations (including FIPS 203 §7.3
    implicit rejection) in `docs/adr/0017-ml-kem-key-transport.md`.
- **Pooled PKCS#11 HSM signing and shared signer integration** backed by
  `kryptering 0.8.3`'s `Pkcs11SessionPool` and `PooledPkcs11Signer`:
  - Re-exported `kryptering::pkcs11` (under `pkcs11`) and `EcCurve`,
    `HashAlgorithm`, `SignatureAlgorithm`, `Signer`, and `Verifier` from the
    top-level `bergshamra` facade crate.
  - Added `DsigContext::with_shared_hsm_signer` and
    `DsigContext::with_shared_hsm_verifier` accepting `Arc<S>` (`S: ?Sized`)
    with single-hop dispatch for concrete types such as
    `Arc<PooledPkcs11Signer>`, keeping `pub hsm_signer` / `pub hsm_verifier`
    backwards-compatible.
  - Added `#[cfg(feature = "pkcs11")]` startup builders
    `DsigContext::with_pooled_hsm_signer` and
    `DsigContext::with_pooled_hsm_signer_by_id`.
  - Added unit tests and SoftHSM2 integration tests covering pooled RSA/ECDSA
    XML signing, multi-key sharing on one pool, and 8-thread concurrent
    enveloped signing across both shared-context and per-request-context
    patterns.
  - Documented architecture, concurrency/performance patterns, and security
    tradeoffs in `docs/adr/0018-pkcs11-session-pool-hsm-signing.md`.

### Performance

- Validate injected HSM signer algorithm compatibility fail-fast before
  streaming C14N, document mutation, or `<Reference>` digest computation across
  `sign`, `sign_owned`, `sign_enveloped_xml`,
  `build_enveloped_signature_from_digest`, `sign_document`, and
  `sign_enveloped_document`, avoiding wasted payload hashing on misconfigured
  signers.

## 0.12.3 [2026-12-15]

### Performance

- Add single-pass, zero-DOM streaming XML Canonicalization in
  `bergshamra-c14n::stream` (with AVX2/SSE2 text/attribute scanning via
  `uppsala`, integer URI IDs, 64-byte prefix cache, pre-rendered `xmlns`
  declarations, fast closing-tag matching, and 4-core speculative parallel
  canonicalization with exact depth-1 boundary proofs for whole-document
  `canonicalize`).
- Add `BufferedDigestSink` and 2-thread `PipelinedDigestSink` in
  `bergshamra-dsig` using concrete unboxed `DigestContext` to overlap C14N
  production with hardware-accelerated SHA-NI/AVX2 hashing.
- Wire `bergshamra_dsig::verify::verify` and `sign_enveloped_xml` to the
  single-pass streaming C14N + pipelined digest path, parsing only the small
  `<ds:Signature>` fragment while preserving full well-formedness and
  duplicate-ID enforcement.
- Add fragment-based enveloped signing/verification helpers
  (`build_enveloped_signature_from_digest`, `plan_enveloped_signature_fragment`,
  `verify_enveloped_signature_with_digest`) for streaming live-DOM bindings.
- Replace the scalar `xml.chars().all(...)` pre-scan in streaming C14N with a
  branchless 64-byte chunked UTF-8 XML 1.0 character validator (`all_xml_chars`).
- Optimize `bergshamra-c14n` DOM fast paths (`PrefixTable`, L1 escape LUTs),
  `bergshamra-xml` zero-materialization `NodeSet` / `XmlDocument::build_id_map`,
  and `sign_owned` document reuse.

### Security

- ID attributes are matched by local name whatever their prefix, on the DOM
  and streaming paths alike, so `wsu:Id`, `saml:ID` and similar count as ID
  attributes without registration, as they did through 0.12.2. A document with
  `Id="a"` on one element and `wsu:Id="a"` on another is rejected as
  `duplicate ID`, and `URI="#b"` resolves to an element whose only ID
  attribute is `wsu:Id="b"`. See
  `docs/adr/0014-id-attributes-match-by-local-name.md`.
- The streaming canonicalizer's repeated-`xmlns` check is linear in the number
  of declarations on a start tag. A 1.15 MB document with 64,000 declarations
  on one element previously cost about 10 s of CPU in `verify()` before the
  signature was checked; it now costs about 50 ms. Documents that take the DOM
  path are still subject to quadratic attribute handling in the parser. See
  `docs/adr/0015-linear-namespace-declaration-check-in-streaming-c14n.md`.
- The streaming canonicalizer's per-element ID de-duplication is hash-based
  once an element carries more than a handful of ID attributes. An element
  with many distinct namespaced ID attributes (`p1:Id`, `p2:Id`, ...)
  previously cost quadratic comparisons in `verify()` before the signature was
  checked. A value repeated on one element is still accepted.

### Changed

- Update Uppsala to 0.12.3, Kryptering to 0.8.3 (fixing RustCrypto ECDSA
  P-521 signing/verification with `ecdsa 0.17.1` / `p521 0.14.1`), and
  `tsp-ltv` to 0.7.2, raising the workspace MSRV to Rust 1.89.
- `add_id_attr` (`DsigContext` and `XmlDocument`) uses only the local part of
  a qualified name: `"wsu:Id"` and `"Id"` are equivalent, and the prefix a
  document binds to the namespace does not matter.
- One ID value repeated on a single element (`Id="a" wsu:Id="a"`) is accepted;
  the same value on two elements remains an error.
- `XmlDocument::build_id_map` indexes `xml:id`.
- Add `bergshamra_xml::document::IdAttrMatcher` and
  `build_id_map_with_matcher`, the single implementation of the ID attribute
  rule.

### Fixed

- `sign_enveloped_xml` and `build_enveloped_signature_from_digest` fill empty
  `<ds:KeyValue/>`, `<dsig11:DEREncodedKeyValue/>` and `EncryptedKey`
  placeholders in a caller-supplied `KeyInfo`. Previously only the DOM
  fallback did, so whether the output carried the public key depended on
  whether the payload was eligible for streaming.
- The streaming path of `sign_enveloped_xml` and
  `build_enveloped_signature_from_digest` also fill an `X509Data` that holds
  child templates (`<ds:X509Certificate/>`, `<ds:X509SubjectName/>`,
  `<ds:X509IssuerSerial/>`, `<ds:X509SKI/>`), as the DOM fallback does.
  Previously only a childless `<ds:X509Data/>` was filled there, so the output
  lacked the signing certificate.
- The DOM fallback of `sign_enveloped_xml` fills KeyInfo placeholders only
  inside the `Signature` it inserts. An empty `<ds:KeyValue/>`,
  `<ds:X509Data/>`, `<dsig11:DEREncodedKeyValue/>` or `EncryptedKey` that is
  part of the payload was previously filled after the payload had been
  digested, which invalidated the returned signature. `sign` and `sign_owned`
  on a caller-supplied template are unchanged.

## 0.12.2 [2026-12-03]

### Security

- Bounded X.509 alternative issuer-path exploration and CRL issuer
  authentication with a shared work budget. Validation fails closed when the
  budget is exhausted, preventing attacker-controlled same-name certificates
  in XML `KeyInfo` from causing combinatorial CPU denial of service.
- CRL issuer authentication now retries alternative signature-valid
  certificate paths. A forged XML ancestor can no longer shadow a configured
  intermediate and cause a valid revocation to be ignored.

### Changed

- Work-budget accounting charges only trust anchors whose subject matches the
  requested issuer, preserving capacity for large heterogeneous trust stores.
- Added end-to-end ML-DSA-44 certificate-chain and CRL coverage for valid and
  tampered signatures and authenticated revocation.
- Bumped all workspace crates and internal dependency requirements to 0.12.2.

## 0.12.1 [2026-12-03]

### Changed

- Updated tsp-ltv to the published 0.7.0 release from crates.io.
- The `post-quantum` feature now enables tsp-ltv verification of pure
  ML-DSA and SLH-DSA/SHA-2 certificates and CRLs.
- Updated Ed25519 and X25519 to the 3.x Dalek releases, sharing
  Curve25519 5.1.0, and refreshed compatible transitive dependencies.
- Bumped all workspace crates and internal dependency requirements to 0.12.1.

### Fixed

- Explicitly trusted CA-issued signing certificates are no longer treated
  as self-signed certificates, including same-name CA key-rollover
  certificates. Exact pins establish trust without a self-signature;
  certificate validity checks still apply.
- CRL revocations now require a matching issuer name and signatures from
  the key that issued the leaf, with `cRLSign` usage when present. Unrelated,
  forged, or unverifiable CRLs cannot revoke a signer through serial-number
  collisions. Authenticate the issuer certificate against an exact pin or a
  verified chain before trusting its CRL-signing permissions, preventing
  forged duplicate issuers from bypassing KeyUsage restrictions. A pinned
  leaf also needs a trusted issuer or an issuer chain to a trusted anchor.

## 0.12.0 [2026-11-09]

### Security

- Updated RSA to 0.10.0 and Kryptering to 0.7.1, removing the vulnerable
  RSA 0.9 implementation (RUSTSEC-2023-0071). Updated PKCS#1 to 0.8 and
  migrated RSA key imports, exports, and test/benchmark RNGs to the new APIs.
- Removed both cargo-audit exceptions. The resolved rand 0.8.8 and 0.9.5
  versions already include the fix for RUSTSEC-2026-0097.
  `cargo audit --deny warnings` now passes with no ignored advisories.

### Changed

- **Breaking:** RSA keys below 1024 bits are now rejected by the
  RustCrypto provider, including with `legacy-algorithms`. The XMLSEC runner
  records 83 affected verification phases using historical 512-bit RSA
  certificates as explicit skips. Signature creation and negative tests
  remain active; positive trust-chain tests use RSA-2048/SHA-256 fixtures
  with both providers.
- Preserved minimal unsigned RSA modulus/exponent encoding in XML
  `KeyValue` output and legacy encrypted PKCS#8 key loading.
- Bumped all workspace crates and internal dependency requirements to 0.12.0.

## 0.11.2 [2026-11-09]

### Changed

- Updated Uppsala to 0.12.1, ML-DSA to 0.1.2, and tsp-ltv to 0.6.1.
- Updated Base64 to 0.23, Yasna to 0.6, num-bigint-dig to 0.9,
  pem-rfc7468 to 1.0, and Criterion to 0.8. Benchmarks now use
  `std::hint::black_box`.
- Refreshed compatible transitive dependencies while retaining Rust 1.88.
  Remaining crypto and certificate migration constraints are documented in
  [the dependency ecosystem status](docs/ecosystem.md).
- Corrected the encryption test recipe's expected total to account for the
  existing, documented DH-1024 fixture skip.

## 0.11.1 [2026-10-28]

### Security

- `bergshamra-keys` now uses the RustCrypto 0.14 elliptic-curve line
  (`ecdsa` 0.17, `p256` / `p384` / `p521` 0.14), the same one Kryptering
  already used, instead of `ecdsa` 0.16 / `p256` / `p384` / `p521` 0.13. The
  0.13 line pulled in `crypto-bigint` 0.5.5, which is affected by
  RUSTSEC-2026-0387 (timing variability in operations intended to be
  constant-time) with no fixed 0.5 release; the parsed EC keys run
  secret-dependent arithmetic there, such as deriving the public key from
  the private scalar. `crypto-bigint`, `elliptic-curve`, the NIST curves and
  `sec1` now each appear once in the lockfile. The EC key types are
  internal, so the public API is unchanged. Encrypted EC PKCS#8 keys are now
  decrypted with `pkcs8` 0.10 and the plaintext is decoded by the 0.14
  curve crates.
- Updated `crypto-bigint` 0.7.5 -> 0.7.10 (RUSTSEC-2026-0387; 0.7.5 was also
  yanked), `ctutils` 0.4.3 -> 0.4.6 (RUSTSEC-2026-0385, non-constant-time
  mask generation and `u128` comparisons), `rustls-webpki` 0.103.15 ->
  0.103.16 (RUSTSEC-2026-0382, distrusted intermediates could be accepted;
  reached through Kryptering's `rustls`), and the yanked `inout` 0.2.3 ->
  0.2.5. `cargo audit --deny warnings` passes again.

### Added

- `KeysManager::add_keys` adds several keys in one call, in order.
- `bergshamra_keys::keyinfo::rank_trusted_keys` orders the manager's keys by
  the `<KeyInfo>` hints of a signature, and
  `bergshamra_crypto::sign::key_algorithm_matches_signature_uri` tells whether
  a key type can verify a `SignatureMethod`.

### Changed

- With `trusted_keys_only` (the `DsigContext::new` default), verification now
  tries every key in the `KeysManager` that fits the `SignatureMethod` and
  succeeds when any of them verifies the signature. Previously only one key
  was used: a `<KeyName>` or `<X509IssuerSerial>` match, else the first key,
  so metadata signed with a rolled-over certificate failed when the new
  certificate was not loaded first. `<KeyInfo>` now only decides the order;
  an inline `<X509Certificate>` byte-identical to a trusted certificate moves
  that key first. Inline keys are still never used, and each key passes the
  X.509 policy on its own, so an expired old certificate is skipped. When
  several keys are tried and none verifies, the reason reads
  `signature value verification failed with each of the N trusted keys`. See
  `docs/adr/0013-trusted-key-set-verification.md`.

  **Upgrade note:** every entry in a `KeysManager` used with
  `trusted_keys_only` is now an accepted signer. For named and
  certificate-backed keys this changes nothing, since `<KeyName>` and
  `<X509IssuerSerial>` could already select them. Keys with no name and no
  certificate (for example HMAC secrets from `load_hmac_key` or raw public
  keys from `load_rsa_public_pem` / `load_spki_pem`) were previously reachable
  only when they were the first entry; now any of them may verify. Audit each
  manager and remove entries that should not sign.
- Bumped all workspace crates and internal dependency requirements to 0.11.1.
- CI runs the `bergshamra-dsig` `trusted_key_set` integration tests for the
  default, RustCrypto and AWS-LC provider sets. Their certificate-rollover
  cases use a dedicated RSA-2048 / SHA-256 chain
  (`crates/bergshamra-dsig/tests/data/rollover/`) that every provider
  accepts.

## 0.11.0 [2026-10-16]

### Changed

- Require Kryptering 0.7.0. Its PKCS#11 provider now keeps one initialized
  module context per canonical library path for the life of the process:
  the vendor module is no longer unloaded when every provider and session
  handle is dropped, nor when `C_Initialize` fails, which removes the
  segmentation fault seen with the Thales Luna client when a process
  created a second `Pkcs11Provider` after dropping the first (validated
  against a Luna network HSM; the released 0.6.0 crashed on the same
  sequence). `Pkcs11Provider::preload` initializes a module at startup and
  reports the elapsed time, token-label selection reads token information
  once per slot, module paths must resolve to existing files, and use of an
  inherited module context after `fork` is rejected. Injected PKCS#11
  signers and verifiers now check the key's curve against the declared
  algorithm, and the RustCrypto provider runs RSA private operations with
  blinding. The `SignatureAlgorithm`, `KeyAlgorithm`, `EcCurve` and
  `Operation` enums gained variants (Ed448, X448, secp256k1, Brainpool);
  Bergshamra's algorithm mapping is unchanged and does not expose them as
  XML-DSig identifiers yet. The AWS-LC key module maps the new curves to
  their `urn:oid` NamedCurve URIs so its match stays exhaustive, but its
  loader still accepts only P-256, P-384 and P-521.
- Require tsp-ltv 0.6.0, which moved to the same Kryptering release so the
  workspace carries a single `kryptering` crate.
- Kryptering 0.7.0 brings the RustCrypto `digest 0.11` / `signature 3` /
  `elliptic-curve 0.14` trait line, so the lockfile now also carries
  `sha1`/`sha2`/`md-5`/`sha3` 0.11, `ripemd` 0.2, `pbkdf2` 0.13, the 0.14
  P-curves and `rsa 0.10.0-rc.19` next to the 0.10 line still required by
  `cms` 0.2 and `x509-cert` 0.2. Kryptering itself no longer depends on
  `rand 0.8` or `num-bigint-dig`; both stay in this workspace's lockfile
  through the direct `num-bigint-dig` dependency of `bergshamra-keys`, and
  RUSTSEC-2026-0097 therefore remains allow-listed in `.cargo/audit.toml`.
  Other dependencies rolled forward in range (`thiserror` 2.0.21,
  `serde_json` 1.0.154, `libc` 0.2.190, `zeroize` 1.9.1, `zerocopy`
  0.8.63, `wasm-bindgen` 0.2.129 among others).
- Cargo now uses the MSRV-aware resolver (`resolver = "3"`), matching
  Kryptering and tsp-ltv, so `cargo update` keeps the lockfile within
  `rust-version = 1.88`.
- Bumped all workspace crates and internal dependency requirements to 0.11.0.

## 0.10.1 [2026-10-15]

### Added

- The W3C `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s`,
  `#slh-dsa-sha2-128f`, `#slh-dsa-sha2-192s`, `#slh-dsa-sha2-192f`,
  `#slh-dsa-sha2-256s`, and `#slh-dsa-sha2-256f` signature identifiers
  (`algorithm::SLH_DSA_SHA2_*_W3C`) are accepted alongside the xmlsec
  identifiers for signing and verification, including injected signers and
  verifiers, so SAML metadata feeds signed with the W3C SLH-DSA namespace,
  such as the eduID Luxembourg SLH-DSA-SHA2-256s upstream feed, verify
  instead of failing with an unsupported-algorithm error. Templates keep
  the identifier they declare. The SHAKE parameter sets defined in the same
  draft are not implemented.

### Changed

- Bumped all workspace crates and internal dependency requirements to 0.10.1.

## 0.10.0 [2026-10-15]

### Changed

- **Breaking:** workspace crates are version 0.10.0 and use Uppsala 0.12.0
  types in the document-native APIs; `bergshamra_c14n::render::Attr` gained
  a lifetime parameter and lost `qualified_name` (see below).
- Require `uppsala` 0.12.0, picking up its direct DOM construction, fused
  descendant XPath walks, and pre-sized serialization buffers.
- Inclusive C14N maintains the in-scope namespace map incrementally with an
  undo log instead of walking every ancestor for each element, and streams
  element names, namespace declarations, and attributes straight to the sink
  without per-node `String` allocation. Exclusive C14N drops its remaining
  per-node text, processing-instruction, and element-name clones. Children
  still inherit the bindings rendered by visible ancestors overlaid with the
  current scope, so a prefixed undeclaration followed by a rebinding to the
  same URI emits no redundant declaration. Attribute names and values are
  borrowed from the document borrow rather than cloned out of the arena, so
  owned documents (`into_static`) no longer allocate per attribute.
- `bergshamra_c14n::render::Attr` is now lifetime-generic with
  `Cow<'a, str>` fields borrowed from the document arena and carries a
  separate `prefix` instead of a pre-formatted `qualified_name`. Equality
  follows the canonical ordering key (namespace URI and local name).
- `NodeSet` stores node indexes in an `FxHashSet` exposed as the
  `NodeIdSet` alias; `NodeSet::from_ids` and `NodeSet::node_ids` use it.
- `canonicalize_doc_to` pre-sizes buffering sinks for whole-document and
  inverted selections, subtracting the source length of excluded nodes so a
  sparse inverted set reserves only its visible remainder; materialized
  subsets such as `<SignedInfo>` grow from their actual output instead.
- Element lookups inside the C14N serializers return
  `Error::Canonicalization` on an inconsistent arena instead of panicking.
- The release profile uses fat LTO, a single codegen unit, and symbol
  stripping; a `profiling` profile keeps full debug info for flamegraphs.
- The design, invariants, and measurements for the above are recorded in
  `docs/adr/0012-incremental-inclusive-c14n-and-borrowed-rendering.md`,
  which supersedes ADR-0010.

### Added

- `bergshamra_dsig::sign::sign_enveloped_document_with_node` signs like
  `sign_enveloped_document` and returns the `NodeId` of the inserted
  `<ds:Signature>`, so bindings can serialize just the signature fragment.
  It signs exactly the node it inserted, even when an earlier
  `<ds:Signature>` exists in document order.
- `bergshamra_dsig::sign::sign_document_node` signs a specific
  `<ds:Signature>` skeleton by `NodeId`; `sign_document` is now the
  first-in-document-order wrapper around it. Certificate population fills
  only the target signature's own `<KeyInfo>/<X509Data>`, never the first
  `<X509Data>` anywhere in the document. A target that is not attached to
  the document is rejected with `Error::XmlStructure` before any digest is
  computed. The generic transform fallback
  re-parses the serialized document once and remaps the signature and
  transform nodes into that arena by element path, so a signature inserted
  into a mutated document keeps its identity through transforms such as
  XPath that run outside the fast path.
- The W3C `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`, `#ml-dsa-65`,
  and `#ml-dsa-87` signature identifiers (`algorithm::ML_DSA_*_W3C`) are
  accepted alongside the xmlsec `aleksey.com` identifiers for signing and
  verification, so SAML metadata feeds signed with the W3C namespace, such
  as the eduID Luxembourg ML-DSA-87 upstream feed, verify instead of failing
  with an unsupported-algorithm error. Templates keep the identifier they
  declare, and injected signers and verifiers (`with_hsm_signer`,
  `with_hsm_verifier`) match the declared identifier alias-aware through
  `bergshamra_crypto::sign::uri_matches_algorithm`, so a W3C identifier
  works with a provider configured for the same parameter set while a
  different algorithm is still rejected.
- End-to-end DSig benchmark (`cargo bench -p bergshamra-dsig --bench dsig_e2e`),
  peak-RSS and CLI wall-time harnesses under `scripts/`, and matching
  `just bench-*` recipes.

### Security

- Updated `rustls` to 0.23.46.

## 0.9.2 [2026-09-28]

### Changed

- Require `uppsala` 0.10.1. Callers using document-native APIs must use
  Uppsala 0.10 types.
- Updated `kryptering` to 0.6.0 for provider and PKCS#11 security fixes.
- Use `tsp-ltv` 0.5.0 and `kryptering` 0.6.0 from crates.io, removing local
  checkout overrides.
- Bumped all workspace crates and internal dependency requirements to 0.9.2.

## 0.9.1 [2026-09-22]

### Changed

- XML-DSig reference hashing now batches small canonicalization writes before
  updating the digest, avoiding a dynamic digest call for each punctuation or
  escaped byte while preserving the canonical byte order.
- Exclusive C14N now tracks in-scope and rendered namespace bindings with
  reversible traversal state instead of rebuilding and cloning namespace maps
  for every element. Namespace declarations and attributes stream directly to
  the output sink without temporary rendered strings.
- Updated `cryptoki` to 0.12.1 and `rustls` to 0.23.45 to address
  RUSTSEC-2026-0286 and RUSTSEC-2026-0285.

## 0.9.0 [2026-09-02]

### Changed

- **Breaking:** workspace crates are version 0.9.0 and use Uppsala 0.10.1.
- Document-native signing and verification remain Rust APIs within one linked
  dependency graph. Python bindings should cross extension-module boundaries
  using owned serialized XML rather than sharing Uppsala DOM pointers.

## 0.8.0 [2026-07-31]

### Added

- Selectable RustCrypto and AWS-LC document cryptography via Kryptering 0.5,
  with provider identity, initialization, capability, and FIPS status
  re-exports. FIPS mode currently selects AWS-LC exclusively.
- Provider-backed RSA transport, AES, key wrapping, agreement/KDF, PKCS#12,
  XML-DSig, and document-native signing/verification test coverage.
- Provider-wide xmlsec and SoftHSM matrices plus active FIPS document-provider
  attestation on x86_64 and aarch64 CI runners.

### Changed

- **Breaking:** workspace crates are version 0.8.0 and require Rust 1.88.
- **Breaking:** signature keys and digest contexts use opaque Kryptering-backed
  handles and provider failures are propagated.
- PKCS#12 KDF, MAC, and decryption use the selected document provider and
  private outputs are returned in zeroizing, redacted wrappers.
- Defaults explicitly preserve RustCrypto, legacy algorithms, post-quantum
  algorithms, and PKCS#11. Alternate provider builds use
  `--no-default-features`; `--all-features` is intentionally invalid.
- Post-quantum API selection with an alternate provider no longer pulls
  RustCrypto PQ primitives; unsupported PQ operations fail at the selected
  provider boundary.
- Finite-field DH agreement retains the private exponent inside Kryptering's
  opaque key handle.
- `sign_document()` and `sign_enveloped_document()` accept `&mut Document<'_>`
  instead of `&mut Document<'static>`, so bindings holding a zero-copy document
  that borrows its input text can sign in place without an `into_static()`
  conversion.

## 0.7.1

### Added

- Added document-native XML-DSig signing APIs: `sign_document()` fills an
  existing signature template in an `uppsala::Document`, while
  `sign_enveloped_document()` builds and signs a standard enveloped signature
  directly in the caller's DOM.
- Added `verify_document()`, `verify_document_with_source()`,
  `verify_all_document()`, and `verify_all_document_with_source()` for verifying
  already-parsed Uppsala documents without an unconditional reparse.

### Changed

- Document-native signing and verification use direct same-document C14N paths
  where supported and serialize lazily only for generic transform fallbacks.


## 0.7.0 [2026-07-05]

### Security

- XML Encryption PBKDF2 parameters now enforce a configurable iteration-count cap before invoking PBKDF2. `EncContext` defaults to `DEFAULT_MAX_PBKDF2_ITERATIONS` and exposes `with_max_pbkdf2_iterations()`.
- API note: this release adds `EncContext::max_pbkdf2_iterations`; downstream code constructing `EncContext { .. }` must set the new field (or switch to `EncContext::new()`/builder methods).
- Malformed RSA `KeyValue` CryptoBinary values now return parse errors instead of panicking on odd-length hex input.
- XML-DSig verification now requires local `<Reference>` digest coverage by default. `DsigContext::require_reference_digests` defaults to `true`; callers that verify detached content out-of-band can opt out with `with_require_reference_digests(false)`. The CLI adds `verify --allow-missing-reference-digests` for the same compatibility case.
- API note: this release adds `DsigContext::require_reference_digests`; downstream code constructing `DsigContext { .. }` must set the new field (or switch to `DsigContext::new()`/builder methods).
- XML-DSig signing and verification now reject scheme, absolute, and parent-traversing local `<Reference URI>` fallback values, and verifier debug output redacts detached reference bytes. Simple relative detached files remain supported for XML-DSig compatibility; use `DsigContext::add_url_map()` or CLI `--url-map URL=FILE` for explicit external URI mappings. URL maps match exactly, with only same-resource `#fragment` suffixes accepted as non-exact matches.
- XML-DSig verification now rejects raw inline `<KeyValue>`/`<DEREncodedKeyValue>` signing keys when trust anchors are configured. Inline `<X509Data>` remains supported, but its chain must validate to a configured anchor. Library compatibility cases can opt back into raw inline keys by chaining `.with_allow_raw_inline_keyinfo_with_trust_anchors(true)` on a `DsigContext`.
- API note: this release adds `DsigContext::allow_raw_inline_keyinfo_with_trust_anchors`; downstream code constructing `DsigContext { .. }` must set the new field (or switch to the `DsigContext::new` constructor and builder methods).
- `XmlDocument::build_id_map()` now rejects duplicate ID values across default and caller-registered ID attributes instead of silently overwriting earlier entries.
- API note: `XmlDocument::build_id_map()` now returns `Result<HashMap<String, NodeId>, Error>`; callers must handle duplicate-ID errors before using the returned map.

### Added

- Added `bergshamra_dsig::sign::sign_owned`, an owned-template signing entry
  point for callers and bindings that construct a template `String` immediately
  before signing and can transfer ownership into the signer.
- Added `DsigContext::with_require_reference_digests()` for explicit reference
  digest coverage policy configuration.
- Added `DsigContext::with_allow_raw_inline_keyinfo_with_trust_anchors()` for
  explicit xmlsec compatibility when callers intentionally combine trust
  anchors with raw inline `KeyValue` signatures.

### Changed

- Updated `uppsala` `0.8.0` → `0.9.0`.
- Optimized XML-DSig signing for common same-document references whose transform
  chain can be handled as enveloped-signature plus C14N, canonicalizing the
  resolved node set directly and falling back to the generic transform pipeline
  for other transform chains.
- `DigestValue` and `SignatureValue` replacement now uses Uppsala node byte
  ranges and `XmlWriter` when possible, preserving the target element/prefix
  instead of relying only on the first-empty-element fallback.


## 0.6.4 [2026-07-03]

### Changed

- Updated `uppsala` `0.7.1` → `0.8.0`. The parser now enforces the reserved
  namespace-binding rules of Namespaces in XML 1.0 §3 and rejects documents
  that bind the `xml`/`xmlns` namespaces illegally (such documents were never
  namespace-well-formed but were previously accepted). The release also brings
  a coverage-guided fuzzing harness over the untrusted-input surfaces, faster
  serialization, and fixes for `prepare_xpath()` node-arena growth and
  attribute `NodeId` stability across re-preparation. No bergshamra API
  changes; the full xmlsec DSig and Enc integration suites pass unchanged.


## 0.6.3 [2026-07-02]

### Changed

- Updated `uppsala` `0.7.0` → `0.7.1`, a security-hardening release of the XML
  parser: XSD validation now fails closed on unresolved element references,
  invalid pattern facets, and malformed temporal values; namespace-sensitive
  attribute declarations compare expanded names; DTD content-model parsing
  observes the nesting-depth limit; and XSLT-generated comments/processing
  instructions reject markup break-out content. No bergshamra API changes.


## 0.6.2 [2026-07-01]

### Security

- Enforce trust-anchor chaining for inline certificates. When the caller has
  configured trust anchors, any key carrying an X.509 chain — including a cert
  embedded in the signed document's `<KeyInfo>` — must now chain to a configured
  anchor, even when `enabled_key_data_x509`/`verify_keys` are not set. Previously
  a signature could verify against an attacker-embedded certificate while the
  configured anchors were silently ignored. Requires `tsp-ltv` `0.3.1`, which
  adds DSA (DSS) certificate-signature verification.
- Bind the validated X.509 leaf to the signature-verification key. Inline
  `<X509Data>` now places the selected end-entity certificate at
  `x509_chain[0]`, so the certificate validated against the trust anchors is the
  same certificate whose public key verifies the signature. Previously a crafted
  multi-certificate `<X509Data>` could get one (anchor-chaining) certificate
  validated while the signature was checked with a different, attacker-supplied
  certificate — a key/leaf confusion trust bypass. See
  `docs/adr/0006-x509-leaf-binding.md`.

### Fixed

- Signing now emits the full certificate chain from the signing key into
  `<X509Data>` (one `<X509Certificate>` per cert) instead of only the leaf, so a
  verifier configured with just the root anchor can build the path.

### Changed

- Performance: faster XML canonicalization (C14N) on the common path, plus
  transform-pipeline fixes (base64 whitespace filtering and Unicode-whitespace
  stripping).
- Updated shared dependencies: `uppsala` `0.5.2` → `0.7.0` and `kryptering`
  `0.4.0` → `0.4.1`.
- Aligned the AES/3DES cipher primitives with the RustCrypto **cipher 0.5** wave
  used by `kryptering` 0.4.1 — `aes` `0.9`, `cbc` `0.2`, `aes-gcm` `0.11`, `des`
  `0.9`, `aes-kw` `0.3`. `bergshamra-pkcs12`'s PKCS#12 decryption paths were
  ported to the cipher 0.5 `BlockModeDecrypt` API, and `bergshamra-crypto`
  dropped five unused cipher-primitive dependencies (all cipher operations
  delegate to `kryptering`). No public API changes.


## 0.6.1 [2026-06-29]

### Added

- `bergshamra_dsig::verify::verify_all` (re-exported as `bergshamra::verify_all`)
  — verify **every** `<Signature>` element in a document, returning one
  `VerifyResult` per signature in document order. `verify` still reports only the
  first signature; `verify_all` is for documents signed in more than one place
  (e.g. a SAML Response signed at both the Response and Assertion levels), where
  a caller must confirm that a *specific* object — such as the consumed Assertion
  — is covered by a valid signature even when that signature is not first in
  document order. Returns `Error::MissingElement` when no `<Signature>` is
  present; a mix of valid and invalid signatures yields a mix of `Valid` and
  `Invalid` entries, so callers must inspect each. See
  `docs/adr/0005-verify-all-signatures.md`.


## 0.6.0 [2026-06-27]

### Added

- `VerifyResult::all_reference_digests_verified()` — check whether any
  `<Reference>` digest was skipped, and whether all `<Reference>` digests were
  computed and verified locally. A `cid:` (WS-Security attachment) reference
  reports `digest_verified = false` because its bytes live outside the XML
  document and must be verified out-of-band.
- CLI `verify --require-reference-digests` — fail an otherwise-valid signature
  when any `<Reference>` digest was not verified locally (e.g. `cid:`
  attachments). Off by default to preserve the existing WS-Security workflow.

### Changed

- Updated shared dependencies to their latest releases: `kryptering` `0.3.0` →
  `0.4.0`, `tsp-ltv` `0.2.0` → `0.3.0`, and `uppsala` `0.4.0` → `0.5.0`.

## 0.5.1

### Changed

- Updates `uppsala` to latest 0.4.0 version.

## 0.5.0

### Breaking Changes

#### `DsigContext::new()` is now secure-by-default

`DsigContext::new()` now enables `trusted_keys_only = true`,
`strict_verification = true`, and `hmac_min_out_len = 160` out of the box,
hardened for federated identity (SAML, WS-Security). Callers that need the
previous permissive W3C XML-DSig behavior — inline `<KeyInfo>` keys, no
reference-position enforcement, no minimum HMAC output length — must switch to
the new `DsigContext::new_permissive()`.

#### `VerifiedReference` is now `#[non_exhaustive]` and gained `digest_verified`

The public `VerifiedReference` struct has a new `digest_verified: bool` field
(`false` for `cid:` WS-Security attachment references whose content lives
outside the XML document). The struct is now `#[non_exhaustive]`, so downstream
code must construct it via the verifier and match it with `..`; future fields
will no longer be a breaking change.

### Added

- `DsigContext::new_permissive()` — opt-in W3C-standard (permissive) context.
- Verifier-declared HMAC truncation (`HMACOutputLength`, W3C XML-DSig §6.3.1)
  via `SignatureAlgorithm::verify_truncated`, gated by the CVE-2009-0217 policy
  floor (`hmac_min_out_len`).

### Changed

- Updated `ml-dsa` to `0.1.1`, `slh-dsa` to `0.2.0-rc.5`, and the post-quantum
  `pkcs8` to the stable `0.11.0` (previously prerelease pins), tracking
  `kryptering 0.3`.
- `kryptering` (>=0.3) and `tsp-ltv` (>=0.2) are now resolved from crates.io
  instead of local `path` / `[patch]` dependencies.
- ML-DSA signing is now randomized (`sign_randomized`); RSA-PSS and ML-DSA
  draw from the OS CSPRNG (`OsRng` / `getrandom::SysRng`), and OS RNG failures
  surface as errors instead of panicking. See `docs/adr/0003-rng-choice.md`.
- `DsigContext` / `EncContext` `Debug` impls now redact the `KeysManager`
  (printing only a key count) to avoid leaking private/secret key material into
  logs and crash reports.

### Fixed

- XML-Enc: `<DerivedKey>` (ConcatKDF / PBKDF2) derivation failures now surface
  as errors instead of silently falling through to a `KeyName` lookup that used
  the wrong key bytes (which produced misleading downstream errors).

## 0.4.0

### Breaking Changes

#### `DsigContext` and `EncContext` no longer derive `Debug`

Both context types now contain trait-object fields (`Box<dyn Signer>`, etc.)
which do not implement `Debug`. Manual `Debug` impls are provided that print
placeholder strings for HSM fields. Code that relies on `#[derive(Debug)]`
behavior is unaffected, but generic bounds like `T: Debug` on a type containing
`DsigContext` may need adjustment.

### Added

#### HSM support via kryptering

`DsigContext` and `EncContext` now accept optional HSM-backed trait objects for
signing, verification, encryption, and key wrapping. When set, cryptographic
operations bypass the `KeysManager` and delegate to the HSM — key material
never leaves the hardware.

**`DsigContext` new fields and builders:**
- `hsm_signer: Option<Box<dyn kryptering::Signer>>` / `.with_hsm_signer()`
- `hsm_verifier: Option<Box<dyn kryptering::Verifier>>` / `.with_hsm_verifier()`

**`EncContext` new fields and builders:**
- `hsm_decryptor: Option<Box<dyn kryptering::Decryptor>>` / `.with_hsm_decryptor()`
- `hsm_key_unwrapper: Option<Box<dyn kryptering::KeyWrapper>>` / `.with_hsm_key_unwrapper()`
- `hsm_encryptor: Option<Box<dyn kryptering::Encryptor>>` / `.with_hsm_encryptor()`
- `hsm_key_wrapper: Option<Box<dyn kryptering::KeyWrapper>>` / `.with_hsm_key_wrapper()`

Example using SoftHSM2 via kryptering's PKCS#11 backend:

```rust
use kryptering::pkcs11::{Pkcs11Provider, Pkcs11Signer};

let provider = Pkcs11Provider::new(Path::new("/usr/lib/softhsm/libsofthsm2.so"))?;
let session = provider.open_session("1234")?;
let signer = Pkcs11Signer::new(&session, "my-rsa-key", SignatureAlgorithm::RsaSha256);

let ctx = DsigContext::new(KeysManager::new())
    .with_hsm_signer(Box::new(signer));

let signed_xml = sign(&ctx, template_xml)?;
```

#### Shared crypto backend (kryptering)

`bergshamra-crypto` now delegates cipher, digest, KDF, key agreement, key
transport, key wrap, and signing operations to the `kryptering` crate. This
eliminates code duplication across the e-signing family of crates while
preserving the same XML algorithm URI–based dispatch API. No behavioral changes
for existing callers.

#### Shared trust infrastructure (tsp-ltv)

X.509 certificate chain validation in `bergshamra-keys` now uses `tsp-ltv`
for trust store management and chain building. Re-exported as
`bergshamra_keys::trust` and `bergshamra_keys::tsp_crypto` /
`bergshamra_keys::tsp_error`.

#### Key introspection methods on `Key`

- `Key::algorithm_name()` — returns the algorithm name (delegates to `KeyData`)
- `Key::to_spki_der()` — returns SPKI DER encoding if available
- `Key::to_key_value_xml()` — returns KeyValue XML fragment if available
- `Key::has_private_key()` — returns whether the key contains private key material

#### HSM integration tests

New `hsm_sign_verify` integration test suite in `bergshamra-dsig` tests signing
and verification with SoftHSM2 via PKCS#11. Run with:

```bash
just hsm-setup    # Initialize SoftHSM2 token with test keys
just test-hsm     # Run HSM integration tests
```

### Changed

- Made `load_ed25519_private_pkcs8_der()` and `load_ed25519_public_spki_der()` public in `bergshamra-keys::loader`
- Made `try_load_pq_private_key()` and `try_load_pq_public_key()` public in `bergshamra-keys::loader`
- Pinned `ml-dsa` to exact version `=0.1.0-rc.7` to prevent breaking pre-release upgrades
- Added `kryptering` (shared crypto backend) and `tsp-ltv` (shared trust/validation) as workspace dependencies

## 0.3.1

### Added

- `Key::algorithm_name()` — returns the algorithm name (delegates to `KeyData`)
- `Key::to_spki_der()` — returns SPKI DER encoding if available
- `Key::to_key_value_xml()` — returns KeyValue XML fragment if available
- `Key::has_private_key()` — returns whether the key contains private key material

### Changed

- Made `load_ed25519_private_pkcs8_der()` and `load_ed25519_public_spki_der()` public in `bergshamra-keys::loader`
- Made `try_load_pq_private_key()` and `try_load_pq_public_key()` public in `bergshamra-keys::loader`

## 0.3.0

### Breaking Changes

#### `VerifyResult::Valid` now carries signing key metadata

The `Valid` variant has a new required field `key_info: VerifiedKeyInfo`.
Code that pattern-matches on this variant must be updated:

```rust
// Before:
match result {
    VerifyResult::Valid { signature_node, references } => { ... }
    VerifyResult::Invalid { reason } => { ... }
}

// After — use the new field:
match result {
    VerifyResult::Valid { signature_node, references, key_info } => {
        println!("Verified with {} key", key_info.algorithm);
        if let Some(name) = &key_info.key_name {
            println!("Key name: {name}");
        }
    }
    VerifyResult::Invalid { reason } => { ... }
}

// Or ignore it with `..`:
match result {
    VerifyResult::Valid { references, .. } => { ... }
    VerifyResult::Invalid { reason } => { ... }
}
```

`VerifiedKeyInfo` provides:

| Field | Type | Description |
|-------|------|-------------|
| `algorithm` | `String` | Algorithm name, e.g. `"RSA"`, `"EC-P256"`, `"HMAC"` |
| `key_name` | `Option<String>` | Key name if resolved from `KeysManager` by name |
| `x509_chain` | `Vec<Vec<u8>>` | DER-encoded X.509 certificate chain (leaf first) |

#### C14N `inclusive_prefixes` parameter generalized

`canonicalize()`, `canonicalize_doc()`, and `exclusive::canonicalize()` now
accept `&[S]` where `S: AsRef<str>` instead of `&[String]`. This lets you
pass `&["ns1", "ns2"]` directly without allocating `String`s.

Existing code passing `&Vec<String>` or `&[String]` compiles unchanged.
However, **empty slices `&[]` now require a type annotation** since Rust
cannot infer `S`:

```rust
// Before:
canonicalize(xml, mode, None, &[])

// After — pick one:
canonicalize(xml, mode, None, &[] as &[&str])
canonicalize(xml, mode, None, &[] as &[String])

// Or pass a typed empty vec:
let empty: Vec<&str> = vec![];
canonicalize(xml, mode, None, &empty)
```

### Added

#### Builder methods on context types

`DsigContext` and `EncContext` now support fluent builder-style configuration.
All fields remain `pub`, so direct assignment still works.

```rust
// Before:
let mut ctx = DsigContext::new(keys_manager);
ctx.trusted_keys_only = true;
ctx.strict_verification = true;
ctx.hmac_min_out_len = 128;

// After — either style works:
let ctx = DsigContext::new(keys_manager)
    .with_trusted_keys_only(true)
    .with_strict_verification(true)
    .with_hmac_min_out_len(128);
```

**`DsigContext` builder methods:**
`with_debug`, `with_insecure`, `with_verify_keys`, `with_verification_time`,
`with_skip_time_checks`, `with_enabled_key_data_x509`, `with_trusted_keys_only`,
`with_strict_verification`, `with_hmac_min_out_len`, `with_base_dir`

**`EncContext` builder methods:**
`with_disable_cipher_reference`

#### Top-level re-exports

The `bergshamra` crate now re-exports the most commonly used types and
functions at the top level. You no longer need to reach into sub-crate modules:

```rust
// Before:
use bergshamra_dsig::DsigContext;
use bergshamra_dsig::verify::verify;
use bergshamra_keys::KeysManager;
use bergshamra_core::Error;

// After:
use bergshamra::{DsigContext, verify, KeysManager, Error};
```

**Re-exported types:** `Error`, `DsigContext`, `EncContext`, `KeysManager`,
`Key`, `KeyData`, `KeyUsage`, `VerifyResult`, `VerifiedReference`,
`VerifiedKeyInfo`

**Re-exported functions:** `verify`, `sign`, `encrypt`, `decrypt`,
`decrypt_to_bytes`

The existing module re-exports (`bergshamra::dsig`, `bergshamra::enc`, etc.)
are unchanged.

#### New trait implementations

| Type | Added |
|------|-------|
| `DsigContext` | `Debug` |
| `EncContext` | `Debug` |
| `KeysManager` | `Debug` (already had `Clone`) |
| `VerifyResult` | `Clone` (already had `Debug`) |
| `C14nMode` | `Display` (prints the W3C algorithm URI) |

#### X.509 KeyInfo XML builders

Two new public functions in `bergshamra_keys` for generating `<ds:KeyInfo>`
fragments containing X.509 certificates:

```rust
// From base64-encoded DER strings:
let xml = bergshamra_keys::build_x509_key_info(&[cert_b64]);

// From raw DER bytes:
let xml = bergshamra_keys::build_x509_key_info_from_der(&[cert_der]);
```

### Changed

- Internal XML generation in `sign.rs`, `verify.rs`, `encrypt.rs`, and
  `keyinfo.rs` migrated from `format!()` string interpolation to Uppsala's
  `XmlWriter` API. No behavioral changes.

## 0.2.1

Initial public release with full XML-DSig, XML-Enc, and C14N support.
