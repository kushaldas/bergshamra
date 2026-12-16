# ADR-0018: Pooled PKCS#11 HSM Signing and Shared Signer Integration

**Date:** 2026-12-16
**Status:** Accepted
**Deciders:** Kushal Das
**Related:** `kryptering 0.8.3` ADR 0003 (token validation), ADR 0004 (PKCS#11 module lifetime), ADR 0005 (bounded PKCS#11 session pooling and single-flight failover)

---

## Context

`kryptering 0.8.3` introduced `Pkcs11SessionPool` and `PooledPkcs11Signer` alongside the existing fixed-session `Pkcs11Session` / `Pkcs11Signer`:

- Single-session `Pkcs11Signer` holds one `Arc<Mutex<cryptoki::session::Session>>`. Under multi-threaded workloads, every signing thread serializes behind that mutex for the full HSM round-trip (mutex convoying and steep p99 spikes), and a token reset or HSM cluster failover permanently poisons the session handle until rebuilt.
- `Pkcs11SessionPool` lazily grows sessions up to a bounded cap (`DEFAULT_MAX_SESSIONS = 4`, auto-adapting downward on `CKR_SESSION_COUNT`), executes `C_Sign` outside the pool lock, lets multiple signers for different keys on the same token share one login epoch without triggering `CKR_USER_ALREADY_LOGGED_IN`, and performs generation-tagged single-flight failover with slot re-enumeration and fatal-PIN latching.

In Bergshamra, `DsigContext` accepts injected signers via `pub hsm_signer: Option<Box<dyn kryptering::Signer>>` and `pub hsm_verifier: Option<Box<dyn kryptering::Verifier>>`. Before this change:

1. Callers had to depend directly on `kryptering` (risking version skew) to reach `kryptering::pkcs11::{Pkcs11Provider, Pkcs11SessionPool, PooledPkcs11Signer}` and `SignatureAlgorithm`.
2. `DsigContext::hsm_signer` owned a `Box<dyn Signer>` and `PooledPkcs11Signer` is intentionally not `Clone`, so callers that needed per-request `DsigContext` instances (e.g., per-request `url_maps`, `id_attrs`, or `base_dir`) had no ergonomic zero-overhead way to share one startup-bound `Arc<PooledPkcs11Signer>` without either writing a custom adapter or repeating expensive `pool.signer(...)` HSM object lookups per request.
3. Algorithm mismatch checks between `ctx.hsm_signer.algorithm()` and the XML `<SignatureMethod>` URI ran *after* canonicalization and reference digest hashing—wasting CPU on multi-megabyte XML payloads before rejecting a misconfigured signer.

## Decision

1. **Facade re-exports in `bergshamra`.**
   Re-export `kryptering::pkcs11` under `#[cfg(feature = "pkcs11")]` and re-export `EcCurve`, `HashAlgorithm`, `SignatureAlgorithm`, `Signer`, and `Verifier` from the top-level `bergshamra` crate so downstream applications wire `Pkcs11SessionPool` and `PooledPkcs11Signer` directly through `bergshamra` with no direct `kryptering` dependency.

2. **Non-breaking shared HSM signer/verifier builders on `DsigContext`.**
   Keep `pub hsm_signer: Option<Box<dyn Signer>>` and `pub hsm_verifier: Option<Box<dyn Verifier>>` unchanged for full SemVer compatibility, and add:
   - `DsigContext::with_shared_hsm_signer<S: kryptering::Signer + ?Sized + 'static>(self, signer: Arc<S>) -> Self`
   - `DsigContext::with_shared_hsm_verifier<V: kryptering::Verifier + ?Sized + 'static>(self, verifier: Arc<V>) -> Self`

   Internally, private `SharedSigner<S: ?Sized>(Arc<S>)` and `SharedVerifier<V: ?Sized>(Arc<V>)` adapters forward `#[inline]` to `self.0`. When `S` is a concrete type (such as `Arc<PooledPkcs11Signer>`), `Box<dyn Signer>` stores a single pointer-sized `Arc` and dispatches directly to `PooledPkcs11Signer::sign` in **one** vtable hop (no double dynamic dispatch). Because `S: ?Sized`, `Arc<dyn Signer>` is also accepted seamlessly.

3. **Startup convenience builders gated on `pkcs11`.**
   Add `DsigContext::with_pooled_hsm_signer(&pool, key_label, algorithm)` and `DsigContext::with_pooled_hsm_signer_by_id(&pool, key_label, key_id, algorithm)` under `#[cfg(feature = "pkcs11")]`. Both bind a `PooledPkcs11Signer` eagerly at startup and map `kryptering::Error` into `bergshamra_core::Error`.

4. **Fail-fast HSM algorithm validation before C14N and reference digesting.**
   Consolidate the alias-aware `<SignatureMethod>` vs `hsm_signer.algorithm()` check into a single `#[inline] fn ensure_hsm_signer_matches(...)` helper in `bergshamra-dsig::sign` and invoke it before expensive work across all signing entry points:
   - `sign_enveloped_xml` — before single-pass streaming C14N and SHA hashing of the payload.
   - `build_enveloped_signature_from_digest` — before building, parsing, and canonicalizing the `<ds:Signature>` wrapper.
   - `sign_enveloped_document_with_node` — before mutating the caller's `uppsala::Document`.
   - `sign_owned_with_target` and `sign_document_node` — immediately after reading `<SignatureMethod>` (after XML parse and duplicate-ID validation), before computing `<Reference>` digests.

## Performance Characteristics and Usage Patterns

### Recommended patterns

1. **Pattern A — Shared `Arc<DsigContext>` (fastest, zero per-request allocation).**
   When context settings are static across requests (the common case for SAML IdPs and signing services), bind `PooledPkcs11Signer` once at startup via `with_pooled_hsm_signer` (or `with_hsm_signer(Box::new(signer))`), wrap `DsigContext` in `Arc<DsigContext>`, and call `sign_enveloped_xml(&ctx, ...)` or `sign(&ctx, ...)` concurrently from worker threads. Pairing `sign_enveloped_xml` (single-pass streaming C14N + pipelined digest) with `Pkcs11SessionPool` eliminates both DOM allocation on the payload and mutex convoying on the HSM.

2. **Pattern B — Per-request `DsigContext` with `with_shared_hsm_signer`.**
   When each request needs distinct `url_maps`, `id_attrs`, or `base_dir`, build `Arc<PooledPkcs11Signer>` once at startup and pass `Arc::clone(&signer)` into `DsigContext::with_shared_hsm_signer(...)`. This avoids repeating PKCS#11 object discovery (`C_FindObjects`), attribute queries (`C_GetAttributeValue`), and EC/EdDSA companion key-pair proofs (`C_Sign` + `C_Verify`) on every request, costing only an atomic refcount bump and one 8-byte `Box` allocation.

3. **Anti-pattern — Do NOT call `pool.signer(...)` or `with_pooled_hsm_signer(...)` per request.**
   Every `pool.signer(...)` call acquires the pool lock, queries the token to pin key identity, and creates a new binding ID that must be evicted on drop. Always construct signers once at startup (or on explicit key rotation).

### Single-threaded vs. multi-threaded impact

- **Single-threaded / one-off signing:** Because `Pkcs11SessionPool` opens sibling sessions lazily, single-threaded workloads open only 1 session and match fixed-session `Pkcs11Signer` throughput and latency (`~6,416` vs `6,555` ops/s on SoftHSM2 ECDSA P-256; `391` vs `393` ops/s on RSA-2048; see Kryptering ADR 0005).
- **Multi-threaded signing:** Under concurrency, Kryptering's SoftHSM2 benchmarks show 2.75× throughput at 4 threads (with 19× lower p99 latency on ECDSA P-256) and 4.0× throughput / 15× lower p99 latency at 8 threads on RSA-2048 (`max_sessions = 8`), without mutex convoying.

## Security Considerations

- **PIN retention in memory:** Automatic failover re-login requires `Pkcs11SessionPool` to retain the token PIN in `Zeroizing<Vec<u8>>` (redacted in `Debug` output). Deployments whose security or FIPS policy forbids retaining the PIN in process memory or mandates a single fixed session handle should continue using `Pkcs11Session` + `Pkcs11Signer`.
- **Key-identity pinning and key rotation:** `PooledPkcs11Signer` pins verifiable key-specific PKCS#11 attributes (`CKA_UNIQUE_ID`, `CKA_PUBLIC_KEY_INFO`, `CKA_MODULUS`, `CKA_EC_POINT`, or a fresh random domain-separated `C_Sign` + `C_Verify` companion proof for ECDSA/EdDSA on PKCS#11 v2.40). Relabelling or rotating a key on the token causes sibling and post-failover sessions to fail closed with `Error::Key` until the application creates a fresh signer via `pool.signer(...)` and swaps the context/signer `Arc`.
- **Single-token login discipline (Kryptering ADR 0003):** `C_Login` fails closed on `CKR_USER_ALREADY_LOGGED_IN`. Do not open a separate `Pkcs11Provider::open_session(pin)` on the same token while a `Pkcs11SessionPool` is active in the same process. Verify signatures in software using the public certificate whenever possible (verification does not require HSM private-key access), and share one `Pkcs11SessionPool` across all signing keys on that token.
- **Scope of pooling:** In `kryptering 0.8.3`, only asymmetric signing (`PooledPkcs11Signer` for `CKO_PRIVATE_KEY`) is pooled. `Pkcs11Verifier`, `Pkcs11HmacSigner`, `Pkcs11Decryptor`, `Pkcs11Encryptor`, and `Pkcs11KeyWrapper` remain single-session.
- **Process lifecycle and fork safety:** Per Kryptering ADR 0004, initialize PKCS#11 modules after spawning workers and never reuse or drop inherited providers, pools, or signers across `fork()`.
- **Certificate population in `<ds:KeyInfo>`:** Because HSM key material lives outside `KeysManager`, Bergshamra does not populate empty `<ds:X509Data/>` elements from `KeysManager` when `hsm_signer` is set. Supply the signing certificate explicitly in the template or via `EnvelopedSignatureOptions::key_info_xml`.

## Alternatives Considered

### Changing `pub hsm_signer: Option<Box<dyn Signer>>` to `Option<Arc<dyn Signer>>`

Rejected as a SemVer-breaking change to a public struct field on `DsigContext`. The generic `with_shared_hsm_signer<S: Signer + ?Sized + 'static>(Arc<S>)` builder preserves full source and binary compatibility, avoids double vtable indirection for concrete `Arc<PooledPkcs11Signer>`, and still supports `Arc<dyn Signer>`.

### Building a Bergshamra-specific session pool wrapper

Rejected. Session pooling, `CKR_SESSION_COUNT` cap adaptation, single-flight failover, fatal-PIN latching, and key-identity pinning belong inside `kryptering::pkcs11::pool` where raw `cryptoki::session::Session` handles and `RvError` codes are visible. Duplicating pool state in Bergshamra would add lock layers and risk diverging from Kryptering's security invariants.

## Verification

- **Unit tests (`bergshamra-dsig`):**
  - `context::tests::dsig_context_is_send_and_sync` — compile-time `Send + Sync` guarantee on `DsigContext`.
  - `context::tests::shared_hsm_signer_and_verifier_accept_concrete_and_trait_arcs` — verifies both concrete `Arc<S>` and trait-object `Arc<dyn Signer>` / `Arc<dyn Verifier>` paths plus `Debug` redaction.
  - `sign::tests::shared_hsm_signer_concurrent_xml_signing_and_fail_fast_mismatch` — exercises both Pattern A (shared `Arc<DsigContext>`) and Pattern B (per-request `DsigContext::with_shared_hsm_signer`) across concurrent threads via `sign_enveloped_xml`, and verifies fail-fast `Error::UnsupportedAlgorithm` rejection before streaming/parsing invalid XML or invoking the signer.
- **SoftHSM2 integration tests (`crates/bergshamra-dsig/tests/hsm_sign_verify.rs`, run with `--ignored --test-threads=1`):**
  - `test_hsm_pooled_rsa_xml_sign_verify` — end-to-end `Pkcs11SessionPool` + `with_pooled_hsm_signer` signing via both `sign::sign` and `sign::sign_enveloped_xml`, fail-fast algorithm mismatch rejection, clean pool drop, and XML verification via `verify::verify`.
  - `test_hsm_pooled_multi_key_and_concurrent_xml_sign` — single `Pkcs11SessionPool` (`max_sessions = 4`) serving both RSA-2048 (`test-rsa-key`, Pattern A) and ECDSA P-256 (`test-ec-key`, Pattern B) across 8 concurrent threads (64 XML signatures total), verifying every produced document.
- **Feature-matrix builds:** Verified with default features (`rustcrypto,legacy-algorithms,post-quantum,pkcs11`), `rustcrypto` without `pkcs11`, and `aws-lc,legacy-algorithms,pkcs11`.
