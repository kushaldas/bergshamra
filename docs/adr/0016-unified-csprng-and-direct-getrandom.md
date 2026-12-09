# ADR-0016: Unified CSPRNG via Kryptering and Direct `getrandom` in Tests

**Date:** 2026-12-09
**Status:** Accepted
**Deciders:** Kushal Das
**Supersedes:** [ADR 0003](0003-rng-choice.md)
**Related:** sibling ADR in `kryptering/docs/adr/0001-rng-choice.md`

---

## Context

[ADR 0003](0003-rng-choice.md) documented a split CSPRNG strategy in
`bergshamra-crypto/src/sign.rs` caused by the RustCrypto trait transition:

- `ml-dsa` used `rand_core 0.10` (`getrandom::SysRng`).
- `rsa 0.9` / `signature 2.2` used `rand_core 0.6` (`rand::rngs::OsRng`).
- Tests and benchmarks continued to depend directly on `rand`.

Since ADR 0003 was accepted, two architectural changes removed the underlying
split:

1. **Signing moved into Kryptering.** Bergshamra no longer calls
   `rsa::pss::SigningKey::sign_with_rng` or
   `ml_dsa::ExpandedSigningKey::sign_randomized` directly; document signing
   delegates to the selected cryptographic provider through `kryptering`
   (`0.8.2`).
2. **The RustCrypto trait-wave migration completed.** All RustCrypto crates in
   the workspace (`rsa 0.10`, `dsa 0.7`, `ecdsa 0.17`, `p256`/`p384`/`p521`
   `0.14`, `ed25519-dalek 3`, `x25519-dalek 3`, `ml-dsa 0.1.2`, `slh-dsa 0.2`)
   now target the current trait generation (`rand_core 0.10` / `getrandom 0.4` /
   `signature 3` / `digest 0.11`). Neither `rand 0.8` nor `rand_core 0.6`
   remains in the workspace.

The only remaining direct uses of `rand` in Bergshamra were four test-only
X25519 secret key generations (`rand::random::<[u8; 32]>()`), which kept
`rand 0.10.4` and `chacha20 0.10.2` in `Cargo.lock` despite `getrandom 0.4`
already being used for RSA test and benchmark key generation.

## Decision

Supersede ADR 0003 with the following policy:

1. **Production signing randomness is owned by the cryptographic provider.**
   Bergshamra delegates signing operations (and their RNG choices) to
   `kryptering` and does not maintain a split `OsRng`/`SysRng` wrapper in
   `bergshamra-crypto`.
2. **Test and benchmark randomness uses `getrandom` directly.**
   - RSA test/benchmark key generation uses `getrandom::SysRng`
     (`crates/bergshamra-crypto/src/keytransport.rs`,
     `crates/bergshamra-dsig/benches/dsig_e2e.rs`).
   - X25519 test key generation uses `getrandom::fill` directly
     (`crates/bergshamra-crypto/src/keyagreement.rs`,
     `crates/bergshamra-keys/src/loader.rs`).
3. **No direct `rand` dependency in the workspace.**
   `rand` is removed from `[workspace.dependencies]` in `Cargo.toml` and from
   `[dev-dependencies]` in `bergshamra-crypto` and `bergshamra-keys`.

## Alternatives Considered

### Keep `rand = "0.10"` as a dev-dependency for X25519 tests

Rejected. Calling `getrandom::fill` on a 32-byte array requires four lines of
helper code, matches the existing `getrandom` dev-dependency already used by
RSA tests and benchmarks, and eliminates `rand 0.10.4` and `chacha20 0.10.2`
from `Cargo.lock`.

## Consequences

### Positive

- Eliminates the historical dual-RNG split documented in ADR 0003.
- Removes `rand` from direct workspace dependencies and drops `rand 0.10.4` and
  `chacha20 0.10.2` from `Cargo.lock`.
- Every test and benchmark key-generation path in the workspace draws directly
  from the OS CSPRNG via `getrandom 0.4`.

### Neutral

- `rand 0.9.5` / `rand_core 0.9.5` remains transitively in `Cargo.lock` via
  `num-bigint-dig 0.9.1` (used for finite-field DH validation/derivation), not
  as a direct Bergshamra dependency.
- Historical ADR 0003 is left unchanged as an archival record and is explicitly
  superseded by this ADR.

## Location

- `Cargo.toml`
- `crates/bergshamra-crypto/Cargo.toml`
- `crates/bergshamra-crypto/src/keyagreement.rs`
- `crates/bergshamra-crypto/src/keytransport.rs`
- `crates/bergshamra-dsig/benches/dsig_e2e.rs`
- `crates/bergshamra-keys/Cargo.toml`
- `crates/bergshamra-keys/src/loader.rs`
