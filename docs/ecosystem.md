# Dependency ecosystem status

Last reviewed: 2026-12-03. The workspace continues to require Rust 1.88.

## Updates applied

| Direct dependency | Previous locked version | Updated version |
| --- | --- | --- |
| uppsala | 0.12.0 | 0.12.1 |
| ml-dsa | 0.1.1 | 0.1.2 |
| tsp-ltv | 0.6.0 | 0.6.1 |
| base64 | 0.22.1 | 0.23.1 |
| yasna | 0.5.2 | 0.6.0 |
| num-bigint-dig | 0.8.6 | 0.9.1 |
| criterion | 0.5.1 | 0.8.2 |
| pem-rfc7468 | 0.7.0 | 1.0.0 |

The new major versions above do not exchange crypto traits with the retained
RSA/DSA stack. Bergshamra uses num-bigint-dig for its own finite-field DH
validation and derivation, exchanging byte arrays with the crypto provider.
DSA still brings num-bigint-dig 0.8 transitively; 0.9 adds its own rand 0.9
dependency. Upstream dependencies still use base64 0.22. These duplicates are
expected. Criterion's deprecated `black_box` re-export was replaced with
`std::hint::black_box` in all three benchmarks.
Criterion 0.8 also brings `alloca`, whose build script requires a C compiler
for tests and benchmarks. It is a development dependency; the default runtime
dependency graph remains Rust-only.

`cargo update` also rolled forward these existing lockfile entries:

```text
aws-lc-fips-sys     0.14.3 -> 0.14.4
aws-lc-rs          1.18.2 -> 1.19.0
aws-lc-sys         0.46.0 -> 0.47.0
cc                  1.8.0 -> 1.11.1
crypto-bigint      0.7.10 -> 0.7.11
ctutils             0.4.6 -> 0.4.8
der                 0.8.2 -> 0.8.3
elliptic-curve      0.14.1 -> 0.14.3
find-msvc-tools    0.1.14 -> 0.1.15
inout               0.2.5 -> 0.2.6
itoa               1.0.18 -> 1.0.19
js-sys             0.3.106 -> 0.3.107
libc               0.2.190 -> 0.2.191
log                0.4.34 -> 0.4.35
ml-kem              0.3.2 -> 0.3.4
module-lattice      0.2.3 -> 0.2.4
pkcs1           0.8.0-rc.5 -> 0.8.0
smallvec           1.16.3 -> 1.16.5
syn                 3.0.9 -> 3.0.10
wasm-bindgen       0.2.129 -> 0.2.130
web-sys            0.3.106 -> 0.3.107
```

The wasm-bindgen macro, macro-support, and shared crates moved to 0.2.130 too.
ML-DSA 0.1.2 now also brings sha3 0.12; Kryptering retains sha3 0.11 internally.

## 2026-12-03 dependency-generation consolidation

Bergshamra's DSA and encrypted-PKCS#8 paths moved onto the same current
RustCrypto trait generation already used by RSA, the EC curves, Ed25519 and
Kryptering:

| Dependency family | Previous | Current |
| --- | --- | --- |
| DSA | dsa 0.6 | dsa 0.7 |
| Digest traits | digest 0.10 | digest 0.11 |
| Cipher traits | cipher 0.4 | cipher 0.5 |
| Signature traits | signature 2 | signature 3 |
| PKCS#8 | pkcs8 0.10 plus a `pkcs8-pq` 0.11 alias | pkcs8 0.11 |
| Randomness traits | rand_core 0.6 | rand_core 0.10 for cryptographic consumers |

The migration removed the old AES, CBC, DES, HMAC, PBKDF2, SHA-1, SHA-2,
num-bigint-dig and rand branches that were retained only by DSA 0.6 and
PKCS#8 0.10. Test-only X25519 key generation now uses `getrandom` directly,
so rand 0.8 is no longer a direct development dependency. Unused historical
primitive declarations were removed from `[workspace.dependencies]`.

DSA XML CryptoBinary serialization now trims the public `crypto-bigint`
values explicitly, preserving the required minimal unsigned big-endian
encoding. DSA private and public key decoding, encrypted PKCS#8 decryption,
and post-quantum imports now all use PKCS#8 0.11.

`cargo update` also advanced rustls 0.23.47 to 0.23.48 within the existing
version requirement.

Clap is now optional behind the `bergshamra/cli` feature. The binary and its
CLI integration test declare that feature as required, so ordinary library
builds no longer resolve or compile Clap. CLI builds use `--features cli`.

## RSA 0.10 migration

Kryptering 0.7.1 replaces its exact RSA prerelease pin with `rsa = "0.10"`.
The workspace now requires Kryptering >= 0.7.1, RSA 0.10 and PKCS#1 0.8.
`cargo update` moved Kryptering 0.7.0 -> 0.7.1 and RSA 0.10.0-rc.19 -> 0.10.0;
the direct upgrade also removed RSA 0.9.10 and PKCS#1 0.7.5 from Cargo.lock.
There is now one RSA implementation in the lockfile.

RSA imports and exports use PKCS#8 0.11 / SPKI 0.8 traits alongside the EC
curves. Encrypted PEM is decrypted once using PKCS#8 0.11, then parsed using
each algorithm's decoding traits.
RSA public components now use crypto-bigint's trimmed big-endian encoding to
preserve XML CryptoBinary's minimal unsigned encoding (including `AQAB` for
exponent 65537). A regression test covers this representation change.
RSA 0.10 also enforces a minimum 1024-bit RSA key on import, so the old
512-bit XMLSEC intermediate is rejected. Positive trust-chain unit tests now
use the existing RSA-2048/SHA-256 rollover fixtures with both providers; a
separate test checks rejection of the old chain.

RSA test/benchmark key generation now uses `getrandom::SysRng`, matching
RSA 0.10's rand_core 0.10 traits.

### Audit status

Both advisory exceptions were removed from `.cargo/audit.toml`:

- [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html):
  patched by RSA >= 0.10.0. No affected RSA version remains.
- [RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097.html):
  fixed in rand >= 0.9.3 on the retained 0.9 line. The lockfile contains
  rand 0.9.5 through num-bigint-dig; rand 0.8 is no longer present.

`cargo audit --deny warnings` passes without ignored advisories as of
2026-12-03 (269 packages and 1,597 advisories). This describes the resolved
lockfile; downstream applications should update and audit their own lockfiles
too.

## Remaining duplicate generations

No `digest 0.10`, `cipher 0.4`, `signature 2`, DSA 0.6, PKCS#8 0.10 or rand
0.8 package remains in the resolved workspace. The remaining duplicates have
separate upstream boundaries:

| Family | Resolved versions | Current boundary |
| --- | --- | --- |
| DER/SPKI | der 0.7/0.8, spki 0.7/0.8, const-oid 0.9/0.10, pem-rfc7468 0.7/1.0 | tsp-ltv 0.7 uses cms 0.2 and x509-cert 0.2; these certificate types cross the Bergshamra API boundary |
| Base64 | 0.22/0.23 | tsp-ltv 0.7 retains base64 0.22 |
| SHA-3 | 0.11/0.12 | Kryptering uses 0.11 while ML-DSA 0.1.2 uses 0.12 |
| RNG plumbing | rand_core 0.9/0.10 and getrandom 0.3/0.4 | num-bigint-dig 0.9 retains rand 0.9; cryptographic consumers use rand_core/getrandom 0.10/0.4 |
| Proc-macro parser | syn 2/3 | current derive crates are split across the two supported Syn generations |

The ASN.1 branch cannot be completed in Bergshamra alone. `cms 0.3.0-rc.2`
has adopted der 0.8, spki 0.8 and x509-cert 0.3, but no stable CMS 0.3
release exists yet. The safe completion point is a tsp-ltv release based on a
stable CMS 0.3 and x509-cert 0.3; Bergshamra can then migrate all shared
certificate types in one change.

## Verification of the 2026-12-03 consolidation

- `cargo check --workspace` passed with Clap absent from the default normal
  dependency graph.
- `cargo check -p bergshamra --features cli --all-targets` passed and included
  clap, clap_builder and clap_derive.
- `cargo test --locked --workspace --lib`: 236 passed.
- `cargo test --locked -p bergshamra --features cli --test dsig_debug`: one
  passed.
- AWS-LC library matrix (`--no-default-features --features
  aws-lc,legacy-algorithms,pkcs11`): 202 passed, and its normal dependency
  graph contains no RustCrypto primitive implementation.
- Default, CLI and AWS-LC Clippy checks passed with `-D warnings`.
- `cargo +1.88.0 check --locked --workspace` passed.
- `cargo fmt --all -- --check`, `git diff --check`, and
  `cargo audit --deny warnings` passed; the audit scanned 269 dependencies
  against 1,597 advisories.
- Dependency-tree assertions confirmed the old crypto generations listed
  above are absent.

## Verification of the RSA migration

Provider checks use separate feature sets: the workspace deliberately rejects
`--all-features`. Completed checks:

- `cargo test --locked --workspace --lib`: 218 passed.
- AWS-LC equivalent (`--no-default-features --features
  aws-lc,legacy-algorithms,pkcs11`): 188 passed.
- `cargo test --locked -p bergshamra-dsig --test trusted_key_set`: 17 passed
  with each provider.
- `cargo clippy --locked --workspace --all-targets -- -D warnings` passed
  for both the default and AWS-LC feature sets.
- `cargo +1.88.0 check --locked --workspace` passed.
- `cargo fmt --all -- --check` and `git diff --check` passed.
- `cargo audit --deny warnings --json`: zero vulnerabilities, zero warnings,
  empty ignore list, 303 resolved packages.

- `cargo build --locked --release` passed.
- XMLSEC encryption: 700 passed, zero failures, one existing DH fixture skip.

The initial XMLSEC DSig run reported 83 failures caused by the newly rejected
512-bit certificates (82 import failures and one RSA-MD5 fixture whose signer
is 512 bits). The runner now executes those verification commands and records
only the known rejections, with the exact legacy CA parameters, as skips.
Signature creation and negative verification phases remain active. The
RSA-MD5 existing-signature exception is restricted to that single fixture.
The completed DSig run reports 364 passed, zero failures, 86 skipped (83 RSA
and three existing GOST cases). README, justfile and the CI gate use these totals.
Positive chain-validation unit tests and rollover integration tests continue
to run against supported RSA-2048 fixtures with each provider.

FIPS and hardware-backed PKCS#11 execution were not exercised.

## Re-evaluation

Run `cargo update --dry-run --verbose` for in-range and MSRV constraints, then
`cargo outdated --workspace --depth 1`. Cross-check incompatible releases with
the crates.io API because of the tool limitations above. Inspect the updated
Kryptering and tsp-ltv manifests before probing further trait migrations.
