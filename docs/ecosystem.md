# Dependency ecosystem status

Last reviewed: 2026-12-15. The workspace requires Rust 1.89.

## Kryptering 0.8.3 and Rust 1.89 MSRV (2026-12-15)

| Direct dependency | Previous version | Updated version | Notes |
| --- | --- | --- | --- |
| `kryptering` | `0.8.2` | `0.8.3` | Published crates.io release; fixes RustCrypto ECDSA P-521 signing/verification with `ecdsa 0.17.1` / `p521 0.14.1` and raises MSRV to Rust 1.89 |
| `ecdsa` | `0.17` | `0.17.1` | Raise floor past yanked `0.17.0` |
| `p521` | `0.14` | `0.14.1` | Match `kryptering 0.8.3` |

Raising the workspace MSRV to Rust 1.89 unblocked the three Rust 1.89–requiring transitive crates in `Cargo.lock`:

```text
aes              0.9.2 -> 0.9.4
keccak           0.2.2 -> 0.2.3
kryptering       0.8.2 -> 0.8.3
ml-kem           0.3.7 -> 0.3.8
```

`cargo audit --deny warnings` passes with zero vulnerabilities, zero warnings, empty ignore list, and 267 resolved packages against the RustSec advisory database (2026-12-15; 1,650 advisories).

## Uppsala 0.12.3 and lockfile refresh (2026-12-15)

| Direct dependency | Previous version | Updated version | Notes |
| --- | --- | --- | --- |
| `uppsala` | `0.12.2` | `0.12.3` | Published crates.io release |

`cargo update` also rolled forward 13 additional Rust 1.88–compatible lockfile entries and dropped `fs_extra 1.3.0`:

```text
autocfg          1.5.1  -> 1.5.2
aws-lc-fips-sys  0.14.4 -> 0.14.5
aws-lc-rs        1.19.0 -> 1.20.0
aws-lc-sys       0.47.0 -> 0.48.0
cc               1.13.0 -> 1.14.0
cpufeatures      0.3.1  -> 0.3.2
ecdsa            0.17.0 -> 0.17.1
find-msvc-tools  0.1.17 -> 0.1.18
fs_extra         1.3.0  -> (removed)
hybrid-array     0.4.15 -> 0.4.16
ml-dsa           0.1.2  -> 0.1.3
module-lattice   0.2.6  -> 0.2.7
p521             0.14.0 -> 0.14.1
rustls           0.23.48 -> 0.23.49
uppsala          0.12.2 -> 0.12.3
```

`cargo audit --deny warnings` passes with zero vulnerabilities, zero warnings, empty ignore list, and 267 resolved packages against the RustSec advisory database (2026-12-15; 1,650 advisories).

## CLI isolation and dev-dependency cleanup (2026-12-09)

- `clap` is now optional behind the `bergshamra/cli` feature, and both the
  `bergshamra` binary and the `dsig_debug` CLI integration test declare
  `required-features = ["cli"]`. Default library builds no longer resolve or
  compile Clap; CLI builds pass `--features cli`.
- Test-only X25519 key generation in `bergshamra-crypto` and `bergshamra-keys`
  now uses `getrandom` directly instead of `rand`. Removing the direct `rand`
  dev-dependency dropped `rand 0.10.4` and `chacha20 0.10.2` from `Cargo.lock`.

## Updates applied

| Direct dependency | Previous version | Updated version | Notes |
| --- | --- | --- | --- |
| `uppsala` | `0.12.1` | `0.12.2` | Published crates.io release |
| `kryptering` | `0.7.1` | `0.8.2` | Published crates.io release (removed local `path` override) |
| `tsp-ltv` | `0.7.0` | `0.7.2` | Published crates.io release (removed local `path` override; adopts `base64 0.23`) |
| `dsa` | `0.6.3` | `0.7.0` | Enabled `hazmat` feature to match `kryptering 0.8`; uses `pkcs8 0.11` and `crypto-bigint` trimmed encoding |
| `pkcs8` | `0.10.2` | `0.11.0` | Unified PKCS#8 across RSA, EC, DSA, Ed25519, PQ, and encrypted PEM (`pkcs5 0.8`); removed `pkcs8-pq` alias |
| `slh-dsa` | `0.2.0-rc.5` | `0.2.0` | Stable release |
| `const-oid-pq` | `0.10.2` | `0.10.3` | Latest `const-oid` 0.10 patch |
| `rand` | `0.8.8` | *(removed)* | Replaced test-only X25519 generation with `getrandom` directly |

Also removed unused `signature` (`2.2.0`) from `bergshamra-keys` and unused
historical primitive declarations (`sha1`, `sha2`, `sha3`, `md-5`, `ripemd`,
`hmac`, `digest`, `aes`, `cbc`, `aes-gcm`, `des`, `aes-kw`, `hkdf`, `pbkdf2`,
`pkcs5`, `signature`) from root `[workspace.dependencies]` — `kryptering` owns
those primitive crates.

`cargo update` also rolled forward these lockfile entries:

```text
block-buffer     0.12.1 -> 0.12.2
cc               1.12.0 -> 1.13.0
crypto-bigint    0.7.11 -> 0.7.12
ctutils          0.4.8  -> 0.4.9
find-msvc-tools  0.1.16 -> 0.1.17
getrandom        0.4.3  -> 0.4.4
memchr           2.8.3  -> 2.8.4
pkcs5            0.7.1  -> 0.8.1
r-efi            6.0.0  -> 7.2.0
rustc-hash       2.1.3  -> 2.1.4
rustls           0.23.47 -> 0.23.48
salsa20          0.10.2 -> 0.11.0
scrypt           0.11.0 -> 0.12.0
serde_json       1.0.154 -> 1.0.157
```

## Completion of the RustCrypto trait-wave migration

With `kryptering 0.8.1` adopting `dsa 0.7` and `pkcs8 0.11` supporting `pkcs5
0.8` (`encryption`, `3des`, `sha1-insecure`), `bergshamra-keys` no longer needs
to straddle `pkcs8 0.10` / `dsa 0.6` / `signature 2` / `rand 0.8`. Upgrading
`dsa`, `pkcs8`, and `rand` together removed 25 legacy RustCrypto crates from
`Cargo.lock`:

`aes 0.8.4`, `block-buffer 0.10.4`, `block-padding 0.3.3`, `cbc 0.1.2`,
`cipher 0.4.4`, `cpufeatures 0.2.17`, `crypto-common 0.1.7`, `des 0.8.1`,
`digest 0.10.7`, `dsa 0.6.3`, `generic-array 0.14.7`, `hmac 0.12.1`,
`inout 0.1.4`, `lazy_static 1.5.1`, `num-bigint-dig 0.8.6`, `pbkdf2 0.12.2`,
`pkcs8 0.10.2`, `rand_chacha 0.3.1`, `rand_core 0.6.4`, `rfc6979 0.4.0`,
`sha1 0.10.7`, `sha2 0.10.9`, `signature 2.2.0`, `spin 0.9.9`,
`version_check 0.9.5`.

DSA `<DSAKeyValue>` serialization in `bergshamra-keys` now uses `crypto-bigint`'s
`to_be_bytes_trimmed_vartime()` to preserve XML CryptoBinary minimal unsigned
encoding, matching RSA 0.10. In the AWS-LC provider adapter
(`bergshamra-keys/src/alternate/loader.rs`), `pkcs8 0.11` stays limited to
`std` + `pem` (no `encryption` / `pkcs5`), keeping the AWS-LC dependency tree
free of RustCrypto primitives.

## Audit status

Updating `serde_json` (`1.0.154 -> 1.0.157`) resolved three advisories:

- [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html)
- [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html)
- [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html)

`cargo audit --deny warnings` passes with zero vulnerabilities, zero
warnings, empty ignore list, and 268 resolved packages against the RustSec
advisory database (2026-12-09; 1,630 advisories).

## Retained / ecosystem-blocked versions

`cargo outdated --workspace --depth 1` reports all direct dependencies up to
date (except the `const-oid-pq` rename alias, verified at latest `0.10.3` on
crates.io). The remaining older versions in the workspace are constrained by
upstream coupling or MSRV:

| Crate | Locked | Latest | Blocker / reason retained |
| --- | --- | --- | --- |
| `x509-cert` | `0.2.5` | `0.3.1` | Blocked by `tsp-ltv 0.7.2`, which pins `x509-cert = "0.2"` and exchanges `Certificate` / `CertificateList` types directly with `bergshamra-keys` |
| `der` | `0.7.10` | `0.8.3` | Blocked by `tsp-ltv 0.7.2` (`der = "0.7"`) and `x509-cert 0.2` |
| `spki` | `0.7.3` | `0.8.1` | Blocked by `tsp-ltv 0.7.2` (`spki = "0.7"`) and `x509-cert 0.2` |

Expected transitive duplicates remaining in `Cargo.lock`:

- `const-oid 0.9.6`, `der 0.7.10`, `pem-rfc7468 0.7.0`, `spki 0.7.3` (`tsp-ltv 0.7.2` / `x509-cert 0.2.5` / `cms 0.2.3`) alongside `const-oid 0.10.3`, `der 0.8.3`, `pem-rfc7468 1.0.0`, `spki 0.8.1`
- `rand 0.9.5` / `rand_core 0.9.5` (`num-bigint-dig 0.9.1`) alongside `rand_core 0.10.1`
- `sha3 0.11.0` (`kryptering 0.8.3`) alongside `sha3 0.12.0` (`ml-kem 0.3.8`)
- `syn 2.0.119` alongside `syn 3.0.10` (proc-macro crates)

### Unblock condition for X.509 / DER / SPKI

When `tsp-ltv` ships a release migrating to `x509-cert 0.3` / `der 0.8` /
`spki 0.8` / `cms 0.3`, bump `tsp-ltv`, `x509-cert`, `der`, and `spki` together
in one coordinated commit.

## Verification

Provider checks use separate feature sets (the workspace deliberately rejects
`--all-features`). Completed checks on 2026-12-15:

- `cargo audit --deny warnings`: 0 vulnerabilities, 0 warnings, 267 resolved packages (1,650 advisories).
- `cargo tree --locked --workspace -e normal`: verified `clap` is absent from default normal library builds and present under `-p bergshamra --features cli`.
- `cargo tree --locked --workspace --no-default-features --features aws-lc,legacy-algorithms,pkcs11 -e normal`: verified zero RustCrypto primitive crates and no `clap` in the AWS-LC tree.
- `cargo test --locked --workspace --lib`: 296 passed, 0 failed.
- `cargo test --locked -p bergshamra --features cli --bin bergshamra --test dsig_debug`: 8 passed (7 CLI unit tests + 1 CLI integration test), 0 failed.
- `cargo test --locked --workspace --no-default-features --features aws-lc,legacy-algorithms,pkcs11 --lib`: 262 passed, 0 failed.
- `cargo test --locked -p bergshamra-dsig --test trusted_key_set`: 17 passed (default) and 17 passed (AWS-LC).
- `cargo clippy --locked` with `-D warnings`: clean across default, CLI, RustCrypto complete, and AWS-LC feature sets.
- `cargo doc --locked --workspace --no-default-features --features rustcrypto,legacy-algorithms,post-quantum,pkcs11 --no-deps` with `RUSTDOCFLAGS="-D warnings"`: passed.
- `cargo +1.89.0 check --locked --workspace` and `cargo +1.89.0 check --locked -p bergshamra --features cli`: passed.
- `cargo fmt --all -- --check`: passed.

## Re-evaluation

Run `cargo update --dry-run --verbose` for in-range and MSRV constraints, then
`cargo outdated --workspace --depth 1`. Cross-check incompatible releases with
the crates.io API for renamed aliases (`const-oid-pq`) and inspect `tsp-ltv`'s
manifest before probing the `x509-cert 0.3` / `der 0.8` / `spki 0.8` migration.
