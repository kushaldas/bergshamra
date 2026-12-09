# Dependency ecosystem status

Last reviewed: 2026-12-08. The workspace continues to require Rust 1.88.

## Updates applied

| Direct dependency | Previous version | Updated version | Notes |
| --- | --- | --- | --- |
| `uppsala` | `0.12.1` | `0.12.2` | Published crates.io release |
| `kryptering` | `0.7.1` | `0.8.1` | Published crates.io release (removed local `path` override) |
| `tsp-ltv` | `0.7.0` | `0.7.1` | Published crates.io release (removed local `path` override) |
| `dsa` | `0.6.3` | `0.7.0` | Enabled `hazmat` feature to match `kryptering 0.8.1`; uses `pkcs8 0.11` and `crypto-bigint` trimmed encoding |
| `pkcs8` | `0.10.2` | `0.11.0` | Unified PKCS#8 across RSA, EC, DSA, Ed25519, PQ, and encrypted PEM (`pkcs5 0.8`); removed `pkcs8-pq` alias |
| `slh-dsa` | `0.2.0-rc.5` | `0.2.0` | Stable release |
| `const-oid-pq` | `0.10.2` | `0.10.3` | Latest `const-oid` 0.10 patch |
| `rand` | `0.8.8` | `0.10.4` | Dev-dependency only |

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

`cargo audit --deny warnings --json` passes with zero vulnerabilities, zero
warnings, empty ignore list, and 271 resolved packages against RustSec
advisory-db commit `35cac1c5054654c38bccc4e77818412dd03f1f3d` (2026-12-08;
1,629 advisories).

## Retained / ecosystem-blocked versions

`cargo outdated --workspace --depth 1` reports all direct dependencies up to
date (except the `const-oid-pq` rename alias, verified at latest `0.10.3` on
crates.io). The remaining older versions in the workspace are constrained by
upstream coupling or MSRV:

| Crate | Locked | Latest | Blocker / reason retained |
| --- | --- | --- | --- |
| `x509-cert` | `0.2.5` | `0.3.1` | Blocked by `tsp-ltv 0.7.1`, which pins `x509-cert = "0.2"` and exchanges `Certificate` / `CertificateList` types directly with `bergshamra-keys` |
| `der` | `0.7.10` | `0.8.3` | Blocked by `tsp-ltv 0.7.1` (`der = "0.7"`) and `x509-cert 0.2` |
| `spki` | `0.7.3` | `0.8.1` | Blocked by `tsp-ltv 0.7.1` (`spki = "0.7"`) and `x509-cert 0.2` |
| `aes` (transitive) | `0.9.2` | `0.9.4` | `aes 0.9.4` requires Rust 1.89; held at `0.9.2` by `resolver = "3"` to preserve workspace Rust 1.88 MSRV |

Expected transitive duplicates remaining in `Cargo.lock`:

- `base64 0.22.1` (`tsp-ltv 0.7.1`) alongside `base64 0.23.1`
- `const-oid 0.9.6`, `der 0.7.10`, `pem-rfc7468 0.7.0`, `spki 0.7.3` (`tsp-ltv 0.7.1` / `x509-cert 0.2.5` / `cms 0.2.3`) alongside `const-oid 0.10.3`, `der 0.8.3`, `pem-rfc7468 1.0.0`, `spki 0.8.1`
- `rand 0.9.5` / `rand_core 0.9.5` (`num-bigint-dig 0.9.1`) alongside `rand 0.10.4` / `rand_core 0.10.1`
- `sha3 0.11.0` (`kryptering 0.8.1`) alongside `sha3 0.12.0` (`ml-kem 0.3.4`)
- `syn 2.0.119` alongside `syn 3.0.10` (proc-macro crates)

### Unblock condition for X.509 / DER / SPKI

When `tsp-ltv` ships a release migrating to `x509-cert 0.3` / `der 0.8` /
`spki 0.8` / `cms 0.3`, bump `tsp-ltv`, `x509-cert`, `der`, and `spki` together
in one coordinated commit.

## Verification

Provider checks use separate feature sets (the workspace deliberately rejects
`--all-features`). Completed checks on 2026-12-08:

- `cargo outdated --workspace --depth 1`: all dependencies up to date.
- `cargo audit --deny warnings --json`: 0 vulnerabilities, 0 warnings, 271 resolved packages.
- `cargo test --locked --workspace --lib`: 240 passed, 0 failed.
- `cargo test --locked --workspace --lib --no-default-features --features aws-lc,legacy-algorithms,pkcs11`: 207 passed, 0 failed.
- `cargo test --locked -p bergshamra-dsig --test trusted_key_set`: 17 passed (default) and 17 passed (AWS-LC).
- `cargo clippy --locked -p bergshamra-keys -p bergshamra-crypto -p bergshamra-pkcs12 --all-targets -- -D warnings`: clean for both default and AWS-LC feature sets.
- `cargo tree -e normal --no-default-features --features aws-lc,legacy-algorithms,pkcs11 -p bergshamra`: verified zero RustCrypto primitive crates in the AWS-LC tree.
- `cargo +1.88.0 check --locked --workspace`: passed.
- `cargo fmt --check -p bergshamra-keys`: passed.

## Re-evaluation

Run `cargo update --dry-run --verbose` for in-range and MSRV constraints, then
`cargo outdated --workspace --depth 1`. Cross-check incompatible releases with
the crates.io API for renamed aliases (`const-oid-pq`) and inspect `tsp-ltv`'s
manifest before probing the `x509-cert 0.3` / `der 0.8` / `spki 0.8` migration.
