# Bergshamra — build, test, and integration test recipes
_default:
  @just --list


# Paths
shim := justfile_directory() / "tests/xmlsec1-shim.py"
topfolder := justfile_directory() / "test-data"
dsig_expected := "--- TOTAL OK: 364; OK (percent): 80; TOTAL FAILED: 0; TOTAL SKIPPED: 86"
enc_expected := "--- TOTAL OK: 700; OK (percent): 99; TOTAL FAILED: 0; TOTAL SKIPPED: 1"

# Build
build:
    cargo build --features cli

build-release:
    cargo build --release --features cli

# Unit tests
test:
    cargo test --features cli

test-crate crate:
    cargo test -p {{crate}}

# Lint and format
clippy:
    cargo clippy --workspace

fmt-check:
    cargo fmt --all -- --check

fmt:
    cargo fmt --all

# Integration tests (xmlsec test suite via shim)
# All integration tests require a release build and run from the project root.

# Benchmark harnesses (P0 measurement infrastructure)
bench-c14n:
    cargo bench -p bergshamra-c14n --bench c14n

bench-dsig:
    cargo bench -p bergshamra-dsig --bench dsig_e2e

# Peak-RSS harness; requires a release build and test-data/ (see performance.md)
bench-memory BIN=`echo target/release/bergshamra`:
    bash scripts/membench.sh {{BIN}}

# CLI wall-time harness; pass two binaries for A/B: `just bench-cli binA binB`
bench-cli *ARGS:
    bash scripts/hyperfine.sh {{ARGS}}

# Run DSig integration tests, log to /tmp
test-dsig: build-release
    bash {{topfolder}}/testrun.sh {{topfolder}}/testDSig.sh openssl "{{topfolder}}" "{{shim}}" pem \
        > /tmp/dsig-results.txt 2>&1
    grep -F -- '{{dsig_expected}}' /tmp/dsig-results.txt

# Run Enc integration tests, log to /tmp
test-enc: build-release
    bash {{topfolder}}/testrun.sh {{topfolder}}/testEnc.sh openssl "{{topfolder}}" "{{shim}}" pem \
        > /tmp/enc-results.txt 2>&1
    grep -F -- '{{enc_expected}}' /tmp/enc-results.txt

# Run both DSig and Enc integration tests
test-all: test-dsig test-enc

# Run a single DSig test by name (e.g., just test-one aleksey-xmldsig-01/enveloped-sha1-rsa-sha1)
test-one name: build-release
    XMLSEC_TEST_NAME={{name}} \
        bash {{topfolder}}/testrun.sh {{topfolder}}/testDSig.sh openssl "{{topfolder}}" "{{shim}}" pem

# Run a single Enc test by name
test-one-enc name: build-release
    XMLSEC_TEST_NAME={{name}} \
        bash {{topfolder}}/testrun.sh {{topfolder}}/testEnc.sh openssl "{{topfolder}}" "{{shim}}" pem

# Run a single DSig test with debug output (shows pre-digest and pre-signature data)
test-debug name: build-release
    XMLSEC_SHIM_DEBUG=1 XMLSEC_TEST_NAME={{name}} \
        bash {{topfolder}}/testrun.sh {{topfolder}}/testDSig.sh openssl "{{topfolder}}" "{{shim}}" pem

# Show the latest failed.log for DSig tests
dsig-failures:
    @ls -t /tmp/xmlsec-testDSig.sh-openssl-*/failed.log 2>/dev/null | head -1 | xargs cat 2>/dev/null || echo "No DSig failed.log found. Run 'just test-dsig' first."

# Show the latest failed.log for Enc tests
enc-failures:
    @ls -t /tmp/xmlsec-testEnc.sh-openssl-*/failed.log 2>/dev/null | head -1 | xargs cat 2>/dev/null || echo "No Enc failed.log found. Run 'just test-enc' first."

# HSM test setup (initializes SoftHSM2 token with RSA and EC keys)
hsm-setup:
    bash {{justfile_directory()}}/hsm-test/setup.sh

# Run HSM integration tests (requires hsm-setup first)
test-hsm: build
    SOFTHSM2_CONF={{justfile_directory()}}/hsm-test/softhsm2.local.conf \
        cargo test -p bergshamra-dsig --test hsm_sign_verify -- --ignored --nocapture --test-threads=1

# Run all tests including HSM
test-all-with-hsm: test-all test-hsm

# Show summary of latest test runs
summary:
    @echo "=== DSig ===" && grep 'TOTAL OK' /tmp/dsig-results.txt 2>/dev/null || echo "No DSig results. Run 'just test-dsig' first."
    @echo "=== Enc ===" && grep 'TOTAL OK' /tmp/enc-results.txt 2>/dev/null || echo "No Enc results. Run 'just test-enc' first."
