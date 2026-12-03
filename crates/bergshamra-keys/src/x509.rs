#![forbid(unsafe_code)]

//! X.509 certificate chain validation.
//!
//! Validates leaf certificates against trusted roots with optional intermediate
//! certificates. Supports time override, CRL checking, and chain building.
//!
//! This module is a facade over [`tsp_ltv`] — the shared trust/validation
//! infrastructure used across the e-signing family of crates.

use bergshamra_core::Error;
use der::{Decode, Encode};
use tsp_ltv::crypto::verify::{
    verify_certificate_signature_with_policy, verify_signature_by_algid_with_policy,
    SignaturePolicy,
};
use tsp_ltv::error::TrustError;
use tsp_ltv::trust::TrustStore;
use x509_cert::Certificate;

/// Maximum path expansions and signature verifications per validation.
///
/// Certificate pools can contain many certificates with the same subject and
/// key. A depth limit alone does not prevent a combinatorial path search, so a
/// single budget is shared by the leaf-chain and CRL-issuer searches.
const MAX_CERTIFICATE_VALIDATION_WORK: usize = 1024;

#[derive(Debug)]
enum ChainSearchError {
    Validation(TrustError),
    WorkBudgetExhausted,
}

impl std::fmt::Display for ChainSearchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(error) => error.fmt(f),
            Self::WorkBudgetExhausted => {
                f.write_str("certificate validation work budget exhausted")
            }
        }
    }
}

impl From<TrustError> for ChainSearchError {
    fn from(error: TrustError) -> Self {
        Self::Validation(error)
    }
}

#[derive(Debug)]
struct ValidationState {
    validation_time: Option<der::DateTime>,
    remaining_work: usize,
}

impl ValidationState {
    fn new(validation_time: Option<der::DateTime>, work_limit: usize) -> Self {
        Self {
            validation_time,
            remaining_work: work_limit,
        }
    }

    /// Reserve work before performing path expansion or signature checks.
    fn consume(&mut self, amount: usize) -> Result<(), ChainSearchError> {
        if self.remaining_work < amount {
            self.remaining_work = 0;
            return Err(ChainSearchError::WorkBudgetExhausted);
        }
        self.remaining_work -= amount;
        Ok(())
    }
}

/// The signature-algorithm policy applied to certificate-chain verification.
///
/// When bergshamra is built with the `legacy-algorithms` feature, certificate
/// signatures over weak/deprecated digests (MD5/SHA-1/SHA-224) are accepted so
/// historical XML-DSig interop material (the merlin/phaos/aleksey/xmldsig11 test
/// corpora, all SHA-1-era) validates. Without that feature the strict,
/// fail-closed tsp-ltv default is used and weak-digest certificate chains are
/// rejected. This mirrors how bergshamra already gates legacy digest/signature
/// support elsewhere behind the same feature.
fn cert_signature_policy() -> SignaturePolicy {
    #[cfg(feature = "legacy-algorithms")]
    {
        SignaturePolicy::allow_legacy()
    }
    #[cfg(not(feature = "legacy-algorithms"))]
    {
        SignaturePolicy::strict()
    }
}

/// Configuration for X.509 certificate chain validation.
pub struct CertValidationConfig<'a> {
    /// Trusted CA certificates (DER-encoded).
    pub trusted_certs: &'a [Vec<u8>],
    /// Untrusted intermediate certificates (DER-encoded).
    pub untrusted_certs: &'a [Vec<u8>],
    /// Optional CRLs (DER-encoded). Only direct, issuer-authenticated CRLs
    /// affect revocation; unrelated or unverifiable CRLs are ignored.
    /// The issuer certificate must be exactly trusted or chain to a trusted
    /// anchor before its CRL-signing permissions are used. Pinning the leaf
    /// alone does not authenticate an issuer supplied in untrusted or
    /// additional certificates.
    pub crls: &'a [Vec<u8>],
    /// Override verification time (format: "YYYY-MM-DD+HH:MM:SS").
    pub verification_time: Option<&'a str>,
    /// Skip time validity checks.
    pub skip_time_checks: bool,
}

/// Validate a certificate chain from a leaf cert to a trusted root.
///
/// `leaf_der` is the DER-encoded leaf certificate.
/// `additional_certs` are extra certs from the XML (the full x509_chain from KeyInfo).
/// Returns `Ok(())` if the chain is valid, `Err` otherwise.
/// Exact trusted-certificate pins do not require a self-signature, including
/// self-issued rollover certificates signed by a previous key. Validity and
/// authenticated CRL revocation checks still apply.
pub fn validate_cert_chain(
    leaf_der: &[u8],
    additional_certs: &[Vec<u8>],
    config: &CertValidationConfig<'_>,
) -> Result<(), Error> {
    let leaf = Certificate::from_der(leaf_der)
        .map_err(|e| Error::Certificate(format!("failed to parse leaf certificate: {e}")))?;

    let sig_policy = cert_signature_policy();

    // Build a TrustStore from the trusted certificates
    let mut trust_store = TrustStore::new().with_signature_policy(sig_policy);
    for der in config.trusted_certs {
        trust_store
            .add_der_certificate(der)
            .map_err(|e| Error::Certificate(format!("failed to add trusted cert: {e}")))?;
    }

    if trust_store.is_empty() {
        return Err(Error::Certificate(
            "no trusted certificates available".into(),
        ));
    }

    // Collect all available intermediate certs for chain building:
    // additional certs from XML + untrusted intermediates
    let mut pool: Vec<Certificate> = Vec::new();
    for der in additional_certs {
        if der.as_slice() == leaf_der {
            continue; // skip the leaf itself
        }
        if let Ok(c) = Certificate::from_der(der) {
            pool.push(c);
        }
    }
    for der in config.untrusted_certs {
        if let Ok(c) = Certificate::from_der(der) {
            pool.push(c);
        }
    }

    // Resolve validation time
    let validation_time = if config.skip_time_checks {
        None
    } else {
        Some(resolve_verification_time(config.verification_time)?)
    };
    let mut validation_state =
        ValidationState::new(validation_time, MAX_CERTIFICATE_VALIDATION_WORK);

    // Exact certificate pins establish trust out of band. Equal subject and
    // issuer names mean self-issued, not necessarily self-signed: a rollover
    // certificate can be signed by the previous key under the same name.
    let leaf_der_owned = leaf_der.to_vec();
    if trust_store.contains_der(&leaf_der_owned) {
        // Check time validity if required
        if let Some(ref time) = validation_time {
            check_cert_time_validity(&leaf, time)?;
        }
        if !config.crls.is_empty() {
            check_crls(
                &leaf,
                config.crls,
                config.verification_time,
                &pool,
                &trust_store,
                &sig_policy,
                &mut validation_state,
            )?;
        }
        return Ok(());
    }

    // Build and verify a path from the leaf through the available
    // intermediates. Multiple certificates can legitimately share a subject,
    // so keep trying candidates until an entire path authenticates. In
    // particular, an attacker-controlled XML certificate must not shadow a
    // configured intermediate merely by appearing first in the pool.
    build_verified_chain(
        &leaf,
        &pool,
        &trust_store,
        &sig_policy,
        &mut validation_state,
    )
    .map_err(|e| Error::Certificate(format!("cannot verify certificate chain: {e}")))?;

    // Check CRLs against the leaf cert
    if !config.crls.is_empty() {
        check_crls(
            &leaf,
            config.crls,
            config.verification_time,
            &pool,
            &trust_store,
            &sig_policy,
            &mut validation_state,
        )?;
    }

    Ok(())
}

/// Find a signature-valid path that the trust store accepts.
///
/// Issuer names are not unique identifiers. This bounded depth-first search
/// therefore explores every matching issuer instead of trusting pool order.
/// Each recursion verifies the complete path accumulated so far, preserving
/// all of [`TrustStore::verify_chain`] extension, time, and anchor checks.
fn build_verified_chain(
    leaf: &Certificate,
    pool: &[Certificate],
    trust_store: &TrustStore,
    sig_policy: &SignaturePolicy,
    validation_state: &mut ValidationState,
) -> Result<Vec<Certificate>, ChainSearchError> {
    let leaf_der = leaf
        .to_der()
        .map_err(|e| TrustError::CertificateParse(format!("DER encode failed: {e}")))?;
    let mut chain = vec![leaf.clone()];
    let mut visited = vec![leaf_der];
    search_verified_chain(
        &mut chain,
        &mut visited,
        pool,
        trust_store,
        sig_policy,
        validation_state,
    )
}

fn search_verified_chain(
    chain: &mut Vec<Certificate>,
    visited: &mut Vec<Vec<u8>>,
    pool: &[Certificate],
    trust_store: &TrustStore,
    sig_policy: &SignaturePolicy,
    validation_state: &mut ValidationState,
) -> Result<Vec<Certificate>, ChainSearchError> {
    // `verify_chain` checks each link and only subject-matching anchors.
    let last = chain.last().expect("chain always contains the leaf");
    let matching_anchors = trust_store
        .certificates()
        .filter(|anchor| anchor.tbs_certificate.subject == last.tbs_certificate.issuer)
        .count();
    validation_state.consume(chain.len().saturating_add(matching_anchors))?;
    let mut last_error = match trust_store.verify_chain(chain, validation_state.validation_time) {
        Ok(_) => return Ok(chain.clone()),
        Err(error) => error,
    };

    // Match tsp-ltv's default maximum of ten intermediates, excluding the
    // leaf, to bound work and prevent cycles from causing unbounded recursion.
    if chain.len() >= 11 {
        return Err(ChainSearchError::Validation(last_error));
    }

    let current = chain
        .last()
        .expect("chain always contains the leaf")
        .clone();
    let issuer_name = current.tbs_certificate.issuer.clone();
    for candidate in pool {
        if candidate.tbs_certificate.subject != issuer_name {
            continue;
        }
        let candidate_der = candidate
            .to_der()
            .map_err(|e| TrustError::CertificateParse(format!("DER encode failed: {e}")))?;
        if visited.contains(&candidate_der) {
            continue;
        }
        validation_state.consume(1)?;
        if let Err(error) =
            verify_certificate_signature_with_policy(&current, candidate, sig_policy)
        {
            last_error = error;
            continue;
        }

        chain.push(candidate.clone());
        visited.push(candidate_der);
        match search_verified_chain(
            chain,
            visited,
            pool,
            trust_store,
            sig_policy,
            validation_state,
        ) {
            Ok(chain) => return Ok(chain),
            Err(ChainSearchError::Validation(error)) => last_error = error,
            Err(error @ ChainSearchError::WorkBudgetExhausted) => return Err(error),
        }
        visited.pop();
        chain.pop();
    }

    Err(ChainSearchError::Validation(last_error))
}

/// Parse a verification time string into a `der::DateTime`.
/// Format: "YYYY-MM-DD+HH:MM:SS"
fn parse_verification_time(s: &str) -> Result<der::DateTime, Error> {
    let s = s.trim();
    if s.len() < 19 {
        return Err(Error::Certificate(format!(
            "invalid verification time format: {s}"
        )));
    }

    let year: u16 = s[0..4]
        .parse()
        .map_err(|_| Error::Certificate(format!("invalid year in time: {s}")))?;
    let month: u8 = s[5..7]
        .parse()
        .map_err(|_| Error::Certificate(format!("invalid month in time: {s}")))?;
    let day: u8 = s[8..10]
        .parse()
        .map_err(|_| Error::Certificate(format!("invalid day in time: {s}")))?;

    // Separator can be '+' or 'T'
    let rest = &s[11..];
    let hour: u8 = rest[0..2]
        .parse()
        .map_err(|_| Error::Certificate(format!("invalid hour in time: {s}")))?;
    let min: u8 = rest[3..5]
        .parse()
        .map_err(|_| Error::Certificate(format!("invalid minute in time: {s}")))?;
    let sec: u8 = rest[6..8]
        .parse()
        .map_err(|_| Error::Certificate(format!("invalid second in time: {s}")))?;

    der::DateTime::new(year, month, day, hour, min, sec)
        .map_err(|e| Error::Certificate(format!("invalid verification time: {e}")))
}

/// Get the current time as a `der::DateTime`, or use the override.
fn resolve_verification_time(override_time: Option<&str>) -> Result<der::DateTime, Error> {
    if let Some(time_str) = override_time {
        return parse_verification_time(time_str);
    }

    // Use current system time
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| Error::Certificate(format!("system time error: {e}")))?;

    der::DateTime::from_unix_duration(now)
        .map_err(|e| Error::Certificate(format!("time conversion error: {e}")))
}

/// Convert an x509_cert Time to der::DateTime.
fn x509_time_to_datetime(t: &x509_cert::time::Time) -> Result<der::DateTime, Error> {
    Ok(t.to_date_time())
}

/// Check if a certificate is valid at the given time.
fn check_cert_time_validity(cert: &Certificate, verif_time: &der::DateTime) -> Result<(), Error> {
    let not_before = x509_time_to_datetime(&cert.tbs_certificate.validity.not_before)?;
    let not_after = x509_time_to_datetime(&cert.tbs_certificate.validity.not_after)?;

    if *verif_time < not_before {
        return Err(Error::Certificate(format!(
            "certificate is not yet valid (notBefore: {not_before:?})"
        )));
    }
    if *verif_time > not_after {
        return Err(Error::Certificate(format!(
            "certificate has expired (notAfter: {not_after:?})"
        )));
    }

    Ok(())
}

/// Check leaf certificate against CRLs.
///
/// Only direct CRLs authenticated by a key that signed the leaf are applied.
/// Unrelated or unverifiable CRLs are ignored; this optional denylist check
/// does not establish that revocation information is complete. CRL freshness
/// is not enforced, preserving the existing historical/skip-time behavior.
/// When a cert serial is found in a CRL, it's considered revoked only if the
/// revocation date is at or before the verification time.
fn check_crls(
    leaf: &Certificate,
    crls: &[Vec<u8>],
    verification_time_str: Option<&str>,
    pool: &[Certificate],
    trust_store: &TrustStore,
    sig_policy: &SignaturePolicy,
    validation_state: &mut ValidationState,
) -> Result<(), Error> {
    use x509_cert::crl::CertificateList;

    let leaf_serial = &leaf.tbs_certificate.serial_number;
    let verif_time = resolve_verification_time(verification_time_str)?;
    for crl_der in crls {
        let crl = CertificateList::from_der(crl_der)
            .map_err(|e| Error::Certificate(format!("failed to parse CRL: {e}")))?;

        if crl.tbs_cert_list.issuer != leaf.tbs_certificate.issuer {
            continue;
        }
        // Both identifiers must agree before the signed data is interpreted.
        if crl.signature_algorithm != crl.tbs_cert_list.signature {
            continue;
        }
        // Scoped, delta, and indirect CRLs require additional semantics that
        // this direct-CRL check does not implement. Never apply their entries
        // as if they were an unrestricted CRL from the leaf's issuer.
        if crl
            .tbs_cert_list
            .crl_extensions
            .iter()
            .flatten()
            .any(|ext| {
                ext.critical
                    || matches!(ext.extn_id.to_string().as_str(), "2.5.29.27" | "2.5.29.28")
            })
            || crl
                .tbs_cert_list
                .revoked_certificates
                .iter()
                .flatten()
                .any(|entry| {
                    entry
                        .crl_entry_extensions
                        .iter()
                        .flatten()
                        .any(|ext| ext.critical || ext.extn_id.to_string() == "2.5.29.29")
                })
        {
            continue;
        }
        let tbs = crl
            .tbs_cert_list
            .to_der()
            .map_err(|e| Error::Certificate(format!("failed to encode CRL: {e}")))?;
        let Some(signature) = crl.signature.as_bytes() else {
            continue;
        };
        let mut authenticated = false;
        for issuer in pool.iter().chain(trust_store.certificates()) {
            if issuer.tbs_certificate.subject != leaf.tbs_certificate.issuer {
                continue;
            }
            // Names alone are insufficient, including during CA key rollover.
            validation_state
                .consume(1)
                .map_err(|error| Error::Certificate(error.to_string()))?;
            if verify_certificate_signature_with_policy(leaf, issuer, sig_policy).is_err() {
                continue;
            }
            // Verifying the leaf authenticates only this key, not the issuer's
            // certificate fields. An untrusted duplicate can copy the key and
            // alter KeyUsage. Authenticate the entire issuer certificate before
            // relying on its permissions; an exact anchor is trusted out of band.
            let Ok(issuer_der) = issuer.to_der() else {
                continue;
            };
            if trust_store.contains_der(&issuer_der) {
                if let Some(time) = validation_state.validation_time {
                    if check_cert_time_validity(issuer, &time).is_err() {
                        continue;
                    }
                }
            } else {
                match build_verified_chain(issuer, pool, trust_store, sig_policy, validation_state)
                {
                    Ok(_) => {}
                    Err(ChainSearchError::Validation(_)) => continue,
                    Err(error @ ChainSearchError::WorkBudgetExhausted) => {
                        return Err(Error::Certificate(error.to_string()));
                    }
                }
            }
            match issuer
                .tbs_certificate
                .get::<x509_cert::ext::pkix::KeyUsage>()
            {
                Ok(Some((_, usage))) if !usage.crl_sign() => continue,
                Err(_) => continue,
                _ => {}
            }
            let Ok(spki) = issuer.tbs_certificate.subject_public_key_info.to_der() else {
                continue;
            };
            validation_state
                .consume(1)
                .map_err(|error| Error::Certificate(error.to_string()))?;
            if verify_signature_by_algid_with_policy(
                &tbs,
                signature,
                &spki,
                &crl.signature_algorithm,
                sig_policy,
            )
            .is_ok()
            {
                authenticated = true;
                break;
            }
        }
        if !authenticated {
            continue;
        }

        // Check if the leaf cert's serial is in the revoked list
        if let Some(ref revoked_certs) = crl.tbs_cert_list.revoked_certificates {
            for revoked in revoked_certs {
                if revoked.serial_number == *leaf_serial {
                    // Check revocation date against verification time
                    let revocation_time = x509_time_to_datetime(&revoked.revocation_date)?;
                    if verif_time >= revocation_time {
                        return Err(Error::Certificate(
                            "certificate has been revoked (found in CRL)".into(),
                        ));
                    }
                    // Revocation date is after verification time — cert wasn't revoked yet
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &[u8] = include_bytes!("../tests/data/x509/root.der");
    const OTHER: &[u8] = include_bytes!("../tests/data/x509/other.der");
    const ROGUE: &[u8] = include_bytes!("../tests/data/x509/rogue.der");
    const LEAF: &[u8] = include_bytes!("../tests/data/x509/leaf.der");
    const ROLLOVER: &[u8] = include_bytes!("../tests/data/x509/rollover.der");
    const CRL: &[u8] = include_bytes!("../tests/data/x509/root.crl.der");
    const OTHER_CRL: &[u8] = include_bytes!("../tests/data/x509/other.crl.der");
    const ROGUE_CRL: &[u8] = include_bytes!("../tests/data/x509/rogue.crl.der");

    fn config(trusted: &[Vec<u8>]) -> CertValidationConfig<'_> {
        CertValidationConfig {
            trusted_certs: trusted,
            untrusted_certs: &[],
            crls: &[],
            verification_time: Some("2040-01-01+00:00:00"),
            skip_time_checks: false,
        }
    }

    #[test]
    fn pinned_self_issued_rollover_does_not_require_a_self_signature() {
        let cert = Certificate::from_der(ROLLOVER).unwrap();
        let issuer = Certificate::from_der(ROOT).unwrap();
        assert_eq!(cert.tbs_certificate.subject, cert.tbs_certificate.issuer);
        assert_ne!(
            cert.tbs_certificate.subject_public_key_info,
            issuer.tbs_certificate.subject_public_key_info
        );
        assert!(
            verify_certificate_signature_with_policy(&cert, &cert, &cert_signature_policy())
                .is_err()
        );
        verify_certificate_signature_with_policy(&cert, &issuer, &cert_signature_policy()).unwrap();
        let anchors = [ROLLOVER.to_vec()];
        validate_cert_chain(ROLLOVER, &[], &config(&anchors)).unwrap();
        // Matching names do not establish trust when the exact certificate is absent.
        let unrelated = [OTHER.to_vec()];
        assert!(validate_cert_chain(ROLLOVER, &[], &config(&unrelated)).is_err());
    }

    #[test]
    fn pinned_self_signed_certificate_remains_trusted() {
        let anchors = [ROOT.to_vec()];
        validate_cert_chain(ROOT, &[], &config(&anchors)).unwrap();
    }

    #[test]
    fn validation_budget_bounds_alternative_path_search() {
        let leaf = Certificate::from_der(LEAF).unwrap();
        let root = Certificate::from_der(ROOT).unwrap();
        let mut pool = Vec::new();
        for serial in 10u32..13 {
            let mut forged = root.clone();
            forged.tbs_certificate.serial_number =
                x509_cert::serial_number::SerialNumber::from(serial);
            pool.push(forged);
        }

        // Every forged certificate has the real issuer's subject and key, so
        // it verifies the leaf. Its altered TBS cannot itself authenticate,
        // forcing the search to explore alternative same-name paths.
        let mut trust_store = TrustStore::new().with_signature_policy(cert_signature_policy());
        trust_store.add_der_certificate(OTHER).unwrap();
        let validation_time = Some(resolve_verification_time(Some("2040-01-01+00:00:00")).unwrap());
        let mut validation_state = ValidationState::new(validation_time, 12);
        let error = build_verified_chain(
            &leaf,
            &pool,
            &trust_store,
            &cert_signature_policy(),
            &mut validation_state,
        )
        .unwrap_err();
        assert!(matches!(error, ChainSearchError::WorkBudgetExhausted));
    }

    #[test]
    fn chain_and_crl_searches_share_work_budget() {
        let leaf = Certificate::from_der(LEAF).unwrap();
        let mut trust_store = TrustStore::new().with_signature_policy(cert_signature_policy());
        trust_store.add_der_certificate(ROOT).unwrap();
        let validation_time = Some(resolve_verification_time(Some("2040-01-01+00:00:00")).unwrap());
        let mut validation_state = ValidationState::new(validation_time, 2);

        build_verified_chain(
            &leaf,
            &[],
            &trust_store,
            &cert_signature_policy(),
            &mut validation_state,
        )
        .unwrap();

        // Chain verification consumed the shared budget. CRL issuer
        // authentication must now fail closed, not ignore the revoking CRL.
        let error = check_crls(
            &leaf,
            &[CRL.to_vec()],
            Some("2040-01-01+00:00:00"),
            &[],
            &trust_store,
            &cert_signature_policy(),
            &mut validation_state,
        )
        .unwrap_err();
        assert!(error.to_string().contains("work budget exhausted"));
    }

    #[test]
    fn unrelated_crl_with_same_serial_does_not_revoke_pinned_leaf() {
        let anchors = [LEAF.to_vec(), ROOT.to_vec(), OTHER.to_vec()];
        let crls = [OTHER_CRL.to_vec()];
        let mut cfg = config(&anchors);
        cfg.crls = &crls;
        validate_cert_chain(LEAF, &[], &cfg).unwrap();
    }

    #[test]
    fn same_name_wrong_key_crl_does_not_revoke_pinned_leaf() {
        let anchors = [LEAF.to_vec(), ROOT.to_vec()];
        let crls = [ROGUE_CRL.to_vec()];
        let mut cfg = config(&anchors);
        cfg.crls = &crls;
        // Even a certificate that authenticates this CRL cannot vouch for the
        // leaf unless its key also verifies the leaf's certificate signature.
        validate_cert_chain(LEAF, &[ROGUE.to_vec()], &cfg).unwrap();
    }

    #[test]
    fn tampered_crl_does_not_revoke_pinned_leaf() {
        let anchors = [LEAF.to_vec(), ROOT.to_vec()];
        let mut tampered = CRL.to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        let crls = [tampered];
        let mut cfg = config(&anchors);
        cfg.crls = &crls;
        validate_cert_chain(LEAF, &[], &cfg).unwrap();
    }

    #[test]
    fn authenticated_crl_revokes_pinned_and_chained_leaves() {
        for leaf in [LEAF, ROLLOVER] {
            for pinned in [false, true] {
                let mut anchors = vec![ROOT.to_vec()];
                if pinned {
                    anchors.push(leaf.to_vec());
                }
                let crls = [CRL.to_vec()];
                let mut cfg = config(&anchors);
                // Confirm chain validation succeeds before checking revocation.
                validate_cert_chain(leaf, &[], &cfg).unwrap();
                cfg.crls = &crls;
                let err = validate_cert_chain(leaf, &[], &cfg).unwrap_err();
                assert!(err.to_string().contains("has been revoked"), "{err}");
            }
        }
    }

    #[test]
    fn pinned_leaf_alone_does_not_authenticate_an_untrusted_issuer() {
        let anchors = [LEAF.to_vec()];
        let crls = [CRL.to_vec()];
        let mut cfg = config(&anchors);
        cfg.crls = &crls;
        validate_cert_chain(LEAF, &[], &cfg).unwrap();
        let issuers = [ROOT.to_vec()];
        validate_cert_chain(LEAF, &issuers, &cfg).unwrap();
        cfg.untrusted_certs = &issuers;
        validate_cert_chain(LEAF, &[], &cfg).unwrap();

        let trusted_issuers = [LEAF.to_vec(), ROOT.to_vec()];
        cfg.trusted_certs = &trusted_issuers;
        let err = validate_cert_chain(LEAF, &[], &cfg).unwrap_err();
        assert!(err.to_string().contains("has been revoked"));
    }

    #[test]
    fn crl_issuer_from_pool_must_have_an_authenticated_certificate() {
        let intermediate_der = include_bytes!("../tests/data/x509/intermediate.der");
        let leaf = include_bytes!("../tests/data/x509/intermediate-leaf.der");
        let crls = [include_bytes!("../tests/data/x509/intermediate.crl.der").to_vec()];
        let intermediate = Certificate::from_der(intermediate_der).unwrap();
        let root = Certificate::from_der(ROOT).unwrap();
        verify_certificate_signature_with_policy(&intermediate, &root, &cert_signature_policy())
            .unwrap();
        let issuers = [intermediate_der.to_vec()];
        for pinned in [true, false] {
            let mut anchors = vec![ROOT.to_vec()];
            if pinned {
                anchors.push(leaf.to_vec());
            }
            for from_xml in [true, false] {
                let mut cfg = config(&anchors);
                let additional = if from_xml {
                    issuers.as_slice()
                } else {
                    cfg.untrusted_certs = &issuers;
                    &[]
                };
                validate_cert_chain(leaf, additional, &cfg).unwrap();
                cfg.crls = &crls;
                let err = validate_cert_chain(leaf, additional, &cfg).unwrap_err();
                assert!(err.to_string().contains("has been revoked"), "{err}");
            }
        }
        // Changing a field outside the SPKI leaves both the leaf and CRL
        // signatures valid, but invalidates the issuer certificate's signature.
        let mut forged = intermediate;
        forged.tbs_certificate.serial_number = x509_cert::serial_number::SerialNumber::from(99u32);
        assert!(
            verify_certificate_signature_with_policy(&forged, &root, &cert_signature_policy())
                .is_err()
        );
        let untrusted = [forged.to_der().unwrap()];
        let anchors = [ROOT.to_vec(), leaf.to_vec()];
        let mut cfg = config(&anchors);
        cfg.crls = &crls;
        validate_cert_chain(leaf, &untrusted, &cfg).unwrap();
        cfg.untrusted_certs = &untrusted;
        validate_cert_chain(leaf, &[], &cfg).unwrap();
    }

    fn issuer_without_crl_sign() -> Certificate {
        use der::asn1::OctetString;
        use x509_cert::ext::pkix::{KeyUsage, KeyUsages};
        let mut issuer = Certificate::from_der(ROOT).unwrap();
        let usage = KeyUsage(KeyUsages::KeyCertSign.into());
        let ext = issuer
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|ext| ext.extn_id.to_string() == "2.5.29.15")
            .unwrap();
        ext.extn_value = OctetString::new(usage.to_der().unwrap()).unwrap();
        issuer
    }

    #[test]
    fn forged_ancestor_cannot_hide_a_revoking_crl() {
        let root = include_bytes!("../tests/data/x509/path-root.der");
        let parent = include_bytes!("../tests/data/x509/path-parent.der");
        let issuer = include_bytes!("../tests/data/x509/path-issuer.der");
        let leaf = include_bytes!("../tests/data/x509/path-leaf.der");
        let crls = [include_bytes!("../tests/data/x509/path-issuer.crl.der").to_vec()];
        let anchors = [root.to_vec(), leaf.to_vec()];
        let configured = [issuer.to_vec(), parent.to_vec()];
        let mut cfg = config(&anchors);
        cfg.untrusted_certs = &configured;
        validate_cert_chain(leaf, &[], &cfg).unwrap();
        cfg.crls = &crls;
        assert!(validate_cert_chain(leaf, &[], &cfg)
            .unwrap_err()
            .to_string()
            .contains("has been revoked"));

        let mut forged = Certificate::from_der(parent).unwrap();
        forged.tbs_certificate.serial_number = x509_cert::serial_number::SerialNumber::from(99u32);
        let forged = forged.to_der().unwrap();
        // The copied parent key still verifies the issuer, but its own
        // certificate signature is invalid. Both input sources must retry.
        for from_xml in [true, false] {
            let mut cfg = config(&anchors);
            cfg.crls = &crls;
            let extra = if from_xml {
                vec![forged.clone()]
            } else {
                vec![forged.clone(), issuer.to_vec(), parent.to_vec()]
            };
            let additional = if from_xml {
                cfg.untrusted_certs = &configured;
                extra.as_slice()
            } else {
                cfg.untrusted_certs = &extra;
                &[]
            };
            let err = validate_cert_chain(leaf, additional, &cfg).unwrap_err();
            assert!(err.to_string().contains("has been revoked"), "{err}");
        }
    }

    #[test]
    fn crl_issuer_must_be_authorized_to_sign_crls() {
        let issuer = issuer_without_crl_sign();
        let anchors = [LEAF.to_vec(), issuer.to_der().unwrap()];
        let crls = [CRL.to_vec()];
        let mut cfg = config(&anchors);
        cfg.crls = &crls;
        validate_cert_chain(LEAF, &[], &cfg).unwrap();
    }

    #[test]
    fn forged_duplicate_cannot_override_trusted_issuer_key_usage() {
        use der::asn1::OctetString;
        use x509_cert::ext::pkix::{KeyUsage, KeyUsages};

        let issuer = issuer_without_crl_sign();
        let anchors = [LEAF.to_vec(), issuer.to_der().unwrap()];
        let crls = [CRL.to_vec()];
        for remove_usage in [true, false] {
            let mut forged = issuer.clone();
            let extensions = forged.tbs_certificate.extensions.as_mut().unwrap();
            if remove_usage {
                extensions.retain(|ext| ext.extn_id.to_string() != "2.5.29.15");
            } else {
                let usage = KeyUsage(KeyUsages::CRLSign.into());
                let ext = extensions
                    .iter_mut()
                    .find(|ext| ext.extn_id.to_string() == "2.5.29.15")
                    .unwrap();
                ext.extn_value = OctetString::new(usage.to_der().unwrap()).unwrap();
            }
            // Names and keys still match, but the attacker cannot re-sign the
            // changed permissions using the real issuer's private key.
            assert_eq!(
                forged.tbs_certificate.subject,
                issuer.tbs_certificate.subject
            );
            assert_eq!(
                forged.tbs_certificate.subject_public_key_info,
                issuer.tbs_certificate.subject_public_key_info
            );
            assert!(verify_certificate_signature_with_policy(
                &forged,
                &issuer,
                &cert_signature_policy()
            )
            .is_err());
            let extra = [forged.to_der().unwrap()];
            let mut cfg = config(&anchors);
            cfg.crls = &crls;
            validate_cert_chain(LEAF, &extra, &cfg).unwrap();
            cfg.untrusted_certs = &extra;
            validate_cert_chain(LEAF, &[], &cfg).unwrap();
        }
    }

    #[test]
    fn authenticated_crl_respects_historical_revocation_time() {
        let anchors = [LEAF.to_vec(), ROOT.to_vec()];
        let crls = [CRL.to_vec()];
        let mut cfg = config(&anchors);
        cfg.crls = &crls;
        // Revocation occurs at the leaf's notBefore. Skip certificate time
        // checks to test a historical instant before that signed revocation.
        cfg.skip_time_checks = true;
        cfg.verification_time = Some("2000-01-01+00:00:00");
        validate_cert_chain(LEAF, &[], &cfg).unwrap();
        cfg.verification_time = Some("2040-01-01+00:00:00");
        assert!(validate_cert_chain(LEAF, &[], &cfg)
            .unwrap_err()
            .to_string()
            .contains("has been revoked"));
    }

    #[cfg(feature = "post-quantum")]
    #[test]
    fn explicitly_pinned_ca_issued_pq_certificate_is_not_treated_as_self_signed() {
        let cert = include_bytes!("../../../test-data/keys/ml-dsa/ml-dsa-44-cert.der").to_vec();
        let anchors = [cert.clone()];
        let mut config = CertValidationConfig {
            trusted_certs: &anchors,
            untrusted_certs: &[],
            crls: &[],
            verification_time: Some("2026-12-03+12:00:00"),
            skip_time_checks: false,
        };
        validate_cert_chain(&cert, &[], &config).unwrap();
        config.verification_time = Some("2200-01-01+00:00:00");
        assert!(validate_cert_chain(&cert, &[], &config).is_err());
        config.verification_time = Some("2026-12-03+12:00:00");
        config.trusted_certs = &[];
        assert!(validate_cert_chain(&cert, &[], &config).is_err());
    }

    #[cfg(all(feature = "post-quantum", feature = "rustcrypto"))]
    #[test]
    fn ml_dsa_signed_chain_and_crl_are_verified() {
        let root = include_bytes!("../tests/data/x509/pq-ml-dsa-44-root.der");
        let intermediate = include_bytes!("../tests/data/x509/pq-ml-dsa-44-intermediate.der");
        let leaf = include_bytes!("../tests/data/x509/pq-ml-dsa-44-leaf.der");
        let crl = include_bytes!("../tests/data/x509/pq-ml-dsa-44.crl.der");
        let anchors = [root.to_vec()];
        let issuers = [intermediate.to_vec()];
        let mut cfg = config(&anchors);
        cfg.untrusted_certs = &issuers;
        cfg.verification_time = Some("2026-12-03+12:00:00");

        // The unpinned leaf and intermediate are both ML-DSA-44 signed, so
        // accepting this chain necessarily exercises PQ signature support.
        validate_cert_chain(leaf, &[], &cfg).unwrap();

        let mut tampered_leaf = Certificate::from_der(leaf).unwrap();
        tampered_leaf.tbs_certificate.serial_number =
            x509_cert::serial_number::SerialNumber::from(99u32);
        assert!(validate_cert_chain(&tampered_leaf.to_der().unwrap(), &[], &cfg).is_err());

        let crls = [crl.to_vec()];
        cfg.crls = &crls;
        let err = validate_cert_chain(leaf, &[], &cfg).unwrap_err();
        assert!(err.to_string().contains("has been revoked"), "{err}");

        let mut tampered_crl = crl.to_vec();
        *tampered_crl.last_mut().unwrap() ^= 1;
        let tampered_crls = [tampered_crl];
        cfg.crls = &tampered_crls;
        validate_cert_chain(leaf, &[], &cfg).unwrap();
    }
}
