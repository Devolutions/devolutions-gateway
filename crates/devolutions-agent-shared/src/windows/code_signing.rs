//! Windows code-signing validation helpers.
//!
//! Accept pinned certificate thumbprints or publishers from ["Azure Artifact Signing validation"][artifact-signing].
//!
//! [artifact-signing]: https://github.com/Devolutions/psign/blob/master/docs/artifact-signing-validation.md

use std::fs::File;
use std::path::Path;

use anyhow::{Context as _, bail};
use win_api_wrappers::security::crypt::{
    AuthenticodeSignatureStatus, CryptProviderCertificate, CryptProviderSigner, WinVerifyTrustResult,
    authenticode_status, authenticode_status_for_file,
};
use windows::Win32::Security::Cryptography::{ALG_ID, CALG_SHA_256, CALG_SHA1, CryptHashCertificate};
use windows::Win32::Security::WinTrust::SGNR_TYPE_TIMESTAMP;

/// List of allowed thumbprints for Devolutions code signing certificates.
pub const DEVOLUTIONS_CERT_THUMBPRINTS: &[&str] = &[
    "3f5202a9432d54293bdfe6f7e46adb0a6f8b3ba6",
    "8db5a43bb8afe4d2ffb92da9007d8997a4cc4e13",
    "50f753333811ff11f1920274afde3ffd4468b210",
];

// Daily signer certificates rotate; these certificate-profile identities remain stable.
pub const DEVOLUTIONS_ARTIFACT_SIGNING_PUBLISHER_IDS: &[&str] = &[
    "285218949.549339218.252840042.443064405",
    "991330616.521581374.472722517.497428830",
];

const ARTIFACT_SIGNING_EKU_PREFIX: &str = "1.3.6.1.4.1.311.97.";
const ARTIFACT_SIGNING_PUBLIC_TRUST_MARKER: &str = "1.3.6.1.4.1.311.97.1.0";
const CODE_SIGNING_EKU: &str = "1.3.6.1.5.5.7.3.3";
const TIMESTAMPING_EKU: &str = "1.3.6.1.5.5.7.3.8";
// Microsoft Identity Verification Root Certificate Authority 2020.
const ARTIFACT_SIGNING_ROOT_SHA256: &str = "5367f20c7ade0e2bca790915056d086b720c33c1fa2a2661acf787e3292e1270";

pub fn certificate_sha1_thumbprint(cert_der: &[u8]) -> anyhow::Result<[u8; 20]> {
    certificate_hash(cert_der, CALG_SHA1)
}

fn certificate_hash<const N: usize>(cert_der: &[u8], algorithm: ALG_ID) -> anyhow::Result<[u8; N]> {
    let mut thumbprint = [0u8; N];
    let mut thumbprint_size = u32::try_from(thumbprint.len()).expect("hash length fits in u32");

    // SAFETY: `cert_der` points to encoded certificate bytes for the duration of the call.
    // `thumbprint` and `thumbprint_size` are valid writable output pointers.
    unsafe {
        CryptHashCertificate(
            None,
            algorithm,
            0,
            cert_der,
            Some(thumbprint.as_mut_ptr()),
            &mut thumbprint_size,
        )
    }
    .context("failed to calculate certificate thumbprint")?;

    if usize::try_from(thumbprint_size).expect("thumbprint size fits in usize") != thumbprint.len() {
        bail!("certificate thumbprint has unexpected length");
    }

    Ok(thumbprint)
}

pub fn is_devolutions_certificate_thumbprint(calculated_thumbprint: &[u8; 20]) -> bool {
    DEVOLUTIONS_CERT_THUMBPRINTS.iter().any(|thumbprint| {
        let mut thumbprint_bytes = [0u8; 20];
        hex::decode_to_slice(thumbprint, &mut thumbprint_bytes)
            .expect("BUG: Invalid thumbprint in `DEVOLUTIONS_CERT_THUMBPRINTS`");

        &thumbprint_bytes == calculated_thumbprint
    })
}

pub fn validate_devolutions_authenticode_signature(path: &Path) -> anyhow::Result<String> {
    let wintrust_result = authenticode_status(path);
    validate_devolutions_authenticode_result(path, wintrust_result)
}

/// Validate the signature of `file`; `path` only supplies subject metadata and error context.
pub fn validate_devolutions_authenticode_signature_for_file(path: &Path, file: &File) -> anyhow::Result<String> {
    let wintrust_result = authenticode_status_for_file(path, file);
    validate_devolutions_authenticode_result(path, wintrust_result)
}

fn validate_devolutions_authenticode_result(
    path: &Path,
    wintrust_result: anyhow::Result<WinVerifyTrustResult>,
) -> anyhow::Result<String> {
    let wintrust_result = wintrust_result
        .with_context(|| format!("failed to read Authenticode signature for file '{}'", path.display()))?;

    if !matches!(wintrust_result.status, AuthenticodeSignatureStatus::Valid) {
        bail!("file signature is not valid: {:?}", wintrust_result.status);
    }

    let signer = wintrust_result
        .provider
        .as_ref()
        .and_then(|provider| provider.signers.first())
        .context("file signature has no signer")?;
    let signing_cert = signer
        .cert_chain
        .first()
        .context("file signature has no signing certificate")?;

    let thumbprint = certificate_sha1_thumbprint(&signing_cert.cert.encoded)?;
    if !is_devolutions_certificate_thumbprint(&thumbprint) && !is_devolutions_artifact_signer(signer)? {
        bail!(
            "file is not signed by a pinned Devolutions certificate or Artifact Signing publisher: {}",
            hex::encode(thumbprint)
        );
    }

    Ok(hex::encode(thumbprint))
}

fn is_devolutions_artifact_signer(signer: &CryptProviderSigner) -> anyhow::Result<bool> {
    let Some(leaf) = signer.cert_chain.first() else {
        return Ok(false);
    };
    let usages = &leaf.cert.extension_eku;
    if !usages.iter().any(|usage| usage == CODE_SIGNING_EKU)
        || !usages.iter().any(|usage| usage == ARTIFACT_SIGNING_PUBLIC_TRUST_MARKER)
    {
        return Ok(false);
    }

    let mut identities = usages.iter().filter_map(|usage| {
        let publisher = usage.strip_prefix(ARTIFACT_SIGNING_EKU_PREFIX)?;
        if publisher == "1" || publisher.starts_with("1.") {
            // Test and private profiles are identities too, but unknown subtypes and the marker are not.
            if !["1.2.", "1.3.1.", "1.4.1."]
                .iter()
                .any(|prefix| publisher.strip_prefix(prefix).is_some_and(|suffix| !suffix.is_empty()))
            {
                return None;
            }
        }
        Some(publisher)
    });
    let Some(publisher) = identities.next() else {
        return Ok(false);
    };
    if !DEVOLUTIONS_ARTIFACT_SIGNING_PUBLISHER_IDS.contains(&publisher) || identities.any(|other| other != publisher) {
        return Ok(false);
    }

    if !is_artifact_signing_root(&signer.cert_chain)? {
        return Ok(false);
    }
    // Another TSA root could backdate a signature into an expired short-lived certificate's validity window.
    let [timestamp] = signer.counter_signers.as_slice() else {
        return Ok(false);
    };
    if timestamp.signer_type != SGNR_TYPE_TIMESTAMP || timestamp.error != 0 {
        return Ok(false);
    }
    let Some(timestamp_signer) = timestamp.cert_chain.first() else {
        return Ok(false);
    };
    if !timestamp_signer
        .cert
        .extension_eku
        .iter()
        .any(|usage| usage == TIMESTAMPING_EKU)
    {
        return Ok(false);
    }
    is_artifact_signing_root(&timestamp.cert_chain)
}

fn is_artifact_signing_root(chain: &[CryptProviderCertificate]) -> anyhow::Result<bool> {
    if !(2 <= chain.len()) {
        return Ok(false);
    }
    let root = chain.last().expect("chain has at least two certificates");
    let hash: [u8; 32] = certificate_hash(&root.cert.encoded, CALG_SHA_256)?;
    Ok(hex::encode(hash) == ARTIFACT_SIGNING_ROOT_SHA256)
}

#[cfg(test)]
mod tests {
    use win_api_wrappers::security::crypt::{
        CertificateContext, CertificateEncodingType, CertificateInfo, CertificateVersion, CryptProviderCertificate,
        CryptProviderCounterSigner, CryptProviderData, CryptProviderSigner, SignerInfo,
    };

    use super::*;

    #[test]
    fn accepts_artifact_signing_publisher() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let result = artifact_signing_result();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_ok());
    }

    #[test]
    fn accepts_recreated_artifact_signing_profile() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/DevolutionsPublisher.cs.
        let mut result = artifact_signing_result();
        signing_certificate(&mut result).extension_eku[2] =
            "1.3.6.1.4.1.311.97.991330616.521581374.472722517.497428830".to_owned();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_ok());
    }

    #[test]
    fn rejects_untrusted_artifact_signing_signature() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/PublisherPolicy.cs.
        let mut result = artifact_signing_result();
        result.status = AuthenticodeSignatureStatus::HashMismatch;
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_unpinned_artifact_signing_publisher() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        signing_certificate(&mut result).extension_eku[2] = "1.3.6.1.4.1.311.97.42.1.2.3".to_owned();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_ambiguous_artifact_signing_identity() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        signing_certificate(&mut result)
            .extension_eku
            .push("1.3.6.1.4.1.311.97.42.1.2.3".to_owned());
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_test_profile() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        signing_certificate(&mut result).extension_eku[2] =
            "1.3.6.1.4.1.311.97.1.2.285218949.549339218.252840042.443064405".to_owned();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_without_public_trust_marker() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        signing_certificate(&mut result).extension_eku.remove(1);
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_without_code_signing_eku() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        signing_certificate(&mut result).extension_eku.remove(0);
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_identity_from_certificate_properties() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        let leaf = signing_certificate(&mut result);
        leaf.eku = std::mem::take(&mut leaf.extension_eku);
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_with_unpinned_signer_root() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        primary_signer(&mut result).cert_chain[1].cert.encoded = b"another root".to_vec();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_without_timestamp() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        primary_signer(&mut result).counter_signers.clear();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_with_unpinned_timestamp_root() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        primary_signer(&mut result).counter_signers[0].cert_chain[1]
            .cert
            .encoded = b"another TSA root".to_vec();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_with_root_only_timestamp_chain() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        primary_signer(&mut result).counter_signers[0].cert_chain.remove(0);
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_without_timestamping_eku() {
        // oracle: reference Devolutions/psign@b8ec64a6c88f:docs/artifact-signing-validation.md §Validation algorithm.
        let mut result = artifact_signing_result();
        primary_signer(&mut result).counter_signers[0].cert_chain[0]
            .cert
            .extension_eku
            .clear();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_with_non_timestamp_countersigner() {
        // oracle: reference Devolutions/psign@b8ec64a6c88f:docs/artifact-signing-validation.md §Validation algorithm.
        let mut result = artifact_signing_result();
        primary_signer(&mut result).counter_signers[0].signer_type = 0;
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_with_failed_timestamp() {
        // oracle: reference Devolutions/psign@b8ec64a6c88f:docs/artifact-signing-validation.md §Validation algorithm.
        let mut result = artifact_signing_result();
        primary_signer(&mut result).counter_signers[0].error = 1;
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_with_multiple_timestamps() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/Authenticode.cs.
        let mut result = artifact_signing_result();
        primary_signer(&mut result)
            .counter_signers
            .push(test_counter_signer(Vec::new()));
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_private_trust_profile() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        signing_certificate(&mut result).extension_eku[2] =
            "1.3.6.1.4.1.311.97.1.3.1.285218949.549339218.252840042.443064405".to_owned();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_ci_policy_profile() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        signing_certificate(&mut result).extension_eku[2] =
            "1.3.6.1.4.1.311.97.1.4.1.285218949.549339218.252840042.443064405".to_owned();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_bare_subtype() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        signing_certificate(&mut result).extension_eku[2] = "1.3.6.1.4.1.311.97.1".to_owned();
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_mixed_artifact_signing_profiles() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        signing_certificate(&mut result)
            .extension_eku
            .push("1.3.6.1.4.1.311.97.1.2.285218949.549339218.252840042.443064405".to_owned());
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    #[test]
    fn rejects_artifact_signing_with_root_only_signer_chain() {
        // oracle: reference Devolutions/RDM@e4719782dcd6:RDM/Common/Authenticode/ArtifactSigning.cs.
        let mut result = artifact_signing_result();
        primary_signer(&mut result).cert_chain.remove(0);
        assert!(validate_devolutions_authenticode_result(Path::new("signed.exe"), Ok(result)).is_err());
    }

    fn signing_certificate(result: &mut WinVerifyTrustResult) -> &mut CertificateContext {
        &mut primary_signer(result).cert_chain[0].cert
    }

    fn primary_signer(result: &mut WinVerifyTrustResult) -> &mut CryptProviderSigner {
        &mut result.provider.as_mut().expect("test provider").signers[0]
    }

    fn artifact_signing_result() -> WinVerifyTrustResult {
        let root = hex::decode(include_str!("microsoft-identity-verification-root-ca-2020.hex").trim())
            .expect("Microsoft root fixture is hexadecimal");
        let mut signer = test_signer(vec![test_certificate(b"leaf"), test_certificate(&root)]);
        signer.counter_signers = vec![test_counter_signer(vec![
            test_certificate_with_ekus(b"timestamp", &[TIMESTAMPING_EKU]),
            test_certificate(&root),
        ])];
        WinVerifyTrustResult {
            status: AuthenticodeSignatureStatus::Valid,
            provider: Some(CryptProviderData { signers: vec![signer] }),
        }
    }

    fn test_signer(cert_chain: Vec<CryptProviderCertificate>) -> CryptProviderSigner {
        CryptProviderSigner {
            signer: SignerInfo {
                issuer: String::new(),
                serial_number: Vec::new(),
                authenticated_attributes: Vec::new(),
                unauthenticated_attributes: Vec::new(),
            },
            cert_chain,
            error: 0,
            counter_signers: Vec::new(),
        }
    }

    fn test_counter_signer(cert_chain: Vec<CryptProviderCertificate>) -> CryptProviderCounterSigner {
        CryptProviderCounterSigner {
            signer_type: SGNR_TYPE_TIMESTAMP,
            error: 0,
            cert_chain,
        }
    }

    fn test_certificate(encoded: &[u8]) -> CryptProviderCertificate {
        test_certificate_with_ekus(
            encoded,
            &[
                CODE_SIGNING_EKU,
                ARTIFACT_SIGNING_PUBLIC_TRUST_MARKER,
                "1.3.6.1.4.1.311.97.285218949.549339218.252840042.443064405",
            ],
        )
    }

    fn test_certificate_with_ekus(encoded: &[u8], ekus: &[&str]) -> CryptProviderCertificate {
        CryptProviderCertificate {
            cert: CertificateContext {
                encoding_type: CertificateEncodingType::X509Asn,
                encoded: encoded.to_vec(),
                info: CertificateInfo {
                    version: CertificateVersion::V3,
                    serial_number: Vec::new(),
                    issuer: String::new(),
                    subject: String::new(),
                    extensions: Vec::new(),
                },
                eku: Vec::new(),
                extension_eku: ekus.iter().map(|eku| (*eku).to_owned()).collect(),
            },
            commercial: false,
            trusted_root: false,
            self_signed: false,
            test_cert: false,
        }
    }

    #[test]
    fn recognizes_devolutions_certificate_thumbprints() {
        for thumbprint in DEVOLUTIONS_CERT_THUMBPRINTS {
            let mut thumbprint_bytes = [0u8; 20];
            hex::decode_to_slice(thumbprint, &mut thumbprint_bytes)
                .expect("test thumbprint should be valid hexadecimal");
            assert!(is_devolutions_certificate_thumbprint(&thumbprint_bytes));
        }
    }

    #[test]
    fn rejects_unknown_certificate_thumbprint() {
        assert!(!is_devolutions_certificate_thumbprint(&[0u8; 20]));
    }

    #[test]
    fn recognizes_classic_signing_certificate_fixture() {
        // oracle: reference capture RemoteDesktopManager.exe signer certificate; Windows Get-AuthenticodeSignature reports SHA-1 thumbprint 50f753333811ff11f1920274afde3ffd4468b210.
        let certificate = hex::decode(include_str!("devolutions-code-signing-cert.der.hex").trim())
            .expect("classic signing certificate fixture is hexadecimal");
        let thumbprint = certificate_sha1_thumbprint(&certificate).expect("certificate thumbprint");
        assert_eq!(hex::encode(thumbprint), "50f753333811ff11f1920274afde3ffd4468b210");
        assert!(is_devolutions_certificate_thumbprint(&thumbprint));
    }
}
