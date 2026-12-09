//! In-memory CA per CONTRACT.agent-identity.md §4: a P-384 root per rotation generation and
//! per-identity leaves (`CN=<identity_id>`, SAN URI `urn:uuid:<identity_id>`, EKU
//! clientAuth, KU digitalSignature, enrollment URL).

use std::str::FromStr as _;

use anyhow::Context as _;
use base64::Engine as _;
use der::Encode as _;
use der::asn1::{Ia5String, ObjectIdentifier, Utf8StringRef};
use p384::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use p384::elliptic_curve::Generate as _;
use sha2::Digest as _;
use spki::EncodePublicKey as _;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder as _, CertificateBuilder};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::{Time, Validity};

use crate::oracle::ENROLLMENT_URL_EXTENSION;

/// id-kp-clientAuth (RFC 5280).
const ID_KP_CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");

const ROOT_LIFETIME_SECS: i64 = 10 * 365 * 24 * 3600;

/// `base64url(SHA-256(certificate DER))` (§1).
pub(crate) fn thumbprint(der: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(der))
}

/// Base64 (standard, padded) of a DER blob, for JSON bodies (§1).
pub(crate) fn base64_der(der: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(der)
}

fn unix_to_time(secs: i64) -> anyhow::Result<Time> {
    let secs = u64::try_from(secs).context("negative timestamp")?;
    let system = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    Time::try_from(system).context("timestamp out of range")
}

/// A fixed profile: explicit issuer and subject; extensions are added by the caller
/// through `CertificateBuilder::add_extension`.
struct FixedProfile {
    issuer: Name,
    subject: Name,
}

impl BuilderProfile for FixedProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: spki::SubjectPublicKeyInfoRef<'_>,
        _tbs: &x509_cert::certificate::TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(Vec::new())
    }
}

fn new_builder(
    issuer_name: &Name,
    subject_name: &Name,
    public_key: &VerifyingKey,
    serial: u64,
    not_before: i64,
    not_after: i64,
) -> anyhow::Result<CertificateBuilder<FixedProfile>> {
    let profile = FixedProfile {
        issuer: issuer_name.clone(),
        subject: subject_name.clone(),
    };
    let validity = Validity::new(unix_to_time(not_before)?, unix_to_time(not_after)?);
    let spki_der = public_key.to_public_key_der().context("encode subject public key")?;
    let spki = spki::SubjectPublicKeyInfoOwned::try_from(spki_der.as_bytes()).context("parse subject public key")?;
    CertificateBuilder::new(profile, SerialNumber::from(serial), validity, spki).context("create certificate builder")
}

/// A root CA (§4, §8).
pub(crate) struct RootCa {
    pub(crate) name: Name,
    /// Dropped as soon as the root stops issuing during a rotation.
    pub(crate) key: Option<SigningKey>,
    pub(crate) cert_der: Vec<u8>,
    pub(crate) thumbprint: String,
    /// Unix seconds.
    pub(crate) not_before: i64,
    /// Unix seconds.
    pub(crate) not_after: i64,
    /// Whether the root is currently listed by `trust-anchor`.
    pub(crate) published: bool,
}

impl RootCa {
    /// Creates a self-signed P-384 root, signed with `ecdsa-with-SHA384`, `CN=Mock Agent Identity Root <n>`, 10 years.
    pub(crate) fn generate(n: u32, now: i64) -> anyhow::Result<Self> {
        let mut rng = rand::rng();
        let key = SigningKey::generate_from_rng(&mut rng);
        let name = Name::from_str(&format!("CN=Mock Agent Identity Root {n}")).context("root name")?;
        let not_before = now;
        let not_after = now + ROOT_LIFETIME_SECS;
        let mut builder = new_builder(&name, &name, key.verifying_key(), u64::from(n), not_before, not_after)?;
        builder
            .add_extension(&BasicConstraints {
                ca: true,
                path_len_constraint: None,
            })
            .context("add basic constraints")?;
        builder
            .add_extension(&KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign))
            .context("add key usage")?;
        let cert = builder
            .build::<_, DerSignature>(&key)
            .context("sign root certificate")?;
        let cert_der = cert.to_der().context("encode root certificate")?;
        Ok(Self {
            thumbprint: thumbprint(&cert_der),
            name,
            key: Some(key),
            cert_der,
            not_before,
            not_after,
            published: true,
        })
    }
}

/// A freshly issued leaf certificate.
pub(crate) struct Leaf {
    pub(crate) der: Vec<u8>,
    pub(crate) thumbprint: String,
    pub(crate) serial: String,
    /// Unix seconds.
    pub(crate) not_before: i64,
    /// Unix seconds.
    pub(crate) not_after: i64,
}

/// How a leaf carries the enrollment URL extension.
pub(crate) enum EnrollmentUrlExtension<'a> {
    /// One non-critical instance holding the URL as an `IA5String`, as §4 requires.
    Conforming(&'a str),
    /// No instance, which only a nonconforming authority issues.
    Missing,
    /// Two identical conforming instances, which only a nonconforming authority issues.
    Repeated(&'a str),
    /// One non-critical instance holding the URL as a `UTF8String`, which only a nonconforming authority issues.
    NotIa5(&'a str),
}

/// Issues a leaf per §4, whose only extensions are KeyUsage, EKU, SAN and the enrollment URL extension as
/// `enrollment_url` shapes it, so that it carries no basicConstraints; the lifetime is capped at the issuing root's
/// `notAfter`.
pub(crate) fn issue_leaf(
    root: &RootCa,
    identity_id: uuid::Uuid,
    public_key: &VerifyingKey,
    enrollment_url: EnrollmentUrlExtension<'_>,
    serial: u64,
    now: i64,
    lifetime_secs: i64,
) -> anyhow::Result<Leaf> {
    let not_before = now;
    let not_after = now
        .checked_add(lifetime_secs)
        .context("leaf validity end overflowed")?
        .min(root.not_after);
    anyhow::ensure!(not_after > not_before, "issuing root has expired");
    let subject = Name::from_str(&format!("CN={identity_id}")).context("leaf name")?;
    let san_uri = Ia5String::new(&format!("urn:uuid:{identity_id}")).context("leaf SAN URI")?;
    let mut builder = new_builder(&root.name, &subject, public_key, serial, not_before, not_after)?;
    builder
        .add_extension(&KeyUsage(KeyUsages::DigitalSignature.into()))
        .context("add key usage")?;
    builder
        .add_extension(&ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]))
        .context("add extended key usage")?;
    builder
        .add_extension(&SubjectAltName(vec![GeneralName::UniformResourceIdentifier(san_uri)]))
        .context("add subject alternative name")?;
    let ia5 = |url: &str| Ia5String::new(url).context("enrollment URL is not an IA5String");
    match enrollment_url {
        EnrollmentUrlExtension::Conforming(url) => {
            builder
                .add_extension((ENROLLMENT_URL_EXTENSION, false, &ia5(url)?))
                .context("add enrollment URL")?;
        }
        EnrollmentUrlExtension::Missing => {}
        EnrollmentUrlExtension::Repeated(url) => {
            let url = ia5(url)?;
            for _ in 0..2 {
                builder
                    .add_extension((ENROLLMENT_URL_EXTENSION, false, &url))
                    .context("add enrollment URL")?;
            }
        }
        EnrollmentUrlExtension::NotIa5(url) => {
            let url = Utf8StringRef::new(url).context("enrollment URL is not a UTF8String")?;
            builder
                .add_extension((ENROLLMENT_URL_EXTENSION, false, &url))
                .context("add enrollment URL")?;
        }
    }
    let cert = builder
        .build::<_, DerSignature>(root.key.as_ref().context("issuing root key was destroyed")?)
        .context("sign leaf certificate")?;
    let der = cert.to_der().context("encode leaf certificate")?;
    Ok(Leaf {
        thumbprint: thumbprint(&der),
        serial: format!("{serial:x}"),
        der,
        not_before,
        not_after,
    })
}

/// Canonical public-key encoding used to compare keys across requests (SPKI DER).
pub(crate) fn public_key_der(key: &VerifyingKey) -> Vec<u8> {
    key.to_public_key_der()
        .map(|d| d.as_bytes().to_vec())
        .unwrap_or_else(|_| key.to_sec1_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use der::asn1::ObjectIdentifier;
    use der::{Decode as _, Encode as _};
    use p384::ecdsa::signature::Verifier as _;
    use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
    use x509_cert::ext::pkix::KeyUsage;

    use super::{EnrollmentUrlExtension, RootCa, issue_leaf};
    use crate::oracle::ENROLLMENT_URL_EXTENSION;

    const URL: &str = "https://host.example/dvls";

    /// id-ecPublicKey (RFC 5480).
    const ID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    /// secp384r1 (RFC 5480).
    const SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
    /// ecdsa-with-SHA384 (RFC 5758).
    const ECDSA_WITH_SHA_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

    /// Returns the P-384 key of the certificate `der`, after checking that its `SubjectPublicKeyInfo` names
    /// `id-ecPublicKey` on `secp384r1` (RFC 5480 §2).
    fn p384_subject_key(der: &[u8]) -> anyhow::Result<VerifyingKey> {
        let certificate = x509_cert::Certificate::from_der(der)?;
        let spki = certificate.tbs_certificate().subject_public_key_info();
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .map(|parameters| parameters.decode_as::<ObjectIdentifier>())
            .transpose()?;
        assert_eq!((spki.algorithm.oid, curve), (ID_EC_PUBLIC_KEY, Some(SECP384R1)));
        let point = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| anyhow::anyhow!("unaligned public key"))?;
        Ok(VerifyingKey::from_sec1_bytes(point)?)
    }

    /// Checks that the certificate `der` is signed with `ecdsa-with-SHA384` (RFC 5758 §3.2: parameters absent) by
    /// `issuer_key`.
    fn assert_signed_with_ecdsa_with_sha384(der: &[u8], issuer_key: &VerifyingKey) -> anyhow::Result<()> {
        let certificate = x509_cert::Certificate::from_der(der)?;
        for algorithm in [
            certificate.signature_algorithm(),
            certificate.tbs_certificate().signature(),
        ] {
            assert_eq!(
                (algorithm.oid, algorithm.parameters.as_ref()),
                (ECDSA_WITH_SHA_384, None)
            );
        }
        let signature = certificate
            .signature()
            .as_bytes()
            .ok_or_else(|| anyhow::anyhow!("unaligned signature"))?;
        // P-384 verification hashes with SHA-384, the digest `ecdsa-with-SHA384` names.
        issuer_key.verify(
            &certificate.tbs_certificate().to_der()?,
            &Signature::from_der(signature)?,
        )?;
        Ok(())
    }

    /// CONTRACT.agent-identity.md §4: "Every certificate in a chain is signed with `ecdsa-with-SHA384` by a P-384 key",
    /// and the leaf is P-384.
    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §certificates
    // oracle: spec RFC 5480 §2
    // oracle: spec RFC 5758 §3.2
    #[test]
    fn root_and_leaf_are_p384_signed_with_ecdsa_with_sha384() -> anyhow::Result<()> {
        let now = 1_800_000_000;
        let root = RootCa::generate(1, now)?;
        let key = SigningKey::from_slice(&[7; 48]).expect("valid P-384 scalar");

        let leaf = issue_leaf(
            &root,
            uuid::Uuid::nil(),
            key.verifying_key(),
            EnrollmentUrlExtension::Conforming(URL),
            2,
            now,
            3600,
        )?;

        let root_key = p384_subject_key(&root.cert_der)?;
        assert_signed_with_ecdsa_with_sha384(&root.cert_der, &root_key)?;
        assert_eq!(&p384_subject_key(&leaf.der)?, key.verifying_key());
        assert_signed_with_ecdsa_with_sha384(&leaf.der, &root_key)?;
        Ok(())
    }

    /// CONTRACT.agent-identity.md §4: the leaf has a SAN, an EKU, a KeyUsage and the enrollment URL extension, and
    /// "carries no other extension except an authority key identifier, a subject key identifier and the enrollment URL
    /// extension; in particular it carries no basicConstraints".
    /// The other OIDs are those RFC 5280 §4.2.1 assigns under `id-ce` (2.5.29).
    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §certificates
    #[test]
    fn leaf_carries_only_the_listed_extensions() -> anyhow::Result<()> {
        let subject_key_identifier = ObjectIdentifier::new_unwrap("2.5.29.14");
        let key_usage = ObjectIdentifier::new_unwrap("2.5.29.15");
        let subject_alt_name = ObjectIdentifier::new_unwrap("2.5.29.17");
        let authority_key_identifier = ObjectIdentifier::new_unwrap("2.5.29.35");
        let extended_key_usage = ObjectIdentifier::new_unwrap("2.5.29.37");
        let now = 1_800_000_000;
        let root = RootCa::generate(1, now)?;
        let key = SigningKey::from_slice(&[7; 48]).expect("valid P-384 scalar");

        let leaf = issue_leaf(
            &root,
            uuid::Uuid::nil(),
            key.verifying_key(),
            EnrollmentUrlExtension::Conforming(URL),
            2,
            now,
            3600,
        )?;

        let certificate = x509_cert::Certificate::from_der(&leaf.der)?;
        let extensions: BTreeSet<ObjectIdentifier> = certificate
            .tbs_certificate()
            .extensions()
            .into_iter()
            .flatten()
            .map(|extension| extension.extn_id)
            .collect();
        let required = BTreeSet::from([
            subject_alt_name,
            extended_key_usage,
            key_usage,
            ENROLLMENT_URL_EXTENSION,
        ]);
        let allowed = BTreeSet::from([
            subject_alt_name,
            extended_key_usage,
            key_usage,
            ENROLLMENT_URL_EXTENSION,
            authority_key_identifier,
            subject_key_identifier,
        ]);
        assert!(
            required.is_subset(&extensions),
            "missing a required extension: {extensions:?}"
        );
        assert!(allowed.is_superset(&extensions), "unlisted extension: {extensions:?}");
        Ok(())
    }

    /// CONTRACT.agent-identity.md §4 names the leaf `CN=<identity_id>`.
    /// RFC 5280 §4.1.2.4 requires a non-empty issuer name, which matches the subject of the certificate that issued it.
    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §certificates
    // oracle: spec RFC 5280 §4.1.2.4
    #[test]
    fn leaf_names_its_identity_under_the_root_subject() -> anyhow::Result<()> {
        let now = 1_800_000_000;
        let root = RootCa::generate(1, now)?;
        let key = SigningKey::from_slice(&[7; 48]).expect("valid P-384 scalar");
        let identity_id = uuid::Uuid::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);

        let leaf = issue_leaf(
            &root,
            identity_id,
            key.verifying_key(),
            EnrollmentUrlExtension::Conforming(URL),
            2,
            now,
            3600,
        )?;

        let leaf = x509_cert::Certificate::from_der(&leaf.der)?;
        let root = x509_cert::Certificate::from_der(&root.cert_der)?;
        assert_eq!(
            leaf.tbs_certificate().subject().to_string(),
            "CN=01234567-89ab-cdef-0123-456789abcdef"
        );
        assert!(!root.tbs_certificate().subject().is_empty());
        assert_eq!(leaf.tbs_certificate().issuer(), root.tbs_certificate().subject());
        Ok(())
    }

    /// CONTRACT.agent-identity.md §4: the enrollment URL extension is "non-critical" and "holds as an `IA5String`" the
    /// enrollment URL.
    /// RFC 5280 §4.2: "A certificate MUST NOT include more than one instance of a particular extension."
    // oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §certificates
    // oracle: spec RFC 5280 §4.2
    #[test]
    fn leaf_names_the_enrollment_url_in_a_non_critical_extension() -> anyhow::Result<()> {
        let now = 1_800_000_000;
        let root = RootCa::generate(1, now)?;
        let key = SigningKey::from_slice(&[7; 48]).expect("valid P-384 scalar");

        let leaf = issue_leaf(
            &root,
            uuid::Uuid::nil(),
            key.verifying_key(),
            EnrollmentUrlExtension::Conforming(URL),
            2,
            now,
            3600,
        )?;

        let certificate = x509_cert::Certificate::from_der(&leaf.der)?;
        let instances = certificate
            .tbs_certificate()
            .extensions()
            .into_iter()
            .flatten()
            .filter(|extension| extension.extn_id == ENROLLMENT_URL_EXTENSION)
            .count();
        assert_eq!(instances, 1);
        assert_eq!(
            crate::test_x509::enrollment_url_extension(&leaf.der),
            Some((false, URL.to_owned()))
        );
        Ok(())
    }

    /// RFC 5280 §4.2.1.3: a CA certificate whose key verifies certificate signatures carries a key usage extension
    /// asserting `keyCertSign`.
    // oracle: spec RFC 5280 §4.2.1.3
    #[test]
    fn root_key_usage_asserts_certificate_signing() -> anyhow::Result<()> {
        let root = RootCa::generate(1, 1_800_000_000)?;

        let root = x509_cert::Certificate::from_der(&root.cert_der)?;
        let key_usage = root.tbs_certificate().get_extension::<KeyUsage>()?;
        assert_eq!(key_usage.map(|(_, key_usage)| key_usage.key_cert_sign()), Some(true));
        Ok(())
    }
}
