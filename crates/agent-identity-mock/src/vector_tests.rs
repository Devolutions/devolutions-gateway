//! Run the shared vectors (`docs/agent-identity/test-vectors.json`) through the oracle's public API.
//! The vectors and their pass rule are defined by the [shared intent][intent] ("Conformance").
//!
//! [intent]: ../../../docs/agent-identity/INTENT.agent-identity.md#conformance

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p384::ecdsa::VerifyingKey;
use serde::Deserialize;
use uuid::Uuid;

use crate::oracle::{
    CertStatus, Endpoint, NonceStore, RegisteredCert, check_csr, content_digest_header, verify_channel_proof,
    verify_raw_signature, verify_request,
};

const VECTORS: &str = include_str!("../../../docs/agent-identity/test-vectors.json");

#[derive(Deserialize)]
struct Vectors {
    http_signature: SignatureSection,
    channel_proof: ChannelProofSection,
    csr: CsrSection,
    rfc6979_a_2_6: Rfc6979Section,
}

#[derive(Deserialize)]
struct SignatureSection {
    registered: Vec<RegisteredVector>,
    cases: Vec<SigCase>,
    sequences: Vec<Sequence>,
}

#[derive(Deserialize)]
struct RegisteredVector {
    identity_id: Uuid,
    keyid: String,
    public_key_sec1: String,
    certificate_status: String,
    identity_revoked: bool,
    not_before: i64,
    not_after: i64,
}

#[derive(Clone, Deserialize)]
struct SigCase {
    name: String,
    endpoint: String,
    method: String,
    now: i64,
    headers: HashMap<String, String>,
    signature_base: String,
    expected: String,
    body: Option<String>,
}

#[derive(Deserialize)]
struct Sequence {
    name: String,
    steps: Vec<String>,
    expected: Vec<String>,
}

#[derive(Deserialize)]
struct ChannelProofSection {
    public_key_sec1: String,
    challenge: String,
    connect_nonce: String,
    cases: Vec<ProofCase>,
}

#[derive(Deserialize)]
struct ProofCase {
    name: String,
    /// The case's own challenge, which replaces the section's.
    challenge: Option<String>,
    proof: String,
    expected_valid: bool,
}

#[derive(Deserialize)]
struct CsrSection {
    #[serde(flatten)]
    cases: HashMap<String, CsrCase>,
}

#[derive(Deserialize)]
struct CsrCase {
    csr: String,
    /// The outcome of the CSR checks the oracle makes; the per-endpoint outcomes in `expected_at` are checked against
    /// the mock's state.
    expected: String,
    /// Absent for a key that has no SEC1 encoding, such as an RSA key.
    public_key_sec1: Option<String>,
    enrollment_url: Option<String>,
}

/// RFC 6979 Appendix A.2.6 known answers, in the RFC's hexadecimal.
#[derive(Deserialize)]
struct Rfc6979Section {
    ux: String,
    uy: String,
    cases: Vec<Rfc6979Case>,
}

#[derive(Deserialize)]
struct Rfc6979Case {
    message: String,
    r: String,
    s: String,
    /// `r‖s` in `base64`, as CONTRACT.agent-identity.md §6 encodes a signature.
    signature: String,
}

fn endpoint_of(name: &str) -> Endpoint {
    match name {
        "renew" => Endpoint::Renew,
        "connect" => Endpoint::Connect,
        "confirm" => Endpoint::Confirm,
        "check-in" => Endpoint::CheckIn,
        other => panic!("unknown endpoint {other}"),
    }
}

fn status_of(name: &str) -> CertStatus {
    match name {
        "current" => CertStatus::Current,
        "pending" => CertStatus::Pending,
        "retired" => CertStatus::Retired,
        other => panic!("unknown certificate_status {other}"),
    }
}

fn registry(registered: &[RegisteredVector]) -> HashMap<String, RegisteredCert> {
    registered
        .iter()
        .map(|r| {
            let key_bytes = STANDARD.decode(&r.public_key_sec1).expect("valid public_key_sec1");
            let cert = RegisteredCert {
                identity_id: r.identity_id,
                revoked: r.identity_revoked,
                status: status_of(&r.certificate_status),
                not_before: r.not_before,
                not_after: r.not_after,
                public_key: VerifyingKey::from_sec1_bytes(&key_bytes).expect("valid sec1 key"),
            };
            (r.keyid.clone(), cert)
        })
        .collect()
}

fn run_case(registry: &HashMap<String, RegisteredCert>, nonces: &mut NonceStore, case: &SigCase) -> String {
    let endpoint = endpoint_of(&case.endpoint);
    let body = case.body.as_deref().unwrap_or("");
    let result = verify_request(
        endpoint,
        &case.method,
        case.headers.get("signature-input").map(String::as_bytes),
        case.headers.get("signature").map(String::as_bytes),
        case.headers.get("content-digest").map(String::as_bytes),
        body.as_bytes(),
        case.now,
        &mut |keyid| registry.get(keyid).cloned(),
        nonces,
    );
    if case.expected == "ok"
        && let Ok(auth) = &result
    {
        if matches!(endpoint, Endpoint::Renew | Endpoint::CheckIn) {
            assert_eq!(
                case.headers["content-digest"],
                content_digest_header(body.as_bytes()),
                "content-digest mismatch in {}",
                case.name
            );
        }
        // The vector's signed base must verify even when the wire encoding is noncanonical.
        let encoded = case.headers["signature"]
            .trim()
            .strip_prefix("sig=:")
            .and_then(|value| value.strip_suffix(':'))
            .expect("single profile signature");
        let raw_signature = STANDARD.decode(encoded).expect("signature base64");
        assert!(
            verify_raw_signature(auth.public_key(), case.signature_base.as_bytes(), &raw_signature),
            "signature base fixture mismatch in {}",
            case.name
        );
    }
    match result {
        Ok(_) => "ok".to_owned(),
        Err(rejection) => rejection.code().to_owned(),
    }
}

// oracle: intent docs/agent-identity/INTENT.agent-identity.md §Conformance
#[test]
fn http_signature_cases() {
    let vectors: Vectors = serde_json::from_str(VECTORS).expect("vectors parse");
    let registry = registry(&vectors.http_signature.registered);
    let mut required_component_vectors = HashSet::from([
        "renew_over_covered_components",
        "renew_reordered_components",
        "renew_duplicated_components",
        "connect_over_covered_components",
        "connect_duplicated_components",
        "confirm_over_covered_components",
        "confirm_duplicated_components",
        "check_in_over_covered_components",
        "check_in_reordered_components",
        "check_in_duplicated_components",
    ]);
    for case in &vectors.http_signature.cases {
        if required_component_vectors.remove(case.name.as_str()) {
            assert_eq!(case.expected, "signature_invalid", "case {}", case.name);
        }
        let mut nonces = NonceStore::default();
        let actual = run_case(&registry, &mut nonces, case);
        assert_eq!(actual, case.expected, "case {}", case.name);
    }
    assert!(
        required_component_vectors.is_empty(),
        "missing same-tag component vectors: {required_component_vectors:?}"
    );
}

// oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §signatures
// oracle: intent docs/agent-identity/INTENT.agent-identity.md §Conformance
#[test]
fn check_in_two_digest_members_uses_the_oracle() {
    let vectors: Vectors = serde_json::from_str(VECTORS).expect("vectors parse");
    let registry = registry(&vectors.http_signature.registered);
    let case = vectors
        .http_signature
        .cases
        .iter()
        .find(|case| case.name == "check_in_two_digest_members")
        .expect("check-in two-digest-member vector exists");
    assert_eq!(case.endpoint, "check-in");
    assert_eq!(case.expected, "signature_invalid");
    let keyid = case.headers["signature-input"]
        .split(";keyid=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("vector keyid");
    let encoded_signature = case.headers["signature"]
        .strip_prefix("sig=:")
        .and_then(|value| value.strip_suffix(':'))
        .expect("vector signature");
    assert!(
        verify_raw_signature(
            &registry.get(keyid).expect("registered vector key").public_key,
            case.signature_base.as_bytes(),
            &STANDARD.decode(encoded_signature).expect("signature base64")
        ),
        "check-in two-member vector is not signed over its source-valid base"
    );
    assert_eq!(
        run_case(&registry, &mut NonceStore::default(), case),
        "signature_invalid"
    );
}

// oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §signatures
// oracle: spec RFC 9421 §2.3
#[test]
fn noncanonical_valid_signature_input_preserves_signed_base() {
    let vectors: Vectors = serde_json::from_str(VECTORS).expect("vectors parse");
    let registry = registry(&vectors.http_signature.registered);
    let mut case = vectors
        .http_signature
        .cases
        .iter()
        .find(|case| case.name == "valid_renew")
        .expect("valid_renew exists")
        .clone();
    let input = case.headers.get_mut("signature-input").expect("signature-input");
    *input = format!(
        " \t{}",
        input.replace("\"@method\" \"content-digest\"", "\"@method\"   \"content-digest\"")
    );
    case.headers
        .get_mut("signature")
        .expect("signature")
        .insert_str(0, " \t");
    assert_eq!(run_case(&registry, &mut NonceStore::default(), &case), "ok");
}

// oracle: intent docs/agent-identity/INTENT.agent-identity.md §Conformance
#[test]
fn http_signature_sequences() {
    let vectors: Vectors = serde_json::from_str(VECTORS).expect("vectors parse");
    let registry = registry(&vectors.http_signature.registered);
    let cases: HashMap<&str, &SigCase> = vectors
        .http_signature
        .cases
        .iter()
        .map(|c| (c.name.as_str(), c))
        .collect();
    for sequence in &vectors.http_signature.sequences {
        let mut nonces = NonceStore::default();
        for (step, expected) in sequence.steps.iter().zip(&sequence.expected) {
            let case = cases
                .get(step.as_str())
                .unwrap_or_else(|| panic!("sequence {} references unknown case {step}", sequence.name));
            let actual = run_case(&registry, &mut nonces, case);
            assert_eq!(actual, *expected, "sequence {}, step {step}", sequence.name);
        }
    }
}

// oracle: intent docs/agent-identity/INTENT.agent-identity.md §Conformance
#[test]
fn channel_proof_cases() {
    let vectors: Vectors = serde_json::from_str(VECTORS).expect("vectors parse");
    let section = &vectors.channel_proof;
    let key = VerifyingKey::from_sec1_bytes(&STANDARD.decode(&section.public_key_sec1).expect("valid sec1"))
        .expect("valid key");
    for case in &section.cases {
        let challenge = STANDARD
            .decode(case.challenge.as_ref().unwrap_or(&section.challenge))
            .expect("valid challenge");
        let proof = STANDARD.decode(&case.proof).expect("valid proof base64");
        let actual = verify_channel_proof(&key, &challenge, &section.connect_nonce, &proof);
        assert_eq!(actual, case.expected_valid, "proof case {}", case.name);
    }
}

// oracle: intent docs/agent-identity/INTENT.agent-identity.md §Conformance
#[test]
fn csr_cases() {
    let vectors: Vectors = serde_json::from_str(VECTORS).expect("vectors parse");
    assert!(!vectors.csr.cases.is_empty(), "CSR cases are missing");
    for (name, case) in &vectors.csr.cases {
        let der = STANDARD.decode(&case.csr).expect("valid csr base64");
        let checked = check_csr(&der);
        let outcome = if checked.is_some() { "ok" } else { "invalid_request" };
        assert_eq!(outcome, case.expected, "csr case {name}");
        if let Some(checked) = checked {
            let expected_key = STANDARD
                .decode(case.public_key_sec1.as_ref().expect("an accepted CSR has a SEC1 key"))
                .expect("valid sec1");
            assert_eq!(
                checked.public_key.to_sec1_bytes().as_ref(),
                expected_key.as_slice(),
                "csr case {name} public key"
            );
            assert_eq!(
                checked.enrollment_url, case.enrollment_url,
                "csr case {name} enrollment URL"
            );
        }
    }
}

// oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §signatures
#[test]
fn malformed_nonce_and_keyid_are_rejected() {
    let vectors: Vectors = serde_json::from_str(VECTORS).expect("vectors parse");
    let registry = registry(&vectors.http_signature.registered);
    let valid = vectors
        .http_signature
        .cases
        .iter()
        .find(|case| case.name == "valid_renew")
        .expect("valid_renew exists");
    let input = &valid.headers["signature-input"];
    let keyid = vectors
        .http_signature
        .registered
        .iter()
        .map(|registered| registered.keyid.as_str())
        .find(|keyid| input.contains(&format!(";keyid=\"{keyid}\"")))
        .expect("valid_renew names a registered keyid");
    let nonce = input
        .split(';')
        .find_map(|param| param.strip_prefix("nonce=\"")?.strip_suffix('"'))
        .expect("valid_renew has a nonce");
    let without_last_char = |value: &str| value[..value.len() - 1].to_owned();
    for (param, value, malformed) in [
        ("nonce", nonce, format!("{nonce}==")),
        ("nonce", nonce, without_last_char(nonce)),
        ("nonce", nonce, format!("{}!", without_last_char(nonce))),
        ("keyid", keyid, format!("{keyid}=")),
        ("keyid", keyid, without_last_char(keyid)),
    ] {
        let mut case = valid.clone();
        case.expected = "signature_invalid".to_owned();
        case.now = 1_790_001_000;
        *case.headers.get_mut("signature-input").expect("signature-input") =
            input.replace(&format!(";{param}=\"{value}\""), &format!(";{param}=\"{malformed}\""));
        assert_ne!(case.headers["signature-input"], *input, "{param} replaced");
        assert_eq!(
            run_case(&registry, &mut NonceStore::default(), &case),
            "signature_invalid",
            "malformed {param}: {malformed}"
        );
    }
}

// oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §signatures
#[test]
fn duplicate_signature_parameter_is_rejected() {
    let vectors: Vectors = serde_json::from_str(VECTORS).expect("vectors parse");
    let registry = registry(&vectors.http_signature.registered);
    let mut case = vectors
        .http_signature
        .cases
        .iter()
        .find(|case| case.name == "valid_renew")
        .expect("valid_renew exists")
        .clone();
    case.expected = "signature_invalid".to_owned();
    case.now = 1_790_001_000;
    case.headers
        .get_mut("signature-input")
        .expect("signature-input")
        .push_str(";created=1790000000");
    assert_eq!(
        run_case(&registry, &mut NonceStore::default(), &case),
        "signature_invalid"
    );
}

/// RFC 6979 §A.2.6 gives, for NIST P-384 with SHA-384, the public key `(Ux, Uy)` and the signature `(r, s)` of each
/// message; CONTRACT.agent-identity.md §6 encodes the signature as `r‖s`, each half 48 bytes.
// oracle: spec RFC 6979 §A.2.6
// oracle: contract docs/agent-identity/CONTRACT.agent-identity.md §signatures
#[test]
fn rfc6979_a_2_6_known_answers_verify() {
    let vectors: Vectors = serde_json::from_str(VECTORS).expect("vectors parse");
    let section = &vectors.rfc6979_a_2_6;
    let point = [vec![0x04], hex(&section.ux), hex(&section.uy)].concat();
    let key = VerifyingKey::from_sec1_bytes(&point).expect("valid P-384 point");
    assert!(!section.cases.is_empty(), "RFC 6979 cases are missing");
    for case in &section.cases {
        let signature = STANDARD.decode(&case.signature).expect("signature base64");
        assert_eq!(
            signature,
            [hex(&case.r), hex(&case.s)].concat(),
            "{} encoding",
            case.message
        );
        assert!(
            verify_raw_signature(&key, case.message.as_bytes(), &signature),
            "{} verifies",
            case.message
        );
    }
    return;

    fn hex(digits: &str) -> Vec<u8> {
        (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).expect("hexadecimal digits"))
            .collect()
    }
}
