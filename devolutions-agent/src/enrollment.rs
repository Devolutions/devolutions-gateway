//! Agent enrollment logic for QUIC tunnel.
//!
//! This module handles the enrollment process where an agent registers with
//! the Gateway and receives its client certificate and configuration.

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use camino::{Utf8Path, Utf8PathBuf};
use devolutions_agent_shared::write_restricted_file;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config;

/// Subset of the enrollment JWT claims needed by the agent.
///
/// The agent does *not* verify the signature — it trusts whoever handed over
/// the JWT (the operator). The Gateway verifies the signature when the JWT is
/// presented as the Bearer token on `/jet/tunnel/enroll`.
///
/// Additional standard claims (`exp`, `jti`, ...) are ignored here.
#[derive(Debug, serde::Deserialize)]
pub struct EnrollmentJwtClaims {
    /// Gateway URL to connect to for enrollment.
    pub jet_gw_url: String,
    /// Agent friendly name.
    pub jet_agent_name: String,
}

/// Decode an enrollment JWT to extract agent-side configuration claims.
///
/// The JWT format is `<header>.<payload>.<signature>`, each part base64url-encoded.
/// This parser reads the payload only; signature verification is the Gateway's job
/// once the JWT is presented as a Bearer token.
///
/// We keep the split/decode inline instead of pulling in `picky` just for
/// unverified payload decoding — the dependency cost isn't worth saving a
/// dozen lines of straightforward parsing, and agent binary size matters.
pub fn parse_enrollment_jwt(jwt: &str) -> Result<EnrollmentJwtClaims> {
    let mut parts = jwt.split('.');
    let _header = parts.next().context("enrollment JWT missing header")?;
    let payload = parts
        .next()
        .filter(|s| !s.is_empty())
        .context("enrollment JWT missing payload")?;
    let _signature = parts.next().context("enrollment JWT missing signature")?;

    if parts.next().is_some() {
        bail!("enrollment JWT has too many segments");
    }

    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .context("enrollment JWT payload is not valid base64url")?;

    serde_json::from_slice(&decoded).context("enrollment JWT payload is not valid JSON or missing required claims")
}

/// Request body for enrollment API
#[derive(Serialize)]
struct EnrollRequest {
    /// Agent-generated UUID (the agent owns its identity)
    agent_id: Uuid,
    /// PEM-encoded Certificate Signing Request
    csr_pem: String,
    /// Optional hostname of the agent machine (added as DNS SAN in the issued certificate)
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_hostname: Option<String>,
}

/// Response from enrollment API
#[derive(Deserialize)]
struct EnrollResponse {
    agent_id: Uuid,
    client_cert_pem: String,
    gateway_ca_cert_pem: String,
    quic_endpoint: String,
    server_spki_sha256: String,
}

#[derive(Debug, Clone)]
pub struct PersistedEnrollment {
    pub agent_id: Uuid,
    pub agent_name: String,
    pub client_cert_path: Utf8PathBuf,
    pub client_key_path: Utf8PathBuf,
    pub gateway_ca_path: Utf8PathBuf,
    pub quic_endpoint: String,
}

fn resolve_domain_config(existing: Option<(&[String], bool)>, requested_domains: Vec<String>) -> (Vec<String>, bool) {
    if requested_domains.is_empty() {
        existing
            .map(|(domains, auto_detect)| (domains.to_vec(), auto_detect))
            .unwrap_or_default()
    } else {
        (requested_domains, false)
    }
}

/// Enroll an agent with the Gateway and save the configuration.
///
/// # Arguments
/// * `gateway_url` - Base Gateway URL (e.g., "https://gateway.example.com:7171")
/// * `enrollment_token` - JWT token for enrollment. The signed `jet_gw_url`
///   claim is also used by `up --enrollment-string` when no explicit gateway
///   URL is provided. The signed `jet_agent_name` claim is the enrollment name.
/// * `advertise_subnets` - List of subnets to advertise (e.g., ["10.0.0.0/8"])
/// * `advertise_domains` - Explicit DNS routes to advertise (e.g.,
///   ["server.example.com", "*.example.com"]). An empty list preserves an existing configuration.
pub async fn enroll_agent(
    gateway_url: &str,
    enrollment_token: &str,
    advertise_subnets: Vec<String>,
    advertise_domains: Vec<String>,
) -> Result<PersistedEnrollment> {
    if let Some(route) = advertise_domains
        .iter()
        .find(|route| !agent_tunnel_proto::DomainName::is_valid_route(route))
    {
        bail!("invalid advertise domain route: {route}");
    }

    let EnrollmentJwtClaims {
        jet_agent_name: agent_name,
        ..
    } = parse_enrollment_jwt(enrollment_token)?;

    // Generate key pair and CSR locally — the private key never leaves this machine.
    let (key_pem, csr_pem) = generate_key_and_csr(&agent_name)?;

    let enroll_response = request_enrollment(gateway_url, enrollment_token, &csr_pem).await?;
    persist_enrollment_response(
        agent_name,
        advertise_subnets,
        advertise_domains,
        enroll_response,
        &key_pem,
    )
}

/// Generate an ECDSA P-256 key pair and a CSR containing the agent name as CN.
///
/// Returns `(key_pem, csr_pem)`. The private key stays on the agent; only the
/// CSR is sent to the gateway.
fn generate_key_and_csr(agent_name: &str) -> Result<(String, String)> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).context("generate agent key pair")?;
    let key_pem = key_pair.serialize_pem();

    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name.push(rcgen::DnType::CommonName, agent_name);

    let csr = params.serialize_request(&key_pair).context("generate CSR")?;
    let csr_pem = csr.pem().context("encode CSR to PEM")?;

    Ok((key_pem, csr_pem))
}

async fn request_enrollment(gateway_url: &str, enrollment_token: &str, csr_pem: &str) -> Result<EnrollResponse> {
    #[cfg(not(windows))]
    let client = reqwest::Client::builder();
    #[cfg(windows)]
    let client = {
        // UNTESTED: Without explicit trust overrides, enrollment must let Windows fetch missing trusted roots.
        // Check enrollment as SYSTEM on a clean Windows VM against a Gateway chaining to an uncached public root.
        if let Some(mut tls_config) =
            crate::windows_tls_client_config().context("configure Windows TLS for enrollment")?
        {
            // UNTESTED: Enrollment must support HTTP/2 and HTTP/1.1 and reject certificates Windows does not trust.
            // Repeat enrollment against a test Gateway listener offering only one protocol at a time.
            // With a hostname-matching certificate from a CA Windows does not trust, verify TLS fails before the POST.
            // Reqwest does not set ALPN when given a preconfigured TLS config.
            tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            reqwest::Client::builder().use_preconfigured_tls(tls_config)
        } else {
            crate::native_roots_http_client_builder()
        }
    };
    let client = client.build().context("build enrollment HTTP client")?;
    let enroll_url = format!("{}/jet/tunnel/enroll", gateway_url.trim_end_matches('/'));

    let response = client
        .post(&enroll_url)
        .bearer_auth(enrollment_token)
        .json(&EnrollRequest {
            agent_id: Uuid::new_v4(),
            csr_pem: csr_pem.to_owned(),
            agent_hostname: hostname::get()
                .ok()
                .and_then(|h| h.into_string().ok())
                .filter(|h| !h.is_empty()),
        })
        .send()
        .await
        .context("failed to send enrollment request")?;

    let status = response.status();
    if !status.is_success() {
        let error_text = response.text().await.unwrap_or_default();
        bail!("enrollment failed with status {}: {}", status, error_text);
    }

    response.json().await.context("failed to parse enrollment response")
}

fn persist_enrollment_response(
    agent_name: String,
    advertise_subnets: Vec<String>,
    advertise_domains: Vec<String>,
    EnrollResponse {
        agent_id,
        client_cert_pem,
        gateway_ca_cert_pem,
        quic_endpoint,
        server_spki_sha256,
    }: EnrollResponse,
    key_pem: &str,
) -> Result<PersistedEnrollment> {
    let config_path = config::get_conf_file_path();
    let config_dir = config_path
        .parent()
        .filter(|path| !path.as_str().is_empty())
        .map(Utf8Path::to_owned)
        .unwrap_or_else(|| Utf8PathBuf::from("."));
    let cert_dir = config_dir.join("certs");

    // Load (and validate) the existing config BEFORE writing anything to disk. A corrupt
    // agent.json must fail the enrollment here — while nothing has been written yet — rather than
    // after we've already overwritten the fixed-name gateway-ca.pem and dropped the new cert/key.
    // This preserves other settings (Updater, Session, PEDM, etc.) configured by the MSI installer
    // or admin.
    let mut conf_file = config::load_conf_file_or_generate_new().context("failed to load existing configuration")?;

    std::fs::create_dir_all(&cert_dir)
        .with_context(|| format!("failed to create certificate directory: {}", cert_dir))?;

    let client_cert_path = cert_dir.join(format!("{agent_id}-cert.pem"));
    let client_key_path = cert_dir.join(format!("{agent_id}-key.pem"));
    let gateway_ca_path = cert_dir.join("gateway-ca.pem");

    // gateway-ca.pem is a fixed filename we are about to overwrite. Back up any existing copy so a
    // later failure can restore it. The {agent_id}-prefixed cert/key files are uniquely named, so
    // a rollback just removes them.
    let gateway_ca_backup = if gateway_ca_path.exists() {
        Some(
            std::fs::read(&gateway_ca_path)
                .with_context(|| format!("failed to back up existing gateway CA certificate: {gateway_ca_path}"))?,
        )
    } else {
        None
    };

    // All the destructive writes happen inside this single fallible step. `up` is otherwise
    // non-transactional: if it wrote the cert files (and clobbered gateway-ca.pem) and then failed
    // at config save, a non-zero exit would leave partial, orphaned state behind. On any failure we
    // roll that partial state back below so the machine is left exactly as it was before enroll.
    let persist = || -> Result<()> {
        write_restricted_file(&client_key_path, key_pem)
            .with_context(|| format!("failed to write client private key: {client_key_path}"))?;

        std::fs::write(&client_cert_path, &client_cert_pem)
            .with_context(|| format!("failed to write client certificate: {client_cert_path}"))?;

        std::fs::write(&gateway_ca_path, &gateway_ca_cert_pem)
            .with_context(|| format!("failed to write gateway CA certificate: {gateway_ca_path}"))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let restricted = std::fs::Permissions::from_mode(0o600);
            for path in [&client_cert_path, &gateway_ca_path] {
                std::fs::set_permissions(path, restricted.clone())
                    .with_context(|| format!("failed to set permissions on {path}"))?;
            }
        }

        let existing_tunnel = conf_file.tunnel.as_ref();
        let existing_domain_config =
            existing_tunnel.map(|tunnel| (tunnel.advertise_domains.as_slice(), tunnel.auto_detect_domain));
        let (advertise_domains, auto_detect_domain) = resolve_domain_config(existing_domain_config, advertise_domains);

        let tunnel_conf = config::dto::TunnelConf {
            enabled: true,
            gateway_endpoint: quic_endpoint.clone(),
            client_cert_path: Some(client_cert_path.clone()),
            client_key_path: Some(client_key_path.clone()),
            gateway_ca_cert_path: Some(gateway_ca_path.clone()),
            advertise_subnets,
            advertise_domains,
            auto_detect_domain,
            heartbeat_interval_secs: Some(60),
            route_advertise_interval_secs: Some(30),
            server_spki_sha256: Some(server_spki_sha256),
        };

        conf_file.tunnel = Some(tunnel_conf);

        config::save_config(&conf_file)?;

        Ok(())
    };

    if let Err(error) = persist() {
        // Roll back the partial writes: remove the uniquely-named cert/key, and restore (or remove)
        // the overwritten fixed-name gateway-ca.pem so a failed enroll never destroys or orphans state.
        let _ = std::fs::remove_file(&client_key_path);
        let _ = std::fs::remove_file(&client_cert_path);
        match &gateway_ca_backup {
            Some(original) => {
                // Atomic restore: write to a sibling temp then rename over the target so a failed
                // restore mid-write can't truncate the previous CA. Best-effort like the rest of
                // this rollback block; clean up the temp if either step fails.
                let tmp = Utf8PathBuf::from(format!("{gateway_ca_path}.tmp"));
                if std::fs::write(&tmp, original)
                    .and_then(|_| std::fs::rename(&tmp, &gateway_ca_path))
                    .is_err()
                {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
            None => {
                let _ = std::fs::remove_file(&gateway_ca_path);
            }
        }
        return Err(error);
    }

    Ok(PersistedEnrollment {
        agent_id,
        agent_name,
        client_cert_path,
        client_key_path,
        gateway_ca_path,
        quic_endpoint,
    })
}

// ---------------------------------------------------------------------------
// Certificate renewal helpers
// ---------------------------------------------------------------------------

/// Check whether the PEM-encoded certificate at `cert_path` expires within
/// `threshold_days`. The agent uses this on every reconnect to decide whether
/// to ask the gateway for a new certificate before opening real traffic.
pub fn is_cert_expiring(cert_path: &Utf8Path, threshold_days: u32) -> Result<bool> {
    use std::io::BufReader;

    let pem_str = std::fs::read_to_string(cert_path).with_context(|| format!("read certificate from {cert_path}"))?;
    let der = rustls_pemfile::certs(&mut BufReader::new(pem_str.as_bytes()))
        .next()
        .context("empty PEM input")?
        .context("parse certificate PEM")?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(&der).map_err(|e| anyhow::anyhow!("parse X.509 certificate: {e}"))?;

    let not_after_epoch = cert.validity().not_after.timestamp();
    let now_epoch = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("system clock before UNIX epoch")?
            .as_secs(),
    )
    .context("unix timestamp exceeds i64::MAX")?;

    let threshold_secs = i64::from(threshold_days) * 86_400;
    Ok(not_after_epoch - now_epoch <= threshold_secs)
}

/// Extract the `CommonName` from an existing PEM certificate. The renewal CSR
/// must reuse the agent's name across renewals — the gateway looks the agent
/// up in its registry by that name, and the source for it
/// is the cert the gateway itself signed last time.
pub fn read_agent_name_from_cert(cert_path: &Utf8Path) -> Result<String> {
    use std::io::BufReader;

    let pem_str = std::fs::read_to_string(cert_path).with_context(|| format!("read certificate from {cert_path}"))?;
    let der = rustls_pemfile::certs(&mut BufReader::new(pem_str.as_bytes()))
        .next()
        .context("empty PEM input")?
        .context("parse certificate PEM")?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(&der).map_err(|e| anyhow::anyhow!("parse X.509 certificate: {e}"))?;

    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .context("certificate subject has no Common Name")?
        .as_str()
        .context("certificate Common Name is not valid UTF-8")?;

    Ok(cn.to_owned())
}

/// Build a renewal CSR using the agent's existing private key. Reusing the key
/// across renewals matches the design that says the private key never leaves
/// the agent — the gateway only ever sees CSRs.
pub fn generate_csr_from_existing_key(key_path: &Utf8Path, agent_name: &str) -> Result<String> {
    let key_pem = std::fs::read_to_string(key_path).with_context(|| format!("read private key from {key_path}"))?;
    let key_pair = rcgen::KeyPair::from_pem(&key_pem).context("parse private key PEM")?;

    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name.push(rcgen::DnType::CommonName, agent_name);

    let csr = params.serialize_request(&key_pair).context("serialize renewal CSR")?;

    csr.pem().context("encode CSR to PEM")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a JWT with arbitrary header/signature placeholders. The parser never
    /// verifies the signature, so the content of those two segments is irrelevant.
    fn make_jwt(payload: serde_json::Value) -> String {
        let header = serde_json::json!({ "alg": "RS256", "typ": "JWT", "cty": "ENROLLMENT" });
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        format!(
            "{}.{}.{}",
            b64.encode(header.to_string()),
            b64.encode(payload.to_string()),
            b64.encode("signature-placeholder"),
        )
    }

    #[test]
    fn parse_enrollment_jwt_rejects_malformed() {
        assert!(parse_enrollment_jwt("not-a-jwt").is_err());
        assert!(parse_enrollment_jwt("only.two").is_err());
        assert!(parse_enrollment_jwt("four.parts.here.bad").is_err());
    }

    #[test]
    fn parse_enrollment_jwt_requires_gw_url() {
        let jwt = make_jwt(serde_json::json!({
            "jet_agent_name": "agent-a",
        }));
        assert!(parse_enrollment_jwt(&jwt).is_err());
    }

    #[test]
    fn parse_enrollment_jwt_requires_agent_name() {
        let jwt = make_jwt(serde_json::json!({
            "jet_gw_url": "https://gw.example.com",
        }));
        assert!(parse_enrollment_jwt(&jwt).is_err());
    }

    #[test]
    fn fresh_enrollment_does_not_auto_detect_domains() {
        assert_eq!(resolve_domain_config(None, Vec::new()), (Vec::new(), false));
    }

    #[test]
    fn explicit_domains_disable_auto_detection() {
        let requested = vec!["test.example.com".to_owned()];

        assert_eq!(
            resolve_domain_config(Some((&["old.example.com".to_owned()], true)), requested),
            (vec!["test.example.com".to_owned()], false)
        );
    }

    #[test]
    fn re_enrollment_without_domains_preserves_existing_policy() {
        let existing = ["example.com".to_owned()];

        assert_eq!(
            resolve_domain_config(Some((&existing, true)), Vec::new()),
            (vec!["example.com".to_owned()], true)
        );
    }
}
