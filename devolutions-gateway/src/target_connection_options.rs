use url::Url;

/// How the Gateway's internal client should reach the target, provisioned alongside the credentials.
///
/// `krb_kdc` is validated as a URL at construction so CredSSP can use it directly without re-checking or
/// failing late: a KDC (`tcp` or `udp`, host, explicit port, no userinfo/path/query/fragment) or a KDC proxy
/// ([MS-KKDCP]: `http` or `https`, host, any path, no userinfo/query/fragment).
///
/// [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
/// `ssh_host_key_sha256` and `tls_certificate_sha256` are decoded at construction for the same reason.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "RawTargetConnectionOptions")]
pub(crate) struct TargetConnectionOptions {
    krb_kdc: Option<Url>,
    ssh_host_key_sha256: Option<[u8; 32]>,
    tls_certificate_sha256: Option<[u8; 32]>,
}

impl TargetConnectionOptions {
    pub(crate) fn new(krb_kdc: Option<&str>) -> Result<Self, InvalidKdcAddr> {
        let krb_kdc = match krb_kdc {
            Some(raw) => Some(parse_krb_kdc(raw)?),
            None => None,
        };
        Ok(Self {
            krb_kdc,
            ssh_host_key_sha256: None,
            tls_certificate_sha256: None,
        })
    }

    pub(crate) fn krb_kdc(&self) -> Option<&Url> {
        self.krb_kdc.as_ref()
    }

    /// The SHA-256 digest of the target's SSH public host key blob, when pinned.
    pub(crate) fn ssh_host_key_sha256(&self) -> Option<&[u8; 32]> {
        self.ssh_host_key_sha256.as_ref()
    }

    /// The SHA-256 digest of the target's TLS certificate (DER), when pinned.
    pub(crate) fn tls_certificate_sha256(&self) -> Option<&[u8; 32]> {
        self.tls_certificate_sha256.as_ref()
    }
}

/// Decodes a certificate thumbprint written as 64 hexadecimal digits, in either case.
fn parse_tls_certificate_sha256(raw: &str) -> Result<[u8; 32], InvalidConnectionOptions> {
    let mut digest = [0u8; 32];
    hex::decode_to_slice(raw, &mut digest)
        .map_err(|_| InvalidConnectionOptions::TlsCertificateThumbprint(raw.to_owned()))?;
    Ok(digest)
}

/// Decodes an SSH host key fingerprint written as OpenSSH prints it: `SHA256:` followed by the
/// unpadded base64 of the digest.
fn parse_ssh_host_key_sha256(raw: &str) -> Result<[u8; 32], InvalidConnectionOptions> {
    use base64::Engine as _;

    let invalid = || InvalidConnectionOptions::SshHostKeyFingerprint(raw.to_owned());

    let encoded = raw.strip_prefix("SHA256:").ok_or_else(invalid)?;
    let digest = base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(encoded.trim_end_matches('='))
        .map_err(|_| invalid())?;

    <[u8; 32]>::try_from(digest).map_err(|_| invalid())
}

pub(crate) fn is_supported_krb_kdc_scheme(scheme: &str) -> bool {
    matches!(scheme, "tcp" | "udp")
}

/// Whether `scheme` names a KDC proxy ([MS-KKDCP]), which takes Kerberos messages over HTTP.
///
/// [MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
pub(crate) fn is_kdc_proxy_scheme(scheme: &str) -> bool {
    matches!(scheme, "http" | "https")
}

/// Parse and validate a KDC address for the target-side CredSSP leg.
///
/// URL syntax is authoritative. Values that `TargetAddr` would accept but `Url` would split
/// differently (e.g. `tcp://dc.example/path:88`) are rejected here.
fn parse_krb_kdc(raw: &str) -> Result<Url, InvalidKdcAddr> {
    let mut url = Url::parse(raw).map_err(|_| InvalidKdcAddr::NotAUrl(raw.to_owned()))?;

    let kdc_proxy = is_kdc_proxy_scheme(url.scheme());
    if !kdc_proxy && !is_supported_krb_kdc_scheme(url.scheme()) {
        return Err(InvalidKdcAddr::UnsupportedScheme(url.scheme().to_owned()));
    }

    if url.host_str().is_none_or(str::is_empty) {
        return Err(InvalidKdcAddr::MissingHost(raw.to_owned()));
    }

    // A KDC proxy is a URL like any other: the scheme's default port and a path, such as `/KdcProxy`.
    if kdc_proxy {
        if !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
            return Err(InvalidKdcAddr::UnexpectedComponents(raw.to_owned()));
        }
        return Ok(url);
    }

    if url.port().is_none() {
        return Err(InvalidKdcAddr::MissingPort(raw.to_owned()));
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(InvalidKdcAddr::UnexpectedComponents(raw.to_owned()));
    }

    // `Url` normalizes a bare authority to path "/" for some schemes; both mean "no path".
    let path = url.path();
    if !path.is_empty() && path != "/" {
        return Err(InvalidKdcAddr::UnexpectedComponents(raw.to_owned()));
    }

    if url.query().is_some() || url.fragment().is_some() {
        return Err(InvalidKdcAddr::UnexpectedComponents(raw.to_owned()));
    }

    // Consumers read the URL as `scheme://host:port`, where a slash would end up in the port.
    url.set_path("");

    Ok(url)
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum InvalidKdcAddr {
    #[error("unsupported kdc protocol: {0}")]
    UnsupportedScheme(String),
    #[error("kdc address is missing a host: {0}")]
    MissingHost(String),
    #[error("kdc address is missing a port: {0}")]
    MissingPort(String),
    #[error("kdc address is not a valid url: {0}")]
    NotAUrl(String),
    #[error("kdc address must not include userinfo, query, fragment, or (except for a KDC proxy) a path: {0}")]
    UnexpectedComponents(String),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum InvalidConnectionOptions {
    #[error(transparent)]
    Kdc(#[from] InvalidKdcAddr),
    #[error("ssh host key fingerprint is not `SHA256:` followed by a base64 SHA-256 digest: {0}")]
    SshHostKeyFingerprint(String),
    #[error("tls certificate thumbprint is not 64 hexadecimal digits: {0}")]
    TlsCertificateThumbprint(String),
}

#[derive(Deserialize)]
struct RawTargetConnectionOptions {
    #[serde(default)]
    krb_kdc: Option<String>,
    #[serde(default)]
    ssh_host_key_sha256: Option<String>,
    #[serde(default)]
    tls_certificate_sha256: Option<String>,
}

impl TryFrom<RawTargetConnectionOptions> for TargetConnectionOptions {
    type Error = InvalidConnectionOptions;

    fn try_from(raw: RawTargetConnectionOptions) -> Result<Self, Self::Error> {
        let mut options = Self::new(raw.krb_kdc.as_deref())?;
        options.ssh_host_key_sha256 = raw
            .ssh_host_key_sha256
            .as_deref()
            .map(parse_ssh_host_key_sha256)
            .transpose()?;
        options.tls_certificate_sha256 = raw
            .tls_certificate_sha256
            .as_deref()
            .map(parse_tls_certificate_sha256)
            .transpose()?;
        Ok(options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_options(krb_kdc: &str) -> Result<TargetConnectionOptions, serde_json::Error> {
        serde_json::from_value(serde_json::json!({ "krb_kdc": krb_kdc }))
    }

    #[test]
    fn accepts_supported_kdc_protocols() {
        for krb_kdc in ["tcp://dc.example.com:88", "udp://dc.example.com:88"] {
            let options = parse_options(krb_kdc).expect("supported KDC protocol should deserialize");
            assert_eq!(
                options.krb_kdc().expect("KDC address should be present").as_str(),
                krb_kdc
            );
        }
    }

    // `TargetAddr`, which the KDC connector parses the URL with, takes no path.
    #[test]
    fn drops_the_trailing_slash_of_a_kdc_address() {
        for krb_kdc in ["tcp://dc.example.com:88/", "udp://[::1]:88/"] {
            let options = parse_options(krb_kdc).expect("an empty path");
            let url = options.krb_kdc().expect("krb_kdc").as_str();
            assert_eq!(url, krb_kdc.trim_end_matches('/'));
            let address = crate::target_addr::TargetAddr::parse(url, Some(88)).expect("address");
            assert_eq!(address.port(), 88);
        }
    }

    #[test]
    fn rejects_unsupported_kdc_protocol() {
        let error = parse_options("ldap://dc.example.com:389").expect_err("unsupported KDC protocol");
        assert!(error.to_string().contains("unsupported kdc protocol: ldap"));
    }

    // oracle: contract docs/CONTRACT.clean-path.md §credential-injection
    #[test]
    fn accepts_a_kdc_proxy_url_with_a_path_and_the_default_port() {
        for krb_kdc in [
            "https://dc.example.com/KdcProxy",
            "https://dc.example.com:8443/KdcProxy",
            "http://127.0.0.1:7171/jet/KdcProxy/token",
        ] {
            let options = parse_options(krb_kdc).expect("KDC proxy URL");
            assert_eq!(options.krb_kdc().expect("krb_kdc").as_str(), krb_kdc);
        }
    }

    // oracle: contract docs/CONTRACT.clean-path.md §credential-injection
    #[test]
    fn rejects_a_kdc_proxy_url_with_userinfo_a_query_a_fragment_or_no_host() {
        for krb_kdc in [
            "https://user:pass@dc.example.com/KdcProxy",
            "https://dc.example.com/KdcProxy?x=1",
            "https://dc.example.com/KdcProxy#frag",
            "https://:443/KdcProxy",
        ] {
            assert!(parse_options(krb_kdc).is_err(), "{krb_kdc} must be rejected");
        }
    }

    #[test]
    fn rejects_kdc_without_a_host() {
        assert!(
            parse_options("tcp://:88").is_err(),
            "a host-less KDC address must be rejected at provisioning time"
        );
    }

    #[test]
    fn rejects_kdc_without_a_port() {
        let error = parse_options("tcp://dc.example.com").expect_err("port is required");
        assert!(error.to_string().contains("missing a port"));
    }

    #[test]
    fn rejects_path_that_target_addr_would_misparse() {
        // TargetAddr would treat the host as `dc.example/path`; Url treats `/path:88` as a path
        // and leaves the port unset. Either way provisioning must fail.
        let error = parse_options("tcp://dc.example/path:88").expect_err("path must be rejected");
        let message = error.to_string();
        assert!(
            message.contains("missing a port") || message.contains("must not include"),
            "{message}"
        );
    }

    #[test]
    fn rejects_explicit_path_with_port() {
        let error = parse_options("tcp://dc.example.com:88/extra").expect_err("path must be rejected");
        assert!(error.to_string().contains("must not include"));
    }

    #[test]
    fn rejects_userinfo_query_and_fragment() {
        for krb_kdc in [
            "tcp://user@dc.example.com:88",
            "tcp://user:pass@dc.example.com:88",
            "tcp://dc.example.com:88?x=1",
            "tcp://dc.example.com:88#frag",
        ] {
            let error = parse_options(krb_kdc).expect_err("extra URL components must be rejected");
            assert!(
                error.to_string().contains("must not include"),
                "unexpected error for {krb_kdc}: {error}"
            );
        }
    }

    // oracle: reference OpenSSH ssh-keygen -l: `SHA256:` + unpadded base64 of the digest.
    #[test]
    fn ssh_host_key_fingerprint_is_decoded_from_the_openssh_form() {
        let options: TargetConnectionOptions = serde_json::from_value(serde_json::json!({
            "ssh_host_key_sha256": "SHA256:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        }))
        .expect("fingerprint should deserialize");

        let expected: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).expect("i < 32"));
        assert_eq!(options.ssh_host_key_sha256(), Some(&expected));
        assert!(options.krb_kdc().is_none());
    }

    // oracle: reference OpenSSH ssh-keygen -l: `SHA256:` + unpadded base64 of the 32-byte digest.
    #[test]
    fn ssh_host_key_fingerprint_without_its_algorithm_or_of_the_wrong_length_is_rejected() {
        for fingerprint in [
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "MD5:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            "SHA256:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg",
            "SHA256:not base64!",
        ] {
            let result = serde_json::from_value::<TargetConnectionOptions>(serde_json::json!({
                "ssh_host_key_sha256": fingerprint,
            }));
            assert!(result.is_err(), "{fingerprint} should be rejected");
        }
    }

    // oracle: contract docs/CONTRACT.clean-path.md §tds-injection
    #[test]
    fn tls_certificate_thumbprint_is_decoded_from_hexadecimal_in_either_case() {
        let lower = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let expected: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).expect("i < 32"));

        for thumbprint in [lower.to_owned(), lower.to_uppercase()] {
            let options: TargetConnectionOptions =
                serde_json::from_value(serde_json::json!({ "tls_certificate_sha256": thumbprint }))
                    .expect("thumbprint should deserialize");
            assert_eq!(options.tls_certificate_sha256(), Some(&expected));
        }
    }

    // oracle: contract docs/CONTRACT.clean-path.md §tds-injection
    #[test]
    fn tls_certificate_thumbprint_of_the_wrong_length_or_not_hexadecimal_is_rejected() {
        for thumbprint in [
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
            "zz0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ] {
            let result = serde_json::from_value::<TargetConnectionOptions>(serde_json::json!({
                "tls_certificate_sha256": thumbprint,
            }));
            assert!(result.is_err(), "{thumbprint} should be rejected");
        }
    }

    #[test]
    fn new_rejects_unsupported_scheme_for_in_crate_callers() {
        assert!(TargetConnectionOptions::new(Some("ldap://dc.example.com:389")).is_err());
    }
}
