//! LDAP credential injection: the Gateway is the directory server the client binds to with the
//! provisioned proxy credential, and binds to the target with the provisioned target credential.
//!
//! See `docs/CONTRACT.clean-path.md` (`ldap-injection`).

use anyhow::Context as _;
use ironldap_tokio::connector::{Credentials, SspiBackend, SspiPackage, Verdict};
use ironldap_tokio::pdu::{Authentication, BindRequest, LdapResult, ResultCode};
use ironldap_tokio::proxy::{ProxyConfig, terminate_streams};
use ironldap_tokio::{Auth, ClientConfig, TlsMode};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncWrite};

use super::credentials::MappedCredentials;
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::token::{ApplicationProtocol, Protocol};

/// Whether the Gateway injects credentials into LDAP for this application protocol.
pub(super) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(
        application_protocol,
        ApplicationProtocol::Known(Protocol::Ldap | Protocol::Ldaps)
    )
}

/// The decrypted credentials and target settings of one LDAP session.
pub(super) struct LdapInjection {
    credentials: MappedCredentials,
    krb_kdc: Option<String>,
    ldaps: bool,
}

impl LdapInjection {
    pub(super) fn from_entry(
        entry: &ProvisioningEntry,
        application_protocol: &ApplicationProtocol,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            credentials: MappedCredentials::from_entry(entry)?,
            krb_kdc: entry
                .connection_options
                .as_ref()
                .and_then(|options| options.krb_kdc())
                .map(|url| url.as_str().to_owned()),
            ldaps: matches!(application_protocol, ApplicationProtocol::Known(Protocol::Ldaps)),
        })
    }

    /// The bind to the target: a simple bind over TLS for a distinguished name, a SASL bind
    /// otherwise (Negotiate with a KDC, NTLM without).
    fn upstream_config(&self, target_addr: &TargetAddr) -> ClientConfig {
        let username = self.credentials.target_username.clone();
        let password = self.credentials.target_password.expose_secret().to_owned();

        let mut config = ClientConfig::new(target_addr.host());
        config.port = Some(target_addr.port());
        // As for RDP credential injection, the target certificate is not verified.
        config.tls_options.trust_server_certificate = true;

        if username.contains('=') {
            config.tls = if self.ldaps { TlsMode::Ldaps } else { TlsMode::StartTls };
            config.auth = Auth::Simple {
                name: username,
                password,
            };
        } else {
            config.tls = if self.ldaps { TlsMode::Ldaps } else { TlsMode::None };
            config.auth = Auth::Sasl(Credentials {
                // Without a KDC, Negotiate would look for one for the realm before falling back to NTLM.
                package: if self.krb_kdc.is_some() {
                    SspiPackage::Negotiate
                } else {
                    SspiPackage::Ntlm
                },
                backend: SspiBackend::Portable,
                kdc_url: self.krb_kdc.clone(),
                ..Credentials::new(username, password)
            });
        }

        config
    }

    fn authenticate(&self, request: &BindRequest) -> Result<(), LdapResult> {
        let Authentication::Simple(password) = &request.authentication else {
            return Err(LdapResult::new(
                ResultCode::AUTH_METHOD_NOT_SUPPORTED,
                "only simple binds are accepted",
            ));
        };

        // A password that is not UTF-8 is not the proxy password, but is still compared so that
        // the refusal takes the same time.
        let password = String::from_utf8_lossy(password);
        if self.credentials.is_proxy_credential(&request.name, &password) {
            Ok(())
        } else {
            debug!("Refused an LDAP bind with a credential other than the proxy credential");
            Err(LdapResult::new(ResultCode::INVALID_CREDENTIALS, "invalid credentials"))
        }
    }
}

/// Runs the LDAP session between `client` and the target reached through `target`.
pub(super) async fn relay<C, T>(
    client: C,
    target: T,
    target_addr: &TargetAddr,
    injection: LdapInjection,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = ProxyConfig::new(injection.upstream_config(target_addr));
    let authenticator = |request: &BindRequest| injection.authenticate(request);
    let forward_all = |_: ironldap_tokio::connector::Direction, _: &ironldap_tokio::pdu::LdapMessage| Verdict::Forward;

    terminate_streams(client, target, &config, authenticator, forward_all)
        .await
        .context("LDAP relay")
}
