//! MS-TDS credential injection: the Gateway is the SQL Server the client logs in to with the
//! provisioned proxy credential, and logs in to the target with the provisioned target credential.
//!
//! See `docs/CONTRACT.clean-path.md` (`tds-injection`).

use std::sync::Arc;

use anyhow::Context as _;
use ironsql_proxy::connector::{Config, Credentials, EncryptionMode, SspiBackend, SspiCredentials, SspiPackage};
use ironsql_proxy::pdu::token::ServerMessage;
use ironsql_proxy::{
    Authenticator, ForwardAll, LoginCredentials, LoginDecision, LoginRequest, ServerEncryption, TerminateConfig,
    terminate_streams,
};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncWrite};
use uuid::Uuid;

use super::credentials::MappedCredentials;
use super::sspi_acceptor::{ProxyCredentialAcceptor, Step};
use crate::credential_injection::{CredentialInjectionKdc, SyntheticKdcRegistration, SyntheticKdcRegistry};
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::token::{ApplicationProtocol, Protocol};

/// SQL Server's "login failed" error ([MS-TDS] 2.2.7.10, error 18456, class 14).
const LOGIN_FAILED: i32 = 18456;
const LOGIN_FAILED_CLASS: u8 = 14;

/// Whether the Gateway injects credentials into MS-TDS for this application protocol.
pub(crate) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(application_protocol, ApplicationProtocol::Known(Protocol::Tds))
}

/// The decrypted credentials and target settings of one MS-TDS session.
pub(crate) struct TdsInjection {
    credentials: MappedCredentials,
    krb_kdc: Option<String>,
    certificate_sha256: Option<[u8; 32]>,
    /// The session's synthetic KDC, published while the connection lasts, which gives the client
    /// tickets for the Gateway as `MSSQLSvc/<host>:<port>`.
    kdc: Option<(Arc<CredentialInjectionKdc>, SyntheticKdcRegistration)>,
}

impl TdsInjection {
    /// The injection of the session `jti` to `target` (the token's destination, whose host and port
    /// the client puts in the service principal name it asks a ticket for).
    pub(crate) fn from_entry(
        entry: &ProvisioningEntry,
        registry: &SyntheticKdcRegistry,
        jti: Uuid,
        target: &TargetAddr,
    ) -> anyhow::Result<Self> {
        let credentials = MappedCredentials::from_entry(entry)?;
        let kdc = match entry.kdc_expires_at {
            Some(expires_at) => {
                let mapping = entry
                    .mapping
                    .as_ref()
                    .context("provisioned entry has no credential mapping")?;
                let (proxy_username, _) = credentials.proxy_credential();
                Some(registry.checkout_service_kdc(jti, entry.generation, expires_at, || {
                    CredentialInjectionKdc::for_services(
                        jti,
                        target.host().to_owned(),
                        sql_service_names(target),
                        proxy_username,
                        &mapping.proxy,
                    )
                })?)
            }
            None => None,
        };
        Ok(Self {
            credentials,
            kdc,
            krb_kdc: entry
                .connection_options
                .as_ref()
                .and_then(|options| options.krb_kdc())
                .map(|url| url.as_str().to_owned()),
            certificate_sha256: entry
                .connection_options
                .as_ref()
                .and_then(|options| options.tls_certificate_sha256())
                .copied(),
        })
    }

    fn kdc(&self) -> Option<Arc<CredentialInjectionKdc>> {
        self.kdc.as_ref().map(|(kdc, _)| Arc::clone(kdc))
    }

    /// Pins the target certificate to the token's thumbprint when the provisioned connection options
    /// pin none.
    pub(crate) fn pin_certificate_if_unpinned(
        &mut self,
        thumbprint: Option<&crate::tls::thumbprint::Sha256Thumbprint>,
    ) {
        if self.certificate_sha256.is_none() {
            self.certificate_sha256 = thumbprint.and_then(|thumbprint| {
                let mut sha256 = [0; 32];
                hex::decode_to_slice(thumbprint.as_str(), &mut sha256).ok()?;
                Some(sha256)
            });
        }
    }

    /// The login to the target: Windows authentication for a domain account, SQL Server
    /// authentication otherwise.
    fn target_credentials(&self) -> Credentials {
        let username = self.credentials.target_username.clone();
        let password = self.credentials.target_password.expose_secret().to_owned();

        if username.contains('\\') || username.contains('@') {
            Credentials::Sspi(SspiCredentials {
                // Without a KDC, Negotiate would look for one for the realm before falling back to NTLM.
                package: if self.krb_kdc.is_some() {
                    SspiPackage::Negotiate
                } else {
                    SspiPackage::Ntlm
                },
                backend: SspiBackend::Portable,
                username,
                password,
                kdc_url: self.krb_kdc.clone(),
                ..SspiCredentials::default()
            })
        } else {
            Credentials::SqlServer { username, password }
        }
    }
}

/// The service principal names a client asks a ticket for to log in to SQL Server at `target`:
/// `MSSQLSvc/<host>:<port>` ([MS-TDS] clients use the port of a TCP connection), and `MSSQLSvc/<host>`
/// for clients that leave the default port out, with the host as given and in lower case.
fn sql_service_names(target: &TargetAddr) -> Vec<Vec<String>> {
    let mut hosts = vec![target.host().to_owned()];
    let lower = target.host().to_ascii_lowercase();
    if lower != hosts[0] {
        hosts.push(lower);
    }
    let mut names = Vec::new();
    for host in &hosts {
        names.push(vec!["MSSQLSvc".to_owned(), format!("{host}:{}", target.port())]);
    }
    for host in hosts {
        names.push(vec!["MSSQLSvc".to_owned(), host]);
    }
    names
}

/// Runs the MS-TDS session between `client` and the target reached through `target`.
///
/// With `strict`, the client's transport is already TLS (`/jet/fwd/tls`, where browser clients
/// connect with TDS 8.0 and send PRELOGIN directly), and the login to the target is TDS 8.0 too
/// (TLS before PRELOGIN); otherwise the client's login is unencrypted inside the WebSocket and TLS
/// to the target is negotiated in PRELOGIN.
pub(crate) async fn relay<C, T>(
    client: C,
    target: T,
    target_addr: &TargetAddr,
    injection: TdsInjection,
    strict: bool,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut upstream = Config::new();
    upstream.host = target_addr.host().to_owned();
    upstream.port = Some(target_addr.port());
    upstream.credentials = injection.target_credentials();
    upstream.encryption = if strict {
        EncryptionMode::Strict
    } else {
        EncryptionMode::On
    };
    // With a pinned thumbprint only that certificate is accepted; without one, as for RDP
    // credential injection, the target certificate is not verified.
    upstream.server_certificate_sha256 = injection.certificate_sha256;
    upstream.trust_server_certificate = injection.certificate_sha256.is_none();

    let mut config = TerminateConfig::new(upstream);
    // The WebSocket to the Gateway carries the client's login: TDS encryption on top of it would
    // need a certificate the client trusts, for no added protection.
    config.acceptor.encryption = ServerEncryption::NotSupported;
    config.client_transport_is_tls = strict;

    let authenticator = ProxyCredentialAuthenticator::new(
        &injection.credentials,
        injection.kdc(),
        config.acceptor.server_name.clone(),
    )?;

    terminate_streams(client, target, &config, authenticator, ForwardAll)
        .await
        .map(drop)
        .context("TDS relay")
}

/// Checks that the client logs in with the proxy credential: SQL Server authentication with the
/// proxy username and password, or Windows authentication (NTLM, or SPNEGO selecting NTLM) for the
/// proxy account, with the Gateway as the acceptor.
struct ProxyCredentialAuthenticator<'a> {
    credentials: &'a MappedCredentials,
    windows: ProxyCredentialAcceptor,
    server_name: String,
}

impl<'a> ProxyCredentialAuthenticator<'a> {
    fn new(
        credentials: &'a MappedCredentials,
        kdc: Option<Arc<CredentialInjectionKdc>>,
        server_name: String,
    ) -> anyhow::Result<Self> {
        let (username, password) = credentials.proxy_credential();
        Ok(Self {
            credentials,
            windows: ProxyCredentialAcceptor::new(username, password, kdc)?,
            server_name,
        })
    }

    fn login_failed(&self) -> LoginDecision {
        LoginDecision::Reject(ServerMessage {
            number: LOGIN_FAILED,
            state: 1,
            class: LOGIN_FAILED_CLASS,
            message: "Login failed.".to_owned(),
            server: self.server_name.clone(),
            procedure: String::new(),
            line: 1,
        })
    }
}

impl Authenticator for ProxyCredentialAuthenticator<'_> {
    fn authenticate(&mut self, request: &LoginRequest) -> LoginDecision {
        match &request.credentials {
            LoginCredentials::SqlServer { username, password }
                if self.credentials.is_proxy_credential(username, password) =>
            {
                LoginDecision::Accept
            }
            LoginCredentials::Sspi(token) => match self.windows.step(token) {
                Ok(Step::Continue(token)) => LoginDecision::SspiContinue(token),
                Ok(Step::Done) => LoginDecision::Accept,
                Err(error) => {
                    debug!(error = format!("{error:#}"), "Refused a TDS Windows login");
                    self.login_failed()
                }
            },
            credentials => {
                debug!(?credentials, "Refused a TDS login other than the proxy credential");
                self.login_failed()
            }
        }
    }
}
