//! WS-Management (WinRM) credential injection: the Gateway is the WinRM server the client
//! authenticates to with the provisioned proxy credential (NTLM or Kerberos), and authenticates to the target
//! with the provisioned target credential on connections it opens itself.
//!
//! See `docs/CONTRACT.clean-path.md` (`winrm-injection`).

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Context as _;
use ironwmi_proxy::{AllowAll, ProxyHandler, UpstreamStream};
use ironwmi_server::{CredSspService, KerberosService, ServerConfig};
use ironwmi_tokio::{AuthPackage, Credentials, WinRmConnector};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, OnceCell};
use uuid::Uuid;

use super::credentials::MappedCredentials;
use super::session_end::unless_login_is_late;
use super::session_kdc::SessionKdc;
use super::sspi_acceptor::InProcessKdc;
use crate::credential_injection::{SyntheticKdcRegistry, host_service_names};
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::tls::thumbprint::{self, Sha256Thumbprint};
use crate::token::{ApplicationProtocol, Protocol};

/// The NetBIOS computer name the Gateway gives in its NTLM challenges.
const COMPUTER_NAME: &str = "GATEWAY";

/// The service principals WinRM clients ask a ticket for: `WSMAN/<host>` from Windows clients in
/// CredSSP, `HTTP/<host>` otherwise. The acceptor answers user-to-user requests for each of them.
///
/// UNTESTED: Windows CredSSP clients, which ask for `WSMAN/<host>`; the tests use sspi-rs clients,
/// which ask for `HTTP/<host>`.
fn winrm_service_names(host: &str) -> Vec<Vec<String>> {
    let mut names = host_service_names("WSMAN", host);
    names.extend(host_service_names("HTTP", host));
    names
}

/// A connection to the target.
pub(crate) trait TargetIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> TargetIo for T {}

/// Whether the Gateway injects credentials into WinRM for this application protocol.
pub(crate) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(
        application_protocol,
        ApplicationProtocol::Known(Protocol::WinrmHttp | Protocol::WinrmHttps)
    )
}

/// The decrypted credentials and target settings of one WinRM session.
pub(crate) struct WinRmInjection {
    credentials: MappedCredentials,
    krb_kdc: Option<String>,
    https: bool,
    /// The only certificate accepted from the target over HTTPS, when pinned.
    certificate_sha256: Option<[u8; 32]>,
    /// The session's KDC, which gives the client tickets for the Gateway as `HTTP/<host>`.
    kdc: Option<SessionKdc>,
}

impl WinRmInjection {
    /// The injection of the session `jti` to `target`, the token's destination, whose host the
    /// client names in the service principal it asks a ticket for.
    pub(crate) fn from_entry(
        entry: &ProvisioningEntry,
        application_protocol: &ApplicationProtocol,
        registry: &SyntheticKdcRegistry,
        jti: Uuid,
        target: &TargetAddr,
    ) -> anyhow::Result<Self> {
        let credentials = MappedCredentials::from_entry(entry)?;
        let kdc = SessionKdc::checkout(
            entry,
            registry,
            jti,
            &credentials,
            target.host(),
            winrm_service_names(target.host()),
        )?;
        Ok(Self {
            credentials,
            kdc,
            krb_kdc: entry
                .connection_options
                .as_ref()
                .and_then(|options| options.krb_kdc())
                .map(|url| url.as_str().to_owned()),
            https: matches!(application_protocol, ApplicationProtocol::Known(Protocol::WinrmHttps)),
            certificate_sha256: entry
                .connection_options
                .as_ref()
                .and_then(|options| options.tls_certificate_sha256())
                .copied(),
        })
    }

    /// The authentication to the target: Negotiate with a KDC, NTLM without.
    fn target_credentials(&self) -> Credentials {
        let mut credentials = Credentials::new(
            self.credentials.target_username.clone(),
            self.credentials.target_password.expose_secret().to_owned(),
        );
        // Without a KDC, Negotiate would look for one for the realm before falling back to NTLM.
        credentials.package = if self.krb_kdc.is_some() {
            AuthPackage::Negotiate
        } else {
            AuthPackage::Ntlm
        };
        credentials.kdc_url = self.krb_kdc.clone();
        credentials
    }

    /// The account clients authenticate to the Gateway with: the proxy credential, as `user` or
    /// `DOMAIN\user`, with NTLM, or with Kerberos tickets from the session's KDC.
    async fn server_config(&self) -> anyhow::Result<ServerConfig> {
        let (username, password) = self.credentials.proxy_credential();
        let (domain, username) = username.split_once('\\').unwrap_or(("", username));
        let mut config = ServerConfig::with_user(username, password);
        config.computer_name = COMPUTER_NAME.to_owned();
        // A client whose connection closes cannot open another with a single-use association token:
        // an idle session lasts as long as its WebSocket, as for the other protocols.
        config.idle_timeout = None;
        config.domain = domain.to_owned();
        if let Some(kdc) = &self.kdc {
            // The acceptor decrypts tickets with the service key alone: the client address only
            // matters to a KDC exchange, which the acceptor does not make.
            let kerberos = kdc
                .kdc()
                .server_kerberos_config(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))?;
            // User-to-user clients make the acceptor ask the session's KDC for a ticket of its own.
            let kdc_client = Arc::new(InProcessKdc(Some(kdc.kdc())));
            config = config.with_kerberos(KerberosService::from_config(kerberos).with_kdc_client(kdc_client));
        }
        config = config.with_credssp(credssp_service().await?);
        Ok(config)
    }

    /// Pins the target certificate to the token's thumbprint when the provisioned connection options
    /// pin none.
    pub(crate) fn pin_certificate_if_unpinned(&mut self, thumbprint: Option<&Sha256Thumbprint>) {
        if self.certificate_sha256.is_none() {
            self.certificate_sha256 = thumbprint.map(super::certificate_digest);
        }
    }

    /// Runs the TLS handshake with the target, as for `winrm-https`, even for `winrm-http`.
    pub(crate) fn connect_with_tls(&mut self) {
        self.https = true;
    }
}

/// Runs the WinRM session between `client` and the target. The first request goes over `target`,
/// and `reconnect` opens the connections that replace it when the target closes them, as WinRM
/// does with idle connections.
pub(crate) async fn relay<C, T, R, F, S>(
    client: C,
    target: T,
    reconnect: R,
    target_addr: &TargetAddr,
    injection: WinRmInjection,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    T: TargetIo,
    R: Fn() -> F + Send + Sync + 'static,
    F: Future<Output = io::Result<S>> + Send + 'static,
    S: TargetIo,
{
    let host = target_addr.host().to_owned();
    let https = injection.https;
    let certificate_sha256 = injection.certificate_sha256;
    let connector = WinRmConnector::http(target_addr.as_addr(), injection.target_credentials());
    let handler = ProxyHandler::new(injection.server_config().await?, connector, AllowAll);
    // The KDC stays published while the session lasts; the credentials are not needed any more.
    let WinRmInjection { kdc: _kdc, .. } = injection;

    let first: Arc<Mutex<Option<Box<dyn TargetIo>>>> = Arc::new(Mutex::new(Some(Box::new(target))));
    let reconnect = Arc::new(reconnect);
    // The Gateway needs a target once a client that logged in makes its first request.
    let logged_in = Arc::new(Notify::new());
    let is_logged_in = Arc::clone(&logged_in);
    let dial = move || {
        is_logged_in.notify_one();
        let first = first.lock().unwrap_or_else(PoisonError::into_inner).take();
        let reconnect = Arc::clone(&reconnect);
        let host = host.clone();
        async move {
            let stream: Box<dyn TargetIo> = match first {
                Some(stream) => stream,
                None => Box::new(reconnect().await?),
            };
            upstream_stream(stream, https, host, certificate_sha256).await
        }
    };

    let relay = async { handler.serve_dialing(client, None, dial).await.context("WinRM relay") };
    unless_login_is_late(relay, &logged_in).await
}

/// CredSSP with the client: its TLS runs with a self-signed certificate the Gateway generates once
/// per process, which the client binds to the CredSSP exchange (`pubKeyAuth`) rather than verify.
async fn credssp_service() -> anyhow::Result<CredSspService> {
    static CERTIFICATE: OnceCell<(Vec<u8>, Vec<u8>)> = OnceCell::const_new();

    let (certificate, key) = CERTIFICATE
        .get_or_try_init(|| async {
            tokio::task::spawn_blocking(|| {
                let (chain, key) = crate::config::generate_self_signed_certificate("Devolutions Gateway")?;
                let tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key) = key else {
                    anyhow::bail!("the generated key is not PKCS#8");
                };
                let certificate = chain.into_iter().next().context("no certificate")?;
                Ok((certificate.to_vec(), key.secret_pkcs8_der().to_vec()))
            })
            .await
            .context("CredSSP certificate task")?
        })
        .await?;
    CredSspService::new(vec![certificate.clone()], key.clone()).context("CredSSP service")
}

/// A connection to the target as the proxy uses it: over HTTPS the Gateway runs the TLS
/// handshake, accepting only the pinned certificate when there is one and any certificate otherwise, as
/// for RDP credential injection, and the authentication is bound to that certificate.
async fn upstream_stream(
    stream: Box<dyn TargetIo>,
    https: bool,
    host: String,
    certificate_sha256: Option<[u8; 32]>,
) -> io::Result<UpstreamStream> {
    if !https {
        return Ok(UpstreamStream::plain(stream));
    }

    let tls = tokio::time::timeout(
        crate::upstream::SECURE_TIMEOUT,
        crate::tls::dangerous_connect(host, stream),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "the TLS handshake with the target took too long",
        )
    })??;
    let certificate = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|certificate| certificate.to_vec());
    if let Some(expected) = certificate_sha256 {
        let actual = certificate
            .as_deref()
            .map(|certificate| super::certificate_digest(&thumbprint::compute_sha256_thumbprint(certificate)));
        if actual != Some(expected) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the target does not present the pinned certificate",
            ));
        }
    }
    Ok(UpstreamStream::tls(tls, certificate))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_target_that_does_not_answer_the_tls_handshake_is_given_up() {
        crate::tls::install_default_crypto_provider();
        let (stream, _silent) = tokio::io::duplex(64 * 1024);

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            upstream_stream(Box::new(stream), true, "localhost".to_owned(), None),
        )
        .await
        .expect("no hang");

        assert_eq!(result.err().map(|error| error.kind()), Some(io::ErrorKind::TimedOut));
    }

    #[tokio::test]
    async fn an_idle_client_keeps_its_connection() {
        let injection = WinRmInjection {
            credentials: MappedCredentials::for_test("proxy", "secret"),
            krb_kdc: None,
            https: false,
            certificate_sha256: None,
            kdc: None,
        };

        let config = injection.server_config().await.expect("server configuration");
        assert_eq!(config.idle_timeout, None);
    }

    // oracle: mutant without a limit on the login of the client
    #[tokio::test(start_paused = true)]
    async fn a_client_has_to_log_in_but_may_then_stay_idle() {
        // Another test may be generating the certificate, and the paused clock would not wait for it.
        credssp_service().await.expect("CredSSP service");

        for logs_in in [false, true] {
            let injection = WinRmInjection {
                credentials: MappedCredentials::for_test("proxy", "secret"),
                krb_kdc: None,
                https: false,
                certificate_sha256: None,
                kdc: None,
            };
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let (_target, gateway_target) = tokio::io::duplex(64 * 1024);
            let address = TargetAddr::parse("tcp://target.example:5985", None).expect("address");
            let reconnect = || async { Err::<tokio::io::DuplexStream, _>(io::ErrorKind::ConnectionRefused.into()) };
            let session =
                tokio::spawn(async move { relay(gateway, gateway_target, reconnect, &address, injection).await });

            let mut silent = None;
            if logs_in {
                let mut credentials = Credentials::new("proxy", "secret");
                credentials.package = AuthPackage::Ntlm;
                let mut winrm = WinRmConnector::http("target.example", credentials)
                    .connect_over(UpstreamStream::plain(client), "root/cimv2")
                    .await
                    .expect("connect");
                tokio::spawn(async move {
                    // The target does not answer.
                    let _ = winrm.query("SELECT * FROM Win32_Service").await;
                    std::future::pending::<()>().await;
                    drop(winrm);
                });
            } else {
                silent = Some(client);
            }

            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            assert!(!session.is_finished(), "the client still has time");
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            assert_eq!(session.is_finished(), !logs_in, "logs in: {logs_in}");
            drop(silent);
        }
    }

    // The client waits for its KDC on the thread of its task.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_kerberos_client_of_another_realm_is_not_the_proxy_account() {
        use super::super::session_kdc::testing::{NAMESAKE, PASSWORD, PROXY_PRINCIPAL, is_reached, serve, session_kdc};

        for (principal, is_accepted) in [(PROXY_PRINCIPAL, true), (NAMESAKE, false)] {
            let kdc = session_kdc("HTTP", "target.example");
            let mut credentials = Credentials::new(principal, PASSWORD);
            credentials.package = AuthPackage::Kerberos;
            credentials.kdc_url = Some(serve(kdc.kdc_of(principal)).await);
            let injection = WinRmInjection {
                credentials: MappedCredentials::for_test(PROXY_PRINCIPAL, PASSWORD),
                krb_kdc: None,
                https: false,
                certificate_sha256: None,
                kdc: Some(kdc),
            };
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let (target, gateway_target) = tokio::io::duplex(64 * 1024);
            let address = TargetAddr::parse("tcp://target.example:5985", None).expect("address");
            let reconnect = || async { Err::<tokio::io::DuplexStream, _>(io::ErrorKind::ConnectionRefused.into()) };
            tokio::spawn(async move { relay(gateway, gateway_target, reconnect, &address, injection).await });

            let login = tokio::spawn(async move {
                let connector = WinRmConnector::http("target.example", credentials);
                let mut session = connector
                    .connect_over(UpstreamStream::plain(client), "root/cimv2")
                    .await
                    .map_err(|error| error.to_string())?;
                let answer = session.query("SELECT Name FROM Win32_Process").await;
                answer.map(drop).map_err(|error| error.to_string())
            });

            let is_reached = is_reached(target).await;
            let error = login.await.expect("no panic").expect_err("no target to query");
            assert_eq!(is_reached, is_accepted, "{principal}: {error}");
            assert_eq!(error.contains("401"), !is_accepted, "{principal}: {error}");
        }
    }
}
