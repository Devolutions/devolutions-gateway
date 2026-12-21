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
use ironwmi_server::{KerberosService, ServerConfig};
use ironwmi_tokio::{AuthPackage, Credentials, WinRmConnector};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncWrite};

use uuid::Uuid;

use super::credentials::MappedCredentials;
use super::session_kdc::{SessionKdc, host_service_names};
use crate::credential_injection::SyntheticKdcRegistry;
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::token::{ApplicationProtocol, Protocol};

/// The NetBIOS computer name the Gateway gives in its NTLM challenges.
const COMPUTER_NAME: &str = "GATEWAY";

/// The service class of the principal WinRM clients ask a ticket for.
const SERVICE: &str = "HTTP";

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
            host_service_names(SERVICE, target.host()),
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
    fn server_config(&self) -> anyhow::Result<ServerConfig> {
        let (username, password) = self.credentials.proxy_credential();
        let (domain, username) = username.split_once('\\').unwrap_or(("", username));
        let mut config = ServerConfig::with_user(username, password);
        config.computer_name = COMPUTER_NAME.to_owned();
        config.domain = domain.to_owned();
        if let Some(kdc) = &self.kdc {
            // The acceptor decrypts tickets with the service key alone: the client address only
            // matters to a KDC exchange, which the acceptor does not make.
            let kerberos = kdc
                .kdc()
                .server_kerberos_config(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))?;
            config = config.with_kerberos(KerberosService::from_config(kerberos));
        }
        Ok(config)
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
    let connector = WinRmConnector::http(&host, injection.target_credentials());
    let handler = ProxyHandler::new(injection.server_config()?, connector, AllowAll);
    // The KDC stays published while the session lasts; the credentials are not needed any more.
    let WinRmInjection { kdc: _kdc, .. } = injection;

    let first: Arc<Mutex<Option<Box<dyn TargetIo>>>> = Arc::new(Mutex::new(Some(Box::new(target))));
    let reconnect = Arc::new(reconnect);
    let dial = move || {
        let first = first.lock().unwrap_or_else(PoisonError::into_inner).take();
        let reconnect = Arc::clone(&reconnect);
        let host = host.clone();
        async move {
            let stream: Box<dyn TargetIo> = match first {
                Some(stream) => stream,
                None => Box::new(reconnect().await?),
            };
            upstream_stream(stream, https, host).await
        }
    };

    handler.serve_dialing(client, None, dial).await.context("WinRM relay")
}

/// A connection to the target as the proxy uses it: over HTTPS the Gateway runs the TLS
/// handshake, without verifying the target certificate as for RDP credential injection, and the
/// authentication is bound to that certificate.
async fn upstream_stream(stream: Box<dyn TargetIo>, https: bool, host: String) -> io::Result<UpstreamStream> {
    if !https {
        return Ok(UpstreamStream::plain(stream));
    }

    let tls = crate::tls::dangerous_connect(host, stream).await?;
    let certificate = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|certificate| certificate.to_vec());
    Ok(UpstreamStream::tls(tls, certificate))
}
