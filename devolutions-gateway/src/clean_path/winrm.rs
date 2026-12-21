//! WS-Management (WinRM) credential injection: the Gateway is the WinRM server the client
//! authenticates to with the provisioned proxy credential (NTLM), and authenticates to the target
//! with the provisioned target credential on connections it opens itself.
//!
//! See `docs/CONTRACT.clean-path.md` (`winrm-injection`).

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Context as _;
use ironwmi_proxy::{AllowAll, ProxyHandler, UpstreamStream};
use ironwmi_server::{ServerConfig, User};
use ironwmi_tokio::{AuthPackage, Credentials, WinRmConnector};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncWrite};

use super::credentials::MappedCredentials;
use super::flush::FlushOnWrite;
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::token::{ApplicationProtocol, Protocol};

/// The NetBIOS computer name the Gateway gives in its NTLM challenges.
const COMPUTER_NAME: &str = "GATEWAY";

/// A connection to the target.
pub(super) trait TargetIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> TargetIo for T {}

/// Whether the Gateway injects credentials into WinRM for this application protocol.
pub(super) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(
        application_protocol,
        ApplicationProtocol::Known(Protocol::WinrmHttp | Protocol::WinrmHttps)
    )
}

/// The decrypted credentials and target settings of one WinRM session.
pub(super) struct WinRmInjection {
    credentials: MappedCredentials,
    krb_kdc: Option<String>,
    https: bool,
}

impl WinRmInjection {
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
    /// `DOMAIN\user`.
    fn server_config(&self) -> ServerConfig {
        let (username, password) = self.credentials.proxy_credential();
        let (domain, username) = username.split_once('\\').unwrap_or(("", username));
        ServerConfig {
            computer_name: COMPUTER_NAME.to_owned(),
            domain: domain.to_owned(),
            users: vec![User {
                username: username.to_owned(),
                password: password.to_owned(),
            }],
            idle_timeout: None,
            requests_per_connection: None,
            kerberos: None,
        }
    }
}

/// Runs the WinRM session between `client` and the target. The first request goes over `target`,
/// and `reconnect` opens the connections that replace it when the target closes them, as WinRM
/// does with idle connections.
pub(super) async fn relay<C, T, R, F, S>(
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
    let handler = ProxyHandler::new(injection.server_config(), connector, AllowAll);
    drop(injection);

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

    // The proxy writes its responses without flushing, which a buffered transport such as the
    // WebSocket holds back.
    handler
        .serve_dialing(FlushOnWrite::new(client), None, dial)
        .await
        .context("WinRM relay")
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
