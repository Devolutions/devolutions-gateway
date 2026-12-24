//! MS-RPC credential injection: the Gateway is the RPC server the client binds to and
//! authenticates to with the provisioned proxy credential; at the client's first call, it binds to
//! the target with the provisioned target credential and makes each call again there.
//!
//! See `docs/CONTRACT.clean-path.md` (`msrpc-injection`).

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use ironmsrpc_proxy::{AllowAll, reoriginate_to};
use ironmsrpc_server::{
    Authenticator, ConnectionConfig, KerberosService, ServerResult, ServerSecurityProvider, SspiAuthenticator, User,
};
use ironmsrpc_tokio::connector::{
    AuthPackage, BindConfig, Binder, Credentials, ProtectedPdu, SecurityToken, SspiBackend,
};
use ironmsrpc_tokio::pdu::{AuthLevel, AuthType, SyntaxId};
use ironmsrpc_tokio::{RpcClient, StreamTransport, Transport};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;

use uuid::Uuid;

use super::credentials::MappedCredentials;
use super::session_end::unless_login_is_late;
use super::session_kdc::SessionKdc;
use crate::credential_injection::SyntheticKdcRegistry;
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::token::{ApplicationProtocol, Protocol};

/// The NetBIOS computer name the Gateway gives in its NTLM challenges.
const COMPUTER_NAME: &str = "GATEWAY";

/// The service class of the principal MS-RPC clients ask a ticket for.
pub(super) const SERVICE: &str = "host";

/// How long the bind to the target may take, with what its KDC needs to answer.
const BIND_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether the Gateway injects credentials into MS-RPC for this application protocol.
pub(crate) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(application_protocol, ApplicationProtocol::Known(Protocol::Msrpc))
}

/// The decrypted credentials and target settings of one MS-RPC session.
pub(crate) struct MsrpcInjection {
    credentials: MappedCredentials,
    krb_kdc: Option<String>,
    /// The session's KDC, which gives the client tickets for the Gateway as `host/<host>`.
    kdc: Option<SessionKdc>,
    target_host: String,
}

impl MsrpcInjection {
    /// The injection of the session `jti` to `target`, the token's destination, whose host the
    /// client names in the service principal it asks a ticket for.
    pub(crate) fn from_entry(
        entry: &ProvisioningEntry,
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
            vec![vec![SERVICE.to_owned(), target.host().to_owned()]],
        )?;
        Ok(Self {
            credentials,
            kdc,
            target_host: target.host().to_owned(),
            krb_kdc: entry
                .connection_options
                .as_ref()
                .and_then(|options| options.krb_kdc())
                .map(|url| url.as_str().to_owned()),
        })
    }
}

/// The two authentications of a re-originated RPC association: the client's to the Gateway, and the Gateway's
/// to the target.
pub(super) struct RpcAuthentication {
    clients: Arc<SspiAuthenticator>,
    target_credentials: Credentials,
}

impl RpcAuthentication {
    /// `target_host` is the host the client names in the service principal it asks `kdc` a ticket for.
    pub(super) fn new(
        credentials: &MappedCredentials,
        krb_kdc: Option<&str>,
        kdc: Option<&SessionKdc>,
        target_host: &str,
    ) -> Self {
        let mut clients = SspiAuthenticator::new(COMPUTER_NAME, vec![proxy_user(credentials)]);
        if let Some(kdc) = kdc {
            let spn = format!("{SERVICE}/{target_host}");
            clients =
                clients.with_kerberos(KerberosService::with_key(&spn, kdc.acceptor_key()).with_realm(kdc.realm()));
        }
        Self {
            clients: Arc::new(clients),
            target_credentials: target_credentials(credentials, krb_kdc),
        }
    }

    /// The client's side of an association.
    ///
    /// A client must authenticate before its calls reach the target, since the Gateway binds to the
    /// target with the target credential at the first call; the WebSocket already protects the calls.
    pub(super) fn inbound(&self) -> ConnectionConfig {
        ConnectionConfig::new(Vec::new())
            .with_authenticator(Arc::<SspiAuthenticator>::clone(&self.clients))
            .with_min_auth_level(AuthLevel::CONNECT)
    }

    /// The Gateway's association with the target at `host`, for `interfaces`.
    ///
    /// The client's first call waits for it, and nothing else ends that wait when the target says nothing.
    pub(super) async fn bind<T: Transport>(
        &self,
        target: T,
        interfaces: &[SyntaxId],
        host: &str,
    ) -> ironmsrpc_tokio::Result<RpcClient<T>> {
        let binder = self.binder(interfaces, host)?;
        tokio::time::timeout(BIND_TIMEOUT, RpcClient::bind(target, binder))
            .await
            .unwrap_or_else(|_| {
                Err(ironmsrpc_tokio::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the target did not answer the bind in time",
                )))
            })
    }

    fn binder(&self, interfaces: &[SyntaxId], host: &str) -> ironmsrpc_tokio::Result<Binder> {
        let config = BindConfig::new(interfaces.to_vec())
            .with_ndr64(false)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        ironmsrpc_tokio::sspi_binder(config, &self.target_credentials, &format!("{SERVICE}/{host}"))
    }
}

/// The authentication to the target: Negotiate with a KDC, NTLM without.
fn target_credentials(credentials: &MappedCredentials, krb_kdc: Option<&str>) -> Credentials {
    let mut target = Credentials::new(
        credentials.target_username.clone(),
        credentials.target_password.expose_secret().to_owned(),
    );
    // Without a KDC, Negotiate would look for one for the realm before falling back to NTLM.
    target.package = if krb_kdc.is_some() {
        AuthPackage::Negotiate
    } else {
        AuthPackage::Ntlm
    };
    target.kdc_url = krb_kdc.map(str::to_owned);
    // Never the library of Windows, which could log in as the account the Gateway runs as.
    target.with_backend(SspiBackend::Portable)
}

/// The account clients authenticate to the Gateway with: the proxy credential, as `user` or
/// `DOMAIN\user`.
fn proxy_user(credentials: &MappedCredentials) -> User {
    let (username, password) = credentials.proxy_credential();
    let (domain, username) = username.split_once('\\').unwrap_or(("", username));
    User::new(username, domain, password)
}

/// Runs the MS-RPC session between `client` and the target reached through `target`.
pub(crate) async fn relay<C, T>(
    client: C,
    target: T,
    target_addr: &TargetAddr,
    injection: MsrpcInjection,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let authentication = RpcAuthentication::new(
        &injection.credentials,
        injection.krb_kdc.as_deref(),
        injection.kdc.as_ref(),
        &injection.target_host,
    );
    // The KDC stays published while the session lasts; the credentials are not needed any more.
    let MsrpcInjection { kdc: _kdc, .. } = injection;
    // A client that logged in may wait as long as it wants before its first call.
    let logged_in = Arc::new(Notify::new());
    let inbound = authentication.inbound().with_authenticator(Arc::new(WatchedLogins {
        inner: Arc::<SspiAuthenticator>::clone(&authentication.clients),
        logged_in: Arc::clone(&logged_in),
    }));
    let host = target_addr.host().to_owned();
    let connect = |_, interfaces: Vec<SyntaxId>| async move {
        authentication
            .bind(StreamTransport::new(target), &interfaces, &host)
            .await
    };

    let relay = async {
        reoriginate_to(StreamTransport::new(client), connect, inbound, &mut AllowAll)
            .await
            .context("MS-RPC relay")
    };
    unless_login_is_late(relay, &logged_in).await
}

/// Tells when a client has logged in.
#[derive(Debug)]
struct WatchedLogins<A> {
    inner: Arc<A>,
    logged_in: Arc<Notify>,
}

impl<A: Authenticator> Authenticator for WatchedLogins<A> {
    fn acceptor(&self, auth_type: AuthType) -> Option<Box<dyn ServerSecurityProvider>> {
        Some(Box::new(WatchedLogin {
            inner: self.inner.acceptor(auth_type)?,
            logged_in: Arc::clone(&self.logged_in),
        }))
    }
}

#[derive(Debug)]
struct WatchedLogin {
    inner: Box<dyn ServerSecurityProvider>,
    logged_in: Arc<Notify>,
}

impl ServerSecurityProvider for WatchedLogin {
    fn auth_type(&self) -> AuthType {
        self.inner.auth_type()
    }

    fn accept(&mut self, client_token: &[u8]) -> ServerResult<SecurityToken> {
        let token = self.inner.accept(client_token)?;
        if token.complete {
            self.logged_in.notify_one();
        }
        Ok(token)
    }

    fn client_name(&self) -> Option<String> {
        self.inner.client_name()
    }

    fn token_size(&mut self, level: AuthLevel) -> ServerResult<usize> {
        self.inner.token_size(level)
    }

    fn protect(&mut self, pdu: ProtectedPdu<'_>) -> ServerResult<()> {
        self.inner.protect(pdu)
    }

    fn unprotect(&mut self, pdu: ProtectedPdu<'_>) -> ServerResult<()> {
        self.inner.unprotect(pdu)
    }

    fn set_channel_bindings(&mut self, sec_channel_bindings: Vec<u8>) -> bool {
        self.inner.set_channel_bindings(sec_channel_bindings)
    }

    fn channel_bound(&self) -> Option<bool> {
        self.inner.channel_bound()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // oracle: mutant without a limit on the login of the client
    #[tokio::test(start_paused = true)]
    async fn a_client_has_to_log_in_but_may_then_stay_idle() {
        for logs_in in [false, true] {
            let injection = MsrpcInjection {
                credentials: MappedCredentials::for_test("proxy", "secret"),
                krb_kdc: None,
                kdc: None,
                target_host: "target.example".to_owned(),
            };
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let (_target, gateway_target) = tokio::io::duplex(64 * 1024);
            let address = TargetAddr::parse("tcp://target.example:135", None).expect("address");
            let session = tokio::spawn(async move { relay(gateway, gateway_target, &address, injection).await });

            let (mut silent, mut idle) = (None, None);
            if logs_in {
                let mut credentials = Credentials::new("proxy", "secret");
                credentials.package = AuthPackage::Ntlm;
                let interface = SyntaxId::new(ironmsrpc_tokio::pdu::Uuid::new(1, 2, 3, [4; 8]), 1, 0);
                let config = BindConfig::new(vec![interface]).with_auth_level(AuthLevel::PKT_PRIVACY);
                let binder = ironmsrpc_tokio::sspi_binder(config, &credentials, "host/target.example").expect("binder");
                idle = Some(
                    RpcClient::bind(StreamTransport::new(client), binder)
                        .await
                        .expect("bind"),
                );
            } else {
                silent = Some(client);
            }

            tokio::time::sleep(Duration::from_secs(60)).await;
            assert!(!session.is_finished(), "the client still has time");
            tokio::time::sleep(Duration::from_secs(3600)).await;
            assert_eq!(session.is_finished(), !logs_in, "logs in: {logs_in}");
            drop((silent, idle));
        }
    }

    // The client may wait for its KDC on the thread of its task.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_kerberos_client_of_another_realm_is_not_the_proxy_account() {
        use super::super::session_kdc::testing::{
            NAMESAKE, PASSWORD, PROXY_NAME, PROXY_PRINCIPAL, is_reached, serve, session_kdc_of,
        };

        for (proxy_username, is_accepted) in [
            (PROXY_PRINCIPAL, true),
            (PROXY_PRINCIPAL, false),
            (PROXY_NAME, true),
            (PROXY_NAME, false),
        ] {
            let kdc = session_kdc_of(SERVICE, "target.example", proxy_username);
            let principal = if is_accepted {
                format!("{PROXY_NAME}@{}", kdc.realm())
            } else {
                NAMESAKE.to_owned()
            };
            let kdc_url = serve(kdc.kdc_of(&principal)).await;
            let injection = MsrpcInjection {
                credentials: MappedCredentials::for_test(proxy_username, PASSWORD),
                krb_kdc: None,
                kdc: Some(kdc),
                target_host: "target.example".to_owned(),
            };
            let (client, gateway) = tokio::io::duplex(64 * 1024);
            let (target, gateway_target) = tokio::io::duplex(64 * 1024);
            let address = TargetAddr::parse("tcp://target.example:135", None).expect("address");
            tokio::spawn(async move { relay(gateway, gateway_target, &address, injection).await });

            let mut credentials = Credentials::new(principal.as_str(), PASSWORD);
            credentials.package = AuthPackage::Kerberos;
            credentials.kdc_url = Some(kdc_url);
            let login = tokio::spawn(async move {
                let interface = SyntaxId::new(ironmsrpc_tokio::pdu::Uuid::new(1, 2, 3, [4; 8]), 1, 0);
                let config = BindConfig::new(vec![interface]).with_auth_level(AuthLevel::PKT_PRIVACY);
                let binder = ironmsrpc_tokio::sspi_binder(config, &credentials, "host/target.example")?;
                let client = RpcClient::bind(StreamTransport::new(client), binder).await?;
                anyhow::Ok(client.call(&interface, 0, None, b"").await?)
            });

            assert_eq!(
                is_reached(target).await,
                is_accepted,
                "{principal} for {proxy_username}"
            );
            login.await.expect("no panic").expect_err("no target to call");
        }
    }
}
