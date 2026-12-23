//! SMB2/3 credential injection: the Gateway is the file server the client authenticates to with
//! the provisioned proxy credential (NTLM or Kerberos), and authenticates to the target with the provisioned
//! target credential; each request of the client is made again on the Gateway's own session. A named
//! pipe in which the client authenticates RPC too is injected inside as well (`smb_rpc_pipes`).
//!
//! See `docs/CONTRACT.clean-path.md` (`smb-injection`).

use std::sync::Arc;

use anyhow::Context as _;
use ironsmb_proxy::{
    AllowAll, AuthStep, Authenticator, AuthenticatorFactory, Event, FrameReader, InboundConfig, Terminator,
    reoriginate_with_pipes,
};
use ironsmb_tokio::connector::{SspiBackend, SspiPackage};
use ironsmb_tokio::{Client, ClientConfig, Credentials};
use secrecy::ExposeSecret as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use uuid::Uuid;

use super::credentials::MappedCredentials;
use super::msrpc::{self, RpcAuthentication};
use super::session_end::end_with_client;
use super::session_kdc::SessionKdc;
use super::smb_rpc_pipes::RpcPipes;
use super::sspi_acceptor::{ProxyCredentialAcceptor, Step};
use crate::credential_injection::{SyntheticKdcRegistry, host_service_names};
use crate::provisioning::ProvisioningEntry;
use crate::target_addr::TargetAddr;
use crate::token::{ApplicationProtocol, Protocol};

/// The service class of the principal SMB clients ask a ticket for.
const SERVICE: &str = "cifs";

/// Whether the Gateway injects credentials into SMB for this application protocol.
pub(crate) fn injects(application_protocol: &ApplicationProtocol) -> bool {
    matches!(application_protocol, ApplicationProtocol::Known(Protocol::Smb))
}

/// The decrypted credentials and target settings of one SMB session.
pub(crate) struct SmbInjection {
    credentials: MappedCredentials,
    krb_kdc: Option<String>,
    /// The session's KDC, which gives the client tickets for the Gateway as `cifs/<host>`, and as
    /// `host/<host>` for RPC inside a named pipe.
    kdc: Option<SessionKdc>,
    target_host: String,
}

impl SmbInjection {
    /// The injection of the session `jti` to `target`, the token's destination, whose host the
    /// client names in the service principal it asks a ticket for.
    pub(crate) fn from_entry(
        entry: &ProvisioningEntry,
        registry: &SyntheticKdcRegistry,
        jti: Uuid,
        target: &TargetAddr,
    ) -> anyhow::Result<Self> {
        let credentials = MappedCredentials::from_entry(entry)?;
        let mut services = host_service_names(SERVICE, target.host());
        services.push(vec![msrpc::SERVICE.to_owned(), target.host().to_owned()]);
        let kdc = SessionKdc::checkout(entry, registry, jti, &credentials, target.host(), services)?;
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

    /// The authentication to the target: Negotiate with a KDC, NTLM without.
    fn target_credentials(&self) -> Credentials {
        let password = self.credentials.target_password.expose_secret().to_owned();
        Credentials {
            // Without a KDC, Negotiate would look for one for the realm before falling back to NTLM.
            package: if self.krb_kdc.is_some() {
                SspiPackage::Negotiate
            } else {
                SspiPackage::Ntlm
            },
            backend: SspiBackend::Portable,
            kdc_url: self.krb_kdc.clone(),
            ..Credentials::new(self.credentials.target_username.clone(), password)
        }
    }

    /// Authenticates each session a client sets up against the proxy credential: NTLM, or
    /// Kerberos with tickets from the session's KDC, in SPNEGO.
    fn clients(&self) -> AuthenticatorFactory {
        let (username, password) = self.credentials.proxy_credential();
        let (username, password) = (username.to_owned(), password.to_owned());
        let kdc = self.kdc.as_ref().map(SessionKdc::kdc);
        Arc::new(move || {
            let acceptor =
                ProxyCredentialAcceptor::new(&username, &password, kdc.clone()).map_err(|e| format!("{e:#}"))?;
            Ok(Box::new(ProxyCredentialSessions(acceptor)) as Box<dyn Authenticator>)
        })
    }
}

/// One session setup of a client, authenticated as the proxy account.
struct ProxyCredentialSessions(ProxyCredentialAcceptor);

impl Authenticator for ProxyCredentialSessions {
    fn step(&mut self, token: &[u8]) -> Result<AuthStep, String> {
        match self.0.step(token).map_err(|e| format!("{e:#}"))? {
            Step::Continue(token) => Ok(AuthStep::Continue(token)),
            Step::Done { token, session_key } => Ok(AuthStep::Done {
                token,
                user: self.0.client_name(),
                session_key,
            }),
        }
    }
}

/// Runs the SMB session between `client` and the target reached through `target`.
///
/// It logs in to the target before it reads from the client, whose end it watches meanwhile.
pub(crate) async fn relay<C, T>(
    client: C,
    target: T,
    target_addr: &TargetAddr,
    injection: SmbInjection,
) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    end_with_client(client, target, |client, target| {
        serve(client, target, target_addr, injection)
    })
    .await
}

async fn serve<C, T>(client: C, target: T, target_addr: &TargetAddr, injection: SmbInjection) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let outbound = Client::connect_stream(target, target_addr.host(), ClientConfig::default())
        .await
        .context("SMB negotiation with the target")?;
    let session = match outbound.authenticate(&injection.target_credentials()).await {
        Ok(session) => session,
        Err(error) => {
            // A refusal, or credentials that make no login; not a connection that failed.
            if matches!(error, ironsmb_tokio::Error::Connector(_)) {
                drop(outbound);
                refuse_logins(client).await;
            }
            return Err(error).context("SMB authentication to the target");
        }
    };

    let inbound = InboundConfig::new(injection.clients());
    let pipes = RpcPipes::new(
        RpcAuthentication::new(
            &injection.credentials,
            injection.krb_kdc.as_deref(),
            injection.kdc.as_ref(),
            &injection.target_host,
        ),
        target_addr.host(),
    );
    // The KDC stays published while the session lasts; the credentials are not needed any more.
    let SmbInjection { kdc: _kdc, .. } = injection;

    reoriginate_with_pipes(client, session, Arc::new(inbound), AllowAll, Arc::new(pipes))
        .await
        .map(drop)
        .context("SMB relay")
}

/// Answers each login of the client with a logon failure, until it leaves or could have logged in no more.
///
/// The status alone reaches the client: what the target said may name the target credential.
async fn refuse_logins(mut client: impl AsyncRead + AsyncWrite + Unpin) {
    let config = InboundConfig::new(Arc::new(|| Ok(Box::new(RefusedLogin) as Box<dyn Authenticator>)));
    let login_timeout = config.login_timeout;
    let mut terminator = Terminator::new(Arc::new(config));
    let mut frames = FrameReader::new();
    let mut buf = vec![0; 16 * 1024];

    let refuse = async {
        loop {
            match client.read(&mut buf).await? {
                0 => return anyhow::Ok(()),
                n => frames.push(&buf[..n]),
            }
            while let Some(frame) = frames.next_frame()? {
                for event in terminator.receive(&frame) {
                    match event {
                        Event::Send(answer) | Event::Logoff { answer, .. } => {
                            client.write_all(&ironsmb_tokio::pdu::transport_frame(&answer)?).await?;
                        }
                        // UNTESTED: only a client that does not follow the protocol gets there.
                        Event::Close(_) => return Ok(()),
                        // Nobody is logged in.
                        Event::Calls(_) | Event::Cancel { .. } => {}
                    }
                }
            }
            client.flush().await?;
        }
    };
    if let Ok(Err(error)) = tokio::time::timeout(login_timeout, refuse).await {
        debug!(error = format!("{error:#}"), "The client left during its login");
    }
}

/// A login that fails: the target refused the one it is for.
struct RefusedLogin;

impl Authenticator for RefusedLogin {
    fn step(&mut self, _token: &[u8]) -> Result<AuthStep, String> {
        Err("the target refused the login".to_owned())
    }
}
