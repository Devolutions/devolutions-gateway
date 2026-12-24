//! Clean path handshake: a WebSocket client reaches a TCP target while the Gateway performs the
//! target's transport security and reports the target certificate chain.
//!
//! See `docs/CONTRACT.clean-path.md`.

pub mod pdu;

mod audit;
mod credentials;
mod ldap;
pub(crate) mod ldap_injection;
pub(crate) mod msrpc;
pub(crate) mod session_end;
mod session_kdc;
pub(crate) mod smb;
mod smb_rpc_pipes;
pub(crate) mod sql;
pub(crate) mod ssh;
mod sspi_acceptor;
mod tds;
pub(crate) mod winrm;

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::Context as _;
use futures::FutureExt as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls;

use self::pdu::{ErrorKind, Request, Response, Security};
use self::session_end::SessionEnd;
use crate::client_left::client_left;
use crate::config::Conf;
use crate::credential_injection::SyntheticKdcRegistry;
use crate::provisioning::{MappingStatus, ProvisioningStore};
use crate::proxy::Proxy;
use crate::recording::ActiveRecordings;
use crate::session::{ConnectionModeDetails, DisconnectInterest, SessionInfo, SessionMessageSender};
use crate::subscriber::SubscriberSender;
use crate::target_addr::TargetAddr;
use crate::tls::thumbprint::{self, Sha256Thumbprint};
use crate::token::{
    AccessTokenClaims, AssociationTokenClaims, ConnectionMode, CurrentJrl, RecordingPolicy, TokenCache,
};
use crate::upstream::{self, ConnectedUpstream, UpstreamLeg};

/// How long an unauthenticated client may take to send its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Shared Gateway state a clean path session needs.
pub struct CleanPathContext {
    pub conf: Arc<Conf>,
    pub token_cache: Arc<TokenCache>,
    pub jrl: Arc<CurrentJrl>,
    pub sessions: SessionMessageSender,
    pub subscriber_tx: SubscriberSender,
    pub active_recordings: Arc<ActiveRecordings>,
    pub provisioning: ProvisioningStore,
    pub synthetic_kdc_registry: SyntheticKdcRegistry,
    pub agent_tunnel_handle: Option<Arc<agent_tunnel::AgentTunnelHandle>>,
    pub traffic_audit_handle: crate::traffic_audit::TrafficAuditHandle,
}

/// A handshake failure, mapped to an error response by [`HandshakeError::response`].
#[derive(Debug, thiserror::Error)]
enum HandshakeError {
    #[error("malformed request")]
    BadRequest(#[source] anyhow::Error),
    #[error("missing or invalid token")]
    Unauthorized(#[source] anyhow::Error),
    #[error("token not allowed")]
    Forbidden(#[source] anyhow::Error),
    #[error("connection to the target failed")]
    Connect(#[source] anyhow::Error),
    #[error("target sent TLS alert {alert}")]
    TlsAlert {
        alert: u8,
        #[source]
        source: io::Error,
    },
    #[error("target refused the security mode")]
    Refused(#[source] anyhow::Error),
    #[error("internal error")]
    Internal(#[source] anyhow::Error),
}

impl HandshakeError {
    fn response(&self) -> Response {
        let (kind, code) = match self {
            Self::BadRequest(_) => (ErrorKind::Http, 400),
            Self::Unauthorized(_) => (ErrorKind::Http, 401),
            Self::Forbidden(_) => (ErrorKind::Http, 403),
            Self::Connect(error) => match error.chain().find_map(|e| e.downcast_ref::<io::Error>()) {
                Some(io_error) => (
                    ErrorKind::Wsa,
                    u32::from(crate::rd_clean_path::WsaError::from(io_error).as_u16()),
                ),
                None => (ErrorKind::Http, 502),
            },
            Self::TlsAlert { alert, .. } => (ErrorKind::TlsAlert, u32::from(*alert)),
            Self::Refused(_) => (ErrorKind::Http, 502),
            Self::Internal(_) => (ErrorKind::Http, 500),
        };

        Response::error(kind, code, Some(self.to_string()))
    }
}

/// Runs the clean path handshake on `client_stream`, then relays it to the target session.
#[instrument("cleanpath", skip_all, fields(session_id = tracing::field::Empty, target = tracing::field::Empty))]
pub async fn handle(
    ctx: CleanPathContext,
    mut client_stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    client_addr: SocketAddr,
) -> anyhow::Result<()> {
    let mut traffic = None;

    let prepared = match prepare(&ctx, &mut client_stream, client_addr, &mut traffic).await {
        Ok(prepared) => prepared,
        Err(error) => {
            if let Some(traffic) = traffic {
                traffic.finish(&ctx.traffic_audit_handle, audit::Outcome::from_handshake_error(&error));
            }
            return Err(refuse(&mut client_stream, error).await);
        }
    };

    let Prepared {
        claims,
        session,
        server_addr,
        selected_target,
        response,
        injection,
    } = prepared;

    let traffic = traffic.expect("INVARIANT: prepare records the traffic item once connected");
    let target_is_tls = session.is_tls();
    let session = traffic.count(session);

    if let Err(error) = pdu::write_pdu(&mut client_stream, &response).await {
        traffic.finish(&ctx.traffic_audit_handle, audit::Outcome::Abnormal);
        return Err(error.context("send clean path response"));
    }

    let info = SessionInfo::builder()
        .id(claims.jet_aid)
        .application_protocol(claims.jet_ap)
        .details(ConnectionModeDetails::Fwd {
            destination_host: selected_target.clone(),
        })
        .time_to_live(claims.jet_ttl)
        .recording_policy(claims.jet_rec)
        .filtering_policy(claims.jet_flt)
        .build();

    let disconnect_interest = DisconnectInterest::from_reconnection_policy(claims.jet_reuse);

    let result = match injection {
        Some(injection) => {
            let end = SessionEnd::new();
            let connections = end.guard();
            let client_stream = connections.guard(client_stream);
            let session = connections.guard(session);

            let relay = async {
                match injection {
                    Injection::Ssh { injection, host_key } => {
                        info!("Clean path SSH session with credential injection");
                        ssh::relay(client_stream, session, injection, *host_key).await
                    }
                    Injection::Ldap(injection) => {
                        info!("Clean path LDAP session with credential injection");
                        ldap_injection::relay(client_stream, session, &selected_target, injection).await
                    }
                    Injection::WinRm(injection) => {
                        info!("Clean path WinRM session with credential injection");
                        let counter = traffic.counter();
                        let targets = nonempty::NonEmpty::new(selected_target.clone());
                        let agent_id = claims.jet_agent_id;
                        let session_id = claims.jet_aid;
                        let agent_tunnel_handle = ctx.agent_tunnel_handle.clone();
                        let reconnect = move || {
                            let (counter, connections) = (counter.clone(), connections.clone());
                            let (targets, agent_tunnel_handle) = (targets.clone(), agent_tunnel_handle.clone());
                            async move {
                                let connected = upstream::connect_upstream(
                                    &targets,
                                    agent_id,
                                    session_id,
                                    agent_tunnel_handle.as_deref(),
                                )
                                .await
                                .map_err(io::Error::other)?;
                                Ok(connections.guard(counter.count(connected.leg)))
                            }
                        };
                        winrm::relay(client_stream, session, reconnect, &selected_target, injection).await
                    }
                    Injection::Msrpc(injection) => {
                        info!("Clean path MS-RPC session with credential injection");
                        msrpc::relay(client_stream, session, &selected_target, injection).await
                    }
                    Injection::Smb(injection) => {
                        info!("Clean path SMB session with credential injection");
                        smb::relay(client_stream, session, &selected_target, injection).await
                    }
                    Injection::Tds(injection) => {
                        info!("Clean path TDS session with credential injection");
                        sql::relay(client_stream, session, &selected_target, injection, false).await
                    }
                }
            };
            run_session(&ctx, info, disconnect_interest, relay, end).await
        }
        None => {
            info!("Clean path forwarding");
            Proxy::builder()
                .conf(Arc::clone(&ctx.conf))
                .session_info(info)
                .address_a(client_addr)
                .transport_a(client_stream)
                .address_b(server_addr)
                .transport_b(session)
                .sessions(ctx.sessions.clone())
                .subscriber_tx(ctx.subscriber_tx.clone())
                .disconnect_interest(disconnect_interest)
                .one_record_per_client_message(target_is_tls)
                .build()
                .select_dissector_and_forward()
                .await
                .context("clean path traffic proxying failed")
        }
    };

    let outcome = match &result {
        Err(error) if !client_left(error) => audit::Outcome::Abnormal,
        _ => audit::Outcome::Normal,
    };
    traffic.finish(&ctx.traffic_audit_handle, outcome);

    result
}

/// Tells the client why the handshake failed, and returns the failure to report.
///
/// A client that left cannot be told, which must not hide the failure itself.
async fn refuse(client_stream: impl AsyncWrite + Unpin, error: HandshakeError) -> anyhow::Error {
    if let Err(write_error) = pdu::write_pdu(client_stream, &error.response()).await {
        debug!(
            error = format!("{write_error:#}"),
            "Failed to send the clean path error response"
        );
    }
    anyhow::Error::new(error).context("clean path handshake failed")
}

/// The digest `thumbprint` stands for.
pub(crate) fn certificate_digest(thumbprint: &Sha256Thumbprint) -> [u8; 32] {
    let mut digest = [0; 32];
    hex::decode_to_slice(thumbprint.as_str(), &mut digest)
        .expect("INVARIANT: a Sha256Thumbprint is 64 hexadecimal digits");
    digest
}

/// Registers the session for its lifetime, so it is listed and can be killed, and runs `relay`, whose
/// connections `end` guards.
async fn run_session(
    ctx: &CleanPathContext,
    info: SessionInfo,
    disconnect_interest: Option<DisconnectInterest>,
    relay: impl Future<Output = anyhow::Result<()>>,
    end: SessionEnd,
) -> anyhow::Result<()> {
    let session_id = info.id;
    let notify_kill = Arc::new(Notify::new());

    crate::session::add_session_in_progress(
        &ctx.sessions,
        &ctx.subscriber_tx,
        info,
        Arc::clone(&notify_kill),
        disconnect_interest,
    )
    .await?;

    // A panic on the client's input must still end the session below.
    let relay = std::panic::AssertUnwindSafe(relay).catch_unwind();
    let result = tokio::select! {
        result = relay => {
            end.after_grace();
            result.unwrap_or_else(|_| Err(anyhow::anyhow!("the relay panicked")))
        }
        () = notify_kill.notified() => {
            drop(end);
            Ok(())
        }
    };

    // The relay's own outcome comes first: a failure to remove the session must not hide it.
    // UNTESTED: removal fails only when the session manager is gone, which no test can bring about.
    let removed = crate::session::remove_session_in_progress(&ctx.sessions, &ctx.subscriber_tx, session_id).await;
    result?;
    removed
}

/// How the Gateway takes part in the application protocol's authentication.
enum Injection {
    Ssh {
        injection: ssh::SshInjection,
        host_key: Box<ironssh_tokio::UserKey>,
    },
    Tds(sql::TdsInjection),
    Ldap(ldap_injection::LdapInjection),
    Smb(smb::SmbInjection),
    WinRm(winrm::WinRmInjection),
    Msrpc(msrpc::MsrpcInjection),
}

impl Injection {
    /// The public host key blob the Gateway presents to the client, for an SSH session.
    fn ssh_host_key(&self) -> Option<Vec<u8>> {
        match self {
            Self::Ssh { host_key, .. } => Some(host_key.public_key_blob().to_vec()),
            Self::Tds(_) | Self::Ldap(_) | Self::Smb(_) | Self::WinRm(_) | Self::Msrpc(_) => None,
        }
    }
}

struct Prepared {
    claims: AssociationTokenClaims,
    session: TargetSession,
    server_addr: SocketAddr,
    selected_target: TargetAddr,
    response: Response,
    injection: Option<Injection>,
}

async fn prepare(
    ctx: &CleanPathContext,
    client_stream: &mut (impl AsyncRead + Unpin),
    client_addr: SocketAddr,
    traffic: &mut Option<audit::TrafficItem>,
) -> Result<Prepared, HandshakeError> {
    let request = tokio::time::timeout(REQUEST_TIMEOUT, pdu::read_request(client_stream))
        .await
        .map_err(|_| HandshakeError::BadRequest(anyhow::anyhow!("no request within {REQUEST_TIMEOUT:?}")))?
        .map_err(|error| match error {
            pdu::ReadRequestError::Io(error) => HandshakeError::Internal(error.into()),
            error => HandshakeError::BadRequest(error.into()),
        })?;

    let claims = authorize(ctx, &request.token, client_addr).await?;

    let span = tracing::Span::current();
    span.record("session_id", claims.jet_aid.to_string());

    // A provisioned credential mapping means the provisioner expects credential injection:
    // connecting without it would expose the target credential's absence to the client instead.
    let injection = if ctx.provisioning.mapping_status(claims.jti) == MappingStatus::Available {
        Some(prepare_injection(ctx, &request, &claims).await?)
    } else {
        None
    };

    let ConnectionMode::Fwd { targets, .. } = &claims.jet_cm else {
        unreachable!("authorize accepts only the fwd connection mode");
    };

    let traffic = traffic.insert(audit::TrafficItem::start(claims.jet_aid, targets.first()));

    let ConnectedUpstream {
        leg,
        server_addr,
        selected_target,
    } = upstream::connect_upstream(
        targets,
        claims.jet_agent_id,
        claims.jet_aid,
        ctx.agent_tunnel_handle.as_deref(),
    )
    .await
    .map_err(HandshakeError::Connect)?;

    traffic.connected(&selected_target, server_addr);
    span.record("target", selected_target.to_string());
    debug!(%selected_target, security = ?request.security, "Connected to target");

    let (session, server_cert_chain, tds_prelogin_response) = tokio::time::timeout(
        upstream::SECURE_TIMEOUT,
        secure(&request, leg, &selected_target, claims.cert_thumb256.as_ref()),
    )
    .await
    .map_err(|_| HandshakeError::Refused(anyhow::anyhow!("no answer within {:?}", upstream::SECURE_TIMEOUT)))??;

    let ssh_host_key = injection.as_ref().and_then(Injection::ssh_host_key);

    let response = Response {
        version: pdu::VERSION,
        server_addr: Some(server_addr.to_string()),
        server_cert_chain,
        tds_prelogin_response,
        credential_injection: Some(injection.is_some()),
        ssh_host_key,
        error: None,
    };

    Ok(Prepared {
        claims,
        session,
        server_addr,
        selected_target,
        response,
        injection,
    })
}

async fn prepare_injection(
    ctx: &CleanPathContext,
    request: &Request,
    claims: &AssociationTokenClaims,
) -> Result<Injection, HandshakeError> {
    if ![
        ssh::injects,
        sql::injects,
        ldap_injection::injects,
        smb::injects,
        winrm::injects,
        msrpc::injects,
    ]
    .iter()
    .any(|injects| injects(&claims.jet_ap))
    {
        return Err(HandshakeError::Forbidden(anyhow::anyhow!(
            "credential injection is not available for application protocol {}",
            claims.jet_ap
        )));
    }

    if request.security != Security::None {
        return Err(HandshakeError::BadRequest(anyhow::anyhow!(
            "credential injection for application protocol {} requires security mode none",
            claims.jet_ap
        )));
    }

    let entry = ctx
        .provisioning
        .get_mapping(claims.jti, &request.token)
        .map_err(HandshakeError::Forbidden)?;

    if msrpc::injects(&claims.jet_ap) {
        let injection =
            msrpc::MsrpcInjection::from_entry(&entry, &ctx.synthetic_kdc_registry, claims.jti, first_target(claims)?)
                .map_err(HandshakeError::Internal)?;
        return Ok(Injection::Msrpc(injection));
    }

    if winrm::injects(&claims.jet_ap) {
        let mut injection = winrm::WinRmInjection::from_entry(
            &entry,
            &claims.jet_ap,
            &ctx.synthetic_kdc_registry,
            claims.jti,
            first_target(claims)?,
        )
        .map_err(HandshakeError::Internal)?;
        injection.pin_certificate_if_unpinned(claims.cert_thumb256.as_ref());
        return Ok(Injection::WinRm(injection));
    }

    if smb::injects(&claims.jet_ap) {
        let injection =
            smb::SmbInjection::from_entry(&entry, &ctx.synthetic_kdc_registry, claims.jti, first_target(claims)?)
                .map_err(HandshakeError::Internal)?;
        return Ok(Injection::Smb(injection));
    }

    if ldap_injection::injects(&claims.jet_ap) {
        let mut injection = ldap_injection::LdapInjection::from_entry(
            &entry,
            &claims.jet_ap,
            &ctx.synthetic_kdc_registry,
            claims.jti,
            first_target(claims)?,
        )
        .map_err(HandshakeError::Internal)?;
        injection.pin_certificate_if_unpinned(claims.cert_thumb256.as_ref());
        return Ok(Injection::Ldap(injection));
    }

    if sql::injects(&claims.jet_ap) {
        let mut injection =
            sql::TdsInjection::from_entry(&entry, &ctx.synthetic_kdc_registry, claims.jti, first_target(claims)?)
                .map_err(HandshakeError::Internal)?;
        injection.pin_certificate_if_unpinned(claims.cert_thumb256.as_ref());
        return Ok(Injection::Tds(injection));
    }

    let injection =
        ssh::SshInjection::from_entry(&entry, &ctx.synthetic_kdc_registry, claims.jti, first_target(claims)?)
            .map_err(HandshakeError::Internal)?;
    let host_key = ssh::gateway_host_key().await.map_err(HandshakeError::Internal)?;

    Ok(Injection::Ssh {
        injection,
        host_key: Box::new(host_key),
    })
}

/// The token's first destination, whose host names the session's service.
fn first_target(claims: &AssociationTokenClaims) -> Result<&TargetAddr, HandshakeError> {
    match &claims.jet_cm {
        ConnectionMode::Fwd { targets, .. } => Ok(targets.first()),
        _ => Err(HandshakeError::Internal(anyhow::anyhow!(
            "connection mode not supported"
        ))),
    }
}

async fn authorize(
    ctx: &CleanPathContext,
    token: &str,
    client_addr: SocketAddr,
) -> Result<AssociationTokenClaims, HandshakeError> {
    let disconnected_info = match crate::token::extract_session_id(token) {
        Ok(session_id) => ctx.sessions.get_disconnected_info(session_id).await.ok().flatten(),
        Err(_) => None,
    };

    let claims = crate::middleware::auth::authenticate(
        client_addr,
        token,
        &ctx.conf,
        &ctx.token_cache,
        &ctx.jrl,
        &ctx.active_recordings,
        disconnected_info,
    )
    .map_err(|e| HandshakeError::Unauthorized(e.into()))?;

    let AccessTokenClaims::Association(claims) = claims else {
        return Err(HandshakeError::Forbidden(anyhow::anyhow!("not an association token")));
    };

    if !matches!(claims.jet_cm, ConnectionMode::Fwd { .. }) {
        return Err(HandshakeError::Forbidden(anyhow::anyhow!("connection mode is not fwd")));
    }

    if claims.jet_rec == RecordingPolicy::Proxy {
        return Err(HandshakeError::Forbidden(anyhow::anyhow!(
            "proxy recording is not supported on this route"
        )));
    }

    Ok(claims)
}

type SecuredTarget = (TargetSession, Option<Vec<Vec<u8>>>, Option<Vec<u8>>);

/// Applies the requested security mode to the target connection.
///
/// Returns the target session, the target certificate chain when a TLS handshake took place,
/// and the target's PRELOGIN response for `tds-prelogin`.
async fn secure(
    request: &Request,
    mut leg: UpstreamLeg,
    target: &TargetAddr,
    cert_thumb256: Option<&Sha256Thumbprint>,
) -> Result<SecuredTarget, HandshakeError> {
    match request.security {
        Security::None => Ok((TargetSession::Plain(leg), None, None)),
        Security::Tls => {
            let tls = tls_connect(target, leg, client_config(&request.alpn), cert_thumb256).await?;
            let chain = peer_chain(&tls)?;
            Ok((TargetSession::Tls(Box::new(tls)), Some(chain), None))
        }
        Security::LdapStarttls => {
            ldap::start_tls(&mut leg).await.map_err(|error| match error {
                ldap::StartTlsError::Io(error) => HandshakeError::Refused(error.into()),
                error => HandshakeError::Refused(error.into()),
            })?;
            let tls = tls_connect(target, leg, client_config(&request.alpn), cert_thumb256).await?;
            let chain = peer_chain(&tls)?;
            Ok((TargetSession::Tls(Box::new(tls)), Some(chain), None))
        }
        Security::TdsPrelogin => {
            let client_prelogin = request
                .tds_prelogin
                .as_deref()
                .expect("INVARIANT: read_request requires tds_prelogin for tds-prelogin");

            let response = tds::exchange_prelogin(&mut leg, client_prelogin)
                .await
                .map_err(HandshakeError::Refused)?;

            match response.encryption {
                Some(tds::Encryption::On | tds::Encryption::Required) => {
                    let framed = tds::PreloginFraming::new(leg);
                    // The target would put the session tickets of TLS 1.3, which follow the handshake, in
                    // PRELOGIN packets too.
                    let config = Arc::new(tls_config(&[&rustls::version::TLS12], &request.alpn));
                    let mut tls = tls_connect(target, framed, config, cert_thumb256).await?;
                    tls.get_mut().0.end_framing();
                    let chain = peer_chain(&tls)?;
                    Ok((TargetSession::TdsTls(Box::new(tls)), Some(chain), Some(response.raw)))
                }
                Some(tds::Encryption::NotSupported) => Ok((TargetSession::Plain(leg), None, Some(response.raw))),
                encryption => Err(HandshakeError::Refused(anyhow::anyhow!(
                    "target selected TDS encryption {encryption:?}, which would encrypt the login packet only"
                ))),
            }
        }
    }
}

/// TLS client config for target handshakes: the client, not the Gateway, decides whether to trust
/// the target certificate chain, so only the target's possession of its key is verified here.
static TLS_CONFIG: LazyLock<Arc<rustls::ClientConfig>> =
    LazyLock::new(|| Arc::new(tls_config(rustls::DEFAULT_VERSIONS, &[])));

fn tls_config(versions: &[&'static rustls::SupportedProtocolVersion], alpn: &[String]) -> rustls::ClientConfig {
    let mut config = crate::tls::dangerous_client_config_with_versions(versions);
    // The client may use tls-server-end-point channel bindings, which a resumed session would not change,
    // but services such as CredSSP do not support resumption at all.
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    config
}

fn client_config(alpn: &[String]) -> Arc<rustls::ClientConfig> {
    if alpn.is_empty() {
        Arc::clone(&TLS_CONFIG)
    } else {
        Arc::new(tls_config(rustls::DEFAULT_VERSIONS, alpn))
    }
}

async fn tls_connect<IO>(
    target: &TargetAddr,
    stream: IO,
    config: Arc<rustls::ClientConfig>,
    cert_thumb256: Option<&Sha256Thumbprint>,
) -> Result<TlsStream<IO>, HandshakeError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;

    let server_name = rustls::pki_types::ServerName::try_from(target.host().to_owned())
        .map_err(|e| HandshakeError::Internal(anyhow::Error::new(e).context("invalid target server name")))?;

    let result = async {
        let mut tls = tokio_rustls::TlsConnector::from(config)
            .connect(server_name, stream)
            .await?;
        tls.flush().await?;
        Ok::<_, io::Error>(tls)
    }
    .await;

    let tls = result.map_err(|source| {
        let alert = source
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>())
            .and_then(|e| match e {
                rustls::Error::AlertReceived(alert) => Some(u8::from(*alert)),
                _ => None,
            });

        match alert {
            Some(alert) => HandshakeError::TlsAlert { alert, source },
            None => HandshakeError::Refused(anyhow::Error::new(source).context("TLS handshake with the target")),
        }
    })?;

    if let Some(expected) = cert_thumb256 {
        let leaf = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or_else(|| HandshakeError::Refused(anyhow::anyhow!("target sent no certificate")))?;
        let actual = thumbprint::compute_sha256_thumbprint(leaf);
        if actual != *expected {
            return Err(HandshakeError::Refused(anyhow::anyhow!(
                "target certificate thumbprint {actual} does not match the token"
            )));
        }
    }

    Ok(tls)
}

fn peer_chain<IO>(tls: &TlsStream<IO>) -> Result<Vec<Vec<u8>>, HandshakeError> {
    tls.get_ref()
        .1
        .peer_certificates()
        .map(|chain| chain.iter().map(|cert| cert.to_vec()).collect())
        .ok_or_else(|| HandshakeError::Refused(anyhow::anyhow!("target sent no certificate")))
}

/// The target connection after the security mode, as the relay sees it.
enum TargetSession {
    Plain(UpstreamLeg),
    Tls(Box<TlsStream<UpstreamLeg>>),
    TdsTls(Box<TlsStream<tds::PreloginFraming<UpstreamLeg>>>),
}

impl TargetSession {
    /// Whether the Gateway runs TLS to the target.
    fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_) | Self::TdsTls(_))
    }
}

macro_rules! dispatch {
    ($self:ident, $stream:ident => $body:expr) => {
        match $self.get_mut() {
            TargetSession::Plain($stream) => {
                let $stream = std::pin::Pin::new($stream);
                $body
            }
            TargetSession::Tls($stream) => {
                let $stream = std::pin::Pin::new($stream.as_mut());
                $body
            }
            TargetSession::TdsTls($stream) => {
                let $stream = std::pin::Pin::new($stream.as_mut());
                $body
            }
        }
    };
}

impl AsyncRead for TargetSession {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        dispatch!(self, stream => stream.poll_read(cx, buf))
    }
}

impl AsyncWrite for TargetSession {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        dispatch!(self, stream => stream.poll_write(cx, buf))
    }

    fn poll_flush(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        dispatch!(self, stream => stream.poll_flush(cx))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        dispatch!(self, stream => stream.poll_shutdown(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // oracle: mutant returning the failure to answer instead of the failure of the handshake
    #[tokio::test]
    async fn a_client_that_left_does_not_hide_why_its_handshake_failed() {
        let (stream, client) = tokio::io::duplex(1024);
        drop(client);

        let error = refuse(
            stream,
            HandshakeError::Connect(anyhow::anyhow!("no route to the target")),
        )
        .await;

        assert!(format!("{error:#}").contains("no route to the target"), "{error:#}");
    }
}
