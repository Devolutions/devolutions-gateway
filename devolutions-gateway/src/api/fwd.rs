use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use axum::Router;
use axum::extract::ws::WebSocket;
use axum::extract::{self, ConnectInfo, State, WebSocketUpgrade};
use axum::response::Response;
use bytes::Bytes;
use devolutions_gateway_task::ShutdownSignal;
use futures::FutureExt as _;
use tap::Pipe as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;
use tracing::{Instrument as _, field};
use typed_builder::TypedBuilder;
use uuid::Uuid;

use crate::DgwState;
use crate::clean_path::ldap_injection::{self, LdapInjection};
use crate::clean_path::msrpc::{self, MsrpcInjection};
use crate::clean_path::session_end::SessionEnd;
use crate::clean_path::smb::{self, SmbInjection};
use crate::clean_path::sql::{self, TdsInjection};
use crate::clean_path::ssh::{self, SshInjection};
use crate::clean_path::winrm::{self, WinRmInjection};
use crate::client_left::{MarkedClient, client_left};
use crate::config::Conf;
use crate::credential_injection::SyntheticKdcRegistry;
use crate::extract::{AssociationToken, BridgeToken, RawAccessToken};
use crate::http::HttpError;
use crate::provisioning::{MappingStatus, ProvisioningStore};
use crate::proxy::Proxy;
use crate::session::{ConnectionModeDetails, DisconnectInterest, SessionInfo, SessionMessageSender};
use crate::subscriber::SubscriberSender;
use crate::token::{AssociationTokenClaims, ConnectionMode, RecordingPolicy};
use crate::upstream::{self, PreparedUpstream, UpstreamMode};

pub fn make_router<S>(state: DgwState) -> Router<S> {
    use axum::routing::{self, MethodFilter, get};

    let router = Router::new()
        .route("/tcp/{id}", get(fwd_tcp))
        .route("/tls/{id}", get(fwd_tls));

    let router = if state.conf_handle.get_conf().debug.enable_unstable {
        let method_filter = MethodFilter::DELETE
            .or(MethodFilter::GET)
            .or(MethodFilter::HEAD)
            .or(MethodFilter::PATCH)
            .or(MethodFilter::POST)
            .or(MethodFilter::PUT)
            .or(MethodFilter::TRACE);

        router.route("/http/{id}", routing::on(method_filter, fwd_http))
    } else {
        router
    };

    router.with_state(state)
}

async fn fwd_tcp(
    State(DgwState {
        conf_handle,
        sessions,
        subscriber_tx,
        shutdown_signal,
        agent_tunnel_handle,
        provisioning,
        synthetic_kdc_registry,
        ..
    }): State<DgwState>,
    AssociationToken(claims): AssociationToken,
    RawAccessToken(token): RawAccessToken,
    extract::Path(session_id): extract::Path<Uuid>,
    ConnectInfo(source_addr): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
) -> Result<Response, HttpError> {
    if session_id != claims.jet_aid {
        return Err(HttpError::forbidden().msg("wrong session ID"));
    }

    let injection = checkout_injection(&provisioning, &synthetic_kdc_registry, &claims, &token)?;

    let conf = conf_handle.get_conf();
    let span = tracing::Span::current();

    let response = ws.on_upgrade(move |ws| {
        handle_fwd(
            ws,
            conf,
            sessions,
            shutdown_signal,
            subscriber_tx,
            claims,
            source_addr,
            false,
            agent_tunnel_handle,
            injection,
        )
        .instrument(span)
    });

    Ok(response)
}

async fn fwd_tls(
    State(DgwState {
        conf_handle,
        sessions,
        subscriber_tx,
        shutdown_signal,
        agent_tunnel_handle,
        provisioning,
        synthetic_kdc_registry,
        ..
    }): State<DgwState>,
    AssociationToken(claims): AssociationToken,
    RawAccessToken(token): RawAccessToken,
    extract::Path(session_id): extract::Path<Uuid>,
    ConnectInfo(source_addr): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
) -> Result<Response, HttpError> {
    if session_id != claims.jet_aid {
        return Err(HttpError::forbidden().msg("wrong session ID"));
    }

    let injection = checkout_injection(&provisioning, &synthetic_kdc_registry, &claims, &token)?;

    let conf = conf_handle.get_conf();
    let span = tracing::Span::current();

    let response = ws.on_upgrade(move |ws| {
        handle_fwd(
            ws,
            conf,
            sessions,
            shutdown_signal,
            subscriber_tx,
            claims,
            source_addr,
            true,
            agent_tunnel_handle,
            injection,
        )
        .instrument(span)
    });

    Ok(response)
}

#[allow(clippy::too_many_arguments)]
async fn handle_fwd(
    ws: WebSocket,
    conf: Arc<Conf>,
    sessions: SessionMessageSender,
    shutdown_signal: ShutdownSignal,
    subscriber_tx: SubscriberSender,
    claims: AssociationTokenClaims,
    source_addr: SocketAddr,
    with_tls: bool,
    agent_tunnel_handle: Option<Arc<agent_tunnel::AgentTunnelHandle>>,
    injection: Option<FwdInjection>,
) {
    let crate::ws::HandledWebSocket {
        stream, close_handle, ..
    } = crate::ws::handle_with_closing_handshake(
        ws,
        crate::ws::KeepAliveShutdownSignal(shutdown_signal),
        Duration::from_secs(conf.debug.ws_keep_alive_interval),
    );

    let span = info_span!(
        "fwd",
        session_id = claims.jet_aid.to_string(),
        protocol = claims.jet_ap.to_string(),
        target = field::Empty
    );

    let result = Forward::builder()
        .client_addr(source_addr)
        .client_stream(MarkedClient(stream))
        .conf(conf)
        .claims(claims)
        .sessions(sessions)
        .subscriber_tx(subscriber_tx)
        .mode(if with_tls { UpstreamMode::Tls } else { UpstreamMode::Tcp })
        .agent_tunnel_handle(agent_tunnel_handle)
        .injection(injection)
        .build()
        .run()
        .instrument(span.clone())
        .await;

    let error = match result {
        Ok(()) => return close_handle.normal_close().await,
        Err(error) => error,
    };
    let is_bad_gateway = matches!(error, ForwardError::BadGateway(_));
    let error = anyhow::Error::new(error);

    if client_left(&error) {
        span.in_scope(|| info!(reason = format!("{error:#}"), "WebSocket forwarding ended abruptly"));
        close_handle.normal_close().await;
        return;
    }

    span.in_scope(|| error!(error = format!("{error:#}"), "WebSocket forwarding failure"));
    if is_bad_gateway {
        close_handle.bad_gateway().await;
    } else {
        close_handle.server_error("internal error".to_owned()).await;
    }
}

#[derive(TypedBuilder)]
struct Forward<S> {
    conf: Arc<Conf>,
    claims: AssociationTokenClaims,
    client_stream: S,
    client_addr: SocketAddr,
    sessions: SessionMessageSender,
    subscriber_tx: SubscriberSender,
    mode: UpstreamMode,
    #[builder(default)]
    agent_tunnel_handle: Option<Arc<agent_tunnel::AgentTunnelHandle>>,
    #[builder(default)]
    injection: Option<FwdInjection>,
}

#[derive(Debug, thiserror::Error)]
pub enum ForwardError {
    #[error("bad gateway")]
    BadGateway(#[source] anyhow::Error),
    #[error("internal error")]
    Internal(#[source] anyhow::Error),
}

impl<S> Forward<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    async fn run(self) -> Result<(), ForwardError> {
        let Self {
            conf,
            claims,
            client_stream,
            client_addr,
            sessions,
            subscriber_tx,
            mode,
            agent_tunnel_handle,
            injection,
        } = self;

        validate_forward_request(&claims)?;

        let targets = match &claims.jet_cm {
            ConnectionMode::Fwd { targets, .. } => targets,
            _ => unreachable!("validated connection mode"),
        };

        let connected = upstream::connect_upstream(
            targets,
            claims.jet_agent_id,
            claims.jet_aid,
            agent_tunnel_handle.as_deref(),
        )
        .await
        .map_err(ForwardError::BadGateway)?;

        if let Some(injection) = injection {
            return relay_with_injection(
                connected,
                mode,
                client_stream,
                injection,
                &claims,
                agent_tunnel_handle,
                &sessions,
                &subscriber_tx,
            )
            .await;
        }

        let PreparedUpstream {
            session,
            server_addr,
            selected_target,
        } = upstream::prepare_upstream(connected, mode, claims.cert_thumb256)
            .await
            .map_err(ForwardError::BadGateway)?;

        tracing::Span::current().record("target", selected_target.to_string());

        let info = SessionInfo::builder()
            .id(claims.jet_aid)
            .application_protocol(claims.jet_ap)
            .details(ConnectionModeDetails::Fwd {
                destination_host: selected_target,
            })
            .time_to_live(claims.jet_ttl)
            .recording_policy(claims.jet_rec)
            .filtering_policy(claims.jet_flt)
            .build();

        // Keep the per-mode message shape that pre-refactor logs and
        // integration tests grep for ("WebSocket-TCP forwarding" /
        // "WebSocket-TLS forwarding"); structured `mode` field is for
        // newer telemetry.
        match mode {
            UpstreamMode::Tcp => info!(mode = "tcp", "WebSocket-TCP forwarding"),
            UpstreamMode::Tls => info!(mode = "tls", "WebSocket-TLS forwarding"),
        }

        Proxy::builder()
            .conf(conf)
            .session_info(info)
            .address_a(client_addr)
            .transport_a(client_stream)
            .address_b(server_addr)
            .transport_b(session)
            .sessions(sessions)
            .subscriber_tx(subscriber_tx)
            .disconnect_interest(DisconnectInterest::from_reconnection_policy(claims.jet_reuse))
            .one_record_per_client_message(matches!(mode, UpstreamMode::Tls))
            .build()
            .select_dissector_and_forward()
            .await
            .context("forward websocket traffic")
            .map_err(ForwardError::Internal)
    }
}

/// How the Gateway injects credentials into a forwarding session.
enum FwdInjection {
    Tds(TdsInjection),
    Msrpc(MsrpcInjection),
    WinRm(WinRmInjection),
    Smb(SmbInjection),
    Ldap(LdapInjection),
    Ssh(SshInjection),
}

/// The credential injection of a forwarding session, when the session's token has a provisioned
/// credential mapping; none without one.
///
/// A session whose credentials were provisioned never connects without injection, so a mapping for
/// an application protocol the forwarding routes do not inject is refused.
fn checkout_injection(
    provisioning: &ProvisioningStore,
    registry: &SyntheticKdcRegistry,
    claims: &AssociationTokenClaims,
    token: &str,
) -> Result<Option<FwdInjection>, HttpError> {
    if provisioning.mapping_status(claims.jti) != MappingStatus::Available {
        return Ok(None);
    }

    let injects = [
        sql::injects,
        msrpc::injects,
        winrm::injects,
        smb::injects,
        ldap_injection::injects,
        ssh::injects,
    ];
    if !injects.iter().any(|injects| injects(&claims.jet_ap)) {
        return Err(HttpError::forbidden().msg("credential injection is not available for this application protocol"));
    }

    let entry = provisioning
        .get_mapping(claims.jti, token)
        .map_err(HttpError::forbidden().err())?;
    let ConnectionMode::Fwd { targets, .. } = &claims.jet_cm else {
        return Err(HttpError::bad_request().msg("connection mode not supported"));
    };

    let injection = if sql::injects(&claims.jet_ap) {
        let mut injection = TdsInjection::from_entry(&entry, registry, claims.jti, targets.first())
            .map_err(HttpError::internal().err())?;
        injection.pin_certificate_if_unpinned(claims.cert_thumb256.as_ref());
        FwdInjection::Tds(injection)
    } else if ssh::injects(&claims.jet_ap) {
        FwdInjection::Ssh(
            SshInjection::from_entry(&entry, registry, claims.jti, targets.first())
                .map_err(HttpError::internal().err())?,
        )
    } else if ldap_injection::injects(&claims.jet_ap) {
        let mut injection = LdapInjection::from_entry(&entry, &claims.jet_ap, registry, claims.jti, targets.first())
            .map_err(HttpError::internal().err())?;
        injection.pin_certificate_if_unpinned(claims.cert_thumb256.as_ref());
        FwdInjection::Ldap(injection)
    } else if smb::injects(&claims.jet_ap) {
        FwdInjection::Smb(
            SmbInjection::from_entry(&entry, registry, claims.jti, targets.first())
                .map_err(HttpError::internal().err())?,
        )
    } else if winrm::injects(&claims.jet_ap) {
        let mut injection = WinRmInjection::from_entry(&entry, &claims.jet_ap, registry, claims.jti, targets.first())
            .map_err(HttpError::internal().err())?;
        injection.pin_certificate_if_unpinned(claims.cert_thumb256.as_ref());
        FwdInjection::WinRm(injection)
    } else {
        FwdInjection::Msrpc(
            MsrpcInjection::from_entry(&entry, registry, claims.jti, targets.first())
                .map_err(HttpError::internal().err())?,
        )
    };

    Ok(Some(injection))
}

/// Authenticates to the target with the target credential and relays the client's session, which
/// authenticates to the Gateway with the proxy credential.
///
/// The Gateway terminates MS-TDS and HTTP, so the TLS of `/jet/fwd/tls` is then its own TLS toward
/// the target: TDS 8.0 strict for MS-TDS, HTTPS for WinRM; MS-RPC, SMB and SSH run over the route's
/// TLS as without injection.
#[expect(
    clippy::too_many_arguments,
    reason = "the parts of `Forward` a session with injection uses, each passed once from `Forward::run`"
)]
async fn relay_with_injection<S>(
    connected: upstream::ConnectedUpstream,
    mode: UpstreamMode,
    client_stream: S,
    injection: FwdInjection,
    claims: &AssociationTokenClaims,
    agent_tunnel_handle: Option<Arc<agent_tunnel::AgentTunnelHandle>>,
    sessions: &SessionMessageSender,
    subscriber_tx: &SubscriberSender,
) -> Result<(), ForwardError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let selected_target = connected.selected_target.clone();
    tracing::Span::current().record("target", selected_target.to_string());
    info!(mode = ?mode, protocol = %claims.jet_ap, "WebSocket forwarding with credential injection");

    let info = SessionInfo::builder()
        .id(claims.jet_aid)
        .application_protocol(claims.jet_ap.clone())
        .details(ConnectionModeDetails::Fwd {
            destination_host: selected_target.clone(),
        })
        .time_to_live(claims.jet_ttl)
        .recording_policy(claims.jet_rec)
        .filtering_policy(claims.jet_flt)
        .build();

    let notify_kill = Arc::new(Notify::new());
    crate::session::add_session_in_progress(
        sessions,
        subscriber_tx,
        info,
        Arc::clone(&notify_kill),
        DisconnectInterest::from_reconnection_policy(claims.jet_reuse),
    )
    .await
    .map_err(ForwardError::Internal)?;

    let end = SessionEnd::new();
    let connections = end.guard();
    let client_stream = connections.guard(client_stream);
    let relay = async {
        match injection {
            FwdInjection::Tds(injection) => {
                let strict = matches!(mode, UpstreamMode::Tls);
                sql::relay(
                    client_stream,
                    connections.guard(connected.leg),
                    &selected_target,
                    injection,
                    strict,
                )
                .await
                .map_err(ForwardError::Internal)
            }
            FwdInjection::Msrpc(injection) => {
                let PreparedUpstream { session, .. } =
                    upstream::prepare_upstream(connected, mode, claims.cert_thumb256.clone())
                        .await
                        .map_err(ForwardError::BadGateway)?;
                msrpc::relay(client_stream, connections.guard(session), &selected_target, injection)
                    .await
                    .map_err(ForwardError::Internal)
            }
            FwdInjection::Ldap(mut injection) => {
                // The Gateway's bind to the target runs LDAPS or StartTLS itself, as `jet_ap` says,
                // and always LDAPS on a route that promises TLS to the target.
                if matches!(mode, UpstreamMode::Tls) {
                    injection.require_ldaps();
                }
                ldap_injection::relay(
                    client_stream,
                    connections.guard(connected.leg),
                    &selected_target,
                    injection,
                )
                .await
                .map_err(ForwardError::Internal)
            }
            FwdInjection::Ssh(injection) => {
                let host_key = ssh::gateway_host_key().await.map_err(ForwardError::Internal)?;
                let PreparedUpstream { session, .. } =
                    upstream::prepare_upstream(connected, mode, claims.cert_thumb256.clone())
                        .await
                        .map_err(ForwardError::BadGateway)?;
                ssh::relay(client_stream, connections.guard(session), injection, host_key)
                    .await
                    .map_err(ForwardError::Internal)
            }
            FwdInjection::Smb(injection) => {
                let PreparedUpstream { session, .. } =
                    upstream::prepare_upstream(connected, mode, claims.cert_thumb256.clone())
                        .await
                        .map_err(ForwardError::BadGateway)?;
                smb::relay(client_stream, connections.guard(session), &selected_target, injection)
                    .await
                    .map_err(ForwardError::Internal)
            }
            FwdInjection::WinRm(mut injection) => {
                // The Gateway terminates HTTP, so the TLS toward the target is its own.
                if matches!(mode, UpstreamMode::Tls) {
                    injection.connect_with_tls();
                }
                let targets = nonempty::NonEmpty::new(selected_target.clone());
                let (agent_id, session_id) = (claims.jet_agent_id, claims.jet_aid);
                let target = connections.guard(connected.leg);
                let reconnect = move || {
                    let (connections, targets, agent_tunnel_handle) =
                        (connections.clone(), targets.clone(), agent_tunnel_handle.clone());
                    async move {
                        let connected =
                            upstream::connect_upstream(&targets, agent_id, session_id, agent_tunnel_handle.as_deref())
                                .await
                                .map_err(std::io::Error::other)?;
                        Ok(connections.guard(connected.leg))
                    }
                };
                winrm::relay(client_stream, target, reconnect, &selected_target, injection)
                    .await
                    .map_err(ForwardError::Internal)
            }
        }
    };
    // A panic on the client's input must still end the session below.
    let relay = std::panic::AssertUnwindSafe(relay).catch_unwind();
    let result = tokio::select! {
        result = relay => {
            end.after_grace();
            result.unwrap_or_else(|_| Err(ForwardError::Internal(anyhow::anyhow!("the relay panicked"))))
        }
        () = notify_kill.notified() => {
            drop(end);
            Ok(())
        }
    };

    // The relay's own outcome comes first: a failure to remove the session must not hide it.
    // UNTESTED: removal fails only when the session manager is gone, which no test can bring about.
    let removed = crate::session::remove_session_in_progress(sessions, subscriber_tx, claims.jet_aid).await;
    result?;
    removed.map_err(ForwardError::Internal)
}

fn validate_forward_request(claims: &AssociationTokenClaims) -> Result<(), ForwardError> {
    match claims.jet_rec {
        RecordingPolicy::None | RecordingPolicy::Stream => {}
        RecordingPolicy::Proxy => {
            return Err(ForwardError::Internal(anyhow::anyhow!(
                "recording policy not supported"
            )));
        }
    }

    if !matches!(claims.jet_cm, ConnectionMode::Fwd { .. }) {
        return Err(ForwardError::Internal(anyhow::anyhow!("connection mode not supported")));
    }

    Ok(())
}

async fn fwd_http(
    State(state): State<DgwState>,
    BridgeToken(claims): BridgeToken,
    extract::Path(session_id): extract::Path<Uuid>,
    ConnectInfo(source_addr): ConnectInfo<SocketAddr>,
    mut request: axum::http::Request<axum::body::Body>,
) -> Result<Response, HttpError> {
    use core::str::FromStr;
    use std::sync::LazyLock;

    use axum::extract::FromRequestParts as _; // from_request_parts
    use axum::http::{Response, header};
    use http_body_util::BodyExt as _; // into_data_stream
    use tokio_tungstenite::connect_async_tls_with_config;

    // Default HTTP client for typical usage.
    static CLIENT: LazyLock<reqwest::Client> = LazyLock::new(reqwest::Client::new);

    // Dangerous HTTP client, only to be used when absolutely necessary.
    // E.g.: VMware services are often using untrusted self-signed certificates.
    static DANGEROUS_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
        // The options of reqwest for this do not check that the server has the key of its certificate.
        let mut config = crate::tls::dangerous_client_config();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        reqwest::Client::builder()
            .tls_backend_preconfigured(config)
            .build()
            .expect("parameters known to be valid only")
    });

    static DANGEROUS_TLS_CONNECTOR: LazyLock<tokio_tungstenite::Connector> = LazyLock::new(|| {
        crate::tls::dangerous_client_config()
            .pipe(Arc::new)
            .pipe(tokio_tungstenite::Connector::Rustls)
    });

    const REQUEST_TARGET_PARAM: Parameter<String> =
        Parameter::new("Dgw-Request-Target", |params| params.request_target.take());

    const DANGEROUS_TLS_PARAM: Parameter<bool> =
        Parameter::new("Dgw-Dangerous-Tls", |params| params.dangerous_tls.take());

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct QueryParams {
        request_target: Option<String>,
        dangerous_tls: Option<bool>, // QUESTION: Maybe we should bake this parameter into the Bridge token.
    }

    if session_id != claims.jet_aid {
        return Err(HttpError::forbidden().msg("wrong session ID"));
    }

    // 1. Extract parameters from the request.

    let query = request.uri().query().unwrap_or_default();
    let mut query_params = serde_urlencoded::from_str::<QueryParams>(query)
        .map_err(HttpError::bad_request().with_msg("invalid query params").err())?;

    let dangerous_tls = DANGEROUS_TLS_PARAM
        .extract_opt(&mut query_params, request.headers_mut())?
        .unwrap_or(false);

    // <METHOD> <TARGET>
    let request_target = REQUEST_TARGET_PARAM.extract(&mut query_params, request.headers_mut())?;

    // 2. Compute the target URI from the Request-Target parameter and the token claim.

    // <TARGET>
    let request_target = request_target
        .split(' ')
        .next_back()
        .expect("split always returns at least one element");

    let target_uri = claims.target_host.to_uri_with_path_and_query(request_target).map_err(
        HttpError::bad_request()
            .with_msg("Request-Target header has an invalid value")
            .err(),
    )?;

    // 3. Modify the request with the target server information.

    *request.uri_mut() = target_uri;

    let host_value =
        header::HeaderValue::from_str(claims.target_host.host()).map_err(HttpError::bad_request().err())?;
    request.headers_mut().insert(header::HOST, host_value);

    // 4. Forward the request.

    let response = if matches!(request.uri().scheme_str(), Some("ws" | "wss")) {
        // 4.a Prepare the WebSocket upgrade.

        // We are discarding the original body.
        // There is no HTTP body when performing a WebSocket upgrade.
        let (mut parts, _) = request.into_parts();

        let client_ws = WebSocketUpgrade::from_request_parts(&mut parts, &state).await.map_err(
            HttpError::bad_request()
                .with_msg("failed to initiate the websocket upgrade")
                .err(),
        )?;

        // 4.b Open a WebSocket connection to the target.

        let request = axum::http::Request::from_parts(parts, ());
        // The query of the URL may hold a token.
        let request_url = format!(
            "{}://{}{}",
            request.uri().scheme_str().unwrap_or_default(),
            request
                .uri()
                .authority()
                .map(|authority| authority.as_str())
                .unwrap_or_default(),
            request.uri().path(),
        );

        let tls_connector = if dangerous_tls {
            Some(DANGEROUS_TLS_CONNECTOR.clone())
        } else {
            None
        };

        let (server_ws, server_ws_response) = connect_async_tls_with_config(request, None, true, tls_connector)
            .await
            .map_err(
                HttpError::bad_gateway()
                    .with_msg("WebSocket connection to target server")
                    .err(),
            )?;

        let conf = state.conf_handle.get_conf();
        let shutdown_signal = state.shutdown_signal;

        let (server_stream, server_close_handle) = tokio_tungstenite_websocket_handle(
            server_ws,
            shutdown_signal.clone(),
            Duration::from_secs(conf.debug.ws_keep_alive_interval),
        );

        debug!(status = %server_ws_response.status(), %dangerous_tls, "Connected to target server");

        // 4.c Start WebSocket forwarding.

        let span = tracing::Span::current();
        let sessions = state.sessions;
        let subscriber_tx = state.subscriber_tx;

        client_ws.on_upgrade(move |client_ws| {
            let (client_stream, client_close_handle) = crate::ws::handle(
                client_ws,
                crate::ws::KeepAliveShutdownSignal(shutdown_signal),
                Duration::from_secs(conf.debug.ws_keep_alive_interval),
            );

            let client_addr = source_addr;

            async move {
                info!(target = %request_url, "WebSocket-WebSocket forwarding");

                let info = SessionInfo::builder()
                    .id(claims.jet_aid)
                    .application_protocol(claims.jet_ap)
                    .details(ConnectionModeDetails::Fwd {
                        destination_host: claims.target_host,
                    })
                    .time_to_live(claims.jet_ttl)
                    .recording_policy(claims.jet_rec)
                    .build();

                // NOTE: We don’t really use this address for anything else other than pcap recording, so it’s fine to use a placeholder for now.
                let server_addr = "8.8.8.8:8888".parse().expect("valid hardcoded value");

                let result = Proxy::builder()
                    .conf(conf)
                    .session_info(info)
                    .address_a(client_addr)
                    .transport_a(client_stream)
                    .address_b(server_addr)
                    .transport_b(server_stream)
                    .sessions(sessions)
                    .subscriber_tx(subscriber_tx)
                    .disconnect_interest(None)
                    .build()
                    .select_dissector_and_forward()
                    .instrument(span.clone())
                    .await
                    .context("encountered a failure during WebSocket traffic proxying");

                if let Err(error) = result {
                    client_close_handle.server_error("proxy failure".to_owned()).await;
                    server_close_handle.server_error("proxy failure".to_owned()).await;
                    span.in_scope(|| {
                        error!(error = format!("{error:#}"), "WebSocket forwarding failure");
                    });
                } else {
                    client_close_handle.normal_close().await;
                    server_close_handle.normal_close().await;
                }
            }
        })
    } else {
        // 4.a Plain HTTP request forwarding using reqwest.

        let (parts, body) = request.into_parts();
        let body = reqwest::Body::wrap_stream(body.into_data_stream());
        let request = axum::http::Request::from_parts(parts, body);
        let request = reqwest::Request::try_from(request).map_err(HttpError::internal().err())?;

        // The query of the URL may hold a token.
        info!(
            method = %request.method(),
            target = %&request.url()[..url::Position::AfterPath],
            %dangerous_tls,
            "Forward HTTP request"
        );

        let client = if dangerous_tls { &*DANGEROUS_CLIENT } else { &*CLIENT };

        let response = client
            .execute(request)
            .await
            .map_err(|error| HttpError::bad_gateway().err()(error.without_url()))?;

        let status = response.status();
        if status.is_client_error() || status.is_server_error() {
            info!(%status, host = claims.target_host.host(), "Service responded with a failure HTTP status code");
        }

        // 4.b Convert the response into the expected type and return it.

        let response = Response::from(response);
        let (parts, body) = response.into_parts();
        let body = axum::body::Body::from_stream(body.into_data_stream());
        Response::from_parts(parts, body)
    };

    return Ok(response);

    // -- local helpers -- //

    struct Parameter<T>
    where
        T: FromStr,
    {
        header_name: &'static str,
        query_params_extractor: fn(&mut QueryParams) -> Option<T>,
    }

    impl<T> Parameter<T>
    where
        T: FromStr,
        T::Err: core::fmt::Display,
    {
        const fn new(header_name: &'static str, query_params_extractor: fn(&mut QueryParams) -> Option<T>) -> Self {
            Self {
                header_name,
                query_params_extractor,
            }
        }

        fn extract_opt(
            &self,
            query_params: &mut QueryParams,
            headers: &mut axum::http::HeaderMap,
        ) -> Result<Option<T>, HttpError> {
            let value = if let Some(value) = (self.query_params_extractor)(query_params) {
                value
            } else if let Some(value) = headers.remove(self.header_name) {
                let value = value
                    .to_str()
                    .with_context(|| format!("invalid UTF-16 value for header {}", self.header_name))
                    .map_err(HttpError::bad_request().err())?;
                T::from_str(value)
                    .map_err(|e| format!("failed to parse header {}: {}", self.header_name, e))
                    .map_err(HttpError::bad_request().err())?
            } else {
                return Ok(None);
            };

            Ok(Some(value))
        }

        fn extract(&self, query_params: &mut QueryParams, headers: &mut axum::http::HeaderMap) -> Result<T, HttpError> {
            let value = self.extract_opt(query_params, headers)?;
            let value = value
                .with_context(|| format!("query param or header missing for {}", self.header_name))
                .map_err(HttpError::bad_request().err())?;
            Ok(value)
        }
    }

    fn tokio_tungstenite_websocket_handle<S>(
        ws: tokio_tungstenite::WebSocketStream<S>,
        shutdown_signal: ShutdownSignal,
        keep_alive_interval: Duration,
    ) -> (
        impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        transport::CloseWebSocketHandle,
    )
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        use futures::SinkExt as _;

        let ws = transport::Shared::new(ws);

        let close_frame_handle = transport::spawn_websocket_sentinel_task(
            ws.shared().with(|message: transport::WsWriteMsg| {
                core::future::ready(Result::<_, tungstenite::Error>::Ok(match message {
                    transport::WsWriteMsg::Ping => tungstenite::Message::Ping(Bytes::new()),
                    transport::WsWriteMsg::Close(ws_close_frame) => {
                        tungstenite::Message::Close(Some(tungstenite::protocol::CloseFrame {
                            code: ws_close_frame.code.into(),
                            reason: ws_close_frame.message.into(),
                        }))
                    }
                }))
            }),
            crate::ws::KeepAliveShutdownSignal(shutdown_signal),
            keep_alive_interval,
        );

        (tokio_tungstenite_websocket_compat(ws), close_frame_handle)
    }

    fn tokio_tungstenite_websocket_compat<S>(stream: S) -> impl AsyncRead + AsyncWrite + Unpin + Send + 'static
    where
        S: futures::Stream<Item = Result<tungstenite::Message, tungstenite::Error>>
            + futures::Sink<tungstenite::Message, Error = tungstenite::Error>
            + Unpin
            + Send
            + 'static,
    {
        use futures::{SinkExt as _, StreamExt as _};

        let compat = stream
            .filter_map(|item| {
                let mapped = item
                    .map(|msg| match msg {
                        tungstenite::Message::Text(s) => Some(transport::WsReadMsg::Payload(Bytes::from(s))),
                        tungstenite::Message::Binary(data) => Some(transport::WsReadMsg::Payload(data)),
                        tungstenite::Message::Ping(_) | tungstenite::Message::Pong(_) => None,
                        tungstenite::Message::Close(_) => Some(transport::WsReadMsg::Close),
                        tungstenite::Message::Frame(_) => unreachable!("raw frames are never returned when reading"),
                    })
                    .transpose();

                std::future::ready(mapped)
            })
            .with(|item| {
                core::future::ready(Ok::<_, tungstenite::Error>(tungstenite::Message::Binary(Bytes::from(
                    item,
                ))))
            });

        transport::WsStream::new(compat)
    }
}
