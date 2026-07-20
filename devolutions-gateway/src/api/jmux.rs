use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::WebSocket;
use axum::extract::{ConnectInfo, State, WebSocketUpgrade};
use axum::response::Response;
use devolutions_gateway_task::ShutdownSignal;
use tracing::Instrument as _;

use crate::DgwState;
use crate::config::Conf;
use crate::credential_injection_kdc::CredentialService;
use crate::extract::JmuxToken;
use crate::http::HttpError;
use crate::session::SessionMessageSender;
use crate::subscriber::SubscriberSender;
use crate::token::JmuxTokenClaims;
use crate::traffic_audit::TrafficAuditHandle;

pub async fn handler(
    State(DgwState {
        sessions,
        subscriber_tx,
        shutdown_signal,
        conf_handle,
        traffic_audit_handle,
        credentials,
        agent_tunnel_handle,
        ..
    }): State<DgwState>,
    JmuxToken(claims): JmuxToken,
    ConnectInfo(source_addr): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
) -> Result<Response, HttpError> {
    let conf = conf_handle.get_conf();
    let keep_alive_interval = Duration::from_secs(conf.debug.ws_keep_alive_interval);

    let response = ws.on_upgrade(move |ws| {
        handle_socket(
            ws,
            shutdown_signal,
            sessions,
            subscriber_tx,
            traffic_audit_handle,
            claims,
            credentials,
            conf,
            source_addr,
            keep_alive_interval,
            agent_tunnel_handle,
        )
    });

    Ok(response)
}

#[expect(
    clippy::too_many_arguments,
    reason = "function needs access to multiple independent system components; grouping would be artificial"
)]
async fn handle_socket(
    ws: WebSocket,
    shutdown_signal: ShutdownSignal,
    sessions: SessionMessageSender,
    subscriber_tx: SubscriberSender,
    traffic_audit_handle: TrafficAuditHandle,
    claims: JmuxTokenClaims,
    credentials: CredentialService,
    conf: Arc<Conf>,
    source_addr: SocketAddr,
    keep_alive_interval: Duration,
    agent_tunnel_handle: Option<Arc<agent_tunnel::AgentTunnelHandle>>,
) {
    let (stream, close_handle) = crate::ws::handle(
        ws,
        crate::ws::KeepAliveShutdownSignal(shutdown_signal),
        keep_alive_interval,
    );

    let session_id = claims.jet_aid;
    let result = crate::jmux::handle(
        stream,
        claims,
        conf,
        source_addr,
        credentials,
        sessions,
        subscriber_tx,
        traffic_audit_handle,
        agent_tunnel_handle,
    )
    .instrument(info_span!("jmux", client = %source_addr, %session_id))
    .await;

    if let Err(error) = result {
        close_handle.server_error("JMUX failure".to_owned()).await;
        error!(client = %source_addr, error = format!("{error:#}"), "JMUX failure");
    } else {
        close_handle.normal_close().await;
    }
}
