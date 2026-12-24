use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::ws::WebSocket;
use axum::extract::{ConnectInfo, State, WebSocketUpgrade};
use axum::response::Response;
use devolutions_gateway_task::ShutdownSignal;
use tracing::Instrument as _;

use crate::DgwState;
use crate::client_left::{MarkedClient, client_left};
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
        agent_tunnel_handle,
        ..
    }): State<DgwState>,
    JmuxToken(claims): JmuxToken,
    ConnectInfo(source_addr): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
) -> Result<Response, HttpError> {
    let response = ws.on_upgrade(move |ws| {
        handle_socket(
            ws,
            shutdown_signal,
            sessions,
            subscriber_tx,
            traffic_audit_handle,
            agent_tunnel_handle,
            claims,
            source_addr,
            Duration::from_secs(conf_handle.get_conf().debug.ws_keep_alive_interval),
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
    agent_tunnel_handle: Option<std::sync::Arc<agent_tunnel::AgentTunnelHandle>>,
    claims: JmuxTokenClaims,
    source_addr: SocketAddr,
    keep_alive_interval: Duration,
) {
    let crate::ws::HandledWebSocket {
        stream, close_handle, ..
    } = crate::ws::handle_with_closing_handshake(
        ws,
        crate::ws::KeepAliveShutdownSignal(shutdown_signal),
        keep_alive_interval,
    );

    let session_id = claims.jet_aid;
    let result = crate::jmux::handle(
        MarkedClient(stream),
        claims,
        sessions,
        subscriber_tx,
        traffic_audit_handle,
        agent_tunnel_handle,
    )
    .instrument(info_span!("jmux", client = %source_addr, %session_id))
    .await;

    if let Err(error) = result {
        if client_left(&error) {
            info!(client = %source_addr, reason = format!("{error:#}"), "JMUX tunnel ended abruptly");
            close_handle.normal_close().await;
            return;
        }
        error!(client = %source_addr, error = format!("{error:#}"), "JMUX failure");
        close_handle.server_error("JMUX failure".to_owned()).await;
    } else {
        close_handle.normal_close().await;
    }
}
