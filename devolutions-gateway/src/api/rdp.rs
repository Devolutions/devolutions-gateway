use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::WebSocket;
use axum::extract::{ConnectInfo, State, WebSocketUpgrade};
use axum::response::Response;
use devolutions_gateway_task::ShutdownSignal;
use tracing::Instrument as _;

use crate::DgwState;
use crate::client_left::{MarkedClient, client_left};
use crate::config::Conf;
use crate::http::HttpError;
use crate::recording::ActiveRecordings;
use crate::session::SessionMessageSender;
use crate::subscriber::SubscriberSender;
use crate::token::{CurrentJrl, TokenCache};

pub async fn handler(
    State(DgwState {
        conf_handle,
        token_cache,
        jrl,
        sessions,
        subscriber_tx,
        recordings,
        shutdown_signal,
        provisioning,
        synthetic_kdc_registry,
        agent_tunnel_handle,
        ..
    }): State<DgwState>,
    ConnectInfo(source_addr): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
) -> Result<Response, HttpError> {
    let conf = conf_handle.get_conf();
    let span = tracing::Span::current();

    let response = ws.on_upgrade(move |ws| {
        handle_socket(
            ws,
            conf,
            token_cache,
            jrl,
            sessions,
            shutdown_signal,
            subscriber_tx,
            recordings.active_recordings,
            source_addr,
            provisioning,
            synthetic_kdc_registry,
            agent_tunnel_handle,
        )
        .instrument(span)
    });

    Ok(response)
}

#[allow(clippy::too_many_arguments)]
async fn handle_socket(
    ws: WebSocket,
    conf: Arc<Conf>,
    token_cache: Arc<TokenCache>,
    jrl: Arc<CurrentJrl>,
    sessions: SessionMessageSender,
    shutdown_signal: ShutdownSignal,
    subscriber_tx: SubscriberSender,
    active_recordings: Arc<ActiveRecordings>,
    source_addr: SocketAddr,
    provisioning: crate::provisioning::ProvisioningStore,
    synthetic_kdc_registry: crate::credential_injection::SyntheticKdcRegistry,
    agent_tunnel_handle: Option<Arc<agent_tunnel::AgentTunnelHandle>>,
) {
    let crate::ws::HandledWebSocket {
        stream, close_handle, ..
    } = crate::ws::handle_with_closing_handshake(
        ws,
        crate::ws::KeepAliveShutdownSignal(shutdown_signal),
        Duration::from_secs(conf.debug.ws_keep_alive_interval),
    );

    let result = crate::rd_clean_path::handle(
        MarkedClient(stream),
        source_addr,
        conf,
        &token_cache,
        &jrl,
        sessions,
        subscriber_tx,
        &active_recordings,
        &provisioning,
        &synthetic_kdc_registry,
        agent_tunnel_handle,
    )
    .await;

    if let Err(error) = result {
        if client_left(&error) {
            info!(client = %source_addr, reason = format!("{error:#}"), "RDP session ended abruptly");
            close_handle.normal_close().await;
            return;
        }
        error!(client = %source_addr, error = format!("{error:#}"), "RDP failure");
        close_handle.server_error("forwarding failure".to_owned()).await;
    } else {
        close_handle.normal_close().await;
    }
}
