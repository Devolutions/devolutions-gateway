use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{ConnectInfo, State, WebSocketUpgrade};
use axum::response::Response;
use tracing::Instrument as _;

use crate::DgwState;
use crate::client_left::{MarkedClient, client_left};
use crate::http::HttpError;

/// WebSocket route of the clean path handshake.
///
/// The token travels inside the request PDU, so the upgrade itself is not authorized.
/// See `docs/CONTRACT.clean-path.md`.
pub async fn handler(
    State(state): State<DgwState>,
    ConnectInfo(source_addr): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
) -> Result<Response, HttpError> {
    let span = tracing::Span::current();

    let response = ws.on_upgrade(move |ws| {
        async move {
            let conf = state.conf_handle.get_conf();

            let crate::ws::HandledWebSocket {
                stream, close_handle, ..
            } = crate::ws::handle_binary(
                ws,
                crate::ws::KeepAliveShutdownSignal(state.shutdown_signal.clone()),
                Duration::from_secs(conf.debug.ws_keep_alive_interval),
            );

            let result = crate::clean_path::handle(
                crate::clean_path::CleanPathContext {
                    conf,
                    token_cache: state.token_cache,
                    jrl: state.jrl,
                    sessions: state.sessions,
                    subscriber_tx: state.subscriber_tx,
                    active_recordings: state.recordings.active_recordings,
                    provisioning: state.provisioning,
                    synthetic_kdc_registry: state.synthetic_kdc_registry,
                    agent_tunnel_handle: state.agent_tunnel_handle,
                    traffic_audit_handle: state.traffic_audit_handle,
                },
                MarkedClient(stream),
                source_addr,
            )
            .await;

            match result {
                Ok(()) => close_handle.normal_close().await,
                Err(error) if client_left(&error) => {
                    close_handle.normal_close().await;
                    info!(client = %source_addr, reason = format!("{error:#}"), "Clean path session ended abruptly");
                }
                Err(error) => {
                    close_handle.server_error("clean path failure".to_owned()).await;
                    error!(client = %source_addr, error = format!("{error:#}"), "Clean path failure");
                }
            }
        }
        .instrument(span)
    });

    Ok(response)
}
