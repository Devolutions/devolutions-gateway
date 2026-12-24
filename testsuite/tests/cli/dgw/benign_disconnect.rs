//! Tests for benign client disconnect handling.
//!
//! These tests verify that common client disconnects (e.g., health checks, aborted
//! connections) are logged at DEBUG level instead of ERROR.
//!
//! Note: HTTPS disconnect handling is implemented in handle_https_peer and uses the same
//! benign disconnect detection logic. However, testing HTTPS requires TLS configuration
//! which is not included in the default test setup.

use std::time::Duration;

use anyhow::Context as _;
use rstest::rstest;
use testsuite::dgw_config::{DgwConfig, VerbosityProfile};
use testsuite::loopback;
use tokio::io::AsyncWriteExt;

use super::clean_path::TIMEOUT;
use super::jet_fwd::{SESSION_ID, unsigned_token};
use super::preflight::start_gateway_with_logs;

/// Test that benign HTTP disconnects log DEBUG, not ERROR.
///
/// Tests various scenarios where clients disconnect without error:
/// - Connecting and immediately closing (e.g., health checks, port scanners)
/// - Sending partial request then closing (e.g., aborted browser requests)
/// - Resetting the connection in both cases (e.g., lost networks, killed programs)
#[rstest]
#[case::connect_and_close(None, false)]
#[case::connect_and_reset(None, true)]
#[case::abort_mid_request(Some("GET /jet/health HTTP/1.1\r\nHost: localhost\r\n".as_bytes()), false)]
#[case::reset_mid_request(Some("GET /jet/health HTTP/1.1\r\nHost: localhost\r\n".as_bytes()), true)]
#[tokio::test]
async fn benign_http_disconnect(#[case] payload: Option<&[u8]>, #[case] reset: bool) -> anyhow::Result<()> {
    // 1) Start the gateway with DEBUG logging.
    let config_handle = DgwConfig::builder()
        .disable_token_validation(true)
        .verbosity_profile(VerbosityProfile::DEBUG)
        .build()
        .init()
        .context("init config")?;

    let (mut process, log_handle) = start_gateway_with_logs(&config_handle).await?;

    // 2) Connect to HTTP port.
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", config_handle.http_port()))
        .await
        .context("failed to connect to HTTP port")?;

    // 3) Send payload if provided.
    if let Some(data) = payload {
        stream.write_all(data).await.context("failed to send payload")?;
    }

    // 4) Close or reset the connection, once the Gateway reads from it.
    tokio::time::sleep(Duration::from_millis(500)).await;
    if reset {
        stream.set_zero_linger()?;
    }
    drop(stream);

    // Wait a bit for the log to be written.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // 5) Stop the gateway and collect logs.
    let _ = process.start_kill();
    let log_lines = tokio::time::timeout(Duration::from_secs(5), log_handle)
        .await
        .context("timeout waiting for the logs")?
        .context("wait for log collection")?;
    let _ = process.wait().await;

    // 6) Verify there are logs, but no ERROR logs about "HTTP server" or "handle_http_peer failed".
    let has_error = log_lines.iter().any(|line| {
        line.contains("ERROR") && (line.contains("HTTP server") || line.contains("handle_http_peer failed"))
    });

    assert!(
        log_lines.iter().any(|line| line.contains("DEBUG")),
        "the logs are missing"
    );
    assert!(
        !has_error,
        "Expected no ERROR logs for benign HTTP disconnect, but found one"
    );

    Ok(())
}

// oracle: RFC 6455 §7.1.7: a peer may lose its connection without a close frame; it is no fault of the Gateway
#[rstest]
#[tokio::test]
async fn a_websocket_client_that_vanishes_at_once_is_not_logged_as_an_error(
    #[values("/jet/cleanpath", "/jet/rdp", "/jet/jmux")] path: &str,
    #[values(false, true)] reset: bool,
) -> anyhow::Result<()> {
    let config_handle = DgwConfig::builder()
        .disable_token_validation(true)
        .build()
        .init()
        .context("init config")?;
    let (mut process, log_handle) = start_gateway_with_logs(&config_handle).await?;
    let port = config_handle.http_port();
    let token = unsigned_token(
        "JMUX",
        &serde_json::json!({
            "dst_hst": "tcp://127.0.0.1:0",
            "exp": 9999999999u64,
            "jet_aid": SESSION_ID,
            "jet_ap": "unknown",
            "jet_rec": "none",
            "jti": uuid::Uuid::new_v4().to_string(),
            "nbf": 0,
        }),
    );
    let stream = loopback::connect(port).await?;
    let url = format!("ws://127.0.0.1:{port}{path}?token={token}");
    let (ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::client_async(url, stream)).await??;

    let stream = ws.into_inner();
    if reset {
        stream.set_zero_linger()?;
    }
    drop(stream);

    // The Gateway logs it at once.
    tokio::time::sleep(Duration::from_secs(1)).await;
    process.start_kill()?;
    let log_lines = tokio::time::timeout(TIMEOUT, log_handle).await??;
    let errors: Vec<_> = log_lines.iter().filter(|line| line.contains("ERROR")).collect();
    anyhow::ensure!(
        log_lines.iter().any(|line| line.contains(path)),
        "the client is not in the logs"
    );
    anyhow::ensure!(errors.is_empty(), "{errors:#?}");
    Ok(())
}
