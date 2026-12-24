//! Preflight API security tests.
//!
//! These tests verify that the preflight API properly redacts sensitive data
//! (passwords) when logging debug information for provision-credentials requests.

use anyhow::Context as _;
use testsuite::cli::{dgw_tokio_cmd, wait_for_tcp_port};
use testsuite::dgw_config::{DgwConfig, DgwConfigHandle, VerbosityProfile};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Child;

/// Test scope token with gateway.preflight scope.
///
/// Token validation is disabled in tests, so the signature is fake.
/// - Header: `{"typ":"JWT","alg":"RS256"}`
/// - Payload: `{"type":"scope","jti":"...","scope":"gateway.preflight",...}`
const PREFLIGHT_SCOPE_TOKEN: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJ0eXBlIjoic2NvcGUiLCJqdGkiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDIiLCJpYXQiOjE3MzM2Njk5OTksImV4cCI6MzMzMTU1MzU5OSwibmJmIjoxNzMzNjY5OTk5LCJzY29wZSI6ImdhdGV3YXkucHJlZmxpZ2h0In0.aW52YWxpZC1zaWduYXR1cmUtYnV0LXZhbGlkYXRpb24tZGlzYWJsZWQ";

/// Starts a gateway instance and returns the process and a handle to collect stdout.
///
/// The gateway is configured with DEBUG logging enabled to capture preflight operation logs.
/// Stdout is collected in a background task and returned when the handle is awaited.
pub(super) async fn start_gateway_with_logs(
    config_handle: &DgwConfigHandle,
) -> anyhow::Result<(Child, tokio::task::JoinHandle<Vec<String>>)> {
    let mut process = dgw_tokio_cmd()
        .env("DGATEWAY_CONFIG_PATH", config_handle.config_dir())
        .env("RUST_LOG", "devolutions_gateway=debug")
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to start Devolutions Gateway")?;

    let stdout = process.stdout.take().context("failed to take stdout")?;
    let stdout_handle = tokio::spawn(async move {
        let mut stdout_reader = BufReader::new(stdout);
        let mut lines = Vec::new();
        let mut line_buf = String::new();
        loop {
            match stdout_reader.read_line(&mut line_buf).await {
                Ok(0) => break,
                Ok(_) => {
                    lines.push(line_buf.clone());
                    line_buf.clear();
                }
                Err(_) => break,
            }
        }
        lines
    });

    wait_for_tcp_port(&mut process, config_handle.http_port()).await?;

    Ok((process, stdout_handle))
}

/// Sends a provision-credentials preflight request containing the given password.
///
/// The request includes both proxy and target credentials with the test password.
/// This function only sends the request; it does not wait for or validate the response.
async fn send_provision_credentials_request(http_port: u16, test_password: &str) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt;

    let request_body = serde_json::json!([{
        "id": "00000000-0000-0000-0000-000000000001",
        "kind": "provision-credentials",
        "token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJqdGkiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDEiLCJpYXQiOjE3MzM2Njk5OTksImV4cCI6MzMzMTU1MzU5OSwibmJmIjoxNzMzNjY5OTk5LCJzY29wZSI6ImdhdGV3YXkucHJlZmxpZ2h0In0.invalid-signature",
        "proxy_credential": {
            "kind": "username-password",
            "username": "proxy-user",
            "password": test_password
        },
        "target_credential": {
            "kind": "username-password",
            "username": "target-user",
            "password": test_password
        },
        "time_to_live": 300
    }]);

    let body = request_body.to_string();
    let http_request = format!(
        "POST /jet/preflight HTTP/1.1\r\n\
         Host: 127.0.0.1:{http_port}\r\n\
         Content-Type: application/json\r\n\
         Authorization: Bearer {PREFLIGHT_SCOPE_TOKEN}\r\n\
         Content-Length: {}\r\n\
         \r\n\
         {}",
        body.len(),
        body
    );

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", http_port))
        .await
        .context("failed to connect to gateway")?;

    stream
        .write_all(http_request.as_bytes())
        .await
        .context("failed to send HTTP request")?;

    stream.flush().await.context("failed to flush stream")?;

    // Read response to ensure the request is fully processed before closing the connection.
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let _ = reader.read_line(&mut line).await;

    Ok(())
}

// oracle: reference `str` slicing, which panics inside a character: `é` takes bytes 511 and 512 of the path
#[tokio::test]
async fn a_long_path_that_is_not_ascii_gets_an_answer() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let config_handle = DgwConfig::builder().build().init().context("init config")?;
    let (_process, _logs) = start_gateway_with_logs(&config_handle).await?;
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", config_handle.http_port())).await?;

    let request = format!(
        "GET /{}é HTTP/1.1\r\nHost: gateway\r\nConnection: close\r\n\r\n",
        "a".repeat(510)
    );
    stream.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .context("no answer")??;

    let response = String::from_utf8_lossy(&response);
    // The path names no route; which refusal that gets does not matter here.
    assert!(response.starts_with("HTTP/1.1 4"), "unexpected answer: {response}");
    Ok(())
}

/// Test that passwords in provision-credentials requests are redacted in logs.
///
/// This test:
/// 1. Starts the gateway with DEBUG logging enabled
/// 2. Sends a provision-credentials request with a test password
/// 3. Stops the gateway and collects logs
/// 4. Verifies the password does not appear in cleartext
/// 5. Verifies "***REDACTED***" appears instead
#[tokio::test]
async fn provision_credentials_passwords_not_logged() -> anyhow::Result<()> {
    const TEST_PASSWORD: &str = "super-secret-test-password-12345";

    // 1) Start the gateway with DEBUG logging.
    let config_handle = DgwConfig::builder()
        .disable_token_validation(true)
        .verbosity_profile(VerbosityProfile::DEBUG)
        .build()
        .init()
        .context("init config")?;

    let (mut process, stdout_handle) = start_gateway_with_logs(&config_handle).await?;

    // 2) Send the preflight request with test password.
    send_provision_credentials_request(config_handle.http_port(), TEST_PASSWORD)
        .await
        .context("send provision credentials request")?;

    // Allow time for the request to be logged.
    tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;

    // 3) Stop the gateway and collect logs.
    let _ = process.start_kill();
    let stdout_lines = tokio::time::timeout(tokio::time::Duration::from_secs(5), stdout_handle)
        .await
        .context("timeout waiting for stdout")?
        .context("wait for stdout collection")?;
    let _ = process.wait().await;

    let stdout_output = stdout_lines.join("");

    // Verify logging occurred.
    assert!(
        stdout_output.contains("Preflight operations"),
        "expected preflight logging to occur"
    );

    // 4) Verify the password does not appear in cleartext.
    assert!(
        !stdout_output.contains(TEST_PASSWORD),
        "password '{}' found in logs (should be redacted)",
        TEST_PASSWORD
    );

    // The association token authorizes whoever reads it in the log.
    assert!(
        !stdout_output.contains("invalid-signature"),
        "the association token must be redacted in the logs"
    );

    // 5) Verify redaction marker appears.
    assert!(
        stdout_output.contains("***REDACTED***"),
        "expected '***REDACTED***' to appear in logs"
    );

    Ok(())
}

// oracle: the association token authorizes whoever reads it in the log
#[rstest::rstest]
#[tokio::test]
async fn the_token_of_a_session_is_not_logged(
    #[values(VerbosityProfile::DEBUG, VerbosityProfile::ALL)] verbosity_profile: VerbosityProfile,
) -> anyhow::Result<()> {
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let token = super::jet_fwd::unsigned_token(
        "ASSOCIATION",
        &serde_json::json!({
            "dst_hst": target.local_addr()?.to_string(),
            "exp": 9999999999u64,
            "jet_aid": super::jet_fwd::SESSION_ID,
            "jet_ap": "unknown",
            "jet_cm": "fwd",
            "jet_rec": "none",
            "jti": uuid::Uuid::new_v4().to_string(),
            "nbf": 0,
        }),
    );
    let config_handle = DgwConfig::builder()
        .disable_token_validation(true)
        .verbosity_profile(verbosity_profile)
        .build()
        .init()
        .context("init config")?;
    let (mut process, stdout_handle) = start_gateway_with_logs(&config_handle).await?;
    let http_port = config_handle.http_port();

    let forward = super::jet_fwd::websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{}?token={token}",
        super::jet_fwd::SESSION_ID
    ))
    .await?;
    let (_forwarded, _) = target.accept().await?;
    let clean_path = super::clean_path::session_stream(http_port, &token).await?;
    let (_clean, _) = target.accept().await?;
    drop((forward, clean_path));

    let _ = process.start_kill();
    let logs = stdout_handle.await.context("wait for stdout collection")?.join("");
    assert!(logs.contains(super::jet_fwd::SESSION_ID), "no session in the logs");
    let (claims, _) = token.rsplit_once('.').expect("claims");
    let lines = logs.lines().filter(|line| line.contains(claims)).collect::<Vec<_>>();
    assert!(lines.is_empty(), "the token is in the logs: {lines:#?}");
    Ok(())
}
