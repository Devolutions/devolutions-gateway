use std::net::SocketAddr;
use std::time::Duration;

use mcp_proxy::{Config, McpProxy};

const DUMMY_REQUEST: &str = r#"{"jsonrpc": "2.0", "id": 1, "method": "x"}"#;
const HTTP_TEST_TIMEOUT: Duration = Duration::from_secs(5);

async fn spawn_http_server(
    body: String,
    status_line: &'static str,
    headers: &[(&str, &str)],
    delay: Option<Duration>,
) -> SocketAddr {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let addr = listener.local_addr().unwrap();

    let mut response = format!("{status_line}\r\n");
    for (k, v) in headers {
        response.push_str(&format!("{k}: {v}\r\n"));
    }
    response.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    response.push_str(&body);

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            // Read the HTTP request headers properly.
            let mut reader = BufReader::new(&mut stream);
            let mut content_length = 0;

            // Read HTTP headers.
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("Content-Length")
                {
                    content_length = value.trim().parse().unwrap_or(0);
                }
                if line.trim().is_empty() {
                    break;
                }
            }

            // Read the body if there is one.
            let mut body_buf = vec![0; content_length];
            if content_length > 0 {
                let _ = reader.read_exact(&mut body_buf).await;
            }

            if let Some(delay) = delay {
                println!("Server sleep for {delay:?}");
                tokio::time::sleep(delay).await;
            }

            println!("Server write response...");
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.flush().await;

            tokio::time::sleep(Duration::from_millis(50)).await;

            let _ = stream.shutdown().await;
            println!("Server shutdown...");
        }
    });

    addr
}

#[tokio::test]
async fn http_plain_json_ok() {
    let server_response = r#"{"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "ping"}]}}"#;
    let addr = spawn_http_server(
        server_response.to_owned(),
        "HTTP/1.1 200 OK",
        &[("Content-Type", "application/json")],
        None,
    )
    .await;

    let mut proxy = McpProxy::init(Config::http(format!("http://{addr}"), Some(HTTP_TEST_TIMEOUT)))
        .await
        .unwrap();

    let out = proxy
        .send_message(r#"{"jsonrpc": "2.0", "id": 1, "method": "tools/call"}"#)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.as_raw(), server_response);
}

// oracle: mutant Policy::none() is removed and McpProxy follows HTTP redirects
#[tokio::test]
async fn http_does_not_follow_redirects() -> anyhow::Result<()> {
    let target = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let location = format!("http://{}/redirect-target", target.local_addr()?);
    let source = spawn_http_server(String::new(), "HTTP/1.1 302 Found", &[("Location", &location)], None).await;
    let mut proxy = McpProxy::init(Config::http(format!("http://{source}/source"), Some(HTTP_TEST_TIMEOUT))).await?;

    match proxy.send_message(DUMMY_REQUEST).await {
        Err(mcp_proxy::SendError::Transient { source, .. }) => {
            assert!(
                format!("{source:#}").contains("MCP server returned status code 302"),
                "{source:#}"
            );
        }
        other => panic!("expected redirect status error, got: {other:?}"),
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err(),
        "redirect target must not receive a connection"
    );
    Ok(())
}

// oracle: mutant Config::with_proxy ignores the configured proxy URL
#[tokio::test]
async fn http_routes_through_configured_proxy() -> anyhow::Result<()> {
    let server_response = r#"{"jsonrpc":"2.0","id":1,"result":{"proxied":true}}"#;
    let proxy_addr = spawn_http_server(
        server_response.to_owned(),
        "HTTP/1.1 200 OK",
        &[("Content-Type", "application/json")],
        None,
    )
    .await;

    let mut proxy = McpProxy::init(
        Config::http("http://mcp.invalid/mcp", Some(HTTP_TEST_TIMEOUT))
            .with_proxy(Some(format!("http://{proxy_addr}"))),
    )
    .await?;

    let out = proxy
        .send_message(DUMMY_REQUEST)
        .await
        .expect("request succeeds via proxy")
        .expect("response present");
    assert_eq!(out.as_raw(), server_response);
    Ok(())
}

// oracle: reference algesten/ureq@ba4555d54fd72e16fc737f7e8fcc812efb131260:src/response.rs, INTO_STRING_LIMIT
#[tokio::test]
async fn http_accepts_ten_mib_response() {
    let mut body = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#.to_owned();
    body.push_str(&" ".repeat(10 * 1024 * 1024 - body.len()));
    let addr = spawn_http_server(body, "HTTP/1.1 200 OK", &[("Content-Type", "application/json")], None).await;
    let mut proxy = McpProxy::init(Config::http(format!("http://{addr}"), Some(HTTP_TEST_TIMEOUT)))
        .await
        .unwrap();

    let out = proxy.send_message(DUMMY_REQUEST).await.unwrap().unwrap();
    assert_eq!(out.as_raw().len(), 10 * 1024 * 1024);
}

// oracle: reference algesten/ureq@ba4555d54fd72e16fc737f7e8fcc812efb131260:src/response.rs, INTO_STRING_LIMIT
#[tokio::test]
async fn http_rejects_responses_over_ten_mib() {
    let mut body = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#.to_owned();
    body.push_str(&" ".repeat(10 * 1024 * 1024 + 1 - body.len()));
    let addr = spawn_http_server(body, "HTTP/1.1 200 OK", &[], None).await;
    let mut proxy = McpProxy::init(Config::http(format!("http://{addr}"), Some(HTTP_TEST_TIMEOUT)))
        .await
        .unwrap();

    match proxy.send_message(DUMMY_REQUEST).await {
        Err(mcp_proxy::SendError::Transient { source, .. }) => {
            assert!(
                format!("{source:#}").contains("MCP response exceeds 10485760 bytes"),
                "{source:#}"
            );
        }
        other => panic!("expected oversized-response error, got: {other:?}"),
    }
}

#[tokio::test]
async fn http_sse_with_data() {
    let server_response = r#"{"result": {"ok": true}}"#;
    let sse = format!("event: message\r\ndata: {server_response}\r\n\r\n");
    let addr = spawn_http_server(sse, "HTTP/1.1 200 OK", &[("Content-Type", "text/event-stream")], None).await;

    let mut proxy = McpProxy::init(Config::http(format!("http://{addr}"), Some(HTTP_TEST_TIMEOUT)))
        .await
        .unwrap();

    let out = proxy.send_message(DUMMY_REQUEST).await.unwrap().unwrap();
    assert_eq!(out.as_raw(), server_response);
}

#[tokio::test]
async fn http_sse_no_data_found_error() {
    let addr = spawn_http_server(String::new(), "HTTP/1.1 200 OK", &[], None).await;

    let mut proxy = McpProxy::init(Config::http(format!("http://{addr}"), Some(HTTP_TEST_TIMEOUT)))
        .await
        .unwrap();

    let result = proxy
        .send_message(r#"{"jsonrpc": "2.0", "method": "x"}"#)
        .await
        .unwrap();
    assert!(result.is_none());
}

#[tokio::test]
async fn http_notification() {
    let sse = "event: message\nretry: 1000\n\n".to_owned();
    let addr = spawn_http_server(sse, "HTTP/1.1 200 OK", &[("Content-Type", "text/event-stream")], None).await;

    let mut proxy = McpProxy::init(Config::http(format!("http://{addr}"), Some(HTTP_TEST_TIMEOUT)))
        .await
        .unwrap();

    // HTTP errors are now returned as Err(ForwardError::Transient { message, .. }).
    match proxy.send_message(DUMMY_REQUEST).await {
        Err(mcp_proxy::SendError::Transient { message, .. }) => {
            let msg = message.expect("should have error message");
            assert!(msg.as_raw().contains("no data found in SSE response"));
        }
        other => panic!("expected transient error with message, got: {other:?}"),
    }
}

#[tokio::test]
async fn http_timeout_triggers() {
    // Server responds after 100ms but client timeout is 50ms.
    let addr = spawn_http_server(
        "{\"result\":{}}".to_owned(),
        "HTTP/1.1 200 OK",
        &[("Content-Type", "application/json")],
        Some(Duration::from_millis(100)),
    )
    .await;

    let mut proxy = McpProxy::init(Config::http(format!("http://{addr}"), Some(Duration::from_millis(50))))
        .await
        .unwrap();

    // HTTP errors are now returned as Err(ForwardError::Transient { message, .. }).
    match proxy.send_message(DUMMY_REQUEST).await {
        Err(mcp_proxy::SendError::Transient { message, source }) => {
            let msg = message.expect("should have error message");
            // HTTP client error text varies; assert on the added context.
            assert!(msg.as_raw().contains("\"code\":-32099"));
            assert!(msg.as_raw().contains("failed to send request to MCP server"));
            // Also verify the source error contains timeout info.
            assert!(format!("{source:#}").contains("failed to send request to MCP server"));
        }
        other => panic!("expected transient error with message, got: {other:?}"),
    }
}

#[tokio::test]
async fn stdio_round_trip_json_line() {
    let (_dir_guard, command) = make_stdio_helper_script();
    let mut proxy = McpProxy::init(Config::spawn_process(command)).await.unwrap();

    // For Process transport: forward_request() writes, read_message() reads
    let response = proxy.send_message(DUMMY_REQUEST).await.unwrap();
    assert!(
        response.is_none(),
        "process transport does not return the response immediately"
    );

    let out = proxy.read_message().await.unwrap();
    assert_eq!(out.as_raw(), r#"{"jsonrpc":"2.0","result":{"ok":true}}"#);

    fn make_stdio_helper_script() -> (tempfile::TempDir, String) {
        let dir = tempfile::TempDir::new().unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            let path = dir.path().join("stdio_echo.sh");
            let script = r#"#!/bin/sh
# read line-by-line; ignore input, always reply a single JSON-RPC envelope per line
while IFS= read -r line; do
  printf '%s\n' '{"jsonrpc":"2.0","result":{"ok":true}}'
done
"#;
            std::fs::write(&path, script).unwrap();
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
            (dir, path.to_string_lossy().into_owned())
        }

        #[cfg(windows)]
        {
            let path = dir.path().join("stdio_echo.bat");
            let script = r#"@echo off
:loop
set /p line=
echo {"jsonrpc":"2.0","result":{"ok":true}}
goto loop
"#;
            std::fs::write(&path, script).unwrap();
            (dir, path.to_string_lossy().into_owned())
        }
    }
}
