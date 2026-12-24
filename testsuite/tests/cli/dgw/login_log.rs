//! What the log holds of the logins that go through the Gateway, with every record enabled.

use anyhow::Context as _;
use base64::Engine as _;
use base64::prelude::BASE64_STANDARD_NO_PAD;
use testsuite::dgw_config::{DgwConfig, ProxyMode, SubscriberConfig};
use testsuite::http::HttpRequestCapture;
use testsuite::loopback;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

use super::clean_path::{
    PROXY_PASSWORD, TARGET_PASSWORD, TIMEOUT, rdp_logins_over_tcp, winrm_queries_with_credssp_and_kerberos,
};
use super::jet_fwd::{SESSION_ID, unsigned_token};
use super::preflight::start_gateway_with_logs;
use super::session_end::{PROTOCOLS, Relay, Route, connect};

/// `secret` in the forms a log can give bytes: text, lists of numbers, hexadecimal and base64.
fn forms(secret: &[u8]) -> Vec<String> {
    let list = |format: fn(&u8) -> String| secret.iter().map(format).collect::<Vec<_>>();
    let mut forms = vec![
        String::from_utf8_lossy(secret).into_owned(),
        list(u8::to_string).join(", "),
        list(|byte| format!("{byte:x}")).join(", "),
        list(|byte| format!("{byte:02x}")).join(", "),
        list(|byte| format!("{byte:02x}")).concat(),
        list(|byte| format!("{byte:02X}")).concat(),
    ];
    // The characters that depend on `secret` alone, for each of its positions in a group of three bytes.
    for (before, start) in [(0, 0), (1, 2), (2, 3)] {
        let encoded = BASE64_STANDARD_NO_PAD.encode([&vec![0; before], secret].concat());
        let end = (before + secret.len()) * 8 / 6;
        forms.push(encoded[start..end].to_owned());
    }
    forms
}

/// Sends a request with secrets through `/jet/fwd/http` and returns once the Gateway has answered.
async fn forward_http(http_port: u16, scheme: &str) -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let target = format!("{scheme}://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(socket.read_u8().await?);
        }
        let request = String::from_utf8(request)?;
        let key = request
            .lines()
            .filter_map(|line| line.split_once(": "))
            .find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"));
        let response = if let Some((_, key)) = key {
            let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: {accept}\r\nset-cookie: a=cookie-secret\r\n\r\n"
            )
        } else {
            "HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nset-cookie: a=cookie-secret\r\n\r\n".to_owned()
        };
        socket.write_all(response.as_bytes()).await?;
        anyhow::Ok(request)
    });
    let token = unsigned_token(
        "BRIDGE",
        &serde_json::json!({ "target_host": target, "jet_aid": SESSION_ID, "nbf": 0, "exp": 9999999999u64 }),
    );
    let mut request = loopback::http_client()
        .get(format!("http://127.0.0.1:{http_port}/jet/fwd/http/{SESSION_ID}"))
        .bearer_auth(token)
        .header("cookie", "a=cookie-secret")
        .header("Dgw-Request-Target", "GET /path?token=query-secret");
    if scheme == "ws" {
        request = request
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
    }
    let response = tokio::time::timeout(TIMEOUT, request.send()).await??;

    let forwarded = tokio::time::timeout(TIMEOUT, server).await???;
    anyhow::ensure!(forwarded.contains("query-secret") && forwarded.contains("cookie-secret"));
    let expected = if scheme == "ws" { 101 } else { 403 };
    anyhow::ensure!(response.status().as_u16() == expected, "{response:?}");
    Ok(())
}

// oracle: the password and the tokens log in whoever reads them, and the login messages let them guess the password
#[tokio::test(flavor = "multi_thread")]
async fn logins_stay_out_of_a_log_with_every_record() -> anyhow::Result<()> {
    let capture = HttpRequestCapture::bind().await?;
    let config = DgwConfig::builder()
        .disable_token_validation(true)
        .enable_unstable(true)
        .log_directives("trace,sspi=trace,tungstenite=trace,devolutions_gateway=trace".to_owned())
        .subscriber(
            SubscriberConfig::builder()
                .url(format!("{}?key=query-secret", capture.url()))
                .token("subscriber-secret")
                .build(),
        )
        .proxy_mode(ProxyMode::Off)
        .build()
        .init()?;
    let (mut process, stdout) = start_gateway_with_logs(&config).await?;
    let http_port = config.http_port();

    for protocol in PROTOCOLS {
        for route in [Route::Forward, Route::CleanPath] {
            let (port, _target) = protocol.target().await?;
            let target = Relay::start(port).await?;
            let stream = connect(http_port, http_port, route, protocol, &target).await?;
            tokio::time::timeout(TIMEOUT, Box::pin(protocol.log_in(stream, &target)))
                .await?
                .with_context(|| format!("{protocol:?} over {route:?}"))?;
        }
    }
    winrm_queries_with_credssp_and_kerberos(http_port).await?;
    rdp_logins_over_tcp(&config).await?;
    forward_http(http_port, "http").await?;
    forward_http(http_port, "ws").await?;
    capture.receive().await?;

    process.start_kill()?;
    let log = stdout.await?;
    assert!(
        log.iter().any(|line| line.contains("TRACE")),
        "the log has every record"
    );
    let utf16 = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    let mut secrets = [
        PROXY_PASSWORD,
        TARGET_PASSWORD,
        "query-secret",
        "cookie-secret",
        "subscriber-secret",
    ]
    .into_iter()
    .flat_map(|secret| [forms(secret.as_bytes()), forms(&utf16(secret))].concat())
    .collect::<Vec<_>>();
    // Login messages: NTLM ones, and Kerberos ones, which name this service. The name alone is no secret.
    secrets.extend(forms(b"NTLMSSP\0"));
    secrets.extend(forms(b"krbtgt").into_iter().skip(1));
    // The signature of the tokens of the tests.
    secrets.push(".ZHVtbXk".to_owned());
    let found = log
        .iter()
        .filter(|line| secrets.iter().any(|secret| line.contains(secret)))
        .map(|line| line.chars().take(600).collect::<String>())
        .collect::<Vec<_>>();
    assert!(
        found.is_empty(),
        "{} lines: {:#?}",
        found.len(),
        &found[..found.len().min(12)]
    );
    Ok(())
}
