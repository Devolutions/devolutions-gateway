//! Clean path handshake on `/jet/cleanpath`, as `docs/CONTRACT.clean-path.md` specifies it.

use std::io::{Read as _, Write as _};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use base64::prelude::*;
use futures_util::{SinkExt as _, StreamExt as _};
use rstest::rstest;
use testsuite::cli::{dgw_tokio_cmd, wait_for_tcp_port};
use testsuite::dgw_config::{DgwConfig, DgwConfigHandle};
use testsuite::loopback;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Child;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;
use tokio_tungstenite::tungstenite::Message;

const SESSION_ID: &str = "3a6c2f7e-1d0b-4c5e-9a8f-2b7d6e4c1a90";
/// Tells a hang from a machine that is slow: loopback connections of some stall for ten seconds under load.
///
/// Less than the 30 seconds after which the Gateway ends any session that is over, which would hide a late end.
pub(crate) const TIMEOUT: Duration = Duration::from_secs(25);

// oracle: contract docs/CONTRACT.clean-path.md §security-tls
#[tokio::test]
async fn tls_returns_the_target_chain_and_relays_pipelined_bytes() -> anyhow::Result<()> {
    let target = TlsTarget::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let acceptor = target.acceptor.clone();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let tls = acceptor.accept(socket).await?;
        echo_once(tls).await
    });
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": token(port), "security": "tls" });
    client.send_request(&request, b"ping").await?;
    let response = client.read_response().await?;

    assert_eq!(response["credential_injection"], false);
    assert_eq!(cert_chain(&response)?, vec![target.cert_der.clone()]);
    assert_eq!(client.read_exact(4).await?, b"ping");
    within(server).await?;
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §security-tls
#[tokio::test]
async fn tls_sends_each_client_message_in_records_of_its_own() -> anyhow::Result<()> {
    // Sizes around the TLS record size and the 8 KiB buffer of a plain byte copy, which would split them.
    let messages = [100, 12_000, TLS_MAX_RECORD_PLAINTEXT, 3_000, 40_000, 9_000, 1];
    let target = RecordTarget::start(messages.iter().sum())?;
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": token(target.port), "security": "tls" });
    client.send_request(&request, b"").await?;
    client.read_response().await?;
    for (i, &len) in messages.iter().enumerate() {
        client.write(&vec![u8::try_from(i)?; len]).await?;
    }

    assert_eq!(target.records().await?, records_per_message(&messages));
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §security-ldap-starttls
// oracle: spec RFC 4511 §4.14.1
#[tokio::test]
async fn ldap_starttls_runs_before_tls() -> anyhow::Result<()> {
    let target = TlsTarget::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let acceptor = target.acceptor.clone();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut request = [0u8; 31];
        socket.read_exact(&mut request).await?;
        let mut expected = vec![0x30, 0x1D, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16];
        expected.extend_from_slice(b"1.3.6.1.4.1.1466.20037");
        anyhow::ensure!(request.as_slice() == expected, "unexpected StartTLS request");
        socket
            .write_all(&[
                0x30, 0x0C, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            ])
            .await?;
        let tls = acceptor.accept(socket).await?;
        echo_once(tls).await
    });
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": token(port), "security": "ldap-starttls" });
    client.send_request(&request, b"").await?;
    let response = client.read_response().await?;
    client.write(b"bind").await?;

    assert_eq!(cert_chain(&response)?, vec![target.cert_der.clone()]);
    assert_eq!(client.read_exact(4).await?, b"bind");
    within(server).await?;
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §security-tds-prelogin
// oracle: spec MS-TDS §2.2.6.5 and §3.2.5.3
#[tokio::test]
async fn tds_prelogin_wraps_the_tls_handshake() -> anyhow::Result<()> {
    let target = TlsTarget::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server_config = Arc::clone(&target.server_config);
    let prelogin_response = tds_packet(0x04, &prelogin_body(0x01));
    let expected_response = prelogin_response.clone();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let client_prelogin = read_tds_packet(&mut socket).await?;
        anyhow::ensure!(client_prelogin == prelogin_body(0x01), "unexpected client PRELOGIN");
        socket.write_all(&prelogin_response).await?;
        tds_tls_echo_once(socket, server_config).await
    });
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({
        "version": 1,
        "token": token(port),
        "security": "tds-prelogin",
        "tds_prelogin": BASE64_STANDARD.encode(tds_packet(0x12, &prelogin_body(0x01))),
    });
    client.send_request(&request, b"login7").await?;
    let response = client.read_response().await?;

    assert_eq!(cert_chain(&response)?, vec![target.cert_der.clone()]);
    let returned = BASE64_STANDARD.decode(
        response["tds_prelogin_response"]
            .as_str()
            .context("prelogin response")?,
    )?;
    assert_eq!(returned, expected_response);
    assert_eq!(client.read_exact(6).await?, b"login7");
    within(server).await?;
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §security-tds-prelogin
#[tokio::test]
async fn tds_login_only_encryption_is_refused() -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        read_tds_packet(&mut socket).await?;
        socket.write_all(&tds_packet(0x04, &prelogin_body(0x00))).await?;
        anyhow::Ok(())
    });
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({
        "version": 1,
        "token": token(port),
        "security": "tds-prelogin",
        "tds_prelogin": BASE64_STANDARD.encode(tds_packet(0x12, &prelogin_body(0x00))),
    });
    client.send_request(&request, b"").await?;
    let response = client.read_response().await?;

    assert_eq!(response["error"]["kind"], "http");
    assert_eq!(response["error"]["code"], 502);
    within(server).await?;
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §response
#[tokio::test]
async fn refused_connection_reports_the_socket_error() -> anyhow::Result<()> {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        listener.local_addr()?.port()
    };
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": token(port), "security": "none" });
    client.send_request(&request, b"").await?;
    let response = client.read_response().await?;

    assert_eq!(response["error"]["kind"], "wsa");
    assert_eq!(response["error"]["code"], 10061); // WSAECONNREFUSED
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §outcome-precedence
#[tokio::test]
async fn invalid_token_is_unauthorized() -> anyhow::Result<()> {
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": "not-a-token", "security": "none" });
    client.send_request(&request, b"").await?;
    let response = client.read_response().await?;

    assert_eq!(response["error"]["kind"], "http");
    assert_eq!(response["error"]["code"], 401);
    Ok(())
}

// oracle: reference crates/traffic-audit/src/lib.rs, TrafficEvent, with the byte counts the test itself sent
#[tokio::test]
async fn relayed_session_is_audited_with_its_byte_counts() -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut request = [0u8; 4];
        socket.read_exact(&mut request).await?;
        socket.write_all(b"pong!").await?;
        anyhow::Ok(())
    });
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": token(port), "security": "none" });
    client.send_request(&request, b"ping").await?;
    client.read_response().await?;
    assert_eq!(client.read_exact(5).await?, b"pong!");
    within(server).await?;
    client.close().await?;
    let event = claim_one_traffic_event(config.http_port()).await?;

    assert_eq!(event["session_id"], SESSION_ID);
    assert_eq!(event["target_port"], port);
    assert_eq!(event["bytes_tx"], 4);
    assert_eq!(event["bytes_rx"], 5);
    Ok(())
}

// oracle: reference crates/traffic-audit/src/lib.rs, EventOutcome::ConnectFailure
#[tokio::test]
async fn refused_connection_is_audited_as_a_connect_failure() -> anyhow::Result<()> {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        listener.local_addr()?.port()
    };
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": token(port), "security": "none" });
    client.send_request(&request, b"").await?;
    client.read_response().await?;
    let event = claim_one_traffic_event(config.http_port()).await?;

    assert_eq!(event["outcome"], "connect_failure");
    assert_eq!(event["target_port"], port);
    Ok(())
}

/// Live check against a directory server, skipped unless `DGW_TEST_LDAP_STARTTLS_TARGET` names one as `host:389`.
// oracle: spec RFC 4511 §4.14 and §5.1 (root DSE)
#[tokio::test]
async fn live_ldap_starttls_reads_the_root_dse() -> anyhow::Result<()> {
    let Ok(target) = std::env::var("DGW_TEST_LDAP_STARTTLS_TARGET") else {
        eprintln!("DGW_TEST_LDAP_STARTTLS_TARGET is not set; skipping");
        return Ok(());
    };
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": token_for(&target), "security": "ldap-starttls" });
    client.send_request(&request, b"").await?;
    let response = client.read_response().await?;
    // searchRequest for the root DSE: base "", scope baseObject, filter (objectClass=*).
    let mut search = vec![0x30, 0x25, 0x02, 0x01, 0x02, 0x63, 0x20];
    search.extend_from_slice(&[0x04, 0x00, 0x0A, 0x01, 0x00, 0x0A, 0x01, 0x00, 0x02, 0x01, 0x00]);
    search.extend_from_slice(&[0x02, 0x01, 0x00, 0x01, 0x01, 0x00, 0x87, 0x0B]);
    search.extend_from_slice(b"objectClass");
    search.extend_from_slice(&[0x30, 0x00]);
    client.write(&search).await?;
    let entry = client.read_exact(2).await?;

    assert!(!cert_chain(&response)?.is_empty());
    assert_eq!(entry[0], 0x30, "an LDAPMessage");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ssh-injection
#[tokio::test]
async fn ssh_injection_logs_in_to_the_target_with_the_target_credential() -> anyhow::Result<()> {
    let target = SshTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "ssh");
    provision(config_handle.http_port(), &token, Some(&target.fingerprint())).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;

    assert_eq!(response["credential_injection"], true);
    assert!(response.get("server_cert_chain").is_none());
    let gateway_host_key = BASE64_STANDARD.decode(response["ssh_host_key"].as_str().context("ssh_host_key")?)?;

    let ssh = tokio::time::timeout(
        TIMEOUT,
        ironssh_tokio::Client::connect_stream(
            client.into_stream(),
            ssh_config(PROXY_PASSWORD, sha256(&gateway_host_key)),
        ),
    )
    .await
    .context("SSH login timed out")?
    .context("SSH login through the Gateway")?;
    let output = tokio::time::timeout(TIMEOUT, ssh.exec("echo injected")).await??;

    assert_eq!(output.stdout, b"injected\n");
    assert_eq!(output.exit_status, Some(0));
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ssh-injection
// The client may reach the KDC with blocking requests: the counting KDC proxy needs a thread of its own.
#[tokio::test(flavor = "multi_thread")]
async fn ssh_injection_accepts_kerberos_with_tickets_from_the_gateway_kdc() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let target = SshTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let jti = uuid::Uuid::new_v4();
    let token = association_token_with_jti(&format!("127.0.0.1:{}", target.port), "ssh", jti);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (TARGET_USERNAME, TARGET_PASSWORD),
        Some(serde_json::json!({ "ssh_host_key_sha256": target.fingerprint() })),
    )
    .await?;
    let (kdc_proxy_port, kdc_messages) = spawn_counting_kdc_proxy(session_kdc_url(http_port, jti)).await?;

    let mut client = Client::connect(http_port).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;
    let gateway_host_key = BASE64_STANDARD.decode(response["ssh_host_key"].as_str().context("ssh_host_key")?)?;
    let config = ssh_kerberos_config(
        PROXY_PRINCIPAL,
        "127.0.0.1",
        format!("http://127.0.0.1:{kdc_proxy_port}/KdcProxy"),
        sha256(&gateway_host_key),
    );
    let ssh = tokio::time::timeout(
        TIMEOUT,
        ironssh_tokio::Client::connect_stream(client.into_stream(), config),
    )
    .await
    .context("SSH login timed out")?
    .context("SSH login through the Gateway")?;
    let output = tokio::time::timeout(TIMEOUT, ssh.exec("echo injected")).await??;

    assert_eq!(output.stdout, b"injected\n");
    let kdc_messages = kdc_messages.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        kdc_messages >= 2,
        "{kdc_messages} Kerberos messages went to the Gateway's KDC"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ssh-injection
#[tokio::test]
async fn ssh_injection_refuses_a_password_other_than_the_proxy_password() -> anyhow::Result<()> {
    let target = SshTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "ssh");
    provision(config_handle.http_port(), &token, None).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;
    let gateway_host_key = BASE64_STANDARD.decode(response["ssh_host_key"].as_str().context("ssh_host_key")?)?;

    let result = tokio::time::timeout(
        TIMEOUT,
        ironssh_tokio::Client::connect_stream(
            client.into_stream(),
            ssh_config(TARGET_PASSWORD, sha256(&gateway_host_key)),
        ),
    )
    .await
    .context("SSH login timed out")?;

    assert!(result.is_err(), "the target password must not log in to the Gateway");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ssh-injection
#[tokio::test]
async fn ssh_injection_refuses_a_target_whose_host_key_is_not_the_provisioned_one() -> anyhow::Result<()> {
    let target = SshTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "ssh");
    let other_key = format!("SHA256:{}", BASE64_STANDARD_NO_PAD.encode([0u8; 32]));
    provision(config_handle.http_port(), &token, Some(&other_key)).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;
    let gateway_host_key = BASE64_STANDARD.decode(response["ssh_host_key"].as_str().context("ssh_host_key")?)?;

    let result = tokio::time::timeout(
        TIMEOUT,
        ironssh_tokio::Client::connect_stream(
            client.into_stream(),
            ssh_config(PROXY_PASSWORD, sha256(&gateway_host_key)),
        ),
    )
    .await
    .context("SSH login timed out")?;

    assert!(
        result.is_err(),
        "the login must fail when the target host key does not match"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ssh-injection
#[tokio::test]
async fn ssh_injection_presents_the_same_host_key_to_every_session() -> anyhow::Result<()> {
    let target = SshTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;

    let mut host_keys = Vec::new();
    for _ in 0..2 {
        let token = association_token(&format!("127.0.0.1:{}", target.port), "sftp");
        provision(config_handle.http_port(), &token, None).await?;
        let mut client = Client::connect(config_handle.http_port()).await?;
        client
            .send_request(
                &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
                &[],
            )
            .await?;
        let response = client.read_response().await?;
        host_keys.push(response["ssh_host_key"].as_str().context("ssh_host_key")?.to_owned());
    }

    assert_eq!(host_keys[0], host_keys[1]);
    assert!(
        config_handle.config_dir().join("ssh_host_ed25519_key").exists(),
        "the host key is kept in the data directory"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ssh-injection
#[tokio::test]
async fn ssh_injection_with_a_security_mode_other_than_none_is_malformed() -> anyhow::Result<()> {
    let target = SshTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "ssh");
    provision(config_handle.http_port(), &token, None).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "tls" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;

    assert_eq!(response["error"]["kind"], "http");
    assert_eq!(response["error"]["code"], 400);
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §credential-injection
#[tokio::test]
async fn mapping_for_a_protocol_without_injection_is_forbidden() -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{port}"), "unknown");
    provision(config_handle.http_port(), &token, None).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;

    assert_eq!(response["error"]["kind"], "http");
    assert_eq!(response["error"]["code"], 403);
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn tds_injection_logs_in_to_the_target_with_the_target_credential() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "tds");
    provision(config_handle.http_port(), &token, None).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;
    assert_eq!(response["credential_injection"], true);
    assert!(response.get("ssh_host_key").is_none());

    let mut sql = tokio::time::timeout(
        TIMEOUT,
        ironsql_tokio::Client::connect_over(client.into_stream(), tds_config(PROXY_PASSWORD)),
    )
    .await
    .context("TDS login timed out")?
    .context("TDS login through the Gateway")?;
    let result = tokio::time::timeout(TIMEOUT, sql.execute("UPDATE t SET c = 1", &[])).await??;

    assert_eq!(result.rows_affected, [TdsTarget::ROWS_AFFECTED]);
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn tds_injection_accepts_windows_authentication_with_the_proxy_credential() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;

    for package in [ironsql_tokio::SspiPackage::Ntlm, ironsql_tokio::SspiPackage::Negotiate] {
        let token = association_token(&format!("127.0.0.1:{}", target.port), "tds");
        provision(config_handle.http_port(), &token, None).await?;

        let mut client = Client::connect(config_handle.http_port()).await?;
        client
            .send_request(
                &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
                &[],
            )
            .await?;
        client.read_response().await?;

        let mut sql = tokio::time::timeout(
            TIMEOUT,
            ironsql_tokio::Client::connect_over(client.into_stream(), tds_windows_config(package, PROXY_PASSWORD)),
        )
        .await
        .context("TDS login timed out")?
        .with_context(|| format!("{package:?} login through the Gateway"))?;
        let result = tokio::time::timeout(TIMEOUT, sql.execute("UPDATE t SET c = 1", &[])).await??;

        assert_eq!(result.rows_affected, [TdsTarget::ROWS_AFFECTED], "{package:?}");
    }
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
// The client reaches the KDC with blocking requests: the counting KDC proxy needs a thread of its own.
#[tokio::test(flavor = "multi_thread")]
async fn tds_injection_accepts_kerberos_with_tickets_from_the_gateway_kdc() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let target = TdsTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();

    // SPNEGO, as Windows clients send it, and a bare Kerberos token.
    for package in [
        ironsql_tokio::SspiPackage::Negotiate,
        ironsql_tokio::SspiPackage::Kerberos,
    ] {
        let jti = uuid::Uuid::new_v4();
        let token = association_token_with_jti(&format!("127.0.0.1:{}", target.port), "tds", jti);
        provision_mapping(
            http_port,
            &token,
            (PROXY_PRINCIPAL, PROXY_PASSWORD),
            (TARGET_USERNAME, TARGET_PASSWORD),
            None,
        )
        .await?;
        let (kdc_proxy_port, kdc_messages) = spawn_counting_kdc_proxy(session_kdc_url(http_port, jti)).await?;

        let mut client = Client::connect(http_port).await?;
        client
            .send_request(
                &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
                &[],
            )
            .await?;
        client.read_response().await?;

        let mut config = tds_config(PROXY_PASSWORD);
        config.host = "127.0.0.1".to_owned();
        config.port = Some(target.port);
        config.credentials = ironsql_tokio::Credentials::Sspi(ironsql_tokio::SspiCredentials {
            package,
            backend: ironsql_tokio::SspiBackend::Portable,
            username: PROXY_PRINCIPAL.to_owned(),
            password: PROXY_PASSWORD.to_owned(),
            kdc_url: Some(format!("http://127.0.0.1:{kdc_proxy_port}/KdcProxy")),
            // The client's SPN, as from a host name the client does not canonicalize through DNS.
            spn: Some(format!("MSSQLSvc/127.0.0.1:{}", target.port)),
            ..ironsql_tokio::SspiCredentials::default()
        });
        let mut sql = tokio::time::timeout(
            TIMEOUT,
            ironsql_tokio::Client::connect_over(client.into_stream(), config),
        )
        .await
        .context("TDS login timed out")?
        .with_context(|| format!("{package:?} login through the Gateway"))?;
        let result = tokio::time::timeout(TIMEOUT, sql.execute("UPDATE t SET c = 1", &[])).await??;

        assert_eq!(result.rows_affected, [TdsTarget::ROWS_AFFECTED], "{package:?}");
        // An AS exchange and a TGS exchange with the Gateway's KDC: the login was Kerberos.
        let kdc_messages = kdc_messages.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            kdc_messages >= 2,
            "{package:?}: {kdc_messages} Kerberos messages went to the Gateway's KDC"
        );
    }
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn tds_injection_refuses_windows_authentication_with_another_password() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "tds");
    provision(config_handle.http_port(), &token, None).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    client.read_response().await?;

    let result = tokio::time::timeout(
        TIMEOUT,
        ironsql_tokio::Client::connect_over(
            client.into_stream(),
            tds_windows_config(ironsql_tokio::SspiPackage::Ntlm, TARGET_PASSWORD),
        ),
    )
    .await
    .context("TDS login timed out")?;

    let error = result
        .err()
        .context("the target password must not log in to the Gateway")?;
    assert_eq!(error.server_message().map(|message| message.number), Some(18456));
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn tds_injection_refuses_a_login_other_than_the_proxy_credential() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "tds");
    provision(config_handle.http_port(), &token, None).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    client.read_response().await?;

    let result = tokio::time::timeout(
        TIMEOUT,
        ironsql_tokio::Client::connect_over(client.into_stream(), tds_config(TARGET_PASSWORD)),
    )
    .await
    .context("TDS login timed out")?;

    let error = result
        .err()
        .context("the target password must not log in to the Gateway")?;
    assert_eq!(error.server_message().map(|message| message.number), Some(18456));
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn tds_injection_with_the_tds_prelogin_security_mode_is_malformed() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "tds");
    provision(config_handle.http_port(), &token, None).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    let prelogin = BASE64_STANDARD.encode(tds_packet(0x12, &prelogin_body(0x01)));
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "tds-prelogin", "tds_prelogin": prelogin }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;

    assert_eq!(response["error"]["kind"], "http");
    assert_eq!(response["error"]["code"], 400);
    Ok(())
}

/// Live Windows-authentication login with credential injection, skipped unless `DGW_TEST_TDS_TARGET` names a
/// SQL Server as `host:1433`; the target credential comes from `DGW_TEST_TDS_USERNAME` (`DOMAIN\\user`) and
/// `DGW_TEST_TDS_PASSWORD`, and `DGW_TEST_TDS_KRB_KDC` optionally names the KDC as `tcp://host:88`
/// or as the URL of its KDC proxy, `https://host/KdcProxy`.
// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn live_tds_injection_runs_a_query_on_the_target() -> anyhow::Result<()> {
    let (Ok(target), Ok(username), Ok(password)) = (
        std::env::var("DGW_TEST_TDS_TARGET"),
        std::env::var("DGW_TEST_TDS_USERNAME"),
        std::env::var("DGW_TEST_TDS_PASSWORD"),
    ) else {
        eprintln!("DGW_TEST_TDS_TARGET, DGW_TEST_TDS_USERNAME or DGW_TEST_TDS_PASSWORD is not set; skipping");
        return Ok(());
    };
    let connection_options = std::env::var("DGW_TEST_TDS_KRB_KDC")
        .ok()
        .map(|krb_kdc| serde_json::json!({ "krb_kdc": krb_kdc }));
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target, "tds");
    provision_target(
        config_handle.http_port(),
        &token,
        (&username, &password),
        connection_options,
    )
    .await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    client.read_response().await?;
    let mut sql = tokio::time::timeout(
        TIMEOUT,
        ironsql_tokio::Client::connect_over(client.into_stream(), tds_config(PROXY_PASSWORD)),
    )
    .await
    .context("TDS login timed out")?
    .context("TDS login through the Gateway")?;
    let result = tokio::time::timeout(TIMEOUT, sql.execute("SELECT 1 AS c INTO #t", &[])).await??;

    assert_eq!(result.rows_affected, [1]);
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn tds_injection_logs_in_to_a_target_presenting_the_pinned_certificate() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let result = tds_login_with_pin(&target, &sha256(&target.certificate)).await?;

    result.context("TDS login through the Gateway")?;
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn tds_injection_refuses_a_target_whose_certificate_is_not_the_pinned_one() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let result = tds_login_with_pin(&target, &sha256(b"another certificate")).await?;

    assert!(
        result.is_err(),
        "the Gateway must not log in to a target with another certificate"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn tds_injection_refuses_a_target_whose_certificate_is_not_the_token_s() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let token = association_token(&format!("127.0.0.1:{}", target.port), "tds");
    let mut parts = token.split('.').map(str::to_owned).collect::<Vec<_>>();
    let mut claims: serde_json::Value = serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(&parts[1])?)?;
    claims["cert_thumb256"] = hex::encode(sha256(b"another certificate")).into();
    parts[1] = BASE64_URL_SAFE_NO_PAD.encode(claims.to_string());
    let token = parts.join(".");
    provision_target(http_port, &token, (TARGET_USERNAME, TARGET_PASSWORD), None).await?;

    let mut client = Client::connect(http_port).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    client.read_response().await?;
    let result = tokio::time::timeout(
        TIMEOUT,
        ironsql_tokio::Client::connect_over(client.into_stream(), tds_config(PROXY_PASSWORD)),
    )
    .await
    .context("TDS login timed out")?;

    assert!(
        result.is_err(),
        "the Gateway must not log in to a target with another certificate"
    );
    Ok(())
}

/// Logs in through the Gateway to `target`, with its certificate pinned to `thumbprint`.
async fn tds_login_with_pin(
    target: &TdsTarget,
    thumbprint: &[u8],
) -> anyhow::Result<Result<ironsql_tokio::Client, ironsql_tokio::Error>> {
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "tds");
    let thumbprint: String = thumbprint.iter().map(|byte| format!("{byte:02X}")).collect();
    provision_target(
        config_handle.http_port(),
        &token,
        (TARGET_USERNAME, TARGET_PASSWORD),
        Some(serde_json::json!({ "tls_certificate_sha256": thumbprint })),
    )
    .await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    client.read_response().await?;
    let result = tokio::time::timeout(
        TIMEOUT,
        ironsql_tokio::Client::connect_over(client.into_stream(), tds_config(PROXY_PASSWORD)),
    )
    .await
    .context("TDS login timed out")?;
    Ok(result)
}

pub(super) fn tds_config(password: &str) -> ironsql_tokio::Config {
    let mut config = ironsql_tokio::Config::new();
    config.host = "gateway".to_owned();
    config.credentials = ironsql_tokio::Credentials::SqlServer {
        username: PROXY_USERNAME.to_owned(),
        password: password.to_owned(),
    };
    config.encryption = ironsql_tokio::EncryptionMode::NotSupported;
    config
}

pub(super) fn tds_windows_config(package: ironsql_tokio::SspiPackage, password: &str) -> ironsql_tokio::Config {
    let mut config = tds_config(password);
    config.credentials = ironsql_tokio::Credentials::Sspi(ironsql_tokio::SspiCredentials {
        package,
        backend: ironsql_tokio::SspiBackend::Portable,
        username: PROXY_USERNAME.to_owned(),
        password: password.to_owned(),
        ..ironsql_tokio::SspiCredentials::default()
    });
    config
}

/// A SQL Server accepting the target credential, with TLS, that reports every query as
/// affecting [`TdsTarget::ROWS_AFFECTED`] rows.
pub(super) struct TdsTarget {
    pub(super) port: u16,
    /// The DER of the certificate the target presents.
    pub(super) certificate: Vec<u8>,
    _server: ironsql_server::ServerHandle,
}

impl TdsTarget {
    pub(super) const ROWS_AFFECTED: u64 = 7;

    pub(super) async fn start() -> anyhow::Result<Self> {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let certificate = certified.cert.der().to_vec();
        let tls =
            ironsql_server::ServerTlsConfig::new(vec![certificate.clone()], certified.signing_key.serialize_der())?;
        let config = ironsql_server::ServerConfig {
            tls: Some(tls),
            ..ironsql_server::ServerConfig::default()
        };
        let server = ironsql_server::Server::bind("127.0.0.1:0", config, TdsHandler)
            .await?
            .spawn()?;
        let port = server.local_addr().port();
        Ok(Self {
            port,
            certificate,
            _server: server,
        })
    }
}

struct TdsHandler;

impl ironsql_server::Handler for TdsHandler {
    fn login(&self, request: &ironsql_server::LoginRequest) -> ironsql_server::LoginDecision {
        match &request.credentials {
            ironsql_server::LoginCredentials::SqlServer { username, password }
                if username == TARGET_USERNAME && password == TARGET_PASSWORD =>
            {
                ironsql_server::LoginDecision::Accept
            }
            _ => ironsql_server::LoginDecision::Reject(ironsql_server::message_with(18456, 14, "Login failed.")),
        }
    }

    async fn query(
        &self,
        _session: &mut ironsql_server::Session,
        _query: ironsql_server::Query,
    ) -> Vec<ironsql_server::Reply> {
        vec![ironsql_server::Reply::Count(TdsTarget::ROWS_AFFECTED)]
    }
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn ldap_injection_binds_to_the_target_with_ntlm_for_a_down_level_logon_name() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "ldap");
    provision_target(
        config_handle.http_port(),
        &token,
        (LdapTarget::LOGON_NAME, TARGET_PASSWORD),
        None,
    )
    .await?;

    let client = ldap_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    let identity = tokio::time::timeout(TIMEOUT, client.who_am_i()).await??;

    assert_eq!(
        identity.to_lowercase(),
        format!("dn:{}", LdapTarget::ACCOUNT_DN).to_lowercase()
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn ldap_injection_binds_to_the_target_over_starttls_for_a_distinguished_name() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "ldap");
    provision_target(
        config_handle.http_port(),
        &token,
        (LdapTarget::ACCOUNT_DN, TARGET_PASSWORD),
        None,
    )
    .await?;

    let client = ldap_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    let identity = tokio::time::timeout(TIMEOUT, client.who_am_i()).await??;

    assert_eq!(
        identity.to_lowercase(),
        format!("dn:{}", LdapTarget::ACCOUNT_DN).to_lowercase()
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn ldap_injection_binds_only_to_a_target_presenting_the_pinned_certificate() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let right = hex::encode(sha256(&target.certificate));
    let wrong = hex::encode(sha256(b"another certificate"));
    // The name, the token's thumbprint, the provisioned one, and whether the target is accepted.
    let cases = [
        ("the token's", Some(&right), None, true),
        ("another in the token", Some(&wrong), None, false),
        ("the provisioned one", None, Some(&right), true),
        ("another provisioned", None, Some(&wrong), false),
        ("the provisioned one over the token's", Some(&wrong), Some(&right), true),
        (
            "another provisioned over the token's",
            Some(&right),
            Some(&wrong),
            false,
        ),
        ("no pin", None, None, true),
    ];

    // A distinguished name takes TLS on both: StartTLS for `ldap`, LDAPS for `ldaps`.
    for (jet_ap, port) in [("ldap", target.port), ("ldaps", target.ldaps_port)] {
        for (name, in_token, provisioned, accepted) in &cases {
            let mut extra = serde_json::json!({ "jti": uuid::Uuid::new_v4() });
            if let Some(thumbprint) = in_token {
                extra["cert_thumb256"] = thumbprint.as_str().into();
            }
            let token = association_token_with(&format!("127.0.0.1:{port}"), jet_ap, extra);
            provision_target(
                http_port,
                &token,
                (LdapTarget::ACCOUNT_DN, TARGET_PASSWORD),
                provisioned.map(|thumbprint| serde_json::json!({ "tls_certificate_sha256": thumbprint })),
            )
            .await?;

            let result = ldap_session(http_port, &token, PROXY_PASSWORD).await;

            assert_eq!(result.is_ok(), *accepted, "{jet_ap}, {name}: {:?}", result.err());
        }
    }
    Ok(())
}

// oracle: mutant that lets connection options expire before the credentials they were provisioned with
#[tokio::test]
async fn a_pinned_certificate_is_checked_as_long_as_credentials_are_injected() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let token = association_token(&format!("127.0.0.1:{}", target.ldaps_port), "ldaps");
    provision_target(http_port, &token, (LdapTarget::ACCOUNT_DN, TARGET_PASSWORD), None).await?;
    let options = serde_json::json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "kind": "provision-connection-options",
        "token": token,
        "connection_options": { "tls_certificate_sha256": hex::encode(sha256(b"another certificate")) },
        "time_to_live": 1,
    });
    preflight(http_port, &[options]).await?;
    tokio::time::sleep(Duration::from_secs(2)).await;

    let result = ldap_session(http_port, &token, PROXY_PASSWORD).await;

    assert!(
        result.is_err(),
        "the Gateway logged in to a target with another certificate"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn ldap_injection_refuses_a_bind_other_than_the_proxy_credential() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "ldap");
    provision_target(
        config_handle.http_port(),
        &token,
        (LdapTarget::LOGON_NAME, TARGET_PASSWORD),
        None,
    )
    .await?;

    let result = ldap_session(config_handle.http_port(), &token, TARGET_PASSWORD).await;

    let error = result
        .err()
        .context("the target password must not bind to the Gateway")?;
    let error = error.downcast::<ironldap_tokio::Error>()?;
    assert_eq!(
        error.result_code(),
        Some(ironldap_tokio::pdu::ResultCode::INVALID_CREDENTIALS)
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn ldap_injection_with_the_tls_security_mode_is_malformed() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "ldap");
    provision(config_handle.http_port(), &token, None).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "tls" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;

    assert_eq!(response["error"]["kind"], "http");
    assert_eq!(response["error"]["code"], 400);
    Ok(())
}

/// Live bind with credential injection, skipped unless `DGW_TEST_LDAP_TARGET` names a directory server as
/// `host:389`; the target credential comes from `DGW_TEST_LDAP_USERNAME` (`DOMAIN\user`) and
/// `DGW_TEST_LDAP_PASSWORD`, and `DGW_TEST_LDAP_KRB_KDC` optionally names the KDC as `tcp://host:88`
/// or as the URL of its KDC proxy, `https://host/KdcProxy`.
// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn live_ldap_injection_binds_to_the_target() -> anyhow::Result<()> {
    let (Ok(target), Ok(username), Ok(password)) = (
        std::env::var("DGW_TEST_LDAP_TARGET"),
        std::env::var("DGW_TEST_LDAP_USERNAME"),
        std::env::var("DGW_TEST_LDAP_PASSWORD"),
    ) else {
        eprintln!("DGW_TEST_LDAP_TARGET, DGW_TEST_LDAP_USERNAME or DGW_TEST_LDAP_PASSWORD is not set; skipping");
        return Ok(());
    };
    let connection_options = std::env::var("DGW_TEST_LDAP_KRB_KDC")
        .ok()
        .map(|krb_kdc| serde_json::json!({ "krb_kdc": krb_kdc }));
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target, "ldap");
    provision_target(
        config_handle.http_port(),
        &token,
        (&username, &password),
        connection_options,
    )
    .await?;

    let client = ldap_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    let identity = tokio::time::timeout(TIMEOUT, client.who_am_i()).await??;

    assert!(identity.starts_with("u:"), "unexpected identity: {identity}");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
// The client may reach the KDC with blocking requests: the counting KDC proxy needs a thread of its own.
#[rstest]
#[case::ascii("proxy-user@PROXY.TEST")]
#[case::accented("élise@PROXY.TEST")]
#[tokio::test(flavor = "multi_thread")]
async fn ldap_injection_accepts_sasl_binds_with_ntlm_and_kerberos_as_the_proxy_account(
    #[case] proxy_principal: &str,
) -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let jti = uuid::Uuid::new_v4();
    let token = association_token_with_jti(&format!("127.0.0.1:{}", target.port), "ldap", jti);
    provision_mapping(
        http_port,
        &token,
        (proxy_principal, PROXY_PASSWORD),
        (LdapTarget::LOGON_NAME, TARGET_PASSWORD),
        None,
    )
    .await?;
    let (kdc_proxy_port, kdc_messages) = spawn_counting_kdc_proxy(session_kdc_url(http_port, jti)).await?;

    for package in [
        ironldap_tokio::connector::SspiPackage::Ntlm,
        ironldap_tokio::connector::SspiPackage::Kerberos,
    ] {
        let mut client = Client::connect(http_port).await?;
        client
            .send_request(
                &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
                &[],
            )
            .await?;
        client.read_response().await?;
        let credentials = ironldap_tokio::connector::Credentials {
            package,
            kdc_url: Some(format!("http://127.0.0.1:{kdc_proxy_port}/KdcProxy")),
            ..ironldap_tokio::connector::Credentials::new(proxy_principal.to_owned(), PROXY_PASSWORD.to_owned())
        };
        let config = ironldap_tokio::ClientConfig::new("127.0.0.1").with_auth(ironldap_tokio::Auth::Sasl(credentials));
        let ldap = tokio::time::timeout(
            TIMEOUT,
            ironldap_tokio::Client::connect_with_stream(client.into_stream(), &config),
        )
        .await
        .context("LDAP bind timed out")??;
        let identity = tokio::time::timeout(TIMEOUT, ldap.who_am_i()).await??;

        assert_eq!(
            identity.to_lowercase(),
            format!("dn:{}", LdapTarget::ACCOUNT_DN).to_lowercase(),
            "{package:?}"
        );
    }
    let kdc_messages = kdc_messages.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        kdc_messages >= 2,
        "{kdc_messages} Kerberos messages went to the Gateway's KDC"
    );
    Ok(())
}

/// Opens a clean path session with credential injection for `token`, as a byte stream.
pub(super) async fn injected_stream(http_port: u16, token: &str) -> anyhow::Result<tokio::io::DuplexStream> {
    let (stream, response) = session_stream(http_port, token).await?;
    anyhow::ensure!(
        response["credential_injection"] == true,
        "unexpected response: {response}"
    );
    Ok(stream)
}

/// Opens a clean path session for `token`, as a byte stream, with the response of the Gateway.
pub(super) async fn session_stream(
    http_port: u16,
    token: &str,
) -> anyhow::Result<(tokio::io::DuplexStream, serde_json::Value)> {
    let mut client = Client::connect(http_port).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;
    Ok((client.into_stream(), response))
}

/// Opens a clean path session for `token` with security `none` and binds as the proxy user with `password`.
async fn ldap_session(http_port: u16, token: &str, password: &str) -> anyhow::Result<ironldap_tokio::Client> {
    let mut client = Client::connect(http_port).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;
    anyhow::ensure!(
        response["credential_injection"] == true,
        "unexpected response: {response}"
    );

    let mut config = ironldap_tokio::ClientConfig::new("gateway").with_auth(ironldap_tokio::Auth::Simple {
        name: PROXY_USERNAME.to_owned(),
        password: password.to_owned(),
    });
    config.allow_cleartext_password = true;
    let ldap = tokio::time::timeout(
        TIMEOUT,
        ironldap_tokio::Client::connect_with_stream(client.into_stream(), &config),
    )
    .await
    .context("LDAP bind timed out")??;
    Ok(ldap)
}

/// A directory server with TLS whose one account has the target password, as
/// [`LdapTarget::LOGON_NAME`] and as [`LdapTarget::ACCOUNT_DN`].
pub(super) struct LdapTarget {
    pub(super) port: u16,
    /// The port of implicit TLS (LDAPS).
    pub(super) ldaps_port: u16,
    /// The DER of the certificate the target presents.
    pub(super) certificate: Vec<u8>,
}

impl LdapTarget {
    pub(super) const ACCOUNT_DN: &str = "CN=Target,DC=example,DC=com";
    /// The account as `DOMAIN\user`, the form the server's NTLM matches.
    pub(super) const LOGON_NAME: &str = r"EXAMPLE\target-user";

    pub(super) async fn start() -> anyhow::Result<Self> {
        let directory = ironldap_server::Directory::new()
            .with_naming_context("DC=example,DC=com", [("objectClass", vec!["domain"])])
            .with_entry(
                Self::ACCOUNT_DN,
                [
                    ("objectClass", vec![b"user".to_vec()]),
                    ("sAMAccountName", vec![TARGET_USERNAME.as_bytes().to_vec()]),
                    ("userPassword", vec![TARGET_PASSWORD.as_bytes().to_vec()]),
                ],
            );
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let certificate = certified.cert.der().to_vec();
        let server = ironldap_server::Server::new(directory, ironldap_server::ServerConfig::default()).with_tls(
            vec![certificate.clone()],
            certified.signing_key.serialize_der(),
            None,
        )?;
        let server = Arc::new(server);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let ldaps_listener = TcpListener::bind("127.0.0.1:0").await?;
        let ldaps_port = ldaps_listener.local_addr()?.port();
        let ldaps_server = Arc::clone(&server);
        tokio::spawn(async move { server.listen(listener).await });
        tokio::spawn(async move { ldaps_server.listen_ldaps(ldaps_listener).await });
        Ok(Self {
            port,
            ldaps_port,
            certificate,
        })
    }
}

// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
#[tokio::test]
async fn smb_injection_serves_the_target_share_with_the_target_credential() -> anyhow::Result<()> {
    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "smb");
    provision(config_handle.http_port(), &token, None).await?;

    let session = smb_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    let tree = tokio::time::timeout(TIMEOUT, session.tree_connect(SmbTarget::SHARE)).await??;
    let read = tokio::time::timeout(TIMEOUT, tree.read_file("hello.txt")).await??;
    tokio::time::timeout(TIMEOUT, tree.write_file("written.txt", b"through the Gateway")).await??;

    assert_eq!(read, SmbTarget::CONTENT);
    assert_eq!(
        std::fs::read(target.share.path().join("written.txt"))?,
        b"through the Gateway"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
#[tokio::test]
async fn smb_injection_refuses_an_authentication_other_than_the_proxy_credential() -> anyhow::Result<()> {
    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "smb");
    provision(config_handle.http_port(), &token, None).await?;

    let result = smb_session(config_handle.http_port(), &token, TARGET_PASSWORD).await;

    assert!(
        result.is_err(),
        "the target password must not authenticate to the Gateway"
    );
    Ok(())
}

/// Live session with credential injection, skipped unless `DGW_TEST_SMB_TARGET` names a file server as
/// `host:445`; the target credential comes from `DGW_TEST_SMB_USERNAME` (`DOMAIN\user`) and
/// `DGW_TEST_SMB_PASSWORD`, and `DGW_TEST_SMB_KRB_KDC` optionally names the KDC as `tcp://host:88`
/// or as the URL of its KDC proxy, `https://host/KdcProxy`.
// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
#[tokio::test]
async fn live_smb_injection_connects_to_a_share_of_the_target() -> anyhow::Result<()> {
    let (Ok(target), Ok(username), Ok(password)) = (
        std::env::var("DGW_TEST_SMB_TARGET"),
        std::env::var("DGW_TEST_SMB_USERNAME"),
        std::env::var("DGW_TEST_SMB_PASSWORD"),
    ) else {
        eprintln!("DGW_TEST_SMB_TARGET, DGW_TEST_SMB_USERNAME or DGW_TEST_SMB_PASSWORD is not set; skipping");
        return Ok(());
    };
    let connection_options = std::env::var("DGW_TEST_SMB_KRB_KDC")
        .ok()
        .map(|krb_kdc| serde_json::json!({ "krb_kdc": krb_kdc }));
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target, "smb");
    provision_target(
        config_handle.http_port(),
        &token,
        (&username, &password),
        connection_options,
    )
    .await?;

    let session = smb_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    tokio::time::timeout(TIMEOUT, session.tree_connect("IPC$")).await??;
    Ok(())
}

/// Live session with credential injection whose `krb_kdc` is a KDC proxy URL, skipped unless the
/// variables of `live_smb_injection_connects_to_a_share_of_the_target` are set with `DGW_TEST_SMB_KRB_KDC`
/// (`tcp://host:88`) and `DGW_TEST_SMB_KRB_REALM`. The URL is a proxy the test serves, which counts the
/// messages and forwards them to the Gateway's own `/jet/KdcProxy`, which reaches the KDC.
// oracle: contract docs/CONTRACT.clean-path.md §credential-injection
#[tokio::test]
async fn live_smb_injection_reaches_the_kdc_through_a_kdc_proxy_url() -> anyhow::Result<()> {
    let (Ok(target), Ok(username), Ok(password), Ok(krb_kdc), Ok(realm)) = (
        std::env::var("DGW_TEST_SMB_TARGET"),
        std::env::var("DGW_TEST_SMB_USERNAME"),
        std::env::var("DGW_TEST_SMB_PASSWORD"),
        std::env::var("DGW_TEST_SMB_KRB_KDC"),
        std::env::var("DGW_TEST_SMB_KRB_REALM"),
    ) else {
        eprintln!("DGW_TEST_SMB_* with DGW_TEST_SMB_KRB_KDC and DGW_TEST_SMB_KRB_REALM is not set; skipping");
        return Ok(());
    };
    let (config_handle, _process) = start_gateway().await?;
    let kdc_token = super::jet_fwd::unsigned_token(
        "KDC",
        &serde_json::json!({
            // The Gateway takes the realm in lower case only.
            "krb_realm": realm.to_lowercase(),
            "krb_kdc": krb_kdc,
            "jti": uuid::Uuid::new_v4().to_string(),
            "nbf": 0,
            "exp": 9999999999u64,
        }),
    );
    let upstream = format!(
        "http://127.0.0.1:{}/jet/KdcProxy/{kdc_token}",
        config_handle.http_port()
    );
    let (proxy_port, messages) = spawn_counting_kdc_proxy(upstream).await?;
    let token = association_token(&target, "smb");
    provision_target(
        config_handle.http_port(),
        &token,
        (&username, &password),
        Some(serde_json::json!({ "krb_kdc": format!("http://127.0.0.1:{proxy_port}/KdcProxy") })),
    )
    .await?;

    let session = smb_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    tokio::time::timeout(TIMEOUT, session.tree_connect("IPC$")).await??;

    // At least an AS exchange and a TGS exchange for the file server.
    let messages = messages.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        messages >= 2,
        "{messages} Kerberos messages went through the KDC proxy URL"
    );
    Ok(())
}

/// The Gateway's KDC proxy URL for the KDC of the credential-injection session `jti`.
pub(super) fn session_kdc_url(http_port: u16, jti: uuid::Uuid) -> String {
    let kdc_token = super::jet_fwd::unsigned_token(
        "KDC",
        &serde_json::json!({ "jet_cred_id": jti, "jti": uuid::Uuid::new_v4(), "nbf": 0, "exp": 9999999999u64 }),
    );
    format!("http://127.0.0.1:{http_port}/jet/KdcProxy/{kdc_token}")
}

/// An HTTP KDC proxy on loopback that forwards each request body to `upstream` and counts the requests.
pub(super) async fn spawn_counting_kdc_proxy(
    upstream: String,
) -> anyhow::Result<(u16, Arc<std::sync::atomic::AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let upstream = upstream.clone();
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let result: anyhow::Result<()> = async {
                    let mut socket = tokio::io::BufReader::new(socket);
                    loop {
                        let mut length = None;
                        let mut line = String::new();
                        loop {
                            line.clear();
                            if tokio::io::AsyncBufReadExt::read_line(&mut socket, &mut line).await? == 0 {
                                return Ok(());
                            }
                            if line == "\r\n" {
                                break;
                            }
                            if let Some((name, value)) = line.split_once(':')
                                && name.eq_ignore_ascii_case("content-length")
                            {
                                length = Some(value.trim().parse::<usize>()?);
                            }
                        }
                        let mut body = vec![0u8; length.context("no Content-Length")?];
                        socket.read_exact(&mut body).await?;
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let reply = loopback::http_client()
                            .post(&upstream)
                            .header("Content-Type", "application/kerberos")
                            .body(body)
                            .send()
                            .await?;
                        let status = reply.status();
                        let reply = reply.bytes().await?;
                        let head = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\n\r\n",
                            reply.len()
                        );
                        socket.get_mut().write_all(head.as_bytes()).await?;
                        socket.get_mut().write_all(&reply).await?;
                    }
                }
                .await;
                if let Err(error) = result {
                    eprintln!("KDC proxy connection failed: {error:#}");
                }
            });
        }
    });
    Ok((port, count))
}

// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
#[tokio::test]
async fn smb_injection_accepts_the_user_alone_for_a_proxy_username_with_a_domain() -> anyhow::Result<()> {
    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "smb");
    provision_mapping(
        config_handle.http_port(),
        &token,
        (&format!("PROXY\\{PROXY_USERNAME}"), PROXY_PASSWORD),
        (TARGET_USERNAME, TARGET_PASSWORD),
        None,
    )
    .await?;

    let session = smb_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    let tree = tokio::time::timeout(TIMEOUT, session.tree_connect(SmbTarget::SHARE)).await??;
    let read = tokio::time::timeout(TIMEOUT, tree.read_file("hello.txt")).await??;
    let with_domain = smb_session_as(
        config_handle.http_port(),
        &token,
        ironsmb_tokio::Credentials {
            domain: Some("PROXY".to_owned()),
            ..ironsmb_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD)
                .with_package(ironsmb_tokio::connector::SspiPackage::Ntlm)
        },
    )
    .await;

    assert_eq!(read, SmbTarget::CONTENT);
    assert!(with_domain.is_ok(), "the full proxy username: {with_domain:?}");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
// The client may reach the KDC with blocking requests: the counting KDC proxy needs a thread of its own.
#[tokio::test(flavor = "multi_thread")]
async fn smb_injection_accepts_kerberos_with_tickets_from_the_gateway_kdc() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let jti = uuid::Uuid::new_v4();
    let token = association_token_with_jti(&format!("127.0.0.1:{}", target.port), "smb", jti);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (TARGET_USERNAME, TARGET_PASSWORD),
        None,
    )
    .await?;
    let (kdc_proxy_port, kdc_messages) = spawn_counting_kdc_proxy(session_kdc_url(http_port, jti)).await?;

    let mut client = Client::connect(http_port).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    client.read_response().await?;
    let smb = tokio::time::timeout(
        TIMEOUT,
        ironsmb_tokio::Client::connect_stream(
            client.into_stream(),
            "127.0.0.1",
            ironsmb_tokio::ClientConfig::default(),
        ),
    )
    .await
    .context("SMB negotiation timed out")??;
    let mut credentials = ironsmb_tokio::Credentials::new(PROXY_PRINCIPAL, PROXY_PASSWORD)
        .with_package(ironsmb_tokio::connector::SspiPackage::Kerberos);
    credentials.kdc_url = Some(format!("http://127.0.0.1:{kdc_proxy_port}/KdcProxy"));
    let session = tokio::time::timeout(TIMEOUT, smb.authenticate(&credentials))
        .await
        .context("SMB authentication timed out")??;
    let tree = tokio::time::timeout(TIMEOUT, session.tree_connect(SmbTarget::SHARE)).await??;
    let read = tokio::time::timeout(TIMEOUT, tree.read_file("hello.txt")).await??;

    assert_eq!(read, SmbTarget::CONTENT);
    let kdc_messages = kdc_messages.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        kdc_messages >= 2,
        "{kdc_messages} Kerberos messages went to the Gateway's KDC"
    );
    Ok(())
}

/// NTLM credentials for RPC.
pub(super) fn rpc_ntlm(username: &str, password: &str) -> ironmsrpc_tokio::connector::Credentials {
    let mut credentials = ironmsrpc_tokio::connector::Credentials::new(username, password);
    credentials.package = ironmsrpc_tokio::connector::AuthPackage::Ntlm;
    credentials
}

/// Binds `interface` over `pipe`, at packet privacy with `credentials` for the service `spn`, or without
/// authentication.
pub(crate) async fn bind_over_pipe(
    session: &ironsmb_tokio::Session,
    pipe: &str,
    interface: ironmsrpc_tokio::pdu::SyntaxId,
    authentication: Option<(&ironmsrpc_tokio::connector::Credentials, &str)>,
) -> anyhow::Result<ironmsrpc_tokio::RpcClient<ironmsrpc_tokio::PipeTransport>> {
    let ipc = tokio::time::timeout(TIMEOUT, session.tree_connect("IPC$")).await??;
    let config = ironmsrpc_tokio::connector::BindConfig::new(vec![interface]);
    let binder = match authentication {
        Some((credentials, spn)) => ironmsrpc_tokio::sspi_binder(
            config.with_auth_level(ironmsrpc_tokio::pdu::AuthLevel::PKT_PRIVACY),
            credentials,
            spn,
        )?,
        None => ironmsrpc_tokio::connector::Binder::new(config)?,
    };
    let rpc = tokio::time::timeout(TIMEOUT, ironmsrpc_tokio::RpcClient::connect_pipe(&ipc, pipe, binder))
        .await
        .context("MS-RPC bind timed out")??;
    Ok(rpc)
}

/// The account that the RPC service behind the pipe sees.
pub(crate) async fn rpc_caller(
    rpc: &ironmsrpc_tokio::RpcClient<ironmsrpc_tokio::PipeTransport>,
) -> anyhow::Result<String> {
    let caller = tokio::time::timeout(
        TIMEOUT,
        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_WHOAMI, None, b""),
    )
    .await??;
    Ok(String::from_utf8(caller)?.to_lowercase())
}

// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
#[tokio::test]
async fn smb_injection_covers_rpc_authentication_inside_a_named_pipe() -> anyhow::Result<()> {
    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "smb");
    provision(config_handle.http_port(), &token, None).await?;
    let session = smb_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    // Larger than a fragment and than what a pipe takes at once.
    let big = (0..=u8::MAX).cycle().take(300_000).collect::<Vec<_>>();

    let credentials = rpc_ntlm(PROXY_USERNAME, PROXY_PASSWORD);
    let authentication = Some((&credentials, "host/gateway"));
    let first = bind_over_pipe(&session, SmbTarget::RPC_PIPE, MsrpcTarget::INTERFACE, authentication).await?;
    let second = bind_over_pipe(&session, SmbTarget::RPC_PIPE, MsrpcTarget::INTERFACE, authentication).await?;
    let callers = [rpc_caller(&first).await?, rpc_caller(&second).await?];
    let echoed = tokio::time::timeout(
        TIMEOUT,
        first.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_ECHO, None, &big),
    )
    .await??;
    // A pipe that closes leaves the session and the other pipes alone.
    tokio::time::timeout(TIMEOUT, first.close()).await??;
    let after = rpc_caller(&second).await?;
    let tree = tokio::time::timeout(TIMEOUT, session.tree_connect(SmbTarget::SHARE)).await??;
    let read = tokio::time::timeout(TIMEOUT, tree.read_file("hello.txt")).await??;

    for caller in callers.iter().chain([&after]) {
        assert!(
            caller.ends_with(TARGET_USERNAME),
            "the target must see the target credential, not {caller:?}"
        );
    }
    assert!(echoed == big, "the echo differs");
    assert_eq!(read, SmbTarget::CONTENT);
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
#[tokio::test]
async fn smb_injection_refuses_rpc_inside_a_named_pipe_with_another_credential() -> anyhow::Result<()> {
    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "smb");
    provision(config_handle.http_port(), &token, None).await?;
    let session = smb_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;

    // What the target itself would accept.
    let credentials = rpc_ntlm(TARGET_USERNAME, TARGET_PASSWORD);
    let authentication = Some((&credentials, "host/gateway"));
    let result = match bind_over_pipe(&session, SmbTarget::RPC_PIPE, MsrpcTarget::INTERFACE, authentication).await {
        // The last message of NTLM has no answer: the refusal comes with the first call.
        Ok(rpc) => rpc_caller(&rpc).await,
        Err(error) => Err(error),
    };

    assert!(result.is_err(), "the call went through as {result:?}");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
#[tokio::test]
async fn smb_injection_answers_with_a_logon_failure_when_the_target_refuses_the_login() -> anyhow::Result<()> {
    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "smb");
    provision_target(
        config_handle.http_port(),
        &token,
        (TARGET_USERNAME, "not the password"),
        None,
    )
    .await?;

    let error = smb_session(config_handle.http_port(), &token, PROXY_PASSWORD)
        .await
        .err()
        .context("the login went through")?;

    let smb_error = error
        .downcast_ref::<ironsmb_tokio::Error>()
        .with_context(|| format!("not an SMB error: {error:#}"))?;
    assert_eq!(smb_error.status(), Some(ironsmb_tokio::pdu::NtStatus::LOGON_FAILURE));
    let text = format!("{error:#} {error:?}");
    assert!(
        !text.contains(TARGET_USERNAME),
        "the client learned the account: {text}"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
#[tokio::test]
async fn smb_injection_relays_pipes_without_rpc_authentication() -> anyhow::Result<()> {
    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "smb");
    provision(config_handle.http_port(), &token, None).await?;
    let session = smb_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;

    let rpc = bind_over_pipe(&session, SmbTarget::RPC_PIPE, MsrpcTarget::INTERFACE, None).await?;
    let caller = rpc_caller(&rpc).await?;
    let ipc = tokio::time::timeout(TIMEOUT, session.tree_connect("IPC$")).await??;
    let options = ironsmb_tokio::OpenOptions::new().read(true).write(true);
    let pipe = tokio::time::timeout(TIMEOUT, ipc.open(SmbTarget::ECHO_PIPE, &options)).await??;
    let echoed = tokio::time::timeout(TIMEOUT, pipe.transceive(b"no RPC".to_vec(), 1024)).await??;

    assert_eq!(caller, "", "RPC without authentication names nobody");
    assert_eq!(echoed, b"no RPC");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
// The client may reach the KDC with blocking requests: the counting KDC proxy needs a thread of its own.
#[tokio::test(flavor = "multi_thread")]
async fn smb_injection_accepts_kerberos_inside_a_named_pipe() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let jti = uuid::Uuid::new_v4();
    let token = association_token_with_jti(&format!("127.0.0.1:{}", target.port), "smb", jti);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (TARGET_USERNAME, TARGET_PASSWORD),
        None,
    )
    .await?;
    let (kdc_proxy_port, kdc_messages) = spawn_counting_kdc_proxy(session_kdc_url(http_port, jti)).await?;
    let session = smb_session_as(
        http_port,
        &token,
        ironsmb_tokio::Credentials::new(PROXY_PRINCIPAL, PROXY_PASSWORD)
            .with_package(ironsmb_tokio::connector::SspiPackage::Ntlm),
    )
    .await?;

    let mut credentials = ironmsrpc_tokio::connector::Credentials::new(PROXY_PRINCIPAL, PROXY_PASSWORD);
    credentials.package = ironmsrpc_tokio::connector::AuthPackage::Kerberos;
    credentials.kdc_url = Some(format!("http://127.0.0.1:{kdc_proxy_port}/KdcProxy"));
    let authentication = Some((&credentials, "host/127.0.0.1"));
    let rpc = bind_over_pipe(&session, SmbTarget::RPC_PIPE, MsrpcTarget::INTERFACE, authentication).await?;
    let caller = rpc_caller(&rpc).await?;

    assert!(
        caller.ends_with(TARGET_USERNAME),
        "the target must see the target credential, not {caller:?}"
    );
    let kdc_messages = kdc_messages.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        kdc_messages >= 2,
        "{kdc_messages} Kerberos messages went to the Gateway's KDC"
    );
    Ok(())
}

/// Live RPC at packet privacy inside a named pipe with credential injection: asks the endpoint mapper over
/// `\pipe\epmapper`. Skipped unless the variables of `live_smb_injection_connects_to_a_share_of_the_target` are set.
// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
#[tokio::test]
async fn live_smb_injection_maps_an_endpoint_over_an_authenticated_pipe() -> anyhow::Result<()> {
    let (Ok(target), Ok(username), Ok(password)) = (
        std::env::var("DGW_TEST_SMB_TARGET"),
        std::env::var("DGW_TEST_SMB_USERNAME"),
        std::env::var("DGW_TEST_SMB_PASSWORD"),
    ) else {
        eprintln!("DGW_TEST_SMB_TARGET, DGW_TEST_SMB_USERNAME or DGW_TEST_SMB_PASSWORD is not set; skipping");
        return Ok(());
    };
    let connection_options = std::env::var("DGW_TEST_SMB_KRB_KDC")
        .ok()
        .map(|krb_kdc| serde_json::json!({ "krb_kdc": krb_kdc }));
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target, "smb");
    provision_target(
        config_handle.http_port(),
        &token,
        (&username, &password),
        connection_options,
    )
    .await?;
    let session = smb_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;

    let credentials = rpc_ntlm(PROXY_USERNAME, PROXY_PASSWORD);
    let authentication = Some((&credentials, "host/gateway"));
    let rpc = bind_over_pipe(&session, "epmapper", ironmsrpc_tokio::epm::EPM, authentication).await?;
    let port = tokio::time::timeout(
        TIMEOUT,
        ironmsrpc_tokio::epm::map_tcp_with(&rpc, REMOTE_SERVICE_CONTROL),
    )
    .await??;

    assert_ne!(port, 0);
    Ok(())
}

/// MS-SCMR, which Windows registers on TCP on every machine.
const REMOTE_SERVICE_CONTROL: ironmsrpc_tokio::pdu::SyntaxId = ironmsrpc_tokio::pdu::SyntaxId::new(
    ironmsrpc_tokio::pdu::Uuid::new(
        0x367A_BB81,
        0x9844,
        0x35F1,
        [0xAD, 0x32, 0x98, 0xF0, 0x38, 0x00, 0x10, 0x03],
    ),
    2,
    0,
);

/// Opens a clean path session for `token` with security `none` and authenticates as the proxy
/// user with `password`, with NTLM.
pub(crate) async fn smb_session(http_port: u16, token: &str, password: &str) -> anyhow::Result<ironsmb_tokio::Session> {
    let credentials = ironsmb_tokio::Credentials::new(PROXY_USERNAME, password)
        .with_package(ironsmb_tokio::connector::SspiPackage::Ntlm);
    smb_session_as(http_port, token, credentials).await
}

/// Opens a clean path session for `token` with security `none` and authenticates with `credentials`.
async fn smb_session_as(
    http_port: u16,
    token: &str,
    credentials: ironsmb_tokio::Credentials,
) -> anyhow::Result<ironsmb_tokio::Session> {
    let mut client = Client::connect(http_port).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;
    anyhow::ensure!(
        response["credential_injection"] == true,
        "unexpected response: {response}"
    );

    let smb = tokio::time::timeout(
        TIMEOUT,
        ironsmb_tokio::Client::connect_stream(client.into_stream(), "gateway", ironsmb_tokio::ClientConfig::default()),
    )
    .await
    .context("SMB negotiation timed out")??;
    let session = tokio::time::timeout(TIMEOUT, smb.authenticate(&credentials))
        .await
        .context("SMB authentication timed out")??;
    Ok(session)
}

/// A file server whose one account is the target credential, with a share holding `hello.txt` and two pipes:
/// one that echoes, and the RPC service of [`MsrpcTarget`], which accepts the target credential.
pub(crate) struct SmbTarget {
    pub(crate) port: u16,
    share: tempfile::TempDir,
    _server: ironsmb_server::ServerHandle,
}

impl SmbTarget {
    pub(super) const SHARE: &str = "data";
    pub(super) const CONTENT: &[u8] = b"served by the target";
    const ECHO_PIPE: &str = "echo";
    pub(crate) const RPC_PIPE: &str = "echorpc";

    pub(crate) async fn start() -> anyhow::Result<Self> {
        let share = tempfile::tempdir()?;
        std::fs::write(share.path().join("hello.txt"), Self::CONTENT)?;
        let users = vec![ironmsrpc_server::User::new(TARGET_USERNAME, "", TARGET_PASSWORD)];
        let rpc = ironmsrpc_server::PipeEndpoint::new(
            ironmsrpc_server::Services::new(vec![Arc::new(MsrpcEcho)]),
            ironmsrpc_server::ConnectionConfig::new(Vec::new())
                .with_authenticator(Arc::new(ironmsrpc_server::SspiAuthenticator::new("TARGET", users))),
        );
        let config = ironsmb_server::ServerConfig::default()
            .with_user(ironsmb_server::User::new(TARGET_USERNAME, TARGET_PASSWORD))
            .with_pipe(Self::ECHO_PIPE, Arc::new(|| Box::<ironsmb_server::EchoPipe>::default()))
            .with_pipe(Self::RPC_PIPE, Arc::new(move || Box::new(RpcPipe(rpc.open()))))
            .with_share(ironsmb_server::Share::new(Self::SHARE, share.path()));
        let server = ironsmb_server::Server::bind("127.0.0.1:0", config).await?;
        let port = server.local_addr().port();
        Ok(Self {
            port,
            share,
            _server: server.spawn(),
        })
    }
}

/// One open of an RPC pipe, as a pipe of the file server.
struct RpcPipe(ironmsrpc_server::PipeServer);

impl ironsmb_server::PipeHandler for RpcPipe {
    fn write(&mut self, data: &[u8]) {
        self.0.write(data);
    }

    fn next_message(&mut self) -> Option<Vec<u8>> {
        self.0.next_message()
    }
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
#[tokio::test]
async fn winrm_injection_queries_the_target_with_the_target_credential() -> anyhow::Result<()> {
    let target = WinRmTarget::start(None).await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target.address.to_string(), "winrm-http");
    provision(config_handle.http_port(), &token, None).await?;

    let mut client = winrm_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    let processes = tokio::time::timeout(TIMEOUT, client.query(WinRmTarget::QUERY)).await??;

    assert_eq!(processes.len(), 2);
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
#[tokio::test]
async fn winrm_injection_reconnects_to_the_target_when_it_closes_the_connection() -> anyhow::Result<()> {
    let target = WinRmTarget::start(Some(1)).await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target.address.to_string(), "winrm-http");
    provision(config_handle.http_port(), &token, None).await?;

    let mut client = winrm_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    let first = tokio::time::timeout(TIMEOUT, client.query(WinRmTarget::QUERY)).await??;
    let second = tokio::time::timeout(TIMEOUT, client.query(WinRmTarget::QUERY)).await??;

    assert_eq!((first.len(), second.len()), (2, 2));
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
#[tokio::test]
async fn winrm_injection_refuses_an_authentication_other_than_the_proxy_credential() -> anyhow::Result<()> {
    let target = WinRmTarget::start(None).await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target.address.to_string(), "winrm-http");
    provision(config_handle.http_port(), &token, None).await?;

    let result = winrm_session(config_handle.http_port(), &token, TARGET_PASSWORD).await;

    assert!(
        result.is_err(),
        "the target password must not authenticate to the Gateway"
    );
    Ok(())
}

/// Live query with credential injection, skipped unless `DGW_TEST_WINRM_TARGET` names a WinRM server as
/// `host:5985`; the target credential comes from `DGW_TEST_WINRM_USERNAME` (`DOMAIN\user`) and
/// `DGW_TEST_WINRM_PASSWORD`, and `DGW_TEST_WINRM_KRB_KDC` optionally names the KDC as `tcp://host:88`
/// or as the URL of its KDC proxy, `https://host/KdcProxy`.
// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
#[tokio::test]
async fn live_winrm_injection_queries_the_target() -> anyhow::Result<()> {
    let (Ok(target), Ok(username), Ok(password)) = (
        std::env::var("DGW_TEST_WINRM_TARGET"),
        std::env::var("DGW_TEST_WINRM_USERNAME"),
        std::env::var("DGW_TEST_WINRM_PASSWORD"),
    ) else {
        eprintln!("DGW_TEST_WINRM_TARGET, DGW_TEST_WINRM_USERNAME or DGW_TEST_WINRM_PASSWORD is not set; skipping");
        return Ok(());
    };
    let connection_options = std::env::var("DGW_TEST_WINRM_KRB_KDC")
        .ok()
        .map(|krb_kdc| serde_json::json!({ "krb_kdc": krb_kdc }));
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target, "winrm-http");
    provision_target(
        config_handle.http_port(),
        &token,
        (&username, &password),
        connection_options,
    )
    .await?;

    let mut client = winrm_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    let systems = tokio::time::timeout(TIMEOUT, client.query("SELECT * FROM Win32_OperatingSystem")).await??;

    assert_eq!(systems.len(), 1);
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
// The client may reach the KDC with blocking requests: the counting KDC proxy needs a thread of its own.
#[tokio::test(flavor = "multi_thread")]
async fn winrm_injection_accepts_kerberos_with_tickets_from_the_gateway_kdc() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let target = WinRmTarget::start(None).await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let jti = uuid::Uuid::new_v4();
    let token = association_token_with_jti(&target.address.to_string(), "winrm-http", jti);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (TARGET_USERNAME, TARGET_PASSWORD),
        None,
    )
    .await?;
    let (kdc_proxy_port, kdc_messages) = spawn_counting_kdc_proxy(session_kdc_url(http_port, jti)).await?;

    for package in [
        ironwmi_tokio::AuthPackage::Kerberos,
        ironwmi_tokio::AuthPackage::Negotiate,
    ] {
        let mut client = Client::connect(http_port).await?;
        client
            .send_request(
                &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
                &[],
            )
            .await?;
        client.read_response().await?;
        let mut credentials = ironwmi_tokio::Credentials::new(PROXY_PRINCIPAL, PROXY_PASSWORD);
        credentials.package = package;
        credentials.kdc_url = Some(format!("http://127.0.0.1:{kdc_proxy_port}/KdcProxy"));
        let mut winrm = tokio::time::timeout(
            TIMEOUT,
            ironwmi_tokio::WinRmConnector::http(&target.address.ip().to_string(), credentials).connect_over(
                ironwmi_tokio::UpstreamStream::plain(client.into_stream()),
                WinRmTarget::NAMESPACE,
            ),
        )
        .await
        .context("WinRM authentication timed out")??;
        let processes = tokio::time::timeout(TIMEOUT, winrm.query(WinRmTarget::QUERY)).await??;

        assert_eq!(processes.len(), 2, "{package:?}");
    }
    let kdc_messages = kdc_messages.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        kdc_messages >= 2,
        "{kdc_messages} Kerberos messages went to the Gateway's KDC"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
#[tokio::test]
async fn winrm_injection_accepts_credssp_with_the_proxy_credential() -> anyhow::Result<()> {
    let target = WinRmTarget::start(None).await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target.address.to_string(), "winrm-http");
    provision(config_handle.http_port(), &token, None).await?;

    let mut credentials = ironwmi_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD);
    credentials.package = ironwmi_tokio::AuthPackage::Ntlm;
    let mut winrm = winrm_credssp_session(
        config_handle.http_port(),
        &token,
        &target.address.ip().to_string(),
        credentials,
    )
    .await?;
    let processes = tokio::time::timeout(TIMEOUT, winrm.query(WinRmTarget::QUERY)).await??;

    assert_eq!(
        processes.len(),
        2,
        "the target answers the query made with the target credential"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
// The client and the acceptor reach the KDC with blocking requests: the counting KDC proxy needs a
// thread of its own.
#[tokio::test(flavor = "multi_thread")]
async fn winrm_injection_accepts_credssp_with_kerberos_from_the_gateway_kdc() -> anyhow::Result<()> {
    let (config_handle, _process) = start_gateway().await?;
    winrm_queries_with_credssp_and_kerberos(config_handle.http_port()).await
}

/// Queries a target over CredSSP, with Kerberos tickets from the Gateway's KDC.
pub(super) async fn winrm_queries_with_credssp_and_kerberos(http_port: u16) -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let target = WinRmTarget::start(None).await?;
    // The client's Negotiate tries Kerberos for a host name only, not for an address.
    let jti = uuid::Uuid::new_v4();
    let token = association_token_with_jti(&format!("localhost:{}", target.address.port()), "winrm-http", jti);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (TARGET_USERNAME, TARGET_PASSWORD),
        None,
    )
    .await?;
    let (kdc_proxy_port, kdc_messages) = spawn_counting_kdc_proxy(session_kdc_url(http_port, jti)).await?;

    // An sspi-rs client asks a user-to-user ticket for `HTTP/localhost`, the second service name.
    let mut credentials = ironwmi_tokio::Credentials::new(PROXY_PRINCIPAL, PROXY_PASSWORD);
    credentials.package = ironwmi_tokio::AuthPackage::Kerberos;
    credentials.kdc_url = Some(format!("http://127.0.0.1:{kdc_proxy_port}/KdcProxy"));
    let mut winrm = winrm_credssp_session(http_port, &token, "localhost", credentials).await?;
    let processes = tokio::time::timeout(TIMEOUT, winrm.query(WinRmTarget::QUERY)).await??;

    assert_eq!(
        processes.len(),
        2,
        "the target answers the query made with the target credential"
    );
    let kdc_messages = kdc_messages.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        kdc_messages >= 2,
        "{kdc_messages} Kerberos messages went to the Gateway's KDC"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
// The client reaches the KDC with blocking requests.
#[rstest]
#[case::ntlm(false)]
#[case::kerberos(true)]
#[tokio::test(flavor = "multi_thread")]
async fn live_winrm_injection_takes_credssp_from_the_client(#[case] kerberos: bool) -> anyhow::Result<()> {
    let (Ok(target), Ok(username), Ok(password)) = (
        std::env::var("DGW_TEST_WINRM_TARGET"),
        std::env::var("DGW_TEST_WINRM_USERNAME"),
        std::env::var("DGW_TEST_WINRM_PASSWORD"),
    ) else {
        eprintln!("DGW_TEST_WINRM_TARGET, DGW_TEST_WINRM_USERNAME or DGW_TEST_WINRM_PASSWORD is not set; skipping");
        return Ok(());
    };
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let jti = uuid::Uuid::new_v4();
    let token = association_token_with_jti(&target, "winrm-http", jti);
    let proxy_username = if kerberos {
        "proxy-user@PROXY.TEST"
    } else {
        PROXY_USERNAME
    };
    provision_mapping(
        http_port,
        &token,
        (proxy_username, PROXY_PASSWORD),
        (&username, &password),
        None,
    )
    .await?;

    let mut credentials = ironwmi_tokio::Credentials::new(proxy_username, PROXY_PASSWORD);
    if kerberos {
        credentials.package = ironwmi_tokio::AuthPackage::Kerberos;
        credentials.kdc_url = Some(session_kdc_url(http_port, jti));
    } else {
        credentials.package = ironwmi_tokio::AuthPackage::Ntlm;
    }
    let host = target.rsplit_once(':').map_or(target.as_str(), |(host, _)| host);
    let mut client = winrm_credssp_session(http_port, &token, host, credentials).await?;
    let systems = tokio::time::timeout(TIMEOUT, client.query("SELECT * FROM Win32_OperatingSystem")).await??;

    assert_eq!(systems.len(), 1);
    Ok(())
}

/// Opens a clean path session for `token` with security `none` and authenticates with CredSSP to
/// the service host `host`.
async fn winrm_credssp_session(
    http_port: u16,
    token: &str,
    host: &str,
    credentials: ironwmi_tokio::Credentials,
) -> anyhow::Result<ironwmi_tokio::WinRmClient> {
    let mut client = Client::connect(http_port).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    client.read_response().await?;
    let winrm = tokio::time::timeout(
        TIMEOUT,
        ironwmi_tokio::WinRmConnector::credssp(host, credentials).connect_over(
            ironwmi_tokio::UpstreamStream::plain(client.into_stream()),
            WinRmTarget::NAMESPACE,
        ),
    )
    .await
    .context("WinRM authentication timed out")??;
    Ok(winrm)
}

/// Opens a clean path session for `token` with security `none` and authenticates as the proxy
/// user with `password`, with NTLM.
async fn winrm_session(http_port: u16, token: &str, password: &str) -> anyhow::Result<ironwmi_tokio::WinRmClient> {
    let mut client = Client::connect(http_port).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;
    anyhow::ensure!(
        response["credential_injection"] == true,
        "unexpected response: {response}"
    );

    let credentials = ironwmi_tokio::Credentials::new(PROXY_USERNAME.to_owned(), password.to_owned());
    let winrm = tokio::time::timeout(
        TIMEOUT,
        ironwmi_tokio::WinRmConnector::http("gateway", credentials).connect_over(
            ironwmi_tokio::UpstreamStream::plain(client.into_stream()),
            WinRmTarget::NAMESPACE,
        ),
    )
    .await
    .context("WinRM authentication timed out")??;
    Ok(winrm)
}

/// A WinRM server accepting the target credential, with two `Win32_Process` instances.
pub(super) struct WinRmTarget {
    pub(super) address: std::net::SocketAddr,
    _server: ironwmi_server::WinRmServer,
}

impl WinRmTarget {
    pub(super) const NAMESPACE: &str = "root\\cimv2";
    pub(super) const QUERY: &str = "SELECT * FROM Win32_Process";

    /// Starts the server, which closes each connection after `requests_per_connection` requests when given.
    pub(super) async fn start(requests_per_connection: Option<usize>) -> anyhow::Result<Self> {
        let mut config = ironwmi_server::ServerConfig::with_user(TARGET_USERNAME, TARGET_PASSWORD);
        config.requests_per_connection = requests_per_connection;
        let server = ironwmi_server::WinRmServer::start(config, Self::repository()).await?;
        Ok(Self {
            address: server.address(),
            _server: server,
        })
    }

    /// Starts the server over HTTPS, and returns it with the DER of the certificate it presents.
    pub(super) async fn start_https() -> anyhow::Result<(Self, Vec<u8>)> {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let certificate = certified.cert.der().to_vec();
        let config = ironwmi_server::ServerConfig::with_user(TARGET_USERNAME, TARGET_PASSWORD);
        let server = ironwmi_server::WinRmServer::start_tls(
            config,
            Self::repository(),
            vec![certificate.clone()],
            certified.signing_key.serialize_der(),
        )
        .await?;
        let target = Self {
            address: server.address(),
            _server: server,
        };
        Ok((target, certificate))
    }

    fn repository() -> ironwmi_server::Repository {
        let mut repository = ironwmi_server::Repository::new();
        for (name, handle) in [("System", "4"), ("cmd.exe", "100")] {
            repository.add(
                Self::NAMESPACE,
                ironwmi_tokio::wsman::Instance::new("Win32_Process", "")
                    .with("Name", ironwmi_tokio::wsman::Value::Text(name.into()))
                    .with("Handle", ironwmi_tokio::wsman::Value::Text(handle.into())),
            );
        }
        repository
    }
}

// oracle: contract docs/CONTRACT.clean-path.md §msrpc-injection
#[tokio::test]
async fn msrpc_injection_calls_the_target_as_the_target_credential() -> anyhow::Result<()> {
    let target = MsrpcTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target.address.to_string(), "msrpc");
    provision(config_handle.http_port(), &token, None).await?;

    let rpc = msrpc_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    let caller = tokio::time::timeout(
        TIMEOUT,
        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_WHOAMI, None, b""),
    )
    .await??;
    let echoed = tokio::time::timeout(
        TIMEOUT,
        rpc.call(
            &MsrpcTarget::INTERFACE,
            MsrpcTarget::OP_ECHO,
            None,
            b"through the Gateway",
        ),
    )
    .await??;

    assert!(
        String::from_utf8(caller)?.to_lowercase().ends_with(TARGET_USERNAME),
        "the target must see the target credential"
    );
    assert_eq!(echoed, b"through the Gateway");
    Ok(())
}

// A client may ask for its tickets while it opens the connection they are for.
// oracle: contract docs/CONTRACT.clean-path.md §session-kdc
#[tokio::test(flavor = "multi_thread")]
async fn the_session_kdc_answers_a_client_that_asks_before_its_connection_is_there() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let target = MsrpcTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let jti = uuid::Uuid::new_v4();
    let token = association_token_with_jti(&target.address.to_string(), "msrpc", jti);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (TARGET_USERNAME, TARGET_PASSWORD),
        None,
    )
    .await?;
    let (kdc_proxy_port, kdc_messages) = spawn_counting_kdc_proxy(session_kdc_url(http_port, jti)).await?;

    let (mut late, stream) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        while kdc_messages.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Long enough for the Gateway to have the request first.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut stream = injected_stream(http_port, &token).await?;
        tokio::io::copy_bidirectional(&mut late, &mut stream).await?;
        anyhow::Ok(())
    });
    let mut credentials = ironmsrpc_tokio::connector::Credentials::new(PROXY_PRINCIPAL, PROXY_PASSWORD);
    credentials.package = ironmsrpc_tokio::connector::AuthPackage::Kerberos;
    credentials.kdc_url = Some(format!("http://127.0.0.1:{kdc_proxy_port}/KdcProxy"));
    let spn = format!("host/{}", target.address.ip());
    let rpc = msrpc_bind_over(stream, &credentials, &spn, MsrpcTarget::INTERFACE).await?;
    let caller = tokio::time::timeout(
        TIMEOUT,
        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_WHOAMI, None, b""),
    )
    .await??;

    assert!(String::from_utf8(caller)?.to_lowercase().ends_with(TARGET_USERNAME));
    Ok(())
}

// The client learns that the target lacks the interface, not that the target cannot be reached.
// oracle: [C706] appendix E, nca_s_unk_if
#[tokio::test]
async fn msrpc_injection_tells_the_client_that_the_target_lacks_an_interface() -> anyhow::Result<()> {
    const MISSING: ironmsrpc_tokio::pdu::SyntaxId = ironmsrpc_tokio::epm::EPM;

    let target = MsrpcTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target.address.to_string(), "msrpc");
    provision(config_handle.http_port(), &token, None).await?;

    let rpc = msrpc_session_binding(config_handle.http_port(), &token, PROXY_PASSWORD, MISSING).await?;
    let error = tokio::time::timeout(TIMEOUT, rpc.call(&MISSING, 0, None, b""))
        .await?
        .expect_err("the target lacks the interface");

    assert!(
        matches!(
            error,
            ironmsrpc_tokio::Error::Fault {
                status: ironmsrpc_tokio::pdu::status::NCA_S_UNK_IF,
                ..
            }
        ),
        "{error:?}"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §msrpc-injection
// The client reaches the KDC with blocking requests: the counting KDC proxy needs a thread of its own.
#[tokio::test(flavor = "multi_thread")]
async fn msrpc_injection_accepts_kerberos_with_tickets_from_the_gateway_kdc() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let target = MsrpcTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let jti = uuid::Uuid::new_v4();
    let token = association_token_with_jti(&target.address.to_string(), "msrpc", jti);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (TARGET_USERNAME, TARGET_PASSWORD),
        None,
    )
    .await?;
    let (kdc_proxy_port, kdc_messages) = spawn_counting_kdc_proxy(session_kdc_url(http_port, jti)).await?;

    let mut client = Client::connect(http_port).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    client.read_response().await?;
    let mut credentials = ironmsrpc_tokio::connector::Credentials::new(PROXY_PRINCIPAL, PROXY_PASSWORD);
    credentials.package = ironmsrpc_tokio::connector::AuthPackage::Kerberos;
    credentials.kdc_url = Some(format!("http://127.0.0.1:{kdc_proxy_port}/KdcProxy"));
    let spn = format!("host/{}", target.address.ip());
    let rpc = msrpc_bind_over(client.into_stream(), &credentials, &spn, MsrpcTarget::INTERFACE).await?;
    let caller = tokio::time::timeout(
        TIMEOUT,
        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_WHOAMI, None, b""),
    )
    .await??;

    assert!(
        String::from_utf8(caller)?.to_lowercase().ends_with(TARGET_USERNAME),
        "the target must see the target credential"
    );
    let kdc_messages = kdc_messages.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        kdc_messages >= 2,
        "{kdc_messages} Kerberos messages went to the Gateway's KDC"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §msrpc-injection
#[tokio::test]
async fn msrpc_injection_refuses_an_authentication_other_than_the_proxy_credential() -> anyhow::Result<()> {
    let target = MsrpcTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target.address.to_string(), "msrpc");
    provision(config_handle.http_port(), &token, None).await?;

    let result = match msrpc_session(config_handle.http_port(), &token, TARGET_PASSWORD).await {
        Ok(rpc) => tokio::time::timeout(
            TIMEOUT,
            rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_WHOAMI, None, b""),
        )
        .await?
        .map(drop)
        .map_err(anyhow::Error::from),
        Err(error) => Err(error),
    };

    assert!(
        result.is_err(),
        "the target password must not authenticate to the Gateway"
    );
    Ok(())
}

/// Opens a clean path session for `token` with security `none` and binds [`MsrpcTarget::INTERFACE`],
/// authenticated as the proxy user with `password` (NTLM, packet privacy).
async fn msrpc_session(
    http_port: u16,
    token: &str,
    password: &str,
) -> anyhow::Result<ironmsrpc_tokio::RpcClient<ironmsrpc_tokio::StreamTransport<tokio::io::DuplexStream>>> {
    msrpc_session_binding(http_port, token, password, MsrpcTarget::INTERFACE).await
}

/// [`msrpc_session`] binding `interface`.
async fn msrpc_session_binding(
    http_port: u16,
    token: &str,
    password: &str,
    interface: ironmsrpc_tokio::pdu::SyntaxId,
) -> anyhow::Result<ironmsrpc_tokio::RpcClient<ironmsrpc_tokio::StreamTransport<tokio::io::DuplexStream>>> {
    let mut client = Client::connect(http_port).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;
    anyhow::ensure!(
        response["credential_injection"] == true,
        "unexpected response: {response}"
    );

    let mut credentials = ironmsrpc_tokio::connector::Credentials::new(PROXY_USERNAME, password);
    credentials.package = ironmsrpc_tokio::connector::AuthPackage::Ntlm;
    msrpc_bind_over(client.into_stream(), &credentials, "host/gateway", interface).await
}

/// Binds `interface` over `stream` with `credentials` for the service `spn`, at packet privacy.
pub(super) async fn msrpc_bind_over<S>(
    stream: S,
    credentials: &ironmsrpc_tokio::connector::Credentials,
    spn: &str,
    interface: ironmsrpc_tokio::pdu::SyntaxId,
) -> anyhow::Result<ironmsrpc_tokio::RpcClient<ironmsrpc_tokio::StreamTransport<S>>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let config = ironmsrpc_tokio::connector::BindConfig::new(vec![interface])
        .with_auth_level(ironmsrpc_tokio::pdu::AuthLevel::PKT_PRIVACY);
    let binder = ironmsrpc_tokio::sspi_binder(config, credentials, spn)?;
    let rpc = tokio::time::timeout(
        TIMEOUT,
        ironmsrpc_tokio::RpcClient::bind(ironmsrpc_tokio::StreamTransport::new(stream), binder),
    )
    .await
    .context("MS-RPC bind timed out")??;
    Ok(rpc)
}

/// Live endpoint mapper lookup with credential injection, skipped unless `DGW_TEST_MSRPC_TARGET` names a domain
/// controller's endpoint mapper as `host:135`; the target credential comes from `DGW_TEST_MSRPC_USERNAME`
/// (`DOMAIN\user`) and `DGW_TEST_MSRPC_PASSWORD`, and `DGW_TEST_MSRPC_KRB_KDC` optionally names the KDC as
/// `tcp://host:88` or as the URL of its KDC proxy, `https://host/KdcProxy`.
// oracle: contract docs/CONTRACT.clean-path.md §msrpc-injection
#[tokio::test]
async fn live_msrpc_injection_maps_an_endpoint_on_the_target() -> anyhow::Result<()> {
    /// MS-SAMR, which a domain controller registers on TCP.
    const SAMR: ironmsrpc_tokio::pdu::SyntaxId = ironmsrpc_tokio::pdu::SyntaxId::new(
        ironmsrpc_tokio::pdu::Uuid::new(
            0x1234_5778,
            0x1234,
            0xABCD,
            [0xEF, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAC],
        ),
        1,
        0,
    );

    let (Ok(target), Ok(username), Ok(password)) = (
        std::env::var("DGW_TEST_MSRPC_TARGET"),
        std::env::var("DGW_TEST_MSRPC_USERNAME"),
        std::env::var("DGW_TEST_MSRPC_PASSWORD"),
    ) else {
        eprintln!("DGW_TEST_MSRPC_TARGET, DGW_TEST_MSRPC_USERNAME or DGW_TEST_MSRPC_PASSWORD is not set; skipping");
        return Ok(());
    };
    let connection_options = std::env::var("DGW_TEST_MSRPC_KRB_KDC")
        .ok()
        .map(|krb_kdc| serde_json::json!({ "krb_kdc": krb_kdc }));
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target, "msrpc");
    provision_target(
        config_handle.http_port(),
        &token,
        (&username, &password),
        connection_options,
    )
    .await?;

    let rpc = msrpc_session_binding(
        config_handle.http_port(),
        &token,
        PROXY_PASSWORD,
        ironmsrpc_tokio::epm::EPM,
    )
    .await?;
    let port = tokio::time::timeout(TIMEOUT, ironmsrpc_tokio::epm::map_tcp_with(&rpc, SAMR)).await??;

    assert_ne!(port, 0);
    Ok(())
}

/// An RPC server accepting the target credential, with one interface that echoes stubs and names
/// the caller.
pub(crate) struct MsrpcTarget {
    pub(super) address: std::net::SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl MsrpcTarget {
    pub(crate) const INTERFACE: ironmsrpc_tokio::pdu::SyntaxId = ironmsrpc_tokio::pdu::SyntaxId::new(
        ironmsrpc_tokio::pdu::Uuid::new(0x1234_5678, 0x9ABC, 0xDEF0, [1, 2, 3, 4, 5, 6, 7, 8]),
        1,
        0,
    );
    pub(super) const OP_ECHO: u16 = 0;
    pub(super) const OP_WHOAMI: u16 = 1;

    pub(super) async fn start() -> anyhow::Result<Self> {
        let services = ironmsrpc_server::Services::new(vec![Arc::new(MsrpcEcho)]);
        let users = vec![ironmsrpc_server::User::new(TARGET_USERNAME, "", TARGET_PASSWORD)];
        let config = ironmsrpc_server::ConnectionConfig::new(Vec::new())
            .with_authenticator(Arc::new(ironmsrpc_server::SspiAuthenticator::new("TARGET", users)));
        let (address, task) = ironmsrpc_server::Server::new(services, config).spawn_local().await?;
        Ok(Self { address, task })
    }

    /// The service behind an RPC over HTTP proxy ([MS-RPCH]) that authenticates each connection with NTLM, as
    /// the target user.
    pub(super) async fn start_rpc_proxy() -> anyhow::Result<Self> {
        let services = ironmsrpc_server::Services::new(vec![Arc::new(MsrpcEcho)]);
        let users = || vec![ironmsrpc_server::User::new(TARGET_USERNAME, "", TARGET_PASSWORD)];
        let config = ironmsrpc_server::ConnectionConfig::new(Vec::new())
            .with_authenticator(Arc::new(ironmsrpc_server::SspiAuthenticator::new("TARGET", users())));
        let channels = ironmsrpc_tokio::http::RpcProxyChannels::with_authenticator(Arc::new(
            ironmsrpc_server::SspiAuthenticator::new("PROXY", users()),
        ));
        let (address, task) = ironmsrpc_server::Server::new(services, config)
            .spawn_local_rpc_proxy(channels)
            .await?;
        Ok(Self { address, task })
    }
}

impl Drop for MsrpcTarget {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct MsrpcEcho;

impl ironmsrpc_server::Service for MsrpcEcho {
    fn interface(&self) -> ironmsrpc_tokio::pdu::SyntaxId {
        MsrpcTarget::INTERFACE
    }

    fn call(&self, call: &ironmsrpc_server::CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match opnum {
            MsrpcTarget::OP_ECHO => Ok(stub.to_vec()),
            MsrpcTarget::OP_WHOAMI => Ok(call.client.unwrap_or_default().as_bytes().to_vec()),
            _ => Err(ironmsrpc_tokio::pdu::status::NCA_S_OP_RNG_ERROR),
        }
    }
}

pub(super) const PROXY_USERNAME: &str = "proxy-user";
pub(crate) const PROXY_PASSWORD: &str = "proxy-secret";
pub(super) const TARGET_USERNAME: &str = "target-user";
pub(super) const TARGET_PASSWORD: &str = "target-secret";

/// Scope token for `/jet/preflight`; token validation is disabled, so the signature is fake.
fn preflight_token() -> String {
    let header = BASE64_URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT","cty":"SCOPE"}"#);
    let body = serde_json::json!({
        "scope": "gateway.preflight",
        "exp": 9999999999u64,
        "nbf": 0,
        "jti": uuid::Uuid::new_v4().to_string(),
    });
    format!("{header}.{}.ZHVtbXk", BASE64_URL_SAFE_NO_PAD.encode(body.to_string()))
}

/// Provisions the proxy and target credentials for `token`, and the target host key fingerprint when given.
pub(crate) async fn provision(http_port: u16, token: &str, ssh_host_key_sha256: Option<&str>) -> anyhow::Result<()> {
    let connection_options =
        ssh_host_key_sha256.map(|fingerprint| serde_json::json!({ "ssh_host_key_sha256": fingerprint }));
    provision_target(http_port, token, (TARGET_USERNAME, TARGET_PASSWORD), connection_options).await
}

/// [`provision`] with the given target credential.
pub(super) async fn provision_target(
    http_port: u16,
    token: &str,
    target: (&str, &str),
    connection_options: Option<serde_json::Value>,
) -> anyhow::Result<()> {
    provision_mapping(
        http_port,
        token,
        (PROXY_USERNAME, PROXY_PASSWORD),
        target,
        connection_options,
    )
    .await
}

/// [`provision`] with the given proxy and target credentials.
pub(super) async fn provision_mapping(
    http_port: u16,
    token: &str,
    (proxy_username, proxy_password): (&str, &str),
    (target_username, target_password): (&str, &str),
    connection_options: Option<serde_json::Value>,
) -> anyhow::Result<()> {
    let mut operations = vec![serde_json::json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "kind": "provision-credentials",
        "token": token,
        "proxy_credential": { "kind": "username-password", "username": proxy_username, "password": proxy_password },
        "target_credential": { "kind": "username-password", "username": target_username, "password": target_password },
        "time_to_live": 300,
    })];
    if let Some(connection_options) = connection_options {
        operations.push(serde_json::json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "kind": "provision-connection-options",
            "token": token,
            "connection_options": connection_options,
            "time_to_live": 300,
        }));
    }

    preflight(http_port, &operations).await
}

/// Runs preflight operations, all of which must succeed.
async fn preflight(http_port: u16, operations: &[serde_json::Value]) -> anyhow::Result<()> {
    let outputs: Vec<serde_json::Value> = loopback::http_client()
        .post(format!("http://127.0.0.1:{http_port}/jet/preflight"))
        .bearer_auth(preflight_token())
        .json(operations)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    for output in outputs {
        anyhow::ensure!(output["kind"] == "ack", "preflight operation failed: {output}");
    }
    Ok(())
}

fn ssh_config(password: &str, gateway_host_key_sha256: Vec<u8>) -> ironssh_tokio::Config {
    ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password(PROXY_USERNAME, password),
        ironssh_tokio::HostKeyPolicy::Sha256Fingerprints(vec![gateway_host_key_sha256]),
    )
}

/// A `gssapi-with-mic` login as `principal` to `host/<service_host>`, with tickets from `kdc_url`.
pub(super) fn ssh_kerberos_config(
    principal: &str,
    service_host: &str,
    kdc_url: String,
    gateway_host_key_sha256: Vec<u8>,
) -> ironssh_tokio::Config {
    let user = principal.split_once('@').map_or(principal, |(user, _)| user);
    let mut config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password(user, ""),
        ironssh_tokio::HostKeyPolicy::Sha256Fingerprints(vec![gateway_host_key_sha256]),
    );
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::GssapiWithMic];
    config.kerberos = Some(ironssh_tokio::KerberosSettings {
        kdc_url: Some(kdc_url),
        client_computer_name: "client".to_owned(),
        backend: ironssh_tokio::SspiBackend::Portable,
        ..ironssh_tokio::KerberosSettings::new(principal, PROXY_PASSWORD.to_owned(), service_host)
    });
    config
}

pub(super) fn sha256(data: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha256::digest(data).to_vec()
}

/// An SSH server accepting the target credential, whose sessions answer `echo X` with `X`, and
/// `print N and leave` with N bytes before the server ends the connection.
pub(super) struct SshTarget {
    pub(super) port: u16,
    host_key: ironssh_tokio::UserKey,
}

impl SshTarget {
    /// The `direct-tcpip` target the server serves, as an echo of what the channel sends.
    pub(super) const ECHO_HOST: &str = "echo.example";
    pub(super) const ECHO_PORT: u32 = 7;
    /// What the server sends on each connection it forwards for a `tcpip-forward`, from this originator.
    pub(super) const FORWARDED: &[u8] = b"forwarded by the target";
    pub(super) const FORWARD_ORIGINATOR: (&str, u32) = ("192.0.2.7", 50_000);

    pub(super) async fn start() -> anyhow::Result<Self> {
        let host_key = ironssh_tokio::UserKey::from_picky(picky::ssh::SshPrivateKey::generate_ed25519(None, None)?)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let key = host_key.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let mut config = ironssh_connector::ServerConfig::new(key.clone());
                config
                    .passwords
                    .push((TARGET_USERNAME.to_owned(), TARGET_PASSWORD.to_owned()));
                config
                    .direct_tcpip_targets
                    .push((Self::ECHO_HOST.to_owned(), Self::ECHO_PORT));
                config.allow_tcpip_forward = true;
                tokio::spawn(serve_ssh(socket, config));
            }
        });
        Ok(Self { port, host_key })
    }

    /// The host key fingerprint as OpenSSH prints it.
    fn fingerprint(&self) -> String {
        format!(
            "SHA256:{}",
            BASE64_STANDARD_NO_PAD.encode(sha256(self.host_key.public_key_blob()))
        )
    }
}

async fn serve_ssh(mut socket: TcpStream, config: ironssh_connector::ServerConfig) -> anyhow::Result<()> {
    use ironssh_connector::ServerEvent;

    let mut server = ironssh_connector::ServerConnector::new(config)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut echoes = std::collections::HashSet::new();
    let mut forwarded = std::collections::HashSet::new();
    let mut leaves = false;
    loop {
        while let Some(event) = server.poll_event() {
            match event {
                ServerEvent::Exec { channel, command } if command.starts_with("print ") => {
                    let len = command.split(' ').nth(1).context("no length")?.parse()?;
                    server.send_data(channel, &vec![b'x'; len])?;
                    server.exit_status(channel, 0)?;
                    server.close(channel)?;
                    leaves = true;
                }
                ServerEvent::Exec { channel, command } => {
                    let argument = command.strip_prefix("echo ").unwrap_or_default();
                    server.send_data(channel, format!("{argument}\n").as_bytes())?;
                    server.exit_status(channel, 0)?;
                    server.close(channel)?;
                }
                ServerEvent::DirectTcpip { channel, .. } => {
                    echoes.insert(channel);
                }
                ServerEvent::Data { channel, data } if echoes.contains(&channel) => server.send_data(channel, &data)?,
                ServerEvent::Eof(channel) if echoes.contains(&channel) => {
                    server.send_eof(channel)?;
                    server.close(channel)?;
                }
                ServerEvent::TcpipForward { address, port } => {
                    let (originator, originator_port) = SshTarget::FORWARD_ORIGINATOR;
                    forwarded.insert(server.open_forwarded(&address, port, originator, originator_port)?);
                }
                ServerEvent::ChannelConfirmed(channel) if forwarded.contains(&channel) => {
                    server.send_data(channel, SshTarget::FORWARDED)?;
                    server.send_eof(channel)?;
                    server.close(channel)?;
                }
                _ => {}
            }
        }
        let output = server.take_output();
        if !output.is_empty() {
            socket.write_all(&output).await?;
        }
        if leaves {
            socket.shutdown().await?;
            while socket.read(&mut buf).await? > 0 {}
            return Ok(());
        }
        let n = socket.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        server.receive(&buf[..n])?;
    }
}

/// Live SSH login with credential injection, skipped unless `DGW_TEST_SSH_TARGET` names an SSH server as
/// `host:22`; the target credential comes from `DGW_TEST_SSH_USERNAME` and `DGW_TEST_SSH_PASSWORD`.
// oracle: contract docs/CONTRACT.clean-path.md §ssh-injection
#[tokio::test]
async fn live_ssh_injection_runs_a_command_on_the_target() -> anyhow::Result<()> {
    let (Ok(target), Ok(username), Ok(password)) = (
        std::env::var("DGW_TEST_SSH_TARGET"),
        std::env::var("DGW_TEST_SSH_USERNAME"),
        std::env::var("DGW_TEST_SSH_PASSWORD"),
    ) else {
        eprintln!("DGW_TEST_SSH_TARGET, DGW_TEST_SSH_USERNAME or DGW_TEST_SSH_PASSWORD is not set; skipping");
        return Ok(());
    };
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&target, "ssh");
    provision_target(config_handle.http_port(), &token, (&username, &password), None).await?;

    let mut client = Client::connect(config_handle.http_port()).await?;
    client
        .send_request(
            &serde_json::json!({ "version": 1, "token": token, "security": "none" }),
            &[],
        )
        .await?;
    let response = client.read_response().await?;
    let gateway_host_key = BASE64_STANDARD.decode(response["ssh_host_key"].as_str().context("ssh_host_key")?)?;
    let ssh = tokio::time::timeout(
        TIMEOUT,
        ironssh_tokio::Client::connect_stream(
            client.into_stream(),
            ssh_config(PROXY_PASSWORD, sha256(&gateway_host_key)),
        ),
    )
    .await
    .context("SSH login timed out")?
    .context("SSH login through the Gateway")?;
    let output = tokio::time::timeout(TIMEOUT, ssh.exec("whoami")).await??;

    assert_eq!(output.exit_status, Some(0));
    assert!(!output.stdout.is_empty());
    Ok(())
}

pub(crate) async fn start_gateway() -> anyhow::Result<(DgwConfigHandle, Child)> {
    let config_handle = DgwConfig::builder()
        .disable_token_validation(true)
        .build()
        .init()
        .context("init config")?;

    let mut process = dgw_tokio_cmd()
        .env("DGATEWAY_CONFIG_PATH", config_handle.config_dir())
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .spawn()
        .context("start Devolutions Gateway")?;

    wait_for_tcp_port(&mut process, config_handle.http_port()).await?;

    Ok((config_handle, process))
}

/// Claims traffic events until one is recorded, since the Gateway records them after the session ends.
async fn claim_one_traffic_event(http_port: u16) -> anyhow::Result<serde_json::Value> {
    let header = BASE64_URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT","cty":"SCOPE"}"#);
    let body = serde_json::json!({
        "scope": "gateway.traffic.claim",
        "exp": 9999999999u64,
        "nbf": 0,
        "jti": uuid::Uuid::new_v4().to_string(),
    });
    let token = format!("{header}.{}.ZHVtbXk", BASE64_URL_SAFE_NO_PAD.encode(body.to_string()));
    let url = format!("http://127.0.0.1:{http_port}/jet/traffic/claim?lease_ms=60000&max=10");
    let client = loopback::http_client();

    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        let events: Vec<serde_json::Value> = client
            .post(&url)
            .bearer_auth(&token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if let Some(event) = events.into_iter().next() {
            return Ok(event);
        }
        anyhow::ensure!(tokio::time::Instant::now() < deadline, "no traffic event recorded");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// An unsigned association token for `127.0.0.1:<port>`.
pub(crate) fn token(port: u16) -> String {
    token_for(&format!("127.0.0.1:{port}"))
}

/// An unsigned association token for `target`.
fn token_for(target: &str) -> String {
    association_token(target, "unknown")
}

/// An unsigned association token for `target` and the application protocol `jet_ap`.
pub(crate) fn association_token(target: &str, jet_ap: &str) -> String {
    association_token_with_jti(target, jet_ap, uuid::Uuid::new_v4())
}

/// [`association_token`] with the given `jti`.
fn association_token_with_jti(target: &str, jet_ap: &str, jti: uuid::Uuid) -> String {
    association_token_with(target, jet_ap, serde_json::json!({ "jti": jti }))
}

/// [`association_token`] with the given claims added, or replacing its own.
fn association_token_with(target: &str, jet_ap: &str, claims: serde_json::Value) -> String {
    let header = BASE64_URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT","cty":"ASSOCIATION"}"#);
    let mut body = serde_json::json!({
        "dst_hst": target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": jet_ap,
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4(),
        "nbf": 0,
    });
    if let (Some(body), serde_json::Value::Object(claims)) = (body.as_object_mut(), claims) {
        body.extend(claims);
    }
    let body = BASE64_URL_SAFE_NO_PAD.encode(body.to_string());
    format!("{header}.{body}.ZHVtbXk")
}

fn cert_chain(response: &serde_json::Value) -> anyhow::Result<Vec<Vec<u8>>> {
    response["server_cert_chain"]
        .as_array()
        .context("server_cert_chain")?
        .iter()
        .map(|cert| Ok(BASE64_STANDARD.decode(cert.as_str().context("certificate string")?)?))
        .collect()
}

async fn within(task: tokio::task::JoinHandle<anyhow::Result<()>>) -> anyhow::Result<()> {
    tokio::time::timeout(TIMEOUT, task)
        .await
        .context("target timed out")?
        .context("target panicked")?
}

async fn echo_once(mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) -> anyhow::Result<()> {
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await?;
    stream.write_all(&buf[..n]).await?;
    stream.flush().await?;
    Ok(())
}

/// A WebSocket client of `/jet/cleanpath` that sees the binary messages as one byte stream.
pub(crate) struct Client {
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    buf: Vec<u8>,
}

impl Client {
    pub(crate) async fn connect(port: u16) -> anyhow::Result<Self> {
        let url = format!("ws://127.0.0.1:{port}/jet/cleanpath");
        let stream = tokio_tungstenite::MaybeTlsStream::Plain(loopback::connect(port).await?);
        let (ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::client_async(url, stream))
            .await
            .context("the WebSocket handshake timed out")??;
        Ok(Self { ws, buf: Vec::new() })
    }

    async fn close(&mut self) -> anyhow::Result<()> {
        self.ws.close(None).await?;
        // The Gateway answers with its own Close once the relay has ended.
        while let Some(Ok(message)) = tokio::time::timeout(TIMEOUT, self.ws.next()).await? {
            if let Message::Close(_) = message {
                break;
            }
        }
        Ok(())
    }

    /// Turns the client into a byte stream for the protocol that runs over the relay.
    fn into_stream(self) -> tokio::io::DuplexStream {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let Self { ws, buf } = self;
            let (mut ws_tx, mut ws_rx) = ws.split();
            let (mut reader, mut writer) = tokio::io::split(ours);

            let to_gateway = async {
                let mut chunk = vec![0u8; 16 * 1024];
                loop {
                    let n = reader.read(&mut chunk).await?;
                    if n == 0 {
                        break;
                    }
                    ws_tx.send(Message::Binary(chunk[..n].to_vec().into())).await?;
                }
                ws_tx.close().await?;
                anyhow::Ok(())
            };
            let from_gateway = async {
                writer.write_all(&buf).await?;
                while let Some(message) = ws_rx.next().await {
                    match message? {
                        Message::Binary(data) => writer.write_all(&data).await?,
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
                writer.shutdown().await?;
                anyhow::Ok(())
            };

            let _ = tokio::join!(to_gateway, from_gateway);
        });
        theirs
    }

    pub(crate) async fn write(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        self.ws.send(Message::Binary(bytes.to_vec().into())).await?;
        Ok(())
    }

    /// Sends the request PDU and `trailing` in one message, so the trailing bytes arrive before the response.
    pub(crate) async fn send_request(&mut self, request: &serde_json::Value, trailing: &[u8]) -> anyhow::Result<()> {
        let body = serde_json::to_vec(request)?;
        let mut message = u32::try_from(body.len())?.to_be_bytes().to_vec();
        message.extend_from_slice(&body);
        message.extend_from_slice(trailing);
        self.write(&message).await
    }

    pub(crate) async fn read_response(&mut self) -> anyhow::Result<serde_json::Value> {
        let len = self.read_exact(4).await?;
        let len = u32::from_be_bytes(len.try_into().expect("4 bytes"));
        let body = self.read_exact(usize::try_from(len)?).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    pub(crate) async fn read_exact(&mut self, n: usize) -> anyhow::Result<Vec<u8>> {
        while self.buf.len() < n {
            let message = tokio::time::timeout(TIMEOUT, self.ws.next())
                .await
                .context("read timed out")?
                .context("WebSocket closed")??;
            match message {
                Message::Binary(data) => self.buf.extend_from_slice(&data),
                Message::Close(_) => anyhow::bail!("WebSocket closed"),
                _ => {}
            }
        }
        Ok(self.buf.drain(..n).collect())
    }
}

/// The most plaintext a TLS record carries (RFC 8446 §5.1).
pub(super) const TLS_MAX_RECORD_PLAINTEXT: usize = 16 * 1024;

/// The plaintext lengths of the TLS records that carry `messages`, when each message gets records of its own.
pub(super) fn records_per_message(messages: &[usize]) -> Vec<usize> {
    messages
        .iter()
        .flat_map(|&len| {
            let full = std::iter::repeat_n(TLS_MAX_RECORD_PLAINTEXT, len / TLS_MAX_RECORD_PLAINTEXT);
            let rest = (len % TLS_MAX_RECORD_PLAINTEXT != 0).then_some(len % TLS_MAX_RECORD_PLAINTEXT);
            full.chain(rest)
        })
        .collect()
}

/// A TLS 1.3 target that reads slowly through a small receive buffer, so the Gateway's writes meet
/// backpressure, and reports the plaintext length of each application data record the Gateway sent.
pub(super) struct RecordTarget {
    pub(super) port: u16,
    pub(super) certificate: Vec<u8>,
    server: tokio::task::JoinHandle<anyhow::Result<Vec<usize>>>,
}

impl RecordTarget {
    /// Accepts one connection and reads `expected_bytes` of plaintext from it.
    pub(super) fn start(expected_bytes: usize) -> anyhow::Result<Self> {
        let target = TlsTarget::new()?;
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.set_recv_buffer_size(4096)?;
        socket.bind("127.0.0.1:0".parse()?)?;
        let listener = socket.listen(1)?;
        let port = listener.local_addr()?.port();
        let acceptor = target.acceptor.clone();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await?;
            let tap = Arc::new(std::sync::Mutex::new(RecordTap::default()));
            let mut tls = acceptor
                .accept(Tapped {
                    inner: socket,
                    tap: Arc::clone(&tap),
                })
                .await?;
            anyhow::ensure!(
                tls.get_ref().1.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
                "the record overhead below assumes TLS 1.3"
            );
            let mut received = 0;
            let mut chunk = [0u8; 2048];
            while received < expected_bytes {
                tokio::time::sleep(Duration::from_millis(1)).await;
                let n = tls.read(&mut chunk).await?;
                anyhow::ensure!(n != 0, "the Gateway closed after {received} of {expected_bytes} bytes");
                received += n;
            }
            let records = tap.lock().expect("not poisoned").application_data.clone();
            // The first application data record is the client Finished; each record adds its inner content type
            // and a 16-byte AEAD tag to the plaintext (RFC 8446 §5.2).
            Ok(records.iter().skip(1).map(|len| len - 17).collect())
        });
        Ok(Self {
            port,
            certificate: target.cert_der,
            server,
        })
    }

    /// The plaintext length of each application data record the Gateway sent, in order.
    pub(super) async fn records(self) -> anyhow::Result<Vec<usize>> {
        tokio::time::timeout(TIMEOUT, self.server)
            .await
            .context("the target did not receive every byte")??
    }
}

/// Parses the TLS record headers of the bytes read through it.
#[derive(Default)]
struct RecordTap {
    pending: Vec<u8>,
    application_data: Vec<usize>,
}

impl RecordTap {
    fn feed(&mut self, bytes: &[u8]) {
        const APPLICATION_DATA: u8 = 23;
        self.pending.extend_from_slice(bytes);
        while self.pending.len() >= 5 {
            let len = usize::from(u16::from_be_bytes([self.pending[3], self.pending[4]]));
            if self.pending.len() < 5 + len {
                break;
            }
            if self.pending[0] == APPLICATION_DATA {
                self.application_data.push(len);
            }
            self.pending.drain(..5 + len);
        }
    }
}

struct Tapped {
    inner: TcpStream,
    tap: Arc<std::sync::Mutex<RecordTap>>,
}

impl tokio::io::AsyncRead for Tapped {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result {
            this.tap.lock().expect("not poisoned").feed(&buf.filled()[before..]);
        }
        result
    }
}

impl tokio::io::AsyncWrite for Tapped {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) struct TlsTarget {
    cert_der: Vec<u8>,
    server_config: Arc<rustls::ServerConfig>,
    pub(crate) acceptor: TlsAcceptor,
}

impl TlsTarget {
    pub(crate) fn new() -> anyhow::Result<Self> {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
        let cert_der = certified.cert.der().to_vec();
        let key = rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let server_config =
            rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(vec![rustls::pki_types::CertificateDer::from(cert_der.clone())], key)?;
        let server_config = Arc::new(server_config);
        Ok(Self {
            cert_der,
            acceptor: TlsAcceptor::from(Arc::clone(&server_config)),
            server_config,
        })
    }
}

/// A TLS server that shows a certificate and signs the handshake with another key.
pub(crate) fn acceptor_without_the_key(
    version: &'static rustls::SupportedProtocolVersion,
) -> anyhow::Result<TlsAcceptor> {
    #[derive(Debug)]
    struct Resolver(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for Resolver {
        fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    let key = rcgen::KeyPair::generate()?.serialize_der();
    let key = rustls::pki_types::PrivateKeyDer::try_from(key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let certified = rustls::sign::CertifiedKey::new(
        vec![TlsTarget::new()?.cert_der.into()],
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?,
    );
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(&[version])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Resolver(Arc::new(certified))));
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// A PRELOGIN body with VERSION and ENCRYPTION options ([MS-TDS] §2.2.6.5).
fn prelogin_body(encryption: u8) -> Vec<u8> {
    vec![
        0x00, 0x00, 0x0B, 0x00, 0x06, // VERSION at offset 11, 6 bytes
        0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION at offset 17, 1 byte
        0xFF, // terminator
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, // version data
        encryption,
    ]
}

/// One TDS packet with the end-of-message status ([MS-TDS] §2.2.3.1).
fn tds_packet(packet_type: u8, payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(8 + payload.len()).expect("small payload");
    let mut packet = vec![packet_type, 0x01];
    packet.extend_from_slice(&len.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 1, 0]);
    packet.extend_from_slice(payload);
    packet
}

async fn read_tds_packet(socket: &mut TcpStream) -> anyhow::Result<Vec<u8>> {
    let mut header = [0u8; 8];
    socket.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let mut payload = vec![0u8; len - 8];
    socket.read_exact(&mut payload).await?;
    Ok(payload)
}

/// A TDS 7.x server side: the TLS handshake inside PRELOGIN packets, then raw TLS records,
/// echoing the first application data.
///
/// As SQL Server does, it takes each message for a whole flight, and the connection fails otherwise.
async fn tds_tls_echo_once(mut socket: TcpStream, config: Arc<rustls::ServerConfig>) -> anyhow::Result<()> {
    let mut conn = rustls::ServerConnection::new(config)?;

    while conn.is_handshaking() || conn.wants_write() {
        if conn.wants_write() {
            let mut out = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut out)?;
            }
            socket.write_all(&tds_packet(0x12, &out)).await?;
        } else {
            let payload = read_tds_packet(&mut socket).await?;
            conn.read_tls(&mut payload.as_slice())?;
            conn.process_new_packets()?;
            anyhow::ensure!(
                conn.wants_write() || !conn.is_handshaking(),
                "a message ended before the flight of the client"
            );
        }
    }
    anyhow::ensure!(
        conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_2),
        "TLS 1.3 sends messages after its handshake"
    );

    let mut plaintext = Vec::new();
    while plaintext.is_empty() {
        let mut raw = [0u8; 4096];
        let n = socket.read(&mut raw).await?;
        anyhow::ensure!(n != 0, "EOF before application data");
        conn.read_tls(&mut &raw[..n])?;
        conn.process_new_packets()?;
        let mut chunk = [0u8; 64];
        match conn.reader().read(&mut chunk) {
            Ok(n) => plaintext.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
    }

    conn.writer().write_all(&plaintext)?;
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out)?;
    }
    socket.write_all(&out).await?;
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §response
#[tokio::test]
async fn a_client_that_sends_no_request_is_answered_instead_of_held() -> anyhow::Result<()> {
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    // The read below has a deadline of its own, shorter than the Gateway's.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let response = client
        .read_response()
        .await
        .context("the Gateway holds the connection")?;

    assert_eq!(response["error"]["kind"], "http");
    assert_eq!(response["error"]["code"], 400);
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §response
#[tokio::test]
async fn a_target_that_never_answers_the_tls_handshake_is_reported() -> anyhow::Result<()> {
    // Its backlog accepts the connection, and nothing answers.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (config, _gateway) = start_gateway().await?;

    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": token(listener.local_addr()?.port()), "security": "tls" });
    client.send_request(&request, b"").await?;
    // The read below has a deadline of its own, shorter than the Gateway's.
    tokio::time::sleep(Duration::from_secs(12)).await;
    let response = client
        .read_response()
        .await
        .context("the Gateway waits for the target")?;

    assert_eq!(response["error"]["kind"], "http");
    assert_eq!(response["error"]["code"], 502);
    Ok(())
}

/// The group the Gateway negotiates in the `tls` security mode with a target that supports `groups`,
/// once a byte went through the relay both ways.
async fn negotiated_group(
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> anyhow::Result<Option<rustls::NamedGroup>> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let key = rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: groups,
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let mut tls = acceptor.accept(socket).await?;
        let byte = tls.read_u8().await?;
        tls.write_u8(byte).await?;
        tls.flush().await?;
        anyhow::Ok(
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
        )
    });

    let (config, _gateway) = start_gateway().await?;
    let mut client = Client::connect(config.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": token(port), "security": "tls" });
    client.send_request(&request, b"").await?;
    let response = client.read_response().await?;
    anyhow::ensure!(response["error"].is_null(), "{response}");
    client.write(b"x").await?;
    assert_eq!(client.read_exact(1).await?, b"x");
    tokio::time::timeout(TIMEOUT, server).await??
}

// oracle: reference rustls 0.23 src/crypto/aws_lc_rs/mod.rs, DEFAULT_KX_GROUPS
#[tokio::test]
async fn tls_to_the_target_is_post_quantum_when_the_target_supports_it() -> anyhow::Result<()> {
    let group = negotiated_group(rustls::crypto::aws_lc_rs::default_provider().kx_groups).await?;

    assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
    Ok(())
}

// oracle: mutant offering only the hybrid group
#[tokio::test]
async fn tls_to_a_target_without_post_quantum_groups_still_works() -> anyhow::Result<()> {
    use rustls::crypto::aws_lc_rs::kx_group;

    for (group, name) in [
        (kx_group::X25519, rustls::NamedGroup::X25519),
        (kx_group::SECP256R1, rustls::NamedGroup::secp256r1),
    ] {
        assert_eq!(negotiated_group(vec![group]).await?, Some(name));
    }
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §Route
#[tokio::test]
async fn text_and_empty_messages_carry_nothing() -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await?;
        anyhow::Ok(received)
    });
    let (config, _gateway) = start_gateway().await?;
    let mut client = Client::connect(config.http_port()).await?;

    client.ws.send(Message::Text("text".into())).await?;
    client.write(b"").await?;
    let request = serde_json::json!({ "version": 1, "token": token(port), "security": "none" });
    client.send_request(&request, b"").await?;
    let response = client.read_response().await?;
    anyhow::ensure!(response["error"].is_null(), "{response}");
    client.write(b"one").await?;
    client.ws.send(Message::Text("text".into())).await?;
    client.write(b"").await?;
    client.write(b"two").await?;
    client.close().await?;

    let received = tokio::time::timeout(TIMEOUT, server).await???;
    assert_eq!(received, b"onetwo");
    Ok(())
}

// [MS-RDPBCGR] 2.2.1.1.1, the protocols of an RDP Negotiation Request.
const RDP_SSL: u8 = 1;
const RDP_HYBRID: u8 = 2;
const RDP_HYBRID_EX: u8 = 8;

/// An X.224 Connection Request for `protocols` ([MS-RDPBCGR] 4.1.1).
fn rdp_connection_request(protocols: u8) -> [u8; 19] {
    [3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, protocols, 0, 0, 0]
}

/// An X.224 Connection Confirm with the RDP Negotiation structure `kind`: 2 to select the protocol `value`,
/// 3 to refuse with the code `value` ([MS-RDPBCGR] 2.2.1.2).
fn rdp_connection_confirm(kind: u8, value: u8) -> [u8; 19] {
    [3, 0, 0, 19, 14, 0xD0, 0, 0, 0, 0, 0, kind, 0, 8, 0, value, 0, 0, 0]
}

/// A client of `/jet/rdp` whose session has credential injection.
struct InjectedRdpClient {
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    _gateway: Child,
    _config: DgwConfigHandle,
}

impl InjectedRdpClient {
    /// Sends the RDCleanPath request for the target on `port`.
    async fn connect(port: u16, protocols: u8) -> anyhow::Result<Self> {
        let (config, gateway) = start_gateway().await?;
        let destination = format!("127.0.0.1:{port}");
        let token = association_token(&destination, "rdp");
        provision_target(config.http_port(), &token, ("user", TARGET_PASSWORD), None).await?;
        let request = ironrdp_rdcleanpath::RDCleanPathPdu::new_request(
            rdp_connection_request(protocols).to_vec(),
            destination,
            token,
            None,
        )?;

        let url = format!("ws://127.0.0.1:{}/jet/rdp", config.http_port());
        let (mut ws, _) = tokio_tungstenite::connect_async(url).await?;
        ws.send(Message::Binary(request.to_der()?.into())).await?;
        Ok(Self {
            ws,
            _gateway: gateway,
            _config: config,
        })
    }

    async fn response(&mut self) -> anyhow::Result<ironrdp_rdcleanpath::RDCleanPathPdu> {
        // Longer than the time the Gateway gives the target.
        while let Some(message) = tokio::time::timeout(Duration::from_secs(25), self.ws.next()).await? {
            match message? {
                Message::Binary(response) => return Ok(ironrdp_rdcleanpath::RDCleanPathPdu::from_der(&response)?),
                Message::Close(frame) => anyhow::bail!("closed without an answer: {frame:?}"),
                _ => {}
            }
        }
        anyhow::bail!("closed without an answer")
    }
}

/// The Gateway's answer to an RDP session with credential injection to `port`.
async fn injected_rdp_response(port: u16) -> anyhow::Result<ironrdp_rdcleanpath::RDCleanPathPdu> {
    InjectedRdpClient::connect(port, RDP_SSL | RDP_HYBRID)
        .await?
        .response()
        .await
}

/// Waits until the peer closes `stream`, for at most `limit`.
async fn closed_within(limit: Duration, mut stream: impl tokio::io::AsyncRead + Unpin) -> anyhow::Result<()> {
    let mut discarded = Vec::new();
    // A reset closes the connection just as well.
    let _ = tokio::time::timeout(limit, stream.read_to_end(&mut discarded))
        .await
        .context("the connection stayed open")?;
    Ok(())
}

/// A Preconnection PDU of version 2 carrying `payload` ([MS-RDPEPS] 2.2.1.2).
fn preconnection_pdu(payload: &str) -> anyhow::Result<Vec<u8>> {
    let payload: Vec<u16> = payload.encode_utf16().chain([0]).collect();
    let mut pdu = Vec::new();
    pdu.extend_from_slice(&u32::try_from(18 + 2 * payload.len())?.to_le_bytes());
    pdu.extend_from_slice(&[0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]); // Flags, Version, Id
    pdu.extend_from_slice(&u16::try_from(payload.len())?.to_le_bytes());
    pdu.extend(payload.into_iter().flat_map(u16::to_le_bytes));
    Ok(pdu)
}

// The client reads an early user authorization result only if HYBRID_EX was selected, which the Gateway
// sends when the client offered it.
// oracle: spec [MS-RDPBCGR] 5.4.5.2.2
#[tokio::test]
async fn rdp_injection_selects_the_protocol_it_speaks_with_the_client() -> anyhow::Result<()> {
    let target = TlsTarget::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        socket.read_exact(&mut [0; 19]).await?;
        socket.write_all(&rdp_connection_confirm(2, RDP_HYBRID)).await?;
        let tls = target.acceptor.accept(socket).await?;
        closed_within(TIMEOUT, tls).await
    });

    let mut client = InjectedRdpClient::connect(port, RDP_SSL | RDP_HYBRID | RDP_HYBRID_EX).await?;
    let response = client.response().await?;

    let confirm = response.x224_connection_pdu.context("an X.224 confirm")?;
    assert_eq!(confirm.as_bytes(), rdp_connection_confirm(2, RDP_HYBRID_EX));

    // The target never answers the login: only the client leaving can end it this soon.
    drop(client.ws);
    tokio::time::timeout(TIMEOUT * 2, server).await??.context("target")?;
    Ok(())
}

// oracle: RFC 5246 §7.4.3 and RFC 8446 §4.4.3, the server signs the handshake with the key of its certificate
#[rstest]
#[tokio::test]
async fn a_target_without_the_key_of_its_certificate_is_refused(
    #[values(&rustls::version::TLS12, &rustls::version::TLS13)] version: &'static rustls::SupportedProtocolVersion,
    #[values(false, true)] rdp_injection: bool,
) -> anyhow::Result<()> {
    let acceptor = acceptor_without_the_key(version)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        if rdp_injection {
            socket.read_exact(&mut [0; 19]).await?;
            socket.write_all(&rdp_connection_confirm(2, RDP_HYBRID)).await?;
        }
        // The Gateway sends nothing on the connection it refuses.
        let mut received = Vec::new();
        if let Ok(mut tls) = acceptor.accept(socket).await {
            let _ = tls.read_to_end(&mut received).await;
        }
        anyhow::Ok(received)
    });

    if rdp_injection {
        let response = injected_rdp_response(port).await?;
        assert!(response.error.is_some(), "{response:?}");
    } else {
        let (config, _gateway) = start_gateway().await?;
        let token = association_token(&format!("127.0.0.1:{port}"), "tls");
        let mut client = Client::connect(config.http_port()).await?;
        client
            .send_request(
                &serde_json::json!({ "version": 1, "token": token, "security": "tls" }),
                &[],
            )
            .await?;
        let response = client.read_response().await?;
        assert_eq!(response["error"]["code"], 502, "{response}");
    }

    assert!(tokio::time::timeout(TIMEOUT, server).await???.is_empty());
    Ok(())
}

// oracle: reference ironrdp-rdcleanpath 0.3.1 src/lib.rs, new_negotiation_error
#[tokio::test]
async fn rdp_injection_reports_why_the_target_refuses() -> anyhow::Result<()> {
    // [MS-RDPBCGR] 2.2.1.2.2, SSL_NOT_ALLOWED_BY_SERVER.
    let refusal = rdp_connection_confirm(3, 2);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        socket.read_exact(&mut [0; 19]).await?;
        socket.write_all(&refusal).await?;
        anyhow::Ok(())
    });

    let response = injected_rdp_response(port).await?;

    assert!(response.error.is_some());
    let answer = response.x224_connection_pdu.context("the target's answer")?;
    assert_eq!(answer.as_bytes(), refusal);
    within(server).await
}

// oracle: reference devolutions-gateway/src/upstream.rs, SECURE_TIMEOUT
#[tokio::test]
async fn rdp_injection_over_tcp_gives_up_on_a_target_that_does_not_answer() -> anyhow::Result<()> {
    let (config, _gateway) = start_gateway().await?;
    // Connections complete in the backlog, and nothing answers them.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let token = association_token(&listener.local_addr()?.to_string(), "rdp");
    provision_target(config.http_port(), &token, ("user", TARGET_PASSWORD), None).await?;

    let mut client = TcpStream::connect(("127.0.0.1", config.tcp_port())).await?;
    client.write_all(&preconnection_pdu(&token)?).await?;
    client.write_all(&rdp_connection_request(RDP_SSL | RDP_HYBRID)).await?;

    closed_within(Duration::from_secs(25), client).await
}

/// A TSRequest with an NTLM NEGOTIATE_MESSAGE ([MS-CSSP] 2.2.1, [MS-NLMP] 2.2.1.1).
fn ntlm_negotiate_ts_request() -> Vec<u8> {
    let mut request = vec![
        0x30, 57, 0xA0, 3, 2, 1, 6, // Version 6
        0xA1, 50, 0x30, 48, 0x30, 46, 0xA0, 44, 4, 42, // One token
    ];
    request.extend_from_slice(b"NTLMSSP\0");
    request.extend_from_slice(&1u32.to_le_bytes());
    request.extend_from_slice(&0xE208_8297u32.to_le_bytes());
    request.extend_from_slice(&[0; 16]); // No domain, no workstation
    request.extend_from_slice(&[10, 0, 0, 0, 0, 0, 0, 15]);
    request.extend_from_slice(&[0; 2]);
    request
}

// oracle: spec [MS-CSSP] 3.1.5
#[tokio::test]
async fn rdp_injection_over_tcp_logs_in_on_both_sides() -> anyhow::Result<()> {
    let (config, _gateway) = start_gateway().await?;
    rdp_logins_over_tcp(&config).await
}

/// Starts the logins of both sides of an RDP session with credential injection, up to the first NTLM message of each.
pub(super) async fn rdp_logins_over_tcp(config: &DgwConfigHandle) -> anyhow::Result<()> {
    /// Reads one TSRequest and returns whether it carries an NTLM message of type `kind`.
    async fn reads_ntlm(kind: u8, mut stream: impl tokio::io::AsyncRead + Unpin) -> anyhow::Result<bool> {
        let mut received = vec![0; 4096];
        let n = tokio::time::timeout(TIMEOUT, stream.read(&mut received)).await??;
        let message = [b"NTLMSSP\0".as_slice(), &[kind, 0, 0, 0]].concat();
        Ok(received[..n].windows(message.len()).any(|window| window == message))
    }

    let target = TlsTarget::new()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let token = association_token(&listener.local_addr()?.to_string(), "rdp");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        // The Gateway adds a cookie to the client's request: its length is in the TPKT header.
        let mut header = [0; 4];
        socket.read_exact(&mut header).await?;
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        socket.read_exact(&mut vec![0; length - header.len()]).await?;
        socket.write_all(&rdp_connection_confirm(2, RDP_HYBRID)).await?;
        let mut tls = target.acceptor.accept(socket).await?;
        let negotiates = reads_ntlm(1, &mut tls).await?;
        anyhow::Ok((negotiates, tls))
    });
    provision_target(config.http_port(), &token, ("user", TARGET_PASSWORD), None).await?;

    let mut client = TcpStream::connect(("127.0.0.1", config.tcp_port())).await?;
    client.write_all(&preconnection_pdu(&token)?).await?;
    client.write_all(&rdp_connection_request(RDP_SSL | RDP_HYBRID)).await?;
    let mut confirm = [0; 19];
    tokio::time::timeout(TIMEOUT, client.read_exact(&mut confirm)).await??;
    assert_eq!(confirm, rdp_connection_confirm(2, RDP_HYBRID));
    let mut client = super::jet_fwd::tls_with_any_certificate("localhost", client).await?;
    client.write_all(&ntlm_negotiate_ts_request()).await?;

    assert!(reads_ntlm(2, &mut client).await?, "the client gets a challenge");
    let (negotiates, _target) = tokio::time::timeout(TIMEOUT, server).await???;
    assert!(negotiates, "the target gets a login");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §credential-injection
#[tokio::test]
async fn the_tcp_listener_refuses_provisioned_credentials_it_cannot_inject() -> anyhow::Result<()> {
    let (config, _gateway) = start_gateway().await?;
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let token = association_token(&target.local_addr()?.to_string(), "ssh");
    provision(config.http_port(), &token, None).await?;

    let mut client = TcpStream::connect(("127.0.0.1", config.tcp_port())).await?;
    client.write_all(&preconnection_pdu(&token)?).await?;

    closed_within(TIMEOUT, client).await?;
    let reached = tokio::time::timeout(Duration::from_millis(500), target.accept()).await;
    assert!(reached.is_err(), "the target must not see a connection");
    Ok(())
}

// oracle: reference devolutions-gateway/src/listener.rs, FIRST_BYTES_TIMEOUT; rd_clean_path.rs, REQUEST_TIMEOUT
#[tokio::test]
async fn unauthenticated_clients_that_send_nothing_are_closed() -> anyhow::Result<()> {
    let (config, _gateway) = start_gateway().await?;
    let limit = Duration::from_secs(20);

    let tcp = TcpStream::connect(("127.0.0.1", config.tcp_port())).await?;
    let url = format!("ws://127.0.0.1:{}/jet/rdp", config.http_port());
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await?;
    let ws_closed = async {
        tokio::time::timeout(limit, async {
            while let Some(Ok(message)) = ws.next().await {
                if message.is_close() {
                    break;
                }
            }
        })
        .await
        .context("the WebSocket stayed open")
    };

    let (tcp, ws) = tokio::join!(closed_within(limit, tcp), ws_closed);
    tcp?;
    ws
}

// oracle: reference devolutions-gateway/src/rd_clean_path.rs, the answers without injection
#[tokio::test]
async fn rdp_injection_reports_why_the_target_cannot_be_reached() -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    drop(listener);

    let response = injected_rdp_response(port).await?;

    let error = response.error.context("an error")?;
    assert!(
        error.wsa_last_error.is_some() || error.http_status_code.is_some(),
        "{error:?}"
    );
    Ok(())
}

// oracle: reference devolutions-gateway/src/upstream.rs, SECURE_TIMEOUT
#[tokio::test]
async fn rdp_injection_gives_up_on_a_target_that_does_not_answer() -> anyhow::Result<()> {
    // Connections complete in the backlog, and nothing answers them.
    let listener = TcpListener::bind("127.0.0.1:0").await?;

    let response = injected_rdp_response(listener.local_addr()?.port()).await?;

    let error = response.error.context("an error")?;
    assert_eq!(error.wsa_last_error, Some(10060), "{error:?}"); // WSAETIMEDOUT
    Ok(())
}

// oracle: spec docs/JET-spec.md, a relay that cannot comply with `jet_rec` must reject the connection
#[tokio::test]
async fn rdp_clean_path_refuses_proxy_recording() -> anyhow::Result<()> {
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let destination = target.local_addr()?.to_string();
    let token = association_token_with(&destination, "rdp", serde_json::json!({ "jet_rec": "proxy" }));
    let (config, _gateway) = start_gateway().await?;
    let request = ironrdp_rdcleanpath::RDCleanPathPdu::new_request(
        rdp_connection_request(RDP_SSL | RDP_HYBRID).to_vec(),
        destination,
        token,
        None,
    )?;

    let url = format!("ws://127.0.0.1:{}/jet/rdp", config.http_port());
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await?;
    ws.send(Message::Binary(request.to_der()?.into())).await?;
    let message = tokio::time::timeout(TIMEOUT, ws.next()).await?.context("an answer")??;

    let response = ironrdp_rdcleanpath::RDCleanPathPdu::from_der(&message.into_data())?;
    assert_eq!(response.error.context("an error")?.http_status_code, Some(403));
    let reached = tokio::time::timeout(Duration::from_millis(500), target.accept()).await;
    assert!(reached.is_err(), "the target must not see a connection");
    Ok(())
}
