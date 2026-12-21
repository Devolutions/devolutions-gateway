//! The ironmeta protocol clients a browser runs, driven natively over the Gateway's `/jet/fwd/tcp` and
//! `/jet/fwd/tls` WebSocket routes: each test runs the async client core that the client's WebAssembly
//! build wraps, on a WebSocket stream to the Gateway, against a local server for the protocol.

use std::sync::Arc;

use anyhow::Context as _;
use base64::prelude::*;
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt as _};

use super::clean_path::{
    LdapTarget, MsrpcTarget, SmbTarget, SshTarget, TARGET_PASSWORD, TARGET_USERNAME, TIMEOUT, TdsTarget, WinRmTarget,
    sha256, start_gateway,
};

const SESSION_ID: &str = "6f0e8a4c-2b1d-4e7a-9c3f-5d8b1a2e7c40";

/// The Gateway route a test connects through.
#[derive(Clone, Copy)]
enum Route {
    /// `/jet/fwd/tcp`: the Gateway relays the bytes.
    Tcp,
    /// `/jet/fwd/tls`: the Gateway runs TLS to the target, anchored on the target's certificate.
    Tls { certificate: &'static [u8] },
}

/// Opens `route` to `target` (`host:port`) for `jet_ap`, and returns the WebSocket as a byte stream, as
/// the browser clients see it.
async fn fwd(
    http_port: u16,
    target: &str,
    jet_ap: &str,
    route: Route,
) -> anyhow::Result<Compat<tokio::io::DuplexStream>> {
    let mut claims = serde_json::json!({
        "dst_hst": target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": jet_ap,
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
    });
    let path = match route {
        Route::Tcp => "tcp",
        Route::Tls { certificate } => {
            claims["cert_thumb256"] = hex::encode(sha256(certificate)).into();
            "tls"
        }
    };
    let token = unsigned_token("ASSOCIATION", &claims);
    websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/{path}/{SESSION_ID}?token={token}"
    ))
    .await
}

/// A JWT of content type `cty` with `claims` and a dummy signature, for a Gateway that does not validate tokens.
fn unsigned_token(cty: &str, claims: &serde_json::Value) -> String {
    let header = serde_json::json!({ "alg": "RS256", "typ": "JWT", "cty": cty });
    format!(
        "{}.{}.ZHVtbXk",
        BASE64_URL_SAFE_NO_PAD.encode(header.to_string()),
        BASE64_URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

/// Opens the WebSocket at `url` and returns it as a byte stream, one binary message per write.
async fn websocket(url: &str) -> anyhow::Result<Compat<tokio::io::DuplexStream>> {
    let (ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::connect_async(url))
        .await
        .context("WebSocket connection timed out")??;

    let (ours, theirs) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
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
    Ok(theirs.compat())
}

#[tokio::test]
async fn ssh_runs_a_command_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = SshTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = fwd(
        config_handle.http_port(),
        &format!("127.0.0.1:{}", target.port),
        "ssh",
        Route::Tcp,
    )
    .await?;

    let config = ironssh_async::Config::new(
        ironssh_async::Credentials::password(TARGET_USERNAME, TARGET_PASSWORD),
        ironssh_async::HostKeyPolicy::AcceptAny,
    );
    let (client, connection) = tokio::time::timeout(
        TIMEOUT,
        ironssh_async::connect(stream, config, &ironssh_async::NoNetwork),
    )
    .await
    .context("SSH login timed out")??;
    tokio::spawn(connection.run());
    let output = tokio::time::timeout(TIMEOUT, client.exec("echo through the Gateway")).await??;

    assert_eq!(output.stdout, b"through the Gateway\n");
    assert_eq!(output.exit_status, Some(0));
    Ok(())
}

#[tokio::test]
async fn tds_runs_a_query_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = fwd(
        config_handle.http_port(),
        &format!("127.0.0.1:{}", target.port),
        "tds",
        Route::Tcp,
    )
    .await?;

    let mut config = ironsql_async::Config::new();
    config.set_server(&format!("127.0.0.1,{}", target.port))?;
    config.credentials = ironsql_async::Credentials::SqlServer {
        username: TARGET_USERNAME.to_owned(),
        password: TARGET_PASSWORD.to_owned(),
    };
    config.trust_server_certificate = true;
    let tls = ironsql_async::RustlsConnector::new(Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let options = ironsql_async::ConnectOptions {
        tls: Some(&tls),
        ..ironsql_async::ConnectOptions::default()
    };
    let mut client = tokio::time::timeout(TIMEOUT, ironsql_async::Client::connect(stream, config, options))
        .await
        .context("TDS login timed out")??;
    let rows = tokio::time::timeout(TIMEOUT, client.execute("UPDATE t SET c = 1", &[])).await??;

    assert_eq!(rows, TdsTarget::ROWS_AFFECTED);
    Ok(())
}

#[tokio::test]
async fn ldap_binds_with_sealed_ntlm_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = fwd(
        config_handle.http_port(),
        &format!("127.0.0.1:{}", target.port),
        "ldap",
        Route::Tcp,
    )
    .await?;

    let mut client = ironldap_async::Client::new(stream);
    let credentials = ironldap_async::connector::Credentials::new(LdapTarget::LOGON_NAME, TARGET_PASSWORD)
        .with_package(ironldap_async::connector::SspiPackage::Ntlm);
    let bind = ironldap_async::connector::Bind::sasl(
        &credentials,
        "localhost",
        &ironldap_async::connector::SaslOptions::default(),
        Arc::new(ironldap_async::connector::KdcClient),
    )?;
    tokio::time::timeout(TIMEOUT, client.bind(bind, &ironldap_async::NoNetwork))
        .await
        .context("LDAP bind timed out")??;
    let identity = tokio::time::timeout(TIMEOUT, client.who_am_i()).await??;

    assert_eq!(
        identity.to_lowercase(),
        format!("dn:{}", LdapTarget::ACCOUNT_DN).to_lowercase()
    );
    Ok(())
}

#[tokio::test]
async fn ldaps_binds_through_jet_fwd_tls() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let certificate: &'static [u8] = Vec::leak(target.certificate.clone());
    let (config_handle, _process) = start_gateway().await?;
    let stream = fwd(
        config_handle.http_port(),
        &format!("127.0.0.1:{}", target.ldaps_port),
        "ldaps",
        Route::Tls { certificate },
    )
    .await?;

    let mut client = ironldap_async::Client::new(stream);
    tokio::time::timeout(TIMEOUT, client.simple_bind(LdapTarget::ACCOUNT_DN, TARGET_PASSWORD))
        .await
        .context("LDAP bind timed out")??;
    let identity = tokio::time::timeout(TIMEOUT, client.who_am_i()).await??;

    assert_eq!(
        identity.to_lowercase(),
        format!("dn:{}", LdapTarget::ACCOUNT_DN).to_lowercase()
    );
    Ok(())
}

#[tokio::test]
async fn smb_reads_a_file_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = fwd(
        config_handle.http_port(),
        &format!("127.0.0.1:{}", target.port),
        "smb",
        Route::Tcp,
    )
    .await?;

    let (client, driver) = tokio::time::timeout(
        TIMEOUT,
        ironsmb_async::Client::connect(stream, "localhost", ironsmb_async::ClientConfig::default()),
    )
    .await
    .context("SMB negotiation timed out")??;
    tokio::spawn(driver);
    let credentials = ironsmb_async::Credentials::new(TARGET_USERNAME, TARGET_PASSWORD)
        .with_package(ironsmb_async::connector::SspiPackage::Ntlm);
    let session = tokio::time::timeout(TIMEOUT, client.authenticate(&credentials, &ironsmb_async::NoNetwork))
        .await
        .context("SMB authentication timed out")??;
    let tree = tokio::time::timeout(TIMEOUT, session.tree_connect(SmbTarget::SHARE)).await??;
    let content = tokio::time::timeout(TIMEOUT, tree.read_file("hello.txt")).await??;

    assert_eq!(content, SmbTarget::CONTENT);
    Ok(())
}

#[tokio::test]
async fn msrpc_calls_through_jet_fwd_tcp() -> anyhow::Result<()> {
    use ironmsrpc_async::connector::{AuthPackage, BindConfig, Binder, Credentials, KdcClient, SspiProvider};

    let target = MsrpcTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = fwd(
        config_handle.http_port(),
        &target.address.to_string(),
        "msrpc",
        Route::Tcp,
    )
    .await?;

    let config =
        BindConfig::new(vec![MsrpcTarget::INTERFACE]).with_auth_level(ironmsrpc_async::pdu::AuthLevel::PKT_PRIVACY);
    let mut credentials = Credentials::new(TARGET_USERNAME, TARGET_PASSWORD);
    credentials.package = AuthPackage::Ntlm;
    let provider = SspiProvider::new(&credentials, "host/localhost", Arc::new(KdcClient))?;
    let binder = Binder::with_security(config, Box::new(provider))?;
    let mut rpc = tokio::time::timeout(TIMEOUT, ironmsrpc_async::AsyncRpcClient::bind(stream, binder, None))
        .await
        .context("MS-RPC bind timed out")??;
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

    assert!(String::from_utf8(caller)?.to_lowercase().ends_with(TARGET_USERNAME));
    assert_eq!(echoed, b"through the Gateway");
    Ok(())
}

#[tokio::test]
async fn winrm_queries_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = WinRmTarget::start(None).await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = fwd(
        config_handle.http_port(),
        &target.address.to_string(),
        "winrm-http",
        Route::Tcp,
    )
    .await?;

    let mut credentials = ironwmi_winrm::Credentials::new(TARGET_USERNAME, TARGET_PASSWORD);
    credentials.package = ironwmi_winrm::AuthPackage::Ntlm;
    let mut client = tokio::time::timeout(
        TIMEOUT,
        ironwmi_winrm::WinRmClient::connect(
            stream,
            &ironwmi_winrm::Target::http(&target.address.to_string()),
            &credentials,
            WinRmTarget::NAMESPACE,
            &mut ironwmi_winrm::NoKdc,
        ),
    )
    .await
    .context("WinRM authentication timed out")??;
    let instances = tokio::time::timeout(TIMEOUT, client.query(WinRmTarget::QUERY)).await??;

    assert_eq!(instances.len(), 2);
    Ok(())
}

#[tokio::test]
async fn tds_strict_runs_a_query_through_jet_fwd_tls() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let certificate: &'static [u8] = Vec::leak(target.certificate.clone());
    let (config_handle, _process) = start_gateway().await?;
    let stream = fwd(
        config_handle.http_port(),
        &format!("127.0.0.1:{}", target.port),
        "tds",
        Route::Tls { certificate },
    )
    .await?;

    let mut config = ironsql_async::Config::new();
    config.set_server(&format!("127.0.0.1,{}", target.port))?;
    config.credentials = ironsql_async::Credentials::SqlServer {
        username: TARGET_USERNAME.to_owned(),
        password: TARGET_PASSWORD.to_owned(),
    };
    config.encryption = ironsql_async::EncryptionMode::Strict;
    let options = ironsql_async::ConnectOptions {
        transport_is_tls: true,
        ..ironsql_async::ConnectOptions::default()
    };
    let mut client = tokio::time::timeout(TIMEOUT, ironsql_async::Client::connect(stream, config, options))
        .await
        .context("TDS login timed out")??;
    let rows = tokio::time::timeout(TIMEOUT, client.execute("UPDATE t SET c = 1", &[])).await??;

    assert_eq!(rows, TdsTarget::ROWS_AFFECTED);
    Ok(())
}

#[tokio::test]
async fn winrm_https_queries_through_jet_fwd_tls() -> anyhow::Result<()> {
    let (target, certificate) = WinRmTarget::start_https().await?;
    let certificate: &'static [u8] = Vec::leak(certificate);
    let (config_handle, _process) = start_gateway().await?;
    let stream = fwd(
        config_handle.http_port(),
        &target.address.to_string(),
        "winrm-https",
        Route::Tls { certificate },
    )
    .await?;

    let mut credentials = ironwmi_winrm::Credentials::new(TARGET_USERNAME, TARGET_PASSWORD);
    credentials.package = ironwmi_winrm::AuthPackage::Ntlm;
    // The Gateway runs TLS to the target, so the client has no certificate to bind its authentication to.
    let mut client = tokio::time::timeout(
        TIMEOUT,
        ironwmi_winrm::WinRmClient::connect(
            stream,
            &ironwmi_winrm::Target::https(&target.address.to_string()),
            &credentials,
            WinRmTarget::NAMESPACE,
            &mut ironwmi_winrm::NoKdc,
        ),
    )
    .await
    .context("WinRM authentication timed out")??;
    let instances = tokio::time::timeout(TIMEOUT, client.query(WinRmTarget::QUERY)).await??;

    assert_eq!(instances.len(), 2);
    Ok(())
}

/// MS-RPC over a JMUX channel, as the browser's DCOM client reaches the object resolver and the object
/// exporter's dynamic port: the token's `dst_hst` allows any port on the host (`:0`), and only that host.
#[tokio::test]
async fn msrpc_calls_over_a_jmux_channel() -> anyhow::Result<()> {
    use ironmsrpc_async::connector::{AuthPackage, BindConfig, Binder, Credentials, KdcClient, SspiProvider};

    let target = MsrpcTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let claims = serde_json::json!({
        "dst_hst": "tcp://127.0.0.1:0",
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "msrpc",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
    });
    let token = unsigned_token("JMUX", &claims);
    let socket = websocket(&format!(
        "ws://127.0.0.1:{}/jet/jmux?token={token}",
        config_handle.http_port()
    ))
    .await?;
    let (mux, driver) = ironmsrpc_async::jmux::connect(socket);
    tokio::spawn(driver);

    let channel = tokio::time::timeout(TIMEOUT, mux.open(&format!("tcp://{}", target.address)))
        .await
        .context("JMUX channel timed out")??;
    let config =
        BindConfig::new(vec![MsrpcTarget::INTERFACE]).with_auth_level(ironmsrpc_async::pdu::AuthLevel::PKT_PRIVACY);
    let mut credentials = Credentials::new(TARGET_USERNAME, TARGET_PASSWORD);
    credentials.package = AuthPackage::Ntlm;
    let provider = SspiProvider::new(&credentials, "host/localhost", Arc::new(KdcClient))?;
    let binder = Binder::with_security(config, Box::new(provider))?;
    let mut rpc = tokio::time::timeout(TIMEOUT, ironmsrpc_async::AsyncRpcClient::bind(channel, binder, None))
        .await
        .context("MS-RPC bind timed out")??;
    let echoed = tokio::time::timeout(
        TIMEOUT,
        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_ECHO, None, b"over JMUX"),
    )
    .await??;
    let refused = tokio::time::timeout(TIMEOUT, mux.open("tcp://127.0.0.2:135")).await?;

    assert_eq!(echoed, b"over JMUX");
    assert!(
        refused.is_err(),
        "the Gateway must refuse a host the token does not allow"
    );
    Ok(())
}
