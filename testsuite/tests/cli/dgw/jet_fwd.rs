//! The ironmeta protocol clients a browser runs, driven natively over the Gateway's `/jet/fwd/tcp` and
//! `/jet/fwd/tls` WebSocket routes: each test runs the async client core that the client's WebAssembly
//! build wraps, on a WebSocket stream to the Gateway, against a local server for the protocol.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use base64::prelude::*;
use futures_util::{SinkExt as _, StreamExt as _};
use ironldap_async::connector::sspi;
use rstest::rstest;
use testsuite::cli::{dgw_tokio_cmd, wait_for_tcp_port};
use testsuite::dgw_config::DgwConfig;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_rustls::rustls;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::compat::{Compat, TokioAsyncReadCompatExt as _};

use super::clean_path::{
    LdapTarget, MsrpcTarget, PROXY_PASSWORD, PROXY_USERNAME, RecordTarget, SmbTarget, SshTarget, TARGET_PASSWORD,
    TARGET_USERNAME, TIMEOUT, TLS_MAX_RECORD_PLAINTEXT, TdsTarget, TlsTarget, WinRmTarget, acceptor_without_the_key,
    msrpc_bind_over, provision, provision_mapping, provision_target, records_per_message, session_kdc_url, sha256,
    spawn_counting_kdc_proxy, ssh_kerberos_config, start_gateway, tds_config, tds_windows_config,
};

pub(super) const SESSION_ID: &str = "6f0e8a4c-2b1d-4e7a-9c3f-5d8b1a2e7c40";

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
    fwd_as(http_port, SESSION_ID, target, jet_ap, route).await
}

/// [`fwd`] as the session `session_id`, for tests that open several sessions at once.
async fn fwd_as(
    http_port: u16,
    session_id: &str,
    target: &str,
    jet_ap: &str,
    route: Route,
) -> anyhow::Result<Compat<tokio::io::DuplexStream>> {
    let mut claims = serde_json::json!({
        "dst_hst": target,
        "exp": 9999999999u64,
        "jet_aid": session_id,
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
        "ws://127.0.0.1:{http_port}/jet/fwd/{path}/{session_id}?token={token}"
    ))
    .await
}

/// The association token of a forwarding session to `target` for `jet_ap`, with the credentials
/// of credential injection provisioned for it.
async fn provisioned_fwd_token(
    http_port: u16,
    target: &str,
    jet_ap: &str,
    route: Route,
) -> anyhow::Result<(&'static str, String)> {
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
    provision(http_port, &token, None).await?;
    Ok((path, token))
}

/// [`fwd`] for a session whose credentials are provisioned, so the Gateway injects them.
async fn injected_fwd(
    http_port: u16,
    target: &str,
    jet_ap: &str,
    route: Route,
) -> anyhow::Result<Compat<tokio::io::DuplexStream>> {
    let (path, token) = provisioned_fwd_token(http_port, target, jet_ap, route).await?;
    websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/{path}/{SESSION_ID}?token={token}"
    ))
    .await
}

/// A JWT of content type `cty` with `claims` and a dummy signature, for a Gateway that does not validate tokens.
pub(super) fn unsigned_token(cty: &str, claims: &serde_json::Value) -> String {
    let header = serde_json::json!({ "alg": "RS256", "typ": "JWT", "cty": cty });
    format!(
        "{}.{}.ZHVtbXk",
        BASE64_URL_SAFE_NO_PAD.encode(header.to_string()),
        BASE64_URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

/// Opens the WebSocket at `url` and returns it as a byte stream, one binary message per write, sent at once as
/// browsers do.
pub(super) async fn websocket(url: &str) -> anyhow::Result<Compat<tokio::io::DuplexStream>> {
    let port = reqwest::Url::parse(url)?.port().context("no port")?;
    let stream = testsuite::loopback::connect(port).await?;
    let (ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::client_async(url, stream))
        .await
        .context("the WebSocket handshake timed out")??;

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
                    // It reads on once the test dropped its end: a connection closed with unread data is reset, and
                    // the Gateway loses what the test sent last.
                    Message::Binary(data) => drop(writer.write_all(&data).await),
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

// oracle: mutant forwarding with tokio::io::copy_bidirectional in proxy.rs cuts the 12000-byte message at 8 KiB
#[tokio::test]
async fn jet_fwd_tls_sends_each_message_in_records_of_its_own() -> anyhow::Result<()> {
    let messages = [100, 12_000, TLS_MAX_RECORD_PLAINTEXT, 3_000, 40_000, 9_000, 1];
    let target = RecordTarget::start(messages.iter().sum())?;
    let (config, _gateway) = start_gateway().await?;

    let mut claims = serde_json::json!({
        "dst_hst": format!("127.0.0.1:{}", target.port),
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "ldaps",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
    });
    claims["cert_thumb256"] = hex::encode(sha256(&target.certificate)).into();
    let token = unsigned_token("ASSOCIATION", &claims);
    let url = format!(
        "ws://127.0.0.1:{}/jet/fwd/tls/{SESSION_ID}?token={token}",
        config.http_port()
    );
    let (mut ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::connect_async(url))
        .await
        .context("WebSocket connection timed out")??;
    for (i, &len) in messages.iter().enumerate() {
        ws.send(Message::Binary(vec![u8::try_from(i)?; len].into())).await?;
    }

    assert_eq!(target.records().await?, records_per_message(&messages));
    Ok(())
}

// oracle: reference ironssh-connector server (the target)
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

// oracle: reference ironsql-server (the target)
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

// oracle: reference ironldap-server (the target)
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

// oracle: reference ironldap-server (the target)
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

// oracle: reference ironsmb-server (the target)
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

// oracle: reference ironmsrpc-server (the target)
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

// oracle: reference ironwmi-server (the target)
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

// oracle: reference ironsql-server (the target)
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

// oracle: reference ironwmi-server (the target)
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
// oracle: reference ironmsrpc-server (the target)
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
    // The first request of an association carries the verification trailer, whose 4-octet alignment reaches the
    // service as zero octets after the stub ([MS-RPCE] 2.2.2.13): a raw-octet echo comes back exact from the next.
    tokio::time::timeout(
        TIMEOUT,
        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_WHOAMI, None, b""),
    )
    .await??;
    let echoed = tokio::time::timeout(
        TIMEOUT,
        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_ECHO, None, b"over JMUX"),
    )
    .await??;
    let refused = tokio::time::timeout(TIMEOUT, mux.open("tcp://127.0.0.2:135")).await?;

    assert_eq!(echoed, b"over JMUX");
    // oracle: mutant a JMUX channel opened to a host the token does not allow
    assert!(
        refused.is_err(),
        "the Gateway must refuse a host the token does not allow"
    );
    Ok(())
}

// oracle: reference ironldap-server (the target)
#[tokio::test]
async fn ldap_watches_changes_beside_other_operations_through_jet_fwd_tcp() -> anyhow::Result<()> {
    use ironldap_async::pdu::ad::Notification;
    use ironldap_async::pdu::{
        Change, Control, Filter, ModifyOperation, ModifyRequest, PartialAttribute, ProtocolOp, SearchRequest,
        SearchScope,
    };

    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = fwd(
        config_handle.http_port(),
        &format!("127.0.0.1:{}", target.port),
        "ldap",
        Route::Tcp,
    )
    .await?;
    let mut watcher = ironldap_async::Client::new(stream);
    let credentials = ironldap_async::connector::Credentials::new(LdapTarget::LOGON_NAME, TARGET_PASSWORD)
        .with_package(ironldap_async::connector::SspiPackage::Ntlm);
    let bind = ironldap_async::connector::Bind::sasl(
        &credentials,
        "localhost",
        &ironldap_async::connector::SaslOptions::default(),
        Arc::new(ironldap_async::connector::KdcClient),
    )?;
    tokio::time::timeout(TIMEOUT, watcher.bind(bind, &ironldap_async::NoNetwork))
        .await
        .context("LDAP bind timed out")??;
    let mut client = watcher.new_handle();

    // A change notification search never ends by itself: the other handle runs operations meanwhile.
    let request = SearchRequest::new(
        LdapTarget::ACCOUNT_DN,
        SearchScope::BaseObject,
        Filter::present("objectClass"),
    )
    .with_attributes(["description"]);
    let id = watcher
        .start_search(request, vec![Control::from_value(&Notification, true)?])
        .await?;
    let identity = tokio::time::timeout(TIMEOUT, client.who_am_i()).await??;
    let modify = ModifyRequest {
        object: LdapTarget::ACCOUNT_DN.to_owned(),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["watched through the Gateway"]),
        )],
    };
    let (change, modified) = tokio::time::timeout(TIMEOUT, async {
        tokio::join!(watcher.next_response(id), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            client.modify(modify, Vec::new()).await
        })
    })
    .await?;
    modified?;
    watcher.abandon(id).await?;
    drop(client);

    let ProtocolOp::SearchResultEntry(entry) = change?.protocol_op else {
        anyhow::bail!("the change notification is not an entry");
    };
    assert_eq!(entry.object_name.to_lowercase(), LdapTarget::ACCOUNT_DN.to_lowercase());
    assert_eq!(
        identity.to_lowercase(),
        format!("dn:{}", LdapTarget::ACCOUNT_DN).to_lowercase()
    );
    Ok(())
}

// oracle: reference ironssh-connector server (the target)
#[tokio::test]
async fn ssh_forwards_channels_both_ways_through_jet_fwd_tcp() -> anyhow::Result<()> {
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

    // Local forwarding: a direct-tcpip channel to the target's echo service.
    let port = u16::try_from(SshTarget::ECHO_PORT)?;
    let mut local = tokio::time::timeout(
        TIMEOUT,
        client.open_direct_tcpip(SshTarget::ECHO_HOST, port, ("127.0.0.1", 40_000)),
    )
    .await??;
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let writer = local.writer();
    let (echoed, written) = tokio::time::timeout(TIMEOUT, async {
        tokio::join!(local.collect(), async {
            writer.write(&payload).await?;
            writer.eof().await
        })
    })
    .await?;
    written?;

    // Remote forwarding: the target opens a channel for a connection to the port it listens on.
    let mut listener = tokio::time::timeout(TIMEOUT, client.forward_remote("localhost", 0)).await??;
    let (mut remote, originator) = tokio::time::timeout(TIMEOUT, listener.accept())
        .await?
        .context("no forwarded connection")?;
    let forwarded = tokio::time::timeout(TIMEOUT, remote.collect()).await??;

    assert_eq!(echoed?.stdout, payload);
    assert_ne!(listener.port(), 0);
    let (address, originator_port) = SshTarget::FORWARD_ORIGINATOR;
    assert_eq!(originator, (address.to_owned(), originator_port));
    assert_eq!(forwarded.stdout, SshTarget::FORWARDED);
    Ok(())
}

// oracle: reference ironsql-server (the target)
#[tokio::test]
async fn tds_runs_mars_sessions_and_a_bulk_load_through_jet_fwd_tls() -> anyhow::Result<()> {
    use ironsql_async::SqlValue;

    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let certificate = certified.cert.der().to_vec();
    let config = ironsql_server::ServerConfig {
        acceptor: ironsql_server::AcceptorConfig {
            mars: true,
            ..ironsql_server::AcceptorConfig::default()
        },
        tls: Some(ironsql_server::ServerTlsConfig::new(
            vec![certificate.clone()],
            certified.signing_key.serialize_der(),
        )?),
        ..ironsql_server::ServerConfig::default()
    };
    let server = ironsql_server::Server::bind("127.0.0.1:0", config, MarsHandler)
        .await?
        .spawn()?;
    let (config_handle, _process) = start_gateway().await?;
    let mut claims = serde_json::json!({
        "dst_hst": format!("127.0.0.1:{}", server.local_addr().port()),
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "tds",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
    });
    claims["cert_thumb256"] = hex::encode(sha256(&certificate)).into();
    let url = format!(
        "ws://127.0.0.1:{}/jet/fwd/tls/{SESSION_ID}?token={}",
        config_handle.http_port(),
        unsigned_token("ASSOCIATION", &claims)
    );
    let (ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::connect_async(url))
        .await
        .context("WebSocket connection timed out")??;

    let mut config = ironsql_async::Config::new();
    config.set_server(&format!("127.0.0.1,{}", server.local_addr().port()))?;
    config.credentials = ironsql_async::Credentials::SqlServer {
        username: TARGET_USERNAME.to_owned(),
        password: TARGET_PASSWORD.to_owned(),
    };
    config.encryption = ironsql_async::EncryptionMode::Strict;
    config.mars = true;
    let options = ironsql_async::ConnectOptions {
        transport_is_tls: true,
        ..ironsql_async::ConnectOptions::default()
    };
    let stream = MessagePerWrite {
        ws,
        read: bytes::Bytes::new(),
    }
    .compat();
    let mut first = tokio::time::timeout(TIMEOUT, ironsql_async::Client::connect(stream, config, options))
        .await
        .context("TDS login timed out")??;
    let mut second = first.new_session()?;

    // Both sessions at once on the one connection, then a bulk load on one while the other queries.
    let scalar = |results: ironsql_async::Results| -> anyhow::Result<String> {
        Ok(results.into_row().context("one row")?.get::<String>(0)?)
    };
    let (a, b) = tokio::time::timeout(TIMEOUT, async {
        tokio::join!(
            first.simple_query("first session"),
            second.simple_query("second session")
        )
    })
    .await?;
    let rows = 5_000;
    let (inserted, during) = tokio::time::timeout(TIMEOUT, async {
        tokio::join!(
            async {
                let mut bulk = second.bulk_insert("rows").await?;
                for n in 0..rows {
                    bulk.send(&[SqlValue::Int(n), SqlValue::String(format!("row {n}"))])
                        .await?;
                }
                bulk.finalize().await
            },
            first.simple_query("during the load")
        )
    })
    .await?;

    assert!(first.is_mars());
    assert_eq!(scalar(a?)?, "first session");
    assert_eq!(scalar(b?)?, "second session");
    assert_eq!(inserted?, u64::try_from(rows)?);
    assert_eq!(scalar(during?)?, "during the load");
    Ok(())
}

/// A MARS-capable target: echoes each batch, describes the table `rows`, and counts bulk loads into it.
struct MarsHandler;

impl ironsql_server::Handler for MarsHandler {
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
        query: ironsql_server::Query,
    ) -> Vec<ironsql_server::Reply> {
        use ironsql_async::SqlValue;
        use ironsql_server::pdu::token::{ColumnFlags, ColumnMetadata};
        use ironsql_server::pdu::types::param_type_info;

        match query.sql.as_str() {
            "SELECT TOP 0 * FROM rows" => {
                let column = |name: &str, value: SqlValue| {
                    let mut column = ColumnMetadata::new(name, param_type_info(&value));
                    column.flags = ColumnFlags::NULLABLE;
                    column
                };
                vec![ironsql_server::Reply::Rows {
                    columns: vec![
                        column("id", SqlValue::Int(0)),
                        column("name", SqlValue::String(String::new())),
                    ],
                    rows: Vec::new(),
                }]
            }
            sql if sql.starts_with("INSERT BULK rows ") => vec![ironsql_server::Reply::Done],
            sql => vec![ironsql_server::Reply::scalar("sql", sql.to_owned())],
        }
    }

    async fn bulk_load(
        &self,
        _session: &mut ironsql_server::Session,
        load: ironsql_server::BulkLoad,
    ) -> Vec<ironsql_server::Reply> {
        vec![ironsql_server::Reply::Count(load.rows.len() as u64)]
    }
}

// oracle: reference ironmsrpc-server RPC proxy (the target)
#[tokio::test]
async fn msrpc_calls_over_http_through_an_rpc_proxy_and_jet_fwd_tcp() -> anyhow::Result<()> {
    use ironmsrpc_async::connector::{AuthPackage, BindConfig, Binder, Credentials, KdcClient, SspiProvider};
    use ironmsrpc_async::http::{HttpStream, ProxyAuth, ProxyOptions};

    let target = MsrpcTarget::start_rpc_proxy().await?;
    let (config_handle, _process) = start_gateway().await?;
    // The OUT and IN channels of the virtual connection are two connections to the proxy: two sessions.
    let proxy = target.address.to_string();
    let out_channel = fwd_as(config_handle.http_port(), SESSION_ID, &proxy, "http", Route::Tcp).await?;
    let in_channel = fwd_as(
        config_handle.http_port(),
        "0b5e2c9d-7a41-4f3e-8d26-1c9f4a7e3b58",
        &proxy,
        "http",
        Route::Tcp,
    )
    .await?;
    let credentials = || {
        let mut credentials = Credentials::new(TARGET_USERNAME, TARGET_PASSWORD);
        credentials.package = AuthPackage::Ntlm;
        credentials
    };
    let auth = ProxyAuth {
        scheme: String::from("NTLM"),
        make: Box::new(move || {
            let provider = SspiProvider::new(&credentials(), "HTTP/proxy.example", Arc::new(KdcClient))?.for_http();
            Ok(Box::new(provider) as Box<dyn ironmsrpc_async::connector::SecurityProvider>)
        }),
        network: None,
    };
    let options = ProxyOptions::new("proxy.example", "server.example", 593);
    let stream = tokio::time::timeout(
        TIMEOUT,
        HttpStream::through_proxy(out_channel, in_channel, &options, Some(&auth)),
    )
    .await
    .context("RPC over HTTP setup timed out")??;
    let config =
        BindConfig::new(vec![MsrpcTarget::INTERFACE]).with_auth_level(ironmsrpc_async::pdu::AuthLevel::PKT_PRIVACY);
    let provider = SspiProvider::new(&credentials(), "host/localhost", Arc::new(KdcClient))?;
    let binder = Binder::with_security(config, Box::new(provider))?;
    let mut rpc = tokio::time::timeout(TIMEOUT, ironmsrpc_async::AsyncRpcClient::bind(stream, binder, None))
        .await
        .context("MS-RPC bind timed out")??;
    let caller = tokio::time::timeout(
        TIMEOUT,
        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_WHOAMI, None, b""),
    )
    .await??;
    // Enough both ways for the flow control acknowledgments of RPC over HTTP.
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 247) as u8).collect();
    let echoed = tokio::time::timeout(
        TIMEOUT,
        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_ECHO, None, &big),
    )
    .await??;

    assert!(String::from_utf8(caller)?.to_lowercase().ends_with(TARGET_USERNAME));
    assert_eq!(echoed, big);
    Ok(())
}

// Live runs against a domain, skipped unless `DGW_TEST_FWD_USERNAME` (`DOMAIN\user`), `DGW_TEST_FWD_PASSWORD`,
// `DGW_TEST_FWD_KRB_REALM` and `DGW_TEST_FWD_KRB_KDC` (`tcp://host:88`) are set, each test also needing its
// target as `DGW_TEST_FWD_<PROTOCOL>_TARGET` (`host:port`, the host name the service principal names). Kerberos
// goes through the Gateway's `/jet/KdcProxy`, as in a browser, which reaches no KDC itself.

/// The account and KDC of the live runs, and the Gateway's KDC proxy for them.
struct Live {
    username: String,
    password: String,
    kdc: String,
    kdc_proxy_url: String,
    target: String,
    _gateway: (testsuite::dgw_config::DgwConfigHandle, tokio::process::Child),
}

impl Live {
    /// Starts a Gateway for a live run to `DGW_TEST_FWD_{protocol}_TARGET`, or `None` when it is not configured.
    async fn start(protocol: &str) -> anyhow::Result<Option<Self>> {
        let variable = |name: &str| std::env::var(format!("DGW_TEST_FWD_{name}")).ok();
        let (Some(username), Some(password), Some(realm), Some(kdc), Some(target)) = (
            variable("USERNAME"),
            variable("PASSWORD"),
            variable("KRB_REALM"),
            variable("KRB_KDC"),
            variable(&format!("{protocol}_TARGET")),
        ) else {
            eprintln!("DGW_TEST_FWD_* for {protocol} is not set; skipping");
            return Ok(None);
        };
        let gateway = start_gateway().await?;
        let claims = serde_json::json!({
            // The Gateway takes the realm in lower case only.
            "krb_realm": realm.to_lowercase(),
            "krb_kdc": &kdc,
            "jti": uuid::Uuid::new_v4().to_string(),
            "nbf": 0,
            "exp": 9999999999u64,
        });
        let kdc_proxy_url = format!(
            "http://127.0.0.1:{}/jet/KdcProxy/{}",
            gateway.0.http_port(),
            unsigned_token("KDC", &claims)
        );
        Ok(Some(Self {
            username,
            password,
            kdc,
            kdc_proxy_url,
            target,
            _gateway: gateway,
        }))
    }

    /// The target's host name.
    fn host(&self) -> &str {
        self.target
            .rsplit_once(':')
            .map_or(self.target.as_str(), |(host, _)| host)
    }

    /// Whether `whoami` printed the target account. Windows prints it in the code page of the console, so that
    /// each accented letter is some byte that is not ASCII.
    fn is_account(&self, whoami: &[u8]) -> bool {
        let account = self.username.rsplit('\\').next().unwrap_or(&self.username);
        let expected: Vec<u8> = account
            .chars()
            .map(|c| u8::try_from(c).ok().filter(u8::is_ascii).unwrap_or(b'?'))
            .collect();
        let printed: Vec<u8> = whoami.iter().map(|b| if b.is_ascii() { *b } else { b'?' }).collect();
        printed
            .trim_ascii_end()
            .to_ascii_lowercase()
            .ends_with(&expected.to_ascii_lowercase())
    }

    async fn fwd(&self, jet_ap: &str) -> anyhow::Result<Compat<tokio::io::DuplexStream>> {
        fwd(self._gateway.0.http_port(), &self.target, jet_ap, Route::Tcp).await
    }
}

/// What a browser client does with `fetch`: posts each `KDC-PROXY-MESSAGE` to the KDC proxy URL.
#[derive(Clone, Copy)]
struct KdcProxyPost;

impl KdcProxyPost {
    async fn post(request: &sspi::NetworkRequest) -> sspi::Result<Vec<u8>> {
        let error =
            |e: &dyn std::fmt::Display| sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, e.to_string());
        let response = testsuite::loopback::http_client()
            .post(request.url.as_str())
            .header("Content-Type", "application/kerberos")
            .body(request.data.clone())
            .send()
            .await
            .map_err(|e| error(&e))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(error(&format!("KDC proxy: HTTP {status}: {body}")));
        }
        Ok(response.bytes().await.map_err(|e| error(&e))?.to_vec())
    }
}

macro_rules! kdc_proxy_post {
    ($($trait:path => $future:ident),* $(,)?) => {$(
        impl $trait for KdcProxyPost {
            fn send<'a>(&'a self, request: &'a sspi::NetworkRequest) -> $future<'a, sspi::Result<Vec<u8>>> {
                Box::pin(Self::post(request))
            }
        }
    )*};
}

use ironldap_async::connector::LocalBoxFuture as LdapFuture;
use ironmsrpc_async::connector::LocalBoxFuture as MsrpcFuture;
use ironsmb_async::connector::LocalBoxFuture as SmbFuture;
use ironsql_async::LocalBoxFuture as SqlFuture;
use ironssh_async::LocalBoxFuture as SshFuture;

kdc_proxy_post! {
    ironldap_async::connector::AsyncNetworkClient => LdapFuture,
    ironmsrpc_async::connector::AsyncNetworkClient => MsrpcFuture,
    ironsmb_async::connector::AsyncNetworkClient => SmbFuture,
    ironsql_async::AsyncNetworkClient => SqlFuture,
    ironssh_async::AsyncNetworkClient => SshFuture,
}

impl ironwmi_winrm::KdcSender for KdcProxyPost {
    async fn send(&mut self, request: &sspi::NetworkRequest) -> ironwmi_winrm::Result<Vec<u8>> {
        Self::post(request)
            .await
            .map_err(|e| ironwmi_winrm::Error::Http(e.to_string().into()))
    }
}

/// What a browser client gives sspi-rs for blocking requests: none, so Kerberos goes through [`KdcProxyPost`].
struct NoBlockingNetwork;

impl sspi::network_client::NetworkClient for NoBlockingNetwork {
    fn send(&self, _request: &sspi::NetworkRequest) -> sspi::Result<Vec<u8>> {
        Err(sspi::Error::new(
            sspi::ErrorKind::NoAuthenticatingAuthority,
            "the KDC is reached only asynchronously, through the KDC proxy",
        ))
    }
}

// oracle: reference Active Directory domain controller, compared live
#[tokio::test]
async fn live_ldap_binds_with_kerberos_through_jet_fwd_and_kdc_proxy() -> anyhow::Result<()> {
    let Some(live) = Live::start("LDAP").await? else {
        return Ok(());
    };
    let stream = live.fwd("ldap").await?;

    let mut client = ironldap_async::Client::new(stream);
    let credentials = ironldap_async::connector::Credentials::new(&live.username, &live.password)
        .with_package(ironldap_async::connector::SspiPackage::Kerberos)
        .with_kdc_url(&live.kdc_proxy_url);
    let bind = ironldap_async::connector::Bind::sasl(
        &credentials,
        live.host(),
        &ironldap_async::connector::SaslOptions::default(),
        Arc::new(NoBlockingNetwork),
    )?;
    tokio::time::timeout(TIMEOUT, client.bind(bind, &KdcProxyPost))
        .await
        .context("LDAP bind timed out")??;
    let identity = tokio::time::timeout(TIMEOUT, client.who_am_i()).await??;

    assert!(!identity.is_empty());
    Ok(())
}

// oracle: reference Windows SMB server, compared live
#[tokio::test]
async fn live_smb_authenticates_with_kerberos_through_jet_fwd_and_kdc_proxy() -> anyhow::Result<()> {
    let Some(live) = Live::start("SMB").await? else {
        return Ok(());
    };
    let stream = live.fwd("smb").await?;

    let (client, driver) = tokio::time::timeout(
        TIMEOUT,
        ironsmb_async::Client::connect(stream, live.host(), ironsmb_async::ClientConfig::default()),
    )
    .await
    .context("SMB negotiation timed out")??;
    tokio::spawn(driver);
    let mut credentials = ironsmb_async::Credentials::new(&live.username, &live.password)
        .with_package(ironsmb_async::connector::SspiPackage::Kerberos);
    credentials.kdc_url = Some(live.kdc_proxy_url.clone());
    let session = tokio::time::timeout(TIMEOUT, client.authenticate(&credentials, &KdcProxyPost))
        .await
        .context("SMB authentication timed out")??;
    tokio::time::timeout(TIMEOUT, session.tree_connect("IPC$")).await??;
    Ok(())
}

// oracle: reference Windows endpoint mapper, compared live
#[tokio::test]
async fn live_msrpc_maps_an_endpoint_with_kerberos_through_jet_fwd_and_kdc_proxy() -> anyhow::Result<()> {
    use ironmsrpc_async::connector::{AuthPackage, BindConfig, Binder, Credentials, SspiProvider};

    /// MS-SAMR, which a domain controller registers on TCP.
    const SAMR: ironmsrpc_async::pdu::SyntaxId = ironmsrpc_async::pdu::SyntaxId::new(
        ironmsrpc_core::Uuid::new(
            0x1234_5778,
            0x1234,
            0xABCD,
            [0xEF, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAC],
        ),
        1,
        0,
    );

    let Some(live) = Live::start("MSRPC").await? else {
        return Ok(());
    };
    let stream = live.fwd("msrpc").await?;

    let config =
        BindConfig::new(vec![ironmsrpc_async::epm::EPM]).with_auth_level(ironmsrpc_async::pdu::AuthLevel::PKT_PRIVACY);
    let mut credentials = Credentials::new(&live.username, &live.password);
    credentials.package = AuthPackage::Kerberos;
    credentials.kdc_url = Some(live.kdc_proxy_url.clone());
    let provider = SspiProvider::new(
        &credentials,
        format!("host/{}", live.host()),
        Arc::new(NoBlockingNetwork),
    )?;
    let binder = Binder::with_security(config, Box::new(provider))?;
    let mut rpc = tokio::time::timeout(
        TIMEOUT,
        ironmsrpc_async::AsyncRpcClient::bind(stream, binder, Some(&KdcProxyPost)),
    )
    .await
    .context("MS-RPC bind timed out")??;
    let port = tokio::time::timeout(TIMEOUT, ironmsrpc_async::epm::map_tcp(&mut rpc, SAMR)).await??;

    assert_ne!(port, 0);
    Ok(())
}

// oracle: reference Windows Remote Management service, compared live
#[tokio::test]
async fn live_winrm_queries_with_kerberos_through_jet_fwd_and_kdc_proxy() -> anyhow::Result<()> {
    let Some(live) = Live::start("WINRM").await? else {
        return Ok(());
    };
    let stream = live.fwd("winrm-http").await?;

    let mut credentials = ironwmi_winrm::Credentials::new(&live.username, &live.password);
    credentials.package = ironwmi_winrm::AuthPackage::Kerberos;
    credentials.kdc_url = Some(live.kdc_proxy_url.clone());
    let mut client = tokio::time::timeout(
        TIMEOUT,
        ironwmi_winrm::WinRmClient::connect(
            stream,
            &ironwmi_winrm::Target::http(&live.target),
            &credentials,
            "root\\cimv2",
            &mut KdcProxyPost,
        ),
    )
    .await
    .context("WinRM authentication timed out")??;
    let systems = tokio::time::timeout(TIMEOUT, client.query("SELECT * FROM Win32_OperatingSystem")).await??;

    assert_eq!(systems.len(), 1);
    Ok(())
}

// oracle: reference SQL Server, compared live
#[tokio::test]
async fn live_tds_logs_in_with_kerberos_through_jet_fwd_and_kdc_proxy() -> anyhow::Result<()> {
    let Some(live) = Live::start("TDS").await? else {
        return Ok(());
    };
    let stream = live.fwd("tds").await?;

    let mut config = ironsql_async::Config::new();
    config.set_server(&live.target.replacen(':', ",", 1))?;
    // Negotiate, as SQL Server expects SPNEGO; the KDC proxy makes it Kerberos.
    config.credentials = ironsql_async::Credentials::Sspi(ironsql_async::SspiCredentials {
        package: ironsql_async::SspiPackage::Negotiate,
        backend: ironsql_async::connector::SspiBackend::Portable,
        username: live.username.clone(),
        password: live.password.clone(),
        domain: None,
        kdc_url: Some(live.kdc_proxy_url.clone()),
        kdc_proxy_certificate: None,
        kdc_proxy_exclude_system_roots: false,
        spn: None,
        channel_binding: false,
    });
    config.trust_server_certificate = true;
    let tls = ironsql_async::RustlsConnector::new(Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let options = ironsql_async::ConnectOptions {
        tls: Some(&tls),
        network: Some(&KdcProxyPost),
        ..ironsql_async::ConnectOptions::default()
    };
    let mut client = tokio::time::timeout(TIMEOUT, ironsql_async::Client::connect(stream, config, options))
        .await
        .context("TDS login timed out")??;
    let scheme = tokio::time::timeout(
        TIMEOUT,
        client.simple_query("SELECT auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID"),
    )
    .await??;
    let scheme = scheme.into_row().context("one row")?.get::<String>(0)?;

    assert_eq!(scheme, "KERBEROS", "Negotiate must not fall back to NTLM");
    Ok(())
}

// oracle: reference SQL Server, compared live
#[tokio::test]
async fn live_tds_strict_bulk_inserts_through_jet_fwd_tls() -> anyhow::Result<()> {
    use ironsql_async::SqlValue;

    let Some(live) = Live::start("TDS").await? else {
        return Ok(());
    };
    let certificate = target_leaf_certificate(&live.target).await?;
    let mut claims = serde_json::json!({
        "dst_hst": live.target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "tds",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
    });
    claims["cert_thumb256"] = hex::encode(sha256(&certificate)).into();
    let url = format!(
        "ws://127.0.0.1:{}/jet/fwd/tls/{SESSION_ID}?token={}",
        live._gateway.0.http_port(),
        unsigned_token("ASSOCIATION", &claims)
    );
    let (ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::connect_async(url))
        .await
        .context("WebSocket connection timed out")??;

    let mut config = ironsql_async::Config::new();
    config.set_server(&live.target.replacen(':', ",", 1))?;
    config.credentials = ironsql_async::Credentials::Sspi(ironsql_async::SspiCredentials {
        package: ironsql_async::SspiPackage::Negotiate,
        backend: ironsql_async::connector::SspiBackend::Portable,
        username: live.username.clone(),
        password: live.password.clone(),
        domain: None,
        kdc_url: Some(live.kdc_proxy_url.clone()),
        kdc_proxy_certificate: None,
        kdc_proxy_exclude_system_roots: false,
        spn: None,
        channel_binding: false,
    });
    config.encryption = ironsql_async::EncryptionMode::Strict;
    // The largest packet SQL Server allows under TLS: one TLS record each.
    config.packet_size = 16_384;
    let options = ironsql_async::ConnectOptions {
        transport_is_tls: true,
        network: Some(&KdcProxyPost),
        ..ironsql_async::ConnectOptions::default()
    };
    let stream = MessagePerWrite {
        ws,
        read: bytes::Bytes::new(),
    }
    .compat();
    let mut client = tokio::time::timeout(TIMEOUT, ironsql_async::Client::connect(stream, config, options))
        .await
        .context("TDS login timed out")??;

    // A batch of several packets, then a bulk load that sends packets back to back.
    let literal = "x".repeat(100_000);
    let length = tokio::time::timeout(TIMEOUT, client.simple_query(&format!("SELECT LEN('{literal}')"))).await??;
    let length = length.into_row().context("one row")?.get::<i64>(0)?;
    tokio::time::timeout(
        TIMEOUT,
        client.execute("CREATE TABLE #rows (id int, name nvarchar(200))", &[]),
    )
    .await??;
    let rows = 20_000;
    let inserted = tokio::time::timeout(Duration::from_secs(60), async {
        let mut bulk = client.bulk_insert("#rows").await?;
        for n in 0..rows {
            bulk.send(&[
                SqlValue::Int(n),
                SqlValue::String(format!("row {n} {}", "y".repeat(150))),
            ])
            .await?;
        }
        bulk.finalize().await
    })
    .await??;
    let count = tokio::time::timeout(TIMEOUT, client.simple_query("SELECT COUNT(*) FROM #rows")).await??;
    let count = count.into_row().context("one row")?.get::<i32>(0)?;

    assert_eq!(length, 100_000);
    assert_eq!(inserted, u64::try_from(rows)?);
    assert_eq!(count, rows);
    Ok(())
}

/// A TLS connection over `stream` to `host`, whatever certificate it presents.
pub(super) async fn tls_with_any_certificate<S>(
    host: &str,
    stream: S,
) -> anyhow::Result<tokio_rustls::client::TlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio_rustls::rustls;

    #[derive(Debug)]
    struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

    impl rustls::client::danger::ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: &rustls::pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(rustls::pki_types::ServerName::try_from(host.to_owned())?, stream);
    Ok(tokio::time::timeout(TIMEOUT, tls).await??)
}

/// The leaf certificate a TLS server at `target` (`host:port`) presents, read without verifying it, as a
/// client that pins it would have recorded it.
async fn target_leaf_certificate(target: &str) -> anyhow::Result<Vec<u8>> {
    let host = target.rsplit_once(':').map_or(target, |(host, _)| host);
    let socket = tokio::time::timeout(TIMEOUT, tokio::net::TcpStream::connect(target)).await??;
    let tls = tls_with_any_certificate(host, socket).await?;
    let leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .context("the target sent no certificate")?;
    Ok(leaf.to_vec())
}

/// A WebSocket as a byte stream that sends each write as one binary message, as the browser clients do.
struct MessagePerWrite {
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    read: bytes::Bytes,
}

impl tokio::io::AsyncRead for MessagePerWrite {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        while this.read.is_empty() {
            match std::task::ready!(this.ws.poll_next_unpin(cx)) {
                Some(Ok(Message::Binary(data))) => this.read = data,
                Some(Ok(Message::Close(_))) | None => return std::task::Poll::Ready(Ok(())),
                Some(Ok(_)) => {}
                Some(Err(error)) => return std::task::Poll::Ready(Err(std::io::Error::other(error))),
            }
        }
        let n = buf.remaining().min(this.read.len());
        buf.put_slice(&this.read.split_to(n));
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for MessagePerWrite {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.ws.poll_ready_unpin(cx)).map_err(std::io::Error::other)?;
        this.ws
            .start_send_unpin(Message::Binary(buf.to_vec().into()))
            .map_err(std::io::Error::other)?;
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut().ws.poll_flush_unpin(cx).map_err(std::io::Error::other)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.get_mut().ws.poll_close_unpin(cx).map_err(std::io::Error::other)
    }
}

// oracle: reference OpenSSH for Windows server, compared live
#[tokio::test]
async fn live_ssh_logs_in_with_kerberos_through_jet_fwd_and_kdc_proxy() -> anyhow::Result<()> {
    let Some(live) = Live::start("SSH").await? else {
        return Ok(());
    };
    let stream = live.fwd("ssh").await?;

    let mut config = ironssh_async::Config::new(
        ironssh_async::Credentials::password(&live.username, &live.password),
        ironssh_async::HostKeyPolicy::AcceptAny,
    );
    config.kerberos = Some(ironssh_async::KerberosSettings {
        kdc_url: Some(live.kdc_proxy_url.clone()),
        client_computer_name: "browser".to_owned(),
        backend: ironssh_async::SspiBackend::Portable,
        ..ironssh_async::KerberosSettings::new(live.username.clone(), live.password.clone(), live.host())
    });
    // Kerberos only: the password method stays out, so a login proves the GSSAPI one.
    config.auth_methods = vec![ironssh_async::AuthMethodKind::GssapiWithMic];
    let (client, connection) = tokio::time::timeout(TIMEOUT, ironssh_async::connect(stream, config, &KdcProxyPost))
        .await
        .context("SSH login timed out")??;
    tokio::spawn(connection.run());
    let output = tokio::time::timeout(TIMEOUT, client.exec("whoami")).await??;

    assert_eq!(output.exit_status, Some(0));
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn tds_injection_logs_in_to_the_target_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;

    for (name, config) in [
        ("SQL Server", tds_config(PROXY_PASSWORD)),
        (
            "NTLM",
            tds_windows_config(ironsql_tokio::SspiPackage::Ntlm, PROXY_PASSWORD),
        ),
    ] {
        let stream = injected_fwd(
            config_handle.http_port(),
            &format!("127.0.0.1:{}", target.port),
            "tds",
            Route::Tcp,
        )
        .await?;
        let mut sql = tokio::time::timeout(
            TIMEOUT,
            ironsql_tokio::Client::connect_over(stream.into_inner(), config),
        )
        .await
        .context("TDS login timed out")?
        .with_context(|| format!("{name} login through /jet/fwd/tcp"))?;
        let result = tokio::time::timeout(TIMEOUT, sql.execute("UPDATE t SET c = 1", &[])).await??;
        assert_eq!(result.rows_affected, [TdsTarget::ROWS_AFFECTED], "{name}");
    }
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §tds-injection
#[tokio::test]
async fn tds_injection_logs_in_to_a_strict_target_through_jet_fwd_tls() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let certificate: &'static [u8] = Box::leak(target.certificate.clone().into_boxed_slice());
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(
        config_handle.http_port(),
        &format!("127.0.0.1:{}", target.port),
        "tds",
        Route::Tls { certificate },
    )
    .await?;

    // As a browser client on /jet/fwd/tls: TDS 8.0 on a transport that is already TLS.
    let mut config = ironsql_async::Config::new();
    config.set_server(&format!("127.0.0.1,{}", target.port))?;
    config.credentials = ironsql_async::Credentials::SqlServer {
        username: PROXY_USERNAME.to_owned(),
        password: PROXY_PASSWORD.to_owned(),
    };
    config.encryption = ironsql_async::EncryptionMode::Strict;
    let options = ironsql_async::ConnectOptions {
        transport_is_tls: true,
        ..ironsql_async::ConnectOptions::default()
    };
    let mut sql = tokio::time::timeout(TIMEOUT, ironsql_async::Client::connect(stream, config, options))
        .await
        .context("TDS login timed out")??;
    let rows = tokio::time::timeout(TIMEOUT, sql.execute("UPDATE t SET c = 1", &[])).await??;

    assert_eq!(rows, TdsTarget::ROWS_AFFECTED);
    Ok(())
}

// oracle: intent devolutions-gateway/src/credential/INTENT.md §Decisions
#[tokio::test]
async fn jet_fwd_refuses_a_provisioned_session_of_a_protocol_it_does_not_inject() -> anyhow::Result<()> {
    let (config_handle, _process) = start_gateway().await?;
    // The Gateway refuses before it connects anywhere, so nothing listens at the destination.
    let (path, token) = provisioned_fwd_token(config_handle.http_port(), "127.0.0.1:5900", "vnc", Route::Tcp).await?;

    let result = tokio_tungstenite::connect_async(format!(
        "ws://127.0.0.1:{}/jet/fwd/{path}/{SESSION_ID}?token={token}",
        config_handle.http_port()
    ))
    .await;

    let Err(tokio_tungstenite::tungstenite::Error::Http(response)) = result else {
        anyhow::bail!("the Gateway must refuse the WebSocket: {result:?}");
    };
    assert_eq!(response.status(), 403);
    Ok(())
}

// oracle: reference SQL Server, compared live
#[tokio::test]
async fn live_tds_injection_logs_in_with_kerberos_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let Some(live) = Live::start("TDS").await? else {
        return Ok(());
    };
    let http_port = live._gateway.0.http_port();
    let claims = serde_json::json!({
        "dst_hst": live.target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "tds",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_target(
        http_port,
        &token,
        (&live.username, &live.password),
        Some(serde_json::json!({ "krb_kdc": live.kdc })),
    )
    .await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{SESSION_ID}?token={token}"
    ))
    .await?;

    // The client proves only the proxy credential, with NTLM; the target sees the account.
    let config = tds_windows_config(ironsql_tokio::SspiPackage::Ntlm, PROXY_PASSWORD);
    let mut sql = tokio::time::timeout(
        TIMEOUT,
        ironsql_tokio::Client::connect_over(stream.into_inner(), config),
    )
    .await
    .context("TDS login timed out")??;
    let row = sql
        .query(
            "SELECT SUSER_SNAME(), auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID",
            &[],
        )
        .await?
        .into_row()
        .await?
        .context("no row")?;
    let login: String = row.get(0).context("login name")?;
    let scheme: String = row.get(1).context("auth scheme")?;

    assert!(login.eq_ignore_ascii_case(&live.username), "{login}");
    assert_eq!(scheme, "KERBEROS");
    Ok(())
}

// oracle: reference SQL Server, compared live
#[tokio::test]
async fn live_tds_injection_serves_a_strict_browser_client_through_jet_fwd_tls() -> anyhow::Result<()> {
    let Some(live) = Live::start("TDS").await? else {
        return Ok(());
    };
    let http_port = live._gateway.0.http_port();
    let certificate = target_leaf_certificate(&live.target).await?;
    let claims = serde_json::json!({
        "cert_thumb256": hex::encode(sha256(&certificate)),
        "dst_hst": live.target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "tds",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_target(
        http_port,
        &token,
        (&live.username, &live.password),
        Some(serde_json::json!({ "krb_kdc": live.kdc })),
    )
    .await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tls/{SESSION_ID}?token={token}"
    ))
    .await?;

    let mut config = ironsql_async::Config::new();
    config.set_server(&live.target.replacen(':', ",", 1))?;
    config.credentials = ironsql_async::Credentials::SqlServer {
        username: PROXY_USERNAME.to_owned(),
        password: PROXY_PASSWORD.to_owned(),
    };
    config.encryption = ironsql_async::EncryptionMode::Strict;
    let options = ironsql_async::ConnectOptions {
        transport_is_tls: true,
        ..ironsql_async::ConnectOptions::default()
    };
    let mut sql = tokio::time::timeout(TIMEOUT, ironsql_async::Client::connect(stream, config, options))
        .await
        .context("TDS login timed out")??;
    let rows = tokio::time::timeout(TIMEOUT, sql.execute("SELECT 1 WHERE SUSER_SNAME() IS NOT NULL", &[])).await??;

    assert_eq!(rows, 1);
    Ok(())
}

// oracle: reference SQL Server, compared live
#[tokio::test(flavor = "multi_thread")]
async fn live_tds_injection_takes_kerberos_from_the_client_and_gives_kerberos_to_the_target() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let Some(live) = Live::start("TDS").await? else {
        return Ok(());
    };
    let http_port = live._gateway.0.http_port();
    let jti = uuid::Uuid::new_v4();
    let claims = serde_json::json!({
        "dst_hst": live.target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "tds",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": jti,
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (&live.username, &live.password),
        Some(serde_json::json!({ "krb_kdc": live.kdc })),
    )
    .await?;
    let kdc_token = unsigned_token(
        "KDC",
        &serde_json::json!({ "jet_cred_id": jti, "jti": uuid::Uuid::new_v4(), "nbf": 0, "exp": 9999999999u64 }),
    );
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{SESSION_ID}?token={token}"
    ))
    .await?;

    // The client gets a ticket for MSSQLSvc/<target>:<port> from the Gateway's KDC, as the proxy
    // account; the Gateway logs in to SQL Server with Kerberos as the account.
    let (host, port) = live.target.rsplit_once(':').context("target port")?;
    let mut config = tds_config(PROXY_PASSWORD);
    config.host = host.to_owned();
    config.port = Some(port.parse()?);
    config.credentials = ironsql_tokio::Credentials::Sspi(ironsql_tokio::SspiCredentials {
        package: ironsql_tokio::SspiPackage::Kerberos,
        backend: ironsql_tokio::SspiBackend::Portable,
        username: PROXY_PRINCIPAL.to_owned(),
        password: PROXY_PASSWORD.to_owned(),
        kdc_url: Some(format!("http://127.0.0.1:{http_port}/jet/KdcProxy/{kdc_token}")),
        spn: Some(format!("MSSQLSvc/{}", live.target)),
        ..ironsql_tokio::SspiCredentials::default()
    });
    let mut sql = tokio::time::timeout(
        TIMEOUT,
        ironsql_tokio::Client::connect_over(stream.into_inner(), config),
    )
    .await
    .context("TDS login timed out")??;
    let row = sql
        .query(
            "SELECT SUSER_SNAME(), auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID",
            &[],
        )
        .await?
        .into_row()
        .await?
        .context("no row")?;
    let login: String = row.get(0).context("login name")?;
    let scheme: String = row.get(1).context("auth scheme")?;

    assert!(login.eq_ignore_ascii_case(&live.username), "{login}");
    assert_eq!(scheme, "KERBEROS");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §msrpc-injection
#[tokio::test]
async fn msrpc_injection_calls_the_target_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = MsrpcTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(
        config_handle.http_port(),
        &target.address.to_string(),
        "msrpc",
        Route::Tcp,
    )
    .await?;

    let mut credentials = ironmsrpc_tokio::connector::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD);
    credentials.package = ironmsrpc_tokio::connector::AuthPackage::Ntlm;
    let rpc = msrpc_bind_over(
        stream.into_inner(),
        &credentials,
        "host/gateway",
        MsrpcTarget::INTERFACE,
    )
    .await?;
    let caller = tokio::time::timeout(
        TIMEOUT,
        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_WHOAMI, None, b""),
    )
    .await??;

    assert!(
        String::from_utf8(caller)?.to_lowercase().ends_with(TARGET_USERNAME),
        "the target must see the target credential"
    );
    Ok(())
}

// oracle: reference Windows endpoint mapper, compared live
#[tokio::test(flavor = "multi_thread")]
async fn live_msrpc_injection_takes_kerberos_from_the_client_through_jet_fwd_tcp() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let Some(live) = Live::start("MSRPC").await? else {
        return Ok(());
    };
    let http_port = live._gateway.0.http_port();
    let jti = uuid::Uuid::new_v4();
    let claims = serde_json::json!({
        "dst_hst": live.target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "msrpc",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": jti,
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (&live.username, &live.password),
        Some(serde_json::json!({ "krb_kdc": live.kdc })),
    )
    .await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{SESSION_ID}?token={token}"
    ))
    .await?;

    let mut credentials = ironmsrpc_tokio::connector::Credentials::new(PROXY_PRINCIPAL, PROXY_PASSWORD);
    credentials.package = ironmsrpc_tokio::connector::AuthPackage::Kerberos;
    credentials.kdc_url = Some(session_kdc_url(http_port, jti));
    let rpc = msrpc_bind_over(
        stream.into_inner(),
        &credentials,
        &format!("host/{}", live.host()),
        ironmsrpc_tokio::epm::EPM,
    )
    .await?;
    // MS-SAMR, which a domain controller registers on TCP.
    let samr = ironmsrpc_tokio::pdu::SyntaxId::new(
        ironmsrpc_tokio::pdu::Uuid::new(
            0x1234_5778,
            0x1234,
            0xABCD,
            [0xEF, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAC],
        ),
        1,
        0,
    );
    let port = tokio::time::timeout(TIMEOUT, ironmsrpc_tokio::epm::map_tcp_with(&rpc, samr)).await??;

    assert_ne!(port, 0);
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
#[tokio::test]
async fn winrm_injection_queries_the_target_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = WinRmTarget::start(None).await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(
        config_handle.http_port(),
        &target.address.to_string(),
        "winrm-http",
        Route::Tcp,
    )
    .await?;

    let mut credentials = ironwmi_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD);
    credentials.package = ironwmi_tokio::AuthPackage::Ntlm;
    let mut client = tokio::time::timeout(
        TIMEOUT,
        ironwmi_tokio::WinRmConnector::http("gateway", credentials).connect_over(
            ironwmi_tokio::UpstreamStream::plain(stream.into_inner()),
            WinRmTarget::NAMESPACE,
        ),
    )
    .await
    .context("WinRM authentication timed out")??;
    let instances = tokio::time::timeout(TIMEOUT, client.query(WinRmTarget::QUERY)).await??;

    assert_eq!(
        instances.len(),
        2,
        "the target answers the query made with the target credential"
    );
    Ok(())
}

// oracle: reference Windows WinRM service, compared live
#[tokio::test(flavor = "multi_thread")]
async fn live_winrm_injection_takes_kerberos_from_the_client_through_jet_fwd_tcp() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let Some(live) = Live::start("WINRM").await? else {
        return Ok(());
    };
    let http_port = live._gateway.0.http_port();
    let jti = uuid::Uuid::new_v4();
    let claims = serde_json::json!({
        "dst_hst": live.target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "winrm-http",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": jti,
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (&live.username, &live.password),
        Some(serde_json::json!({ "krb_kdc": live.kdc })),
    )
    .await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{SESSION_ID}?token={token}"
    ))
    .await?;

    let mut credentials = ironwmi_tokio::Credentials::new(PROXY_PRINCIPAL, PROXY_PASSWORD);
    credentials.package = ironwmi_tokio::AuthPackage::Kerberos;
    credentials.kdc_url = Some(session_kdc_url(http_port, jti));
    let mut client = tokio::time::timeout(
        TIMEOUT,
        ironwmi_tokio::WinRmConnector::http(live.host(), credentials)
            .connect_over(ironwmi_tokio::UpstreamStream::plain(stream.into_inner()), "root/cimv2"),
    )
    .await
    .context("WinRM authentication timed out")??;
    let systems = tokio::time::timeout(TIMEOUT, client.query("SELECT * FROM Win32_OperatingSystem")).await??;

    assert_eq!(systems.len(), 1);
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §smb-injection
#[tokio::test]
async fn smb_injection_serves_the_target_share_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(
        config_handle.http_port(),
        &format!("127.0.0.1:{}", target.port),
        "smb",
        Route::Tcp,
    )
    .await?;

    let smb = tokio::time::timeout(
        TIMEOUT,
        ironsmb_tokio::Client::connect_stream(stream.into_inner(), "gateway", ironsmb_tokio::ClientConfig::default()),
    )
    .await
    .context("SMB negotiation timed out")??;
    let credentials = ironsmb_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD)
        .with_package(ironsmb_tokio::connector::SspiPackage::Ntlm);
    let session = tokio::time::timeout(TIMEOUT, smb.authenticate(&credentials))
        .await
        .context("SMB authentication timed out")??;
    let tree = tokio::time::timeout(TIMEOUT, session.tree_connect(SmbTarget::SHARE)).await??;
    let read = tokio::time::timeout(TIMEOUT, tree.read_file("hello.txt")).await??;

    assert_eq!(read, SmbTarget::CONTENT);
    Ok(())
}

// oracle: reference Windows file server, compared live
#[tokio::test(flavor = "multi_thread")]
async fn live_smb_injection_takes_kerberos_from_the_client_through_jet_fwd_tcp() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let Some(live) = Live::start("SMB").await? else {
        return Ok(());
    };
    let http_port = live._gateway.0.http_port();
    let jti = uuid::Uuid::new_v4();
    let claims = serde_json::json!({
        "dst_hst": live.target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "smb",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": jti,
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (&live.username, &live.password),
        Some(serde_json::json!({ "krb_kdc": live.kdc })),
    )
    .await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{SESSION_ID}?token={token}"
    ))
    .await?;

    let smb = tokio::time::timeout(
        TIMEOUT,
        ironsmb_tokio::Client::connect_stream(stream.into_inner(), live.host(), ironsmb_tokio::ClientConfig::default()),
    )
    .await
    .context("SMB negotiation timed out")??;
    let mut credentials = ironsmb_tokio::Credentials::new(PROXY_PRINCIPAL, PROXY_PASSWORD)
        .with_package(ironsmb_tokio::connector::SspiPackage::Kerberos);
    credentials.kdc_url = Some(session_kdc_url(http_port, jti));
    let session = tokio::time::timeout(TIMEOUT, smb.authenticate(&credentials))
        .await
        .context("SMB authentication timed out")??;
    tokio::time::timeout(TIMEOUT, session.tree_connect("IPC$")).await??;
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn ldap_injection_binds_to_the_target_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let claims = serde_json::json!({
        "dst_hst": format!("127.0.0.1:{}", target.port),
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "ldap",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4(),
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_target(http_port, &token, (LdapTarget::LOGON_NAME, TARGET_PASSWORD), None).await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{SESSION_ID}?token={token}"
    ))
    .await?;

    let mut config = ironldap_tokio::ClientConfig::new("gateway").with_auth(ironldap_tokio::Auth::Simple {
        name: PROXY_USERNAME.to_owned(),
        password: PROXY_PASSWORD.to_owned(),
    });
    config.allow_cleartext_password = true;
    let ldap = tokio::time::timeout(
        TIMEOUT,
        ironldap_tokio::Client::connect_with_stream(stream.into_inner(), &config),
    )
    .await
    .context("LDAP bind timed out")??;
    let identity = tokio::time::timeout(TIMEOUT, ldap.who_am_i()).await??;

    assert_eq!(
        identity.to_lowercase(),
        format!("dn:{}", LdapTarget::ACCOUNT_DN).to_lowercase()
    );
    Ok(())
}

// oracle: reference Active Directory domain controller, compared live
#[tokio::test(flavor = "multi_thread")]
async fn live_ldap_injection_takes_kerberos_from_the_client_through_jet_fwd_tcp() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let Some(live) = Live::start("LDAP").await? else {
        return Ok(());
    };
    let http_port = live._gateway.0.http_port();
    let jti = uuid::Uuid::new_v4();
    let claims = serde_json::json!({
        "dst_hst": live.target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "ldap",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": jti,
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (&live.username, &live.password),
        Some(serde_json::json!({ "krb_kdc": live.kdc })),
    )
    .await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{SESSION_ID}?token={token}"
    ))
    .await?;

    let credentials = ironldap_tokio::connector::Credentials {
        package: ironldap_tokio::connector::SspiPackage::Kerberos,
        kdc_url: Some(session_kdc_url(http_port, jti)),
        ..ironldap_tokio::connector::Credentials::new(PROXY_PRINCIPAL.to_owned(), PROXY_PASSWORD.to_owned())
    };
    let config = ironldap_tokio::ClientConfig::new(live.host()).with_auth(ironldap_tokio::Auth::Sasl(credentials));
    let ldap = tokio::time::timeout(
        TIMEOUT,
        ironldap_tokio::Client::connect_with_stream(stream.into_inner(), &config),
    )
    .await
    .context("LDAP bind timed out")??;
    let identity = tokio::time::timeout(TIMEOUT, ldap.who_am_i()).await??;

    let account = live
        .username
        .rsplit('\\')
        .next()
        .unwrap_or(&live.username)
        .to_lowercase();
    assert!(
        identity.to_lowercase().contains(&account),
        "the directory sees the target account"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ssh-injection
#[tokio::test]
async fn ssh_injection_logs_in_to_the_target_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let target = SshTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(
        config_handle.http_port(),
        &format!("127.0.0.1:{}", target.port),
        "ssh",
        Route::Tcp,
    )
    .await?;

    // The WebSocket to the Gateway is what authenticates it here: the forwarding routes do not give
    // its SSH host key.
    let config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password(PROXY_USERNAME, PROXY_PASSWORD),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    let ssh = tokio::time::timeout(
        TIMEOUT,
        ironssh_tokio::Client::connect_stream(stream.into_inner(), config),
    )
    .await
    .context("SSH login timed out")?
    .context("SSH login through the Gateway")?;
    let output = tokio::time::timeout(TIMEOUT, ssh.exec("echo injected")).await??;

    assert_eq!(output.stdout, b"injected\n");
    Ok(())
}

// oracle: reference OpenSSH server, compared live
#[tokio::test(flavor = "multi_thread")]
async fn live_ssh_injection_takes_kerberos_from_the_client_through_jet_fwd_tcp() -> anyhow::Result<()> {
    const PROXY_PRINCIPAL: &str = "proxy-user@PROXY.TEST";

    let Some(live) = Live::start("SSH").await? else {
        return Ok(());
    };
    let http_port = live._gateway.0.http_port();
    let jti = uuid::Uuid::new_v4();
    let claims = serde_json::json!({
        "dst_hst": live.target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "ssh",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": jti,
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_mapping(
        http_port,
        &token,
        (PROXY_PRINCIPAL, PROXY_PASSWORD),
        (&live.username, &live.password),
        None,
    )
    .await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{SESSION_ID}?token={token}"
    ))
    .await?;

    let mut config = ssh_kerberos_config(
        PROXY_PRINCIPAL,
        live.host(),
        session_kdc_url(http_port, jti),
        Vec::new(),
    );
    config.host_key_policy = ironssh_tokio::HostKeyPolicy::AcceptAny;
    let ssh = tokio::time::timeout(
        TIMEOUT,
        ironssh_tokio::Client::connect_stream(stream.into_inner(), config),
    )
    .await
    .context("SSH login timed out")?
    .context("SSH login through the Gateway")?;
    let output = tokio::time::timeout(TIMEOUT, ssh.exec("whoami")).await??;

    assert!(
        live.is_account(&output.stdout),
        "the target runs the command as the target account"
    );
    Ok(())
}

// oracle: reference OpenSSH server, compared live
#[tokio::test(flavor = "multi_thread")]
async fn live_ssh_injection_logs_in_to_the_target_with_kerberos_through_jet_fwd_tcp() -> anyhow::Result<()> {
    let Some(live) = Live::start("SSH").await? else {
        return Ok(());
    };
    // The Gateway's own KDC proxy to the lab KDC, counted, as the provisioned KDC.
    let (kdc_port, kdc_messages) = spawn_counting_kdc_proxy(live.kdc_proxy_url.clone()).await?;
    let http_port = live._gateway.0.http_port();
    let claims = serde_json::json!({
        "dst_hst": live.target,
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "ssh",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4(),
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_mapping(
        http_port,
        &token,
        (PROXY_USERNAME, PROXY_PASSWORD),
        (&live.username, &live.password),
        Some(serde_json::json!({ "krb_kdc": format!("http://127.0.0.1:{kdc_port}/KdcProxy") })),
    )
    .await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{SESSION_ID}?token={token}"
    ))
    .await?;

    let config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password(PROXY_USERNAME, PROXY_PASSWORD),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    let ssh = tokio::time::timeout(
        TIMEOUT,
        ironssh_tokio::Client::connect_stream(stream.into_inner(), config),
    )
    .await
    .context("SSH login timed out")?
    .context("SSH login through the Gateway")?;
    let output = tokio::time::timeout(TIMEOUT, ssh.exec("whoami")).await??;

    assert!(
        live.is_account(&output.stdout),
        "the target runs the command as the target account"
    );
    let kdc_messages = kdc_messages.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        kdc_messages >= 2,
        "{kdc_messages} Kerberos messages: the Gateway logged in with Kerberos"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
#[tokio::test]
async fn winrm_injection_queries_an_https_target_through_jet_fwd_tls() -> anyhow::Result<()> {
    let (target, certificate) = WinRmTarget::start_https().await?;
    let certificate: &'static [u8] = Vec::leak(certificate);
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(
        config_handle.http_port(),
        &target.address.to_string(),
        "winrm-https",
        Route::Tls { certificate },
    )
    .await?;

    // The browser speaks WinRM over HTTP in the WebSocket; the Gateway runs TLS with the target.
    let mut credentials = ironwmi_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD);
    credentials.package = ironwmi_tokio::AuthPackage::Ntlm;
    let mut client = tokio::time::timeout(
        TIMEOUT,
        ironwmi_tokio::WinRmConnector::http("gateway", credentials).connect_over(
            ironwmi_tokio::UpstreamStream::plain(stream.into_inner()),
            WinRmTarget::NAMESPACE,
        ),
    )
    .await
    .context("WinRM authentication timed out")??;
    let instances = tokio::time::timeout(TIMEOUT, client.query(WinRmTarget::QUERY)).await??;

    assert_eq!(
        instances.len(),
        2,
        "the target answers the query made with the target credential"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
#[tokio::test]
async fn winrm_injection_refuses_an_https_target_whose_certificate_is_not_the_token_s() -> anyhow::Result<()> {
    let (target, _certificate) = WinRmTarget::start_https().await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(
        config_handle.http_port(),
        &target.address.to_string(),
        "winrm-https",
        Route::Tls {
            certificate: b"another certificate",
        },
    )
    .await?;

    let mut credentials = ironwmi_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD);
    credentials.package = ironwmi_tokio::AuthPackage::Ntlm;
    let answer = tokio::time::timeout(TIMEOUT, async {
        ironwmi_tokio::WinRmConnector::http("gateway", credentials)
            .connect_over(
                ironwmi_tokio::UpstreamStream::plain(stream.into_inner()),
                WinRmTarget::NAMESPACE,
            )
            .await?
            .query(WinRmTarget::QUERY)
            .await
    })
    .await
    .context("the query must fail rather than wait")?;

    assert!(
        answer.is_err(),
        "the Gateway must not send the target credential to a target with another certificate"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn ldap_injection_binds_to_an_ldaps_target_through_jet_fwd_tls() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let certificate: &'static [u8] = Vec::leak(target.certificate.clone());
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let claims = serde_json::json!({
        "cert_thumb256": hex::encode(sha256(certificate)),
        "dst_hst": format!("127.0.0.1:{}", target.ldaps_port),
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "ldaps",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4(),
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_target(http_port, &token, (LdapTarget::LOGON_NAME, TARGET_PASSWORD), None).await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tls/{SESSION_ID}?token={token}"
    ))
    .await?;

    // The browser speaks plain LDAP in the WebSocket; the Gateway's bind to the target runs LDAPS.
    let mut config = ironldap_tokio::ClientConfig::new("gateway").with_auth(ironldap_tokio::Auth::Simple {
        name: PROXY_USERNAME.to_owned(),
        password: PROXY_PASSWORD.to_owned(),
    });
    config.allow_cleartext_password = true;
    let ldap = tokio::time::timeout(
        TIMEOUT,
        ironldap_tokio::Client::connect_with_stream(stream.into_inner(), &config),
    )
    .await
    .context("LDAP bind timed out")??;
    let identity = tokio::time::timeout(TIMEOUT, ldap.who_am_i()).await??;

    assert_eq!(
        identity.to_lowercase(),
        format!("dn:{}", LdapTarget::ACCOUNT_DN).to_lowercase()
    );
    Ok(())
}

/// A TCP target on loopback that echoes every connection, and its address.
async fn echo_target() -> anyhow::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    Ok(address)
}

/// Opens the forwarding WebSocket at `url`, checks that the target echoes through it, and closes it.
async fn echo_once(url: &str) -> anyhow::Result<()> {
    let mut stream = websocket(url).await?.into_inner();
    stream.write_all(b"ping").await?;
    let mut echoed = [0u8; 4];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut echoed)).await??;
    anyhow::ensure!(&echoed == b"ping", "the target echoes through the Gateway");
    stream.shutdown().await?;
    Ok(())
}

/// A Gateway that validates tokens against a provisioner key of its own, and that key, for tests of
/// token reuse, which the Gateway checks only on validated tokens.
async fn start_validating_gateway() -> anyhow::Result<(
    testsuite::dgw_config::DgwConfigHandle,
    tokio::process::Child,
    picky::key::PrivateKey,
)> {
    let key = picky::key::PrivateKey::generate_rsa(2048)?;
    let public_key_data = format!("m{}", BASE64_STANDARD.encode(key.to_public_key()?.to_der()?));
    let config_handle = DgwConfig::builder()
        .provisioner_public_key_data(public_key_data)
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
    Ok((config_handle, process, key))
}

/// The `/jet/fwd/tcp` URL of a session to `target`, with a token signed by `key` that allows
/// `jet_reuse` seconds of reuse, if any.
fn fwd_tcp_url(
    http_port: u16,
    key: &picky::key::PrivateKey,
    target: std::net::SocketAddr,
    jet_reuse: Option<u32>,
) -> anyhow::Result<String> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut claims = serde_json::json!({
        "dst_hst": target.to_string(),
        "exp": now + 3600,
        "iat": now,
        "jet_aid": SESSION_ID,
        "jet_ap": "tds",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": now - 1,
    });
    if let Some(seconds) = jet_reuse {
        claims["jet_reuse"] = seconds.into();
    }
    let token = picky::jose::jwt::CheckedJwtSig::new_with_cty(picky::jose::jws::JwsAlg::RS256, "ASSOCIATION", claims)
        .encode(key)?;
    Ok(format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tcp/{SESSION_ID}?token={token}"
    ))
}

// oracle: contract docs/CONTRACT.clean-path.md §Credential injection
#[tokio::test]
async fn jet_fwd_refuses_an_association_token_a_second_time_without_jet_reuse() -> anyhow::Result<()> {
    let target = echo_target().await?;
    let (config_handle, _process, key) = start_validating_gateway().await?;
    let url = fwd_tcp_url(config_handle.http_port(), &key, target, None)?;
    echo_once(&url).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let second = echo_once(&url).await;

    assert!(second.is_err(), "the Gateway accepted the same token a second time");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §Credential injection
#[tokio::test]
async fn jet_fwd_accepts_an_association_token_again_within_its_jet_reuse_window() -> anyhow::Result<()> {
    let target = echo_target().await?;
    let (config_handle, _process, key) = start_validating_gateway().await?;
    let url = fwd_tcp_url(config_handle.http_port(), &key, target, Some(60))?;
    echo_once(&url).await?;

    // The Gateway records the disconnection once it has seen the session end.
    let mut second = Err(anyhow::anyhow!("not tried"));
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        second = echo_once(&url).await;
        if second.is_ok() {
            break;
        }
    }

    second.context("the same token on a new WebSocket")?;
    Ok(())
}

/// Opens the forwarding WebSocket at `url` until the Gateway accepts it: it accepts the token again once it has
/// seen an earlier connection end.
async fn reconnect(url: &str) -> anyhow::Result<tokio::io::DuplexStream> {
    let mut result = Err(anyhow::anyhow!("not tried"));
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        result = websocket(url).await;
        if result.is_ok() {
            break;
        }
    }
    Ok(result.context("the same token on a new WebSocket")?.into_inner())
}

// A client may reconnect before the Gateway notices that the connection it lost is over.
// oracle: mutant refusing the token while a connection is open; mutant keeping one connection per session
#[tokio::test]
async fn jet_fwd_accepts_a_jet_reuse_token_beside_an_open_connection_and_a_kill_closes_both() -> anyhow::Result<()> {
    let target = echo_target().await?;
    let (config_handle, _process, key) = start_validating_gateway().await?;
    let http_port = config_handle.http_port();
    let url = fwd_tcp_url(http_port, &key, target, Some(60))?;
    echo_once(&url).await?;
    let mut older = reconnect(&url).await?;

    let mut newer = websocket(&url)
        .await
        .context("a new WebSocket beside an open one")?
        .into_inner();

    for stream in [&mut older, &mut newer] {
        let mut echoed = [0u8; 4];
        stream.write_all(b"ping").await?;
        tokio::time::timeout(TIMEOUT, stream.read_exact(&mut echoed)).await??;
        assert_eq!(&echoed, b"ping");
    }

    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = serde_json::json!({
        "exp": now + 3600,
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": now - 1,
        "scope": "gateway.session.terminate",
    });
    let token =
        picky::jose::jwt::CheckedJwtSig::new_with_cty(picky::jose::jws::JwsAlg::RS256, "SCOPE", claims).encode(&key)?;
    testsuite::loopback::http_client()
        .post(format!(
            "http://127.0.0.1:{http_port}/jet/session/{SESSION_ID}/terminate"
        ))
        .bearer_auth(token)
        .send()
        .await?
        .error_for_status()?;

    for (stream, name) in [(&mut older, "older"), (&mut newer, "newer")] {
        let mut rest = Vec::new();
        // How the connection ends does not matter, only that it does.
        let _ = tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut rest))
            .await
            .with_context(|| format!("the {name} connection outlived the kill"))?;
    }
    assert!(websocket(&url).await.is_err(), "a killed session cannot be resumed");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn ldap_injection_through_jet_fwd_tls_refuses_a_target_with_another_certificate() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let claims = serde_json::json!({
        "cert_thumb256": hex::encode(sha256(b"another certificate")),
        "dst_hst": format!("127.0.0.1:{}", target.ldaps_port),
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "ldaps",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4(),
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_target(http_port, &token, (LdapTarget::LOGON_NAME, TARGET_PASSWORD), None).await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tls/{SESSION_ID}?token={token}"
    ))
    .await?;

    let mut config = ironldap_tokio::ClientConfig::new("gateway").with_auth(ironldap_tokio::Auth::Simple {
        name: PROXY_USERNAME.to_owned(),
        password: PROXY_PASSWORD.to_owned(),
    });
    config.allow_cleartext_password = true;
    let result = tokio::time::timeout(
        TIMEOUT,
        ironldap_tokio::Client::connect_with_stream(stream.into_inner(), &config),
    )
    .await
    .context("the bind must fail rather than wait")?;

    assert!(
        result.is_err(),
        "the Gateway must not bind to a target with another certificate"
    );
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §ldap-injection
#[tokio::test]
async fn ldap_injection_runs_tls_to_the_target_on_jet_fwd_tls_for_jet_ap_ldap() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    // `ldap` rather than `ldaps`, to the LDAPS port: the route alone asks for TLS to the target.
    let claims = serde_json::json!({
        "dst_hst": format!("127.0.0.1:{}", target.ldaps_port),
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "ldap",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4(),
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_target(http_port, &token, (LdapTarget::LOGON_NAME, TARGET_PASSWORD), None).await?;
    let stream = websocket(&format!(
        "ws://127.0.0.1:{http_port}/jet/fwd/tls/{SESSION_ID}?token={token}"
    ))
    .await?;

    let mut config = ironldap_tokio::ClientConfig::new("gateway").with_auth(ironldap_tokio::Auth::Simple {
        name: PROXY_USERNAME.to_owned(),
        password: PROXY_PASSWORD.to_owned(),
    });
    config.allow_cleartext_password = true;
    let ldap = tokio::time::timeout(
        TIMEOUT,
        ironldap_tokio::Client::connect_with_stream(stream.into_inner(), &config),
    )
    .await
    .context("LDAP bind timed out")??;
    let identity = tokio::time::timeout(TIMEOUT, ldap.who_am_i()).await??;

    assert_eq!(
        identity.to_lowercase(),
        format!("dn:{}", LdapTarget::ACCOUNT_DN).to_lowercase()
    );
    Ok(())
}

/// The code of the close frame the Gateway sends on its WebSocket at `path_and_query`, without sending anything.
///
/// Reads the frames itself: tungstenite reports 1014 (bad gateway) as 1002.
async fn close_code(http_port: u16, path_and_query: &str) -> anyhow::Result<u16> {
    let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", http_port)).await?;
    socket
        .write_all(
            format!(
                "GET {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: Upgrade\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;

    let read_close = async {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await?);
        }
        anyhow::ensure!(head.starts_with(b"HTTP/1.1 101 "), "{}", String::from_utf8_lossy(&head));

        loop {
            // RFC 6455 section 5.2: a server sends unmasked frames, here short ones.
            let opcode = socket.read_u8().await? & 0x0f;
            let len = socket.read_u8().await?;
            anyhow::ensure!(len < 126, "a frame longer than a control frame");
            let mut payload = vec![0; usize::from(len)];
            socket.read_exact(&mut payload).await?;
            if opcode == 0x8 {
                let code = payload.first_chunk().context("a close frame without a code")?;
                return Ok(u16::from_be_bytes(*code));
            }
        }
    };
    tokio::time::timeout(TIMEOUT, read_close)
        .await
        .context("no close frame")?
}

// oracle: contract docs/CONTRACT.clean-path.md §Credential injection
#[tokio::test]
async fn jet_fwd_closes_with_bad_gateway_when_tls_to_an_injected_target_fails() -> anyhow::Result<()> {
    // A target that speaks no TLS: the Gateway's handshake on /jet/fwd/tls fails.
    let target = echo_target().await?;
    let (config_handle, _process) = start_gateway().await?;
    let (path, token) = provisioned_fwd_token(
        config_handle.http_port(),
        &target.to_string(),
        "smb",
        Route::Tls {
            certificate: b"not the target",
        },
    )
    .await?;

    let code = close_code(
        config_handle.http_port(),
        &format!("/jet/fwd/{path}/{SESSION_ID}?token={token}"),
    )
    .await?;

    assert_eq!(code, 1014, "bad gateway, as on the route without injection");
    Ok(())
}

// oracle: mutant whose relay task panics on a client token, which leaves its session listed
#[tokio::test]
async fn a_malformed_authentication_token_ends_its_session() -> anyhow::Result<()> {
    let target = echo_target().await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let mut stream = injected_fwd(http_port, &target.to_string(), "winrm-http", Route::Tcp)
        .await?
        .into_inner();

    // An application tag with an INTEGER where SPNEGO has its mechanism.
    let token = BASE64_STANDARD.encode([0x60, 0x03, 0x02, 0x01, 0x00]);
    stream
        .write_all(
            format!(
                "POST /wsman HTTP/1.1\r\nHost: gateway\r\nAuthorization: Negotiate {token}\r\nContent-Length: 0\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    let mut answer = [0; 1024];
    let _ = tokio::time::timeout(TIMEOUT, stream.read(&mut answer)).await;
    drop(stream);

    let scope = serde_json::json!({
        "type": "scope",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
        "exp": 9999999999u64,
        "scope": "gateway.sessions.read",
    });
    let client = testsuite::loopback::http_client();
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        let sessions: Vec<serde_json::Value> = client
            .get(format!("http://127.0.0.1:{http_port}/jet/sessions"))
            .bearer_auth(unsigned_token("SCOPE", &scope))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if sessions.is_empty() {
            return Ok(());
        }
        anyhow::ensure!(tokio::time::Instant::now() < deadline, "still listed: {sessions:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// oracle: contract docs/CONTRACT.clean-path.md §winrm-injection
#[tokio::test]
async fn winrm_injection_names_the_target_port_in_its_requests() -> anyhow::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let target = listener.local_addr()?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(config_handle.http_port(), &target.to_string(), "winrm-http", Route::Tcp).await?;

    let mut credentials = ironwmi_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD);
    credentials.package = ironwmi_tokio::AuthPackage::Ntlm;
    let client = tokio::spawn(async move {
        let mut client = ironwmi_tokio::WinRmConnector::http("gateway", credentials)
            .connect_over(
                ironwmi_tokio::UpstreamStream::plain(stream.into_inner()),
                WinRmTarget::NAMESPACE,
            )
            .await?;
        client.query(WinRmTarget::QUERY).await
    });

    let (mut connection, _) = tokio::time::timeout(TIMEOUT, listener.accept()).await??;
    let mut head = Vec::new();
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = tokio::time::timeout(TIMEOUT, connection.read_buf(&mut head)).await??;
        anyhow::ensure!(read != 0, "the Gateway closed the connection before a whole request");
    }
    client.abort();

    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    assert!(head.contains(&format!("\r\nhost: {target}\r\n")), "{head}");
    Ok(())
}

// oracle: contract docs/CONTRACT.clean-path.md §security-tls
#[tokio::test]
async fn jet_fwd_tls_sends_each_tds_packet_in_a_record_whatever_the_messages() -> anyhow::Result<()> {
    let tds = |len: u16| {
        let mut packet = vec![0u8; usize::from(len)];
        packet[0] = 0x03; // RPC
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet
    };
    let smp = |payload: Vec<u8>| -> anyhow::Result<Vec<u8>> {
        let mut frame = vec![0x53, 0x08, 0, 0];
        frame.extend_from_slice(&u32::try_from(16 + payload.len())?.to_le_bytes());
        frame.extend_from_slice(&[0; 8]);
        frame.extend_from_slice(&payload);
        Ok(frame)
    };
    let packets = [
        tds(100),
        tds(12_000),
        tds(16_384),
        smp(tds(16_368))?,
        tds(9),
        tds(30_000),
        tds(8),
    ];
    let lengths: Vec<usize> = packets.iter().map(Vec::len).collect();
    let stream = packets.concat();
    let target = RecordTarget::start(stream.len())?;
    let (config, _gateway) = start_gateway().await?;

    let claims = serde_json::json!({
        "dst_hst": format!("127.0.0.1:{}", target.port),
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": "tds",
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
        "cert_thumb256": hex::encode(sha256(&target.certificate)),
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    let url = format!(
        "ws://127.0.0.1:{}/jet/fwd/tls/{SESSION_ID}?token={token}",
        config.http_port()
    );
    let (mut ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::connect_async(url))
        .await
        .context("WebSocket connection timed out")??;
    // The first message ends inside a header, and others hold parts of several packets.
    for message in std::iter::once(&stream[..3]).chain(stream[3..].chunks(5_000)) {
        ws.send(Message::Binary(message.to_vec().into())).await?;
    }

    assert_eq!(target.records().await?, records_per_message(&lengths));
    Ok(())
}

/// Relays one connection to `target`, and returns the address to connect to and the key exchange
/// group the target selects in its ServerHello (`None` for TLS 1.2, which has none there).
async fn key_exchange_probe(
    target: String,
) -> anyhow::Result<(std::net::SocketAddr, tokio::sync::oneshot::Receiver<Option<u16>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (group_tx, group_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await?;
        let target = tokio::net::TcpStream::connect(target).await?;
        let (mut client_read, mut client_write) = client.into_split();
        let (mut target_read, mut target_write) = target.into_split();
        tokio::spawn(async move {
            // Small writes: a hybrid ClientHello is larger than a TCP segment and arrives in parts.
            let mut chunk = [0u8; 500];
            while let Ok(n @ 1..) = client_read.read(&mut chunk).await {
                target_write.write_all(&chunk[..n]).await?;
            }
            target_write.shutdown().await
        });

        let mut head = [0u8; 5];
        target_read.read_exact(&mut head).await?;
        anyhow::ensure!(head[0] == 0x16, "the target starts with a TLS handshake record");
        let mut record = vec![0u8; usize::from(u16::from_be_bytes([head[3], head[4]]))];
        target_read.read_exact(&mut record).await?;
        let _ = group_tx.send(server_hello_group(&record).context("malformed ServerHello")?);
        client_write.write_all(&head).await?;
        client_write.write_all(&record).await?;
        tokio::io::copy(&mut target_read, &mut client_write).await?;
        anyhow::Ok(())
    });
    Ok((address, group_rx))
}

/// The group of the `key_share` extension of a ServerHello (RFC 8446 §4.1.3), or `None` without one.
/// The outer `None` stands for a malformed message.
fn server_hello_group(message: &[u8]) -> Option<Option<u16>> {
    fn u16_at(bytes: &[u8]) -> Option<(u16, &[u8])> {
        let (value, rest) = bytes.split_first_chunk()?;
        Some((u16::from_be_bytes(*value), rest))
    }

    let message = message.strip_prefix(&[2])?; // server_hello
    let session_id_len = usize::from(*message.get(3 + 2 + 32)?);
    let extensions = message.get(3 + 2 + 32 + 1 + session_id_len + 2 + 1..)?;
    let Some((_, mut extensions)) = u16_at(extensions) else {
        return Some(None);
    };
    while let Some((kind, rest)) = u16_at(extensions) {
        let (len, rest) = u16_at(rest)?;
        let (body, rest) = rest.split_at_checked(usize::from(len))?;
        if kind == 51 {
            return Some(Some(u16_at(body)?.0));
        }
        // The first handshake record may hold other messages after the ServerHello.
        extensions = rest;
    }
    Some(None)
}

const X25519_MLKEM768: u16 = 0x11ec;

async fn probed_group(group: tokio::sync::oneshot::Receiver<Option<u16>>) -> anyhow::Result<Option<u16>> {
    Ok(tokio::time::timeout(TIMEOUT, group)
        .await
        .context("no TLS handshake with the target")??)
}

// oracle: reference rustls 0.23 src/crypto/aws_lc_rs/mod.rs, DEFAULT_KX_GROUPS
#[tokio::test]
async fn tds_injection_negotiates_post_quantum_tls_with_a_strict_target() -> anyhow::Result<()> {
    let target = TdsTarget::start().await?;
    let certificate: &'static [u8] = Vec::leak(target.certificate.clone());
    let (probe, group) = key_exchange_probe(format!("127.0.0.1:{}", target.port)).await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(
        config_handle.http_port(),
        &probe.to_string(),
        "tds",
        Route::Tls { certificate },
    )
    .await?;

    let mut config = ironsql_async::Config::new();
    config.set_server(&format!("127.0.0.1,{}", probe.port()))?;
    config.credentials = ironsql_async::Credentials::SqlServer {
        username: PROXY_USERNAME.to_owned(),
        password: PROXY_PASSWORD.to_owned(),
    };
    config.encryption = ironsql_async::EncryptionMode::Strict;
    let options = ironsql_async::ConnectOptions {
        transport_is_tls: true,
        ..ironsql_async::ConnectOptions::default()
    };
    tokio::time::timeout(TIMEOUT, ironsql_async::Client::connect(stream, config, options)).await??;

    assert_eq!(probed_group(group).await?, Some(X25519_MLKEM768));
    Ok(())
}

// oracle: reference rustls 0.23 src/crypto/aws_lc_rs/mod.rs, DEFAULT_KX_GROUPS
#[tokio::test]
async fn winrm_injection_negotiates_post_quantum_tls_with_an_https_target() -> anyhow::Result<()> {
    let (target, certificate) = WinRmTarget::start_https().await?;
    let certificate: &'static [u8] = Vec::leak(certificate);
    let (probe, group) = key_exchange_probe(target.address.to_string()).await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(
        config_handle.http_port(),
        &probe.to_string(),
        "winrm-https",
        Route::Tls { certificate },
    )
    .await?;

    let mut credentials = ironwmi_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD);
    credentials.package = ironwmi_tokio::AuthPackage::Ntlm;
    let mut client = tokio::time::timeout(
        TIMEOUT,
        ironwmi_tokio::WinRmConnector::http("gateway", credentials).connect_over(
            ironwmi_tokio::UpstreamStream::plain(stream.into_inner()),
            WinRmTarget::NAMESPACE,
        ),
    )
    .await??;
    tokio::time::timeout(TIMEOUT, client.query(WinRmTarget::QUERY)).await??;

    assert_eq!(probed_group(group).await?, Some(X25519_MLKEM768));
    Ok(())
}

// oracle: reference rustls 0.23 src/crypto/aws_lc_rs/mod.rs, DEFAULT_KX_GROUPS
#[tokio::test]
async fn ldap_injection_negotiates_post_quantum_tls_with_an_ldaps_target() -> anyhow::Result<()> {
    let target = LdapTarget::start().await?;
    let certificate: &'static [u8] = Vec::leak(target.certificate.clone());
    let (probe, group) = key_exchange_probe(format!("127.0.0.1:{}", target.ldaps_port)).await?;
    let (config_handle, _process) = start_gateway().await?;
    let stream = injected_fwd(
        config_handle.http_port(),
        &probe.to_string(),
        "ldaps",
        Route::Tls { certificate },
    )
    .await?;

    let mut config = ironldap_tokio::ClientConfig::new("gateway").with_auth(ironldap_tokio::Auth::Simple {
        name: PROXY_USERNAME.to_owned(),
        password: PROXY_PASSWORD.to_owned(),
    });
    config.allow_cleartext_password = true;
    // Only the handshake matters here: the target may refuse the account.
    let _ = tokio::time::timeout(
        TIMEOUT,
        ironldap_tokio::Client::connect_with_stream(stream.into_inner(), &config),
    )
    .await?;

    assert_eq!(probed_group(group).await?, Some(X25519_MLKEM768));
    Ok(())
}

/// Relays one connection to `target`, and returns the address to connect to and the length of each TLS
/// application data record sent to the target. The TLS handshake may be wrapped in PRELOGIN packets.
async fn record_probe(
    target: String,
) -> anyhow::Result<(std::net::SocketAddr, tokio::sync::mpsc::UnboundedReceiver<usize>)> {
    const PRELOGIN: u8 = 0x12;
    const APPLICATION_DATA: u8 = 23;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (records_tx, records_rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (client, _) = listener.accept().await?;
        let target = tokio::net::TcpStream::connect(target).await?;
        let (mut client_read, mut client_write) = client.into_split();
        let (mut target_read, mut target_write) = target.into_split();
        tokio::spawn(async move { tokio::io::copy(&mut target_read, &mut client_write).await });
        loop {
            // Both headers fit: a TDS header has 8 bytes and its length includes it, a TLS one has 5.
            let mut unit = vec![0u8; 5];
            client_read.read_exact(&mut unit).await?;
            let len = if unit[0] == PRELOGIN {
                usize::from(u16::from_be_bytes([unit[2], unit[3]]))
            } else {
                5 + usize::from(u16::from_be_bytes([unit[3], unit[4]]))
            };
            unit.resize(len, 0);
            client_read.read_exact(&mut unit[5..]).await?;
            if unit[0] == APPLICATION_DATA {
                let _ = records_tx.send(len - 5);
            }
            target_write.write_all(&unit).await?;
        }
        #[expect(unreachable_code, reason = "names the type of the task's errors")]
        anyhow::Ok(())
    });
    Ok((address, records_rx))
}

// The client's own connection is not encrypted, so it may use packets that are larger than a TLS record,
// while SQL Server reads one packet per record. The Gateway declines MARS, so no packet has its header.
// oracle: spec "Configure the network packet size server configuration option": 16,383 bytes when encrypted
#[tokio::test]
async fn tds_injection_keeps_each_packet_of_a_large_request_in_one_tls_record() -> anyhow::Result<()> {
    const AES_GCM_OVERHEAD: usize = 8 + 16; // RFC 5288 §3
    const LARGEST: usize = 16_383;

    let target = TdsTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;

    for mars in [false, true] {
        let (probe, mut records) = record_probe(format!("127.0.0.1:{}", target.port)).await?;
        let stream = injected_fwd(config_handle.http_port(), &probe.to_string(), "tds", Route::Tcp).await?;
        let mut config = tds_config(PROXY_PASSWORD);
        config.packet_size = 32_767;
        config.mars = mars;
        let mut sql = tokio::time::timeout(
            TIMEOUT,
            ironsql_tokio::Client::connect_over(stream.into_inner(), config),
        )
        .await
        .context("TDS login timed out")??;
        assert!(!sql.is_mars());
        while records.try_recv().is_ok() {}

        let value = "x".repeat(100_000);
        let result = tokio::time::timeout(TIMEOUT, sql.execute("UPDATE t SET c = @P1", &[&value])).await??;
        assert_eq!(result.rows_affected, [TdsTarget::ROWS_AFFECTED]);

        let mut request = Vec::new();
        while let Ok(record) = records.try_recv() {
            request.push(record - AES_GCM_OVERHEAD);
        }
        let (last, full) = request.split_last().context("no record")?;
        assert!(
            200_000 / LARGEST <= full.len() && full.iter().all(|record| *record == LARGEST) && *last <= LARGEST,
            "MARS {mars}: {request:?}"
        );
    }
    Ok(())
}

// oracle: RFC 5246 §7.4.3 and RFC 8446 §4.4.3, the server signs the handshake with the key of its certificate
#[rstest]
#[case::with_the_key(None)]
#[case::without_the_key_tls_1_2(Some(&rustls::version::TLS12))]
#[case::without_the_key_tls_1_3(Some(&rustls::version::TLS13))]
#[tokio::test]
async fn http_forwarding_with_dangerous_tls_checks_that_the_target_has_the_key_of_its_certificate(
    #[case] without_the_key: Option<&'static rustls::SupportedProtocolVersion>,
    #[values("https", "wss")] scheme: &str,
) -> anyhow::Result<()> {
    let acceptor = match without_the_key {
        Some(version) => acceptor_without_the_key(version)?,
        None => TlsTarget::new()?.acceptor,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let target = format!("{scheme}://127.0.0.1:{}", listener.local_addr()?.port());
    // Whether the target received a request.
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let Ok(mut tls) = acceptor.accept(socket).await else {
            return Ok(false);
        };
        let received = tls.read(&mut [0; 4096]).await.unwrap_or(0) > 0;
        if received {
            tls.write_all(b"HTTP/1.1 418 Teapot\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await?;
            tls.shutdown().await?;
        }
        anyhow::Ok(received)
    });

    let config = DgwConfig::builder()
        .disable_token_validation(true)
        .enable_unstable(true)
        .build()
        .init()?;
    let mut gateway = dgw_tokio_cmd()
        .env("DGATEWAY_CONFIG_PATH", config.config_dir())
        .kill_on_drop(true)
        .stdout(std::process::Stdio::null())
        .spawn()?;
    wait_for_tcp_port(&mut gateway, config.http_port()).await?;
    let token = unsigned_token(
        "BRIDGE",
        &serde_json::json!({ "target_host": target, "jet_aid": SESSION_ID, "nbf": 0, "exp": 9999999999u64 }),
    );
    let mut request = reqwest::Client::new()
        .get(format!(
            "http://127.0.0.1:{}/jet/fwd/http/{SESSION_ID}",
            config.http_port()
        ))
        .bearer_auth(token)
        .header("Dgw-Request-Target", "GET /")
        .header("Dgw-Dangerous-Tls", "true");
    if scheme == "wss" {
        request = request
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
    }
    let response = tokio::time::timeout(TIMEOUT, request.send()).await??;

    let received = tokio::time::timeout(TIMEOUT, server).await???;
    assert_eq!(received, without_the_key.is_none(), "{response:?}");
    // The Gateway does not relay the answer of a target that refuses a WebSocket.
    let is_relayed = scheme == "https" && received;
    assert_eq!(response.status().as_u16(), if is_relayed { 418 } else { 502 });
    Ok(())
}
