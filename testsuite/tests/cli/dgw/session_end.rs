//! How sessions with credential injection end: every connection the Gateway holds for one closes, and the
//! session leaves the list, whatever its client and its target do.

use std::any::Any;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Context as _;
use futures_util::future::join_all;
use futures_util::{SinkExt as _, StreamExt as _};
use rstest::rstest;
use testsuite::dgw_config::DgwConfig;
use testsuite::loopback;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;

use super::clean_path::{
    LdapTarget, MsrpcTarget, PROXY_PASSWORD, PROXY_USERNAME, SmbTarget, SshTarget, TARGET_PASSWORD, TIMEOUT, TdsTarget,
    WinRmTarget, bind_over_pipe, injected_stream, msrpc_bind_over, provision_target, rpc_ntlm, start_gateway,
    tds_config,
};
use super::jet_fwd::{SESSION_ID, unsigned_token, websocket};
use super::preflight::start_gateway_with_logs;

/// How long the Gateway has to let go of a session that is over.
const END: Duration = Duration::from_secs(25);

#[derive(Clone, Copy, Debug)]
enum Route {
    Forward,
    CleanPath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Ssh,
    Tds,
    Ldap,
    Smb,
    /// RPC that the client authenticates inside a named pipe.
    SmbPipe,
    WinRm,
    Msrpc,
}

const PROTOCOLS: [Protocol; 7] = [
    Protocol::Ssh,
    Protocol::Tds,
    Protocol::Ldap,
    Protocol::Smb,
    Protocol::SmbPipe,
    Protocol::WinRm,
    Protocol::Msrpc,
];

/// A client logged in through the Gateway, whose `request` waits for the target.
struct LoggedIn {
    request: tokio::task::JoinHandle<()>,
}

impl Protocol {
    fn jet_ap(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Tds => "tds",
            Self::Ldap => "ldap",
            Self::Smb | Self::SmbPipe => "smb",
            Self::WinRm => "winrm-http",
            Self::Msrpc => "msrpc",
        }
    }

    fn target_username(self) -> &'static str {
        match self {
            Self::Ldap => LdapTarget::LOGON_NAME,
            _ => super::clean_path::TARGET_USERNAME,
        }
    }

    /// Starts a server for the protocol; it runs until the returned value is dropped.
    async fn target(self) -> anyhow::Result<(u16, Box<dyn Any>)> {
        Ok(match self {
            Self::Ssh => {
                let target = SshTarget::start().await?;
                (target.port, Box::new(target))
            }
            Self::Tds => {
                let target = TdsTarget::start().await?;
                (target.port, Box::new(target))
            }
            Self::Ldap => {
                let target = LdapTarget::start().await?;
                (target.port, Box::new(target))
            }
            Self::Smb | Self::SmbPipe => {
                let target = SmbTarget::start().await?;
                (target.port, Box::new(target))
            }
            Self::WinRm => {
                let target = WinRmTarget::start(None).await?;
                (target.address.port(), Box::new(target))
            }
            Self::Msrpc => {
                let target = MsrpcTarget::start().await?;
                (target.address.port(), Box::new(target))
            }
        })
    }

    /// Logs in over `stream` and makes a request, silences `target`, then makes another one.
    async fn log_in(self, stream: tokio::io::DuplexStream, target: &Relay) -> anyhow::Result<LoggedIn> {
        let request = match self {
            Self::Ssh => {
                let config = ironssh_tokio::Config::new(
                    ironssh_tokio::Credentials::password(PROXY_USERNAME, PROXY_PASSWORD),
                    ironssh_tokio::HostKeyPolicy::AcceptAny,
                );
                let ssh = ironssh_tokio::Client::connect_stream(stream, config).await?;
                ssh.exec("echo hello").await?;
                target.silence();
                tokio::spawn(async move { drop(ssh.exec("echo again").await) })
            }
            Self::Tds => {
                let mut sql = ironsql_tokio::Client::connect_over(stream, tds_config(PROXY_PASSWORD)).await?;
                sql.execute("UPDATE t SET c = 1", &[]).await?;
                target.silence();
                tokio::spawn(async move { drop(sql.execute("UPDATE t SET c = 1", &[]).await) })
            }
            Self::Ldap => {
                let mut config = ironldap_tokio::ClientConfig::new("gateway").with_auth(ironldap_tokio::Auth::Simple {
                    name: PROXY_USERNAME.to_owned(),
                    password: PROXY_PASSWORD.to_owned(),
                });
                config.allow_cleartext_password = true;
                let ldap = ironldap_tokio::Client::connect_with_stream(stream, &config).await?;
                ldap.who_am_i().await?;
                target.silence();
                tokio::spawn(async move { drop(ldap.who_am_i().await) })
            }
            Self::Smb | Self::SmbPipe => {
                let smb =
                    ironsmb_tokio::Client::connect_stream(stream, "gateway", ironsmb_tokio::ClientConfig::default())
                        .await?;
                let credentials = ironsmb_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD)
                    .with_package(ironsmb_tokio::connector::SspiPackage::Ntlm);
                let session = smb.authenticate(&credentials).await?;
                if self == Self::SmbPipe {
                    let credentials = rpc_ntlm(PROXY_USERNAME, PROXY_PASSWORD);
                    let authentication = Some((&credentials, "host/gateway"));
                    let rpc =
                        bind_over_pipe(&session, SmbTarget::RPC_PIPE, MsrpcTarget::INTERFACE, authentication).await?;
                    rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_ECHO, None, b"ping")
                        .await?;
                    target.silence();
                    let request = tokio::spawn(async move {
                        drop(
                            rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_ECHO, None, b"ping")
                                .await,
                        );
                        drop((session, smb));
                    });
                    return Ok(LoggedIn { request });
                }
                let tree = session.tree_connect(SmbTarget::SHARE).await?;
                tree.read_file("hello.txt").await?;
                target.silence();
                tokio::spawn(async move { drop((tree.read_file("hello.txt").await, session, smb)) })
            }
            Self::WinRm => {
                let mut credentials = ironwmi_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD);
                credentials.package = ironwmi_tokio::AuthPackage::Ntlm;
                let mut winrm = ironwmi_tokio::WinRmConnector::http("gateway", credentials)
                    .connect_over(ironwmi_tokio::UpstreamStream::plain(stream), WinRmTarget::NAMESPACE)
                    .await?;
                winrm.query(WinRmTarget::QUERY).await?;
                target.silence();
                tokio::spawn(async move { drop(winrm.query(WinRmTarget::QUERY).await) })
            }
            Self::Msrpc => {
                let mut credentials = ironmsrpc_tokio::connector::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD);
                credentials.package = ironmsrpc_tokio::connector::AuthPackage::Ntlm;
                let rpc = msrpc_bind_over(stream, &credentials, "host/gateway", MsrpcTarget::INTERFACE).await?;
                rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_ECHO, None, b"ping")
                    .await?;
                target.silence();
                tokio::spawn(async move {
                    drop(
                        rpc.call(&MsrpcTarget::INTERFACE, MsrpcTarget::OP_ECHO, None, b"ping")
                            .await,
                    )
                })
            }
        };
        Ok(LoggedIn { request })
    }
}

/// Stands between two sides: it can silence the one it connects to, such as a target, and counts the connections
/// that the other one, such as the Gateway, holds open.
struct Relay {
    address: SocketAddr,
    silent: watch::Sender<bool>,
    cut: watch::Sender<Option<Cut>>,
    open: Arc<AtomicUsize>,
    accepted: Arc<AtomicUsize>,
}

impl Relay {
    async fn start(target: u16) -> anyhow::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let silent = watch::Sender::new(false);
        let cut = watch::Sender::new(None);
        let (open, accepted) = (Arc::<AtomicUsize>::default(), Arc::<AtomicUsize>::default());
        let (is_silent, count, total) = (silent.subscribe(), Arc::clone(&open), Arc::clone(&accepted));
        let is_cut = cut.subscribe();
        tokio::spawn(async move {
            while let Ok((gateway, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                total.fetch_add(1, Ordering::SeqCst);
                let (is_silent, is_cut, count) = (is_silent.clone(), is_cut.clone(), Arc::clone(&count));
                tokio::spawn(async move {
                    let _ = Self::relay(gateway, target, is_silent, is_cut).await;
                    count.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Ok(Self {
            address,
            silent,
            cut,
            open,
            accepted,
        })
    }

    /// Runs until the Gateway closes its connection; the end of the target does not end it.
    async fn relay(
        mut gateway: TcpStream,
        target: u16,
        silent: watch::Receiver<bool>,
        mut cut: watch::Receiver<Option<Cut>>,
    ) -> anyhow::Result<()> {
        let mut target = loopback::connect(target).await?;
        let (mut from_gateway, mut to_gateway) = gateway.split();
        let (mut from_target, mut to_target) = target.split();
        let answers = async {
            let mut buf = vec![0; 64 * 1024];
            while let Ok(n @ 1..) = from_target.read(&mut buf).await {
                if !*silent.borrow() && to_gateway.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            std::future::pending::<()>().await;
        };
        let requests = async {
            let mut buf = vec![0; 64 * 1024];
            while let Ok(n @ 1..) = from_gateway.read(&mut buf).await {
                if !*silent.borrow() {
                    to_target.write_all(&buf[..n]).await?;
                }
            }
            anyhow::Ok(())
        };
        let how = tokio::select! {
            result = requests => return result,
            () = answers => unreachable!("never ends"),
            how = cut.wait_for(Option::is_some) => *how?,
        };
        if how == Some(Cut::Reset) {
            target.set_zero_linger()?;
        }
        Ok(())
    }

    fn silence(&self) {
        self.silent.send_replace(true);
    }
}

/// How a side that vanishes leaves its TCP connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    End,
    Reset,
}

fn scope_token(scope: &str) -> String {
    let claims = serde_json::json!({
        "type": "scope",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
        "exp": 9999999999u64,
        "scope": scope,
    });
    unsigned_token("SCOPE", &claims)
}

async fn session_count(http_port: u16) -> anyhow::Result<usize> {
    let sessions: Vec<serde_json::Value> = loopback::http_client()
        .get(format!("http://127.0.0.1:{http_port}/jet/sessions"))
        .bearer_auth(scope_token("gateway.sessions.read"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(sessions.len())
}

async fn terminate(http_port: u16) -> anyhow::Result<()> {
    loopback::http_client()
        .post(format!(
            "http://127.0.0.1:{http_port}/jet/session/{SESSION_ID}/terminate"
        ))
        .bearer_auth(scope_token("gateway.session.terminate"))
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// Waits until the session is out of the list and the Gateway holds no connection to the target.
async fn wait_for_end(http_port: u16, target: &Relay) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + END;
    loop {
        let (listed, open) = (session_count(http_port).await?, target.open.load(Ordering::SeqCst));
        if listed == 0 && open == 0 {
            return Ok(());
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "{listed} sessions still listed, {open} connections to the target still open"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Opens a session with injection to `target` over `route`.
///
/// The WebSocket goes to `ws_port`: that of the Gateway, or of a [`Relay`] to it.
async fn connect(
    http_port: u16,
    ws_port: u16,
    route: Route,
    protocol: Protocol,
    target: &Relay,
) -> anyhow::Result<tokio::io::DuplexStream> {
    let claims = serde_json::json!({
        "dst_hst": target.address.to_string(),
        "exp": 9999999999u64,
        "jet_aid": SESSION_ID,
        "jet_ap": protocol.jet_ap(),
        "jet_cm": "fwd",
        "jet_rec": "none",
        "jti": uuid::Uuid::new_v4().to_string(),
        "nbf": 0,
    });
    let token = unsigned_token("ASSOCIATION", &claims);
    provision_target(http_port, &token, (protocol.target_username(), TARGET_PASSWORD), None).await?;
    match route {
        Route::Forward => {
            let url = format!("ws://127.0.0.1:{ws_port}/jet/fwd/tcp/{SESSION_ID}?token={token}");
            Ok(websocket(&url).await?.into_inner())
        }
        Route::CleanPath => injected_stream(ws_port, &token).await,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Kill,
    ClientLeaves,
}

/// Runs a session whose client waits for a silent target, and ends it with `end`.
async fn session_ends(route: Route, protocol: Protocol, end: End) -> anyhow::Result<()> {
    let (port, _target) = protocol.target().await?;
    let target = Relay::start(port).await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let mut gateway = connect(http_port, http_port, route, protocol, &target).await?;
    // Cut by the test: a client library may keep its connection after the request is dropped.
    let (stream, mut wire) = tokio::io::duplex(64 * 1024);
    let wire = tokio::spawn(async move { tokio::io::copy_bidirectional(&mut wire, &mut gateway).await });
    let client = tokio::time::timeout(TIMEOUT, Box::pin(protocol.log_in(stream, &target)))
        .await
        .context("the login took too long")??;
    // The request reaches the Gateway.
    tokio::time::sleep(Duration::from_millis(500)).await;
    anyhow::ensure!(!client.request.is_finished(), "the target is not silent");
    anyhow::ensure!(session_count(http_port).await? == 1, "the session is not listed");

    match end {
        End::Kill => terminate(http_port).await?,
        End::ClientLeaves => wire.abort(),
    }

    wait_for_end(http_port, &target).await?;
    if end == End::Kill {
        tokio::time::timeout(END, client.request)
            .await
            .context("the client still waits")??;
    }
    Ok(())
}

/// Fails with what failed for each protocol.
async fn for_each_protocol<F>(test: impl Fn(Protocol) -> F) -> anyhow::Result<()>
where
    F: Future<Output = anyhow::Result<()>>,
{
    let results = join_all(PROTOCOLS.map(|protocol| {
        // Boxed: together they are too large for the stack of a test thread on Windows.
        let test = Box::pin(test(protocol));
        async move { test.await.map_err(|error| format!("{protocol:?}: {error:#}")) }
    }))
    .await;
    let failures: Vec<_> = results.into_iter().filter_map(Result::err).collect();
    anyhow::ensure!(failures.is_empty(), "{failures:#?}");
    Ok(())
}

// oracle: a terminated session keeps no connection
#[tokio::test]
async fn a_kill_closes_every_connection_of_an_injected_session() -> anyhow::Result<()> {
    for_each_protocol(|protocol| session_ends(Route::Forward, protocol, End::Kill)).await
}

// oracle: a terminated session keeps no connection
#[tokio::test]
async fn a_kill_closes_every_connection_of_an_injected_clean_path_session() -> anyhow::Result<()> {
    for_each_protocol(|protocol| session_ends(Route::CleanPath, protocol, End::Kill)).await
}

// oracle: a session without a client is over
#[tokio::test]
async fn an_injected_session_ends_when_its_client_leaves_during_a_request() -> anyhow::Result<()> {
    for_each_protocol(|protocol| session_ends(Route::Forward, protocol, End::ClientLeaves)).await
}

// oracle: a session without a client is over
#[tokio::test]
async fn an_injected_session_ends_when_its_client_leaves_before_the_target_answers() -> anyhow::Result<()> {
    for_each_protocol(|protocol| async move {
        let (port, _target) = protocol.target().await?;
        let target = Relay::start(port).await?;
        target.silence();
        let (config_handle, _process) = start_gateway().await?;
        let http_port = config_handle.http_port();
        let stream = connect(http_port, http_port, Route::Forward, protocol, &target).await?;
        let _ = tokio::time::timeout(Duration::from_secs(2), Box::pin(protocol.log_in(stream, &target))).await;
        anyhow::ensure!(
            target.accepted.load(Ordering::SeqCst) == 1,
            "the Gateway did not connect to the target"
        );

        wait_for_end(http_port, &target).await
    })
    .await
}

/// Runs a session whose client vanishes: its TCP connection is cut while the WebSocket is open.
async fn client_vanishes(route: Route, protocol: Protocol, during_login: bool, cut: Cut) -> anyhow::Result<()> {
    let (port, _target) = protocol.target().await?;
    let target = Relay::start(port).await?;
    if during_login {
        target.silence();
    }
    let config_handle = DgwConfig::builder()
        .disable_token_validation(true)
        .build()
        .init()
        .context("init config")?;
    let (mut process, logs) = start_gateway_with_logs(&config_handle).await?;
    let http_port = config_handle.http_port();
    let network = Relay::start(http_port).await?;
    let stream = connect(http_port, network.address.port(), route, protocol, &target).await?;
    let mut login = Box::pin(protocol.log_in(stream, &target));
    let client = if during_login {
        None
    } else {
        let client = tokio::time::timeout(TIMEOUT, &mut login).await;
        Some(client.context("the login took too long")??)
    };
    // The request reaches the Gateway.
    tokio::select! {
        _ = &mut login, if during_login => anyhow::bail!("the target is not silent"),
        () = tokio::time::sleep(Duration::from_millis(500)) => {}
    }

    network.cut.send_replace(Some(cut));

    wait_for_end(http_port, &target).await?;
    drop((client, login));
    // The failure is logged once the connections are closed.
    tokio::time::sleep(Duration::from_millis(500)).await;
    process.start_kill()?;
    let logs = tokio::time::timeout(TIMEOUT, logs).await??;
    anyhow::ensure!(
        logs.iter().any(|line| line.contains("with credential injection")),
        "the session is not in the logs"
    );
    let errors: Vec<_> = logs.iter().filter(|line| line.contains("ERROR")).collect();
    anyhow::ensure!(errors.is_empty(), "{errors:#?}");
    Ok(())
}

// oracle: RFC 6455 §7.1.7: a peer may lose its connection without a close frame; it is no fault of the Gateway
#[rstest]
#[tokio::test]
async fn a_client_that_vanishes_is_not_logged_as_an_error(
    #[values(Route::Forward, Route::CleanPath)] route: Route,
    #[values(false, true)] during_login: bool,
    #[values(Cut::End, Cut::Reset)] cut: Cut,
) -> anyhow::Result<()> {
    // Windows loses connections over loopback under load, and resets in particular: nothing sends those again, so
    // that the Gateway learns that the client left from its next keep-alive only.
    let more_tries = if cfg!(windows) { 2 } else { 0 };
    for_each_protocol(|protocol| async move {
        for _ in 0..more_tries {
            match client_vanishes(route, protocol, during_login, cut).await {
                Ok(()) => return Ok(()),
                Err(error) => eprintln!("{protocol:?}, another try: {error:#}"),
            }
        }
        client_vanishes(route, protocol, during_login, cut).await
    })
    .await
}

/// How long a target that accepts a connection and then says nothing may hold a call of the client.
const SILENT_TARGET: Duration = Duration::from_secs(45);

/// `in_pipe`: RPC that the client authenticates inside a named pipe, whose target falls silent once the pipe is open.
// oracle: mutant without a limit on the bind to the target
#[rstest]
#[tokio::test]
async fn an_rpc_call_fails_when_the_target_does_not_answer_the_bind(
    #[values(false, true)] in_pipe: bool,
) -> anyhow::Result<()> {
    let protocol = if in_pipe { Protocol::SmbPipe } else { Protocol::Msrpc };
    let (port, _target) = protocol.target().await?;
    let target = Relay::start(port).await?;
    let (config_handle, _process) = start_gateway().await?;
    let http_port = config_handle.http_port();
    let stream = connect(http_port, http_port, Route::CleanPath, protocol, &target).await?;

    let (interface, credentials) = (MsrpcTarget::INTERFACE, rpc_ntlm(PROXY_USERNAME, PROXY_PASSWORD));
    let answer = if in_pipe {
        let smb = ironsmb_tokio::Client::connect_stream(stream, "gateway", ironsmb_tokio::ClientConfig::default());
        let smb = smb.await?;
        let session = ironsmb_tokio::Credentials::new(PROXY_USERNAME, PROXY_PASSWORD)
            .with_package(ironsmb_tokio::connector::SspiPackage::Ntlm);
        let session = smb.authenticate(&session).await?;
        let authentication = Some((&credentials, "host/gateway"));
        let rpc = bind_over_pipe(&session, SmbTarget::RPC_PIPE, interface, authentication).await?;
        target.silence();
        let call = rpc.call(&interface, MsrpcTarget::OP_ECHO, None, b"ping");
        tokio::time::timeout(SILENT_TARGET, call).await
    } else {
        let rpc = msrpc_bind_over(stream, &credentials, "host/gateway", interface).await?;
        target.silence();
        let call = rpc.call(&interface, MsrpcTarget::OP_ECHO, None, b"ping");
        tokio::time::timeout(SILENT_TARGET, call).await
    };
    anyhow::ensure!(
        answer.context("the call still waits")?.is_err(),
        "a silent target answered"
    );
    Ok(())
}

// oracle: RFC 6455 §7.4.1: 1011 tells the client that the server failed; a reset connection tells nothing
#[tokio::test]
async fn an_rdp_client_that_is_still_sending_learns_why_the_gateway_closes() -> anyhow::Result<()> {
    let (config, _gateway) = start_gateway().await?;
    let stream = loopback::connect(config.http_port()).await?;
    let url = format!("ws://127.0.0.1:{}/jet/rdp", config.http_port());
    let (mut ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::client_async(url, stream)).await??;

    // The first message is no RDCleanPath request; the others are still unread when the Gateway gives up.
    for _ in 0..16 {
        ws.feed(Message::Binary(vec![0xFF; 16 * 1024].into())).await?;
    }
    ws.flush().await?;
    // The end of the connection arrives before the client reads.
    tokio::time::sleep(Duration::from_secs(1)).await;

    let close = loop {
        let message = tokio::time::timeout(TIMEOUT, ws.next())
            .await?
            .context("no close frame")??;
        if let Message::Close(frame) = message {
            break frame.context("no close code")?;
        }
    };
    assert_eq!(u16::from(close.code), 1011);
    Ok(())
}
