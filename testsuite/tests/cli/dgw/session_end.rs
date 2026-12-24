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
use testsuite::cli::{dgw_tokio_cmd, wait_for_tcp_port};
use testsuite::dgw_config::{DgwConfig, DgwConfigHandle};
use testsuite::loopback;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Child;
use tokio::sync::watch;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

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
pub(super) enum Route {
    Forward,
    CleanPath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Protocol {
    Ssh,
    Tds,
    Ldap,
    Smb,
    /// RPC that the client authenticates inside a named pipe.
    SmbPipe,
    WinRm,
    Msrpc,
}

pub(super) const PROTOCOLS: [Protocol; 7] = [
    Protocol::Ssh,
    Protocol::Tds,
    Protocol::Ldap,
    Protocol::Smb,
    Protocol::SmbPipe,
    Protocol::WinRm,
    Protocol::Msrpc,
];

/// A client logged in through the Gateway, whose `request` waits for the target.
pub(super) struct LoggedIn {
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
    pub(super) async fn target(self) -> anyhow::Result<(u16, Box<dyn Any>)> {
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
    pub(super) async fn log_in(self, stream: tokio::io::DuplexStream, target: &Relay) -> anyhow::Result<LoggedIn> {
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
pub(super) struct Relay {
    address: SocketAddr,
    silent: watch::Sender<bool>,
    cut: watch::Sender<Option<Cut>>,
    open: Arc<AtomicUsize>,
    accepted: Arc<AtomicUsize>,
}

impl Relay {
    pub(super) async fn start(target: u16) -> anyhow::Result<Self> {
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
pub(super) async fn connect(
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

/// The WebSocket routes, each with a session that the Gateway ends.
#[derive(Clone, Copy, Debug)]
enum WebSocketRoute {
    Rdp,
    CleanPath,
    Jmux,
    JrecPush,
    ForwardTcp,
    ForwardTls,
    /// A WebSocket to a target that closes it.
    ForwardHttp,
    /// A WebSocket to a target whose connection is reset.
    ForwardHttpReset,
}

/// Connects a client to `route`, for a session that ends once the client has sent its first message.
async fn websocket_of_a_session_that_ends(
    http_port: u16,
    route: WebSocketRoute,
) -> anyhow::Result<WebSocketStream<TcpStream>> {
    let association = |port: u16| {
        unsigned_token(
            "ASSOCIATION",
            &serde_json::json!({
                "dst_hst": format!("tcp://127.0.0.1:{port}"), "jet_cm": "fwd", "jet_ap": "unknown", "jet_rec": "none",
                "jet_aid": SESSION_ID, "jti": uuid::Uuid::new_v4(), "nbf": 0, "exp": 9999999999u64,
            }),
        )
    };
    let unreachable_port =
        || -> anyhow::Result<u16> { Ok(std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port()) };
    let mut bearer = None;
    let path = match route {
        // The first message is not a request that these know.
        WebSocketRoute::Rdp => "rdp".to_owned(),
        WebSocketRoute::CleanPath => "cleanpath".to_owned(),
        WebSocketRoute::Jmux => {
            let token = unsigned_token(
                "JMUX",
                &serde_json::json!({
                    "dst_hst": "tcp://127.0.0.1:0", "jet_ap": "unknown", "jet_rec": "none", "jet_aid": SESSION_ID,
                    "jti": uuid::Uuid::new_v4(), "nbf": 0, "exp": 9999999999u64,
                }),
            );
            format!("jmux?token={token}")
        }
        // The recording is not the one of the token.
        WebSocketRoute::JrecPush => {
            let token = unsigned_token(
                "JREC",
                &serde_json::json!({
                    "jet_rop": "push", "jet_aid": uuid::Uuid::new_v4(), "jti": uuid::Uuid::new_v4(), "nbf": 0,
                    "exp": 9999999999u64,
                }),
            );
            format!("jrec/push/{SESSION_ID}?fileType=webm&token={token}")
        }
        WebSocketRoute::ForwardTcp => {
            format!("fwd/tcp/{SESSION_ID}?token={}", association(unreachable_port()?))
        }
        WebSocketRoute::ForwardTls => {
            format!("fwd/tls/{SESSION_ID}?token={}", association(unreachable_port()?))
        }
        WebSocketRoute::ForwardHttp | WebSocketRoute::ForwardHttpReset => {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let target = format!("ws://127.0.0.1:{}", listener.local_addr()?.port());
            tokio::spawn(async move {
                let (stream, _) = listener.accept().await?;
                let mut ws = tokio_tungstenite::accept_async(stream).await?;
                ws.next().await.context("no message")??;
                if matches!(route, WebSocketRoute::ForwardHttpReset) {
                    ws.into_inner().set_zero_linger()?;
                    return Ok(());
                }
                ws.close(None).await?;
                while ws.next().await.is_some() {}
                anyhow::Ok(())
            });
            bearer = Some(unsigned_token(
                "BRIDGE",
                &serde_json::json!({ "target_host": target, "jet_aid": SESSION_ID, "nbf": 0, "exp": 9999999999u64 }),
            ));
            format!("fwd/http/{SESSION_ID}")
        }
    };

    let mut request = format!("ws://127.0.0.1:{http_port}/jet/{path}").into_client_request()?;
    if let Some(token) = bearer {
        let headers = request.headers_mut();
        headers.insert("Authorization", format!("Bearer {token}").parse()?);
        headers.insert("Dgw-Request-Target", "GET /".parse()?);
    }
    let stream = loopback::connect(http_port).await?;
    let (ws, _) = tokio::time::timeout(TIMEOUT, tokio_tungstenite::client_async(request, stream)).await??;
    Ok(ws)
}

async fn start_gateway_with_every_route() -> anyhow::Result<(DgwConfigHandle, Child)> {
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
    Ok((config, gateway))
}

// oracle: RFC 6455 §7.4.1, the code of the close frame tells why; a reset connection tells nothing
#[rstest]
#[case::rdp(WebSocketRoute::Rdp, Some(1011))]
#[case::clean_path(WebSocketRoute::CleanPath, Some(1011))]
// A message that JMUX does not know ends the tunnel, and is no failure of the Gateway.
#[case::jmux(WebSocketRoute::Jmux, Some(1000))]
#[case::jrec_push(WebSocketRoute::JrecPush, Some(1011))]
#[case::forward_tcp(WebSocketRoute::ForwardTcp, Some(1014))]
#[case::forward_tls(WebSocketRoute::ForwardTls, Some(1014))]
// The relay closes it without a code.
#[case::forward_http(WebSocketRoute::ForwardHttp, None)]
#[case::forward_http_reset(WebSocketRoute::ForwardHttpReset, None)]
#[tokio::test]
async fn a_client_that_is_still_sending_learns_why_the_gateway_closes(
    #[case] route: WebSocketRoute,
    #[case] expected_code: Option<u16>,
) -> anyhow::Result<()> {
    let (config, _gateway) = start_gateway_with_every_route().await?;
    let mut ws = websocket_of_a_session_that_ends(config.http_port(), route).await?;

    // Most of it is still unread when the Gateway gives up.
    for _ in 0..16 {
        // An early reset shows in what is received.
        let _ = ws.feed(Message::Binary(vec![0xFF; 16 * 1024].into())).await;
    }
    let _ = ws.flush().await;
    // The end of the connection arrives before the client reads.
    tokio::time::sleep(Duration::from_secs(4)).await;

    let code = tokio::time::timeout(TIMEOUT, close_code(ws.into_inner())).await??;
    assert_eq!(code, expected_code);
    Ok(())
}

/// Reads what the server sends up to its close frame, and returns the code there.
///
/// Read from the connection, because tungstenite reports a code that it does not know, like 1014, as 1002.
async fn close_code(mut stream: TcpStream) -> anyhow::Result<Option<u16>> {
    // RFC 6455 §5.2
    loop {
        let opcode = stream.read_u8().await? & 0x0F;
        let len = match stream.read_u8().await? {
            126 => u64::from(stream.read_u16().await?),
            127 => stream.read_u64().await?,
            len => u64::from(len),
        };
        let mut payload = vec![0; usize::try_from(len)?];
        stream.read_exact(&mut payload).await?;
        if opcode == 0x8 {
            return Ok(payload.first_chunk().map(|code| u16::from_be_bytes(*code)));
        }
    }
}

// oracle: RFC 6455 §7.1.1, a server may close the connection at any time after its close frame
#[rstest]
#[tokio::test]
async fn clients_that_never_close_their_side_are_let_go(
    #[values(
        WebSocketRoute::Rdp,
        WebSocketRoute::CleanPath,
        WebSocketRoute::Jmux,
        WebSocketRoute::JrecPush,
        WebSocketRoute::ForwardTcp
    )]
    route: WebSocketRoute,
) -> anyhow::Result<()> {
    const CLIENTS: usize = 100;

    let (config, _gateway) = start_gateway_with_every_route().await?;
    let mut sockets = Vec::new();
    for _ in 0..CLIENTS {
        sockets.push(websocket_of_a_session_that_ends(config.http_port(), route).await?);
    }
    let clients = join_all(sockets.into_iter().enumerate().map(|(i, mut ws)| {
        async move {
            // JMUX waits for the 65535 bytes that these announce.
            let _ = ws.send(Message::Binary(vec![0xFF; 65535].into())).await;
            // The answers to close frames are left out: this is the connection below the WebSocket.
            let mut stream = ws.into_inner();
            let mut received = Vec::new();
            if i % 2 == 0 {
                let _ = stream.read_to_end(&mut received).await;
            } else {
                // Frames without end: binary, masked with zeros, empty.
                while stream.write_all(&[0x82, 0x80, 0, 0, 0, 0]).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }
    }));

    // The Gateway waits 5 s for each that is silent and 30 s for the others; one after the other would take minutes.
    tokio::time::timeout(Duration::from_secs(45), clients)
        .await
        .context("the Gateway holds connections")?;
    Ok(())
}
