//! Connections of a test to this machine, which may lose one now and then.

use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::Context as _;
use tokio::net::{TcpSocket, TcpStream};

const ATTEMPTS: usize = 4;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);

/// Connects to `port` of this machine, again when the machine itself loses the connection.
///
/// The operating system accepts for the listener, so this never hides a program that hangs: only what it
/// answers tells, and that has no other try. Nor has a refused connection.
///
/// # Errors
/// Returns an error if nothing listens on `port`, or if the machine loses every attempt.
pub async fn connect(port: u16) -> anyhow::Result<TcpStream> {
    connect_with(port, |_| Ok(())).await
}

/// [`connect`], with sockets that `configure` prepares.
///
/// # Errors
/// As for [`connect`], or if `configure` fails.
pub async fn connect_with(
    port: u16,
    configure: impl Fn(&TcpSocket) -> std::io::Result<()>,
) -> anyhow::Result<TcpStream> {
    for _ in 0..ATTEMPTS {
        let socket = TcpSocket::new_v4()?;
        configure(&socket)?;
        let connection = tokio::time::timeout(ATTEMPT_TIMEOUT, socket.connect((Ipv4Addr::LOCALHOST, port).into()));
        match connection.await {
            Ok(Err(error)) if error.kind() != std::io::ErrorKind::TimedOut => {
                return Err(error).with_context(|| format!("connect to port {port}"));
            }
            Ok(Ok(stream)) => {
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Ok(Err(_)) | Err(_) => eprintln!("this machine lost a connection to port {port}"),
        }
    }
    anyhow::bail!("this machine lost {ATTEMPTS} connections to port {port}")
}

/// An HTTP client that connects as [`connect`] does. What the server answers has no other try.
///
/// # Panics
/// Panics if the TLS backend cannot be initialized.
pub fn http_client() -> reqwest::Client {
    let retries = reqwest::retry::for_host("127.0.0.1")
        .no_budget()
        .max_retries_per_request(3)
        .classify_fn(|attempt| match attempt.error() {
            Some(error) if is_lost_connection(error) => {
                eprintln!("this machine lost a connection to {}", attempt.uri());
                attempt.retryable()
            }
            _ => attempt.success(),
        });
    reqwest::Client::builder()
        .connect_timeout(ATTEMPT_TIMEOUT)
        .retry(retries)
        .build()
        .expect("HTTP client")
}

/// Whether the request never left, for a server that does listen.
fn is_lost_connection(error: &(dyn std::error::Error + 'static)) -> bool {
    let is_refused = std::iter::successors(Some(error), |error| error.source())
        .filter_map(|error| error.downcast_ref::<std::io::Error>())
        .any(|error| error.kind() == std::io::ErrorKind::ConnectionRefused);
    error
        .downcast_ref::<reqwest::Error>()
        .is_some_and(reqwest::Error::is_connect)
        && !is_refused
}
