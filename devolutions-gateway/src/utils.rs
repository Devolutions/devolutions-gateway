use std::net::SocketAddr;
use std::time::Duration;
use std::{fmt, io};

use anyhow::Context as _;
use tokio::net::{TcpStream, lookup_host};
use tokio::time::Instant;
use url::Url;

use crate::target_addr::TargetAddr;

/// How long connecting to a destination may take, name resolution included.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn tcp_connect(dest: &TargetAddr) -> anyhow::Result<(TcpStream, SocketAddr)> {
    let deadline = Instant::now() + CONNECTION_TIMEOUT;

    let addrs: Vec<_> = tokio::time::timeout_at(deadline, lookup_host(dest.as_addr()))
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        .context("failed to lookup destination address")?
        .collect();

    let (stream, addr) = connect_first(dest, addrs, deadline, TcpStream::connect).await?;
    send_without_delay(&stream);

    Ok((stream, addr))
}

/// Disables Nagle's algorithm on a relayed connection.
///
/// Many programs write a message in several parts, such as its length then its body, and relays pass them on as
/// they come. Each small part would wait until the peer acknowledged the one before, which peers put off for 40 ms
/// or more.
pub(crate) fn send_without_delay(stream: &TcpStream) {
    if let Err(error) = stream.set_nodelay(true) {
        debug!(%error, "Couldn’t set TCP_NODELAY");
    }
}

/// Connects to the first of `addrs` that answers before `deadline`. The addresses share the time left
/// evenly, so that one that never answers leaves some to the others.
async fn connect_first<F, Fut, S>(
    dest: &TargetAddr,
    addrs: Vec<SocketAddr>,
    deadline: Instant,
    connect: F,
) -> anyhow::Result<(S, SocketAddr)>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<S>>,
{
    let mut last_err = None;
    let mut remaining = u32::try_from(addrs.len()).context("too many addresses")?;

    for addr in addrs {
        let limit = deadline.saturating_duration_since(Instant::now()) / remaining;
        remaining -= 1;

        let result = tokio::time::timeout(limit, connect(addr))
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));

        match result {
            Ok(stream) => return Ok((stream, addr)),
            Err(error) => {
                warn!(%error, resolved = %addr, destination = %dest, "Failed to connect to a resolved address");
                last_err = Some(anyhow::Error::new(error).context("TcpStream::connect"))
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::format_err!("could not resolve to any address")))
}

pub async fn successive_try<'a, F, Fut, In, Out>(
    inputs: impl IntoIterator<Item = &'a In>,
    func: F,
) -> anyhow::Result<(Out, &'a In)>
where
    In: fmt::Display + 'a,
    F: Fn(&'a In) -> Fut + 'a,
    Fut: Future<Output = anyhow::Result<Out>>,
{
    let mut error: Option<anyhow::Error> = None;

    for input in inputs {
        match func(input).await {
            Ok(o) => return Ok((o, input)),
            Err(e) => {
                let e = e.context(format!("{input} failed"));
                match error.take() {
                    Some(prev_err) => error = Some(prev_err.context(e)),
                    None => error = Some(e),
                }
            }
        }
    }

    Err(error.context("empty input list")?)
}

pub fn url_to_socket_addr(url: &Url) -> anyhow::Result<SocketAddr> {
    use std::net::ToSocketAddrs;

    let host = url.host_str().context("bad url: host missing")?;
    let port = url.port_or_known_default().context("bad url: port missing")?;

    (host, port).to_socket_addrs()?.next().context("no address resolved")
}

pub fn wildcard_host_match(wildcard_host: &str, actual_host: &str) -> bool {
    let mut expected_it = wildcard_host.rsplit('.');
    let mut actual_it = actual_host.rsplit('.');
    loop {
        match (expected_it.next(), actual_it.next()) {
            (Some(expected), Some(actual)) if expected.eq_ignore_ascii_case(actual) => {}
            (Some("*"), Some(_)) => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // oracle: spec RFC 6724 §2, applications should try the addresses of a host until one works
    #[tokio::test(start_paused = true)]
    async fn an_address_that_never_answers_leaves_time_for_the_next() {
        let dest = TargetAddr::parse("tcp://host.example.com:22", None).expect("address");
        let silent: SocketAddr = "[2001:db8::1]:22".parse().expect("address");
        let live: SocketAddr = "192.0.2.1:22".parse().expect("address");
        let connect = |addr| async move {
            if addr == silent {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok(())
        };

        let deadline = Instant::now() + CONNECTION_TIMEOUT;
        let ((), addr) = connect_first(&dest, vec![silent, live], deadline, connect)
            .await
            .expect("connected");
        assert_eq!(addr, live);

        let started = Instant::now();
        let error = connect_first(&dest, vec![silent, silent], started + CONNECTION_TIMEOUT, connect)
            .await
            .expect_err("no answer");
        let error = error.downcast_ref::<io::Error>().expect("a socket error");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() <= CONNECTION_TIMEOUT + Duration::from_millis(10));
    }
}
