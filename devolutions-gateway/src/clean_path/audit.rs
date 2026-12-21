//! Traffic audit events for clean path sessions, one per target connection, like JMUX channels.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use uuid::Uuid;

use super::HandshakeError;
use crate::target_addr::TargetAddr;
use crate::traffic_audit::TrafficAuditHandle;

#[derive(Debug, Clone, Copy)]
pub(super) enum Outcome {
    ConnectFailure,
    Normal,
    Abnormal,
}

impl Outcome {
    pub(super) fn from_handshake_error(error: &HandshakeError) -> Self {
        match error {
            HandshakeError::Connect(_) => Self::ConnectFailure,
            _ => Self::Abnormal,
        }
    }
}

/// One target connection attempt, from its start until the relay ends.
pub(super) struct TrafficItem {
    session_id: Uuid,
    connect_at: SystemTime,
    target_host: String,
    target_port: u16,
    target_ip: Option<IpAddr>,
    connected_at: Option<Instant>,
    bytes_tx: Arc<AtomicU64>,
    bytes_rx: Arc<AtomicU64>,
}

impl TrafficItem {
    pub(super) fn start(session_id: Uuid, first_target: &TargetAddr) -> Self {
        Self {
            session_id,
            connect_at: SystemTime::now(),
            target_host: first_target.host().to_owned(),
            target_port: first_target.port(),
            target_ip: first_target.host_ip(),
            connected_at: None,
            bytes_tx: Arc::new(AtomicU64::new(0)),
            bytes_rx: Arc::new(AtomicU64::new(0)),
        }
    }

    pub(super) fn connected(&mut self, target: &TargetAddr, server_addr: SocketAddr) {
        self.target_host = target.host().to_owned();
        self.target_port = target.port();
        self.target_ip = Some(server_addr.ip());
        self.connected_at = Some(Instant::now());
    }

    /// Wraps the target session so the bytes sent to and received from the target are counted.
    pub(super) fn count<S>(&self, inner: S) -> Counted<S> {
        self.counter().count(inner)
    }

    /// Counts the bytes of other connections to the target in this item.
    pub(super) fn counter(&self) -> TrafficCounter {
        TrafficCounter {
            bytes_tx: Arc::clone(&self.bytes_tx),
            bytes_rx: Arc::clone(&self.bytes_rx),
        }
    }

    /// Records the traffic item without delaying the caller.
    pub(super) fn finish(self, handle: &TrafficAuditHandle, outcome: Outcome) {
        let disconnect_at = SystemTime::now();
        let active_duration = self.connected_at.map(|at| at.elapsed()).unwrap_or_default();

        let event = traffic_audit::TrafficEvent {
            session_id: self.session_id,
            outcome: match outcome {
                Outcome::ConnectFailure => traffic_audit::EventOutcome::ConnectFailure,
                Outcome::Normal => traffic_audit::EventOutcome::NormalTermination,
                Outcome::Abnormal => traffic_audit::EventOutcome::AbnormalTermination,
            },
            protocol: traffic_audit::TransportProtocol::Tcp,
            target_host: self.target_host,
            // An unresolved target that failed to connect has no concrete address.
            target_ip: self.target_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            target_port: self.target_port,
            connect_at_ms: epoch_ms(self.connect_at),
            disconnect_at_ms: epoch_ms(disconnect_at),
            active_duration_ms: i64::try_from(active_duration.as_millis()).unwrap_or(i64::MAX),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
        };

        let handle = handle.clone();
        tokio::spawn(async move {
            if let Err(error) = handle.push(event).await {
                warn!(
                    error = format!("{error:#}"),
                    "Failed to record a clean path traffic event"
                );
            }
        });
    }
}

fn epoch_ms(at: SystemTime) -> i64 {
    let ms = at.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
    i64::try_from(ms).unwrap_or(i64::MAX)
}

/// The byte counters of a [`TrafficItem`].
#[derive(Clone)]
pub(super) struct TrafficCounter {
    bytes_tx: Arc<AtomicU64>,
    bytes_rx: Arc<AtomicU64>,
}

impl TrafficCounter {
    pub(super) fn count<S>(&self, inner: S) -> Counted<S> {
        Counted {
            inner,
            bytes_tx: Arc::clone(&self.bytes_tx),
            bytes_rx: Arc::clone(&self.bytes_rx),
        }
    }
}

/// A stream that counts the bytes written to it (`bytes_tx`) and read from it (`bytes_rx`).
pub(super) struct Counted<S> {
    inner: S,
    bytes_tx: Arc<AtomicU64>,
    bytes_rx: Arc<AtomicU64>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let n = buf.filled().len() - before;
        this.bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        this.bytes_tx.fetch_add(n as u64, Ordering::Relaxed);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
