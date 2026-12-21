use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;

use futures::future::Either;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::Notify;
use typed_builder::TypedBuilder;

use crate::config::Conf;
use crate::interceptor::pcap::PcapInspector;
use crate::interceptor::{Dissector, DummyDissector, Interceptor, WaykDissector};
use crate::session::{DisconnectInterest, SessionInfo, SessionMessageSender};
use crate::subscriber::SubscriberSender;
use crate::token::{ApplicationProtocol, Protocol};

#[derive(TypedBuilder)]
pub struct Proxy<A, B> {
    conf: Arc<Conf>,
    session_info: SessionInfo,
    transport_a: A,
    address_a: SocketAddr,
    transport_b: B,
    address_b: SocketAddr,
    sessions: SessionMessageSender,
    subscriber_tx: SubscriberSender,
    disconnect_interest: Option<DisconnectInterest>,
    /// Writes each read from transport A to transport B whole and flushes it before the next read.
    ///
    /// Set it when transport A yields one client message per read (a WebSocket) and transport B is a TLS
    /// stream the Gateway runs: each message up to the TLS record size then leaves in a record of its own.
    /// Some servers require that, such as SQL Server, which reads one TDS packet per TLS record and ends the
    /// session on a record that holds part of a packet or two packets.
    #[builder(default)]
    one_record_per_client_message: bool,
}

impl<A, B> Proxy<A, B>
where
    A: AsyncWrite + AsyncRead + Unpin + Send,
    B: AsyncWrite + AsyncRead + Unpin + Send,
{
    pub async fn select_dissector_and_forward(self) -> anyhow::Result<()> {
        match self.session_info.application_protocol {
            ApplicationProtocol::Known(Protocol::Wayk) => {
                trace!("WaykDissector will be used to interpret application protocol");
                self.forward_using_dissector(WaykDissector).await
            }
            _ => {
                trace!(
                    "No dissector available for this protocol. Data received will not be split to get application message"
                );
                self.forward_using_dissector(DummyDissector).await
            }
        }
    }

    pub async fn forward_using_dissector<D>(self, dissector: D) -> anyhow::Result<()>
    where
        D: Dissector + Send + 'static,
    {
        if let Some(capture_path) = self.conf.debug.capture_path.as_deref() {
            let format = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]-[hour]-[minute]-[second]")
                .expect("valid hardcoded format");
            let date = time::OffsetDateTime::now_utc().format(&format)?;
            let pcap_filename = format!("{date}_from_{}_to_{}.pcap", self.address_a, self.address_b);
            let pcap_path = capture_path.join(pcap_filename);

            let (client_inspector, server_inspector) =
                PcapInspector::init(self.address_a, self.address_b, pcap_path, dissector)?;

            let mut a = Interceptor::new(self.transport_a);
            a.inspectors.push(Box::new(client_inspector));

            let mut b = Interceptor::new(self.transport_b);
            b.inspectors.push(Box::new(server_inspector));

            Proxy {
                transport_a: a,
                transport_b: b,
                conf: self.conf,
                session_info: self.session_info,
                address_a: self.address_a,
                address_b: self.address_b,
                sessions: self.sessions,
                subscriber_tx: self.subscriber_tx,
                disconnect_interest: self.disconnect_interest,
                one_record_per_client_message: self.one_record_per_client_message,
            }
            .forward()
            .await
        } else {
            self.forward().await
        }
    }

    pub async fn forward(self) -> anyhow::Result<()> {
        let mut transport_a = self.transport_a;
        let mut transport_b = self.transport_b;

        let session_id = self.session_info.id;
        let notify_kill = Arc::new(Notify::new());

        crate::session::add_session_in_progress(
            &self.sessions,
            &self.subscriber_tx,
            self.session_info,
            Arc::clone(&notify_kill),
            self.disconnect_interest,
        )
        .await?;

        let kill_notified = notify_kill.notified();

        let one_record_per_client_message = self.one_record_per_client_message;
        let forward_fut = async {
            if one_record_per_client_message {
                copy_bidirectional_one_write_per_read(&mut transport_a, &mut transport_b).await
            } else {
                tokio::io::copy_bidirectional(&mut transport_a, &mut transport_b)
                    .await
                    .map(|_| ())
            }
        };
        let res = match futures::future::select(pin!(forward_fut), pin!(kill_notified)).await {
            Either::Left((res, _)) => res,
            Either::Right(_) => Ok(()),
        };

        // Ensure we close the transports cleanly at the end (ignore errors at this point)
        let _ = tokio::join!(transport_a.shutdown(), transport_b.shutdown());

        crate::session::remove_session_in_progress(&self.sessions, &self.subscriber_tx, session_id).await?;

        match res {
            Ok(()) => {
                info!("Forwarding ended");
                Ok(())
            }
            Err(error) => {
                let really_an_error = is_really_an_error(&error);

                let error = anyhow::Error::new(error);

                if really_an_error {
                    Err(error.context("forward"))
                } else {
                    info!(reason = format!("{error:#}"), "Forwarding ended abruptly");
                    Ok(())
                }
            }
        }
    }
}

/// The largest plaintext a TLS record carries (RFC 8446 §5.1, RFC 5246 §6.2.1).
const TLS_MAX_RECORD_PLAINTEXT: usize = 16 * 1024;

/// Copies both ways like [`tokio::io::copy_bidirectional`], except that each read from `a`, of at most one
/// TLS record of plaintext, is written to `b` whole and flushed before the next read.
///
/// A TLS stream with an empty send buffer takes such a write whole and seals it into one record, and the flush
/// empties the buffer again; `copy_bidirectional` instead splits reads larger than its buffer, joins reads
/// while a write is pending, and flushes only when the reader has nothing more.
async fn copy_bidirectional_one_write_per_read<A, B>(a: &mut A, b: &mut B) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt as _;

    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);

    let a_to_b = async {
        let mut buf = vec![0u8; TLS_MAX_RECORD_PLAINTEXT];
        loop {
            let n = a_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            b_write.write_all(&buf[..n]).await?;
            b_write.flush().await?;
        }
        b_write.shutdown().await
    };

    let b_to_a = async {
        tokio::io::copy(&mut b_read, &mut a_write).await?;
        a_write.shutdown().await
    };

    tokio::try_join!(a_to_b, b_to_a).map(|_| ())
}

/// Walks source chain and check for status codes like ECONNRESET or ECONNABORTED that we don’t consider to be actual errors
fn is_really_an_error(original_error: &io::Error) -> bool {
    use std::error::Error as _;

    let mut dyn_error: Option<&dyn std::error::Error> = Some(original_error);

    while let Some(source_error) = dyn_error.take() {
        if let Some(io_error) = source_error.downcast_ref::<io::Error>() {
            match io_error.kind() {
                io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionAborted => {
                    return false;
                }
                io::ErrorKind::Other => {
                    dyn_error = io_error.source();
                }
                _ => {
                    return true;
                }
            }
        } else if let Some(tungstenite_error) = source_error.downcast_ref::<tungstenite::Error>() {
            match tungstenite_error {
                tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => return false,
                tungstenite::Error::Protocol(tungstenite::error::ProtocolError::ResetWithoutClosingHandshake) => {
                    return false;
                }
                tungstenite::Error::Io(io_error) => dyn_error = Some(io_error),
                _ => return true,
            }
        } else {
            dyn_error = source_error.source();
        }
    }

    true
}
