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
    ///
    /// For [`Protocol::Tds`] the records follow the packets themselves rather than the reads.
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
        let is_tds = matches!(
            self.session_info.application_protocol,
            ApplicationProtocol::Known(Protocol::Tds)
        );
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
            if one_record_per_client_message && is_tds {
                copy_bidirectional_one_write_per_tds_packet(&mut transport_a, &mut transport_b).await
            } else if one_record_per_client_message {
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
        // A peer that stopped reading never lets its transport flush: it must not keep the session listed.
        let shutdown = async { tokio::join!(transport_a.shutdown(), transport_b.shutdown()) };
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, shutdown).await.is_err() {
            debug!("A peer did not let its transport close in time");
        }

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

/// How long the transports get to close cleanly.
const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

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

/// Copies both ways, writing each TDS packet from `a` to `b` whole and flushing it before the next, however `a`
/// splits or joins them. With MARS, the unit is the SMP frame that holds the packet.
///
/// A packet longer than a TLS record cannot reach the target in one record: it goes in several, with a warning.
async fn copy_bidirectional_one_write_per_tds_packet<A, B>(a: &mut A, b: &mut B) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut a_read, mut a_write) = tokio::io::split(a);
    let (mut b_read, mut b_write) = tokio::io::split(b);

    let a_to_b = async {
        copy_tds_packets(&mut a_read, &mut b_write).await?;
        b_write.shutdown().await
    };

    let b_to_a = async {
        tokio::io::copy(&mut b_read, &mut a_write).await?;
        a_write.shutdown().await
    };

    tokio::try_join!(a_to_b, b_to_a).map(|_| ())
}

async fn copy_tds_packets(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    /// The header of a TDS packet (MS-TDS §2.2.3.1), and the part of an SMP header (MC-SMP §2.2.1) up to its length.
    const HEADER_LEN: usize = 8;

    let mut buf = vec![0u8; TLS_MAX_RECORD_PLAINTEXT];
    let mut warned = false;
    loop {
        let read = read_up_to(reader, &mut buf[..HEADER_LEN]).await?;
        if read < HEADER_LEN {
            // The client ended: the target decides what to do with a partial packet.
            writer.write_all(&buf[..read]).await?;
            return writer.flush().await;
        }

        let packet_len = tds_packet_len(buf[..HEADER_LEN].try_into().expect("HEADER_LEN bytes"))?;
        if packet_len > TLS_MAX_RECORD_PLAINTEXT && !warned {
            warned = true;
            warn!(
                packet_len,
                max = TLS_MAX_RECORD_PLAINTEXT,
                "The client sent a TDS packet too long for one TLS record; SQL Server ends such a session: \
                 the client must ask for a smaller packet size"
            );
        }

        let mut filled = HEADER_LEN;
        let mut remaining = packet_len - HEADER_LEN;
        loop {
            let wanted = remaining.min(buf.len() - filled);
            let read = read_up_to(reader, &mut buf[filled..filled + wanted]).await?;
            writer.write_all(&buf[..filled + read]).await?;
            writer.flush().await?;
            if read < wanted {
                return Ok(());
            }
            remaining -= read;
            if remaining == 0 {
                break;
            }
            filled = 0;
        }
    }
}

/// The length of the TDS packet, or of the SMP frame, that starts with `header`, header included.
fn tds_packet_len(header: [u8; 8]) -> io::Result<usize> {
    /// The first byte of an SMP frame, which is no TDS packet type.
    const SMP_ID: u8 = 0x53;
    const SMP_HEADER_LEN: usize = 16;

    let [first, _, len_hi, len_lo, smp_len @ ..] = header;
    let (len, min) = if first == SMP_ID {
        let len = u32::from_le_bytes(smp_len);
        (usize::try_from(len).unwrap_or(usize::MAX), SMP_HEADER_LEN)
    } else {
        (usize::from(u16::from_be_bytes([len_hi, len_lo])), header.len())
    };

    if len < min {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the client sent something else than a TDS packet",
        ));
    }
    Ok(len)
}

/// Fills `buf`, or as much of it as `reader` has before its end, and returns the length read.
async fn read_up_to(reader: &mut (impl AsyncRead + Unpin), buf: &mut [u8]) -> io::Result<usize> {
    use tokio::io::AsyncReadExt as _;

    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]).await? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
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

#[cfg(test)]
mod tests {
    use core::pin::Pin;
    use core::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::ReadBuf;
    use uuid::Uuid;

    use super::*;
    use crate::session::{ConnectionModeDetails, SessionManagerTask};
    use crate::token::{RecordingPolicy, SessionTtl};

    const MOCK_CONFIG: &str = r#"{
        "ProvisionerPublicKeyData": {
            "Value": "mMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4vuqLOkl1pWobt6su1XO9VskgCAwevEGs6kkNjJQBwkGnPKYLmNF1E/af1yCocfVn/OnPf9e4x+lXVyZ6LMDJxFxu+axdgOq3Ld392J1iAEbfvwlyRFnEXFOJNyylqg3bY6LvnWHL/XZczVdMD9xYfq2sO9bg3xjRW4s7r9EEYOFjqVT3VFznH9iWJVtcSEKukmS/3uKoO6lGhacvu0HgjXXdgq0R8zvR4XRJ9Fcnf0f9Ypoc+i6L80NVjrRCeVOH+Ld/2fA9bocpfLarcVqG3RjS+qgOtpyCc0jWVFF4zaGQ7LUDFkEIYILkICeMMn2ll29hmZNzsJzZJ9s6NocgQIDAQAB"
        },
        "Listeners": [{ "InternalUrl": "http://127.0.0.1:0", "ExternalUrl": "http://127.0.0.1:0" }]
    }"#;

    /// A peer that keeps its connection open and stopped reading, so nothing can be flushed to it.
    struct StalledPeer;

    impl AsyncRead for StalledPeer {
        fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for StalledPeer {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_killed_session_ends_when_a_peer_does_not_read() {
        let (recordings, _recordings_rx) = crate::recording::recording_message_channel();
        let manager = SessionManagerTask::init(recordings);
        let sessions = manager.handle();
        let (_shutdown, shutdown_signal) = devolutions_gateway_task::ShutdownHandle::new();
        tokio::spawn(devolutions_gateway_task::Task::run(manager, shutdown_signal));
        let (subscriber_tx, _subscriber_rx) = crate::subscriber::subscriber_channel();
        let id = Uuid::new_v4();
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let conf = crate::config::ConfHandle::mock(MOCK_CONFIG)
            .expect("configuration")
            .get_conf();

        let relay = tokio::spawn(
            Proxy::builder()
                .conf(conf)
                .session_info(
                    SessionInfo::builder()
                        .id(id)
                        .application_protocol(ApplicationProtocol::unknown())
                        .details(ConnectionModeDetails::Rdv)
                        .time_to_live(SessionTtl::Unlimited)
                        .recording_policy(RecordingPolicy::None)
                        .build(),
                )
                .transport_a(StalledPeer)
                .address_a(address)
                .transport_b(tokio::io::empty())
                .address_b(address)
                .sessions(sessions.clone())
                .subscriber_tx(subscriber_tx)
                .disconnect_interest(None)
                .build()
                .forward(),
        );
        while sessions.get_session_info(id).await.expect("running").is_none() {
            tokio::task::yield_now().await;
        }
        let _ = sessions.kill_session(id).await.expect("running");

        tokio::time::timeout(Duration::from_secs(60), relay)
            .await
            .expect("the relay ends")
            .expect("no panic")
            .expect("a kill is not an error");
        assert!(sessions.get_session_info(id).await.expect("running").is_none());
    }
}
