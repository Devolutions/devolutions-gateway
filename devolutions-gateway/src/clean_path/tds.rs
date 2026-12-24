//! TDS 7.x PRELOGIN exchange and the TLS handshake carried inside PRELOGIN packets.
//!
//! See `docs/CONTRACT.clean-path.md` §security-tds-prelogin and [MS-TDS].
//!
//! [MS-TDS]: https://learn.microsoft.com/openspecs/windows_protocols/ms-tds/b46a581a-39de-4745-b076-ec4dbb7d13ec

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};

const HEADER_LEN: usize = 8;
const PACKET_TYPE_TABULAR_RESULT: u8 = 0x04;
const PACKET_TYPE_PRELOGIN: u8 = 0x12;
const STATUS_EOM: u8 = 0x01;
/// Largest PRELOGIN response message accepted, all packets included.
const MAX_PRELOGIN_RESPONSE_LEN: usize = 65536;
/// Packet size used while the TLS handshake travels inside PRELOGIN packets.
///
/// 4096 is the default packet size, in force until LOGIN7 negotiates another.
const HANDSHAKE_PACKET_SIZE: usize = 4096;

const OPTION_ENCRYPTION: u8 = 0x01;
const OPTION_TERMINATOR: u8 = 0xFF;

/// The `ENCRYPTION` value of a PRELOGIN message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encryption {
    Off,
    On,
    NotSupported,
    Required,
    Other(u8),
}

impl From<u8> for Encryption {
    fn from(value: u8) -> Self {
        match value {
            0x00 => Self::Off,
            0x01 => Self::On,
            0x02 => Self::NotSupported,
            0x03 => Self::Required,
            other => Self::Other(other),
        }
    }
}

pub(crate) struct PreloginResponse {
    /// The whole message as received, packet headers included.
    pub(crate) raw: Vec<u8>,
    /// The `ENCRYPTION` option, when present.
    pub(crate) encryption: Option<Encryption>,
}

/// Sends the client's PRELOGIN message unchanged and reads the target's PRELOGIN response.
pub(crate) async fn exchange_prelogin(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    client_prelogin: &[u8],
) -> anyhow::Result<PreloginResponse> {
    stream.write_all(client_prelogin).await?;
    stream.flush().await?;

    let mut raw = Vec::new();
    let mut payload = Vec::new();

    loop {
        let mut header = [0u8; HEADER_LEN];
        stream.read_exact(&mut header).await?;

        let [packet_type, status, len_hi, len_lo, ..] = header;
        anyhow::ensure!(
            packet_type == PACKET_TYPE_TABULAR_RESULT,
            "unexpected TDS packet type {packet_type:#04x} in PRELOGIN response"
        );

        let packet_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        anyhow::ensure!(HEADER_LEN <= packet_len, "TDS packet length {packet_len} is too small");
        anyhow::ensure!(
            raw.len() + packet_len <= MAX_PRELOGIN_RESPONSE_LEN,
            "PRELOGIN response too large"
        );

        let start = payload.len();
        payload.resize(start + packet_len - HEADER_LEN, 0);
        stream.read_exact(&mut payload[start..]).await?;

        raw.extend_from_slice(&header);
        raw.extend_from_slice(&payload[start..]);

        if status & STATUS_EOM != 0 {
            break;
        }
    }

    Ok(PreloginResponse {
        raw,
        encryption: find_encryption(&payload),
    })
}

/// Reads the `ENCRYPTION` option of a PRELOGIN message body ([MS-TDS] §2.2.6.5).
fn find_encryption(prelogin: &[u8]) -> Option<Encryption> {
    let mut options = prelogin;

    loop {
        match options {
            [OPTION_TERMINATOR, ..] | [] => return None,
            [token, off_hi, off_lo, len_hi, len_lo, rest @ ..] => {
                let offset = usize::from(u16::from_be_bytes([*off_hi, *off_lo]));
                let len = u16::from_be_bytes([*len_hi, *len_lo]);

                if *token == OPTION_ENCRYPTION {
                    return if 1 <= len {
                        prelogin.get(offset).map(|value| Encryption::from(*value))
                    } else {
                        None
                    };
                }

                options = rest;
            }
            _ => return None,
        }
    }
}

/// Carries TLS records inside TDS PRELOGIN packets while `framing` is set, and unchanged afterwards.
///
/// TDS 7.x sends the TLS handshake inside PRELOGIN packets and the TLS records that follow it
/// without TDS framing ([MS-TDS] §3.2.5.3).
pub(crate) struct PreloginFraming<IO> {
    inner: IO,
    framing: bool,
    read_header: [u8; HEADER_LEN],
    read_header_filled: usize,
    read_payload_remaining: usize,
    /// The TLS records of the current flight, sent as one message on flush.
    flight: Vec<u8>,
    /// INVARIANT: `write_pos <= write_buf.len()`.
    write_buf: Vec<u8>,
    write_pos: usize,
    packet_id: u8,
}

impl<IO> PreloginFraming<IO> {
    pub(crate) fn new(inner: IO) -> Self {
        Self {
            inner,
            framing: true,
            read_header: [0; HEADER_LEN],
            read_header_filled: 0,
            read_payload_remaining: 0,
            flight: Vec::new(),
            write_buf: Vec::new(),
            write_pos: 0,
            packet_id: 1,
        }
    }

    /// Stops the PRELOGIN framing once the TLS handshake is complete.
    pub(crate) fn end_framing(&mut self) {
        debug_assert!(
            self.flight.is_empty() && self.write_pos == self.write_buf.len(),
            "handshake bytes are flushed"
        );
        self.framing = false;
    }

    /// Puts the current flight in PRELOGIN packets, of which only the last ends the message.
    fn frame_flight(&mut self) {
        let mut chunks = self.flight.chunks(HANDSHAKE_PACKET_SIZE - HEADER_LEN).peekable();
        while let Some(chunk) = chunks.next() {
            let status = if chunks.peek().is_none() { STATUS_EOM } else { 0 };
            let packet_len =
                u16::try_from(HEADER_LEN + chunk.len()).expect("INVARIANT: bounded by HANDSHAKE_PACKET_SIZE");

            self.write_buf.extend_from_slice(&[PACKET_TYPE_PRELOGIN, status]);
            self.write_buf.extend_from_slice(&packet_len.to_be_bytes());
            self.write_buf.extend_from_slice(&[0, 0]); // SPID
            self.write_buf.push(self.packet_id); // PacketID
            self.write_buf.push(0); // Window
            self.write_buf.extend_from_slice(chunk);
            self.packet_id = self.packet_id.wrapping_add(1);
        }
        self.flight.clear();
    }
}

impl<IO: AsyncWrite + Unpin> PreloginFraming<IO> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_pos += n;
        }

        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for PreloginFraming<IO> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        if !this.framing {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        loop {
            if 0 < this.read_payload_remaining {
                let limit = this.read_payload_remaining.min(buf.remaining());
                let mut limited = ReadBuf::new(buf.initialize_unfilled_to(limit));
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut limited))?;
                let n = limited.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                buf.advance(n);
                this.read_payload_remaining -= n;
                return Poll::Ready(Ok(()));
            }

            let mut header = ReadBuf::new(&mut this.read_header[this.read_header_filled..]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut header))?;
            let n = header.filled().len();

            if n == 0 {
                return if this.read_header_filled == 0 {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                };
            }

            this.read_header_filled += n;

            if this.read_header_filled == HEADER_LEN {
                this.read_header_filled = 0;

                let [packet_type, _, len_hi, len_lo, ..] = this.read_header;
                if packet_type != PACKET_TYPE_PRELOGIN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected a PRELOGIN packet during the TLS handshake",
                    )));
                }

                let packet_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
                this.read_payload_remaining = packet_len
                    .checked_sub(HEADER_LEN)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TDS packet length is too small"))?;
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PreloginFraming<IO> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        ready!(this.poll_drain(cx))?;

        if !this.framing {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        // SQL Server closes the connection when the TLS records of a flight come as several messages.
        this.flight.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.frame_flight();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.frame_flight();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "allowed in tests")]

    use super::*;

    /// A PRELOGIN body with VERSION and ENCRYPTION options, laid out by hand from [MS-TDS] §2.2.6.5.
    fn prelogin_body(encryption: u8) -> Vec<u8> {
        vec![
            0x00, 0x00, 0x0B, 0x00, 0x06, // VERSION at offset 11, 6 bytes
            0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION at offset 17, 1 byte
            0xFF, // terminator
            0x10, 0x00, 0x00, 0x00, 0x00, 0x00, // version data
            encryption,
        ]
    }

    // oracle: spec MS-TDS §2.2.6.5
    #[rstest::rstest]
    #[case::off(0x00, Encryption::Off)]
    #[case::on(0x01, Encryption::On)]
    #[case::not_supported(0x02, Encryption::NotSupported)]
    #[case::required(0x03, Encryption::Required)]
    fn encryption_option_is_found(#[case] value: u8, #[case] expected: Encryption) {
        assert_eq!(find_encryption(&prelogin_body(value)), Some(expected));
    }

    // oracle: spec MS-TDS §2.2.6.5
    #[test]
    fn missing_encryption_option_is_none() {
        let body = [0x00, 0x00, 0x06, 0x00, 0x06, 0xFF, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00];

        assert_eq!(find_encryption(&body), None);
    }

    // oracle: spec MS-TDS §2.2.3.1 and §2.2.6.5
    #[tokio::test]
    async fn prelogin_response_spanning_two_packets_is_read_whole() {
        let body = prelogin_body(0x01);
        let (first, second) = body.split_at(7);
        let mut response = vec![0x04, 0x00, 0x00, 15, 0x00, 0x00, 0x01, 0x00];
        response.extend_from_slice(first);
        response.extend_from_slice(&[0x04, 0x01, 0x00, 19, 0x00, 0x00, 0x02, 0x00]);
        response.extend_from_slice(second);
        let (mut client, mut server) = tokio::io::duplex(1024);
        server.write_all(&response).await.unwrap();

        let result = exchange_prelogin(&mut client, b"client prelogin")
            .await
            .expect("exchange");

        assert_eq!(result.raw, response);
        assert_eq!(result.encryption, Some(Encryption::On));
        let mut sent = [0u8; 15];
        server.read_exact(&mut sent).await.unwrap();
        assert_eq!(&sent, b"client prelogin");
    }

    // oracle: spec MS-TDS §2.2.3.1 and §3.2.5.3
    #[tokio::test]
    async fn handshake_bytes_are_framed_then_passed_through() {
        let (client, mut server) = tokio::io::duplex(1024);
        let mut framing = PreloginFraming::new(client);

        framing.write_all(b"hello").await.unwrap();
        framing.flush().await.unwrap();
        let mut packet = [0u8; 13];
        server.read_exact(&mut packet).await.unwrap();
        assert_eq!(
            packet,
            [
                0x12, 0x01, 0x00, 13, 0x00, 0x00, 0x01, 0x00, b'h', b'e', b'l', b'l', b'o'
            ]
        );

        server
            .write_all(&[0x12, 0x01, 0x00, 11, 0x00, 0x00, 0x01, 0x00, b'a', b'b', b'c'])
            .await
            .unwrap();
        let mut received = [0u8; 3];
        framing.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"abc");

        framing.end_framing();
        framing.write_all(b"raw").await.unwrap();
        framing.flush().await.unwrap();
        let mut raw = [0u8; 3];
        server.read_exact(&mut raw).await.unwrap();
        assert_eq!(&raw, b"raw");
    }

    // oracle: spec MS-TDS §2.2.3.1.2 (EOM is the last packet of a message), 4096-byte packets until LOGIN7
    #[tokio::test]
    async fn records_of_a_flight_travel_in_one_message() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mut framing = PreloginFraming::new(client);

        framing.write_all(&[1; 3000]).await.unwrap();
        framing.write_all(&[2; 3000]).await.unwrap();
        framing.flush().await.unwrap();
        drop(framing);
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();

        assert_eq!(sent[..8], [0x12, 0x00, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00]);
        // 6000 - 4088 + 8 = 0x0780
        assert_eq!(sent[4096..4104], [0x12, 0x01, 0x07, 0x80, 0x00, 0x00, 0x02, 0x00]);
        assert_eq!(sent.len(), 4096 + 0x0780);
        let payload = [&sent[8..4096], &sent[4104..]].concat();
        assert_eq!(payload, [[1; 3000], [2; 3000]].concat());
    }
}
