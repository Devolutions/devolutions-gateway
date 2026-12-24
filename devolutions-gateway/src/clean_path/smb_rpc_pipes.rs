//! RPC over the named pipes of an SMB session with credential injection.
//!
//! The target identifies the caller of a pipe by the SMB session, which is the Gateway's, unless the
//! client also authenticates RPC inside the pipe (`ncacn_np` with a security provider, which some
//! services insist on): then it is the proxy account that would reach the target. The Gateway ends
//! such an association itself and makes each call again on one of its own, over the same pipe, with
//! the target credential, as for MS-RPC over TCP.

use std::collections::VecDeque;
use std::sync::Arc;

use ironmsrpc_proxy::{AllowAll, PduFramer, reoriginate_to};
use ironmsrpc_tokio::pdu::{AuthType, HEADER_SIZE, PacketType, SEC_TRAILER_SIZE, SyntaxId, frame_len};
use ironmsrpc_tokio::{Error, PipeTransport, RpcClient, SessionKey, Transport, TransportReader, TransportWriter};
use ironsmb_proxy::{ClientPipe, PipeInterceptor, PipeOpen, PipeReader, PipeService, PipeWriter};
use ironsmb_tokio::File;

use super::msrpc::RpcAuthentication;

/// Takes over the pipes whose client authenticates RPC as the proxy account; the others are relayed.
pub(super) struct RpcPipes {
    authentication: Arc<RpcAuthentication>,
    /// The host of the service principal the Gateway authenticates to.
    target_host: String,
}

impl RpcPipes {
    pub(super) fn new(authentication: RpcAuthentication, target_host: &str) -> Self {
        Self {
            authentication: Arc::new(authentication),
            target_host: target_host.to_owned(),
        }
    }
}

impl PipeInterceptor for RpcPipes {
    fn intercept(&self, open: &PipeOpen, first: &[u8]) -> Option<PipeService> {
        if !is_authenticated_bind(first) {
            return None;
        }
        debug!(pipe = open.name, "The client authenticates RPC inside a named pipe");
        let authentication = Arc::clone(&self.authentication);
        let target_host = self.target_host.clone();
        let name = open.name.clone();
        Some(Box::new(move |client, target| {
            Box::pin(async move {
                if let Err(error) = serve(client, target, &name, &authentication, &target_host).await {
                    debug!(pipe = name, %error, "RPC association inside a named pipe ended");
                }
            })
        }))
    }
}

async fn serve(
    client: ClientPipe,
    target: File,
    name: &str,
    authentication: &RpcAuthentication,
    target_host: &str,
) -> Result<(), ironmsrpc_proxy::ProxyError> {
    // The end point a server names in its answer to the bind.
    let name = name.trim_start_matches('\\');
    let inbound = authentication
        .inbound()
        .with_secondary_address(format!("\\PIPE\\{name}"));
    let connect = |_, interfaces: Vec<SyntaxId>| async move {
        // None in an anonymous or guest session.
        let session_key = target
            .tree()
            .session()
            .application_key()
            .and_then(|key| key.try_into().ok())
            .map(SessionKey::new);
        let binder = authentication.binder(&interfaces, target_host)?;
        RpcClient::bind(PipeTransport::new(target).with_session_key(session_key), binder).await
    };
    reoriginate_to(ClientPipeTransport(client), connect, inbound, &mut AllowAll).await
}

/// Whether `first`, the first bytes a client writes to a pipe, is an RPC bind authenticated with a
/// Windows account: SPNEGO, NTLM or Kerberos.
///
/// The Netlogon secure channel is not: its key is that of a machine account, which the client and
/// the target share, so the Gateway relays it.
fn is_authenticated_bind(first: &[u8]) -> bool {
    /// The data representation of little-endian integers, the only one Windows accepts.
    const LITTLE_ENDIAN: u8 = 0x10;

    let Ok(Some(frag_length)) = frame_len(first) else {
        return false;
    };
    let Some(pdu) = first.get(..frag_length).filter(|pdu| pdu.len() >= HEADER_SIZE) else {
        return false;
    };
    let auth_length = usize::from(u16::from_le_bytes([pdu[10], pdu[11]]));
    if pdu[2] != PacketType::Bind as u8 || pdu[4] & 0xF0 != LITTLE_ENDIAN || auth_length == 0 {
        return false;
    }
    // The security trailer, which starts with `auth_type`, comes right before the token ([MS-RPCE] 2.2.2.11).
    frag_length
        .checked_sub(auth_length + SEC_TRAILER_SIZE)
        .filter(|trailer| *trailer >= HEADER_SIZE)
        .is_some_and(|trailer| {
            [AuthType::GSS_NEGOTIATE, AuthType::WINNT, AuthType::GSS_KERBEROS].contains(&AuthType(pdu[trailer]))
        })
}

/// The client's end of a pipe as an RPC transport: each PDU to the client is one message of the pipe.
struct ClientPipeTransport(ClientPipe);

struct ClientPipeReader {
    pipe: PipeReader,
    framer: PduFramer,
    pdus: VecDeque<Vec<u8>>,
}

struct ClientPipeWriter(PipeWriter);

impl Transport for ClientPipeTransport {
    type Reader = ClientPipeReader;
    type Writer = ClientPipeWriter;

    fn split(self) -> (Self::Reader, Self::Writer) {
        let reader = ClientPipeReader {
            pipe: self.0.reader,
            framer: PduFramer::new(),
            pdus: VecDeque::new(),
        };
        (reader, ClientPipeWriter(self.0.writer))
    }
}

impl TransportReader for ClientPipeReader {
    async fn receive(&mut self) -> ironmsrpc_tokio::Result<Vec<u8>> {
        loop {
            if let Some(pdu) = self.pdus.pop_front() {
                return Ok(pdu);
            }
            let written = self.pipe.receive().await.ok_or(Error::Closed)?;
            let pdus = self
                .framer
                .push(&written)
                .map_err(|error| Error::Protocol(error.to_string()))?;
            self.pdus.extend(pdus);
        }
    }
}

impl TransportWriter for ClientPipeWriter {
    async fn send(&mut self, pdu: &[u8]) -> ironmsrpc_tokio::Result<()> {
        if self.0.send(pdu.to_vec()).await {
            Ok(())
        } else {
            Err(Error::Closed)
        }
    }

    async fn close(self) -> ironmsrpc_tokio::Result<()> {
        // The client reads what is left, then sees the pipe broken, once the service has ended.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bind PDU of `auth_type`, with a body of 8 bytes and a token of 4.
    fn bind(auth_type: u8) -> Vec<u8> {
        let mut pdu = vec![5, 0, 11, 3, 0x10, 0, 0, 0, 36, 0, 4, 0, 1, 0, 0, 0];
        pdu.extend([0; 8]);
        pdu.extend([auth_type, 6, 0, 0, 0, 0, 0, 0]);
        pdu.extend([0xAA; 4]);
        pdu
    }

    #[test]
    fn only_binds_with_a_windows_account_are_taken_over() {
        for auth_type in [9, 10, 16] {
            assert!(is_authenticated_bind(&bind(auth_type)), "auth_type {auth_type}");
        }
        // The Netlogon secure channel, and TLS.
        for auth_type in [0x44, 14] {
            assert!(!is_authenticated_bind(&bind(auth_type)), "auth_type {auth_type}");
        }
        let mut unauthenticated = bind(10);
        unauthenticated[10] = 0;
        assert!(!is_authenticated_bind(&unauthenticated));
        let mut request = bind(10);
        request[2] = 0;
        assert!(!is_authenticated_bind(&request));
    }

    #[test]
    fn bytes_that_are_no_whole_bind_are_relayed() {
        let whole = bind(10);
        for length in 0..whole.len() {
            assert!(!is_authenticated_bind(&whole[..length]), "{length} bytes");
        }
        // A token that would start before the body.
        for auth_length in [13, 28, 29, u16::MAX] {
            let mut pdu = bind(10);
            pdu[10..12].copy_from_slice(&auth_length.to_le_bytes());
            assert!(!is_authenticated_bind(&pdu), "auth_length {auth_length}");
        }
        assert!(!is_authenticated_bind(b"SELECT 1; not RPC at all"));
    }
}
