#![allow(unused_crate_dependencies)]
#![allow(clippy::unwrap_used)]

//! The side of the tunnel that asks for channels, against a peer that speaks JMUX by hand.

use std::time::Duration;

use jmux_proto::{Bytes, BytesMut, DistantChannelId, Header, LocalChannelId, Message, ReasonCode};
use jmux_proxy::{ApiRequestSender, DestinationUrl, JmuxApiRequest, JmuxApiResponse, JmuxConfig, JmuxProxy};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const PACKET_SIZE: u16 = 4096;
const WINDOW_SIZE: u32 = 1024 * 1024;

struct Tunnel {
    api: ApiRequestSender,
    peer: DuplexStream,
}

impl Tunnel {
    fn new() -> Self {
        let (proxy_stream, peer) = tokio::io::duplex(1024 * 1024);
        let (reader, writer) = tokio::io::split(proxy_stream);
        let (api, api_request_rx) = mpsc::channel(4);
        let proxy = JmuxProxy::new(Box::new(reader), Box::new(writer))
            .with_config(JmuxConfig::client())
            .with_requester_api(api_request_rx);
        tokio::spawn(proxy.run());
        Self { api, peer }
    }

    async fn send(&mut self, message: Message) {
        let mut bytes = BytesMut::new();
        message.encode(&mut bytes).unwrap();
        self.peer.write_all(&bytes).await.expect("the tunnel is open");
    }

    async fn receive(&mut self) -> Message {
        timeout(TEST_TIMEOUT, async {
            let mut packet = vec![0; Header::SIZE];
            self.peer.read_exact(&mut packet).await.expect("the tunnel is open");
            packet.resize(usize::from(u16::from_be_bytes([packet[1], packet[2]])), 0);
            self.peer.read_exact(&mut packet[Header::SIZE..]).await.unwrap();
            Message::decode(Bytes::from(packet)).unwrap()
        })
        .await
        .expect("a message in time")
    }

    /// Asks for a channel, and returns the ID the peer is asked to use with the answer to come.
    async fn request(&mut self) -> (DistantChannelId, oneshot::Receiver<JmuxApiResponse>) {
        let (api_response_tx, response) = oneshot::channel();
        self.api
            .send(JmuxApiRequest::OpenChannel {
                destination_url: DestinationUrl::new("tcp", "target.example", 80),
                api_response_tx,
            })
            .await
            .expect("the proxy runs");
        let Message::Open(open) = self.receive().await else {
            panic!("expected OPEN");
        };
        (DistantChannelId::from(open.sender_channel_id), response)
    }

    async fn open(&mut self, peer_id: u32) -> (DistantChannelId, LocalChannelId) {
        let (id, response) = self.request().await;
        self.send(open_success(id, peer_id, PACKET_SIZE)).await;
        let Ok(JmuxApiResponse::Success { id: local_id }) = response.await else {
            panic!("expected a channel");
        };
        (id, local_id)
    }

    /// Hands a client over to a channel, and returns the other end of its connection.
    async fn start(&self, id: LocalChannelId, leftover: Option<Bytes>) -> TcpStream {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        self.api
            .send(JmuxApiRequest::Start { id, stream, leftover })
            .await
            .expect("the proxy runs");
        client
    }
}

fn open_success(id: DistantChannelId, peer_id: u32, maximum_packet_size: u16) -> Message {
    Message::open_success(id, LocalChannelId::from(peer_id), WINDOW_SIZE, maximum_packet_size)
}

// oracle: mutant that fails the scheduler when the channel to start is gone
#[tokio::test]
async fn a_channel_closed_before_it_starts_leaves_the_others_usable() {
    let mut tunnel = Tunnel::new();
    let (_, other_id) = tunnel.open(1).await;
    let mut other = tunnel.start(other_id, None).await;

    let (id, local_id) = tunnel.open(2).await;
    tunnel.send(Message::close(id)).await;
    let Message::Close(_) = tunnel.receive().await else {
        panic!("expected CLOSE");
    };
    let mut client = tunnel.start(local_id, None).await;

    let read = timeout(TEST_TIMEOUT, client.read(&mut [0; 1])).await;
    assert!(!matches!(read, Err(_) | Ok(Ok(1..))), "the client is let go");
    other.write_all(b"ping").await.unwrap();
    let Message::Data(data) = tunnel.receive().await else {
        panic!("expected DATA");
    };
    assert_eq!((data.recipient_channel_id, &data.transfer_data[..]), (1, &b"ping"[..]));
}

// oracle: mutant that sends the leftover bytes as one message
#[tokio::test]
async fn the_leftover_bytes_respect_the_packet_size() {
    for size in [10_000, 100_000] {
        let mut tunnel = Tunnel::new();
        let leftover: Vec<u8> = (0..size).map(|index| u8::try_from(index % 251).unwrap()).collect();
        let (_, local_id) = tunnel.open(1).await;
        let mut client = tunnel.start(local_id, Some(Bytes::from(leftover.clone()))).await;
        client.write_all(b"the end").await.unwrap();

        let mut received = Vec::new();
        while !received.ends_with(b"the end") {
            let Message::Data(data) = tunnel.receive().await else {
                panic!("expected DATA");
            };
            assert!(
                Header::SIZE + data.size() <= usize::from(PACKET_SIZE),
                "packet too large"
            );
            received.extend_from_slice(&data.transfer_data);
        }
        assert!(received.starts_with(&leftover) && received.len() == size + 7);
    }
}

// oracle: mutant that accepts any packet size from the peer
#[tokio::test]
async fn a_channel_without_room_for_data_is_refused() {
    let mut tunnel = Tunnel::new();
    let (id, response) = tunnel.request().await;
    tunnel.send(open_success(id, 1, 4)).await;

    let response = timeout(TEST_TIMEOUT, response).await.expect("an answer").unwrap();
    assert!(matches!(response, JmuxApiResponse::Failure { .. }), "{response:?}");
    let Message::Close(close) = tunnel.receive().await else {
        panic!("expected CLOSE");
    };
    assert_eq!(close.recipient_channel_id, 1);
}

// oracle: mutant that forgets the channel without telling the peer
#[tokio::test]
async fn a_channel_nobody_waits_for_is_closed() {
    let mut tunnel = Tunnel::new();
    let (id, response) = tunnel.request().await;
    drop(response);
    tunnel.send(open_success(id, 1, PACKET_SIZE)).await;

    let Message::Close(close) = tunnel.receive().await else {
        panic!("expected CLOSE");
    };
    assert_eq!(close.recipient_channel_id, 1);

    // The ID is given to another channel once the peer closed this one.
    let (other_id, _response) = tunnel.request().await;
    assert_ne!(other_id, id);
    tunnel.send(Message::close(id)).await;
    tunnel
        .send(Message::open_failure(other_id, ReasonCode::GENERAL_FAILURE, ""))
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(tunnel.request().await.0, id);
}

// oracle: mutant that keeps the ID of a refused channel
#[tokio::test]
async fn the_id_of_a_refused_channel_is_used_again() {
    let mut tunnel = Tunnel::new();
    let (id, response) = tunnel.request().await;
    tunnel
        .send(Message::open_failure(id, ReasonCode::CONNECTION_REFUSED, "refused"))
        .await;
    assert!(matches!(response.await, Ok(JmuxApiResponse::Failure { .. })));

    assert_eq!(tunnel.request().await.0, id);
}
