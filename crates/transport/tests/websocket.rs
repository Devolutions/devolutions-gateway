#![allow(clippy::unwrap_used, reason = "test code can panic on errors")]

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use anyhow::Context as _;
use futures_sink::Sink;
use futures_util::{FutureExt, SinkExt as _};
use proptest::prelude::*;
use test_utils::{
    find_unused_ports, large_payload, payload, read_assert_payload, write_payload, ws_accept, ws_connect,
};
use tokio::io::AsyncWriteExt;

async fn round_trip_client(payload: &[u8], port: u16) -> anyhow::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(ws_connect(port).await.context("connect")?);
    let write_fut = write_payload(&mut writer, payload).map(|res| res.context("write payload"));
    let read_fut = read_assert_payload(&mut reader, payload).map(|res| res.context("assert payload"));
    tokio::try_join!(write_fut, read_fut)?;
    writer.shutdown().await.context("shutdown operation")?;
    Ok(())
}

async fn round_trip_server(payload: &[u8], port: u16) -> anyhow::Result<()> {
    let (mut reader, mut writer) = tokio::io::split(ws_accept(port).await.context("accept")?);
    let write_fut = write_payload(&mut writer, payload).map(|res| res.context("write payload"));
    let read_fut = read_assert_payload(&mut reader, payload).map(|res| res.context("assert payload"));
    tokio::try_join!(write_fut, read_fut)?;
    writer.shutdown().await.context("shutdown operation")?;
    Ok(())
}

#[test]
fn round_trip() {
    let port = find_unused_ports(1)[0];

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    proptest!(ProptestConfig::with_cases(8), |(
        payload in payload().no_shrink(),
    )| {
        rt.block_on(async {
            let server_fut = round_trip_server(&payload.0, port).map(|res| res.context("server"));
            let client_fut = round_trip_client(&payload.0, port).map(|res| res.context("client"));
            tokio::try_join!(server_fut, client_fut).unwrap();
        });
    })
}

#[test]
#[cfg_attr(debug_assertions, ignore)]
fn round_trip_large_payload() {
    let port = find_unused_ports(1)[0];

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    proptest!(ProptestConfig::with_cases(3), |(
        payload in large_payload().no_shrink(),
    )| {
        rt.block_on(async {
            let server_fut = round_trip_server(&payload.0, port).map(|res| res.context("server"));
            let client_fut = round_trip_client(&payload.0, port).map(|res| res.context("client"));
            tokio::try_join!(server_fut, client_fut).unwrap();
        });
    })
}

/// A sink that is full until it is drained, and that, like tokio-tungstenite, remembers only the last
/// waker it was polled with.
#[derive(Clone, Default)]
struct FullSink(Arc<Mutex<FullSinkState>>);

#[derive(Default)]
struct FullSinkState {
    drained: bool,
    waker: Option<Waker>,
}

impl Sink<u8> for FullSink {
    type Error = std::io::Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let mut state = self.0.lock().unwrap();
        if state.drained {
            return Poll::Ready(Ok(()));
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn start_send(self: Pin<&mut Self>, _: u8) -> Result<(), Self::Error> {
        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

// The keep-alive task and the relay write to the same WebSocket.
// oracle: mutant passing the caller's waker to the shared sink
#[tokio::test]
async fn every_handle_that_waits_to_write_is_woken() {
    let sink = FullSink::default();
    let shared = transport::Shared::new(sink.clone());
    let writers =
        [shared.shared(), shared.shared(), shared].map(|mut handle| tokio::spawn(async move { handle.send(1).await }));
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }

    let waker = {
        let mut state = sink.0.lock().unwrap();
        state.drained = true;
        state.waker.take().unwrap()
    };
    waker.wake();

    for writer in writers {
        tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .expect("every writer is woken")
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn an_empty_message_is_not_the_end_of_the_stream() {
    use tokio::io::AsyncReadExt as _;

    let messages = ["", "one", "", "", "two"].map(|message| {
        Ok::<_, std::io::Error>(transport::WsReadMsg::Payload(bytes::Bytes::from_static(
            message.as_bytes(),
        )))
    });
    let mut stream = transport::WsStream::new(futures_util::stream::iter(messages));

    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();

    assert_eq!(received, b"onetwo");
}
