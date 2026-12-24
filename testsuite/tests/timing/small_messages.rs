use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

use crate::cli::dgw::clean_path::{
    Client, MsrpcTarget, PROXY_PASSWORD, SmbTarget, TIMEOUT, association_token, bind_over_pipe, provision, rpc_caller,
    smb_session, start_gateway, token,
};
use crate::cli::dgw::last_bytes::jmux;

/// More exchanges than a new connection acknowledges at once.
const EXCHANGES: usize = 100;

/// Less than an exchange takes that waits for a delayed acknowledgement (40 ms on Linux).
const EXCHANGE_LIMIT: Duration = Duration::from_millis(20);

/// Fails when the exchanges are usually slow. A few may be: the machine itself stalls now and then, while a relay
/// that holds messages back does it nearly every time.
fn assert_usually_fast(mut took: Vec<Duration>) {
    assert_eq!(took.len(), EXCHANGES);
    took.sort_unstable();
    let median = took[EXCHANGES / 2];
    let slowest = took[EXCHANGES - 1];
    println!("half of the exchanges took {median:?} or more, the slowest {slowest:?}");
    assert!(
        median < EXCHANGE_LIMIT,
        "half of the exchanges took {median:?} or more, the slowest {slowest:?}"
    );
}

/// Waits long enough for the Gateway to relay the first part of a message alone.
///
/// Not a sleep, which takes some 15 ms on Windows, however short.
async fn between_parts() {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1) {
        tokio::task::yield_now().await;
    }
}

/// A target that sends each message of 8 bytes back in two parts; returns its port.
async fn spawn_two_part_echo() -> anyhow::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        socket.set_nodelay(true)?;
        let mut message = [0; 8];
        while socket.read_exact(&mut message).await.is_ok() {
            let (head, body) = message.split_at(4);
            socket.write_all(head).await?;
            between_parts().await;
            socket.write_all(body).await?;
        }
        anyhow::Ok(())
    });
    Ok(port)
}

// SMB clients write a frame in two parts: the second must not wait until the target acknowledges the first.
// oracle: mutant leaving Nagle's algorithm on for the connection to the target
#[tokio::test]
#[ignore = "run serially by the timing-sensitive CI step"]
async fn smb_injection_does_not_hold_small_messages_back() -> anyhow::Result<()> {
    let target = SmbTarget::start().await?;
    let (config_handle, _process) = start_gateway().await?;
    let token = association_token(&format!("127.0.0.1:{}", target.port), "smb");
    provision(config_handle.http_port(), &token, None).await?;
    let session = smb_session(config_handle.http_port(), &token, PROXY_PASSWORD).await?;
    let rpc = bind_over_pipe(&session, SmbTarget::RPC_PIPE, MsrpcTarget::INTERFACE, None).await?;

    let mut took = Vec::new();
    for _ in 0..EXCHANGES {
        let start = Instant::now();
        rpc_caller(&rpc).await?;
        took.push(start.elapsed());
    }

    assert_usually_fast(took);
    Ok(())
}

// oracle: mutant leaving Nagle's algorithm on for the connection to the target
#[tokio::test]
#[ignore = "run serially by the timing-sensitive CI step"]
async fn a_jmux_channel_does_not_hold_small_messages_back() -> anyhow::Result<()> {
    use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};

    let port = spawn_two_part_echo().await?;
    let (config_handle, _process) = start_gateway().await?;
    let mux = jmux(config_handle.http_port()).await?;
    let mut channel = tokio::time::timeout(TIMEOUT, mux.open(&format!("tcp://127.0.0.1:{port}"))).await??;

    let mut took = Vec::new();
    for _ in 0..EXCHANGES {
        let start = Instant::now();
        channel.write_all(b"head").await?;
        between_parts().await;
        channel.write_all(b"body").await?;
        let mut answer = [0; 8];
        tokio::time::timeout(TIMEOUT, channel.read_exact(&mut answer)).await??;
        took.push(start.elapsed());
        assert_eq!(&answer, b"headbody");
    }

    assert_usually_fast(took);
    Ok(())
}

// oracle: mutant leaving Nagle's algorithm on for either connection
#[tokio::test]
#[ignore = "run serially by the timing-sensitive CI step"]
async fn the_relay_does_not_hold_small_messages_back() -> anyhow::Result<()> {
    let port = spawn_two_part_echo().await?;
    let (config_handle, _process) = start_gateway().await?;
    let mut client = Client::connect(config_handle.http_port()).await?;
    let request = serde_json::json!({ "version": 1, "token": token(port), "security": "none" });
    client.send_request(&request, b"").await?;
    client.read_response().await?;

    let mut took = Vec::new();
    for _ in 0..EXCHANGES {
        let start = Instant::now();
        client.write(b"head").await?;
        between_parts().await;
        client.write(b"body").await?;
        let answer = client.read_exact(8).await?;
        took.push(start.elapsed());
        assert_eq!(answer, b"headbody");
    }

    assert_usually_fast(took);
    Ok(())
}
