//! `/jet/jrec/push` tests: how a producer closes its push decides whether the recording waits for a reconnection,
//! and what Gateway sends a producer that offers the second push protocol.

use std::time::{Duration, Instant};

use base64::Engine as _;
use futures_util::{SinkExt as _, StreamExt as _};
use testsuite::cli::start_dgw;
use testsuite::dgw_config::DgwConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use uuid::Uuid;

/// The close code a producer sends when its recording is over (`RECORDING_ENDED_CLOSE_CODE` in Gateway).
const RECORDING_ENDED_CLOSE_CODE: u16 = 4011;

/// The WebSocket subprotocol a producer offers to get push events (`PUSH_PROTOCOL_V2` in Gateway).
const PUSH_PROTOCOL_V2: &str = "jrec-push.v2";

/// Far longer than any test runs, so only an ended recording can leave the active list.
const REUSE_WINDOW_SECONDS: u32 = 3600;

/// An unsigned token; the Gateway under test runs with token validation disabled.
fn unsigned_token(header: serde_json::Value, claims: serde_json::Value) -> String {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = engine.encode(serde_json::to_vec(&header).expect("serialize header"));
    let payload = engine.encode(serde_json::to_vec(&claims).expect("serialize claims"));
    let signature = engine.encode(b"signature");
    format!("{header}.{payload}.{signature}")
}

fn push_token(session_id: Uuid) -> String {
    unsigned_token(
        serde_json::json!({"alg": "RS256", "cty": "JREC"}),
        serde_json::json!({
            "jet_aid": session_id,
            "jet_rop": "push",
            "jet_reuse": REUSE_WINDOW_SECONDS,
            "jti": Uuid::new_v4(),
            "nbf": 1_733_669_999i64,
            "exp": 3_331_553_599i64,
        }),
    )
}

fn recordings_read_token() -> String {
    unsigned_token(
        serde_json::json!({"typ": "JWT", "alg": "RS256"}),
        serde_json::json!({
            "type": "scope",
            "scope": "gateway.recordings.read",
            "jti": Uuid::new_v4(),
            "iat": 1_733_669_999i64,
            "nbf": 1_733_669_999i64,
            "exp": 3_331_553_599i64,
        }),
    )
}

async fn active_recordings(http_port: u16) -> Vec<Uuid> {
    testsuite::loopback::http_client()
        .get(format!("http://127.0.0.1:{http_port}/jet/jrec/list?active=true"))
        .bearer_auth(recordings_read_token())
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .expect("list active recordings")
        .error_for_status()
        .expect("list active recordings succeeded")
        .json()
        .await
        .expect("parse active recordings")
}

/// Pushes a few bytes for `session_id`, closes the push with `code`, and waits for Gateway to answer the close.
async fn push_and_close(http_port: u16, session_id: Uuid, code: CloseCode) {
    let url = format!(
        "ws://127.0.0.1:{http_port}/jet/jrec/push/{session_id}?fileType=webm&token={}",
        push_token(session_id)
    );
    let (mut socket, response) = tokio_tungstenite::connect_async(url).await.expect("open push");
    assert!(
        response.headers().get("Sec-WebSocket-Protocol").is_none(),
        "Gateway selected a subprotocol the producer did not offer"
    );
    socket
        .send(Message::Binary(vec![0x1A, 0x45, 0xDF, 0xA3].into()))
        .await
        .expect("push bytes");

    let started = Instant::now();
    while !active_recordings(http_port).await.contains(&session_id) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the push never became an active recording"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: "".into(),
        })))
        .await
        .expect("close push");
    while let Some(message) = tokio::time::timeout(Duration::from_secs(10), socket.next())
        .await
        .expect("Gateway answered the close")
    {
        match message {
            Ok(Message::Text(_) | Message::Binary(_)) => {
                panic!("Gateway sent {message:?} to a producer that did not offer push events")
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
}

type PushSocket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Opens a push that offers the second push protocol, and returns it with the subprotocol Gateway selected.
async fn open_push_with_events(http_port: u16, session_id: Uuid, file_type: &str) -> (PushSocket, Option<HeaderValue>) {
    let mut request = format!(
        "ws://127.0.0.1:{http_port}/jet/jrec/push/{session_id}?fileType={file_type}&token={}",
        push_token(session_id)
    )
    .into_client_request()
    .expect("push request");
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", HeaderValue::from_static(PUSH_PROTOCOL_V2));

    let (socket, response) = tokio_tungstenite::connect_async(request).await.expect("open push");

    (socket, response.headers().get("Sec-WebSocket-Protocol").cloned())
}

/// Reads the next push event, which must give `count` live viewers.
async fn expect_viewers(push: &mut PushSocket, count: u64) {
    let event = tokio::time::timeout(Duration::from_secs(10), push.next())
        .await
        .expect("Gateway sent an event")
        .expect("push stays open")
        .expect("read event");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&event.into_data()).expect("one JSON object per message"),
        serde_json::json!({"kind": "viewers", "count": count})
    );
}

// oracle: intent devolutions-gateway/src/recording.intent.md §Ending a recording
#[tokio::test]
async fn a_push_closed_as_ended_leaves_the_active_recordings_without_waiting_for_a_reconnection() {
    let recordings = tempfile::tempdir().expect("create recording dir");
    let config = DgwConfig::builder()
        .disable_token_validation(true)
        .recording_path(recordings.path().to_path_buf())
        .build()
        .init()
        .expect("init gateway config");
    let _gateway = start_dgw(&config).await.expect("start gateway");
    let session_id = Uuid::new_v4();

    push_and_close(
        config.http_port(),
        session_id,
        CloseCode::from(RECORDING_ENDED_CLOSE_CODE),
    )
    .await;

    let started = Instant::now();
    while active_recordings(config.http_port()).await.contains(&session_id) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the ended recording is still waiting for a reconnection"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// oracle: intent devolutions-gateway/src/recording.intent.md §Ending a recording
#[tokio::test]
async fn a_push_closed_as_ended_leaves_the_active_recordings_while_another_waits_for_a_reconnection() {
    let recordings = tempfile::tempdir().expect("create recording dir");
    let config = DgwConfig::builder()
        .disable_token_validation(true)
        .recording_path(recordings.path().to_path_buf())
        .build()
        .init()
        .expect("init gateway config");
    let _gateway = start_dgw(&config).await.expect("start gateway");
    let waiting = Uuid::new_v4();
    let ended = Uuid::new_v4();

    // The waiting recording holds Gateway's removal timer at its one-hour deadline.
    push_and_close(config.http_port(), waiting, CloseCode::Normal).await;
    push_and_close(config.http_port(), ended, CloseCode::from(RECORDING_ENDED_CLOSE_CODE)).await;

    let started = Instant::now();
    while active_recordings(config.http_port()).await.contains(&ended) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the ended recording waits for the other recording's reconnection"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

// oracle: intent devolutions-gateway/src/recording.intent.md §Ending a recording
#[tokio::test]
async fn a_push_closed_normally_keeps_the_recording_open_for_a_reconnection() {
    let recordings = tempfile::tempdir().expect("create recording dir");
    let config = DgwConfig::builder()
        .disable_token_validation(true)
        .recording_path(recordings.path().to_path_buf())
        .build()
        .init()
        .expect("init gateway config");
    let _gateway = start_dgw(&config).await.expect("start gateway");
    let session_id = Uuid::new_v4();

    // A producer that resizes its session closes the push like this and reconnects with the next clip.
    push_and_close(config.http_port(), session_id, CloseCode::Normal).await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    assert!(active_recordings(config.http_port()).await.contains(&session_id));
}

// oracle: intent devolutions-gateway/src/recording.intent.md §push-events
#[tokio::test]
async fn a_producer_that_offers_the_second_push_protocol_gets_it_and_its_viewer_count() {
    let recordings = tempfile::tempdir().expect("create recording dir");
    let config = DgwConfig::builder()
        .disable_token_validation(true)
        .recording_path(recordings.path().to_path_buf())
        .build()
        .init()
        .expect("init gateway config");
    let _gateway = start_dgw(&config).await.expect("start gateway");
    let session_id = Uuid::new_v4();

    let (mut push, selected) = open_push_with_events(config.http_port(), session_id, "webm").await;

    assert_eq!(
        selected.as_ref().map(HeaderValue::as_bytes),
        Some(PUSH_PROTOCOL_V2.as_bytes())
    );
    expect_viewers(&mut push, 0).await;
}

// oracle: mutant that checks the recording storage with one file for every check
#[tokio::test]
async fn recordings_that_start_together_are_all_accepted() -> anyhow::Result<()> {
    const ROUNDS: usize = 5;
    const RECORDINGS: usize = 40;

    let recordings = tempfile::tempdir()?;
    let config_handle = DgwConfig::builder()
        .disable_token_validation(true)
        .recording_path(recordings.path().to_owned())
        .build()
        .init()?;
    let _process = start_dgw(&config_handle).await?;
    let http_port = config_handle.http_port();

    for _ in 0..ROUNDS {
        // Connected first, so that the requests arrive together.
        let mut sockets = Vec::new();
        for _ in 0..RECORDINGS {
            sockets.push(testsuite::loopback::connect(http_port).await?);
        }
        let pushes = sockets.into_iter().map(|socket| async move {
            let session_id = Uuid::new_v4();
            let url = format!(
                "ws://127.0.0.1:{http_port}/jet/jrec/push/{session_id}?fileType=webm&token={}",
                push_token(session_id)
            );
            tokio_tungstenite::client_async(url, socket).await.map(drop)
        });
        let refused = futures_util::future::join_all(pushes)
            .await
            .into_iter()
            .filter_map(Result::err)
            .map(|error| error.to_string())
            .collect::<Vec<_>>();
        assert!(refused.is_empty(), "{} of {RECORDINGS}: {refused:?}", refused.len());
    }

    let others = std::fs::read_dir(recordings.path())?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| Uuid::parse_str(name).is_err())
        .collect::<Vec<_>>();
    assert!(others.is_empty(), "the checks left {others:?}");
    Ok(())
}
