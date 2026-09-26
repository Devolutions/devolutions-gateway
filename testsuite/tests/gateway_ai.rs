use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::post;
use devolutions_gateway_ai::{AiSettings, AiUtility, WireFormat};
use parking_lot::Mutex;
use secrecy::SecretString;
use tokio::net::TcpListener;
use url::Url;

const API_KEY: &str = "sk-test-secret";
const MODEL: &str = "model-under-test";
const ANSWER: &str = "{\"offsetSeconds\":1.5,\"description\":\"Listed files\",\"object\":\"/var/log\",\"parameters\":{\"Command\":\"ls\"}}\nnot an action\n{\"offsetSeconds\":4,\"description\":\"Opened a shell\"}";

#[derive(Debug)]
struct CapturedRequest {
    path: String,
    headers: HeaderMap,
    body: serde_json::Value,
}

async fn spawn_provider(status: StatusCode, response: serde_json::Value) -> (Url, Arc<Mutex<Option<CapturedRequest>>>) {
    let captured = Arc::new(Mutex::new(None));

    let app = Router::new().fallback(post({
        let captured = Arc::clone(&captured);
        move |uri: Uri, headers: HeaderMap, body: String| {
            let captured = Arc::clone(&captured);
            async move {
                *captured.lock() = Some(CapturedRequest {
                    path: uri.path().to_owned(),
                    headers,
                    body: serde_json::from_str(&body).unwrap(),
                });
                (status, axum::Json(response))
            }
        }
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    (Url::parse(&format!("http://{addr}/v1/")).unwrap(), captured)
}

fn utility(wire_format: WireFormat, base_url: Url) -> AiUtility {
    let _ = rustls::crypto::ring::default_provider().install_default();

    AiUtility::new(
        reqwest::Client::builder().no_proxy().build().unwrap(),
        AiSettings {
            wire_format,
            base_url,
            model: MODEL.to_owned(),
            api_key: SecretString::from(API_KEY),
            max_output_tokens: 1234,
        },
    )
}

fn openai_response(content: &str) -> serde_json::Value {
    serde_json::json!({
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 0,
        "model": MODEL,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": content },
            "finish_reason": "stop"
        }],
        "usage": { "prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30 }
    })
}

fn anthropic_response(text: &str) -> serde_json::Value {
    serde_json::json!({
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": MODEL,
        "content": [{ "type": "text", "text": text }],
        "stop_reason": "end_turn",
        "stop_sequence": null,
        "usage": { "input_tokens": 10, "output_tokens": 20 }
    })
}

fn assert_parsed_actions(actions: &[devolutions_gateway_ai::Action]) {
    assert_eq!(actions.len(), 2);
    assert_eq!(actions[0].offset, Duration::from_millis(1500));
    assert_eq!(actions[0].description, "Listed files");
    assert_eq!(actions[0].object.as_deref(), Some("/var/log"));
    assert_eq!(actions[0].parameters.get("Command").map(String::as_str), Some("ls"));
    assert_eq!(actions[1].offset, Duration::from_secs(4));
    assert_eq!(actions[1].object, None);
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).map(|value| value.to_str().unwrap())
}

fn body_contains(body: &serde_json::Value, needle: &str) -> bool {
    body.to_string().contains(needle)
}

#[tokio::test]
async fn openai_chat_request_and_response() {
    let (base_url, captured) = spawn_provider(StatusCode::OK, openai_response(ANSWER)).await;

    let actions = utility(WireFormat::OpenAiChat, base_url)
        .describe_session_actions("[1.5] ls")
        .await
        .unwrap();

    assert_parsed_actions(&actions);

    let request = captured.lock().take().unwrap();
    assert_eq!(request.path, "/v1/chat/completions");
    assert_eq!(
        header(&request.headers, "authorization"),
        Some(format!("Bearer {API_KEY}").as_str())
    );
    assert_eq!(header(&request.headers, "x-api-key"), None);
    assert_eq!(request.body["model"], MODEL);
    assert!(body_contains(&request.body, "[1.5] ls"));
    assert!(body_contains(&request.body, "1234"));
}

#[tokio::test]
async fn anthropic_messages_request_and_response() {
    let (base_url, captured) = spawn_provider(StatusCode::OK, anthropic_response(ANSWER)).await;

    let actions = utility(WireFormat::AnthropicMessages, base_url)
        .describe_session_actions("[1.5] ls")
        .await
        .unwrap();

    assert_parsed_actions(&actions);

    let request = captured.lock().take().unwrap();
    assert_eq!(request.path, "/v1/messages");
    assert_eq!(header(&request.headers, "x-api-key"), Some(API_KEY));
    assert_eq!(header(&request.headers, "anthropic-version"), Some("2023-06-01"));
    assert_eq!(header(&request.headers, "authorization"), None);
    assert_eq!(request.body["model"], MODEL);
    assert_eq!(request.body["max_tokens"], 1234);
    assert!(body_contains(&request.body, "[1.5] ls"));
}

#[tokio::test]
async fn provider_error_is_redacted() {
    let body = serde_json::json!({ "error": { "message": format!("Incorrect API key provided: {API_KEY}") } });
    let (base_url, _captured) = spawn_provider(StatusCode::UNAUTHORIZED, body).await;

    let error = utility(WireFormat::OpenAiChat, base_url)
        .describe_session_actions("[0] whoami")
        .await
        .unwrap_err();

    assert!(
        matches!(error, devolutions_gateway_ai::Error::Request { status: Some(401), .. }),
        "{error:?}"
    );
    assert!(!error.to_string().contains(API_KEY), "{error}");
    assert!(!format!("{error:?}").contains(API_KEY), "{error:?}");
}
