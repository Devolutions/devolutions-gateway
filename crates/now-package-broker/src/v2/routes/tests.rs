use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request};
use axum::response::Response;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tower_service::Service as _;
use win_api_wrappers::identity::sid::Sid;

use crate::auth::PipeClient;
use crate::executor::{CommandExecutor, ExecutionContext, ExecutionOutput, ProcessStartedCallback};
use crate::operation_tracker::OperationTracker;
use crate::policy_store::{PolicyStore, TestPolicyFile, TestWriteFault};
use crate::remote_grant::RemoteGrantStore;
use crate::server::{BrokerState, build_router_for_client, serve_connection, serve_unidentified_connection};

const EVALUATE: &str = "/v2/package-requests/evaluate";
const EXECUTE: &str = "/v2/package-requests/execute";
const EXECUTE_BYPASS: &str = "/v2/package-requests/execute-bypass";
const VALIDATE: &str = "/v2/policy/validate";
const REPLACE: &str = "/v2/policy";

/// The body limit of the endpoints that take a package request.
const PACKAGE_REQUEST_LIMIT: usize = 262_144;

/// The body limit of the endpoints that take a policy document.
const DOCUMENT_LIMIT: usize = 33_554_432;

/// An executor for the requests that start nothing.
struct IdleExecutor;

#[async_trait]
impl CommandExecutor for IdleExecutor {
    async fn execute(
        &self,
        _context: &ExecutionContext,
        _process_started: Option<ProcessStartedCallback>,
    ) -> anyhow::Result<ExecutionOutput> {
        anyhow::bail!("this test starts no operation")
    }
}

/// A broker without a policy file that authenticates the test process.
fn state() -> BrokerState {
    BrokerState {
        policy_store: PolicyStore::for_tests(None),
        executor: Arc::new(IdleExecutor),
        pipe_name: "test-pipe".to_owned(),
        tracker: OperationTracker::new(),
        skip_signature_validation: true,
        manager_probe_cache: Default::default(),
        remote_grants: RemoteGrantStore::new(),
        agent_product_code: || Ok(None),
        agent_version: now_policy_api::v2::ServerVersion::parse("1.2.3").expect("a server version"),
        operations: Default::default(),
    }
}

/// A broker that authenticates no test client, because the test process has no Devolutions signature.
fn unauthenticating_state() -> BrokerState {
    BrokerState {
        skip_signature_validation: false,
        ..state()
    }
}

fn client() -> PipeClient {
    PipeClient::from_current_process().expect("capture the test process")
}

fn administrator() -> PipeClient {
    PipeClient::test_with_authority(true, true).expect("capture the test process")
}

fn standard_user() -> PipeClient {
    PipeClient::test_with_authority(false, false).expect("capture the test process")
}

/// What the broker answered.
#[derive(Debug)]
struct Reply {
    status: u16,
    content_type: Option<String>,
    body: serde_json::Value,
}

impl Reply {
    /// The members of the response body, sorted.
    fn members(&self) -> Vec<&str> {
        let mut members: Vec<&str> = self
            .body
            .as_object()
            .expect("the response body is a JSON object")
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        members
    }

    /// Checks an error response whose code gives it no member besides `Code` and `Message`.
    #[track_caller]
    fn assert_error(&self, status: u16, code: &str) {
        assert_eq!(
            (self.status, &self.body["Code"]),
            (status, &serde_json::json!(code)),
            "{self:?}"
        );
        assert_eq!(self.members(), ["Code", "Message"], "{self:?}");
        assert_eq!(self.content_type.as_deref(), Some("application/json"), "{self:?}");
        let message = self.body["Message"].as_str().expect("Message is a string");
        assert!(message.len() <= 2048, "{self:?}");
    }
}

async fn reply(response: Response) -> Reply {
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .map(|value| value.to_str().expect("ASCII content type").to_owned());
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read the response body");

    Reply {
        status,
        content_type,
        body: serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
    }
}

/// Sends one request through the router of a connected client.
async fn send(state: &Arc<BrokerState>, client: &PipeClient, request: Request<Body>) -> Reply {
    let mut router = build_router_for_client(Arc::clone(state), client.clone());
    let response = router.call(request).await.expect("the router is infallible");

    reply(response).await
}

fn request(method: Method, path: &str, content_type: Option<&str>, body: impl Into<Body>) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(content_type) = content_type {
        builder = builder.header("content-type", content_type);
    }
    builder.body(body.into()).expect("a valid test request")
}

fn get(path: &str) -> Request<Body> {
    request(Method::GET, path, None, Body::empty())
}

fn post(path: &str) -> Request<Body> {
    request(Method::POST, path, None, Body::empty())
}

fn post_json(path: &str, body: impl Into<Body>) -> Request<Body> {
    request(Method::POST, path, Some("application/json"), body)
}

/// Serves `router` on one connection, writes `request` to it and reads the response to the end.
///
/// The client keeps its end open without writing anything more.
async fn exchange(router: axum::Router, request: &[u8]) -> Reply {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let serving = tokio::spawn(serve_connection(server, router));

    // The broker may answer and close before it has read everything.
    let _ = client.write_all(request).await;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
        .await
        .expect("the broker answers and closes the connection")
        .expect("read the response");
    serving.await.expect("the connection is served without a panic");

    let response = String::from_utf8(response).expect("a UTF-8 response");
    let (head, body) = response.split_once("\r\n\r\n").expect("a response with a body");
    let status = head
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .and_then(|status| status.parse().ok())
        .expect("an HTTP/1.1 status line");
    let content_type = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-type")
            .then(|| value.trim().to_owned())
    });

    Reply {
        status,
        content_type,
        body: serde_json::from_str(body).unwrap_or(serde_json::Value::Null),
    }
}

/// The header of a request that announces a body of 16 bytes, which the test never sends.
fn header_announcing_a_body(path: &str, content_type: &str) -> Vec<u8> {
    format!("POST {path} HTTP/1.1\r\nHost: broker\r\nContent-Type: {content_type}\r\nContent-Length: 16\r\n\r\n")
        .into_bytes()
}

/// A request to `path` whose body is `chunks`, sent with the chunked transfer coding.
fn chunked(path: &str, chunks: &[&[u8]]) -> Vec<u8> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: broker\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for chunk in chunks {
        request.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        request.extend_from_slice(chunk);
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"0\r\n\r\n");
    request
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §endpoints
#[tokio::test]
async fn a_method_and_path_that_match_no_endpoint_are_unknown_endpoint() {
    let state = Arc::new(state());

    for (method, path) in [
        (Method::GET, "/v2/"),
        (Method::GET, "/v2/unknown"),
        (Method::POST, "/v2/health"),
        (Method::GET, "/v2/health/"),
        (Method::GET, "/v2/Health"),
        (Method::GET, "/v2/policy"),
        (Method::PUT, "/v2/policy"),
        (Method::GET, "/v2/operations/"),
    ] {
        let reply = send(&state, &client(), request(method, path, None, Body::empty())).await;

        reply.assert_error(404, "UnknownEndpoint");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn unknown_endpoint_wins_over_the_media_type_and_the_client() {
    let state = Arc::new(unauthenticating_state());

    let reply = send(
        &state,
        &client(),
        request(Method::POST, "/v2/unknown", Some("text/plain"), "{"),
    )
    .await;

    reply.assert_error(404, "UnknownEndpoint");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §transport
#[tokio::test]
async fn a_body_endpoint_without_the_json_media_type_is_unsupported_media_type() {
    let state = Arc::new(state());

    for content_type in [
        None,
        Some("text/plain"),
        Some("application/jsonx"),
        Some("application/problem+json"),
        Some("application"),
        Some("; application/json"),
    ] {
        let reply = send(&state, &client(), request(Method::POST, EVALUATE, content_type, "{}")).await;

        assert_eq!(
            (reply.status, &reply.body["Code"]),
            (415, &serde_json::json!("UnsupportedMediaType")),
            "{content_type:?}"
        );
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §transport
#[tokio::test]
async fn the_json_media_type_matches_in_any_case_and_with_any_parameters() {
    let state = Arc::new(state());

    for content_type in [
        b"application/json".as_slice(),
        b"APPLICATION/Json",
        b"application/json; charset=utf-16",
        b"application/json;charset=utf-8;version=1",
        // A field value may hold bytes from 0x80 to 0xFF, also inside a quoted string (RFC 9110 §5.5).
        b"application/json; charset=\"\xE9\"",
    ] {
        // The body is malformed, so the first outcome after the media type is `BadRequest`.
        let mut request = request(Method::POST, EVALUATE, None, "{");
        let field_value = axum::http::HeaderValue::from_bytes(content_type).expect("a field value");
        request.headers_mut().insert("content-type", field_value);
        let reply = send(&state, &client(), request).await;

        assert_eq!(
            (reply.status, &reply.body["Code"]),
            (400, &serde_json::json!("BadRequest")),
            "{}",
            content_type.escape_ascii()
        );
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn unsupported_media_type_wins_over_the_client() {
    let state = Arc::new(unauthenticating_state());

    let reply = send(
        &state,
        &client(),
        request(Method::POST, EVALUATE, Some("text/plain"), "{"),
    )
    .await;

    reply.assert_error(415, "UnsupportedMediaType");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §authentication
#[tokio::test]
async fn an_endpoint_for_authenticated_clients_is_unauthenticated_for_any_other() {
    let state = Arc::new(unauthenticating_state());

    for request in [
        get("/v2/capabilities"),
        post_json(EVALUATE, "{}"),
        post_json(EXECUTE, "{}"),
        post_json(EXECUTE_BYPASS, "{}"),
        get("/v2/operations/op-1"),
        post("/v2/operations/op-1/cancel"),
        get("/v2/policy/management"),
        post_json(VALIDATE, "{}"),
        post_json(REPLACE, "{}"),
    ] {
        let target = format!("{} {}", request.method(), request.uri());

        let reply = send(&state, &administrator(), request).await;

        assert_eq!(
            (reply.status, &reply.body["Code"]),
            (401, &serde_json::json!("Unauthenticated")),
            "{target}"
        );
        reply.assert_error(401, "Unauthenticated");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn unauthenticated_wins_over_an_oversized_body() {
    let state = Arc::new(unauthenticating_state());

    let reply = send(
        &state,
        &client(),
        post_json(EVALUATE, vec![b'x'; PACKAGE_REQUEST_LIMIT + 1]),
    )
    .await;

    reply.assert_error(401, "Unauthenticated");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn unauthenticated_wins_over_administrator_required() {
    let state = Arc::new(unauthenticating_state());

    let reply = send(&state, &standard_user(), post_json(REPLACE, "{}")).await;

    reply.assert_error(401, "Unauthenticated");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §authentication
#[tokio::test]
async fn replacing_the_policy_is_administrator_required_unless_elevated_and_an_administrator() {
    let state = Arc::new(state());

    for (elevated, administrator) in [(false, false), (true, false), (false, true)] {
        let client = PipeClient::test_with_authority(elevated, administrator).expect("capture the test process");

        let reply = send(&state, &client, post_json(REPLACE, "{}")).await;

        reply.assert_error(403, "AdministratorRequired");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn administrator_required_wins_over_an_oversized_body() {
    let state = Arc::new(state());

    let reply = send(
        &state,
        &standard_user(),
        post_json(REPLACE, vec![b'x'; DOCUMENT_LIMIT + 1]),
    )
    .await;

    reply.assert_error(403, "AdministratorRequired");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §endpoints
#[tokio::test]
async fn a_body_over_the_limit_of_its_endpoint_is_request_too_large() {
    let state = Arc::new(state());

    for (path, limit) in [
        (EVALUATE, PACKAGE_REQUEST_LIMIT),
        (EXECUTE, PACKAGE_REQUEST_LIMIT),
        (EXECUTE_BYPASS, PACKAGE_REQUEST_LIMIT),
        (VALIDATE, DOCUMENT_LIMIT),
        (REPLACE, DOCUMENT_LIMIT),
    ] {
        // The body is malformed as well, and `RequestTooLarge` wins over `BadRequest`.
        let reply = send(&state, &administrator(), post_json(path, vec![b'x'; limit + 1])).await;

        assert_eq!(
            (reply.status, &reply.body["Code"]),
            (413, &serde_json::json!("RequestTooLarge")),
            "{path}"
        );
        assert_eq!(reply.members(), ["Code", "Message"], "{path}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §endpoints
#[tokio::test]
async fn a_body_of_exactly_the_limit_of_its_endpoint_is_read() {
    let state = Arc::new(state());

    let reply = send(
        &state,
        &client(),
        post_json(EVALUATE, vec![b'x'; PACKAGE_REQUEST_LIMIT]),
    )
    .await;

    reply.assert_error(400, "BadRequest");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §endpoints
#[tokio::test]
async fn any_body_sent_to_an_endpoint_without_a_request_body_is_request_too_large() {
    let state = Arc::new(state());

    for (method, path) in [
        (Method::GET, "/v2/health"),
        (Method::GET, "/v2/capabilities"),
        (Method::GET, "/v2/operations/op-1"),
        (Method::POST, "/v2/operations/op-1/cancel"),
        (Method::GET, "/v2/policy/management"),
    ] {
        let reply = send(&state, &client(), request(method, path, None, "x")).await;

        assert_eq!(
            (reply.status, &reply.body["Code"]),
            (413, &serde_json::json!("RequestTooLarge")),
            "{path}"
        );
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §endpoints
#[tokio::test]
async fn a_chunked_body_is_counted_after_the_transfer_coding_is_decoded() {
    let half = vec![b'x'; PACKAGE_REQUEST_LIMIT / 2];
    let router = || build_router_for_client(Arc::new(state()), client());

    // The decoded body is exactly the limit, although the chunked message is longer.
    let at_the_limit = exchange(router(), &chunked(EVALUATE, &[&half, &half])).await;
    let over_the_limit = exchange(router(), &chunked(EVALUATE, &[&half, &half, b"x"])).await;

    at_the_limit.assert_error(400, "BadRequest");
    over_the_limit.assert_error(413, "RequestTooLarge");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §json
#[tokio::test]
async fn a_malformed_body_is_bad_request() {
    let state = Arc::new(state());

    for path in [EVALUATE, EXECUTE, EXECUTE_BYPASS, VALIDATE, REPLACE] {
        let reply = send(&state, &administrator(), post_json(path, "{")).await;

        assert_eq!(
            (reply.status, &reply.body["Code"]),
            (400, &serde_json::json!("BadRequest")),
            "{path}"
        );
        assert_eq!(reply.members(), ["Code", "Message"], "{path}");
    }
}

// `BrokerBusy`, the first outcome, is the answer to a client over a connection limit, which the tests of `pipe` cover.
// oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn the_outcomes_from_unknown_endpoint_to_administrator_required_are_answered_without_any_byte_of_the_body() {
    let router = |state: BrokerState, client: PipeClient| build_router_for_client(Arc::new(state), client);

    for (router, path, content_type, status, code) in [
        (
            router(state(), client()),
            "/v2/unknown",
            "application/json",
            404,
            "UnknownEndpoint",
        ),
        (
            router(state(), client()),
            EVALUATE,
            "text/plain",
            415,
            "UnsupportedMediaType",
        ),
        (
            router(unauthenticating_state(), client()),
            EVALUATE,
            "application/json",
            401,
            "Unauthenticated",
        ),
        (
            router(state(), standard_user()),
            REPLACE,
            "application/json",
            403,
            "AdministratorRequired",
        ),
    ] {
        let reply = exchange(router, &header_announcing_a_body(path, content_type)).await;

        reply.assert_error(status, code);
    }
}

// oracle: mutant answering a request whose path does not start with `/v2/` with a response of the 2.0 encoding
#[tokio::test]
async fn a_path_outside_the_prefix_reaches_the_other_router() {
    let state = Arc::new(state());

    for path in ["/v1/health", "/v2", "/v20/health", "/V2/health", "/"] {
        let served = send(&state, &client(), get(path)).await;

        assert_ne!(served.body["Code"], "UnknownEndpoint", "{path}");
    }
}

// oracle: mutant recording the refusal of a 2.0 policy replacement as the 1.x request, under the wrong reason, or not at all
#[tokio::test]
async fn a_refused_policy_replacement_leaves_a_denial_record() {
    crate::audit::tests::take_events();

    let unauthenticated = send(
        &Arc::new(unauthenticating_state()),
        &administrator(),
        post_json(REPLACE, "{}"),
    )
    .await;
    let not_administrator = send(&Arc::new(state()), &standard_user(), post_json(REPLACE, "{}")).await;

    unauthenticated.assert_error(401, "Unauthenticated");
    not_administrator.assert_error(403, "AdministratorRequired");
    let records: Vec<_> = crate::audit::tests::take_events()
        .into_iter()
        .map(|entry| {
            let field = |name: &str| {
                entry
                    .fields
                    .iter()
                    .find_map(|(field, value)| (field == name).then(|| value.clone()))
                    .expect("a denial field")
            };
            (entry.event_code, field("intent"), field("reason"))
        })
        .collect();
    let denied = Some(agent_sysevent_codes::POLICY_WRITE_DENIED);
    assert_eq!(
        records,
        [
            (denied, "POST /v2/policy".to_owned(), "authentication_failed".to_owned()),
            (
                denied,
                "POST /v2/policy".to_owned(),
                "administrator_required".to_owned()
            ),
        ]
    );
}

/// The user of a client whose process the broker did not identify.
///
/// The test process runs as no such user, so a record that names it is one of that client.
fn unidentified_user() -> Sid {
    Sid::from_well_known(windows::Win32::Security::WinWorldSid, None).expect("a SID")
}

/// Returns the router of a connected client whose process the broker did not identify.
///
/// The broker authenticates the test process, so it refuses nothing because of that process.
fn unidentified_router(state: BrokerState) -> axum::Router {
    let other = axum::Router::new().fallback(|| async { axum::Json(serde_json::json!({ "Router": "other" })) });

    super::route_unidentified(Arc::new(state), unidentified_user(), other)
}

async fn send_unidentified(state: BrokerState, request: Request<Body>) -> Reply {
    let mut router = unidentified_router(state);

    reply(router.call(request).await.expect("the router is infallible")).await
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §health
#[tokio::test]
async fn health_answers_a_client_whose_process_the_broker_did_not_identify() {
    for (policy_file, status) in [(Some(document("corp-baseline", 3)), "Ready"), (None, "Paused")] {
        let state = state_with_policy_file(policy_file.as_deref());

        let reply = send_unidentified(state, get("/v2/health")).await;

        assert_eq!(reply.status, 200, "{reply:?}");
        assert_eq!(reply.content_type.as_deref(), Some("application/json"), "{reply:?}");
        assert_eq!(reply.body, serde_json::json!({ "Status": status }), "{policy_file:?}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §endpoints
#[tokio::test]
async fn a_body_sent_to_health_by_a_client_the_broker_did_not_identify_is_request_too_large() {
    let reply = send_unidentified(state(), request(Method::GET, "/v2/health", None, "x")).await;

    reply.assert_error(413, "RequestTooLarge");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §authentication
#[tokio::test]
async fn an_endpoint_for_authenticated_clients_is_unauthenticated_for_a_client_the_broker_did_not_identify() {
    for request in [
        get("/v2/capabilities"),
        post_json(EVALUATE, "{}"),
        post_json(EXECUTE, "{}"),
        post_json(EXECUTE_BYPASS, "{}"),
        get("/v2/operations/op-1"),
        post("/v2/operations/op-1/cancel"),
        get("/v2/policy/management"),
        post_json(VALIDATE, "{}"),
        post_json(REPLACE, "{}"),
    ] {
        let target = format!("{} {}", request.method(), request.uri());

        let reply = send_unidentified(state(), request).await;

        assert_eq!(
            (reply.status, &reply.body["Code"]),
            (401, &serde_json::json!("Unauthenticated")),
            "{target}"
        );
        assert_eq!(reply.members(), ["Code", "Message"], "{target}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn a_client_the_broker_did_not_identify_is_answered_in_order_without_any_byte_of_the_body() {
    for (path, content_type, status, code) in [
        ("/v2/unknown", "text/plain", 404, "UnknownEndpoint"),
        (EVALUATE, "text/plain", 415, "UnsupportedMediaType"),
        (REPLACE, "text/plain", 415, "UnsupportedMediaType"),
        (EVALUATE, "application/json", 401, "Unauthenticated"),
        (REPLACE, "application/json", 401, "Unauthenticated"),
    ] {
        let reply = exchange(
            unidentified_router(state()),
            &header_announcing_a_body(path, content_type),
        )
        .await;

        reply.assert_error(status, code);
    }
}

// oracle: mutant leaving no denial record of a policy replacement by a client the broker did not identify, or naming in the record a caller the broker does not know
#[tokio::test]
async fn a_policy_replacement_by_a_client_the_broker_did_not_identify_leaves_a_denial_record() {
    crate::audit::tests::take_events();

    let evaluation = send_unidentified(state(), post_json(EVALUATE, "{}")).await;
    let replacement = send_unidentified(state(), post_json(REPLACE, "{}")).await;

    evaluation.assert_error(401, "Unauthenticated");
    replacement.assert_error(401, "Unauthenticated");
    let records: Vec<_> = crate::audit::tests::take_events()
        .into_iter()
        .map(|entry| {
            let field = |name: &str| {
                entry
                    .fields
                    .iter()
                    .find_map(|(field, value)| (field == name).then(|| value.clone()))
                    .expect("a denial field")
            };
            (
                entry.event_code,
                field("intent"),
                field("reason"),
                field("actor_sid"),
                field("actor_exe"),
            )
        })
        .collect();
    assert_eq!(
        records,
        [(
            Some(agent_sysevent_codes::POLICY_WRITE_DENIED),
            "POST /v2/policy".to_owned(),
            "authentication_failed".to_owned(),
            "S-1-1-0".to_owned(),
            String::new(),
        )]
    );
}

// oracle: mutant answering in the 2.0 encoding a request whose path does not start with `/v2/`, sent by a client the broker did not identify
#[tokio::test]
async fn a_path_outside_the_prefix_from_a_client_the_broker_did_not_identify_reaches_the_other_router() {
    for path in ["/v1/health", "/v2", "/v20/health", "/V2/health", "/"] {
        let reply = send_unidentified(state(), get(path)).await;

        assert_eq!(reply.body, serde_json::json!({ "Router": "other" }), "{path}");
    }
}

// oracle: mutant sending a response to a request whose path does not start with `/v2/` on the connection of a client the broker did not identify, which no 1.x route serves
#[tokio::test]
async fn a_request_outside_the_prefix_from_a_client_the_broker_did_not_identify_gets_no_response() {
    for request in [
        "GET /v1/health HTTP/1.1\r\nHost: broker\r\n\r\n",
        "GET /v2 HTTP/1.1\r\nHost: broker\r\n\r\n",
        "PUT /v1/policy HTTP/1.1\r\nHost: broker\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
    ] {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let serving = tokio::spawn(serve_unidentified_connection(
            server,
            Arc::new(state()),
            unidentified_user(),
        ));

        client.write_all(request.as_bytes()).await.expect("write the request");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
            .await
            .expect("the broker closes the connection")
            .expect("read to the end of the connection");
        serving.await.expect("the connection is served without a panic");

        assert_eq!(String::from_utf8_lossy(&response), "", "{request}");
    }
}

/// A valid 2.x policy document with `rules` as its `Rules` and `enforcement` as extra top-level members.
fn document_with(id: &str, revision: u32, rules: &str, enforcement: &str) -> String {
    format!(
        r#"{{
  "PolicyFormatVersion": "2.0.0",
  "Metadata": {{ "Id": "{id}", "Publisher": "Test", "Revision": {revision}, "PublishedAt": "2026-01-01T00:00:00Z" }},
  {enforcement}
  "TrustedSources": [{{ "Manager": "Winget", "AnySource": true }}],
  "Rules": {rules}
}}"#
    )
}

/// A valid 2.x policy document that allows nothing.
fn document(id: &str, revision: u32) -> String {
    document_with(id, revision, "[]", "")
}

/// The text of a policy file in format 1.x.
fn format_1_document(id: &str, revision: u32) -> String {
    let draft: now_policy::PolicyDraftDocument = serde_json::from_value(serde_json::json!({
        "PolicyFormatVersion": "1.0.0",
        "Metadata": { "Id": id, "Publisher": "Test" },
        "Enforcement": { "DefaultDecision": "Deny" },
        "Rules": []
    }))
    .expect("a valid 1.x draft");
    let policy = draft
        .into_policy_document(revision, chrono::Utc::now())
        .expect("a valid 1.x policy");

    serde_json::to_string_pretty(&policy).expect("the policy serializes")
}

/// A broker whose policy file holds `content`, or that has no policy file.
fn state_with_policy_file(content: Option<&str>) -> BrokerState {
    BrokerState {
        policy_store: TestPolicyFile::holding(content).store(),
        ..state()
    }
}

/// An executor that finds the given managers for every user, and starts nothing.
struct ProbingExecutor(Vec<now_policy_api::ManagerName>);

#[async_trait]
impl CommandExecutor for ProbingExecutor {
    async fn execute(
        &self,
        _context: &ExecutionContext,
        _process_started: Option<ProcessStartedCallback>,
    ) -> anyhow::Result<ExecutionOutput> {
        anyhow::bail!("this test starts no operation")
    }

    async fn probe_managers(&self, _user_sid: &Sid) -> Vec<now_policy_api::ManagerName> {
        self.0.clone()
    }
}

/// An executor that panics when asked which managers a user has.
struct PanickingExecutor;

#[async_trait]
impl CommandExecutor for PanickingExecutor {
    async fn execute(
        &self,
        _context: &ExecutionContext,
        _process_started: Option<ProcessStartedCallback>,
    ) -> anyhow::Result<ExecutionOutput> {
        anyhow::bail!("this test starts no operation")
    }

    async fn probe_managers(&self, _user_sid: &Sid) -> Vec<now_policy_api::ManagerName> {
        panic!("the probe fails")
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §health
#[tokio::test]
async fn health_is_ready_exactly_when_the_broker_holds_an_accepted_policy() {
    for (policy_file, status) in [
        (Some(document("corp-baseline", 3)), "Ready"),
        (None, "Paused"),
        (Some(format_1_document("legacy", 3)), "Paused"),
        (Some("{".to_owned()), "Paused"),
    ] {
        let state = Arc::new(state_with_policy_file(policy_file.as_deref()));

        let reply = send(&state, &client(), get("/v2/health")).await;

        assert_eq!(reply.status, 200, "{reply:?}");
        assert_eq!(reply.content_type.as_deref(), Some("application/json"), "{reply:?}");
        assert_eq!(reply.body, serde_json::json!({ "Status": status }), "{policy_file:?}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §authentication
#[tokio::test]
async fn health_answers_a_client_the_broker_does_not_authenticate() {
    let state = Arc::new(unauthenticating_state());

    let reply = send(&state, &standard_user(), get("/v2/health")).await;

    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(reply.members(), ["Status"]);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §transport
#[tokio::test]
async fn an_endpoint_without_a_body_ignores_the_content_type() {
    let state = Arc::new(state());

    for content_type in [None, Some("text/plain"), Some("application/json")] {
        let reply = send(
            &state,
            &client(),
            request(Method::GET, "/v2/health", content_type, Body::empty()),
        )
        .await;

        assert_eq!(reply.status, 200, "{content_type:?}: {reply:?}");
    }
}

/// The strings of a list member of a JSON object.
fn strings<'a>(object: &'a serde_json::Value, member: &str) -> Vec<&'a str> {
    object[member]
        .as_array()
        .expect("the member is a list")
        .iter()
        .map(|value| value.as_str().expect("the list holds strings"))
        .collect()
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §capabilities
#[tokio::test]
async fn capabilities_name_the_version_the_timeout_and_each_manager_once() {
    use now_policy_api::ManagerName;

    const OPT_INS: [&str; 9] = [
        "Interactive",
        "SkipHashCheck",
        "CustomInstallLocation",
        "CustomParameters",
        "InstallerArguments",
        "PrePostCommands",
        "KillBeforeOperation",
        "UninstallPrevious",
        "NoUpgrade",
    ];

    let state = Arc::new(BrokerState {
        executor: Arc::new(ProbingExecutor(vec![ManagerName::Winget, ManagerName::Npm])),
        ..state()
    });

    let reply = send(&state, &client(), get("/v2/capabilities")).await;

    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(reply.content_type.as_deref(), Some("application/json"), "{reply:?}");
    assert_eq!(
        reply.members(),
        ["Managers", "OperationTimeoutSeconds", "ServerVersion"],
        "{reply:?}"
    );
    let version = reply.body["ServerVersion"].as_str().expect("ServerVersion is a string");
    assert!((1..=128).contains(&version.len()), "{reply:?}");
    let timeout = reply.body["OperationTimeoutSeconds"]
        .as_u64()
        .expect("OperationTimeoutSeconds is an integer");
    assert!((1..=2_147_483_647).contains(&timeout), "{reply:?}");

    let mut names = Vec::new();
    for manager in reply.body["Managers"].as_array().expect("Managers is a list") {
        let mut members: Vec<&str> = manager
            .as_object()
            .expect("a manager capability is an object")
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        assert_eq!(
            members,
            ["Architectures", "Manager", "Operations", "OptIns", "Scopes"],
            "{manager}"
        );
        let operations = strings(manager, "Operations");
        assert!(!operations.is_empty(), "{manager}");
        assert!(
            operations
                .iter()
                .all(|operation| ["Install", "Update", "Uninstall"].contains(operation)),
            "{manager}"
        );
        assert!(
            strings(manager, "Scopes")
                .iter()
                .all(|scope| ["User", "Machine"].contains(scope)),
            "{manager}"
        );
        assert!(
            strings(manager, "Architectures")
                .iter()
                .all(|architecture| ["X86", "X64", "Arm64", "Neutral"].contains(architecture)),
            "{manager}"
        );
        assert!(
            strings(manager, "OptIns").iter().all(|opt_in| OPT_INS.contains(opt_in)),
            "{manager}"
        );
        names.push(manager["Manager"].as_str().expect("Manager is a string"));
    }
    names.sort_unstable();
    // The managers are those the test made the broker find for the client's user.
    assert_eq!(names, ["Npm", "Winget"], "{reply:?}");
}

// oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §capabilities
#[tokio::test]
async fn capabilities_name_the_version_of_the_agent_that_hosts_the_broker() {
    let longest = "9".repeat(128);

    for version in ["2026.3.1", "1", longest.as_str()] {
        let state = Arc::new(BrokerState {
            executor: Arc::new(ProbingExecutor(Vec::new())),
            agent_version: now_policy_api::v2::ServerVersion::parse(version).expect("a server version"),
            ..state()
        });

        let reply = send(&state, &client(), get("/v2/capabilities")).await;

        assert_eq!(reply.status, 200, "{version}: {reply:?}");
        assert_eq!(reply.body["ServerVersion"], version, "{reply:?}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §capabilities
#[test]
fn every_manager_capability_names_at_least_one_operation() {
    use now_policy_api as v1;

    let capability = |manager, operations| v1::ManagerCapability {
        manager,
        operations,
        scopes: vec![v1::Scope::User],
        architectures: vec![v1::Architecture::Neutral],
        supports_custom_parameters: false,
        supports_custom_install_location: false,
        supports_capture_output: true,
        supports_details: false,
        max_operation_timeout_seconds: None,
    };

    // No manager the broker drives is without an operation today, so no request reaches this case.
    let response = super::capabilities::response(
        &state().agent_version,
        vec![
            capability(v1::ManagerName::Npm, vec![v1::Operation::Install]),
            capability(v1::ManagerName::Bun, Vec::new()),
        ],
    )
    .expect("a capabilities response");

    let body = serde_json::to_value(&response).expect("a JSON response");
    for manager in body["Managers"].as_array().expect("Managers is a list") {
        assert!(!strings(manager, "Operations").is_empty(), "{manager}");
    }
}

/// The opt-ins the capabilities name for each of `managers`, sorted, by the name of the manager.
async fn capability_opt_ins(
    managers: Vec<now_policy_api::ManagerName>,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let state = Arc::new(BrokerState {
        executor: Arc::new(ProbingExecutor(managers)),
        ..state()
    });

    let reply = send(&state, &client(), get("/v2/capabilities")).await;

    assert_eq!(reply.status, 200, "{reply:?}");
    reply.body["Managers"]
        .as_array()
        .expect("Managers is a list")
        .iter()
        .map(|manager| {
            let mut opt_ins: Vec<String> = strings(manager, "OptIns").into_iter().map(str::to_owned).collect();
            opt_ins.sort_unstable();
            let name = manager["Manager"].as_str().expect("Manager is a string");
            (name.to_owned(), opt_ins)
        })
        .collect()
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §managers
// The opt-ins of a manager are the keys that do not make every request through it unreadable: the reading of the
// manager names the keys the broker builds no command with, and accepts custom parameters and installer arguments
// only where it says so.
#[tokio::test]
async fn the_capability_of_a_manager_names_the_opt_ins_its_reading_accepts() {
    use now_policy_api::ManagerName;

    const BROKER_RUN: [&str; 2] = ["KillBeforeOperation", "PrePostCommands"];

    let opt_ins = capability_opt_ins(vec![
        ManagerName::Winget,
        ManagerName::Scoop,
        ManagerName::Vcpkg,
        ManagerName::Npm,
        ManagerName::Bun,
        ManagerName::Cargo,
        ManagerName::Pip,
        ManagerName::Dotnet,
        ManagerName::Chocolatey,
    ])
    .await;

    let expected: [(&str, &[&str]); 9] = [
        (
            "Winget",
            &[
                "CustomInstallLocation",
                "CustomParameters",
                "InstallerArguments",
                "Interactive",
                "KillBeforeOperation",
                "NoUpgrade",
                "PrePostCommands",
                "SkipHashCheck",
                "UninstallPrevious",
            ],
        ),
        (
            "Scoop",
            &[
                "CustomParameters",
                "KillBeforeOperation",
                "PrePostCommands",
                "SkipHashCheck",
            ],
        ),
        ("Vcpkg", &BROKER_RUN),
        ("Npm", &BROKER_RUN),
        ("Bun", &BROKER_RUN),
        ("Cargo", &["CustomInstallLocation"]),
        ("Pip", &BROKER_RUN),
        (
            "Dotnet",
            &["CustomInstallLocation", "KillBeforeOperation", "PrePostCommands"],
        ),
        (
            "Chocolatey",
            &["Interactive", "KillBeforeOperation", "PrePostCommands", "SkipHashCheck"],
        ),
    ];
    let expected: std::collections::BTreeMap<String, Vec<String>> = expected
        .into_iter()
        .map(|(manager, opt_ins)| {
            (
                manager.to_owned(),
                opt_ins.iter().map(|&opt_in| opt_in.to_owned()).collect(),
            )
        })
        .collect();
    assert_eq!(opt_ins, expected);
}

// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-vcpkg
// A Vcpkg request that has `Package.Architecture` is unreadable, whatever architecture it names.
#[tokio::test]
async fn the_capability_of_vcpkg_names_no_architecture() {
    let state = Arc::new(BrokerState {
        executor: Arc::new(ProbingExecutor(vec![now_policy_api::ManagerName::Vcpkg])),
        ..state()
    });

    let reply = send(&state, &client(), get("/v2/capabilities")).await;

    assert_eq!(reply.status, 200, "{reply:?}");
    let managers = reply.body["Managers"].as_array().expect("Managers is a list");
    let [vcpkg] = managers.as_slice() else {
        panic!("the broker found one manager: {reply:?}");
    };
    assert_eq!(vcpkg["Manager"], "Vcpkg");
    assert_eq!(strings(vcpkg, "Architectures"), [""; 0]);
}

// oracle: mutant offering no Update through Scoop, as the 1.x capabilities do, although a 2.0 operation runs one
#[tokio::test]
async fn the_capability_of_scoop_names_update() {
    let state = Arc::new(BrokerState {
        executor: Arc::new(ProbingExecutor(vec![now_policy_api::ManagerName::Scoop])),
        ..state()
    });

    let reply = send(&state, &client(), get("/v2/capabilities")).await;

    assert_eq!(reply.status, 200, "{reply:?}");
    let managers = reply.body["Managers"].as_array().expect("Managers is a list");
    let [scoop] = managers.as_slice() else {
        panic!("the broker found one manager: {reply:?}");
    };
    assert_eq!(scoop["Manager"], "Scoop");
    assert!(strings(scoop, "Operations").contains(&"Update"), "{reply:?}");
}

// oracle: mutant naming for PowerShell or PowerShell7 an opt-in its reading accepts although its command carries
// nothing for it, or leaving out one the broker runs itself
#[tokio::test]
async fn the_capability_of_a_powershell_manager_names_only_the_opt_ins_the_broker_runs_itself() {
    use now_policy_api::ManagerName;

    let opt_ins = capability_opt_ins(vec![ManagerName::PowerShell, ManagerName::PowerShell7]).await;

    let broker_run = vec!["KillBeforeOperation".to_owned(), "PrePostCommands".to_owned()];
    assert_eq!(
        opt_ins,
        std::collections::BTreeMap::from([
            ("PowerShell".to_owned(), broker_run.clone()),
            ("PowerShell7".to_owned(), broker_run),
        ])
    );
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn a_request_whose_answer_panics_is_internal_error() {
    let state = Arc::new(BrokerState {
        executor: Arc::new(PanickingExecutor),
        ..state()
    });

    let reply = send(&state, &client(), get("/v2/capabilities")).await;

    reply.assert_error(500, "InternalError");
}

// oracle: mutant a policy file in format 1.x stops the 1.x routes from answering, or one in format 2.x gives them a policy
#[tokio::test]
async fn the_1_x_routes_hold_a_policy_exactly_when_the_file_is_in_format_1() {
    for (policy_file, status) in [
        (format_1_document("legacy", 3), "Ready"),
        (document("corp-baseline", 3), "Paused"),
    ] {
        let state = Arc::new(state_with_policy_file(Some(&policy_file)));

        let reply = send(&state, &client(), get("/v1/health")).await;

        assert_eq!((reply.status, &reply.body["Status"]), (200, &serde_json::json!(status)));
    }
}

/// A rule that allows every plain request.
const ALLOW_ALL: &str = r#"[{ "Id": "allow-all", "Decision": "Allow", "Reason": "anything goes", "Select": {} }]"#;

/// A rule that allows every request and grants the opt-ins the tests use.
const ALLOW_WITH_OPT_INS: &str = r#"[{
    "Id": "allow-opt-ins",
    "Decision": "Allow",
    "Select": {},
    "Grants": { "PrePostCommands": {}, "KillBeforeOperation": {}, "CustomInstallLocation": { "Patterns": ["*"] } }
}]"#;

const AUDIT_MODE: &str = r#""Enforcement": { "AuditMode": true },"#;

/// A package request to install one version of a package through WinGet, with `members` added or replaced.
fn package_request(members: serde_json::Value) -> serde_json::Value {
    let mut request = serde_json::json!({
        "Operation": "Install",
        "Manager": "Winget",
        "Source": { "Name": "winget" },
        "Package": { "Id": "Git.Git", "Version": "2.45.1" },
        "Elevation": "NonElevated",
    });
    let members = members.as_object().expect("the members are an object").clone();
    request
        .as_object_mut()
        .expect("the request is an object")
        .extend(members);
    request
}

fn post_value(path: &str, body: &serde_json::Value) -> Request<Body> {
    post_json(path, body.to_string())
}

/// A broker whose accepted policy has `rules`, and `enforcement` as extra top-level members.
fn state_with_policy(rules: &str, enforcement: &str) -> BrokerState {
    state_with_policy_file(Some(&document_with("corp-baseline", 3, rules, enforcement)))
}

fn decision(outcome: &str, check: &str, opt_ins: &[&str], audited: bool) -> serde_json::Value {
    serde_json::json!({ "Outcome": outcome, "Check": check, "Rules": [], "OptIns": opt_ins, "Audited": audited })
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §evaluate
#[tokio::test]
async fn an_evaluation_without_an_accepted_policy_is_policy_unavailable() {
    for policy_file in [None, Some(format_1_document("legacy", 3)), Some("{".to_owned())] {
        let state = Arc::new(state_with_policy_file(policy_file.as_deref()));

        let reply = send(
            &state,
            &client(),
            post_value(EVALUATE, &package_request(serde_json::json!({}))),
        )
        .await;

        reply.assert_error(503, "PolicyUnavailable");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §evaluate
#[tokio::test]
async fn an_evaluation_names_the_decision_the_policy_and_the_evaluation_time() {
    let state = Arc::new(state_with_policy(ALLOW_ALL, ""));
    let before = chrono::Utc::now();

    let reply = send(
        &state,
        &client(),
        post_value(EVALUATE, &package_request(serde_json::json!({}))),
    )
    .await;

    let after = chrono::Utc::now();
    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(reply.content_type.as_deref(), Some("application/json"), "{reply:?}");
    assert_eq!(reply.members(), ["Decision", "EvaluatedAt", "Policy"], "{reply:?}");
    assert_eq!(
        reply.body["Decision"],
        serde_json::json!({
            "Outcome": "Allow",
            "Check": "AllowRules",
            "Rules": [{ "Id": "allow-all", "Reason": "anything goes" }],
            "OptIns": [],
            "Audited": false,
        })
    );
    assert_eq!(
        reply.body["Policy"],
        serde_json::json!({ "Id": "corp-baseline", "Revision": 3 })
    );
    let evaluated_at = reply.body["EvaluatedAt"].as_str().expect("EvaluatedAt is a string");
    let evaluated_at = chrono::DateTime::parse_from_rfc3339(evaluated_at).expect("EvaluatedAt is a timestamp");
    assert!((before..=after).contains(&evaluated_at.to_utc()), "{reply:?}");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §evaluate
#[tokio::test]
async fn a_denied_evaluation_is_answered_with_its_decision() {
    let state = Arc::new(state_with_policy("[]", ""));

    let reply = send(
        &state,
        &client(),
        post_value(EVALUATE, &package_request(serde_json::json!({}))),
    )
    .await;

    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(reply.members(), ["Decision", "EvaluatedAt", "Policy"], "{reply:?}");
    assert_eq!(reply.body["Decision"], decision("Deny", "DefaultDeny", &[], false));
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §evaluate
#[tokio::test]
async fn an_evaluation_request_with_a_request_id_is_bad_request() {
    let state = Arc::new(state_with_policy(ALLOW_ALL, ""));

    let reply = send(
        &state,
        &client(),
        post_value(
            EVALUATE,
            &package_request(serde_json::json!({ "RequestId": "request-1" })),
        ),
    )
    .await;

    reply.assert_error(400, "BadRequest");
}

/// The members a request has when it asks to run a command before the manager with an elevated token.
fn elevated_with_a_command() -> serde_json::Value {
    serde_json::json!({ "Elevation": "Elevated", "OptIns": { "PrePostCommands": { "Pre": "echo before" } } })
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §not-runnable
#[tokio::test]
async fn an_allowed_request_with_commands_for_an_elevated_run_is_not_runnable() {
    for (rules, enforcement, expected) in [
        (
            ALLOW_WITH_OPT_INS,
            "",
            serde_json::json!({
                "Outcome": "Allow",
                "Check": "AllowRules",
                "Rules": [{ "Id": "allow-opt-ins" }],
                "OptIns": [],
                "Audited": false,
            }),
        ),
        // Audit mode lets the denial of the default decision through, and the request is refused all the same.
        (
            "[]",
            AUDIT_MODE,
            decision("Allow", "DefaultDeny", &["PrePostCommands"], true),
        ),
    ] {
        for (path, request) in [
            (EVALUATE, package_request(elevated_with_a_command())),
            (EXECUTE, execution_request("request-1", elevated_with_a_command())),
        ] {
            let broker = Broker::with_policy(rules, enforcement);

            let reply = send(&broker.state, &client(), post_value(path, &request)).await;

            assert_eq!(
                (reply.status, &reply.body["Code"]),
                (422, &serde_json::json!("NotRunnable")),
                "{reply:?}"
            );
            assert_eq!(reply.members(), ["Code", "Decision", "Message"], "{reply:?}");
            assert_eq!(reply.body["Decision"], expected);
            assert_eq!(broker.runs().await, 0);
        }
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §not-runnable
#[tokio::test]
async fn only_an_allowed_request_with_commands_for_an_elevated_run_is_not_runnable() {
    // A denied request is answered with its denial.
    let denying = Arc::new(state_with_policy("[]", ""));
    let denied = send(
        &denying,
        &client(),
        post_value(EVALUATE, &package_request(elevated_with_a_command())),
    )
    .await;
    assert_eq!(denied.status, 200, "{denied:?}");
    assert_eq!(
        denied.body["Decision"],
        decision("Deny", "DefaultDeny", &["PrePostCommands"], false)
    );

    // The commands of a run that is not elevated are not refused.
    let allowing = Arc::new(state_with_policy(ALLOW_WITH_OPT_INS, ""));
    let allowed = send(
        &allowing,
        &client(),
        post_value(
            EVALUATE,
            &package_request(serde_json::json!({ "OptIns": { "PrePostCommands": { "Pre": "echo before" } } })),
        ),
    )
    .await;
    assert_eq!(allowed.status, 200, "{allowed:?}");
    assert_eq!(allowed.body["Decision"]["Outcome"], "Allow");
}

// What the 2.0 encoding does with the requests the 1.x routes refuse before they read the policy.
// Audit mode is on and the policy grants every opt-in the requests use, so nothing but the rule under test refuses
// them.
#[tokio::test]
async fn a_request_the_contract_refuses_whatever_the_policy_is_refused_in_audit_mode_too() {
    let state = Arc::new(state_with_policy(ALLOW_WITH_OPT_INS, AUDIT_MODE));

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §reading
    // A source name that starts with a white space character looks like another, so the request is unreadable.
    let ambiguous_source = send(
        &state,
        &client(),
        post_value(
            EVALUATE,
            &package_request(serde_json::json!({ "Source": { "Name": " winget" } })),
        ),
    )
    .await;
    assert_eq!(ambiguous_source.status, 200, "{ambiguous_source:?}");
    assert_eq!(
        ambiguous_source.body["Decision"],
        decision("Deny", "UnreadableRequest", &[], false)
    );

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §install-location
    // A network path is not a plain local path.
    let install_location = send(
        &state,
        &client(),
        post_value(
            EVALUATE,
            &package_request(serde_json::json!({
                "OptIns": { "CustomInstallLocation": { "Path": r"\\server\share\git" } },
            })),
        ),
    )
    .await;
    assert_eq!(install_location.status, 200, "{install_location:?}");
    assert_eq!(
        install_location.body["Decision"],
        decision("Deny", "InstallLocation", &[], false)
    );

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §package-request
    let machine_scope = send(
        &state,
        &client(),
        post_value(EVALUATE, &package_request(serde_json::json!({ "Scope": "Machine" }))),
    )
    .await;
    machine_scope.assert_error(400, "BadRequest");

    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §package-request
    let elevated_user_scope = send(
        &state,
        &client(),
        post_value(
            EVALUATE,
            &package_request(serde_json::json!({ "Scope": "User", "Elevation": "Elevated" })),
        ),
    )
    .await;
    elevated_user_scope.assert_error(400, "BadRequest");

    // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §reading
    let requests_with_an_unreadable_scope = [
        (
            // CONTRACT.policy.md §managers: "the scope is `Scope`, and `User` when it is absent".
            "the scope is User through the default of the manager",
            serde_json::json!({
                "Manager": "Dotnet",
                "Source": { "Name": "nuget.org" },
                "Package": { "Id": "dotnet-ef", "Version": "8.0.0" },
                "Elevation": "Elevated",
            }),
        ),
        (
            "the scope is User through a custom parameter",
            serde_json::json!({
                "Elevation": "Elevated",
                "OptIns": { "CustomParameters": { "Values": ["--scope", "user"] } },
            }),
        ),
        (
            // CONTRACT.policy.md §manager-powershell: "`Uninstall-Module` takes no scope".
            "the scope is unknown and the request has no Scope",
            serde_json::json!({
                "Operation": "Uninstall",
                "Manager": "PowerShell",
                "Source": { "Name": "PSGallery" },
                "Package": { "Id": "Pester" },
                "Elevation": "Elevated",
            }),
        ),
        (
            // CONTRACT.policy.md §manager-powershell: "every `Elevated` Uninstall under `PowerShell` is unreadable".
            "the scope is unknown and the command cannot name one, whatever the Scope",
            serde_json::json!({
                "Operation": "Uninstall",
                "Manager": "PowerShell",
                "Source": { "Name": "PSGallery" },
                "Package": { "Id": "Pester" },
                "Scope": "Machine",
                "Elevation": "Elevated",
            }),
        ),
        (
            "a custom parameter makes the scope unknown, whatever the elevation",
            serde_json::json!({ "OptIns": { "CustomParameters": { "Values": ["--scope", "everyone"] } } }),
        ),
    ];
    for (case, members) in requests_with_an_unreadable_scope {
        let reply = send(&state, &client(), post_value(EVALUATE, &package_request(members))).await;

        assert_eq!(reply.status, 200, "{case}: {reply:?}");
        assert_eq!(
            reply.body["Decision"],
            decision("Deny", "UnreadableRequest", &[], false),
            "{case}"
        );
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §opt-ins
    let wildcard_image_name = send(
        &state,
        &client(),
        post_value(
            EVALUATE,
            &package_request(serde_json::json!({
                "OptIns": { "KillBeforeOperation": { "Processes": ["git*"] } },
            })),
        ),
    )
    .await;
    wildcard_image_name.assert_error(400, "BadRequest");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
// `BadRequest` wins over every outcome of the section of an endpoint, so a request the broker read as well-formed and
// the evaluator refuses all the same met a broker failure that no other code names.
#[tokio::test]
async fn a_request_the_evaluator_refuses_once_the_broker_read_it_is_internal_error() {
    let connection = super::Connection {
        state: Arc::new(state_with_policy(ALLOW_ALL, "")),
        client: client(),
    };
    let body = serde_json::to_vec(&package_request(serde_json::json!({}))).expect("the request serializes");
    let read = crate::v2::wire::read_evaluation_request(&body).expect("a well-formed package request");
    let mut request = crate::v2::wire::evaluator_request(&read);
    // No package request the broker reads has an empty package id.
    request.package.id = String::new();

    let Err(refused) = connection.decide_read(request) else {
        panic!("the evaluator decides no request with an empty package id");
    };

    reply(*refused).await.assert_error(500, "InternalError");
}

/// What the executor of a test does next for the operation it runs.
enum Step {
    /// Reports that the manager process was launched at the given time.
    Launch(chrono::DateTime<chrono::Utc>),
    /// The manager process exits on its own with the given code.
    Exit(i32),
    /// Runs until the operation is canceled.
    RunUntilCanceled,
}

/// An executor that counts what it was asked to run and does what the test tells it.
struct ScriptedExecutor {
    runs: std::sync::atomic::AtomicUsize,
    /// What it was asked to run, in the order it was asked.
    ran: std::sync::Mutex<Vec<ExecutionContext>>,
    steps: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Step>>,
}

#[async_trait]
impl CommandExecutor for ScriptedExecutor {
    async fn execute(
        &self,
        context: &ExecutionContext,
        process_started: Option<ProcessStartedCallback>,
    ) -> anyhow::Result<ExecutionOutput> {
        self.ran
            .lock()
            .expect("no test panics with the lock")
            .push(context.clone());
        self.runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut steps = self.steps.lock().await;
        loop {
            match steps.recv().await.expect("the test dropped its steps") {
                Step::Launch(at) => process_started.as_ref().expect("launch callback")(at),
                Step::Exit(exit_code) => {
                    return Ok(ExecutionOutput {
                        exit_code,
                        ..ExecutionOutput::default()
                    });
                }
                Step::RunUntilCanceled => {
                    context.cancel_token.cancelled().await;
                    return Err(crate::executor::OperationCanceled.into());
                }
            }
        }
    }
}

/// A broker whose operations do what the test tells them.
struct Broker {
    state: Arc<BrokerState>,
    executor: Arc<ScriptedExecutor>,
    steps: tokio::sync::mpsc::UnboundedSender<Step>,
}

impl Broker {
    /// A broker whose accepted policy has `rules`, and `enforcement` as extra top-level members.
    fn with_policy(rules: &str, enforcement: &str) -> Self {
        Self::from_state(state_with_policy(rules, enforcement))
    }

    /// The broker `state` describes, with the executor of the test in place of its own.
    fn from_state(state: BrokerState) -> Self {
        let (steps, receiver) = tokio::sync::mpsc::unbounded_channel();
        let executor = Arc::new(ScriptedExecutor {
            runs: std::sync::atomic::AtomicUsize::new(0),
            ran: std::sync::Mutex::new(Vec::new()),
            steps: tokio::sync::Mutex::new(receiver),
        });
        let state = Arc::new(BrokerState {
            executor: Arc::clone(&executor) as Arc<dyn CommandExecutor>,
            ..state
        });

        Self { state, executor, steps }
    }

    fn step(&self, step: Step) {
        self.steps.send(step).expect("the executor is gone");
    }

    /// The number of operations the executor was asked to run, once every task that can run has run.
    async fn runs(&self) -> usize {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        self.executor.runs.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Sends an execution request for `request` that must start an operation, and returns the response.
    async fn start(&self, request: &serde_json::Value) -> Reply {
        let reply = send(&self.state, &client(), post_value(EXECUTE, request)).await;
        assert_eq!(reply.status, 200, "{reply:?}");
        assert!(reply.body["OperationId"].is_string(), "{reply:?}");
        reply
    }

    /// Asks for the status of the operation until it is `status`, and returns that response.
    async fn wait_for(&self, operation_id: &str, status: &str) -> Reply {
        let reached = async {
            loop {
                let reply = send(&self.state, &client(), get(&status_path(operation_id))).await;
                assert_eq!(reply.status, 200, "{reply:?}");
                if reply.body["Status"] == status {
                    return reply;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), reached)
            .await
            .unwrap_or_else(|_| panic!("the operation never became {status}"))
    }
}

/// An execution request for [`package_request`] with `members` added or replaced.
fn execution_request(request_id: &str, members: serde_json::Value) -> serde_json::Value {
    let mut request = package_request(members);
    request["RequestId"] = serde_json::json!(request_id);
    request
}

fn operation_id(reply: &Reply) -> &str {
    reply.body["OperationId"].as_str().expect("OperationId is a string")
}

fn status_path(operation_id: &str) -> String {
    format!("/v2/operations/{operation_id}")
}

fn cancel_path(operation_id: &str) -> String {
    format!("/v2/operations/{operation_id}/cancel")
}

/// The members of a response without `absent`, which the contract lets the broker leave out.
fn members_without<'a>(reply: &'a Reply, absent: &str) -> Vec<&'a str> {
    let mut members = reply.members();
    members.retain(|member| *member != absent);
    members
}

fn timestamp(reply: &Reply, member: &str) -> chrono::DateTime<chrono::Utc> {
    let text = reply.body[member]
        .as_str()
        .unwrap_or_else(|| panic!("{member} is a string"));
    assert!(text.ends_with('Z'), "{member} is written with the offset Z: {text}");
    chrono::DateTime::parse_from_rfc3339(text)
        .unwrap_or_else(|_| panic!("{member} is a timestamp"))
        .to_utc()
}

fn at(seconds: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(1_800_000_000 + seconds, 0).expect("timestamp")
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §execute
#[tokio::test]
async fn an_allowed_execution_starts_an_operation_and_names_it() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    let before = chrono::Utc::now();

    let reply = broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;

    let after = chrono::Utc::now();
    assert_eq!(reply.content_type.as_deref(), Some("application/json"), "{reply:?}");
    assert_eq!(
        members_without(&reply, "EventPipe"),
        ["Decision", "EvaluatedAt", "OperationId", "Policy", "Status"],
        "{reply:?}"
    );
    assert_eq!(
        reply.body["Decision"],
        serde_json::json!({
            "Outcome": "Allow",
            "Check": "AllowRules",
            "Rules": [{ "Id": "allow-all", "Reason": "anything goes" }],
            "OptIns": [],
            "Audited": false,
        })
    );
    assert_eq!(
        reply.body["Policy"],
        serde_json::json!({ "Id": "corp-baseline", "Revision": 3 })
    );
    assert!(
        (before..=after).contains(&timestamp(&reply, "EvaluatedAt")),
        "{reply:?}"
    );
    // The manager process has not been launched.
    assert_eq!(reply.body["Status"], "Starting");
    // An identifier is 1 to 128 ASCII letters, digits, `.`, `_`, `:` and `-`, and starts with a letter or digit.
    let operation_id = operation_id(&reply);
    assert!((1..=128).contains(&operation_id.len()), "{reply:?}");
    assert!(
        operation_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte)),
        "{reply:?}"
    );
    assert!(operation_id.as_bytes()[0].is_ascii_alphanumeric(), "{reply:?}");
    if let Some(event_pipe) = reply.body.get("EventPipe") {
        let event_pipe = event_pipe.as_str().expect("EventPipe is a string");
        assert!((1..=256).contains(&event_pipe.len()), "{reply:?}");
        assert!(
            event_pipe
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
            "{reply:?}"
        );
    }
    assert_eq!(broker.runs().await, 1);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §execute
#[tokio::test]
async fn a_denied_execution_starts_no_operation_and_leaves_its_request_id_unused() {
    let broker = Broker::with_policy("[]", "");

    let denied = send(
        &broker.state,
        &client(),
        post_value(EXECUTE, &execution_request("request-1", serde_json::json!({}))),
    )
    .await;

    assert_eq!(denied.status, 200, "{denied:?}");
    assert_eq!(denied.members(), ["Decision", "EvaluatedAt", "Policy"], "{denied:?}");
    assert_eq!(denied.body["Decision"], decision("Deny", "DefaultDeny", &[], false));

    // The request id is unused, so another package request with it does not conflict.
    let other = execution_request(
        "request-1",
        serde_json::json!({ "Package": { "Id": "Git.Git", "Version": "2.46.0" } }),
    );
    let reply = send(&broker.state, &client(), post_value(EXECUTE, &other)).await;
    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(reply.members(), ["Decision", "EvaluatedAt", "Policy"], "{reply:?}");
    assert_eq!(broker.runs().await, 0);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §execute
#[tokio::test]
async fn an_execution_without_an_accepted_policy_is_policy_unavailable() {
    for policy_file in [None, Some(format_1_document("legacy", 3))] {
        let broker = Broker::from_state(state_with_policy_file(policy_file.as_deref()));

        let reply = send(
            &broker.state,
            &client(),
            post_value(EXECUTE, &execution_request("request-1", serde_json::json!({}))),
        )
        .await;

        reply.assert_error(503, "PolicyUnavailable");
        assert_eq!(broker.runs().await, 0);
    }
}

/// The broker of `broker` once it holds no accepted policy, with the operations it held.
fn without_policy(broker: &Broker) -> Arc<BrokerState> {
    Arc::new(BrokerState {
        operations: broker.state.operations.clone(),
        ..state()
    })
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §execute
#[tokio::test]
async fn an_equal_execution_request_with_a_used_request_id_replays_the_response_with_the_current_status() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    let first = broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;
    broker.step(Step::Launch(at(0)));
    broker.wait_for(operation_id(&first), "Running").await;

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §equal-requests
    // The same members with equal values in another key order are an equal request.
    let reordered = r#"{
        "Elevation": "NonElevated",
        "Package": { "Version": "2.45.1", "Id": "Git.Git" },
        "RequestId": "request-1",
        "Source": { "Name": "winget" },
        "Manager": "Winget",
        "Operation": "Install"
    }"#;
    let replay = send(&broker.state, &client(), post_json(EXECUTE, reordered)).await;

    assert_eq!(replay.status, 200, "{replay:?}");
    assert_eq!(replay.members(), first.members(), "{replay:?}");
    for member in ["Decision", "Policy", "EvaluatedAt", "OperationId"] {
        assert_eq!(replay.body[member], first.body[member], "{member}");
    }
    assert_eq!(replay.body.get("EventPipe"), first.body.get("EventPipe"));
    assert_eq!(replay.body["Status"], "Running");
    assert_eq!(broker.runs().await, 1);

    // The replay comes before the outcome of a broker that holds no accepted policy.
    let replay = send(&without_policy(&broker), &client(), post_json(EXECUTE, reordered)).await;
    assert_eq!(replay.status, 200, "{replay:?}");
    assert_eq!(replay.body["OperationId"], first.body["OperationId"]);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §execute
#[tokio::test]
async fn an_unequal_execution_request_with_a_used_request_id_is_request_id_conflict() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;

    for unequal in [
        serde_json::json!({ "Package": { "Id": "Git.Git", "Version": "2.46.0" } }),
        // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §equal-requests
        // A request with `OptIns` does not have the same members as one without it.
        serde_json::json!({ "OptIns": {} }),
    ] {
        let request = execution_request("request-1", unequal);

        let reply = send(&broker.state, &client(), post_value(EXECUTE, &request)).await;
        reply.assert_error(409, "RequestIdConflict");

        // The conflict comes before the outcome of a broker that holds no accepted policy.
        let reply = send(&without_policy(&broker), &client(), post_value(EXECUTE, &request)).await;
        reply.assert_error(409, "RequestIdConflict");
    }
    assert_eq!(broker.runs().await, 1);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §status
#[tokio::test]
async fn a_status_response_follows_an_operation_to_its_end() {
    for (exit_code, terminal) in [(0, "Completed"), (3, "Failed")] {
        let broker = Broker::with_policy(ALLOW_ALL, "");
        let started = broker
            .start(&execution_request("request-1", serde_json::json!({})))
            .await;
        let operation_id = operation_id(&started);

        let starting = broker.wait_for(operation_id, "Starting").await;
        assert_eq!(starting.content_type.as_deref(), Some("application/json"));
        assert_eq!(members_without(&starting, "Message"), ["Status"], "{starting:?}");

        broker.step(Step::Launch(at(5)));
        let running = broker.wait_for(operation_id, "Running").await;
        assert_eq!(
            members_without(&running, "Message"),
            ["StartedAt", "Status"],
            "{running:?}"
        );
        assert_eq!(timestamp(&running, "StartedAt"), at(5));

        let before = chrono::Utc::now();
        broker.step(Step::Exit(exit_code));
        let ended = broker.wait_for(operation_id, terminal).await;
        let after = chrono::Utc::now();
        assert_eq!(
            members_without(&ended, "Message"),
            ["CompletedAt", "ExitCode", "StartedAt", "Status"],
            "{ended:?}"
        );
        assert_eq!(timestamp(&ended, "StartedAt"), at(5));
        assert_eq!(ended.body["ExitCode"], exit_code);
        assert!(
            (before - chrono::TimeDelta::seconds(1)..=after).contains(&timestamp(&ended, "CompletedAt")),
            "{ended:?}"
        );
    }
}

/// A client that runs as the user of the test process from another executable.
struct OtherExecutable {
    process: std::process::Child,
    client: PipeClient,
}

impl OtherExecutable {
    fn start() -> Self {
        // The command interpreter waits for the input the test never writes.
        let process = std::process::Command::new("cmd.exe")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("start another process");
        let client = PipeClient::from_process_id_for_identity(process.id()).expect("capture the other process");

        Self { process, client }
    }
}

impl Drop for OtherExecutable {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §operations
#[tokio::test]
async fn a_status_or_cancel_request_for_an_operation_the_broker_does_not_hold_for_its_owner_is_operation_not_found() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    let started = broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;
    let operation_id = operation_id(&started);
    let other = OtherExecutable::start();
    assert_ne!(other.client.executable_path(), client().executable_path());

    // An operation of another owner.
    for request in [get(&status_path(operation_id)), post(&cancel_path(operation_id))] {
        let reply = send(&broker.state, &other.client, request).await;
        reply.assert_error(404, "OperationNotFound");
    }
    // The cancel request of another owner left the operation as it was.
    broker.wait_for(operation_id, "Starting").await;

    // An operation the broker never started, and a path segment that is not an identifier.
    for unknown in ["op-unknown", "-op"] {
        for request in [get(&status_path(unknown)), post(&cancel_path(unknown))] {
            let reply = send(&broker.state, &client(), request).await;
            reply.assert_error(404, "OperationNotFound");
        }
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §operations
#[tokio::test]
async fn a_request_id_belongs_to_its_owner() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    let started = broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;
    let other = OtherExecutable::start();

    // Another package request with the same id from another owner neither conflicts nor replays.
    let request = execution_request(
        "request-1",
        serde_json::json!({ "Package": { "Id": "Git.Git", "Version": "2.46.0" } }),
    );
    let reply = send(&broker.state, &other.client, post_value(EXECUTE, &request)).await;

    assert_eq!(reply.status, 200, "{reply:?}");
    assert!(reply.body["OperationId"].is_string(), "{reply:?}");
    assert_ne!(reply.body["OperationId"], started.body["OperationId"]);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §cancel
#[tokio::test]
async fn a_cancel_request_makes_an_operation_canceling_and_changes_nothing_once_it_ended() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    let started = broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;
    let operation_id = operation_id(&started);
    broker.step(Step::Launch(at(0)));
    broker.wait_for(operation_id, "Running").await;

    let canceling = send(&broker.state, &client(), post(&cancel_path(operation_id))).await;

    assert_eq!(canceling.status, 200, "{canceling:?}");
    assert_eq!(canceling.content_type.as_deref(), Some("application/json"));
    assert_eq!(canceling.body, serde_json::json!({ "Status": "Canceling" }));
    assert_eq!(
        send(&broker.state, &client(), get(&status_path(operation_id)))
            .await
            .body["Status"],
        "Canceling"
    );

    // The broker ends the operation, which the manager process did not do on its own.
    broker.step(Step::RunUntilCanceled);
    let canceled = broker.wait_for(operation_id, "Canceled").await;
    assert_eq!(
        members_without(&canceled, "Message"),
        ["CompletedAt", "StartedAt", "Status"],
        "{canceled:?}"
    );

    let again = send(&broker.state, &client(), post(&cancel_path(operation_id))).await;
    assert_eq!(again.status, 200, "{again:?}");
    assert_eq!(again.body, serde_json::json!({ "Status": "Canceled" }));
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §cancel
#[tokio::test]
async fn a_cancel_request_for_an_ended_operation_answers_its_terminal_status() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    let started = broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;
    let operation_id = operation_id(&started);
    broker.step(Step::Launch(at(0)));
    broker.step(Step::Exit(0));
    broker.wait_for(operation_id, "Completed").await;

    let reply = send(&broker.state, &client(), post(&cancel_path(operation_id))).await;

    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(reply.body, serde_json::json!({ "Status": "Completed" }));
    broker.wait_for(operation_id, "Completed").await;
}

/// A 1.x request with the id `request_id`.
fn request_1_x(request_id: &str) -> now_policy_api::PackageRequest {
    use now_policy_api as api;

    api::PackageRequest {
        request_kind: api::PackageRequestKind,
        request_version: api::API_VERSION_STR.into(),
        request_id: api::ResourceId::from(request_id),
        created_at: chrono::Utc::now(),
        operation: api::Operation::Install,
        manager: api::ManagerName::Winget,
        source: api::RequestSource {
            name: "winget".to_owned(),
            url: None,
        },
        package: api::RequestPackage {
            id: api::PackageIdentifier("Git.Git".to_owned()),
            version: None,
            architecture: None,
            channel: None,
        },
        options: api::RequestOptions {
            scope: None,
            interactive: false,
            skip_hash_check: false,
            pre_release: false,
            custom_install_location: None,
            custom_parameters: Vec::new(),
            pre_operation_command: None,
            post_operation_command: None,
            kill_before_operation: Vec::new(),
            uninstall_previous: false,
            no_upgrade: false,
        },
        client: api::ClientContext {
            transport: api::Transport::HttpNamedPipe,
            requested_elevation: api::Elevation::Standard,
            effective_user: client().user_sid().to_string(),
            client_executable_path: client().executable_path().display().to_string(),
            client_version: "1.0.0".to_owned(),
        },
        include_command_preview: false,
        capture_output: false,
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §operations
#[tokio::test]
async fn an_operation_of_the_1_x_routes_is_not_one_a_2_0_request_names_or_replays() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    let request = request_1_x("request-1");
    let owner_key = format!(
        "{}|{}",
        request.client.effective_user.to_lowercase(),
        request.client.client_executable_path.to_lowercase()
    );
    let (operation_1_x, _) = broker
        .state
        .tracker
        .register(&owner_key, &request, now_policy_api::ResourceId::from("op-1-x"))
        .expect("register the 1.x operation");

    for request in [
        get(&status_path(operation_1_x.as_ref())),
        post(&cancel_path(operation_1_x.as_ref())),
    ] {
        let reply = send(&broker.state, &client(), request).await;
        reply.assert_error(404, "OperationNotFound");
    }

    // The id of the 1.x request neither conflicts with nor replays an execution request.
    let started = broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;
    assert_ne!(operation_id(&started), operation_1_x.as_ref());

    // oracle: mutant holding the operations of both encodings in the tracker of the 1.x routes
    assert!(broker.state.tracker.get(operation_id(&started)).is_none());
    assert!(
        broker
            .state
            .tracker
            .get_for_owner(operation_id(&started), &owner_key)
            .is_none()
    );
}

/// An execution request to uninstall the package `id` through WinGet.
fn uninstall(id: &str) -> serde_json::Value {
    execution_request(
        "request-1",
        serde_json::json!({ "Operation": "Uninstall", "Package": { "Id": id } }),
    )
}

/// Checks that the operation `started` names ended `Failed` without running a step.
async fn assert_failed_without_a_step(broker: &Broker, started: &Reply) {
    let failed = broker.wait_for(operation_id(started), "Failed").await;

    assert_eq!(
        members_without(&failed, "Message"),
        ["CompletedAt", "Status"],
        "{failed:?}"
    );
    assert_eq!(broker.runs().await, 0);
}

// oracle: mutant running an allowed uninstall that names the Devolutions Agent found installed when its operation
// starts, or an allowed uninstall through WinGet when the product code of the installed Agent cannot be read by then
#[tokio::test]
async fn an_allowed_uninstall_found_protected_when_its_operation_starts_ends_failed_without_a_step() {
    thread_local! {
        /// How many times the broker of a case read the product code of the installed Devolutions Agent.
        static READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    // The first read of a broker, which answering the request makes, finds no installed Agent, so the request is no
    // protected uninstall.
    // The next one, which starting the operation makes, finds what the case says.
    let cases: [(&str, AgentProductCode, &str); 2] = [
        (
            "an Agent installed in the meantime",
            || match READS.replace(READS.get() + 1) {
                0 => Ok(None),
                _ => AGENT_PRODUCT_CODE(),
            },
            "{0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b}",
        ),
        (
            "a product code the broker cannot read any more",
            || match READS.replace(READS.get() + 1) {
                0 => Ok(None),
                _ => anyhow::bail!("the registry cannot be read"),
            },
            "Git.Git",
        ),
    ];

    for (case, agent_product_code, id) in cases {
        READS.set(0);
        let broker = Broker::from_state(BrokerState {
            agent_product_code,
            ..state_with_policy(ALLOW_ALL, "")
        });

        let started = broker.start(&uninstall(id)).await;

        assert_eq!(started.body["Decision"]["Outcome"], "Allow", "{case}");
        assert_failed_without_a_step(&broker, &started).await;
    }
}

// oracle: mutant refusing every uninstall as one of the Devolutions Agent
#[tokio::test]
async fn an_allowed_uninstall_of_another_package_runs() {
    let broker = Broker::with_policy(ALLOW_ALL, "");

    let started = broker.start(&uninstall("Git.Git")).await;

    broker.step(Step::Launch(at(0)));
    broker.wait_for(operation_id(&started), "Running").await;
    assert_eq!(broker.runs().await, 1);
}

// oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §protected-package
#[tokio::test]
async fn an_allowed_uninstall_through_another_manager_than_winget_runs_while_the_product_code_cannot_be_read() {
    let broker = Broker::from_state(BrokerState {
        agent_product_code: UNREADABLE_PRODUCT_CODE,
        ..state_with_policy(ALLOW_ALL, "")
    });

    let started = broker
        .start(&execution_request("request-1", npm_uninstall("left-pad")))
        .await;

    broker.step(Step::Launch(at(0)));
    broker.wait_for(operation_id(&started), "Running").await;
    assert_eq!(broker.runs().await, 1);
}

/// A read of the product code of the installed Devolutions Agent that finds no Agent installed from its MSI package.
const NO_PRODUCT_CODE: AgentProductCode = || Ok(None);

/// A read of the product code of the installed Devolutions Agent that fails.
const UNREADABLE_PRODUCT_CODE: AgentProductCode = || anyhow::bail!("the registry cannot be read");

/// The members of a package request for the package `id` of Chocolatey.
fn chocolatey(operation: &str, id: &str) -> serde_json::Value {
    serde_json::json!({
        "Operation": operation,
        "Manager": "Chocolatey",
        "Source": { "Name": "chocolatey" },
        "Package": { "Id": id },
    })
}

/// The members of a package request to uninstall the package `id` of WinGet.
fn winget_uninstall(id: &str) -> serde_json::Value {
    serde_json::json!({ "Operation": "Uninstall", "Package": { "Id": id } })
}

/// The members of a package request to uninstall the package `id` of npm.
fn npm_uninstall(id: &str) -> serde_json::Value {
    serde_json::json!({
        "Operation": "Uninstall",
        "Manager": "Npm",
        "Source": { "Name": "npm" },
        "Package": { "Id": id },
    })
}

fn with_uninstall_previous(mut members: serde_json::Value) -> serde_json::Value {
    members["OptIns"] = serde_json::json!({ "UninstallPrevious": {} });
    members
}

// oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §protected-package
#[tokio::test]
async fn an_evaluation_or_execution_request_that_is_a_protected_uninstall_is_protected_package() {
    let cases: [(&str, AgentProductCode, serde_json::Value); 13] = [
        (
            "an uninstall of the WinGet id of the Agent",
            NO_PRODUCT_CODE,
            winget_uninstall("Devolutions.Agent"),
        ),
        (
            "the WinGet id in another case",
            NO_PRODUCT_CODE,
            winget_uninstall("devolutions.AGENT"),
        ),
        (
            "the WinGet id before the first `#`",
            NO_PRODUCT_CODE,
            winget_uninstall("Devolutions.Agent#main"),
        ),
        (
            "the WinGet id before the last `@`",
            NO_PRODUCT_CODE,
            winget_uninstall("Devolutions.Agent@2026.1.0"),
        ),
        (
            "the WinGet id before the last `@` of what the first `#` leaves",
            NO_PRODUCT_CODE,
            winget_uninstall("Devolutions.Agent@1#a@b#c"),
        ),
        (
            "an uninstall of the Chocolatey id of the Agent",
            NO_PRODUCT_CODE,
            chocolatey("Uninstall", "devo-agent"),
        ),
        (
            "the Chocolatey id in another case before an `@`",
            NO_PRODUCT_CODE,
            chocolatey("Uninstall", "Devo-Agent@2026.1.0"),
        ),
        (
            "a WinGet id that contains the product code in another case",
            AGENT_PRODUCT_CODE,
            winget_uninstall("ARP/Machine/X64/{0F2A6B3C-4D5E-4F60-8A9B-0C1D2E3F4A5B}"),
        ),
        (
            "an install of the Agent with UninstallPrevious",
            NO_PRODUCT_CODE,
            with_uninstall_previous(serde_json::json!({ "Package": { "Id": "Devolutions.Agent" } })),
        ),
        (
            "an update of the Agent with UninstallPrevious",
            NO_PRODUCT_CODE,
            with_uninstall_previous(chocolatey("Update", "devo-agent")),
        ),
        (
            "an uninstall of another package through WinGet while the product code cannot be read",
            UNREADABLE_PRODUCT_CODE,
            winget_uninstall("Git.Git"),
        ),
        (
            "an install of another package through WinGet with UninstallPrevious while the product code cannot be read",
            UNREADABLE_PRODUCT_CODE,
            with_uninstall_previous(serde_json::json!({})),
        ),
        (
            "an uninstall of the Chocolatey id of the Agent while the product code cannot be read",
            UNREADABLE_PRODUCT_CODE,
            chocolatey("Uninstall", "devo-agent"),
        ),
    ];

    for (case, agent_product_code, members) in cases {
        for (path, request) in [
            (EVALUATE, package_request(members.clone())),
            (EXECUTE, execution_request("request-1", members.clone())),
        ] {
            // In audit mode, the policy denies no request that the broker reads.
            let broker = Broker::from_state(BrokerState {
                agent_product_code,
                ..state_with_policy("[]", AUDIT_MODE)
            });

            let reply = send(&broker.state, &client(), post_value(path, &request)).await;

            assert_eq!(reply.body["Code"], "ProtectedPackage", "{case} at {path}: {reply:?}");
            reply.assert_error(422, "ProtectedPackage");
            assert_eq!(broker.runs().await, 0, "{case} at {path}");
        }
    }
}

// oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §protected-package
#[tokio::test]
async fn a_request_that_is_no_protected_uninstall_is_evaluated() {
    let cases: [(&str, AgentProductCode, serde_json::Value); 13] = [
        (
            "an install of the Agent while the product code cannot be read",
            UNREADABLE_PRODUCT_CODE,
            serde_json::json!({ "Package": { "Id": "Devolutions.Agent" } }),
        ),
        (
            "an update of the Agent while the product code cannot be read",
            UNREADABLE_PRODUCT_CODE,
            chocolatey("Update", "devo-agent"),
        ),
        (
            "an uninstall of another package",
            AGENT_PRODUCT_CODE,
            winget_uninstall("Git.Git"),
        ),
        (
            "an uninstall of the WinGet id of the Agent through Chocolatey",
            NO_PRODUCT_CODE,
            chocolatey("Uninstall", "Devolutions.Agent"),
        ),
        (
            "an uninstall of the Chocolatey id of the Agent through WinGet",
            NO_PRODUCT_CODE,
            winget_uninstall("devo-agent"),
        ),
        (
            "an uninstall of an id that goes on after the WinGet id of the Agent",
            NO_PRODUCT_CODE,
            winget_uninstall("Devolutions.Agent.Tools"),
        ),
        (
            "an uninstall of an id that has the WinGet id of the Agent after a `#`",
            NO_PRODUCT_CODE,
            winget_uninstall("other#Devolutions.Agent"),
        ),
        (
            "an uninstall through Chocolatey of an id that contains the product code",
            AGENT_PRODUCT_CODE,
            chocolatey("Uninstall", "{0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b}"),
        ),
        (
            "an uninstall of a WinGet id that contains the product code without its hyphens",
            AGENT_PRODUCT_CODE,
            winget_uninstall("{0f2a6b3c4d5e4f608a9b0c1d2e3f4a5b}"),
        ),
        (
            "an uninstall of a WinGet id that contains a product code while no Agent is installed",
            NO_PRODUCT_CODE,
            winget_uninstall("{0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b}"),
        ),
        (
            "an uninstall of another package through WinGet while no Agent is installed",
            NO_PRODUCT_CODE,
            winget_uninstall("Git.Git"),
        ),
        (
            "an uninstall of another package through npm while the product code cannot be read",
            UNREADABLE_PRODUCT_CODE,
            npm_uninstall("left-pad"),
        ),
        (
            "an uninstall of another package through Chocolatey while the product code cannot be read",
            UNREADABLE_PRODUCT_CODE,
            chocolatey("Uninstall", "git"),
        ),
    ];

    for (case, agent_product_code, members) in cases {
        let state = Arc::new(BrokerState {
            agent_product_code,
            ..state_with_policy("[]", AUDIT_MODE)
        });

        let reply = send(&state, &client(), post_value(EVALUATE, &package_request(members))).await;

        assert_eq!(reply.status, 200, "{case}: {reply:?}");
        assert_eq!(
            reply.members(),
            ["Decision", "EvaluatedAt", "Policy"],
            "{case}: {reply:?}"
        );
    }
}

// oracle: mutant reading the product code of the installed Devolutions Agent for a request that removes no package
#[tokio::test]
async fn a_request_that_removes_no_package_reads_no_product_code() {
    let broker = Broker::from_state(BrokerState {
        agent_product_code: || panic!("the broker read the product code"),
        ..state_with_policy(ALLOW_ALL, "")
    });

    let evaluated = send(
        &broker.state,
        &client(),
        post_value(EVALUATE, &package_request(serde_json::json!({}))),
    )
    .await;
    assert_eq!(evaluated.status, 200, "{evaluated:?}");
    broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;
    start_bypass(&broker, TOKEN, &bypass_request("request-1", serde_json::json!({}))).await;
}

// oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §evaluate
#[tokio::test]
async fn protected_package_comes_before_the_other_outcomes_of_an_evaluation() {
    // A broker without an accepted policy answers a request that is no protected uninstall `PolicyUnavailable`.
    let without_policy = Arc::new(state());
    let reply = send(
        &without_policy,
        &client(),
        post_value(EVALUATE, &package_request(winget_uninstall("Devolutions.Agent"))),
    )
    .await;
    reply.assert_error(422, "ProtectedPackage");

    // An allowed request with a command for an elevated run is `NotRunnable` when it is no protected uninstall.
    let allowing = Arc::new(state_with_policy(ALLOW_WITH_OPT_INS, ""));
    let uninstall_with_a_command = |id: &str| {
        let mut members = elevated_with_a_command();
        members["Operation"] = serde_json::json!("Uninstall");
        members["Package"] = serde_json::json!({ "Id": id });
        post_value(EVALUATE, &package_request(members))
    };
    let other = send(&allowing, &client(), uninstall_with_a_command("Git.Git")).await;
    let agent = send(&allowing, &client(), uninstall_with_a_command("Devolutions.Agent")).await;
    assert_eq!(other.body["Code"], "NotRunnable", "{other:?}");
    agent.assert_error(422, "ProtectedPackage");
}

// oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §execute
#[tokio::test]
async fn protected_package_comes_after_a_used_request_id_and_before_the_other_outcomes_of_an_execution() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    let first = broker.start(&uninstall("Git.Git")).await;
    // The same broker once it cannot read the product code of the installed Agent: every request that removes a
    // package through WinGet is a protected uninstall then.
    let unreadable = Arc::new(BrokerState {
        operations: broker.state.operations.clone(),
        agent_product_code: UNREADABLE_PRODUCT_CODE,
        ..state_with_policy(ALLOW_ALL, "")
    });

    let replay = send(&unreadable, &client(), post_value(EXECUTE, &uninstall("Git.Git"))).await;
    let conflict = send(
        &unreadable,
        &client(),
        post_value(EXECUTE, &uninstall("Devolutions.Agent")),
    )
    .await;
    let mut with_an_unused_id = uninstall("Git.Git");
    with_an_unused_id["RequestId"] = serde_json::json!("request-2");
    let protected = send(&unreadable, &client(), post_value(EXECUTE, &with_an_unused_id)).await;

    assert_eq!(replay.status, 200, "{replay:?}");
    assert_eq!(replay.body["OperationId"], first.body["OperationId"]);
    conflict.assert_error(409, "RequestIdConflict");
    protected.assert_error(422, "ProtectedPackage");
    assert_eq!(broker.runs().await, 1);

    // A broker without an accepted policy answers a request that is no protected uninstall `PolicyUnavailable`.
    let without_policy = Broker::from_state(state());
    let before_the_policy = send(
        &without_policy.state,
        &client(),
        post_value(EXECUTE, &uninstall("Devolutions.Agent")),
    )
    .await;
    before_the_policy.assert_error(422, "ProtectedPackage");

    // An allowed request with a command for an elevated run is `NotRunnable` when it is no protected uninstall.
    let allowing = Broker::with_policy(ALLOW_WITH_OPT_INS, "");
    let uninstall_with_a_command = |id: &str| {
        let mut members = elevated_with_a_command();
        members["Operation"] = serde_json::json!("Uninstall");
        members["Package"] = serde_json::json!({ "Id": id });
        post_value(EXECUTE, &execution_request("request-1", members))
    };
    let other = send(&allowing.state, &client(), uninstall_with_a_command("Git.Git")).await;
    let agent = send(
        &allowing.state,
        &client(),
        uninstall_with_a_command("Devolutions.Agent"),
    )
    .await;
    assert_eq!(other.body["Code"], "NotRunnable", "{other:?}");
    agent.assert_error(422, "ProtectedPackage");
    assert_eq!(allowing.runs().await, 0);
}

// oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §execute
#[tokio::test]
async fn a_protected_uninstall_starts_no_operation_and_leaves_its_request_id_unused() {
    let broker = Broker::with_policy(ALLOW_ALL, "");

    let protected = send(
        &broker.state,
        &client(),
        post_value(EXECUTE, &uninstall("Devolutions.Agent")),
    )
    .await;

    protected.assert_error(422, "ProtectedPackage");
    assert_eq!(broker.runs().await, 0);
    // The request id is unused, so another package request with it starts an operation and does not conflict.
    broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;
    assert_eq!(broker.runs().await, 1);
}

const MANAGEMENT: &str = "/v2/policy/management";

/// A broker that reads `file` as its policy file.
fn broker_reading(file: &Arc<TestPolicyFile>) -> Arc<BrokerState> {
    Arc::new(BrokerState {
        policy_store: file.store(),
        ..state()
    })
}

/// The policy management state the broker reports, checked to be alone in its response.
async fn management(state: &Arc<BrokerState>) -> serde_json::Value {
    let reply = send(state, &client(), get(MANAGEMENT)).await;

    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(reply.content_type.as_deref(), Some("application/json"), "{reply:?}");
    assert_eq!(reply.members(), ["Management"], "{reply:?}");
    reply.body["Management"].clone()
}

fn members_of(object: &serde_json::Value) -> Vec<&str> {
    let mut members: Vec<&str> = object
        .as_object()
        .expect("a JSON object")
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    members
}

/// The store token of a policy management state, checked against the domain of store tokens.
fn store_token(management: &serde_json::Value) -> &str {
    let token = management["StoreToken"].as_str().expect("StoreToken is a string");
    assert!((1..=512).contains(&token.len()), "{token}");
    assert!(
        token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._~:-".contains(&byte)),
        "{token}"
    );
    assert!(token.as_bytes()[0].is_ascii_alphanumeric(), "{token}");
    token
}

/// A document that has the one defect of a key the policy contract does not define, at `/Extra`.
fn document_with_an_unknown_key(id: &str, revision: u32) -> String {
    document_with(id, revision, "[]", r#""Extra": 1,"#)
}

fn unknown_key_errors() -> serde_json::Value {
    serde_json::json!([{ "Code": "UnknownKey", "Pointer": "/Extra" }])
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[tokio::test]
async fn the_management_state_of_an_accepted_policy_is_active_with_the_text_of_the_file() {
    let text = document("corp-baseline", 3);
    let state = broker_reading(&TestPolicyFile::holding(Some(&text)));

    let management = management(&state).await;

    assert_eq!(
        members_of(&management),
        ["Document", "Path", "State", "StoreToken"],
        "{management}"
    );
    assert_eq!(management["State"], "Active");
    assert_eq!(management["Document"], text);
    assert!(!management["Path"].as_str().expect("Path is a string").is_empty());
    store_token(&management);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[tokio::test]
async fn the_management_state_without_a_policy_file_is_missing() {
    let state = broker_reading(&TestPolicyFile::holding(None));

    let management = management(&state).await;

    assert_eq!(members_of(&management), ["Path", "State", "StoreToken"], "{management}");
    assert_eq!(management["State"], "Missing");
    store_token(&management);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[tokio::test]
async fn the_management_state_of_a_file_that_is_not_a_valid_document_is_invalid_with_its_errors() {
    let state = broker_reading(&TestPolicyFile::holding(Some(&document_with_an_unknown_key(
        "corp-baseline",
        3,
    ))));

    let management = management(&state).await;

    assert_eq!(
        members_of(&management),
        ["Errors", "InvalidReason", "Path", "State", "StoreToken"],
        "{management}"
    );
    assert_eq!(management["State"], "Invalid");
    assert_eq!(management["InvalidReason"], "InvalidDocument");
    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §errors
    assert_eq!(management["Errors"], unknown_key_errors());
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
#[tokio::test]
async fn the_management_state_of_a_file_the_broker_cannot_write_has_a_read_only_reason() {
    let state = broker_reading(&TestPolicyFile::read_only(&document("corp-baseline", 3)));

    let management = management(&state).await;

    assert_eq!(
        members_of(&management),
        ["Document", "Path", "ReadOnlyReason", "State", "StoreToken"],
        "{management}"
    );
    assert_eq!(management["ReadOnlyReason"], "UnsafePath");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §validation
#[tokio::test]
async fn a_validation_reports_the_policy_errors_of_the_document_and_changes_nothing() {
    let held = document("corp-baseline", 3);
    let file = TestPolicyFile::holding(Some(&held));
    let state = broker_reading(&file);
    let before = management(&state).await;

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §errors
    for (text, errors) in [
        (document("other", 1), serde_json::json!([])),
        // A document is valid whatever the accepted policy is, so a lower revision of it has no error.
        (document("corp-baseline", 2), serde_json::json!([])),
        (
            "{".to_owned(),
            serde_json::json!([{ "Code": "MalformedDocument", "Pointer": "" }]),
        ),
        (document_with_an_unknown_key("other", 1), unknown_key_errors()),
    ] {
        let reply = send(
            &state,
            &client(),
            post_value(VALIDATE, &serde_json::json!({ "Document": text })),
        )
        .await;

        assert_eq!(reply.status, 200, "{reply:?}");
        assert_eq!(reply.content_type.as_deref(), Some("application/json"), "{reply:?}");
        assert_eq!(reply.body, serde_json::json!({ "Errors": errors }), "{text}");
    }

    assert_eq!(file.content().as_deref(), Some(held.as_bytes()));
    assert_eq!(management(&state).await, before);
}

/// Sends a policy replacement from an elevated administrator.
async fn replace(state: &Arc<BrokerState>, expected_store_token: &str, text: &str) -> Reply {
    send(
        state,
        &administrator(),
        post_value(
            REPLACE,
            &serde_json::json!({ "ExpectedStoreToken": expected_store_token, "Document": text }),
        ),
    )
    .await
}

/// Checks an error response that carries the policy management state after the request, and returns that state.
#[track_caller]
fn assert_policy_state_error(reply: &Reply, status: u16, code: &str) -> serde_json::Value {
    assert_eq!(
        (reply.status, &reply.body["Code"]),
        (status, &serde_json::json!(code)),
        "{reply:?}"
    );
    assert_eq!(reply.content_type.as_deref(), Some("application/json"), "{reply:?}");
    assert_eq!(reply.members(), ["Code", "Management", "Message"], "{reply:?}");
    reply.body["Management"].clone()
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn a_replacement_writes_the_document_and_holds_it_as_the_accepted_policy() {
    for (held, text) in [
        (
            Some(document("corp-baseline", 3)),
            document_with("corp-baseline", 4, ALLOW_ALL, ""),
        ),
        // A document whose id differs from the accepted policy's may have any revision.
        (
            Some(document("corp-baseline", 3)),
            document_with("other", 1, ALLOW_ALL, ""),
        ),
        // So may any document while the broker holds no accepted policy.
        (None, document_with("corp-baseline", 1, ALLOW_ALL, "")),
        (Some("{".to_owned()), document_with("corp-baseline", 1, ALLOW_ALL, "")),
    ] {
        let file = TestPolicyFile::holding(held.as_deref());
        let state = broker_reading(&file);
        let before = management(&state).await;
        let expected_store_token = store_token(&before);

        let reply = replace(&state, expected_store_token, &text).await;

        assert_eq!(reply.status, 200, "{reply:?}");
        assert_eq!(reply.content_type.as_deref(), Some("application/json"), "{reply:?}");
        assert_eq!(reply.members(), ["Management"], "{reply:?}");
        let after = &reply.body["Management"];
        assert_eq!(after["State"], "Active");
        assert_eq!(after["Document"], text);
        assert_ne!(store_token(after), expected_store_token);
        assert_eq!(file.content().as_deref(), Some(text.as_bytes()));
        assert_eq!(&management(&state).await, after);

        // A package request evaluated after the response is evaluated against the new policy.
        let evaluation = send(
            &state,
            &client(),
            post_value(EVALUATE, &package_request(serde_json::json!({}))),
        )
        .await;
        assert_eq!(evaluation.body["Decision"]["Outcome"], "Allow", "{evaluation:?}");
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn a_replacement_with_another_store_token_than_the_current_one_is_stale_store_token() {
    let held = document("corp-baseline", 3);
    // The outcome comes before those of a file the broker cannot write and of a document that is not valid.
    for (file, text) in [
        (TestPolicyFile::holding(Some(&held)), document("corp-baseline", 4)),
        (TestPolicyFile::read_only(&held), "{".to_owned()),
    ] {
        let state = broker_reading(&file);
        let before = management(&state).await;

        let reply = replace(&state, "not-the-current-token", &text).await;

        let after = assert_policy_state_error(&reply, 409, "StaleStoreToken");
        assert_eq!(after, before);
        assert_eq!(file.content().as_deref(), Some(held.as_bytes()));
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn a_replacement_of_a_file_the_broker_cannot_write_is_policy_not_writable() {
    let held = document("corp-baseline", 3);
    // The outcome comes before that of a document that is not valid.
    for text in [document("corp-baseline", 4), "{".to_owned()] {
        let file = TestPolicyFile::read_only(&held);
        let state = broker_reading(&file);
        let before = management(&state).await;

        let reply = replace(&state, store_token(&before), &text).await;

        let after = assert_policy_state_error(&reply, 409, "PolicyNotWritable");
        assert_eq!(after["ReadOnlyReason"], "UnsafePath");
        assert_eq!(after["Document"], held);
        assert_eq!(file.content().as_deref(), Some(held.as_bytes()));
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn a_replacement_with_a_document_that_is_not_valid_is_invalid_policy() {
    let held = document("corp-baseline", 3);
    let file = TestPolicyFile::holding(Some(&held));
    let state = broker_reading(&file);
    let before = management(&state).await;

    // The outcome comes before that of a revision that is not higher.
    let reply = replace(
        &state,
        store_token(&before),
        &document_with_an_unknown_key("corp-baseline", 2),
    )
    .await;

    assert_eq!(
        (reply.status, &reply.body["Code"]),
        (422, &serde_json::json!("InvalidPolicy")),
        "{reply:?}"
    );
    assert_eq!(reply.members(), ["Code", "Errors", "Message"], "{reply:?}");
    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.policy.md §errors
    assert_eq!(reply.body["Errors"], unknown_key_errors());
    assert_eq!(file.content().as_deref(), Some(held.as_bytes()));
    assert_eq!(management(&state).await, before);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn a_replacement_with_the_id_of_the_accepted_policy_and_no_higher_revision_is_revision_not_higher() {
    let held = document("corp-baseline", 3);
    for revision in [3, 2] {
        let file = TestPolicyFile::holding(Some(&held));
        let state = broker_reading(&file);
        let before = management(&state).await;

        let reply = replace(
            &state,
            store_token(&before),
            &document_with("corp-baseline", revision, ALLOW_ALL, ""),
        )
        .await;

        let after = assert_policy_state_error(&reply, 409, "RevisionNotHigher");
        assert_eq!(after, before);
        assert_eq!(file.content().as_deref(), Some(held.as_bytes()));
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn a_replacement_the_broker_fails_to_write_is_persistence_failed() {
    let held = document("corp-baseline", 3);
    let file = TestPolicyFile::holding(Some(&held));
    let state = broker_reading(&file);
    let before = management(&state).await;
    file.fail_next_write(TestWriteFault::Refused);

    let reply = replace(&state, store_token(&before), &document("corp-baseline", 4)).await;

    reply.assert_error(500, "PersistenceFailed");
    assert_eq!(file.content().as_deref(), Some(held.as_bytes()));
    assert_eq!(management(&state).await, before);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §replacement
#[tokio::test]
async fn a_replacement_whose_written_file_does_not_hold_the_document_is_activation_failed() {
    let file = TestPolicyFile::holding(Some(&document("corp-baseline", 3)));
    let state = broker_reading(&file);
    let before = management(&state).await;
    file.fail_next_write(TestWriteFault::Garbled);

    let reply = replace(&state, store_token(&before), &document("corp-baseline", 4)).await;

    let after = assert_policy_state_error(&reply, 500, "ActivationFailed");
    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §management-state
    // The file holds bytes that are not a valid document, so the broker holds no accepted policy.
    assert_eq!(after["State"], "Invalid");
    assert_eq!(after, management(&state).await);
    let health = send(&state, &client(), get("/v2/health")).await;
    assert_eq!(health.body, serde_json::json!({ "Status": "Paused" }));
}

// oracle: mutant recording the attempt or the result of a 2.0 policy replacement as the 1.x request, or recording an
// attempt without its result, or nothing for a request whose body the broker refused
#[tokio::test]
async fn a_policy_replacement_leaves_its_attempt_and_its_result_under_its_own_request() {
    let file = TestPolicyFile::holding(Some(&document("corp-baseline", 3)));
    let state = broker_reading(&file);
    let before = management(&state).await;
    crate::audit::tests::take_events();

    let replaced = replace(&state, store_token(&before), &document("corp-baseline", 4)).await;
    let outdated = replace(&state, store_token(&before), &document("corp-baseline", 5)).await;
    let malformed = send(&state, &administrator(), post_json(REPLACE, "{")).await;

    assert_eq!(replaced.status, 200, "{replaced:?}");
    assert_policy_state_error(&outdated, 409, "StaleStoreToken");
    malformed.assert_error(400, "BadRequest");
    let records: Vec<_> = crate::audit::tests::take_events()
        .into_iter()
        .map(|entry| {
            let intent = entry
                .fields
                .iter()
                .find_map(|(field, value)| (field == "intent").then(|| value.clone()))
                .expect("an intent field");
            (entry.event_code, intent)
        })
        .collect();
    let intent = "POST /v2/policy".to_owned();
    assert_eq!(
        records,
        [
            (Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED), intent.clone()),
            (Some(agent_sysevent_codes::POLICY_CHANGE_SUCCEEDED), intent.clone()),
            (Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED), intent.clone()),
            (Some(agent_sysevent_codes::POLICY_CHANGE_FAILED), intent.clone()),
            (Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED), intent.clone()),
            (Some(agent_sysevent_codes::POLICY_WRITE_DENIED), intent),
        ]
    );
}

/// A request body the broker fails to read, as that of a client that stops sending it.
struct BrokenBody;

impl hyper::body::Body for BrokenBody {
    type Data = axum::body::Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(Some(Err(std::io::ErrorKind::UnexpectedEof.into())))
    }
}

// oracle: mutant leaving no record of a 2.0 policy replacement refused for its body, or recording it as the 1.x
// request, without its attempt or under another reason, or recording a request to another endpoint
#[tokio::test]
async fn a_policy_replacement_refused_for_its_body_leaves_its_attempt_and_its_rejection() {
    let state = Arc::new(state());
    let records = || -> Vec<_> {
        crate::audit::tests::take_events()
            .into_iter()
            .map(|entry| {
                let field = |name: &str| {
                    entry
                        .fields
                        .iter()
                        .find_map(|(field, value)| (field == name).then(|| value.clone()))
                };
                (entry.event_code, field("intent"), field("reason"))
            })
            .collect()
    };
    let intent = Some("POST /v2/policy".to_owned());

    for (case, body, status, code) in [
        (
            "too large",
            Body::from(vec![b'x'; DOCUMENT_LIMIT + 1]),
            413,
            "RequestTooLarge",
        ),
        ("not read", Body::new(BrokenBody), 400, "BadRequest"),
        ("malformed", Body::from("{"), 400, "BadRequest"),
    ] {
        records();

        let reply = send(&state, &administrator(), post_json(REPLACE, body)).await;

        reply.assert_error(status, code);
        assert_eq!(
            records(),
            [
                (Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED), intent.clone(), None),
                (
                    Some(agent_sysevent_codes::POLICY_WRITE_DENIED),
                    intent.clone(),
                    Some("request_rejected".to_owned())
                ),
            ],
            "{case}"
        );
    }

    let validation = send(&state, &administrator(), post_json(VALIDATE, "{")).await;

    validation.assert_error(400, "BadRequest");
    assert_eq!(records(), []);
}

const BYPASS_TOKEN_HEADER: &str = "x-devolutions-bypass-token";

/// A bypass token that has each kind of character a token may have.
const TOKEN: &str = "t0ken.A_b~c:d-e";

/// A bypass request for [`package_request`] with `members` added or replaced.
fn bypass_request(request_id: &str, members: serde_json::Value) -> serde_json::Value {
    execution_request(request_id, members)
}

fn without_source(mut request: serde_json::Value) -> serde_json::Value {
    request
        .as_object_mut()
        .expect("the request is an object")
        .remove("Source");
    request
}

/// A bypass request to uninstall the package `id` through `manager`.
fn bypass_uninstall(manager: &str, id: &str) -> serde_json::Value {
    without_source(bypass_request(
        "request-1",
        serde_json::json!({ "Operation": "Uninstall", "Manager": manager, "Package": { "Id": id } }),
    ))
}

/// A bypass request with the body `body` and one bypass token header for each of `tokens`.
fn post_bypass(tokens: &[&str], body: &serde_json::Value) -> Request<Body> {
    let mut request = post_value(EXECUTE_BYPASS, body);
    for token in tokens {
        let token = axum::http::HeaderValue::from_str(token).expect("a field value");
        request.headers_mut().append(BYPASS_TOKEN_HEADER, token);
    }
    request
}

/// Gives the broker `token` with the request it binds and the SID of the user it binds, as Devolutions Agent does.
fn hold_for(state: &BrokerState, token: &str, request: &serde_json::Value, user_sid: Sid) {
    assert!(give(state, token, request, user_sid), "the broker holds the token");
}

/// Gives the broker `token` like [`hold_for`], and returns whether the broker holds it for `request` after that.
fn give(state: &BrokerState, token: &str, request: &serde_json::Value, user_sid: Sid) -> bool {
    state.operations.give_bypass_token(state, token, request, user_sid)
}

/// Gives the broker `token` bound to `request` and to the user of the test process.
fn hold(state: &BrokerState, token: &str, request: &serde_json::Value) {
    hold_for(state, token, request, client().user_sid().clone());
}

/// Sends the bypass request `request`, which `token` authorizes and which must start an operation, and returns the
/// response.
async fn start_bypass(broker: &Broker, token: &str, request: &serde_json::Value) -> Reply {
    hold(&broker.state, token, request);
    let reply = send(&broker.state, &client(), post_bypass(&[token], request)).await;
    assert_eq!(reply.status, 200, "{reply:?}");
    assert!(reply.body["OperationId"].is_string(), "{reply:?}");
    reply
}

/// What the executor of `broker` was asked to run, in the order it was asked.
fn ran(broker: &Broker) -> Vec<ExecutionContext> {
    broker
        .executor
        .ran
        .lock()
        .expect("no test panics with the lock")
        .clone()
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn a_bypass_request_its_token_authorizes_starts_an_operation_without_any_policy() {
    // The broker holds no accepted policy.
    let broker = Broker::from_state(state());
    let request = bypass_request("request-1", serde_json::json!({}));
    hold(&broker.state, TOKEN, &request);

    let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;

    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(reply.content_type.as_deref(), Some("application/json"));
    assert_eq!(
        members_without(&reply, "EventPipe"),
        ["OperationId", "Status"],
        "{reply:?}"
    );
    assert_eq!(reply.body["Status"], "Starting");
    assert!(!reply.body.to_string().contains(TOKEN), "{reply:?}");
    assert_eq!(broker.runs().await, 1);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
// The field value of a header has no space or tab at either end (RFC 9110 §5.5).
#[tokio::test]
async fn the_token_of_a_bypass_request_is_the_field_value_of_its_header() {
    let broker = Broker::from_state(state());
    let request = bypass_request("request-1", serde_json::json!({}));
    hold(&broker.state, TOKEN, &request);

    let padded = format!(" \t{TOKEN}\t ");
    let reply = send(&broker.state, &client(), post_bypass(&[&padded], &request)).await;

    assert_eq!(reply.status, 200, "{reply:?}");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §operations
#[tokio::test]
async fn the_owner_of_a_bypass_operation_reads_its_status_and_cancels_it() {
    let broker = Broker::from_state(state());
    let started = start_bypass(&broker, TOKEN, &bypass_request("request-1", serde_json::json!({}))).await;
    let operation_id = operation_id(&started);

    broker.step(Step::Launch(at(5)));
    let running = broker.wait_for(operation_id, "Running").await;
    assert_eq!(timestamp(&running, "StartedAt"), at(5));

    // The operation is not one of another owner.
    let other = OtherExecutable::start();
    for request in [get(&status_path(operation_id)), post(&cancel_path(operation_id))] {
        let reply = send(&broker.state, &other.client, request).await;
        reply.assert_error(404, "OperationNotFound");
    }

    let canceling = send(&broker.state, &client(), post(&cancel_path(operation_id))).await;
    assert_eq!(canceling.status, 200, "{canceling:?}");
    assert_eq!(canceling.body, serde_json::json!({ "Status": "Canceling" }));
    broker.step(Step::RunUntilCanceled);
    broker.wait_for(operation_id, "Canceled").await;
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn an_equal_bypass_request_with_the_token_of_a_held_operation_replays_the_response() {
    let broker = Broker::from_state(state());
    let first = start_bypass(&broker, TOKEN, &bypass_request("request-1", serde_json::json!({}))).await;
    broker.step(Step::Launch(at(0)));
    broker.wait_for(operation_id(&first), "Running").await;

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §equal-requests
    // The same members with equal values in another key order are an equal request.
    let reordered = serde_json::from_str(
        r#"{
            "Elevation": "NonElevated",
            "Package": { "Version": "2.45.1", "Id": "Git.Git" },
            "RequestId": "request-1",
            "Source": { "Name": "winget" },
            "Manager": "Winget",
            "Operation": "Install"
        }"#,
    )
    .expect("a JSON object");
    let replay = send(&broker.state, &client(), post_bypass(&[TOKEN], &reordered)).await;

    assert_eq!(replay.status, 200, "{replay:?}");
    assert_eq!(replay.members(), first.members(), "{replay:?}");
    assert_eq!(replay.body["OperationId"], first.body["OperationId"]);
    assert_eq!(replay.body.get("EventPipe"), first.body.get("EventPipe"));
    assert_eq!(replay.body["Status"], "Running");
    assert!(!replay.body.to_string().contains(TOKEN), "{replay:?}");

    // The request gets its operation after the operation failed as well.
    broker.step(Step::Exit(3));
    broker.wait_for(operation_id(&first), "Failed").await;
    let replay = send(&broker.state, &client(), post_bypass(&[TOKEN], &reordered)).await;
    assert_eq!(replay.status, 200, "{replay:?}");
    assert_eq!(replay.body["OperationId"], first.body["OperationId"]);
    assert_eq!(replay.body["Status"], "Failed");

    assert_eq!(broker.runs().await, 1);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn a_bypass_request_no_held_token_authorizes_is_bypass_token_rejected_and_uses_up_no_token() {
    let broker = Broker::from_state(state());
    let bound = bypass_request("request-1", serde_json::json!({}));
    hold(&broker.state, TOKEN, &bound);
    // The same request bound to a user that no client is.
    let everyone = Sid::from_well_known(windows::Win32::Security::WinWorldSid, None).expect("a SID");
    hold_for(&broker.state, "token-of-another-user", &bound, everyone);

    let other_case = TOKEN.to_ascii_uppercase();
    let other_request_id = bypass_request("request-2", serde_json::json!({}));
    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §equal-requests
    // A request with `OptIns` does not have the same members as one without it.
    let other_body = bypass_request("request-1", serde_json::json!({ "OptIns": {} }));
    let cases = [
        ("no header", post_bypass(&[], &bound)),
        ("two headers with the token", post_bypass(&[TOKEN, TOKEN], &bound)),
        (
            "a header with the token and one with another",
            post_bypass(&[TOKEN, "another"], &bound),
        ),
        ("a token the broker does not hold", post_bypass(&["unknown"], &bound)),
        ("the token in another case", post_bypass(&[&other_case], &bound)),
        ("another RequestId", post_bypass(&[TOKEN], &other_request_id)),
        ("another body", post_bypass(&[TOKEN], &other_body)),
        (
            "a token bound to another user",
            post_bypass(&["token-of-another-user"], &bound),
        ),
    ];

    for (case, request) in cases {
        let reply = send(&broker.state, &client(), request).await;

        assert_eq!(reply.body["Code"], "BypassTokenRejected", "{case}: {reply:?}");
        reply.assert_error(403, "BypassTokenRejected");
        assert!(!reply.body.to_string().contains(TOKEN), "{case}: {reply:?}");
    }
    assert_eq!(broker.runs().await, 0);

    // None of these requests used up the token.
    let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &bound)).await;
    assert_eq!(reply.status, 200, "{reply:?}");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn a_used_up_token_authorizes_no_other_request() {
    let broker = Broker::from_state(state());
    let bound = bypass_request("request-1", serde_json::json!({}));
    start_bypass(&broker, TOKEN, &bound).await;
    // The same user, who is another owner from another executable.
    let other = OtherExecutable::start();

    let other_body = bypass_request("request-1", serde_json::json!({ "OptIns": {} }));
    let unequal = send(&broker.state, &client(), post_bypass(&[TOKEN], &other_body)).await;
    let from_another_owner = send(&broker.state, &other.client, post_bypass(&[TOKEN], &bound)).await;

    unequal.assert_error(403, "BypassTokenRejected");
    from_another_owner.assert_error(403, "BypassTokenRejected");
    assert_eq!(broker.runs().await, 1);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn a_used_up_token_the_broker_is_given_again_authorizes_no_request() {
    let broker = Broker::from_state(state());
    start_bypass(&broker, TOKEN, &bypass_request("request-1", serde_json::json!({}))).await;
    // The same user, who is another owner from another executable and so has no operation the token names.
    let other = OtherExecutable::start();
    let rebound = bypass_request("request-2", serde_json::json!({}));

    let held_again = give(&broker.state, TOKEN, &rebound, client().user_sid().clone());
    let reply = send(&broker.state, &other.client, post_bypass(&[TOKEN], &rebound)).await;

    assert!(!held_again);
    reply.assert_error(403, "BypassTokenRejected");
    assert_eq!(broker.runs().await, 1);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn an_equal_bypass_request_with_the_token_of_an_operation_the_broker_no_longer_holds_is_bypass_token_rejected() {
    let broker = Broker::from_state(state());
    let request = bypass_request("request-1", serde_json::json!({}));
    let started = start_bypass(&broker, TOKEN, &request).await;
    broker.step(Step::Exit(0));
    broker.wait_for(operation_id(&started), "Completed").await;

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §operations
    // The broker holds an operation for at least 300 seconds after it ended, and may stop holding it then.
    let registries = broker.state.operations.of(&broker.state);
    registries
        .bypasses
        .evict_expired(std::time::Instant::now() + Duration::from_secs(300));
    let status = send(&broker.state, &client(), get(&status_path(operation_id(&started)))).await;
    status.assert_error(404, "OperationNotFound");

    let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;

    reply.assert_error(403, "BypassTokenRejected");
    assert_eq!(broker.runs().await, 1);
}

/// How a broker of a test reads the product code of the installed Devolutions Agent.
type AgentProductCode = fn() -> anyhow::Result<Option<uuid::Uuid>>;

const AGENT_PRODUCT_CODE: AgentProductCode = || Ok(Some("0f2a6b3c-4d5e-4f60-8a9b-0c1d2e3f4a5b".parse()?));

// oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §protected-package
#[tokio::test]
async fn a_bypass_request_to_uninstall_devolutions_agent_is_protected_package() {
    let cases: [(&str, AgentProductCode, &str, &str); 4] = [
        ("its WinGet id", || Ok(None), "Winget", "devolutions.AGENT"),
        ("its Chocolatey id", || Ok(None), "Chocolatey", "Devo-Agent"),
        (
            "its product code",
            AGENT_PRODUCT_CODE,
            "Winget",
            "{0F2A6B3C-4D5E-4F60-8A9B-0C1D2E3F4A5B}",
        ),
        (
            "a product code the broker cannot read",
            || anyhow::bail!("the registry cannot be read"),
            "Winget",
            "Git.Git",
        ),
    ];

    for (case, agent_product_code, manager, id) in cases {
        let broker = Broker::from_state(BrokerState {
            agent_product_code,
            ..state()
        });
        let request = bypass_uninstall(manager, id);
        hold(&broker.state, TOKEN, &request);

        // The second request shows that the first one did not use up the token.
        for _ in 0..2 {
            let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;

            assert_eq!(reply.body["Code"], "ProtectedPackage", "{case}: {reply:?}");
            reply.assert_error(422, "ProtectedPackage");
        }
        assert_eq!(broker.runs().await, 0, "{case}");
    }
}

// oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §protected-package
#[tokio::test]
async fn only_an_uninstall_that_may_be_of_devolutions_agent_is_protected_package() {
    // An uninstall of another package through WinGet, when the broker can tell that it is another one: with the
    // product code of the installed Agent, and with no Agent installed from its MSI package.
    for agent_product_code in [AGENT_PRODUCT_CODE, NO_PRODUCT_CODE] {
        let broker = Broker::from_state(BrokerState {
            agent_product_code,
            ..state()
        });
        start_bypass(&broker, TOKEN, &bypass_uninstall("Winget", "Git.Git")).await;
    }

    // An uninstall through another manager, whose ids never hold the product code, even when the broker cannot read it.
    let broker = Broker::from_state(BrokerState {
        agent_product_code: UNREADABLE_PRODUCT_CODE,
        ..state()
    });
    start_bypass(&broker, TOKEN, &bypass_uninstall("Npm", "left-pad")).await;

    // An install and an update of Devolutions Agent, even when the broker cannot read its product code.
    for operation in ["Install", "Update"] {
        let broker = Broker::from_state(BrokerState {
            agent_product_code: || anyhow::bail!("the registry cannot be read"),
            ..state()
        });
        let request = bypass_request(
            "request-1",
            serde_json::json!({ "Operation": operation, "Package": { "Id": "Devolutions.Agent" } }),
        );
        start_bypass(&broker, TOKEN, &request).await;
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass-reading
#[tokio::test]
async fn an_unreadable_bypass_request_is_bypass_request_unreadable() {
    let cases = [
        (
            // CONTRACT.policy.md §manager-winget
            "a WinGet source name that is not a plain source name",
            bypass_request("request-1", serde_json::json!({ "Source": { "Name": "win/get" } })),
        ),
        (
            "an elevated install without Source through a manager other than WinGet and Chocolatey",
            without_source(bypass_request(
                "request-1",
                serde_json::json!({ "Manager": "Npm", "Package": { "Id": "left-pad" }, "Elevation": "Elevated" }),
            )),
        ),
        (
            // The builders of these two managers build an elevated command, so only the reading refuses the request.
            "an elevated install without Source through PowerShell",
            without_source(bypass_request(
                "request-1",
                serde_json::json!({ "Manager": "PowerShell", "Package": { "Id": "Pester" }, "Elevation": "Elevated" }),
            )),
        ),
        (
            "an elevated update without Source through Dotnet",
            without_source(bypass_request(
                "request-1",
                serde_json::json!({
                    "Operation": "Update",
                    "Manager": "Dotnet",
                    "Package": { "Id": "dotnet-ef" },
                    "Elevation": "Elevated",
                }),
            )),
        ),
        (
            // CONTRACT.policy.md §manager-powershell: "`Uninstall-Module` takes no scope", so the broker cannot make
            // the command of this run as administrator machine-wide.
            // oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §reading
            "an elevated uninstall without Scope through PowerShell",
            without_source(bypass_request(
                "request-1",
                serde_json::json!({
                    "Operation": "Uninstall",
                    "Manager": "PowerShell",
                    "Package": { "Id": "Pester" },
                    "Elevation": "Elevated",
                }),
            )),
        ),
        (
            // CONTRACT.policy.md §manager-npm: a case that tests no `Source.Name` applies without `Source` too.
            "an Npm id that is neither a registry name nor an alias, without Source",
            without_source(bypass_request(
                "request-1",
                serde_json::json!({ "Manager": "Npm", "Package": { "Id": "-left-pad" } }),
            )),
        ),
    ];

    for (case, request) in cases {
        let broker = Broker::from_state(state());
        hold(&broker.state, TOKEN, &request);

        // The second request shows that the first one did not use up the token.
        for _ in 0..2 {
            let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;

            assert_eq!(reply.body["Code"], "BypassRequestUnreadable", "{case}: {reply:?}");
            reply.assert_error(422, "BypassRequestUnreadable");
        }
        assert_eq!(broker.runs().await, 0, "{case}");
    }
}

/// The members of a request for a version of the module `Pester` from the repository `source` through `manager`.
fn powershell_module(manager: &str, operation: &str, source: &str, elevation: &str) -> serde_json::Value {
    serde_json::json!({
        "Operation": operation,
        "Manager": manager,
        "Source": { "Name": source },
        "Package": { "Id": "Pester", "Version": "5.5.0" },
        "Elevation": elevation,
    })
}

/// The elevated Install and Update requests that name a repository whose registration the user's own processes can
/// change: every one under `PowerShell7`, and under `PowerShell` one whose "`Source.Name` does not equal `PSGallery`
/// ignoring ASCII case".
const ELEVATED_FROM_A_REPOSITORY_OF_THE_USER: [(&str, &str, &str); 4] = [
    ("PowerShell7", "Install", "PSGallery"),
    ("PowerShell7", "Update", "PSGallery"),
    ("PowerShell", "Install", "Internal"),
    ("PowerShell", "Update", "Internal"),
];

// oracle: contract Devolutions/now-libraries@1763e9655b91:policies/CONTRACT.policy.md §manager-powershell
#[tokio::test]
async fn an_elevated_powershell_install_or_update_from_a_repository_of_the_user_is_unreadable() {
    let broker = Broker::with_policy(ALLOW_ALL, "");

    for (manager, operation, source) in ELEVATED_FROM_A_REPOSITORY_OF_THE_USER {
        let members = powershell_module(manager, operation, source, "Elevated");

        let evaluated = send(
            &broker.state,
            &client(),
            post_value(EVALUATE, &package_request(members.clone())),
        )
        .await;
        let executed = send(
            &broker.state,
            &client(),
            post_value(EXECUTE, &execution_request("request-1", members)),
        )
        .await;

        for reply in [evaluated, executed] {
            assert_eq!(reply.status, 200, "{manager} {operation} {source}: {reply:?}");
            assert_eq!(
                reply.body["Decision"],
                decision("Deny", "UnreadableRequest", &[], false),
                "{manager} {operation} {source}"
            );
        }
    }
    assert_eq!(broker.runs().await, 0);

    // The same requests are readable from `PSGallery` under `PowerShell`, and from any repository when not elevated.
    let readable = [
        ("PowerShell", "Install", "psgallery", "Elevated"),
        ("PowerShell7", "Install", "PSGallery", "NonElevated"),
        ("PowerShell", "Install", "Internal", "NonElevated"),
    ];
    for (manager, operation, source, elevation) in readable {
        let members = powershell_module(manager, operation, source, elevation);

        let evaluated = send(
            &broker.state,
            &client(),
            post_value(EVALUATE, &package_request(members)),
        )
        .await;

        // A request the broker reads is decided by a later check of the policy, whatever that check answers.
        assert_eq!(
            evaluated.status, 200,
            "{manager} {operation} {source} {elevation}: {evaluated:?}"
        );
        assert!(evaluated.body["Decision"]["Check"].is_string(), "{evaluated:?}");
        assert_ne!(
            evaluated.body["Decision"]["Check"], "UnreadableRequest",
            "{manager} {operation} {source} {elevation}"
        );
    }
}

// An unreadable bypass request is the fourth outcome of its section, and starts nothing.
// oracle: contract Devolutions/now-libraries@1763e9655b91:policies/CONTRACT.policy.md §manager-powershell
#[tokio::test]
async fn an_elevated_powershell_bypass_install_or_update_from_a_repository_of_the_user_is_bypass_request_unreadable() {
    for (manager, operation, source) in ELEVATED_FROM_A_REPOSITORY_OF_THE_USER {
        let broker = Broker::from_state(state());
        let request = bypass_request("request-1", powershell_module(manager, operation, source, "Elevated"));
        hold(&broker.state, TOKEN, &request);

        let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;

        assert_eq!(
            reply.body["Code"], "BypassRequestUnreadable",
            "{manager} {operation} {source}: {reply:?}"
        );
        reply.assert_error(422, "BypassRequestUnreadable");
        assert_eq!(broker.runs().await, 0, "{manager} {operation} {source}");
    }

    // The same Install from `PSGallery` under `PowerShell` is readable, and starts its operation.
    let broker = Broker::from_state(state());
    let request = bypass_request(
        "request-1",
        powershell_module("PowerShell", "Install", "PSGallery", "Elevated"),
    );
    start_bypass(&broker, TOKEN, &request).await;
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn the_outcomes_of_a_bypass_request_come_in_their_order() {
    let broker = Broker::from_state(state());
    // An uninstall of Devolutions Agent that is unreadable as well: the broker builds no Chocolatey command for the
    // scope `User` (CONTRACT.policy.md §manager-chocolatey).
    let mut request = bypass_uninstall("Chocolatey", "devo-agent");
    request["Scope"] = serde_json::json!("User");

    let without_a_held_token = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;
    hold(&broker.state, TOKEN, &request);
    let with_its_token = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;

    without_a_held_token.assert_error(403, "BypassTokenRejected");
    with_its_token.assert_error(422, "ProtectedPackage");
}

// "`OptIns` has no key other than `NoUpgrade`, and any other key is `BadRequest`", so no bypass request carries an
// install location, a command or a process to stop.
// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn a_bypass_request_with_an_opt_in_other_than_no_upgrade_is_bad_request() {
    let broker = Broker::from_state(state());
    // Each value is well-formed for its key (CONTRACT.wire.md §opt-ins), so only the key makes the request malformed.
    let other_opt_ins = [
        ("Interactive", serde_json::json!({})),
        ("SkipHashCheck", serde_json::json!({})),
        ("CustomInstallLocation", serde_json::json!({ "Path": r"C:\Tools\Git" })),
        ("CustomParameters", serde_json::json!({ "Values": ["--silent"] })),
        (
            "InstallerArguments",
            serde_json::json!({ "Arguments": "/S", "Mode": "Append" }),
        ),
        ("PrePostCommands", serde_json::json!({ "Pre": "whoami" })),
        ("KillBeforeOperation", serde_json::json!({ "Processes": ["git.exe"] })),
        ("UninstallPrevious", serde_json::json!({})),
    ];

    for (key, value) in other_opt_ins {
        let request = bypass_request("request-1", serde_json::json!({ "OptIns": { key: value } }));

        let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;

        assert_eq!(reply.body["Code"], "BadRequest", "{key}: {reply:?}");
        reply.assert_error(400, "BadRequest");
    }

    // The broker holds no token, so a well-formed request is the second outcome of the section.
    let no_upgrade = bypass_request("request-1", serde_json::json!({ "OptIns": { "NoUpgrade": {} } }));
    let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &no_upgrade)).await;
    reply.assert_error(403, "BypassTokenRejected");
    assert_eq!(broker.runs().await, 0);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass-reading
#[tokio::test]
async fn a_bypass_request_without_source_runs_the_command_for_the_only_source_name_of_its_manager() {
    let broker = Broker::from_state(state());
    // The only source name of Npm is `npm` (CONTRACT.policy.md §manager-npm).
    let named = bypass_request(
        "request-1",
        serde_json::json!({ "Manager": "Npm", "Source": { "Name": "npm" }, "Package": { "Id": "left-pad" } }),
    );
    let unnamed = without_source(named.clone());

    for (token, request) in [("token-1", &named), ("token-2", &unnamed)] {
        let started = start_bypass(&broker, token, request).await;
        broker.step(Step::Launch(at(0)));
        broker.step(Step::Exit(0));
        broker.wait_for(operation_id(&started), "Completed").await;
    }

    let ran = ran(&broker);
    let [named, unnamed] = ran.as_slice() else {
        panic!("the broker ran {} operations", ran.len());
    };
    assert!(
        named.command.iter().any(|argument| argument.contains("left-pad")),
        "{:?}",
        named.command
    );
    assert_eq!(unnamed.command, named.command);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn a_bypass_operation_runs_as_the_bound_user_with_the_elevation_of_the_request() {
    for (elevation, expected) in [
        ("NonElevated", now_policy_api::Elevation::Standard),
        ("Elevated", now_policy_api::Elevation::Elevated),
    ] {
        let broker = Broker::from_state(state());
        let request = bypass_request("request-1", serde_json::json!({ "Elevation": elevation }));

        let started = start_bypass(&broker, TOKEN, &request).await;
        broker.step(Step::Launch(at(0)));
        broker.step(Step::Exit(0));
        broker.wait_for(operation_id(&started), "Completed").await;

        let ran = ran(&broker);
        let [run] = ran.as_slice() else {
            panic!("the broker ran {} operations", ran.len());
        };
        assert_eq!(&run.user_sid, client().user_sid(), "{elevation}");
        assert_eq!(run.elevation, expected);
        // The executor runs nothing with a token whose elevation is not the one the request names.
        assert_eq!(
            run.token_elevation_check,
            crate::executor::TokenElevationCheck::Exact,
            "{elevation}"
        );
    }
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn the_request_id_of_a_bypass_request_and_that_of_an_execution_request_are_apart() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    let same = serde_json::json!({});
    let other = serde_json::json!({ "Package": { "Id": "Git.Git", "Version": "2.46.0" } });
    let mut operation_ids = std::collections::HashSet::new();

    // An execution request, then a bypass request with its `RequestId` and an equal or an unequal body.
    for (request_id, token, members) in [("request-1", "token-1", &same), ("request-2", "token-2", &other)] {
        let execution = broker
            .start(&execution_request(request_id, serde_json::json!({})))
            .await;
        let bypass = start_bypass(&broker, token, &bypass_request(request_id, members.clone())).await;

        assert!(bypass.body.get("Decision").is_none(), "{bypass:?}");
        operation_ids.insert(operation_id(&execution).to_owned());
        operation_ids.insert(operation_id(&bypass).to_owned());
    }

    // A bypass request, then an execution request with its `RequestId` and an equal or an unequal body.
    for (request_id, token, members) in [("request-3", "token-3", &same), ("request-4", "token-4", &other)] {
        let bypass = start_bypass(&broker, token, &bypass_request(request_id, serde_json::json!({}))).await;
        let execution = broker.start(&execution_request(request_id, members.clone())).await;

        assert!(execution.body.get("Decision").is_some(), "{execution:?}");
        operation_ids.insert(operation_id(&bypass).to_owned());
        operation_ids.insert(operation_id(&execution).to_owned());
    }

    // Each request started an operation of its own.
    assert_eq!(operation_ids.len(), 8, "{operation_ids:?}");
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bypass_requests_with_one_token_that_arrive_together_start_one_operation() {
    let broker = Broker::from_state(state());
    let request = bypass_request("request-1", serde_json::json!({}));
    hold(&broker.state, TOKEN, &request);

    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let state = Arc::clone(&broker.state);
        let request = post_bypass(&[TOKEN], &request);
        requests.spawn(async move { send(&state, &client(), request).await });
    }
    let replies = requests.join_all().await;

    let started = operation_id(&replies[0]).to_owned();
    for reply in &replies {
        assert_eq!(reply.status, 200, "{reply:?}");
        assert_eq!(operation_id(reply), started);
    }
    broker.step(Step::Launch(at(0)));
    broker.wait_for(&started, "Running").await;
    assert_eq!(broker.runs().await, 1);
    // The operation ends before the test does, so its executor waits for no step the test never sends.
    broker.step(Step::Exit(0));
    broker.wait_for(&started, "Completed").await;
}

/// Sends the bypass request without `Source` that `members` make, whose operation must run and end `Completed`, and
/// returns what the broker ran for it.
async fn run_of_a_bypass_request_without_source(case: &str, members: serde_json::Value) -> ExecutionContext {
    let broker = Broker::from_state(state());
    let request = without_source(bypass_request("request-1", members));
    hold(&broker.state, TOKEN, &request);

    let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;

    assert_eq!(reply.status, 200, "{case}: {reply:?}");
    broker.step(Step::Launch(at(0)));
    broker.step(Step::Exit(0));
    let ended = async {
        loop {
            let reply = send(&broker.state, &client(), get(&status_path(operation_id(&reply)))).await;
            assert_eq!(reply.status, 200, "{case}: {reply:?}");
            if reply.body["Status"] == "Completed" || reply.body["Status"] == "Failed" {
                return reply;
            }
            tokio::task::yield_now().await;
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(10), ended)
        .await
        .unwrap_or_else(|_| panic!("{case}: the operation never ended"));
    // An operation whose command the broker cannot build ends `Failed` without a run.
    assert_eq!(ended.body["Status"], "Completed", "{case}: {ended:?}");
    let [run] = <[ExecutionContext; 1]>::try_from(ran(&broker))
        .unwrap_or_else(|ran| panic!("{case}: the broker ran {} operations", ran.len()));

    run
}

// oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
#[tokio::test]
async fn a_readable_bypass_request_without_source_runs_its_command_without_the_source_option_of_its_manager() {
    // Each case names the option its manager takes a source with for the operation of the case.
    let cases = [
        (
            "an install through WinGet",
            serde_json::json!({ "Manager": "Winget", "Package": { "Id": "Git.Git" } }),
            "--source",
        ),
        (
            "an elevated update through WinGet",
            serde_json::json!({ "Operation": "Update", "Manager": "Winget", "Elevation": "Elevated" }),
            "--source",
        ),
        (
            "an elevated install through Chocolatey",
            serde_json::json!({ "Manager": "Chocolatey", "Package": { "Id": "git" }, "Elevation": "Elevated" }),
            "--source",
        ),
        (
            "an install through PowerShell",
            serde_json::json!({ "Manager": "PowerShell", "Package": { "Id": "Pester" } }),
            "-Repository",
        ),
    ];

    for (case, members, source_option) in cases {
        let run = run_of_a_bypass_request_without_source(case, members).await;

        // A PowerShell manager gets its options inside one argument, after a space.
        let inside = format!(" {source_option} ");
        assert!(
            !run.command
                .iter()
                .any(|argument| argument == source_option || argument.contains(&inside)),
            "{case}: {:?}",
            run.command
        );
    }
}

/// A rule that allows the requests whose scope is `Machine`, and no other rule.
const ALLOW_MACHINE_WIDE: &str =
    r#"[{ "Id": "allow-machine-wide", "Decision": "Allow", "Select": { "Scopes": ["Machine"] } }]"#;

// An elevated WinGet request without `Scope` is read with the scope `Machine`, which its command names.
// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-winget
#[tokio::test]
async fn an_elevated_request_without_scope_is_decided_and_run_as_a_machine_wide_one() {
    let broker = Broker::with_policy(ALLOW_MACHINE_WIDE, "");

    // The scope of the same request is unknown when it is not elevated, so the rule does not allow it.
    let not_elevated = send(
        &broker.state,
        &client(),
        post_value(EVALUATE, &package_request(serde_json::json!({}))),
    )
    .await;
    let started = broker
        .start(&execution_request(
            "request-1",
            serde_json::json!({ "Elevation": "Elevated" }),
        ))
        .await;
    broker.step(Step::Launch(at(0)));
    broker.step(Step::Exit(0));
    broker.wait_for(operation_id(&started), "Completed").await;

    assert_eq!(not_elevated.body["Decision"]["Outcome"], "Deny", "{not_elevated:?}");
    assert_eq!(started.body["Decision"]["Outcome"], "Allow", "{started:?}");
    let [run] = <[ExecutionContext; 1]>::try_from(ran(&broker))
        .unwrap_or_else(|ran| panic!("the broker ran {} operations", ran.len()));
    assert!(
        run.command.windows(2).any(|pair| pair == ["--scope", "machine"]),
        "{:?}",
        run.command
    );
}

// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-winget
// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.policy.md §manager-powershell
#[tokio::test]
async fn an_elevated_bypass_request_without_scope_runs_a_machine_wide_command() {
    let winget = run_of_a_bypass_request_without_source(
        "an elevated update through WinGet",
        serde_json::json!({ "Operation": "Update", "Manager": "Winget", "Elevation": "Elevated" }),
    )
    .await;
    let powershell = run_of_a_bypass_request_without_source(
        "an elevated uninstall through PowerShell7",
        serde_json::json!({
            "Operation": "Uninstall",
            "Manager": "PowerShell7",
            "Package": { "Id": "Pester" },
            "Elevation": "Elevated",
        }),
    )
    .await;

    assert!(
        winget.command.windows(2).any(|pair| pair == ["--scope", "machine"]),
        "{:?}",
        winget.command
    );
    // A PowerShell manager gets its options inside one argument.
    assert!(
        powershell
            .command
            .iter()
            .any(|argument| argument.contains(" -Scope AllUsers")),
        "{:?}",
        powershell.command
    );
}

// oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
// The commands of these cases have no option for a source: Scoop and Vcpkg take one inside the package they are given,
// which the tests of `v2::execution::plan` read, and the two uninstalls take none.
#[tokio::test]
async fn a_readable_bypass_request_without_source_whose_command_has_no_source_option_runs() {
    let cases = [
        (
            "an elevated uninstall through PowerShell7",
            serde_json::json!({
                "Operation": "Uninstall",
                "Manager": "PowerShell7",
                "Package": { "Id": "Pester" },
                "Elevation": "Elevated",
            }),
        ),
        (
            "an install through Scoop of an id that names one app",
            serde_json::json!({ "Manager": "Scoop", "Package": { "Id": "git" } }),
        ),
        (
            "an update through Scoop of an id that names one app",
            serde_json::json!({ "Operation": "Update", "Manager": "Scoop", "Package": { "Id": "git" } }),
        ),
        (
            "an install through Vcpkg of a port with a triplet",
            serde_json::json!({ "Manager": "Vcpkg", "Package": { "Id": "zlib:x64-windows" } }),
        ),
        (
            "an uninstall through Dotnet",
            serde_json::json!({ "Operation": "Uninstall", "Manager": "Dotnet", "Package": { "Id": "dotnet-ef" } }),
        ),
    ];

    for (case, members) in cases {
        run_of_a_bypass_request_without_source(case, members).await;
    }
}
// oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass-reading
#[tokio::test]
async fn a_bypass_request_without_source_that_its_other_members_make_unreadable_is_bypass_request_unreadable() {
    let cases = [
        (
            "a Scoop id that ends with .json",
            serde_json::json!({ "Manager": "Scoop", "Package": { "Id": "app.json" } }),
        ),
        (
            "a Scoop id with a bucket",
            serde_json::json!({ "Manager": "Scoop", "Package": { "Id": "main/git" } }),
        ),
        (
            // CONTRACT.policy.md §manager-vcpkg joins this test to one of `Source.Name` with "or".
            "a Vcpkg id that is not a port spec",
            serde_json::json!({ "Manager": "Vcpkg", "Package": { "Id": "Zlib" } }),
        ),
        (
            // CONTRACT.policy.md §manager-powershell joins this test to one of `Source.Name` with "or".
            "a PowerShell id with a bracket",
            serde_json::json!({ "Manager": "PowerShell", "Package": { "Id": "Pester[1]" } }),
        ),
    ];

    for (case, members) in cases {
        let broker = Broker::from_state(state());
        let request = without_source(bypass_request("request-1", members));
        hold(&broker.state, TOKEN, &request);

        // The second request shows that the first one did not use up the token.
        for _ in 0..2 {
            let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;

            assert_eq!(reply.body["Code"], "BypassRequestUnreadable", "{case}: {reply:?}");
            reply.assert_error(422, "BypassRequestUnreadable");
        }
        assert_eq!(broker.runs().await, 0, "{case}");
    }
}

// oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §errors
// `BadRequest` wins over every outcome of the section of an endpoint, so a request the broker read as well-formed and
// the evaluator refuses to read all the same met a broker failure that no other code names.
// oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass
// A bypass request that starts no operation does not use up its token.
#[tokio::test]
async fn a_bypass_request_the_evaluator_refuses_once_the_broker_read_it_is_internal_error_and_keeps_its_token() {
    let broker = Broker::from_state(state());
    let connection = super::Connection {
        state: Arc::clone(&broker.state),
        client: client(),
    };
    let body = bypass_request("request-1", serde_json::json!({}));
    let mut request = crate::v2::wire::read_bypass_request(body.to_string().as_bytes()).expect("a bypass request");
    // No body the broker reads as a bypass request has the scope `Machine` for a run that is not elevated.
    request.scope = Some(now_policy_api::v2::Scope::Machine);
    let held = broker.state.operations.of(&broker.state).bypass_tokens.hold(
        TOKEN,
        request.clone(),
        client().user_sid().clone(),
    );
    assert!(held.is_ok(), "the broker holds the token");
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(BYPASS_TOKEN_HEADER, axum::http::HeaderValue::from_static(TOKEN));

    // The second request is answered as the first one, so the first one did not use up the token.
    for _ in 0..2 {
        let refused = connection.execute_bypass(&headers, &request);

        reply(refused).await.assert_error(500, "InternalError");
    }
    assert_eq!(broker.runs().await, 0);
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
#[tokio::test]
async fn a_bypass_request_that_fails_before_the_broker_holds_its_operation_keeps_its_token() {
    thread_local! {
        /// How many times the broker of this test read the product code of the installed Devolutions Agent.
        static READS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }
    // The first read answers: it tells the broker that the request does not uninstall the Agent.
    // The second one, which starting the operation of that request makes, panics, and every later one answers.
    let agent_product_code: AgentProductCode = || {
        let earlier_reads = READS.replace(READS.get() + 1);
        assert_ne!(earlier_reads, 1, "the product code cannot be read");
        Ok(None)
    };
    let broker = Broker::from_state(BrokerState {
        agent_product_code,
        ..state()
    });
    // The broker reads the product code for a request that removes a package through WinGet.
    let request = bypass_uninstall("Winget", "Git.Git");
    hold(&broker.state, TOKEN, &request);

    let failed = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;
    let reply = send(&broker.state, &client(), post_bypass(&[TOKEN], &request)).await;

    failed.assert_error(500, "InternalError");
    // The first request started no operation, so the token still authorizes the request.
    assert_eq!(reply.status, 200, "{reply:?}");
    assert_eq!(broker.runs().await, 1);
}

// oracle: contract Devolutions/now-libraries@09d6488736cf:policies/CONTRACT.wire.md §bypass
// A token authorizes no request from 60 seconds after the Agent gave it, and an unused one starts no operation later.
#[tokio::test]
async fn a_bypass_request_whose_token_becomes_60_seconds_old_before_its_operation_starts_is_bypass_token_rejected() {
    /// How long before the end of its 60 seconds the request finds the token.
    const REMAINING: Duration = Duration::from_millis(300);

    thread_local! {
        /// The time 60 seconds after the token of this test was given.
        static SIXTY_SECONDS_AFTER: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
    }
    // The broker reads the product code once it found that the token authorizes the request, and before it starts
    // the operation.
    // The read returns once the 60 seconds have passed, however long the test took to get there.
    let agent_product_code: AgentProductCode = || {
        let sixty_seconds_after = SIXTY_SECONDS_AFTER.get().expect("the test gave the token");
        loop {
            let remaining = sixty_seconds_after.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            std::thread::sleep(remaining);
        }
    };
    let broker = Broker::from_state(BrokerState {
        agent_product_code,
        ..state()
    });
    let client = client();
    // The broker reads the product code for a request that removes a package through WinGet.
    let request = bypass_uninstall("Winget", "Git.Git");
    let given = std::time::Instant::now()
        .checked_sub(Duration::from_secs(60) - REMAINING)
        .expect("the machine started more than a minute ago");
    SIXTY_SECONDS_AFTER.set(Some(given + Duration::from_secs(60)));
    let held =
        broker
            .state
            .operations
            .give_bypass_token_at(&broker.state, TOKEN, &request, client.user_sid().clone(), given);
    assert!(held, "the broker holds the token");

    // On a machine that takes longer than `REMAINING` to get from the gift of the token to the request, the broker
    // finds no token at all, and the test passes without the check that precedes the start.
    let reply = send(&broker.state, &client, post_bypass(&[TOKEN], &request)).await;
    // The broker replays the response of an operation it holds, so it holds none when it answers this.
    let again = send(&broker.state, &client, post_bypass(&[TOKEN], &request)).await;

    reply.assert_error(403, "BypassTokenRejected");
    again.assert_error(403, "BypassTokenRejected");
    assert_eq!(broker.runs().await, 0);
}

/// Runs another executable as the user of the test process, which opens the event pipe `pipe` for reading, and
/// returns how many of the first ten bytes of the channel it read before the channel closed the connection.
async fn bytes_another_executable_reads(pipe: &str) -> usize {
    // The name of an event pipe has letters, digits, `.`, `_` and `-` only.
    let script = format!(
        "$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', '{pipe}', [System.IO.Pipes.PipeDirection]::In); \
         $pipe.Connect(10000); \
         $bytes = New-Object byte[] 10; \
         $total = 0; \
         try {{ \
             while ($total -lt 10) {{ \
                 $read = $pipe.Read($bytes, $total, 10 - $total); \
                 if ($read -eq 0) {{ break }}; \
                 $total += $read \
             }} \
         }} catch [System.IO.IOException] {{ }}; \
         [Console]::Out.Write(\"read $total\")"
    );
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run another executable")
    })
    .await
    .expect("the other executable ran");

    let said = String::from_utf8_lossy(&output.stdout);
    said.strip_prefix("read ")
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("the other executable did not connect to the pipe: {output:?}"))
}

fn event_pipe(reply: &Reply) -> &str {
    reply.body["EventPipe"]
        .as_str()
        .expect("the broker created the event pipe")
}

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §event-channel
#[tokio::test]
async fn another_process_of_the_user_reads_the_frames_of_an_execution_and_none_of_a_bypass() {
    let broker = Broker::with_policy(ALLOW_ALL, "");
    let execution = broker
        .start(&execution_request("request-1", serde_json::json!({})))
        .await;
    let bypass = start_bypass(&broker, TOKEN, &bypass_request("request-2", serde_json::json!({}))).await;

    let of_the_execution = bytes_another_executable_reads(event_pipe(&execution)).await;
    let of_the_bypass = bytes_another_executable_reads(event_pipe(&bypass)).await;

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §frames
    // The first frame is `HELLO`, which has ten bytes.
    assert_eq!(of_the_execution, 10);
    assert_eq!(of_the_bypass, 0);
}
