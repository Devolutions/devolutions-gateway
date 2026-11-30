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
use crate::policy_store::{PolicyStore, TestPolicyFile};
use crate::remote_grant::RemoteGrantStore;
use crate::server::{BrokerState, build_busy_router, build_router_for_client, serve_connection};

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
        "application/json",
        "APPLICATION/Json",
        "application/json; charset=utf-16",
        "application/json;charset=utf-8;version=1",
    ] {
        // The body is malformed, so the first outcome after the media type is `BadRequest`.
        let reply = send(
            &state,
            &client(),
            request(Method::POST, EVALUATE, Some(content_type), "{"),
        )
        .await;

        assert_eq!(
            (reply.status, &reply.body["Code"]),
            (400, &serde_json::json!("BadRequest")),
            "{content_type}"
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
        assert_eq!(reply.members(), ["Code", "Message"], "{target}");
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

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn the_first_five_outcomes_are_answered_without_any_byte_of_the_body() {
    let router = |state: BrokerState, client: PipeClient| build_router_for_client(Arc::new(state), client);

    for (router, path, content_type, status, code) in [
        (build_busy_router(), EVALUATE, "application/json", 503, "BrokerBusy"),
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

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §errors
#[tokio::test]
async fn a_busy_broker_answers_broker_busy_whatever_the_request() {
    for request in [get("/v2/health"), get("/v2/unknown"), post(EVALUATE)] {
        let mut router = build_busy_router();

        let reply = reply(router.call(request).await.expect("the router is infallible")).await;

        reply.assert_error(503, "BrokerBusy");
    }
}

// oracle: mutant answering a request whose path does not start with `/v2/` with a response of the 2.0 encoding
#[tokio::test]
async fn a_path_outside_the_prefix_reaches_the_other_router() {
    let state = Arc::new(state());

    for path in ["/v1/health", "/v2", "/v20/health", "/V2/health", "/"] {
        let served = send(&state, &client(), get(path)).await;
        let mut busy = build_busy_router();
        let busy = reply(busy.call(get(path)).await.expect("the router is infallible")).await;

        assert_ne!(served.body["Code"], "UnknownEndpoint", "{path}");
        assert_eq!(busy.body["Code"], "BrokerPaused", "{path}");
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

// oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §authentication
#[tokio::test]
async fn capabilities_refuse_a_client_the_broker_does_not_authenticate() {
    let state = Arc::new(unauthenticating_state());

    let reply = send(&state, &client(), get("/v2/capabilities")).await;

    reply.assert_error(401, "Unauthenticated");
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
        let state = Arc::new(state_with_policy(rules, enforcement));

        let request = package_request(elevated_with_a_command());

        let reply = send(&state, &client(), post_value(EVALUATE, &request)).await;

        assert_eq!(
            (reply.status, &reply.body["Code"]),
            (422, &serde_json::json!("NotRunnable")),
            "{reply:?}"
        );
        assert_eq!(reply.members(), ["Code", "Decision", "Message"], "{reply:?}");
        assert_eq!(reply.body["Decision"], expected);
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
// Audit mode is on and the policy grants every opt-in the requests use, so nothing but the rule under test refuses them.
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
