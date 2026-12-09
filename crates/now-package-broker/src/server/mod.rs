//! Runtime implementation of the shared NOW package broker server facade.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use now_policy::PolicyDocument;
use now_policy_api::{
    CancelRequest, CancelResponse, CancelResponseKind, CapabilitiesResponse, CapabilitiesResponseKind, Decision,
    DecisionInfo, Elevation, ErrorCode, ErrorResponse, EvaluationResponse, EvaluationResponseKind, ExecutionResponse,
    ExecutionResponseKind, HealthResponse, HealthResponseKind, HealthStatus, ManagerCapability, ManagerName,
    OperationStatus, OperationSubmission, PackageRequest, PolicyManagementResponse, PolicyReplacementRequest,
    PolicyReplacementResponse, PolicyResponse, PolicyResponseKind, PolicyValidationRequest, PolicyValidationResponse,
    StatusRequest, StatusResponse, StatusResponseKind, Transport,
};
use now_policy_server_template::{
    MAX_POLICY_MANAGEMENT_BODY_BYTES, MAX_REQUEST_BODY_BYTES, PackageBrokerServer, SharedPackageBrokerServer,
};
use tracing::{info, trace, warn};
use win_api_wrappers::identity::sid::Sid;

use crate::auth::PipeClient;
use crate::bypass_token::BypassTokenStore;
use crate::command_builder::build_command;
use crate::evaluator;
use crate::executor::{CommandExecutor, ElevatedAccount, ExecutionContext, MachineInstallation, TokenElevationCheck};
use crate::operation_tracker::OperationTracker;
use crate::policy_store::PolicyStore;

mod bypass;
mod connection;
mod execution;
mod pipe_identity;
mod responses;

pub(crate) use bypass::{check_request as check_bypass_request, presented_bypass_token};
pub use connection::serve_connection;
#[cfg(test)]
pub(crate) use connection::serve_connection_with_header_timeout;
pub(crate) use pipe_identity::PipeIdentity;
use responses::{
    api_version, diagnostics, error_response, filter_manager_capabilities, new_operation_id, parse_rule_id,
    policy_info, policy_validity_failure, request_summary, server_context, supported_manager_capabilities,
};

/// A live Windows process identity captured from its process token.
///
/// See the "Instance discovery and targeting" section of the [package-management contract][contract].
///
/// [contract]: https://github.com/Devolutions/devolutions-gateway/blob/68baca143ca85c34141a6464dae190998d1aedb2/crates/agent-channel-proto/CONTRACT.package-management.md#instances
#[derive(Clone, Debug)]
pub struct ProcessIdentity {
    client: PipeClient,
    signature_verified: bool,
}

impl ProcessIdentity {
    /// Captures a process identity and records whether its executable signature is valid.
    pub fn capture(process_id: u32) -> anyhow::Result<Self> {
        let client = PipeClient::from_process_id_for_identity(process_id)?;
        let signature_verified = client.validate_identity_signature().is_ok();
        client.ensure_process_instance()?;
        Ok(Self {
            client,
            signature_verified,
        })
    }

    /// Returns the process ID captured during identity verification.
    pub fn process_id(&self) -> u32 {
        self.client.process_id()
    }

    /// Returns whether the process executable passed signature verification.
    pub fn signature_verified(&self) -> bool {
        self.signature_verified
    }

    /// Returns the executable path captured from the process image.
    pub fn executable_path(&self) -> &std::path::Path {
        self.client.executable_path()
    }

    /// Returns the user SID captured from the process token.
    pub fn user_sid(&self) -> &Sid {
        self.client.user_sid()
    }

    /// Returns whether the process token was elevated when captured.
    pub fn is_elevated(&self) -> bool {
        self.client.is_elevated()
    }

    /// Returns the session ID captured from the process token.
    pub fn session_id(&self) -> anyhow::Result<u32> {
        Ok(self.client.session_id())
    }

    /// Checks that the process belongs to the user logged on to its session.
    pub fn ensure_logged_on_session(&self) -> anyhow::Result<()> {
        crate::executor::ensure_session_user(self.session_id()?, self.user_sid())?;
        self.client.ensure_process_instance()
    }

    /// Resolves the account name under the captured process token.
    pub fn display_name(&self) -> anyhow::Result<String> {
        self.client.display_name()
    }

    /// Checks that the process instance remains live.
    pub fn ensure_process_instance(&self) -> anyhow::Result<()> {
        self.client.ensure_process_instance()
    }

    /// Checks that the process remains live and its executable signature is valid.
    pub fn ensure_valid(&self) -> anyhow::Result<()> {
        if !self.signature_verified {
            anyhow::bail!("process executable signature is not verified");
        }
        self.client.validate_identity_signature()
    }
}

// The unit value marks the scope in which an authenticated policy management request is dispatched.
tokio::task_local! {
    static POLICY_MANAGEMENT_AUTHENTICATED: ();
    static POLICY_WRITE_AUDIT: crate::audit::WriteAudit;
}

/// How long a per-user manager availability probe stays fresh before it is re-run.
const MANAGER_PROBE_TTL: Duration = Duration::from_secs(60);

/// Per-user cache of probed manager availability.
///
/// Probing walks the target user's environment (PATH lookups and file checks); the cache
/// keeps capability requests cheap while still picking up newly (un)installed managers
/// after the TTL elapses.
pub struct ManagerProbeCache {
    ttl: Duration,
    entries: parking_lot::Mutex<HashMap<String, (Instant, Vec<ManagerName>)>>,
}

impl Default for ManagerProbeCache {
    fn default() -> Self {
        Self::with_ttl(MANAGER_PROBE_TTL)
    }
}

impl ManagerProbeCache {
    fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    fn get_fresh(&self, user_key: &str) -> Option<Vec<ManagerName>> {
        let entries = self.entries.lock();
        entries
            .get(user_key)
            .filter(|(probed_at, _)| probed_at.elapsed() < self.ttl)
            .map(|(_, managers)| managers.clone())
    }

    fn insert(&self, user_key: String, managers: Vec<ManagerName>) {
        self.entries.lock().insert(user_key, (Instant::now(), managers));
    }
}

/// Shared server state.
pub struct BrokerState {
    pub policy_store: Arc<PolicyStore>,
    pub executor: Arc<dyn CommandExecutor>,
    pub pipe_name: String,
    pub tracker: OperationTracker,
    pub skip_signature_validation: bool,
    pub manager_probe_cache: ManagerProbeCache,
    /// Bypass tokens the Agent issues and the bypass route consumes; the Agent also reads each bypass token's outcome here.
    pub bypass_tokens: BypassTokenStore,
    /// Reads the MSI product code of the installed Devolutions Agent, which no route uninstalls.
    ///
    /// `Ok(None)` means that no Agent MSI is installed.
    /// An error rejects every request that removes a package.
    pub agent_product_code: fn() -> anyhow::Result<Option<uuid::Uuid>>,
}

/// Reads the MSI product code of the installed Devolutions Agent from the registry.
///
/// `Ok(None)` means that no Agent MSI is installed.
/// The broker and the Agent's remote package operations both decide with this lookup whether an uninstall names the
/// installed Agent.
pub fn read_agent_product_code() -> anyhow::Result<Option<uuid::Uuid>> {
    // UNTESTED: This reads the Agent's own upgrade code and reports a failed read as an error.
    // Another product's code, or a failure reported as "not installed", would let a request uninstall the Agent
    // through an identifier that contains its product code.
    // The tests inject their own lookup, so none runs this one or checks that its two callers are given it.
    // Check both properties, and that the broker task's state and the Agent's remote operations still use this
    // lookup, when changing this.
    Ok(devolutions_agent_shared::windows::registry::get_product_code(
        devolutions_agent_shared::windows::AGENT_UPDATE_CODE,
    )?)
}

struct EvaluatedRequest {
    policy: Arc<PolicyDocument>,
    received_at: DateTime<Utc>,
    completed_at: DateTime<Utc>,
    decision: DecisionInfo,
    would_execute: bool,
    command: Vec<String>,
}

/// `Retry-After` value, in seconds, sent with busy replies.
const BUSY_RETRY_AFTER_SECONDS: &str = "1";

/// Build the busy error answered to clients over a connection limit.
pub(crate) fn busy_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::RETRY_AFTER, BUSY_RETRY_AFTER_SECONDS)],
        Json(error_response(
            ErrorCode::BrokerBusy,
            "package broker is busy; retry later",
        )),
    )
        .into_response()
}

/// Build the error answered to a client whose identity could not be captured.
pub(crate) fn unauthenticated_client_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(error_response(
            ErrorCode::Unauthorized,
            "pipe client authentication failed",
        )),
    )
        .into_response()
}

/// Build the axum router for a single authenticated pipe client.
///
/// Without a pipe identity the bypass route rejects every request because it cannot confirm the client's security context.
#[cfg(test)]
pub(crate) fn build_router_for_client(state: Arc<BrokerState>, client: PipeClient) -> axum::Router {
    build_router(state, client, None)
}

/// Build the router for a connected pipe, whose identity the bypass route confirms per request.
pub(crate) fn build_router_for_pipe(
    state: Arc<BrokerState>,
    client: PipeClient,
    identity: PipeIdentity,
) -> axum::Router {
    build_router(state, client, Some(identity))
}

fn build_router(state: Arc<BrokerState>, client: PipeClient, identity: Option<PipeIdentity>) -> axum::Router {
    let server: SharedPackageBrokerServer = Arc::new(BrokerConnection {
        state: Arc::clone(&state),
        client: client.clone(),
        identity,
    });
    axum::Router::from(now_policy_server_template::api_router_from_shared(server))
        .layer(middleware::from_fn(bypass::normalize_bypass_request))
        .layer(middleware::from_fn(reject_duplicate_policy_json_members))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            authenticate_policy_management,
        ))
        .layer(Extension(client))
}

async fn reject_duplicate_policy_json_members(request: Request, next: Next) -> Response {
    let is_policy_write = matches!(
        (request.method(), request.uri().path()),
        (&Method::POST, "/v1/policy/validate") | (&Method::PUT, "/v1/policy")
    );
    if !is_policy_write || !is_json_content_type(request.headers()) {
        return next.run(request).await;
    }

    let (parts, body) = request.into_parts();
    let bytes = match to_bytes(body, MAX_POLICY_MANAGEMENT_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(error) if body_size_limit_exceeded(&error) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(error_response(
                    ErrorCode::PayloadTooLarge,
                    "request body exceeds the broker limit",
                )),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(error_response(
                    ErrorCode::MalformedDraft,
                    "request body is not a valid broker document",
                )),
            )
                .into_response();
        }
    };
    if reject_duplicate_json_members(&bytes).is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(error_response(
                ErrorCode::MalformedDraft,
                "policy request contains duplicate JSON members",
            )),
        )
            .into_response();
    }

    fn body_size_limit_exceeded(error: &axum::Error) -> bool {
        std::error::Error::source(error).is_some_and(|source| source.is::<http_body_util::LengthLimitError>())
    }

    next.run(Request::from_parts(parts, Body::from(bytes))).await
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<mime::Mime>().ok())
        .is_some_and(|value| {
            value.type_() == mime::APPLICATION && (value.subtype() == mime::JSON || value.suffix() == Some(mime::JSON))
        })
}

fn reject_duplicate_json_members(bytes: &[u8]) -> Result<(), serde_json::Error> {
    struct UniqueJson;

    impl<'de> serde::de::DeserializeSeed<'de> for UniqueJson {
        type Value = ();

        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> serde::de::Visitor<'de> for UniqueJson {
        type Value = ();

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON value without duplicate object members")
        }

        fn visit_bool<E>(self, _: bool) -> Result<(), E>
        where
            E: serde::de::Error,
        {
            Ok(())
        }

        fn visit_i64<E>(self, _: i64) -> Result<(), E>
        where
            E: serde::de::Error,
        {
            Ok(())
        }

        fn visit_u64<E>(self, _: u64) -> Result<(), E>
        where
            E: serde::de::Error,
        {
            Ok(())
        }

        fn visit_f64<E>(self, _: f64) -> Result<(), E>
        where
            E: serde::de::Error,
        {
            Ok(())
        }

        fn visit_str<E>(self, _: &str) -> Result<(), E>
        where
            E: serde::de::Error,
        {
            Ok(())
        }

        fn visit_none<E>(self) -> Result<(), E>
        where
            E: serde::de::Error,
        {
            Ok(())
        }

        fn visit_unit<E>(self) -> Result<(), E>
        where
            E: serde::de::Error,
        {
            Ok(())
        }

        fn visit_some<D>(self, deserializer: D) -> Result<(), D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_seq<A>(self, mut sequence: A) -> Result<(), A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            while sequence.next_element_seed(UniqueJson)?.is_some() {}
            Ok(())
        }

        fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut keys = std::collections::HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !keys.insert(key.clone()) {
                    return Err(serde::de::Error::custom(format!("duplicate JSON member '{key}'")));
                }
                map.next_value_seed(UniqueJson)?;
            }
            Ok(())
        }
    }

    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    serde::de::DeserializeSeed::deserialize(UniqueJson, &mut deserializer)?;
    deserializer.end()
}

async fn authenticate_policy_management(
    State(state): State<Arc<BrokerState>>,
    Extension(client): Extension<PipeClient>,
    request: Request,
    next: Next,
) -> Response {
    let is_policy_write = matches!((request.method(), request.uri().path()), (&Method::PUT, "/v1/policy"));
    let protected = matches!(
        (request.method(), request.uri().path()),
        (&Method::GET, "/v1/policy/management")
            | (&Method::HEAD, "/v1/policy/management")
            | (&Method::POST, "/v1/policy/validate")
            | (&Method::PUT, "/v1/policy")
    );
    // Capability probing inspects the caller's environment, so it requires an authenticated client.
    if matches!(
        (request.method(), request.uri().path()),
        (&Method::GET | &Method::HEAD, "/v1/capabilities")
    ) && let Err(error) = client.validate_connection(state.skip_signature_validation)
    {
        warn!(
            error = format!("{error:#}"),
            "Rejected package broker capabilities request"
        );
        return (
            StatusCode::UNAUTHORIZED,
            Json(error_response(
                ErrorCode::Unauthorized,
                "pipe client authentication failed",
            )),
        )
            .into_response();
    }
    if protected {
        if let Err(error) = client.validate_connection(state.skip_signature_validation) {
            if is_policy_write {
                crate::audit::write_denied(
                    client.user_sid(),
                    client.executable_path(),
                    &configured_policy_path(&state),
                    crate::audit::DenialReason::AuthenticationFailed,
                );
            }
            warn!(error = format!("{error:#}"), "Rejected policy management request");
            return (
                StatusCode::UNAUTHORIZED,
                Json(error_response(
                    ErrorCode::Unauthorized,
                    "pipe client authentication failed",
                )),
            )
                .into_response();
        }
        if is_policy_write && !client.is_elevated_administrator() {
            // Rejected before the body is read, so no request of a caller that may not write the
            // policy escapes its denial record.
            return policy_write_requires_administrator(&state, &client);
        }
        let authenticated = POLICY_MANAGEMENT_AUTHENTICATED.scope((), next.run(request));
        // The attempt is only recorded for a caller allowed to write the policy.
        return if is_policy_write {
            let audit = crate::audit::WriteAudit::begin(
                client.user_sid(),
                client.executable_path(),
                &configured_policy_path(&state),
            );
            POLICY_WRITE_AUDIT.scope(audit, authenticated).await
        } else {
            authenticated.await
        };
    }
    next.run(request).await
}

fn policy_write_requires_administrator(state: &BrokerState, client: &PipeClient) -> Response {
    crate::audit::write_denied(
        client.user_sid(),
        client.executable_path(),
        &configured_policy_path(state),
        crate::audit::DenialReason::AdministratorRequired,
    );
    (StatusCode::FORBIDDEN, Json(administrator_required())).into_response()
}

fn administrator_required() -> ErrorResponse {
    error_response(
        ErrorCode::AdministratorRequired,
        "policy replacement requires an elevated Administrator",
    )
}

fn configured_policy_path(state: &BrokerState) -> PathBuf {
    PathBuf::from(state.policy_store.management_snapshot().configured_path)
}

fn require_policy_management_authentication() -> Result<(), Box<ErrorResponse>> {
    POLICY_MANAGEMENT_AUTHENTICATED.try_with(|()| ()).map_err(|_| {
        Box::new(error_response(
            ErrorCode::Unauthorized,
            "pipe client authentication failed",
        ))
    })
}

struct BrokerConnection {
    state: Arc<BrokerState>,
    client: PipeClient,
    identity: Option<PipeIdentity>,
}

#[async_trait]
impl PackageBrokerServer for BrokerConnection {
    async fn health(&self) -> HealthResponse {
        self.state.health().await
    }

    async fn capabilities(&self) -> CapabilitiesResponse {
        self.state.capabilities(self.client.user_sid()).await
    }

    async fn active_policy(&self) -> Result<PolicyResponse, ErrorResponse> {
        self.client
            .validate_connection(self.state.skip_signature_validation)
            .map_err(|error| {
                warn!(error = format!("{error:#}"), "Rejected package broker policy request");
                error_response(ErrorCode::Unauthorized, "pipe client authentication failed")
            })?;

        self.state.policy_response().map_err(|error| *error)
    }

    async fn policy_management(&self) -> Result<PolicyManagementResponse, ErrorResponse> {
        require_policy_management_authentication().map_err(|error| *error)?;
        Ok(PolicyManagementResponse {
            response_kind: now_policy_api::PolicyManagementResponseKind,
            response_version: api_version(),
            server: server_context(),
            management: self.state.policy_store.management_snapshot(),
        })
    }

    async fn validate_policy(
        &self,
        request: PolicyValidationRequest,
    ) -> Result<PolicyValidationResponse, ErrorResponse> {
        require_policy_management_authentication().map_err(|error| *error)?;
        Ok(PolicyValidationResponse {
            response_kind: now_policy_api::PolicyValidationResponseKind,
            response_version: api_version(),
            server: server_context(),
            validation: self.state.policy_store.validate_draft(&request.draft),
        })
    }

    async fn replace_policy(
        &self,
        request: PolicyReplacementRequest,
    ) -> Result<PolicyReplacementResponse, ErrorResponse> {
        require_policy_management_authentication().map_err(|error| *error)?;
        // The middleware already rejected and recorded any other caller; this keeps the handler
        // safe on its own.
        if !self.client.is_elevated_administrator() {
            return Err(administrator_required());
        }
        let audit = POLICY_WRITE_AUDIT
            .try_with(Clone::clone)
            .map_err(|_| error_response(ErrorCode::InternalError, "policy write audit context is unavailable"))?;
        self.state
            .policy_store
            .replace(request, audit)
            .await
            .map_err(|error| *error)
            .map(|success| PolicyReplacementResponse {
                response_kind: now_policy_api::PolicyReplacementResponseKind,
                response_version: api_version(),
                server: server_context(),
                policy: success.policy,
                validation: success.validation,
                management: success.management,
            })
    }

    async fn evaluate(&self, request: PackageRequest) -> Result<EvaluationResponse, ErrorResponse> {
        self.client
            .validate_request(&request, self.state.skip_signature_validation)
            .map_err(|error| {
                warn!(error = format!("{error:#}"), "Rejected package broker evaluate request");
                error_response(ErrorCode::Unauthorized, "pipe client authentication failed")
            })?;

        self.state.evaluate(request).await.map_err(|error| *error)
    }

    async fn execute(&self, request: PackageRequest) -> Result<ExecutionResponse, ErrorResponse> {
        self.client
            .validate_request(&request, self.state.skip_signature_validation)
            .map_err(|error| {
                warn!(error = format!("{error:#}"), "Rejected package broker execute request");
                error_response(ErrorCode::Unauthorized, "pipe client authentication failed")
            })?;

        self.state
            .execute(request, self.client.user_sid(), self.client.session_id())
            .await
            .map_err(|error| *error)
    }

    async fn execute_grant(
        &self,
        request: PackageRequest,
        bypass_token: now_policy_api::PackageGrant,
    ) -> Result<now_policy_api::GrantExecutionResponse, ErrorResponse> {
        bypass::execute_bypass(&self.state, &self.client, self.identity.as_ref(), request, bypass_token)
            .await
            .map_err(|error| *error)
    }

    async fn status(&self, request: StatusRequest) -> Result<StatusResponse, ErrorResponse> {
        self.client
            .validate_status_request(&request, self.state.skip_signature_validation)
            .map_err(|error| {
                warn!(error = format!("{error:#}"), "Rejected package broker status request");
                error_response(ErrorCode::Unauthorized, "pipe client authentication failed")
            })?;

        let owner_key = request.client.owner_key();
        self.state
            .status_for_client(request, owner_key)
            .await
            .map_err(|error| *error)
    }

    async fn cancel(&self, request: CancelRequest) -> Result<CancelResponse, ErrorResponse> {
        self.client
            .validate_cancel_request(&request, self.state.skip_signature_validation)
            .map_err(|error| {
                warn!(error = format!("{error:#}"), "Rejected package broker cancel request");
                error_response(ErrorCode::Unauthorized, "pipe client authentication failed")
            })?;

        let owner_key = request.client.owner_key();
        self.state
            .cancel_for_client(request, owner_key)
            .await
            .map_err(|error| *error)
    }
}

impl BrokerState {
    fn active_policy_snapshot(&self) -> Option<Arc<PolicyDocument>> {
        self.policy_store.active_policy()
    }

    fn policy_response(&self) -> Result<PolicyResponse, Box<ErrorResponse>> {
        let policy = self
            .active_policy_snapshot()
            .ok_or_else(|| error_response(ErrorCode::NotFound, "active policy is unavailable"))?;

        Ok(PolicyResponse {
            response_kind: PolicyResponseKind,
            response_version: api_version(),
            server: server_context(),
            policy: (*policy).clone(),
        })
    }

    async fn health(&self) -> HealthResponse {
        let policy = self.active_policy_snapshot();
        let (status, policy_id) = match policy.as_ref() {
            Some(policy) => (HealthStatus::Ready, policy.metadata.id.to_string()),
            None => (HealthStatus::Paused, String::new()),
        };

        HealthResponse {
            response_kind: HealthResponseKind,
            response_version: api_version(),
            server: server_context(),
            status,
            policy_id,
        }
    }

    async fn capabilities(&self, user_sid: &Sid) -> CapabilitiesResponse {
        CapabilitiesResponse {
            response_kind: CapabilitiesResponseKind,
            response_version: api_version(),
            server: server_context(),
            transports: vec![Transport::HttpNamedPipe],
            managers: self.probed_manager_capabilities(user_sid).await,
            max_request_body_bytes: MAX_REQUEST_BODY_BYTES as u64,
        }
    }

    /// Capabilities for the managers actually available to the target user.
    ///
    /// Availability is probed through the executor (mirroring execution-time resolution)
    /// and cached per user for [`MANAGER_PROBE_TTL`].
    async fn probed_manager_capabilities(&self, user_sid: &Sid) -> Vec<ManagerCapability> {
        let user_key = user_sid.to_string();

        let available = match self.manager_probe_cache.get_fresh(&user_key) {
            Some(available) => available,
            None => {
                let available = self.executor.probe_managers(user_sid).await;
                info!(
                    user_sid = %user_key,
                    available_managers = ?available,
                    "Probed package manager availability"
                );
                self.manager_probe_cache.insert(user_key, available.clone());
                available
            }
        };

        filter_manager_capabilities(supported_manager_capabilities(), &available)
    }

    async fn evaluate(&self, request: PackageRequest) -> Result<EvaluationResponse, Box<ErrorResponse>> {
        let request = normalize_request(request);
        let evaluated = self.evaluate_request(&request)?;

        Ok(EvaluationResponse {
            response_kind: EvaluationResponseKind,
            response_version: api_version(),
            server: server_context(),
            request_id: request.request_id.clone(),
            received_at: evaluated.received_at,
            completed_at: evaluated.completed_at,
            request: request_summary(&request),
            decision: evaluated.decision,
            would_execute: evaluated.would_execute,
            policy: policy_info(&evaluated.policy),
            diagnostics: diagnostics(&evaluated.command, request.include_command_preview)?,
        })
    }

    /// Evaluates `request` against the policy and, when it allows it, starts the operation for the user `user_sid`
    /// in the session `session_id`.
    ///
    /// The pipe server calls it after authenticating the client; an in-process caller supplies the user and session itself.
    /// Follow the operation with `tracker`.
    pub async fn execute(
        &self,
        request: PackageRequest,
        user_sid: &Sid,
        session_id: u32,
    ) -> Result<ExecutionResponse, Box<ErrorResponse>> {
        let request = normalize_request(request);
        let evaluated = self.evaluate_request(&request)?;
        let operation = if evaluated.would_execute {
            let generated_operation_id = new_operation_id()?;
            let submitted_at = Utc::now();
            let mut context = ExecutionContext {
                kill_processes: request
                    .options
                    .kill_before_operation
                    .iter()
                    .map(|process| process.0.clone())
                    .collect(),
                pre_command: request.options.pre_operation_command.clone(),
                command: evaluated.command.clone(),
                post_command: request.options.post_operation_command.clone(),
                effective_user: request.client.effective_user.clone(),
                user_sid: user_sid.clone(),
                session_id,
                elevation: evaluator::effective_execution_elevation(&request),
                scope: request.options.scope,
                token_elevation_check: TokenElevationCheck::Unchecked,
                elevated_account: local_policy_elevated_account(request.manager),
                custom_install_location: evaluator::custom_install_location(&request).map(PathBuf::from),
                machine_installation: MachineInstallation::required_by(&request),
                capture_output: request.capture_output,
                cancel_token: tokio_util::sync::CancellationToken::new(),
                event_sink: None,
            };

            let owner_key = request.client_owner_key();
            let (operation_id, is_new_operation) = self
                .tracker
                .register(&owner_key, &request, generated_operation_id)
                .map_err(|error| error_response(ErrorCode::Conflict, format!("{error:#}")))?;
            // On idempotent resubmission, return the originally created channel descriptor.
            #[cfg_attr(
                not(windows),
                expect(unused_mut, reason = "only mutated on Windows where event channels exist")
            )]
            let mut event_channel = self
                .tracker
                .get(&operation_id)
                .and_then(|operation| operation.event_channel);
            if is_new_operation {
                // The executor observes the tracked operation's cancel token so a later
                // cancel request can terminate the spawned process.
                if let Some(tracked) = self.tracker.get(&operation_id) {
                    context.cancel_token = tracked.cancel_token;
                }

                // Open the per-operation event channel before returning the response so
                // the advertised pipe is immediately connectable. Best-effort: the
                // operation proceeds without a channel if creation fails.
                #[cfg(windows)]
                {
                    let operation_key = operation_id.to_string();
                    match crate::event_channel::open_operation_channel(&operation_key, user_sid) {
                        Ok((sink, descriptor)) => {
                            self.tracker
                                .set_event_channel(&operation_key, sink.clone(), descriptor.clone());
                            context.event_sink = Some(sink);
                            event_channel = Some(descriptor);
                        }
                        Err(error) => {
                            warn!(
                                operation_id = %operation_key,
                                error = format!("{error:#}"),
                                "Failed to open per-operation event channel; continuing without it"
                            );
                        }
                    }
                }

                execution::spawn_execution(
                    Arc::clone(&self.executor),
                    self.tracker.clone(),
                    operation_id.clone(),
                    context,
                    None,
                );
            }
            // Query the status after spawning so fast executions are reflected in the response.
            let status = self
                .tracker
                .get(&operation_id)
                .map_or(OperationStatus::Starting, |operation| operation.status);

            Some(OperationSubmission {
                operation_id,
                status,
                submitted_at,
                event_channel,
            })
        } else {
            None
        };

        Ok(ExecutionResponse {
            response_kind: ExecutionResponseKind,
            response_version: api_version(),
            server: server_context(),
            request_id: request.request_id.clone(),
            received_at: evaluated.received_at,
            completed_at: evaluated.completed_at,
            request: request_summary(&request),
            decision: evaluated.decision,
            policy: policy_info(&evaluated.policy),
            operation,
            diagnostics: diagnostics(&evaluated.command, request.include_command_preview)?,
        })
    }

    async fn status_for_client(
        &self,
        request: StatusRequest,
        owner_key: String,
    ) -> Result<StatusResponse, Box<ErrorResponse>> {
        let operation = if owner_key.is_empty() {
            self.tracker.get(&request.operation_id)
        } else {
            self.tracker.get_for_owner(&request.operation_id, &owner_key)
        };
        let Some(operation) = operation else {
            return Err(Box::new(error_response(ErrorCode::NotFound, "operation not found")));
        };

        Ok(StatusResponse {
            response_kind: StatusResponseKind,
            response_version: api_version(),
            server: server_context(),
            operation_id: request.operation_id,
            request_id: operation.request_id,
            status: operation.status,
            started_at: operation.started_at,
            completed_at: operation.completed_at,
            exit_code: operation.exit_code,
            message: operation.note,
            details: None,
        })
    }

    async fn cancel_for_client(
        &self,
        request: CancelRequest,
        owner_key: String,
    ) -> Result<CancelResponse, Box<ErrorResponse>> {
        let Some(operation) = self.tracker.request_cancel(&request.operation_id, &owner_key) else {
            return Err(Box::new(error_response(ErrorCode::NotFound, "operation not found")));
        };

        let message = if operation.status == OperationStatus::Canceling {
            info!(operation_id = %request.operation_id, "Cancellation requested for operation");
            "cancellation requested; poll the status endpoint until a terminal status is reached".to_owned()
        } else {
            format!("operation already reached terminal status {:?}", operation.status)
        };

        Ok(CancelResponse {
            response_kind: CancelResponseKind,
            response_version: api_version(),
            server: server_context(),
            operation_id: request.operation_id,
            request_id: operation.request_id,
            status: operation.status,
            message: Some(message),
        })
    }

    fn evaluate_request(&self, request: &PackageRequest) -> Result<EvaluatedRequest, Box<ErrorResponse>> {
        if !evaluator::source_name_is_unambiguous_for_manager(request.manager, &request.source.name) {
            warn!(
                request_id = %request.request_id,
                "Rejecting request: package source name has ambiguous spelling"
            );
            return Err(Box::new(error_response(
                ErrorCode::ValidationFailed,
                "package source name has unsupported leading, trailing, default-ignorable, or wildcard characters",
            )));
        }

        let execution_elevation = evaluator::effective_execution_elevation(request);
        if request.client.requested_elevation == Elevation::Elevated && execution_elevation == Elevation::Standard {
            info!(
                request_id = %request.request_id,
                "Running elevated request with the standard token because it targets the user scope"
            );
        }

        // SECURITY: The broker never removes the Devolutions Agent, which hosts it. Like the
        // gates below, this is not bypassable by policy rules, `defaultDecision`, or audit mode.
        self.reject_agent_uninstall(request)?;

        // SECURITY: Pre/post operation commands are raw command strings executed via
        // cmd.exe with the execution token, and the policy schema cannot restrict
        // their content yet. Running them elevated would grant arbitrary elevated
        // code execution and make the package allowlist moot, so they are only
        // accepted when the execution token is standard (see
        // `evaluator::effective_execution_elevation`; machine scope elevates it).
        // This gate is intentionally not bypassable by policy rules, `defaultDecision`,
        // or audit mode; revisit once the policy schema supports a content allowlist.
        let has_pre_post_commands =
            request.options.pre_operation_command.is_some() || request.options.post_operation_command.is_some();
        if has_pre_post_commands && execution_elevation == Elevation::Elevated {
            warn!(
                request_id = %request.request_id,
                "Rejecting request: pre/post operation commands are not allowed for elevated execution"
            );
            return Err(Box::new(error_response(
                ErrorCode::ValidationFailed,
                "pre/post operation commands are only allowed for non-elevated execution",
            )));
        }

        // An elevated Chocolatey plan runs as LocalSystem in session 0, where nobody sees an installer's window, so an interactive installer would wait until the operation is canceled.
        // Like the gates above, this is not bypassable by policy rules, `defaultDecision`, or audit mode.
        if request.options.interactive
            && execution_elevation == Elevation::Elevated
            && local_policy_elevated_account(request.manager) == ElevatedAccount::LocalSystem
        {
            warn!(
                request_id = %request.request_id,
                "Rejecting request: interactive elevated Chocolatey operation"
            );
            return Err(Box::new(error_response(
                ErrorCode::ValidationFailed,
                "interactive elevated Chocolatey operations are not supported",
            )));
        }

        // Kill-before-operation entries are passed to `taskkill /IM`, which accepts wildcards.
        // Like the gates above, this is not bypassable by audit mode.
        if evaluator::has_unacceptable_kill_process_name(request) {
            warn!(
                request_id = %request.request_id,
                "Rejecting request: unacceptable kill-before-operation process name"
            );
            return Err(Box::new(error_response(
                ErrorCode::ValidationFailed,
                "kill-before-operation entries must be process names without an extension or ending in .exe, \
                 without wildcards, path separators, quotes, or control characters",
            )));
        }

        // A custom install location (typed or passed through WinGet custom parameters) must be a
        // single plain local drive path. Like the gates above, this is not bypassable by audit mode.
        if evaluator::has_unacceptable_install_location(request) {
            warn!(
                request_id = %request.request_id,
                "Rejecting request: unacceptable custom install location"
            );
            return Err(Box::new(error_response(
                ErrorCode::ValidationFailed,
                "custom install location must be a single absolute local drive path without relative segments",
            )));
        }

        // A scope that custom parameters leave unknown may be machine-wide, or, run elevated, for the user alone.
        // Like the gates above, this is not bypassable by audit mode.
        if evaluator::has_unknown_custom_scope(request) {
            warn!(
                request_id = %request.request_id,
                "Rejecting request: custom parameters leave the scope unknown"
            );
            return Err(Box::new(error_response(
                ErrorCode::ValidationFailed,
                unknown_custom_scope_message(request.manager),
            )));
        }

        // A request that acts machine-wide with the standard token, without asking for the machine scope, would
        // install, update or uninstall for every user without saying so.
        // Like the gates above, this is not bypassable by audit mode.
        if evaluator::has_unannounced_machine_scope(request) {
            warn!(
                request_id = %request.request_id,
                "Rejecting request: machine-wide operation without the machine scope"
            );
            return Err(Box::new(error_response(
                ErrorCode::ValidationFailed,
                "an operation that acts machine-wide must request the machine scope",
            )));
        }

        let received_at = Utc::now();
        let policy = self
            .active_policy_snapshot()
            .ok_or_else(|| error_response(ErrorCode::BrokerPaused, "active policy is unavailable"))?;

        if let Some(reason) = policy_validity_failure(&policy, received_at) {
            warn!(%reason, "Rejecting request: policy outside validity window");
            return Err(Box::new(error_response(ErrorCode::Forbidden, reason)));
        }

        trace!(
            operation = %request.operation,
            manager = %request.manager,
            package_id = %request.package.id,
            request_id = %request.request_id,
            "Evaluating policy for request",
        );

        let decision = evaluator::evaluate(&policy, request);
        let audit_mode = policy.enforcement.audit_mode == Some(true);
        if audit_mode {
            info!(
                real_decision = %decision.decision,
                rule_id = %decision.rule_id,
                "Audit mode enabled; decision is not enforced",
            );
        }

        let effective_decision = if audit_mode {
            Decision::Allow
        } else {
            match decision.decision {
                now_policy::Decision::Allow => Decision::Allow,
                now_policy::Decision::Deny => Decision::Deny,
            }
        };

        let reason = if audit_mode && decision.decision != now_policy::Decision::Allow {
            format!(
                "[Audit mode] Not enforced. Policy decision was {} (rule '{}'): {}",
                decision.decision, decision.rule_id, decision.reason
            )
        } else {
            decision.reason
        };

        let command = if effective_decision == Decision::Allow {
            build_command(request).map_err(|error| error_response(ErrorCode::ValidationFailed, format!("{error:#}")))?
        } else {
            Vec::new()
        };

        Ok(EvaluatedRequest {
            policy,
            received_at,
            completed_at: Utc::now(),
            decision: DecisionInfo {
                decision: effective_decision,
                rule_id: parse_rule_id(&decision.rule_id)?,
                reason,
            },
            would_execute: effective_decision == Decision::Allow,
            command,
        })
    }

    /// Rejects a request that uninstalls the Devolutions Agent, which hosts the broker.
    ///
    /// Every route that executes a request applies this before it starts or spends anything, so no policy and no
    /// bypass token can lift it.
    /// For a bypass token, this realizes the rule of the Agent's device-management [intent].
    ///
    /// [intent]: ../../../../devolutions-agent/src/device_management/INTENT.md#device-management-remote-operations
    fn reject_agent_uninstall(&self, request: &PackageRequest) -> Result<(), Box<ErrorResponse>> {
        if evaluator::uninstalls_protected_package(request, self.installed_agent_product_code(request)?) {
            warn!(
                request_id = %request.request_id,
                package_id = %request.package.id,
                "Rejecting request: the package is protected from uninstallation"
            );
            return Err(Box::new(error_response(
                ErrorCode::ValidationFailed,
                "the package broker does not uninstall the Devolutions Agent",
            )));
        }

        Ok(())
    }

    /// MSI product code of the installed Devolutions Agent, for requests that remove a package.
    ///
    /// Fails closed: a request that removes a package is rejected when the product code cannot be read.
    #[expect(
        clippy::result_large_err,
        reason = "the shared API contract requires ErrorResponse values"
    )]
    fn installed_agent_product_code(&self, request: &PackageRequest) -> Result<Option<uuid::Uuid>, ErrorResponse> {
        if !evaluator::removes_package(request) {
            return Ok(None);
        }

        (self.agent_product_code)().map_err(|error| {
            warn!(
                request_id = %request.request_id,
                error = format!("{error:#}"),
                "Rejecting request: failed to read the installed Devolutions Agent product code"
            );
            error_response(
                ErrorCode::ValidationFailed,
                "the package broker cannot verify that the request does not uninstall the Devolutions Agent",
            )
        })
    }
}

trait ClientOwnerKey {
    fn owner_key(&self) -> String;
}

impl ClientOwnerKey for now_policy_api::ClientContext {
    fn owner_key(&self) -> String {
        format!(
            "{}|{}",
            self.effective_user.to_lowercase(),
            self.client_executable_path.to_lowercase()
        )
    }
}

trait PackageRequestClientOwner {
    fn client_owner_key(&self) -> String;
}

impl PackageRequestClientOwner for PackageRequest {
    fn client_owner_key(&self) -> String {
        self.client.owner_key()
    }
}

/// Account that runs an elevated plan of `manager` on the local-policy route.
///
/// SECURITY: Chocolatey copies the variables of the requester's `HKCU\Environment` into its own process and its package scripts, unless it runs as LocalSystem.
/// Those variables make processes load code the requester chose, so an elevated Chocolatey plan runs as LocalSystem.
fn local_policy_elevated_account(manager: ManagerName) -> ElevatedAccount {
    match manager {
        ManagerName::Chocolatey => ElevatedAccount::LocalSystem,
        _ => ElevatedAccount::RequesterLinkedToken,
    }
}

/// The error for a request whose custom parameters leave the scope unknown.
///
/// Only WinGet custom parameters set a scope, so only WinGet requests get advice on its option grammar.
fn unknown_custom_scope_message(manager: ManagerName) -> &'static str {
    match manager {
        ManagerName::Winget => {
            "custom parameters leave the scope unknown: set the scope either in the request or with one \
             --scope user or --scope machine placed before the other custom parameters, because an option the \
             broker does not know, such as --verbose-logs, may take the next element as its value"
        }
        _ => "custom parameters leave the scope unknown",
    }
}

/// Normalize equivalent request spellings before policy evaluation and command building.
///
/// An empty custom install location means "not set", so every component (policy evaluation, the command
/// builders and operation tracking) sees `None`.
/// A whitespace-only location is kept, so it asks for a custom install location and fails the install
/// location check.
/// Kill-before-operation names without an extension get `.exe` appended.
/// An elevated WinGet update that selects no scope selects the machine scope.
fn normalize_request(mut request: PackageRequest) -> PackageRequest {
    if request
        .options
        .custom_install_location
        .as_deref()
        .is_some_and(str::is_empty)
    {
        request.options.custom_install_location = None;
    }
    for process in &mut request.options.kill_before_operation {
        if let Cow::Owned(name) = evaluator::normalize_kill_process_name(&process.0) {
            process.0 = name;
        }
    }
    // An elevated WinGet update acts on a machine-wide installation, so policy rules and WinGet both see the machine scope.
    if MachineInstallation::required_by(&request).is_some() && evaluator::effective_scope(&request).is_none() {
        request.options.scope = Some(now_policy_api::Scope::Machine);
    }
    request
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, StatusCode};
    use axum::response::Response;
    use chrono::Utc;
    use now_policy::{PolicyEnforcement, PolicyFormatVersion, PolicyMetadata, ResourceId};
    use now_policy_api as api;
    use now_policy_api::Scope;
    use tower_service::Service as _;

    use super::*;
    use crate::executor::{ExecutionOutput, OperationCanceled, ProcessStartedCallback};

    struct NoopExecutor;

    #[async_trait]
    impl CommandExecutor for NoopExecutor {
        async fn execute(
            &self,
            _ctx: &ExecutionContext,
            _process_started: Option<ProcessStartedCallback>,
        ) -> anyhow::Result<ExecutionOutput> {
            anyhow::bail!("not used in tests")
        }
    }

    struct FakeExecutor {
        available: Vec<ManagerName>,
        probe_count: AtomicUsize,
    }

    #[async_trait]
    impl CommandExecutor for FakeExecutor {
        async fn execute(
            &self,
            _ctx: &ExecutionContext,
            _process_started: Option<ProcessStartedCallback>,
        ) -> anyhow::Result<ExecutionOutput> {
            anyhow::bail!("not used in this test")
        }

        async fn probe_managers(&self, _user_sid: &Sid) -> Vec<ManagerName> {
            self.probe_count.fetch_add(1, Ordering::SeqCst);
            self.available.clone()
        }
    }

    /// The most permissive policy possible: default Allow, no rules, audit mode on.
    fn permissive_policy() -> PolicyDocument {
        PolicyDocument {
            policy_format_version: PolicyFormatVersion::current(),
            metadata: PolicyMetadata {
                id: ResourceId::from("test-policy"),
                publisher: "Test".to_owned(),
                revision: 1,
                published_at: Utc::now(),
                valid_from: None,
                valid_until: None,
                description: None,
                support_url: None,
            },
            enforcement: PolicyEnforcement {
                default_decision: now_policy::Decision::Allow,
                audit_mode: Some(true),
            },
            rules: Vec::new(),
        }
    }

    fn state() -> BrokerState {
        BrokerState {
            policy_store: PolicyStore::for_tests(Some(permissive_policy())),
            executor: Arc::new(NoopExecutor),
            pipe_name: "test-pipe".to_owned(),
            tracker: OperationTracker::new(),
            skip_signature_validation: true,
            manager_probe_cache: Default::default(),
            bypass_tokens: BypassTokenStore::new(),
            agent_product_code: || Ok(None),
        }
    }

    fn shared_state(policy: Option<PolicyDocument>) -> Arc<BrokerState> {
        let mut state = state();
        state.policy_store = PolicyStore::for_tests(policy);
        Arc::new(state)
    }

    async fn route_request(state: Arc<BrokerState>, method: Method, uri: &str) -> Response {
        let client = PipeClient::from_current_process().expect("capture current test process");
        route_raw(state, client, method, uri, None, Body::empty()).await
    }

    async fn route_raw(
        state: Arc<BrokerState>,
        client: PipeClient,
        method: Method,
        uri: &str,
        content_type: Option<&str>,
        body: Body,
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(content_type) = content_type {
            builder = builder.header("content-type", content_type);
        }
        let mut router = build_router_for_client(state, client);
        router
            .call(builder.body(body).expect("valid test request"))
            .await
            .expect("router is infallible")
    }

    async fn response_json(response: Response) -> serde_json::Value {
        let body = to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read response body");
        serde_json::from_slice(&body).expect("response is valid JSON")
    }

    #[test]
    fn duplicate_json_members_are_rejected_before_value_deserialization() {
        for body in [
            br#"{"Interactive":false,"Interactive":null}"#.as_slice(),
            br#"{"Match":{"Managers":["Winget"],"Managers":["Choco"]}}"#.as_slice(),
            br#"{"Rules":[{"Match":{"SourceNames":["winget"],"SourceNames":["store"]}}]}"#.as_slice(),
        ] {
            assert!(reject_duplicate_json_members(body).is_err());
        }
        assert!(reject_duplicate_json_members(br#"{"Interactive":null,"Match":{"Managers":["Winget"]}}"#).is_ok());
    }

    #[test]
    fn policy_json_content_types_match_the_json_extractor() {
        for content_type in [
            "application/json",
            "Application/JSON; charset=utf-8",
            "application/vnd.now-policy+json",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(axum::http::header::CONTENT_TYPE, content_type.parse().unwrap());
            assert!(is_json_content_type(&headers), "{content_type}");
        }
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::CONTENT_TYPE, "application/jsonp".parse().unwrap());
        assert!(!is_json_content_type(&headers));
    }

    #[tokio::test]
    async fn policy_write_routes_reject_duplicate_members_before_draft_conversion() {
        let client = PipeClient::test_with_authority(true, true).expect("create elevated test client");
        let draft = serde_json::json!({
            "PolicyFormatVersion": "1.0.0",
            "Metadata": { "Id": "created", "Publisher": "Test" },
            "Enforcement": { "DefaultDecision": "Deny" },
            "Rules": [{ "Id": "rule", "Priority": 0, "Decision": "Deny", "Match": { "Managers": ["Winget"], "Interactive": null }}]
        });
        let validation_state = shared_state(None);
        let valid_validation = serde_json::json!({
            "RequestKind": "PolicyValidationRequest",
            "RequestVersion": "1.0",
            "Draft": draft,
        });
        let response = route_json(
            Arc::clone(&validation_state),
            client.clone(),
            Method::POST,
            "/v1/policy/validate",
            valid_validation,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let replacement_state = shared_state(None);
        let replacement_draft = serde_json::json!({
            "PolicyFormatVersion": "1.0.0",
            "Metadata": { "Id": "replacement", "Publisher": "Test" },
            "Enforcement": { "DefaultDecision": "Deny" },
            "Rules": [{ "Id": "rule", "Priority": 0, "Decision": "Deny", "Match": { "Managers": ["Winget"], "Interactive": null }}]
        });
        let validation = replacement_state.policy_store.validate_draft(&replacement_draft);
        let valid_replacement = serde_json::json!({
            "RequestKind": "PolicyReplacementRequest",
            "RequestVersion": "1.0",
            "ExpectedStoreToken": replacement_state.policy_store.management_snapshot().store_token,
            "Operation": "Create",
            "ConflictHandling": "Reject",
            "Draft": replacement_draft,
            "ValidationReceipt": validation.validation_receipt.expect("valid receipt"),
        });
        let response = route_json(
            Arc::clone(&replacement_state),
            client.clone(),
            Method::PUT,
            "/v1/policy",
            valid_replacement,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        for (state, method, path, content_type, body) in [
            (
                validation_state,
                Method::POST,
                "/v1/policy/validate",
                "application/vnd.now-policy+json",
                r#"{"RequestKind":"PolicyValidationRequest","RequestVersion":"1.0","Draft":{"PolicyFormatVersion":"1.0.0","Metadata":{"Id":"created","Publisher":"Test","Publisher":"Test"},"Enforcement":{"DefaultDecision":"Deny"},"Rules":[]}}"#,
            ),
            (
                replacement_state,
                Method::PUT,
                "/v1/policy",
                "Application/JSON; charset=utf-8",
                r#"{"RequestKind":"PolicyReplacementRequest","RequestVersion":"1.0","ExpectedStoreToken":"invalid","Operation":"Create","ConflictHandling":"Reject","ValidationReceipt":"invalid","Draft":{"PolicyFormatVersion":"1.0.0","Metadata":{"Id":"created","Publisher":"Test","Publisher":"Test"},"Enforcement":{"DefaultDecision":"Deny"},"Rules":[]}}"#,
            ),
        ] {
            let response = route_raw(
                state,
                client.clone(),
                method,
                path,
                Some(content_type),
                Body::from(body),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert_eq!(response_json(response).await["Code"], "MalformedDraft");
        }
    }

    async fn route_json(
        state: Arc<BrokerState>,
        client: PipeClient,
        method: Method,
        uri: &str,
        body: serde_json::Value,
    ) -> Response {
        let mut router = build_router_for_client(state, client);
        router
            .call(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).expect("serialize request")))
                    .expect("valid test request"),
            )
            .await
            .expect("router is infallible")
    }

    #[tokio::test]
    async fn policy_route_rejects_unsigned_client() {
        let mut state = state();
        state.skip_signature_validation = false;
        let response = route_request(Arc::new(state), Method::GET, "/v1/policy").await;

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let body = response_json(response).await;
        let error: ErrorResponse = serde_json::from_value(body.clone()).expect("deserialize error response");
        assert_eq!(error.code, ErrorCode::Unauthorized);
        assert_eq!(error.message, "pipe client authentication failed");
        assert!(body.get("Policy").is_none());
    }

    #[tokio::test]
    async fn policy_management_authentication_precedes_body_extraction() {
        let mut state = state();
        state.skip_signature_validation = false;
        let state = Arc::new(state);
        let client = PipeClient::from_current_process().expect("capture current test process");
        let response = route_raw(
            Arc::clone(&state),
            client.clone(),
            Method::HEAD,
            "/v1/policy/management",
            None,
            Body::empty(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        for (method, path, body) in [
            (Method::POST, "/v1/policy/validate", Body::from("{")),
            (
                Method::POST,
                "/v1/policy/validate",
                Body::from(vec![b'x'; MAX_POLICY_MANAGEMENT_BODY_BYTES + 1]),
            ),
            (Method::PUT, "/v1/policy", Body::from("{")),
        ] {
            let response = route_raw(
                Arc::clone(&state),
                client.clone(),
                method,
                path,
                Some("application/json"),
                body,
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(response_json(response).await["Code"], "Unauthorized");
        }
    }

    #[tokio::test]
    async fn policy_management_handlers_require_the_middleware_marker() {
        let server = BrokerConnection {
            state: shared_state(None),
            client: PipeClient::from_current_process().expect("capture current test process"),
            identity: None,
        };
        let error = server
            .policy_management()
            .await
            .expect_err("direct handler invocation must be rejected");
        assert_eq!(error.code, ErrorCode::Unauthorized);
    }

    #[test]
    fn policy_response_returns_not_found_when_unavailable() {
        let Err(error) = shared_state(None).policy_response() else {
            panic!("expected unavailable policy response");
        };
        assert_eq!(error.code, ErrorCode::NotFound);
        assert_eq!(error.message, "active policy is unavailable");
    }

    #[tokio::test]
    async fn shared_router_exposes_policy_management_routes() {
        let elevated = PipeClient::test_with_authority(true, true).expect("test client");
        for (method, uri, expected_status) in [
            (Method::GET, "/v1/policy/management", StatusCode::OK),
            (Method::POST, "/v1/policy/validate", StatusCode::UNSUPPORTED_MEDIA_TYPE),
            (Method::PUT, "/v1/policy", StatusCode::UNSUPPORTED_MEDIA_TYPE),
            (Method::DELETE, "/v1/policy", StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let response = route_raw(
                shared_state(Some(permissive_policy())),
                elevated.clone(),
                method,
                uri,
                None,
                Body::empty(),
            )
            .await;
            assert_eq!(response.status(), expected_status, "{uri}");
        }
    }

    #[tokio::test]
    async fn management_is_authenticated_but_only_elevated_administrators_can_write() {
        let unelevated = PipeClient::test_with_authority(false, false).expect("test client");
        let management = route_json(
            shared_state(None),
            unelevated.clone(),
            Method::GET,
            "/v1/policy/management",
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(management.status(), StatusCode::OK);

        let draft = serde_json::json!({
            "PolicyFormatVersion": "1.0.0",
            "Metadata": { "Id": "created", "Publisher": "Test" },
            "Enforcement": { "DefaultDecision": "Deny" },
            "Rules": []
        });
        let validated = route_json(
            shared_state(None),
            unelevated.clone(),
            Method::POST,
            "/v1/policy/validate",
            serde_json::json!({
                "RequestKind": "PolicyValidationRequest",
                "RequestVersion": "1.0",
                "Draft": draft.clone()
            }),
        )
        .await;
        assert_eq!(validated.status(), StatusCode::OK);

        let state = shared_state(None);
        let validation = state.policy_store.validate_draft(&draft);
        let replacement = serde_json::json!({
            "RequestKind": "PolicyReplacementRequest",
            "RequestVersion": "1.0",
            "ExpectedStoreToken": state.policy_store.management_snapshot().store_token,
            "Operation": "Create",
            "ConflictHandling": "Reject",
            "Draft": draft,
            "ValidationReceipt": validation.validation_receipt.expect("valid receipt")
        });
        let denied = route_json(
            Arc::clone(&state),
            unelevated,
            Method::PUT,
            "/v1/policy",
            replacement.clone(),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response_json(denied).await["Code"],
            serde_json::Value::String("AdministratorRequired".to_owned())
        );

        let elevated = PipeClient::test_with_authority(true, true).expect("test client");
        let accepted = route_json(state, elevated, Method::PUT, "/v1/policy", replacement).await;
        assert_eq!(accepted.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rejected_policy_writes_are_summarized_while_authorized_writes_are_audited() {
        crate::audit::tests::take_events();
        let codes = |events: Vec<sysevent::Entry>| events.iter().map(|entry| entry.event_code).collect::<Vec<_>>();
        let draft = serde_json::json!({
            "PolicyFormatVersion": "1.0.0",
            "Metadata": { "Id": "created", "Publisher": "Test" },
            "Enforcement": { "DefaultDecision": "Deny" },
            "Rules": []
        });
        let state = shared_state(None);
        let validation = state.policy_store.validate_draft(&draft);
        let replacement = serde_json::json!({
            "RequestKind": "PolicyReplacementRequest",
            "RequestVersion": "1.0",
            "ExpectedStoreToken": state.policy_store.management_snapshot().store_token,
            "Operation": "Create",
            "ConflictHandling": "Reject",
            "Draft": draft,
            "ValidationReceipt": validation.validation_receipt.expect("valid receipt")
        });

        let mut unsigned = state_with_policy_store(&state);
        unsigned.skip_signature_validation = false;
        let unsigned = Arc::new(unsigned);
        let unelevated = PipeClient::test_with_authority(false, false).expect("test client");
        for _ in 0..50 {
            let response = route_json(
                Arc::clone(&unsigned),
                unelevated.clone(),
                Method::PUT,
                "/v1/policy",
                replacement.clone(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

            let response = route_json(
                Arc::clone(&state),
                unelevated.clone(),
                Method::PUT,
                "/v1/policy",
                replacement.clone(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);

            // A body the broker cannot read is still rejected, and counted, as a denial.
            let response = route_raw(
                Arc::clone(&state),
                unelevated.clone(),
                Method::PUT,
                "/v1/policy",
                Some("application/json"),
                Body::from("{"),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }

        let events = crate::audit::tests::take_events();
        assert_eq!(
            codes(events.clone()),
            [
                Some(agent_sysevent_codes::POLICY_WRITE_DENIED),
                Some(agent_sysevent_codes::POLICY_WRITE_DENIED)
            ],
            "only the first denial of each reason is logged, and no attempt is recorded"
        );
        let reasons = events
            .iter()
            .flat_map(|entry| &entry.fields)
            .filter(|(name, _)| name == "reason")
            .map(|(_, value)| value.as_str())
            .collect::<Vec<_>>();
        assert_eq!(reasons, ["authentication_failed", "administrator_required"]);

        let elevated = PipeClient::test_with_authority(true, true).expect("test client");
        let accepted = route_json(Arc::clone(&state), elevated, Method::PUT, "/v1/policy", replacement).await;
        assert_eq!(accepted.status(), StatusCode::OK);
        assert_eq!(
            codes(crate::audit::tests::take_events()),
            [
                Some(agent_sysevent_codes::POLICY_WRITE_ATTEMPTED),
                Some(agent_sysevent_codes::POLICY_CREATE_SUCCEEDED)
            ]
        );

        crate::audit::summarize_pending_denials();
        let summaries = crate::audit::tests::take_events();
        assert_eq!(summaries.len(), 2, "one summary per caller and reason");
        let summaries = summaries
            .iter()
            .map(|entry| {
                assert_eq!(
                    entry.event_code,
                    Some(agent_sysevent_codes::POLICY_WRITE_DENIED_SUMMARY)
                );
                let field = |name: &str| {
                    entry
                        .fields
                        .iter()
                        .find_map(|(field, value)| (field == name).then(|| value.clone()))
                        .expect("summary field")
                };
                (field("reason"), field("suppressed"))
            })
            .collect::<HashMap<_, _>>();
        assert_eq!(
            summaries,
            HashMap::from([
                ("authentication_failed".to_owned(), "49".to_owned()),
                ("administrator_required".to_owned(), "99".to_owned()),
            ])
        );
    }

    fn state_with_policy_store(state: &BrokerState) -> BrokerState {
        BrokerState {
            policy_store: Arc::clone(&state.policy_store),
            ..self::state()
        }
    }

    #[test]
    fn concurrent_policy_replacement_returns_only_complete_snapshots() {
        let policy_a = permissive_policy();
        let mut policy_b =
            now_policy::schema::parse_policy_json(include_str!("../assets/samples/corporate-allowlist.policy.json"))
                .expect("sample policy is valid");
        policy_b.metadata.id = ResourceId::from("replacement-policy");
        policy_b.metadata.revision = 42;

        let current_policy_json = serde_json::to_value(&policy_a).unwrap();
        let replacement_policy_json = serde_json::to_value(&policy_b).unwrap();
        let policy_a = Arc::new(policy_a);
        let policy_b = Arc::new(policy_b);
        let state = shared_state(Some((*policy_a).clone()));

        const READER_COUNT: usize = 4;
        const ITERATIONS: usize = 1_000;
        let barrier = Arc::new(std::sync::Barrier::new(READER_COUNT + 1));

        std::thread::scope(|scope| {
            for _ in 0..READER_COUNT {
                let state = Arc::clone(&state);
                let barrier = Arc::clone(&barrier);
                let current_policy_json = &current_policy_json;
                let replacement_policy_json = &replacement_policy_json;
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..ITERATIONS {
                        let response = state.policy_response().expect("active policy response");
                        let actual = serde_json::to_value(response.policy).unwrap();
                        assert!(
                            actual == *current_policy_json || actual == *replacement_policy_json,
                            "response mixed two policy snapshots"
                        );
                        std::thread::yield_now();
                    }
                });
            }

            barrier.wait();
            for index in 0..ITERATIONS {
                let replacement = if index % 2 == 0 {
                    Arc::clone(&policy_b)
                } else {
                    Arc::clone(&policy_a)
                };
                state.policy_store.test_set_active(replacement);
                std::thread::yield_now();
            }
        });
    }

    fn request() -> PackageRequest {
        PackageRequest {
            request_kind: api::PackageRequestKind,
            request_version: api::API_VERSION_STR.into(),
            request_id: api::ResourceId::from("req-1"),
            created_at: Utc::now(),
            operation: api::Operation::Install,
            manager: ManagerName::Winget,
            source: api::RequestSource {
                name: "winget".to_owned(),
                url: None,
            },
            package: api::RequestPackage {
                id: api::PackageIdentifier("Contoso.Tools".to_owned()),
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
                transport: Transport::HttpNamedPipe,
                requested_elevation: Elevation::Elevated,
                effective_user: "DOMAIN\\user".to_owned(),
                client_executable_path: "C:\\Program Files\\Devolutions\\Package Broker\\PackageBrokerClient.exe"
                    .to_owned(),
                client_version: "1.0.0".to_owned(),
            },
            include_command_preview: false,
            capture_output: false,
        }
    }

    // oracle: mutant advertising a custom parameter or an operation that the command builder refuses
    #[test]
    fn capabilities_advertise_only_what_the_command_builders_accept() {
        let capabilities = supported_manager_capabilities();
        for (manager, source, id, parameter) in [
            (ManagerName::PowerShell, "PSGallery", "Pester", "-AllowClobber"),
            (ManagerName::PowerShell7, "PSGallery", "Pester", "-NoClobber"),
            (ManagerName::Scoop, "main", "7zip", "--no-cache"),
        ] {
            let capability = capabilities
                .iter()
                .find(|capability| capability.manager == manager)
                .expect("advertised manager");
            let mut request = request();
            // Elevation is checked apart from the advertised operations, and an elevated Windows PowerShell request is always refused.
            request.client.requested_elevation = Elevation::Standard;
            request.manager = manager;
            request.source.name = source.to_owned();
            request.package.id = api::PackageIdentifier(id.to_owned());

            for operation in [
                api::Operation::Install,
                api::Operation::Update,
                api::Operation::Uninstall,
            ] {
                request.operation = operation;
                assert_eq!(
                    capability.operations.contains(&operation),
                    build_command(&request).is_ok(),
                    "{manager:?} {operation:?}"
                );
            }

            request.operation = api::Operation::Install;
            request.options.custom_parameters = vec![api::CustomParameterString(parameter.to_owned())];
            assert_eq!(
                capability.supports_custom_parameters,
                build_command(&request).is_ok(),
                "{manager:?} {parameter}"
            );
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §operations
    #[test]
    fn legacy_update_cannot_bypass_a_source_deny_with_an_empty_source() {
        use std::collections::BTreeSet;

        let mut policy = permissive_policy();
        policy.enforcement.audit_mode = Some(false);
        policy.rules.push(now_policy::PolicyRule {
            id: ResourceId::from("deny-winget"),
            enabled: true,
            priority: 100,
            decision: now_policy::Decision::Deny,
            reason: None,
            match_criteria: now_policy::PolicyMatch {
                managers: BTreeSet::from([now_policy::ManagerName::Winget]),
                source_names: BTreeSet::from([now_policy::SourceName::parse("winget").unwrap()]),
                ..Default::default()
            },
            constraints: None,
        });
        let state = shared_state(Some(policy));
        let mut request = request();
        request.operation = api::Operation::Update;
        assert!(!state.evaluate_request(&request).unwrap().would_execute);

        request.source.name.clear();
        assert!(
            state
                .evaluate_request(&request)
                .map_or(true, |evaluated| !evaluated.would_execute)
        );
    }

    #[test]
    fn elevated_pre_operation_command_is_rejected_even_under_permissive_policy() {
        let mut request = request();
        request.client.requested_elevation = Elevation::Elevated;
        request.options.pre_operation_command = Some("calc.exe".to_owned());

        let Err(error) = state().evaluate_request(&request) else {
            panic!("expected pre-operation command to be rejected");
        };
        assert_eq!(error.code, ErrorCode::ValidationFailed);
    }

    #[test]
    fn elevated_post_operation_command_is_rejected_even_under_permissive_policy() {
        let mut request = request();
        request.client.requested_elevation = Elevation::Elevated;
        request.options.post_operation_command = Some("calc.exe".to_owned());

        let Err(error) = state().evaluate_request(&request) else {
            panic!("expected post-operation command to be rejected");
        };
        assert_eq!(error.code, ErrorCode::ValidationFailed);
    }

    #[test]
    fn machine_scope_pre_operation_command_is_rejected() {
        // Machine scope elevates the execution token even with standard elevation.
        let mut request = request();
        request.client.requested_elevation = Elevation::Standard;
        request.options.scope = Some(Scope::Machine);
        request.options.pre_operation_command = Some("calc.exe".to_owned());

        let Err(error) = state().evaluate_request(&request) else {
            panic!("expected pre-operation command to be rejected");
        };
        assert_eq!(error.code, ErrorCode::ValidationFailed);
    }

    #[test]
    fn elevated_user_scope_pre_post_commands_are_accepted() {
        // oracle: mutant Rejecting standard user-scope pre/post commands based on requested elevation.
        // Explicit user scope runs with the standard token even when elevation is requested.
        let mut request = request();
        request.client.requested_elevation = Elevation::Elevated;
        request.options.scope = Some(Scope::User);
        request.options.pre_operation_command = Some("echo before".to_owned());
        request.options.post_operation_command = Some("echo after".to_owned());

        let Ok(evaluated) = state().evaluate_request(&request) else {
            panic!("expected elevated user-scope pre/post commands to be accepted");
        };
        assert!(evaluated.would_execute);
    }

    #[test]
    fn interactive_elevated_chocolatey_requests_are_refused() {
        // oracle: regression DGW-535
        let state = state();
        // Chocolatey acts machine-wide, so its requests name the machine scope, which elevates them.
        let request_for = |manager: ManagerName, source: &str, id: &str, interactive: bool| {
            let mut request = request();
            request.manager = manager;
            request.source.name = source.to_owned();
            request.package.id = api::PackageIdentifier(id.to_owned());
            request.options.scope = Some(Scope::Machine);
            request.options.interactive = interactive;
            request
        };

        let refused = request_for(ManagerName::Chocolatey, "chocolatey", "contoso", true);
        let Err(error) = state.evaluate_request(&refused) else {
            panic!("expected an interactive elevated Chocolatey request to be refused");
        };
        assert_eq!(error.code, ErrorCode::ValidationFailed);
        assert_eq!(
            error.message,
            "interactive elevated Chocolatey operations are not supported"
        );

        for (name, accepted) in [
            (
                "silent elevated Chocolatey",
                request_for(ManagerName::Chocolatey, "chocolatey", "contoso", false),
            ),
            (
                "interactive elevated WinGet",
                request_for(ManagerName::Winget, "winget", "Contoso.Tools", true),
            ),
        ] {
            let evaluated = state
                .evaluate_request(&accepted)
                .unwrap_or_else(|error| panic!("{name}: {}", error.message));
            assert!(evaluated.would_execute, "{name}");
        }
    }

    #[test]
    fn unacceptable_kill_process_names_are_rejected_even_under_permissive_policy() {
        // oracle: mutant Allowing wildcard kill targets under a permissive policy.
        for name in [
            "*",
            "Code*.exe",
            "C?de.exe",
            r"C:\Tools\Code.exe",
            "dir/Code.exe",
            "\"Code.exe\"",
            "chrome.bat",
            "*",
        ] {
            let mut request = request();
            request.options.kill_before_operation = vec![api::ProcessName(name.to_owned())];

            let Err(error) = state().evaluate_request(&normalize_request(request)) else {
                panic!("expected kill-before-operation entry {name:?} to be rejected");
            };
            assert_eq!(error.code, ErrorCode::ValidationFailed, "{name:?}");
        }

        for name in ["Code.exe", "Chrome.EXE"] {
            let mut request = request();
            request.options.kill_before_operation = vec![api::ProcessName(name.to_owned())];
            assert!(
                state().evaluate_request(&normalize_request(request)).is_ok(),
                "{name:?}"
            );
        }
    }

    #[tokio::test]
    async fn elevated_chocolatey_plans_run_as_local_system_and_others_with_the_linked_token() {
        // oracle: mutant running an elevated Chocolatey plan with the requester's linked token, or another manager's as LocalSystem
        let executor = Arc::new(CapturingExecutor::default());
        let state = state_with_executor(Arc::clone(&executor) as Arc<dyn CommandExecutor>);
        // Uninstall is the only elevated PowerShell 7 operation the broker accepts.
        let cases = [
            (
                ManagerName::Chocolatey,
                api::Operation::Install,
                "chocolatey",
                "contoso",
                ElevatedAccount::LocalSystem,
            ),
            (
                ManagerName::Winget,
                api::Operation::Install,
                "winget",
                "Contoso.Tools",
                ElevatedAccount::RequesterLinkedToken,
            ),
            (
                ManagerName::PowerShell7,
                api::Operation::Uninstall,
                "PSGallery",
                "Pester",
                ElevatedAccount::RequesterLinkedToken,
            ),
        ];
        for (index, (manager, operation, source, id, _)) in cases.iter().enumerate() {
            let mut request = request();
            request.request_id = api::ResourceId::from(format!("req-{index}"));
            request.manager = *manager;
            request.operation = *operation;
            request.source.name = (*source).to_owned();
            request.package.id = api::PackageIdentifier((*id).to_owned());
            request.options.scope = Some(Scope::Machine);

            let operation = submit_operation(&state, &request).await;
            wait_for_status(&state, &request, &operation.operation_id).await;
        }

        let contexts = executor.contexts.lock().expect("contexts lock");
        assert_eq!(contexts.len(), cases.len());
        for (context, (manager, _, _, _, account)) in contexts.iter().zip(cases) {
            assert!(context.requires_elevation(), "{manager:?}");
            assert_eq!(context.elevated_account, account, "{manager:?}");
        }
    }

    #[tokio::test]
    async fn kill_process_names_without_an_extension_execute_with_exe_appended() {
        // oracle: mutant Failing to normalize extensionless kill targets before execution.
        let executor = Arc::new(CapturingExecutor::default());
        let state = state_with_executor(Arc::clone(&executor) as Arc<dyn CommandExecutor>);
        let mut request = request();
        request.options.kill_before_operation = vec![
            api::ProcessName("chrome".to_owned()),
            api::ProcessName("Code.EXE".to_owned()),
        ];
        assert_eq!(
            normalize_request(request.clone())
                .options
                .kill_before_operation
                .iter()
                .map(|process| process.0.as_str())
                .collect::<Vec<_>>(),
            ["chrome.exe", "Code.EXE"]
        );

        let operation = submit_operation(&state, &request).await;
        wait_for_status(&state, &request, &operation.operation_id).await;

        let contexts = executor.contexts.lock().expect("contexts lock");
        assert_eq!(contexts[0].kill_processes, ["chrome.exe", "Code.EXE"]);
    }

    #[test]
    fn agent_uninstall_is_rejected_even_under_permissive_policy() {
        // oracle: mutant Allowing named Agent removal under a permissive policy.
        let mut request = request();
        request.operation = api::Operation::Uninstall;
        request.package.id = api::PackageIdentifier("Devolutions.Agent".to_owned());

        let Err(error) = state().evaluate_request(&request) else {
            panic!("expected the Agent uninstall to be rejected");
        };
        assert_eq!(error.code, ErrorCode::ValidationFailed);
    }

    #[test]
    fn non_elevated_pre_post_commands_are_accepted() {
        let mut request = request();
        request.client.requested_elevation = Elevation::Standard;
        request.options.scope = Some(Scope::User);
        request.options.pre_operation_command = Some("echo before".to_owned());
        request.options.post_operation_command = Some("echo after".to_owned());

        let Ok(evaluated) = state().evaluate_request(&request) else {
            panic!("expected non-elevated pre/post commands to be accepted");
        };
        assert!(evaluated.would_execute);
    }

    #[test]
    fn unacceptable_install_location_is_rejected_even_under_permissive_policy() {
        let mut request = request();
        request.options.custom_install_location = Some(r"C:\Tools\..\Windows\System32".to_owned());

        let Err(error) = state().evaluate_request(&normalize_request(request)) else {
            panic!("expected install location to be rejected");
        };
        assert_eq!(error.code, ErrorCode::ValidationFailed);
    }

    #[test]
    fn empty_install_location_is_treated_as_unset() {
        let mut request = request();
        request.options.custom_install_location = Some(String::new());
        let request = normalize_request(request);
        assert_eq!(request.options.custom_install_location, None);

        let Ok(evaluated) = state().evaluate_request(&request) else {
            panic!("expected an empty install location to be treated as unset");
        };
        assert!(evaluated.would_execute);
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §install-location
    #[test]
    fn whitespace_only_install_location_fails_the_install_location_check() {
        for location in ["  ", "\t"] {
            let mut request = request();
            request.options.custom_install_location = Some(location.to_owned());

            let Err(error) = state().evaluate_request(&normalize_request(request)) else {
                panic!("expected install location {location:?} to be rejected");
            };
            assert_eq!(error.code, ErrorCode::ValidationFailed, "{location:?}");
        }
    }

    // oracle: contract Devolutions/now-libraries@469ce8575463:policies/CONTRACT.policy.md §reading
    #[test]
    fn machine_wide_operation_without_machine_scope_is_rejected_under_permissive_policy() {
        let mut chocolatey = request();
        chocolatey.manager = ManagerName::Chocolatey;
        chocolatey.source.name = "chocolatey".to_owned();
        chocolatey.client.requested_elevation = Elevation::Standard;

        let mut winget_machine = request();
        winget_machine.client.requested_elevation = Elevation::Standard;
        winget_machine.options.custom_parameters = vec![api::CustomParameterString("--scope=machine".to_owned())];

        let mut winget_conflict = request();
        winget_conflict.options.scope = Some(Scope::User);
        winget_conflict.options.custom_parameters = vec![api::CustomParameterString("--scope=user".to_owned())];

        for request in [chocolatey, winget_machine, winget_conflict] {
            let manager = request.manager;
            let Err(error) = state().evaluate_request(&normalize_request(request)) else {
                panic!("expected the {manager:?} request to be rejected");
            };
            assert_eq!(error.code, ErrorCode::ValidationFailed, "{manager:?}");
        }

        // Asking for elevation runs the machine-wide operation with the token it needs.
        let mut request = request();
        request.manager = ManagerName::Chocolatey;
        request.source.name = "chocolatey".to_owned();
        let Ok(evaluated) = state().evaluate_request(&normalize_request(request)) else {
            panic!("expected an elevated Chocolatey request to be evaluated");
        };
        assert!(evaluated.would_execute);
    }

    // oracle: regression Devolutions/devolutions-gateway#2224 discussion_r4800688011
    #[test]
    fn scope_gate_errors_name_only_their_own_cause() {
        // A machine-wide Chocolatey request has no custom parameters, so its error says nothing about them.
        let mut chocolatey = request();
        chocolatey.manager = ManagerName::Chocolatey;
        chocolatey.source.name = "chocolatey".to_owned();
        chocolatey.client.requested_elevation = Elevation::Standard;
        let Err(error) = state().evaluate_request(&normalize_request(chocolatey)) else {
            panic!("expected the machine-wide Chocolatey request to be rejected");
        };
        assert!(error.message.contains("machine scope"), "{}", error.message);
        assert!(!error.message.contains("custom parameters"), "{}", error.message);
        assert!(!error.message.contains("--"), "{}", error.message);

        // A WinGet scope that `--verbose-logs` may take as its value gets advice on the WinGet option.
        let mut winget = request();
        winget.options.custom_parameters = ["--verbose-logs", "--scope=user"]
            .map(|value| api::CustomParameterString(value.to_owned()))
            .to_vec();
        let Err(error) = state().evaluate_request(&normalize_request(winget)) else {
            panic!("expected the WinGet request with an unknown scope to be rejected");
        };
        assert!(error.message.contains("scope unknown"), "{}", error.message);
        assert!(error.message.contains("--scope"), "{}", error.message);
        assert!(!error.message.contains("machine-wide"), "{}", error.message);
    }

    // oracle: contract Devolutions/now-libraries@fd4c8f548a3c:policies/CONTRACT.policy.md §reading
    #[test]
    fn elevated_request_whose_custom_parameters_leave_the_scope_unknown_is_rejected() {
        let custom = |values: &[&str]| {
            values
                .iter()
                .map(|value| api::CustomParameterString((*value).to_owned()))
                .collect::<Vec<_>>()
        };

        for (scope, parameters) in [
            // `--verbose-logs` may take `--scope=user` as its value.
            (None, &["--verbose-logs", "--scope=user"][..]),
            (None, &["--scope", "user", "--scope", "machine"]),
            (Some(Scope::Machine), &["--scope=machine"]),
        ] {
            let mut unknown = request();
            unknown.client.requested_elevation = Elevation::Elevated;
            unknown.options.scope = scope;
            unknown.options.custom_parameters = custom(parameters);
            let Err(error) = state().evaluate_request(&normalize_request(unknown)) else {
                panic!("expected the elevated request with {scope:?} and {parameters:?} to be rejected");
            };
            assert_eq!(error.code, ErrorCode::ValidationFailed, "{scope:?} {parameters:?}");
        }

        // `--scope=machine` after an element that names no option sets the scope.
        let mut known = request();
        known.client.requested_elevation = Elevation::Elevated;
        known.options.custom_parameters = custom(&["--log", "out.txt", "--scope=machine"]);
        let Ok(evaluated) = state().evaluate_request(&normalize_request(known)) else {
            panic!("expected the elevated request with the machine scope to be evaluated");
        };
        assert!(evaluated.would_execute);
    }

    #[test]
    fn dotnet_with_empty_install_location_installs_globally() {
        let mut request = request();
        request.manager = ManagerName::Dotnet;
        request.source.name = "nuget.org".to_owned();
        request.client.requested_elevation = Elevation::Standard;
        request.options.custom_install_location = Some(String::new());

        let Ok(evaluated) = state().evaluate_request(&normalize_request(request)) else {
            panic!("expected dotnet request to be evaluated");
        };
        assert!(
            evaluated.command.contains(&"--global".to_owned()),
            "{:?}",
            evaluated.command
        );
        assert!(
            !evaluated.command.contains(&"--tool-path".to_owned()),
            "{:?}",
            evaluated.command
        );
    }

    #[test]
    fn request_without_pre_post_commands_is_evaluated() {
        let Ok(evaluated) = state().evaluate_request(&request()) else {
            panic!("expected request to be evaluated");
        };
        assert!(evaluated.would_execute);
    }

    #[test]
    fn package_evaluation_without_policy_remains_paused() {
        let Err(error) = shared_state(None).evaluate_request(&request()) else {
            panic!("expected unavailable policy to pause package evaluation");
        };
        assert_eq!(error.code, ErrorCode::BrokerPaused);
    }

    fn make_state(available: Vec<ManagerName>) -> (Arc<BrokerState>, Arc<FakeExecutor>) {
        make_state_with_cache(available, Default::default())
    }

    fn make_state_with_cache(
        available: Vec<ManagerName>,
        manager_probe_cache: ManagerProbeCache,
    ) -> (Arc<BrokerState>, Arc<FakeExecutor>) {
        let executor = Arc::new(FakeExecutor {
            available,
            probe_count: AtomicUsize::new(0),
        });
        let state = Arc::new(BrokerState {
            policy_store: PolicyStore::for_tests(None),
            executor: Arc::clone(&executor) as Arc<dyn CommandExecutor>,
            pipe_name: "test-pipe".to_owned(),
            tracker: OperationTracker::new(),
            skip_signature_validation: true,
            manager_probe_cache,
            bypass_tokens: BypassTokenStore::new(),
            agent_product_code: || Ok(None),
        });
        (state, executor)
    }

    fn test_sid() -> Sid {
        Sid::from_well_known(windows::Win32::Security::WinLocalSystemSid, None).unwrap()
    }

    #[tokio::test]
    async fn capabilities_route_rejects_unauthenticated_client_before_probing() {
        let executor = Arc::new(FakeExecutor {
            available: vec![ManagerName::Winget],
            probe_count: AtomicUsize::new(0),
        });
        let mut state = state();
        state.executor = Arc::clone(&executor) as Arc<dyn CommandExecutor>;
        state.skip_signature_validation = false;
        let state = Arc::new(state);

        for method in [Method::GET, Method::HEAD] {
            let response = route_request(Arc::clone(&state), method.clone(), "/v1/capabilities").await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method}");
        }
        assert_eq!(executor.probe_count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn capabilities_route_serves_authenticated_client() {
        let (state, executor) = make_state(vec![ManagerName::Winget]);

        let response = route_request(state, Method::GET, "/v1/capabilities").await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(executor.probe_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn capabilities_only_advertise_probed_managers() {
        let (state, _) = make_state(vec![ManagerName::Winget, ManagerName::PowerShell]);

        let response = state.capabilities(&test_sid()).await;

        let managers: Vec<ManagerName> = response.managers.iter().map(|capability| capability.manager).collect();
        assert_eq!(managers, vec![ManagerName::Winget, ManagerName::PowerShell]);
    }

    #[tokio::test]
    async fn capabilities_empty_when_no_manager_available() {
        let (state, _) = make_state(Vec::new());

        let response = state.capabilities(&test_sid()).await;

        assert!(response.managers.is_empty());
    }

    #[tokio::test]
    async fn manager_probe_is_cached_per_user() {
        let (state, executor) = make_state(vec![ManagerName::Winget]);
        let sid = test_sid();

        state.capabilities(&sid).await;
        state.capabilities(&sid).await;

        assert_eq!(executor.probe_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn manager_probe_is_refreshed_after_ttl_expiry() {
        let (state, executor) =
            make_state_with_cache(vec![ManagerName::Winget], ManagerProbeCache::with_ttl(Duration::ZERO));
        let sid = test_sid();

        state.capabilities(&sid).await;
        state.capabilities(&sid).await;

        assert_eq!(executor.probe_count.load(Ordering::SeqCst), 2);
    }

    // ─── Cancellation ────────────────────────────────────────────────────────

    /// Executor that blocks until the operation's cancel token fires, then reports cancellation.
    struct CancelableExecutor;

    #[async_trait]
    impl CommandExecutor for CancelableExecutor {
        async fn execute(
            &self,
            ctx: &ExecutionContext,
            _process_started: Option<ProcessStartedCallback>,
        ) -> anyhow::Result<ExecutionOutput> {
            ctx.cancel_token.cancelled().await;
            Err(anyhow::Error::new(OperationCanceled))
        }
    }

    /// Executor that never finishes, even when canceled (keeps operations in Canceling).
    struct StuckExecutor;

    #[async_trait]
    impl CommandExecutor for StuckExecutor {
        async fn execute(
            &self,
            _ctx: &ExecutionContext,
            _process_started: Option<ProcessStartedCallback>,
        ) -> anyhow::Result<ExecutionOutput> {
            std::future::pending().await
        }
    }

    /// Executor that completes instantly with exit code 0.
    struct InstantExecutor;

    #[async_trait]
    impl CommandExecutor for InstantExecutor {
        async fn execute(
            &self,
            _ctx: &ExecutionContext,
            _process_started: Option<ProcessStartedCallback>,
        ) -> anyhow::Result<ExecutionOutput> {
            Ok(ExecutionOutput {
                exit_code: 0,
                stdout: String::new(),
                started_at: Some(Utc::now()),
            })
        }
    }

    /// Executor that records the execution context and completes instantly.
    #[derive(Default)]
    struct CapturingExecutor {
        contexts: std::sync::Mutex<Vec<ExecutionContext>>,
    }

    #[async_trait]
    impl CommandExecutor for CapturingExecutor {
        async fn execute(
            &self,
            ctx: &ExecutionContext,
            _process_started: Option<ProcessStartedCallback>,
        ) -> anyhow::Result<ExecutionOutput> {
            self.contexts.lock().expect("contexts lock").push(ctx.clone());
            Ok(ExecutionOutput {
                exit_code: 0,
                stdout: String::new(),
                started_at: Some(Utc::now()),
            })
        }
    }

    #[tokio::test]
    async fn elevated_user_scope_request_executes_with_the_standard_token() {
        // oracle: mutant Keeping elevated execution for an explicitly user-scoped request.
        let executor = Arc::new(CapturingExecutor::default());
        let state = state_with_executor(Arc::clone(&executor) as Arc<dyn CommandExecutor>);
        let mut request = request();
        request.client.requested_elevation = Elevation::Elevated;
        request.options.scope = Some(Scope::User);
        request.options.custom_install_location = Some(r"c:\Tools\Contoso".to_owned());

        let operation = submit_operation(&state, &request).await;
        wait_for_status(&state, &request, &operation.operation_id).await;

        let contexts = executor.contexts.lock().expect("contexts lock");
        let [context] = contexts.as_slice() else {
            panic!("expected one execution, got {}", contexts.len());
        };
        assert_eq!(context.elevation, Elevation::Standard);
        assert!(!context.requires_elevation());
        assert_eq!(
            context.custom_install_location.as_deref(),
            Some(std::path::Path::new(r"C:\Tools\Contoso"))
        );
    }

    /// Runs `request` through the local-policy route and returns the context the executor received.
    async fn executed_context(request: &PackageRequest) -> ExecutionContext {
        let executor = Arc::new(CapturingExecutor::default());
        let state = state_with_executor(Arc::clone(&executor) as Arc<dyn CommandExecutor>);
        let operation = submit_operation(&state, request).await;
        wait_for_status(&state, request, &operation.operation_id).await;

        let mut contexts = executor.contexts.lock().expect("contexts lock");
        assert_eq!(contexts.len(), 1, "expected one execution");
        contexts.remove(0)
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[tokio::test]
    async fn elevated_winget_update_proves_a_machine_installation_with_machine_scope() {
        let mut request = request();
        request.operation = api::Operation::Update;

        let context = executed_context(&request).await;

        assert_eq!(
            context.machine_installation,
            Some(MachineInstallation {
                source: "winget".to_owned(),
                package_id: "Contoso.Tools".to_owned(),
            })
        );
        assert!(
            context.command.windows(2).any(|pair| pair == ["--scope", "machine"]),
            "{:?}",
            context.command
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[tokio::test]
    async fn elevated_winget_update_without_a_scope_matches_rules_as_machine_scope() {
        use std::collections::BTreeSet;

        let policy = |default_decision, rule_decision, scope| {
            let mut policy = permissive_policy();
            policy.enforcement.audit_mode = Some(false);
            policy.enforcement.default_decision = default_decision;
            policy.rules.push(now_policy::PolicyRule {
                id: ResourceId::from("scope-rule"),
                enabled: true,
                priority: 100,
                decision: rule_decision,
                reason: None,
                match_criteria: now_policy::PolicyMatch {
                    scopes: BTreeSet::from([scope]),
                    ..Default::default()
                },
                constraints: None,
            });
            policy
        };
        let mut request = request();
        request.operation = api::Operation::Update;

        for (name, policy) in [
            (
                "allow machine",
                policy(
                    now_policy::Decision::Deny,
                    now_policy::Decision::Allow,
                    now_policy::Scope::Machine,
                ),
            ),
            (
                "deny user",
                policy(
                    now_policy::Decision::Allow,
                    now_policy::Decision::Deny,
                    now_policy::Scope::User,
                ),
            ),
        ] {
            let response = shared_state(Some(policy))
                .evaluate(request.clone())
                .await
                .expect("evaluate");
            assert_eq!(response.decision.decision, Decision::Allow, "{name}");
        }
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[tokio::test]
    async fn elevated_winget_update_keeps_a_scope_its_custom_parameters_select() {
        let mut request = request();
        request.operation = api::Operation::Update;
        request.options.custom_parameters = vec![api::CustomParameterString("--scope=machine".to_owned())];

        let context = executed_context(&request).await;

        assert!(context.machine_installation.is_some());
        assert_eq!(
            context
                .command
                .iter()
                .filter(|argument| argument.starts_with("--scope"))
                .count(),
            1,
            "{:?}",
            context.command
        );
    }

    // oracle: contract crates/agent-channel-proto/CONTRACT.package-management.md §local-elevated-updates
    #[tokio::test]
    async fn requests_other_than_elevated_winget_updates_prove_nothing() {
        let update = || {
            let mut request = request();
            request.operation = api::Operation::Update;
            request
        };
        let standard = PackageRequest {
            request_id: api::ResourceId::from("standard"),
            client: api::ClientContext {
                requested_elevation: Elevation::Standard,
                ..update().client
            },
            ..update()
        };
        let user_scope = PackageRequest {
            request_id: api::ResourceId::from("user-scope"),
            options: api::RequestOptions {
                scope: Some(Scope::User),
                ..update().options
            },
            ..update()
        };
        let install = PackageRequest {
            request_id: api::ResourceId::from("install"),
            operation: api::Operation::Install,
            ..update()
        };
        let chocolatey = PackageRequest {
            request_id: api::ResourceId::from("chocolatey"),
            manager: ManagerName::Chocolatey,
            package: api::RequestPackage {
                id: api::PackageIdentifier("contoso".to_owned()),
                ..update().package
            },
            ..update()
        };

        for (name, request) in [
            ("standard", standard),
            ("user scope", user_scope),
            ("install", install),
            ("chocolatey", chocolatey),
        ] {
            assert_eq!(executed_context(&request).await.machine_installation, None, "{name}");
        }
    }

    fn state_with_executor(executor: Arc<dyn CommandExecutor>) -> BrokerState {
        BrokerState {
            policy_store: PolicyStore::for_tests(Some(permissive_policy())),
            executor,
            pipe_name: "test-pipe".to_owned(),
            tracker: OperationTracker::new(),
            skip_signature_validation: true,
            manager_probe_cache: Default::default(),
            bypass_tokens: BypassTokenStore::new(),
            agent_product_code: || Ok(None),
        }
    }

    fn cancel_request(operation_id: &api::ResourceId, client: &api::ClientContext) -> CancelRequest {
        CancelRequest {
            request_kind: api::CancelRequestKind,
            request_version: api::API_VERSION_STR.into(),
            operation_id: operation_id.clone(),
            client: client.clone(),
        }
    }

    fn status_request(operation_id: &api::ResourceId, client: &api::ClientContext) -> StatusRequest {
        StatusRequest {
            request_kind: api::StatusRequestKind,
            request_version: api::API_VERSION_STR.into(),
            operation_id: operation_id.clone(),
            client: client.clone(),
        }
    }

    async fn submit_operation(state: &BrokerState, request: &PackageRequest) -> OperationSubmission {
        // Use the real test-process user SID: the per-operation event pipe ACL only
        // admits the requesting client user (plus SYSTEM/Administrators).
        let token = win_api_wrappers::process::Process::current_process()
            .token(windows::Win32::Security::TOKEN_QUERY)
            .expect("open current process token");
        let user_sid = token.sid_and_attributes().expect("query token user SID").sid;
        let session_id = token.session_id().expect("query token session ID");
        let response = state
            .execute(request.clone(), &user_sid, session_id)
            .await
            .expect("execute request accepted");
        response.operation.expect("operation submitted")
    }

    async fn wait_for_status(
        state: &BrokerState,
        request: &PackageRequest,
        operation_id: &api::ResourceId,
    ) -> StatusResponse {
        for _ in 0..100 {
            let status = state
                .status_for_client(
                    status_request(operation_id, &request.client),
                    request.client_owner_key(),
                )
                .await
                .expect("status query succeeds");
            if status.status.is_terminal() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("operation did not reach a terminal status in time");
    }

    #[tokio::test]
    async fn cancel_of_running_operation_reports_canceling_then_canceled() {
        let state = state_with_executor(Arc::new(CancelableExecutor));
        let request = request();
        let operation = submit_operation(&state, &request).await;

        let response = state
            .cancel_for_client(
                cancel_request(&operation.operation_id, &request.client),
                request.client_owner_key(),
            )
            .await
            .expect("cancel accepted");

        assert_eq!(response.status, OperationStatus::Canceling);
        assert_eq!(response.request_id, request.request_id);

        let status = wait_for_status(&state, &request, &operation.operation_id).await;
        assert_eq!(status.status, OperationStatus::Canceled);
    }

    #[tokio::test]
    async fn cancel_is_idempotent_while_canceling() {
        let state = state_with_executor(Arc::new(StuckExecutor));
        let request = request();
        let operation = submit_operation(&state, &request).await;

        for _ in 0..2 {
            let response = state
                .cancel_for_client(
                    cancel_request(&operation.operation_id, &request.client),
                    request.client_owner_key(),
                )
                .await
                .expect("cancel accepted");
            assert_eq!(response.status, OperationStatus::Canceling);
        }

        let status = state
            .status_for_client(
                status_request(&operation.operation_id, &request.client),
                request.client_owner_key(),
            )
            .await
            .expect("status query succeeds");
        assert_eq!(status.status, OperationStatus::Canceling);
    }

    #[tokio::test]
    async fn cancel_of_completed_operation_returns_terminal_status() {
        let state = state_with_executor(Arc::new(InstantExecutor));
        let request = request();
        let operation = submit_operation(&state, &request).await;

        let terminal = wait_for_status(&state, &request, &operation.operation_id).await;
        assert_eq!(terminal.status, OperationStatus::Completed);

        let response = state
            .cancel_for_client(
                cancel_request(&operation.operation_id, &request.client),
                request.client_owner_key(),
            )
            .await
            .expect("cancel of terminal operation is idempotent");
        assert_eq!(response.status, OperationStatus::Completed);

        // The operation stays Completed after the cancel attempt.
        let status = state
            .status_for_client(
                status_request(&operation.operation_id, &request.client),
                request.client_owner_key(),
            )
            .await
            .expect("status query succeeds");
        assert_eq!(status.status, OperationStatus::Completed);
    }

    #[tokio::test]
    async fn cancel_of_unknown_operation_is_not_found() {
        let state = state_with_executor(Arc::new(StuckExecutor));
        let request = request();

        let error = state
            .cancel_for_client(
                cancel_request(&api::ResourceId::from("does-not-exist"), &request.client),
                request.client_owner_key(),
            )
            .await
            .expect_err("unknown operation is rejected");
        assert_eq!(error.code, ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn cancel_by_different_owner_is_not_found() {
        let state = state_with_executor(Arc::new(StuckExecutor));
        let request = request();
        let operation = submit_operation(&state, &request).await;

        let error = state
            .cancel_for_client(
                cancel_request(&operation.operation_id, &request.client),
                "someone|else".to_owned(),
            )
            .await
            .expect_err("foreign operation is rejected");
        assert_eq!(error.code, ErrorCode::NotFound);
    }

    // ─── Event channel ───────────────────────────────────────────────────────

    use now_policy_api::event_channel::{
        EVENT_CHANNEL_VERSION_MAJOR, EVENT_CHANNEL_VERSION_MINOR, EventFrame, EventFrameDecoder,
    };

    /// Executor that emits output through the operation's event sink, honoring `capture_output`.
    struct StreamingExecutor;

    #[async_trait]
    impl CommandExecutor for StreamingExecutor {
        async fn execute(
            &self,
            ctx: &ExecutionContext,
            process_started: Option<ProcessStartedCallback>,
        ) -> anyhow::Result<ExecutionOutput> {
            if let Some(process_started) = process_started {
                process_started(Utc::now());
            }
            if ctx.capture_output
                && let Some(sink) = &ctx.event_sink
            {
                sink.stdout("installing π...\n".as_bytes());
                sink.stderr(b"warning: low disk space\n");
            }
            Ok(ExecutionOutput {
                exit_code: 0,
                stdout: String::new(),
                started_at: Some(Utc::now()),
            })
        }
    }

    /// Connect to an operation's event pipe (bare name) and read frames until `Finish`.
    async fn read_channel_frames(pipe_name: &str) -> Vec<EventFrame> {
        use tokio::io::AsyncReadExt as _;

        let path = format!(r"\\.\pipe\{pipe_name}");
        let mut client = tokio::net::windows::named_pipe::ClientOptions::new()
            .write(false)
            .open(&path)
            .expect("connect to event channel pipe");

        let mut decoder = EventFrameDecoder::new();
        let mut frames = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let read = match client.read(&mut buffer).await {
                Ok(0) => break,
                Ok(read) => read,
                Err(_) => break,
            };
            decoder.extend(&buffer[..read]);
            while let Some(frame) = decoder.next_frame().expect("valid frame stream") {
                let finish = frame == EventFrame::Finish;
                frames.push(frame);
                if finish {
                    return frames;
                }
            }
        }
        panic!("event channel stream ended without a Finish frame");
    }

    #[tokio::test]
    async fn execute_returns_connectable_event_channel_with_status_frames_only() {
        let state = state_with_executor(Arc::new(InstantExecutor));
        let request = request(); // capture_output: false.
        let operation = submit_operation(&state, &request).await;

        let channel = operation.event_channel.expect("event channel advertised");
        assert_eq!(channel.kind, api::EventChannelKind::LocalPipe);
        assert_eq!(
            channel.path,
            format!("Devolutions.Now.PackageBroker.Operation.{}", operation.operation_id)
        );

        wait_for_status(&state, &request, &operation.operation_id).await;

        let frames = read_channel_frames(&channel.path).await;
        assert_eq!(
            frames.first(),
            Some(&EventFrame::Hello {
                version_major: EVENT_CHANNEL_VERSION_MAJOR,
                version_minor: EVENT_CHANNEL_VERSION_MINOR,
            })
        );
        assert_eq!(frames.last(), Some(&EventFrame::Finish));
        assert!(
            frames[1..frames.len() - 1]
                .iter()
                .all(|frame| *frame == EventFrame::StatusUpdated),
            "CaptureOutput=false must yield status frames only: {frames:?}"
        );
        assert!(
            frames[1..].contains(&EventFrame::StatusUpdated),
            "at least the terminal transition must be signalled"
        );
    }

    #[tokio::test]
    async fn execute_streams_captured_output_over_event_channel() {
        let state = state_with_executor(Arc::new(StreamingExecutor));
        let mut request = request();
        request.capture_output = true;
        let operation = submit_operation(&state, &request).await;
        let channel = operation.event_channel.expect("event channel advertised");

        wait_for_status(&state, &request, &operation.operation_id).await;

        let frames = read_channel_frames(&channel.path).await;
        assert_eq!(
            frames,
            [
                EventFrame::Hello {
                    version_major: EVENT_CHANNEL_VERSION_MAJOR,
                    version_minor: EVENT_CHANNEL_VERSION_MINOR,
                },
                EventFrame::StatusUpdated, // Running.
                EventFrame::Stdout("installing π...\n".to_owned()),
                EventFrame::Stderr("warning: low disk space\n".to_owned()),
                EventFrame::StatusUpdated, // Completed.
                EventFrame::Finish,
            ]
        );
    }

    #[tokio::test]
    async fn resubmitted_request_reuses_the_same_event_channel() {
        let state = state_with_executor(Arc::new(StuckExecutor));
        let request = request();
        let first = submit_operation(&state, &request).await;
        let second = submit_operation(&state, &request).await;

        assert_eq!(second.operation_id, first.operation_id);
        assert_eq!(second.event_channel, first.event_channel);
        assert!(first.event_channel.is_some());
    }
}
