use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Json, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::DgwState;
use crate::extract::AgentManagementAccess;
use crate::http::{HttpError, HttpErrorBuilder};

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ManagementEventKind {
    AgentHello,
    InventorySnapshot,
    MetricBatch,
    ProtocolReadiness,
    TaskAck,
    TaskProgress,
    TaskResult,
}

impl From<agent_tunnel::management::ManagementEventKind> for ManagementEventKind {
    fn from(value: agent_tunnel::management::ManagementEventKind) -> Self {
        match value {
            agent_tunnel::management::ManagementEventKind::AgentHello => Self::AgentHello,
            agent_tunnel::management::ManagementEventKind::InventorySnapshot => Self::InventorySnapshot,
            agent_tunnel::management::ManagementEventKind::MetricBatch => Self::MetricBatch,
            agent_tunnel::management::ManagementEventKind::ProtocolReadiness => Self::ProtocolReadiness,
            agent_tunnel::management::ManagementEventKind::TaskAck => Self::TaskAck,
            agent_tunnel::management::ManagementEventKind::TaskProgress => Self::TaskProgress,
            agent_tunnel::management::ManagementEventKind::TaskResult => Self::TaskResult,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ManagementCommandKind {
    CollectInventory,
    CollectHealth,
    RunScript,
}

impl From<ManagementCommandKind> for agent_tunnel::management::ManagementCommandKind {
    fn from(value: ManagementCommandKind) -> Self {
        match value {
            ManagementCommandKind::CollectInventory => Self::CollectInventory,
            ManagementCommandKind::CollectHealth => Self::CollectHealth,
            ManagementCommandKind::RunScript => Self::RunScript,
        }
    }
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ClaimManagementEventsRequest {
    pub limit: u16,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ManagementEvent {
    pub agent_id: Uuid,
    pub message_id: Uuid,
    pub kind: ManagementEventKind,
    pub payload_base64: String,
    pub received_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ManagementCommandRequest {
    pub attempt_id: Uuid,
    pub kind: ManagementCommandKind,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub timeout_ms: u64,
    pub max_output_bytes: u32,
    pub payload_base64: String,
}

pub fn make_router<S>(state: DgwState) -> Router<S> {
    Router::new()
        .route("/management/events/claim", axum::routing::post(claim_management_events))
        .route(
            "/agents/{agent_id}/management/commands",
            axum::routing::post(send_management_command),
        )
        .route(
            "/agents/{agent_id}/management/commands/{attempt_id}/cancel",
            axum::routing::post(cancel_management_command),
        )
        .route(
            "/agents/{agent_id}/management/events/{message_id}/ack",
            axum::routing::post(acknowledge_management_event),
        )
        .with_state(state)
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    operation_id = "ClaimAgentManagementEvents",
    tag = "Agent",
    path = "/jet/tunnel/management/events/claim",
    request_body(content = ClaimManagementEventsRequest, content_type = "application/json"),
    responses(
        (status = 200, description = "Claimed Agent management events", body = [ManagementEvent]),
        (status = 400, description = "Invalid claim limit"),
        (status = 401, description = "Invalid or missing authorization token"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Agent tunnel not configured"),
    ),
    security(("scope_token" = ["gateway.agent.manage"])),
))]
pub(crate) async fn claim_management_events(
    _access: AgentManagementAccess,
    State(DgwState {
        agent_tunnel_handle, ..
    }): State<DgwState>,
    Json(request): Json<ClaimManagementEventsRequest>,
) -> Result<Json<Vec<ManagementEvent>>, HttpError> {
    let limit = usize::from(request.limit);
    if limit == 0 || agent_tunnel::management::MANAGEMENT_EVENT_CLAIM_LIMIT < limit {
        return Err(HttpError::bad_request().msg("claim limit must be between 1 and 100"));
    }
    let handle = agent_tunnel_handle
        .as_ref()
        .ok_or_else(|| HttpError::not_found().msg("agent tunnel not configured"))?;
    let events: Vec<ManagementEvent> = handle
        .claim_management_events(limit)
        .await
        .into_iter()
        .map(|event| ManagementEvent {
            agent_id: event.agent_id,
            message_id: event.message_id,
            kind: event.kind.into(),
            payload_base64: base64::engine::general_purpose::STANDARD.encode(event.payload),
            received_at_ms: event.received_at_ms,
        })
        .collect();
    debug!(claimed_count = events.len(), "Claimed Agent management events");
    Ok(Json(events))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    operation_id = "SendAgentManagementCommand",
    tag = "Agent",
    path = "/jet/tunnel/agents/{agent_id}/management/commands",
    params(("agent_id" = Uuid, Path, description = "Agent ID")),
    request_body(content = ManagementCommandRequest, content_type = "application/json"),
    responses(
        (status = 202, description = "Command queued for the Agent"),
        (status = 400, description = "Invalid command"),
        (status = 401, description = "Invalid or missing authorization token"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Agent tunnel not configured"),
        (status = 429, description = "Agent command queue is full"),
        (status = 503, description = "Agent is offline or did not negotiate management protocol v2"),
    ),
    security(("scope_token" = ["gateway.agent.manage"])),
))]
pub(crate) async fn send_management_command(
    _access: AgentManagementAccess,
    State(DgwState {
        agent_tunnel_handle, ..
    }): State<DgwState>,
    Path(agent_id): Path<Uuid>,
    Json(request): Json<ManagementCommandRequest>,
) -> Result<StatusCode, HttpError> {
    let handle = agent_tunnel_handle
        .as_ref()
        .ok_or_else(|| HttpError::not_found().msg("agent tunnel not configured"))?;
    let command = decode_management_command(request)?;
    let attempt_id = command.attempt_id;
    let kind = command.kind;
    handle
        .send_management_command(agent_id, command)
        .await
        .map_err(management_send_error)?;
    info!(%agent_id, %attempt_id, ?kind, "Queued Agent management command");
    Ok(StatusCode::ACCEPTED)
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    operation_id = "CancelAgentManagementCommand",
    tag = "Agent",
    path = "/jet/tunnel/agents/{agent_id}/management/commands/{attempt_id}/cancel",
    params(
        ("agent_id" = Uuid, Path, description = "Agent ID"),
        ("attempt_id" = Uuid, Path, description = "Execution Attempt ID")
    ),
    responses(
        (status = 202, description = "Cancellation queued for the Agent"),
        (status = 401, description = "Invalid or missing authorization token"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Agent tunnel not configured"),
        (status = 429, description = "Agent command queue is full"),
        (status = 503, description = "Agent is offline or did not negotiate management protocol v2"),
    ),
    security(("scope_token" = ["gateway.agent.manage"])),
))]
pub(crate) async fn cancel_management_command(
    _access: AgentManagementAccess,
    State(DgwState {
        agent_tunnel_handle, ..
    }): State<DgwState>,
    Path((agent_id, attempt_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, HttpError> {
    let handle = agent_tunnel_handle
        .as_ref()
        .ok_or_else(|| HttpError::not_found().msg("agent tunnel not configured"))?;
    handle
        .cancel_management_command(agent_id, attempt_id)
        .await
        .map_err(management_send_error)?;
    info!(%agent_id, %attempt_id, "Queued Agent management command cancellation");
    Ok(StatusCode::ACCEPTED)
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    operation_id = "AcknowledgeAgentManagementEvent",
    tag = "Agent",
    path = "/jet/tunnel/agents/{agent_id}/management/events/{message_id}/ack",
    params(
        ("agent_id" = Uuid, Path, description = "Agent ID"),
        ("message_id" = Uuid, Path, description = "Management event ID")
    ),
    responses(
        (status = 204, description = "Event acknowledged or already absent"),
        (status = 401, description = "Invalid or missing authorization token"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Agent tunnel not configured"),
        (status = 429, description = "Agent command queue is full"),
        (status = 503, description = "Agent is offline or did not negotiate management protocol v2"),
    ),
    security(("scope_token" = ["gateway.agent.manage"])),
))]
pub(crate) async fn acknowledge_management_event(
    _access: AgentManagementAccess,
    State(DgwState {
        agent_tunnel_handle, ..
    }): State<DgwState>,
    Path((agent_id, message_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, HttpError> {
    let handle = agent_tunnel_handle
        .as_ref()
        .ok_or_else(|| HttpError::not_found().msg("agent tunnel not configured"))?;
    let acknowledged = handle
        .acknowledge_management_event(agent_id, message_id)
        .await
        .map_err(management_send_error)?;
    debug!(%agent_id, %message_id, acknowledged, "Processed Agent management event acknowledgement");
    Ok(StatusCode::NO_CONTENT)
}

fn decode_management_command(
    request: ManagementCommandRequest,
) -> Result<agent_tunnel::management::ManagementCommand, HttpError> {
    if request.expires_at_ms <= request.issued_at_ms {
        return Err(HttpError::bad_request().msg("command expiry must be after issue time"));
    }
    if request.expires_at_ms <= agent_tunnel::management::current_time_millis() {
        return Err(HttpError::bad_request().msg("command is already expired"));
    }
    if request.timeout_ms == 0 {
        return Err(HttpError::bad_request().msg("command timeout must be greater than zero"));
    }
    if request.expires_at_ms - request.issued_at_ms < request.timeout_ms {
        return Err(HttpError::bad_request().msg("command timeout exceeds its validity window"));
    }
    let max_output_bytes = usize::try_from(request.max_output_bytes).unwrap_or(usize::MAX);
    if request.max_output_bytes == 0 || agent_tunnel::management::MAX_MANAGEMENT_PAYLOAD_BYTES < max_output_bytes {
        return Err(HttpError::bad_request().msg("command output limit is outside the supported range"));
    }
    let payload = base64::engine::general_purpose::STANDARD
        .decode(request.payload_base64)
        .map_err(
            HttpError::bad_request()
                .with_msg("command payload is not valid base64")
                .err(),
        )?;
    if agent_tunnel::management::MAX_MANAGEMENT_PAYLOAD_BYTES < payload.len() {
        return Err(HttpError::bad_request().msg("command payload is too large"));
    }
    let payload_sha256 = Sha256::digest(&payload).into();

    Ok(agent_tunnel::management::ManagementCommand {
        attempt_id: request.attempt_id,
        kind: request.kind.into(),
        issued_at_ms: request.issued_at_ms,
        expires_at_ms: request.expires_at_ms,
        timeout_ms: request.timeout_ms,
        max_output_bytes: request.max_output_bytes,
        payload_sha256,
        payload,
    })
}

fn management_send_error(error: agent_tunnel::management::ManagementSendError) -> HttpError {
    match &error {
        agent_tunnel::management::ManagementSendError::QueueFull => {
            HttpErrorBuilder::new(StatusCode::TOO_MANY_REQUESTS)
                .with_msg("agent management command queue is full")
                .build(error)
        }
        agent_tunnel::management::ManagementSendError::NotConnected
        | agent_tunnel::management::ManagementSendError::ProtocolUnavailable
        | agent_tunnel::management::ManagementSendError::ControlStreamClosed => {
            HttpErrorBuilder::new(StatusCode::SERVICE_UNAVAILABLE)
                .with_msg("agent management channel is unavailable")
                .build(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(payload_base64: String) -> ManagementCommandRequest {
        let issued_at_ms = agent_tunnel::management::current_time_millis();
        ManagementCommandRequest {
            attempt_id: Uuid::new_v4(),
            kind: ManagementCommandKind::RunScript,
            issued_at_ms,
            expires_at_ms: issued_at_ms + 60_000,
            timeout_ms: 5_000,
            max_output_bytes: 1024,
            payload_base64,
        }
    }

    #[test]
    fn command_payload_is_decoded_and_hashed() {
        let Ok(command) = decode_management_command(request(
            base64::engine::general_purpose::STANDARD.encode(b"Write-Output ready"),
        )) else {
            panic!("valid command should decode");
        };

        assert_eq!(command.payload, b"Write-Output ready");
        assert_eq!(command.payload_sha256, Sha256::digest(b"Write-Output ready").as_slice());
    }

    #[test]
    fn invalid_command_limits_and_payload_are_rejected() {
        assert!(decode_management_command(request(String::from("not base64"))).is_err());

        let mut expired = request(String::new());
        expired.expires_at_ms = expired.issued_at_ms;
        assert!(decode_management_command(expired).is_err());

        let mut no_timeout = request(String::new());
        no_timeout.timeout_ms = 0;
        assert!(decode_management_command(no_timeout).is_err());

        let mut too_slow = request(String::new());
        too_slow.timeout_ms = 60_001;
        assert!(decode_management_command(too_slow).is_err());

        let mut already_expired = request(String::new());
        already_expired.issued_at_ms = 1;
        already_expired.expires_at_ms = 2;
        already_expired.timeout_ms = 1;
        assert!(decode_management_command(already_expired).is_err());

        let mut unlimited = request(String::new());
        unlimited.max_output_bytes = u32::MAX;
        assert!(decode_management_command(unlimited).is_err());
    }
}
