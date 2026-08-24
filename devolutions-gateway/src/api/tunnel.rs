use axum::extract::{Path, State};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::DgwState;
use crate::extract::{AgentManagementDeleteAccess, AgentManagementReadAccess};
use crate::http::HttpError;

#[derive(Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EnrollRequest {
    /// Agent-generated UUID (the agent owns its identity).
    pub agent_id: Uuid,
    /// PEM-encoded Certificate Signing Request from the agent.
    pub csr_pem: String,
    /// Optional hostname of the agent machine (added as DNS SAN in the issued certificate).
    #[serde(default)]
    pub agent_hostname: Option<String>,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct EnrollResponse {
    /// Assigned agent ID.
    pub agent_id: Uuid,
    /// PEM-encoded client certificate (signed by the gateway CA).
    pub client_cert_pem: String,
    /// PEM-encoded gateway CA certificate (for server verification).
    pub gateway_ca_cert_pem: String,
    /// QUIC endpoint to connect to (`host:port`).
    pub quic_endpoint: String,
    /// SHA-256 hash of the server certificate's SPKI (hex-encoded).
    /// Used by the agent to pin the server's public key.
    pub server_spki_sha256: String,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AgentDomainAdvertisement {
    pub domain: String,
    pub auto_detected: bool,
}

#[derive(Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AgentInfo {
    pub agent_id: Uuid,
    pub name: String,
    pub cert_fingerprint: String,
    pub is_online: bool,
    pub last_seen_ms: u64,
    pub subnets: Vec<String>,
    pub domains: Vec<AgentDomainAdvertisement>,
    pub route_epoch: u64,
}

impl From<agent_tunnel::registry::AgentInfo> for AgentInfo {
    fn from(info: agent_tunnel::registry::AgentInfo) -> Self {
        Self {
            agent_id: info.agent_id,
            name: info.name,
            cert_fingerprint: info.cert_fingerprint,
            is_online: info.is_online,
            last_seen_ms: info.last_seen_ms,
            subnets: info.subnets,
            domains: info
                .domains
                .into_iter()
                .map(|domain| AgentDomainAdvertisement {
                    domain: domain.domain.to_string(),
                    auto_detected: domain.auto_detected,
                })
                .collect(),
            route_epoch: info.route_epoch,
        }
    }
}

pub fn make_router<S>(state: DgwState) -> Router<S> {
    Router::new()
        .route("/enroll", axum::routing::post(enroll_agent))
        .route("/agents", axum::routing::get(list_agents))
        .route("/agents/{agent_id}", axum::routing::get(get_agent).delete(delete_agent))
        .with_state(state)
}

/// Enroll a new agent.
///
/// Requires a Bearer token: an `ENROLLMENT` JWT signed by the configured provisioner key
/// (e.g. DVLS, Hub, PAM service, or any other compatible provisioner).
///
/// The agent generates its own key pair and sends a CSR. The gateway signs it
/// and returns the certificate. The private key never leaves the agent.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    operation_id = "EnrollAgent",
    tag = "Agent",
    path = "/jet/tunnel/enroll",
    request_body(content = EnrollRequest, description = "Agent identity and certificate signing request", content_type = "application/json"),
    responses(
        (status = 200, description = "Agent enrolled", body = EnrollResponse),
        (status = 400, description = "Invalid agent name, request body, or certificate signing request"),
        (status = 401, description = "Invalid or missing enrollment token"),
        (status = 409, description = "Agent ID already registered"),
        (status = 500, description = "Unexpected server error"),
    ),
    security(("enrollment_token" = [])),
))]
pub(crate) async fn enroll_agent(
    crate::extract::EnrollmentToken(token_claims): crate::extract::EnrollmentToken,
    State(DgwState {
        conf_handle,
        agent_tunnel_handle,
        ..
    }): State<DgwState>,
    Json(EnrollRequest {
        agent_id,
        csr_pem,
        agent_hostname,
    }): Json<EnrollRequest>,
) -> Result<Json<EnrollResponse>, HttpError> {
    let agent_name = token_claims.jet_agent_name;

    // Validate agent name: 1-255 printable ASCII characters.
    if agent_name.is_empty() || 255 < agent_name.len() || agent_name.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
        return Err(HttpError::bad_request().msg("agent name must be 1-255 printable ASCII characters"));
    }

    let conf = conf_handle.get_conf();

    let handle = agent_tunnel_handle
        .as_ref()
        .ok_or_else(|| HttpError::not_found().msg("agent enrollment is not configured"))?;

    // Reject duplicate agent IDs to prevent identity shadowing.
    if handle.registry().get(&agent_id).await.is_some() {
        return Err(
            crate::http::HttpErrorBuilder::new(axum::http::StatusCode::CONFLICT).msg("agent ID already registered")
        );
    }

    let signed = handle
        .ca_manager()
        .sign_agent_csr(agent_id, &agent_name, &csr_pem, agent_hostname.as_deref())
        .map_err(HttpError::bad_request().with_msg("invalid CSR").err())?;

    let quic_endpoint = format!("{}:{}", conf.hostname, conf.agent_tunnel.listen_port);

    let server_spki_sha256 = handle
        .ca_manager()
        .server_spki_sha256(&conf.hostname)
        .map_err(HttpError::internal().with_msg("compute server SPKI").err())?;

    info!(
        %agent_id,
        agent_name = %agent_name,
        "Agent enrolled successfully",
    );

    Ok(Json(EnrollResponse {
        agent_id,
        client_cert_pem: signed.client_cert_pem,
        gateway_ca_cert_pem: signed.ca_cert_pem,
        quic_endpoint,
        server_spki_sha256,
    }))
}

/// List connected agents and their status.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    operation_id = "ListAgents",
    tag = "Agent",
    path = "/jet/tunnel/agents",
    responses(
        (status = 200, description = "Connected agents", body = [AgentInfo]),
        (status = 401, description = "Invalid or missing authorization token"),
        (status = 403, description = "Insufficient permissions"),
        (status = 500, description = "Unexpected server error"),
    ),
    security(("scope_token" = ["gateway.agent.read"])),
))]
pub(crate) async fn list_agents(
    State(DgwState {
        agent_tunnel_handle, ..
    }): State<DgwState>,
    _access: AgentManagementReadAccess,
) -> Result<Json<Vec<AgentInfo>>, HttpError> {
    let handle = agent_tunnel_handle
        .as_ref()
        .ok_or_else(|| HttpError::not_found().msg("agent tunnel not configured"))?;

    let agents = handle
        .registry()
        .agent_infos()
        .await
        .into_iter()
        .map(AgentInfo::from)
        .collect();

    Ok(Json(agents))
}

/// Get a single agent by ID.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    operation_id = "GetAgent",
    tag = "Agent",
    path = "/jet/tunnel/agents/{agent_id}",
    params(
        ("agent_id" = Uuid, Path, description = "Agent ID")
    ),
    responses(
        (status = 200, description = "Agent status", body = AgentInfo),
        (status = 401, description = "Invalid or missing authorization token"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Agent not found"),
        (status = 500, description = "Unexpected server error"),
    ),
    security(("scope_token" = ["gateway.agent.read"])),
))]
pub(crate) async fn get_agent(
    _access: AgentManagementReadAccess,
    State(DgwState {
        agent_tunnel_handle, ..
    }): State<DgwState>,
    Path(agent_id): Path<Uuid>,
) -> Result<Json<AgentInfo>, HttpError> {
    let handle = agent_tunnel_handle
        .as_ref()
        .ok_or_else(|| HttpError::not_found().msg("agent tunnel not configured"))?;

    let info = handle
        .registry()
        .agent_info(&agent_id)
        .await
        .ok_or_else(|| HttpError::not_found().msg("agent not found"))?;

    Ok(Json(info.into()))
}

/// Delete (unregister) an agent by ID.
#[cfg_attr(feature = "openapi", utoipa::path(
    delete,
    operation_id = "DeleteAgent",
    tag = "Agent",
    path = "/jet/tunnel/agents/{agent_id}",
    params(
        ("agent_id" = Uuid, Path, description = "Agent ID")
    ),
    responses(
        (status = 204, description = "Agent deleted"),
        (status = 401, description = "Invalid or missing authorization token"),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Agent not found"),
        (status = 500, description = "Unexpected server error"),
    ),
    security(("scope_token" = ["gateway.agent.delete"])),
))]
pub(crate) async fn delete_agent(
    _access: AgentManagementDeleteAccess,
    State(DgwState {
        agent_tunnel_handle, ..
    }): State<DgwState>,
    Path(agent_id): Path<Uuid>,
) -> Result<axum::http::StatusCode, HttpError> {
    let handle = agent_tunnel_handle
        .as_ref()
        .ok_or_else(|| HttpError::not_found().msg("agent tunnel not configured"))?;

    handle
        .registry()
        .unregister(&agent_id)
        .await
        .ok_or_else(|| HttpError::not_found().msg("agent not found"))?;

    info!(%agent_id, "Agent deleted via API");

    Ok(axum::http::StatusCode::NO_CONTENT)
}
