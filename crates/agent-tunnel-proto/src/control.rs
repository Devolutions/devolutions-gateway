//! Control-plane message types.
//!
//! Encoding and decoding live in [`crate::control_codec`].

use ipnetwork::Ipv4Network;
use uuid::Uuid;

use crate::version::{CURRENT_PROTOCOL_VERSION, MANAGEMENT_PROTOCOL_VERSION};

/// Maximum encoded message size (1 MiB) to prevent denial-of-service via oversized frames.
pub const MAX_CONTROL_MESSAGE_SIZE: u32 = 1024 * 1024;

/// A normalized DNS domain name (lowercase).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
pub struct DomainName(String);

impl DomainName {
    pub fn new(domain: impl Into<String>) -> Self {
        Self(domain.into().to_ascii_lowercase())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with("*.")
    }

    pub fn is_valid_route(route: &str) -> bool {
        let name = route.strip_prefix("*.").unwrap_or(route);
        !name.is_empty() && !name.contains('*') && name.split('.').all(|label| !label.is_empty())
    }

    /// Returns `true` if `hostname` matches this explicit DNS route.
    ///
    /// A plain name matches only itself. A `*.` prefix matches one or more
    /// subdomain labels, but not the bare parent domain.
    pub fn matches_hostname(&self, hostname: &str) -> bool {
        let hostname = hostname.to_ascii_lowercase();
        match self.0.strip_prefix("*.") {
            Some(parent) => {
                hostname.len() > parent.len() + 1
                    && hostname.as_bytes()[hostname.len() - parent.len() - 1] == b'.'
                    && hostname.ends_with(parent)
            }
            None => hostname == self.0,
        }
    }
}

impl std::fmt::Display for DomainName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// A DNS domain advertisement with its source.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DomainAdvertisement {
    /// An exact DNS name or explicit wildcard route (e.g., "server.contoso.local" or "*.contoso.local").
    pub domain: DomainName,
    /// Whether this domain was auto-detected (`true`) or explicitly configured (`false`).
    pub auto_detected: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ManagementEventKind {
    AgentHello = 1,
    InventorySnapshot = 2,
    MetricBatch = 3,
    ProtocolReadiness = 4,
    TaskAck = 5,
    TaskProgress = 6,
    TaskResult = 7,
}

impl TryFrom<u8> for ManagementEventKind {
    type Error = crate::error::ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::AgentHello),
            2 => Ok(Self::InventorySnapshot),
            3 => Ok(Self::MetricBatch),
            4 => Ok(Self::ProtocolReadiness),
            5 => Ok(Self::TaskAck),
            6 => Ok(Self::TaskProgress),
            7 => Ok(Self::TaskResult),
            _ => Err(crate::error::ProtoError::InvalidField {
                field: "management event kind",
                reason: "unknown event kind",
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ManagementCommandKind {
    CollectInventory = 1,
    CollectHealth = 2,
    RunScript = 3,
}

impl TryFrom<u8> for ManagementCommandKind {
    type Error = crate::error::ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::CollectInventory),
            2 => Ok(Self::CollectHealth),
            3 => Ok(Self::RunScript),
            _ => Err(crate::error::ProtoError::InvalidField {
                field: "management command kind",
                reason: "unknown command kind",
            }),
        }
    }
}

/// Control-plane messages exchanged over the dedicated control stream (stream ID 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    /// Agent advertises subnets and domains it can reach.
    RouteAdvertise {
        protocol_version: u16,
        /// Monotonically increasing epoch within this agent process lifetime.
        epoch: u64,
        /// Reachable subnets (IPv4 and IPv6).
        subnets: Vec<Ipv4Network>,
        /// DNS domains this agent can resolve, with source tracking.
        domains: Vec<DomainAdvertisement>,
    },

    /// Periodic liveness probe.
    Heartbeat {
        protocol_version: u16,
        /// Milliseconds since UNIX epoch (sender's wall clock).
        timestamp_ms: u64,
        /// Number of currently active proxy streams on this connection.
        active_stream_count: u32,
    },

    /// Acknowledgement to a Heartbeat.
    HeartbeatAck {
        protocol_version: u16,
        /// Echoed timestamp from the corresponding Heartbeat.
        timestamp_ms: u64,
    },

    /// Agent requests certificate renewal (sends new CSR, key unchanged).
    CertRenewalRequest {
        protocol_version: u16,
        /// PEM-encoded Certificate Signing Request.
        csr_pem: String,
    },

    /// Gateway responds to a certificate renewal request.
    CertRenewalResponse {
        protocol_version: u16,
        result: CertRenewalResult,
    },

    ManagementEvent {
        protocol_version: u16,
        message_id: Uuid,
        kind: ManagementEventKind,
        payload: Vec<u8>,
    },

    ManagementAck {
        protocol_version: u16,
        message_id: Uuid,
    },

    ManagementCommand {
        protocol_version: u16,
        attempt_id: Uuid,
        kind: ManagementCommandKind,
        issued_at_ms: u64,
        expires_at_ms: u64,
        timeout_ms: u64,
        max_output_bytes: u32,
        payload_sha256: [u8; 32],
        payload: Vec<u8>,
    },

    ManagementCancel {
        protocol_version: u16,
        attempt_id: Uuid,
    },
}

/// Result of a certificate renewal attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertRenewalResult {
    Success {
        /// PEM-encoded renewed client certificate.
        client_cert_pem: String,
        /// PEM-encoded gateway CA certificate.
        gateway_ca_cert_pem: String,
    },
    Error {
        reason: String,
    },
}

impl ControlMessage {
    /// Create a new RouteAdvertise with the current protocol version.
    pub fn route_advertise(epoch: u64, subnets: Vec<Ipv4Network>, domains: Vec<DomainAdvertisement>) -> Self {
        Self::RouteAdvertise {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            epoch,
            subnets,
            domains,
        }
    }

    /// Create a new Heartbeat with the current protocol version.
    pub fn heartbeat(timestamp_ms: u64, active_stream_count: u32) -> Self {
        Self::Heartbeat {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            timestamp_ms,
            active_stream_count,
        }
    }

    /// Create a new HeartbeatAck with the current protocol version.
    pub fn heartbeat_ack(timestamp_ms: u64) -> Self {
        Self::HeartbeatAck {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            timestamp_ms,
        }
    }

    /// Create a certificate renewal request with the current protocol version.
    pub fn cert_renewal_request(csr_pem: String) -> Self {
        Self::CertRenewalRequest {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            csr_pem,
        }
    }

    /// Create a certificate renewal response with the current protocol version.
    pub fn cert_renewal_response(result: CertRenewalResult) -> Self {
        Self::CertRenewalResponse {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            result,
        }
    }

    pub fn management_event(message_id: Uuid, kind: ManagementEventKind, payload: Vec<u8>) -> Self {
        Self::ManagementEvent {
            protocol_version: MANAGEMENT_PROTOCOL_VERSION,
            message_id,
            kind,
            payload,
        }
    }

    pub fn management_ack(message_id: Uuid) -> Self {
        Self::ManagementAck {
            protocol_version: MANAGEMENT_PROTOCOL_VERSION,
            message_id,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "each command limit is an independent wire field"
    )]
    pub fn management_command(
        attempt_id: Uuid,
        kind: ManagementCommandKind,
        issued_at_ms: u64,
        expires_at_ms: u64,
        timeout_ms: u64,
        max_output_bytes: u32,
        payload_sha256: [u8; 32],
        payload: Vec<u8>,
    ) -> Self {
        Self::ManagementCommand {
            protocol_version: MANAGEMENT_PROTOCOL_VERSION,
            attempt_id,
            kind,
            issued_at_ms,
            expires_at_ms,
            timeout_ms,
            max_output_bytes,
            payload_sha256,
            payload,
        }
    }

    pub fn management_cancel(attempt_id: Uuid) -> Self {
        Self::ManagementCancel {
            protocol_version: MANAGEMENT_PROTOCOL_VERSION,
            attempt_id,
        }
    }

    pub fn is_management(&self) -> bool {
        matches!(
            self,
            Self::ManagementEvent { .. }
                | Self::ManagementAck { .. }
                | Self::ManagementCommand { .. }
                | Self::ManagementCancel { .. }
        )
    }

    /// Extract the protocol version from any variant.
    pub fn protocol_version(&self) -> u16 {
        match self {
            Self::RouteAdvertise { protocol_version, .. }
            | Self::Heartbeat { protocol_version, .. }
            | Self::HeartbeatAck { protocol_version, .. }
            | Self::CertRenewalRequest { protocol_version, .. }
            | Self::CertRenewalResponse { protocol_version, .. }
            | Self::ManagementEvent { protocol_version, .. }
            | Self::ManagementAck { protocol_version, .. }
            | Self::ManagementCommand { protocol_version, .. }
            | Self::ManagementCancel { protocol_version, .. } => *protocol_version,
        }
    }
}
