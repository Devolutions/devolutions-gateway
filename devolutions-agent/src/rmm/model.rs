use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub(super) const SCHEMA_VERSION: u16 = 1;

#[derive(Debug, Serialize)]
pub(super) struct AgentHello {
    pub(super) schema_version: u16,
    pub(super) observed_at_ms: u64,
    pub(super) agent_version: &'static str,
    pub(super) hostname: String,
    pub(super) operating_system: String,
    pub(super) operating_system_version: Option<String>,
    pub(super) architecture: String,
    pub(super) capabilities: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub(super) struct InventorySnapshot {
    pub(super) schema_version: u16,
    pub(super) observed_at_ms: u64,
    pub(super) hostname: String,
    pub(super) operating_system: String,
    pub(super) operating_system_version: Option<String>,
    pub(super) kernel_version: Option<String>,
    pub(super) architecture: String,
    pub(super) cpu_count: usize,
    pub(super) cpu_brand: Option<String>,
    pub(super) total_memory_bytes: u64,
    pub(super) disks: Vec<DiskInventory>,
    pub(super) software: Vec<SoftwareInventory>,
    pub(super) software_truncated: bool,
    pub(super) services: Vec<ServiceInventory>,
    pub(super) services_truncated: bool,
    pub(super) collection_errors: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct DiskInventory {
    pub(super) name: String,
    pub(super) file_system: String,
    pub(super) mount_point: String,
    pub(super) total_bytes: u64,
    pub(super) available_bytes: u64,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct SoftwareInventory {
    pub(super) name: String,
    pub(super) version: Option<String>,
    pub(super) publisher: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct ServiceInventory {
    pub(super) name: String,
    pub(super) display_name: Option<String>,
    pub(super) state: String,
    pub(super) start_mode: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct MetricBatch {
    pub(super) schema_version: u16,
    pub(super) observed_at_ms: u64,
    pub(super) cpu_usage_percent: f32,
    pub(super) used_memory_bytes: u64,
    pub(super) total_memory_bytes: u64,
    pub(super) disks: Vec<DiskMetric>,
}

#[derive(Debug, Serialize)]
pub(super) struct DiskMetric {
    pub(super) mount_point: String,
    pub(super) used_bytes: u64,
    pub(super) total_bytes: u64,
}

#[derive(Debug, Serialize)]
pub(super) struct ProtocolReadiness {
    pub(super) schema_version: u16,
    pub(super) observed_at_ms: u64,
    pub(super) rdp: bool,
    pub(super) ssh: bool,
    pub(super) vnc: bool,
    pub(super) powershell: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct TaskAck {
    pub(super) schema_version: u16,
    pub(super) attempt_id: Uuid,
    pub(super) accepted_at_ms: u64,
    pub(super) accepted: bool,
    pub(super) duplicate: bool,
    pub(super) reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct TaskResult {
    pub(super) schema_version: u16,
    pub(super) attempt_id: Uuid,
    pub(super) finished_at_ms: u64,
    pub(super) outcome: TaskOutcome,
    pub(super) exit_code: Option<i32>,
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) output_truncated: bool,
    pub(super) error: Option<String>,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum TaskOutcome {
    Succeeded,
    Failed,
    Cancelled,
    TimedOut,
    Rejected,
    Interrupted,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunScriptCommand {
    pub(super) schema_version: u16,
    pub(super) language: ScriptLanguage,
    pub(super) script: String,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum ScriptLanguage {
    PlatformNative,
}
