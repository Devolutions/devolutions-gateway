use std::time::Duration;

use anyhow::Context as _;
#[cfg(any(windows, target_os = "macos", test))]
use serde::Deserialize;
use sysinfo::{Disks, System};

use super::model::{
    AgentHello, DiskInventory, DiskMetric, InventorySnapshot, MetricBatch, ProtocolReadiness, SCHEMA_VERSION,
    ServiceInventory, SoftwareInventory,
};
use super::process::run_collector;

const MAX_SOFTWARE_ENTRIES: usize = 1000;
const MAX_SERVICE_ENTRIES: usize = 1000;
#[cfg(any(target_os = "linux", target_os = "macos", test))]
const MAX_FIELD_CHARS: usize = 256;

pub(super) fn agent_hello(now_ms: u64) -> AgentHello {
    AgentHello {
        schema_version: SCHEMA_VERSION,
        observed_at_ms: now_ms,
        agent_version: env!("CARGO_PKG_VERSION"),
        hostname: System::host_name().unwrap_or_default(),
        operating_system: System::name().unwrap_or_else(|| std::env::consts::OS.to_owned()),
        operating_system_version: System::os_version(),
        architecture: System::cpu_arch(),
        capabilities: vec!["inventory", "health", "protocol_readiness", "platform_native_script"],
    }
}

pub(super) async fn inventory(now_ms: u64) -> anyhow::Result<InventorySnapshot> {
    let mut snapshot = tokio::task::spawn_blocking(move || inventory_core(now_ms))
        .await
        .context("join inventory collector")?;
    let (software, services) = tokio::join!(software_inventory(), service_inventory());

    match software {
        Ok(collection) => {
            snapshot.software = collection.items;
            snapshot.software_truncated = collection.truncated;
        }
        Err(error) => snapshot.collection_errors.push(format!("software: {error:#}")),
    }
    match services {
        Ok(collection) => {
            snapshot.services = collection.items;
            snapshot.services_truncated = collection.truncated;
        }
        Err(error) => snapshot.collection_errors.push(format!("services: {error:#}")),
    }

    Ok(snapshot)
}

pub(super) async fn health(now_ms: u64) -> anyhow::Result<MetricBatch> {
    tokio::task::spawn_blocking(move || {
        let mut system = System::new_all();
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        system.refresh_cpu_usage();
        system.refresh_memory();
        let disks = Disks::new_with_refreshed_list();

        MetricBatch {
            schema_version: SCHEMA_VERSION,
            observed_at_ms: now_ms,
            cpu_usage_percent: system.global_cpu_usage(),
            used_memory_bytes: system.used_memory(),
            total_memory_bytes: system.total_memory(),
            disks: disks
                .list()
                .iter()
                .map(|disk| DiskMetric {
                    mount_point: disk.mount_point().to_string_lossy().into_owned(),
                    used_bytes: disk.total_space().saturating_sub(disk.available_space()),
                    total_bytes: disk.total_space(),
                })
                .collect(),
        }
    })
    .await
    .context("join health collector")
}

pub(super) async fn protocol_readiness(now_ms: u64) -> ProtocolReadiness {
    let (rdp, ssh, vnc) = tokio::join!(port_ready(3389), port_ready(22), port_ready(5900));
    ProtocolReadiness {
        schema_version: SCHEMA_VERSION,
        observed_at_ms: now_ms,
        rdp,
        ssh,
        vnc,
        powershell: powershell_ready().await,
    }
}

fn inventory_core(now_ms: u64) -> InventorySnapshot {
    let system = System::new_all();
    let disks = Disks::new_with_refreshed_list();
    InventorySnapshot {
        schema_version: SCHEMA_VERSION,
        observed_at_ms: now_ms,
        hostname: System::host_name().unwrap_or_default(),
        operating_system: System::name().unwrap_or_else(|| std::env::consts::OS.to_owned()),
        operating_system_version: System::os_version(),
        kernel_version: System::kernel_version(),
        architecture: System::cpu_arch(),
        cpu_count: system.cpus().len(),
        cpu_brand: system.cpus().first().map(|cpu| cpu.brand().to_owned()),
        total_memory_bytes: system.total_memory(),
        disks: disks
            .list()
            .iter()
            .map(|disk| DiskInventory {
                name: disk.name().to_string_lossy().into_owned(),
                file_system: disk.file_system().to_string_lossy().into_owned(),
                mount_point: disk.mount_point().to_string_lossy().into_owned(),
                total_bytes: disk.total_space(),
                available_bytes: disk.available_space(),
            })
            .collect(),
        software: Vec::new(),
        software_truncated: false,
        services: Vec::new(),
        services_truncated: false,
        collection_errors: Vec::new(),
    }
}

struct Collection<T> {
    items: Vec<T>,
    truncated: bool,
}

#[cfg(windows)]
async fn software_inventory() -> anyhow::Result<Collection<SoftwareInventory>> {
    const SCRIPT: &str = r#"$items = @(Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName | Sort-Object DisplayName,DisplayVersion -Unique | Select-Object -First 1001 @{n='name';e={$_.DisplayName}},@{n='version';e={$_.DisplayVersion}},@{n='publisher';e={$_.Publisher}}); [pscustomobject]@{items=$items} | ConvertTo-Json -Compress -Depth 3"#;
    parse_json_collection(
        &run_collector(
            "powershell.exe",
            &["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", SCRIPT],
        )
        .await?,
        MAX_SOFTWARE_ENTRIES,
    )
}

#[cfg(windows)]
async fn service_inventory() -> anyhow::Result<Collection<ServiceInventory>> {
    const SCRIPT: &str = r#"$items = @(Get-Service | Sort-Object Name | Select-Object -First 1001 @{n='name';e={$_.Name}},@{n='display_name';e={$_.DisplayName}},@{n='state';e={$_.Status.ToString()}},@{n='start_mode';e={$_.StartType.ToString()}}); [pscustomobject]@{items=$items} | ConvertTo-Json -Compress -Depth 3"#;
    parse_json_collection(
        &run_collector(
            "powershell.exe",
            &["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", SCRIPT],
        )
        .await?,
        MAX_SERVICE_ENTRIES,
    )
}

#[cfg(target_os = "linux")]
async fn software_inventory() -> anyhow::Result<Collection<SoftwareInventory>> {
    const SCRIPT: &str = "if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${Package}\\t${Version}\\n'; elif command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n'; elif command -v apk >/dev/null 2>&1; then apk info -v; else exit 3; fi";
    let output = run_collector("/bin/sh", &["-c", SCRIPT]).await?;
    Ok(parse_software_lines(&output))
}

#[cfg(target_os = "linux")]
async fn service_inventory() -> anyhow::Result<Collection<ServiceInventory>> {
    const SCRIPT: &str = "systemctl list-units --type=service --all --no-legend --no-pager --plain";
    let output = run_collector("/bin/sh", &["-c", SCRIPT]).await?;
    Ok(parse_linux_service_lines(&output))
}

#[cfg(target_os = "macos")]
async fn software_inventory() -> anyhow::Result<Collection<SoftwareInventory>> {
    let output = run_collector(
        "/usr/sbin/system_profiler",
        &["SPApplicationsDataType", "-json", "-detailLevel", "mini"],
    )
    .await?;
    parse_macos_application_inventory(&output)
}

#[cfg(target_os = "macos")]
async fn service_inventory() -> anyhow::Result<Collection<ServiceInventory>> {
    let output = run_collector("/bin/launchctl", &["list"]).await?;
    Ok(parse_macos_service_lines(&output))
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
async fn software_inventory() -> anyhow::Result<Collection<SoftwareInventory>> {
    unimplemented!("software inventory requires Windows, Linux, or macOS")
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
async fn service_inventory() -> anyhow::Result<Collection<ServiceInventory>> {
    unimplemented!("service inventory requires Windows, Linux, or macOS")
}

#[cfg(windows)]
fn parse_json_collection<T: for<'de> Deserialize<'de>>(json: &str, limit: usize) -> anyhow::Result<Collection<T>> {
    #[derive(Deserialize)]
    struct Envelope<T> {
        items: Vec<T>,
    }

    let mut items = serde_json::from_str::<Envelope<T>>(json)
        .context("decode PowerShell inventory JSON")?
        .items;
    let truncated = items.len() > limit;
    items.truncate(limit);
    Ok(Collection { items, truncated })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn parse_software_lines(output: &str) -> Collection<SoftwareInventory> {
    let mut items = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut columns = line.splitn(3, '\t');
            SoftwareInventory {
                name: bounded(columns.next().unwrap_or_default()),
                version: columns.next().map(bounded).filter(|value| !value.is_empty()),
                publisher: columns.next().map(bounded).filter(|value| !value.is_empty()),
            }
        })
        .take(MAX_SOFTWARE_ENTRIES + 1)
        .collect::<Vec<_>>();
    let truncated = items.len() > MAX_SOFTWARE_ENTRIES;
    items.truncate(MAX_SOFTWARE_ENTRIES);
    Collection { items, truncated }
}

#[cfg(target_os = "linux")]
fn parse_linux_service_lines(output: &str) -> Collection<ServiceInventory> {
    let mut items = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let columns = line.split_whitespace().collect::<Vec<_>>();
            ServiceInventory {
                name: bounded(columns.first().copied().unwrap_or_default()),
                display_name: None,
                state: bounded(
                    columns
                        .get(2)
                        .copied()
                        .or_else(|| columns.get(1).copied())
                        .unwrap_or("unknown"),
                ),
                start_mode: None,
            }
        })
        .take(MAX_SERVICE_ENTRIES + 1)
        .collect::<Vec<_>>();
    let truncated = items.len() > MAX_SERVICE_ENTRIES;
    items.truncate(MAX_SERVICE_ENTRIES);
    Collection { items, truncated }
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_application_inventory(output: &str) -> anyhow::Result<Collection<SoftwareInventory>> {
    #[derive(Deserialize)]
    struct ApplicationReport {
        #[serde(rename = "SPApplicationsDataType", default)]
        applications: Vec<Application>,
    }

    #[derive(Deserialize)]
    struct Application {
        #[serde(rename = "_name")]
        name: String,
        version: Option<String>,
        #[serde(default)]
        signed_by: Vec<String>,
    }

    let report = serde_json::from_str::<ApplicationReport>(output).context("decode system_profiler JSON")?;
    let mut items = report
        .applications
        .into_iter()
        .map(|application| SoftwareInventory {
            name: bounded(&application.name),
            version: application
                .version
                .as_deref()
                .map(bounded)
                .filter(|value| !value.is_empty()),
            publisher: application
                .signed_by
                .first()
                .map(|publisher| bounded(publisher))
                .filter(|value| !value.is_empty()),
        })
        .take(MAX_SOFTWARE_ENTRIES + 1)
        .collect::<Vec<_>>();
    let truncated = items.len() > MAX_SOFTWARE_ENTRIES;
    items.truncate(MAX_SOFTWARE_ENTRIES);
    Ok(Collection { items, truncated })
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_service_lines(output: &str) -> Collection<ServiceInventory> {
    let mut items = output
        .lines()
        .skip_while(|line| line.starts_with("PID"))
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            let pid = columns.next()?;
            let exit_status = columns.next()?;
            let label = columns.next()?;
            Some(ServiceInventory {
                name: bounded(label),
                display_name: None,
                state: if pid == "-" {
                    bounded(&format!("Stopped ({exit_status})"))
                } else {
                    "Running".to_owned()
                },
                start_mode: Some("launchd".to_owned()),
            })
        })
        .take(MAX_SERVICE_ENTRIES + 1)
        .collect::<Vec<_>>();
    let truncated = items.len() > MAX_SERVICE_ENTRIES;
    items.truncate(MAX_SERVICE_ENTRIES);
    Collection { items, truncated }
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn bounded(value: &str) -> String {
    value.chars().take(MAX_FIELD_CHARS).collect()
}

async fn port_ready(port: u16) -> bool {
    tokio::time::timeout(
        Duration::from_millis(500),
        tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)),
    )
    .await
    .is_ok_and(|result| result.is_ok())
}

#[cfg(windows)]
async fn powershell_ready() -> bool {
    true
}

#[cfg(not(windows))]
async fn powershell_ready() -> bool {
    for path in [
        "/usr/bin/pwsh",
        "/usr/local/bin/pwsh",
        "/opt/microsoft/powershell/7/pwsh",
    ] {
        if tokio::fs::metadata(path).await.is_ok() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn inventory_has_required_identity_hardware_disk_software_and_service_sections() {
        let snapshot = inventory(1).await.expect("inventory should collect");

        assert_eq!(snapshot.schema_version, SCHEMA_VERSION);
        assert!(!snapshot.hostname.is_empty());
        assert!(!snapshot.operating_system.is_empty());
        assert!(snapshot.cpu_count > 0);
        assert!(snapshot.total_memory_bytes > 0);
        assert!(!snapshot.disks.is_empty());
    }

    #[tokio::test]
    async fn health_has_current_resource_values() {
        let batch = health(2).await.expect("health should collect");

        assert_eq!(batch.observed_at_ms, 2);
        assert!(batch.total_memory_bytes > 0);
        assert!(batch.used_memory_bytes <= batch.total_memory_bytes);
        assert!(!batch.disks.is_empty());
    }

    #[test]
    fn macos_application_inventory_has_versions_and_signers() {
        let inventory = parse_macos_application_inventory(
            r#"{"SPApplicationsDataType":[{"_name":"Remote Desktop Manager","version":"2026.3","signed_by":["Developer ID Application: Devolutions inc. (ABC1234567)"]}]}"#,
        )
        .expect("system_profiler JSON should parse");

        assert_eq!(inventory.items.len(), 1);
        assert_eq!(inventory.items[0].name, "Remote Desktop Manager");
        assert_eq!(inventory.items[0].version.as_deref(), Some("2026.3"));
        assert_eq!(
            inventory.items[0].publisher.as_deref(),
            Some("Developer ID Application: Devolutions inc. (ABC1234567)")
        );
    }

    #[test]
    fn macos_launchd_inventory_maps_pid_and_exit_status() {
        let inventory = parse_macos_service_lines(
            "PID\tStatus\tLabel\n123\t0\tcom.devolutions.agent\n-\t78\tcom.example.stopped\n",
        );

        assert_eq!(inventory.items.len(), 2);
        assert_eq!(inventory.items[0].name, "com.devolutions.agent");
        assert_eq!(inventory.items[0].state, "Running");
        assert_eq!(inventory.items[1].state, "Stopped (78)");
        assert_eq!(inventory.items[1].start_mode.as_deref(), Some("launchd"));
    }
}
