// Used by devolutions-agent binary.
use ceviche as _;
use ctrlc as _;

#[macro_use]
extern crate tracing;

use std::sync::{Arc, LazyLock};

use sysevent::SystemEventSink;

pub mod config;
pub mod device_management;
pub mod domain_detect;
pub mod enrollment;
pub mod identity;
pub mod log;
pub mod psu_agent;
pub mod remote_desktop;
pub mod tunnel;
mod tunnel_helpers;

#[cfg(windows)]
pub mod session_manager;

#[cfg(windows)]
pub mod updater;

pub(crate) fn http_client_builder() -> reqwest::Result<reqwest::ClientBuilder> {
    let builder = reqwest::Client::builder().tls_backend_rustls();
    let has_cert_dir = std::env::var_os("SSL_CERT_DIR")
        .is_some_and(|dirs| std::env::split_paths(&dirs).any(|dir| !dir.as_os_str().is_empty()));
    if std::env::var_os("SSL_CERT_FILE").is_none() && !has_cert_dir {
        return Ok(builder);
    }

    let roots = rustls_native_certs::load_native_certs();
    for error in roots.errors {
        warn!(%error, "Failed to load a certificate from the configured trust paths");
    }
    let certs = roots
        .certs
        .iter()
        .map(|cert| reqwest::Certificate::from_der(cert.as_ref()))
        .collect::<reqwest::Result<Vec<_>>>()?;
    // UNTESTED: The configured roots must remain exclusive even with workspace feature unification.
    // Check that a workspace-built Agent rejects a public certificate whose root is absent from the bundle.
    Ok(builder.tls_certs_only(certs))
}

pub enum CustomAgentServiceEvent {}

pub type AgentServiceEvent = ceviche::ServiceEvent<CustomAgentServiceEvent>;

/// The agent's system event sink, created on first use and shared by every feature.
pub static SYSTEM_LOGGER: LazyLock<Arc<dyn SystemEventSink>> = LazyLock::new(init_system_logger);

fn init_system_logger() -> Arc<dyn SystemEventSink> {
    // UNTESTED: the agent emits system events in every build, debug builds included, unlike the Gateway.
    // Neither the Event Log nor syslog is portably observable from tests.
    // When changing this, keep the Event Log source `Devolutions Agent`, the syslog ident `devolutions-agent` with
    // facility daemon and the no-op fallback, and check that the identity key-backend event reaches the system log.
    #[cfg(windows)]
    let sink =
        sysevent_winevent::WinEvent::new("Devolutions Agent").map(|sink| Arc::new(sink) as Arc<dyn SystemEventSink>);
    #[cfg(unix)]
    let sink = sysevent_syslog::Syslog::new(
        c"devolutions-agent",
        sysevent_syslog::SyslogOptions::default()
            .log_pid(true)
            .facility(sysevent::Facility::Daemon),
    )
    .map(|sink| Arc::new(sink) as Arc<dyn SystemEventSink>);
    sink.unwrap_or_else(|_| Arc::new(sysevent::NoopSink))
}
