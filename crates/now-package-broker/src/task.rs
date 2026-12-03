//! Package broker entry point

use std::sync::Arc;

use anyhow::Context as _;
use async_trait::async_trait;
use devolutions_gateway_task::{ShutdownSignal, Task};
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

use crate::executor::{self, CommandExecutor};
use crate::pipe::DEFAULT_PIPE_NAME;
use crate::policy_store::PolicyStore;
use crate::policy_watcher::{PolicyWatcher, WatcherFailure, fail_closed, monitor_watcher_task};
use crate::registration::{DEFAULT_REGISTRATION_PIPE_NAME, RegistrationHandle, run_registration_server};
use crate::remote_grant::RemoteGrantStore;
use crate::server::BrokerState;

/// Configuration for the broker task.
#[derive(Debug, Clone)]
pub struct BrokerTaskConfig {
    /// Named pipe name to listen on.
    pub pipe_name: String,
    /// Path to the policy file. If `None`, uses the default location.
    /// Supports `.json` files.
    pub policy_path: Option<String>,
    /// Skip Authenticode signature validation for the broker client executable.
    pub skip_signature_validation: bool,
    /// The version of the Devolutions Agent that hosts the broker, which the 2.0 capabilities name ([§capabilities]).
    ///
    /// The capabilities carry a version of 1 to 128 bytes, and [`BrokerTask::new`] refuses any other.
    ///
    /// [§capabilities]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#capabilities
    pub agent_version: String,
}

impl Default for BrokerTaskConfig {
    fn default() -> Self {
        Self {
            pipe_name: DEFAULT_PIPE_NAME.to_owned(),
            policy_path: None,
            skip_signature_validation: false,
            // No Agent hosts a broker that is given no version, which names the version of this crate.
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

pub struct BrokerTask {
    state: Arc<BrokerState>,
    registration: RegistrationHandle,
}

impl BrokerTask {
    /// Creates the task of the broker `config` describes.
    ///
    /// Fails when the version of the hosting Agent is not one the 2.0 capabilities can carry ([§capabilities]).
    /// A broker that ran with such a version would answer every capabilities request with an error, and nothing
    /// would tell why before a client asks.
    ///
    /// [§capabilities]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#capabilities
    pub fn new(config: BrokerTaskConfig) -> anyhow::Result<Self> {
        let agent_version = now_policy_api::v2::ServerVersion::parse(&config.agent_version)
            .context("the version of the hosting Devolutions Agent is not one the broker can name")?;
        let policy_store = PolicyStore::load(config.policy_path.map(std::path::PathBuf::from));
        let executor: Arc<dyn CommandExecutor> = executor::create_platform_executor().into();
        let state = Arc::new(BrokerState {
            policy_store,
            executor,
            pipe_name: config.pipe_name,
            tracker: crate::operation_tracker::OperationTracker::new(),
            skip_signature_validation: config.skip_signature_validation,
            manager_probe_cache: Default::default(),
            remote_grants: RemoteGrantStore::new(),
            // UNTESTED: The broker runs with the registry lookup; see `read_agent_product_code`.
            agent_product_code: crate::server::read_agent_product_code,
            agent_version,
            operations: Default::default(),
        });
        Ok(Self {
            state,
            registration: RegistrationHandle::new(),
        })
    }

    /// Returns the handle that snapshots the live UniGetUI registrations while the task runs.
    pub fn registration(&self) -> RegistrationHandle {
        self.registration.clone()
    }

    /// Returns the broker state, through which an in-process caller submits requests with
    /// [`BrokerState::execute`] while the task runs.
    pub fn state(&self) -> Arc<BrokerState> {
        Arc::clone(&self.state)
    }
}

#[async_trait]
impl Task for BrokerTask {
    type Output = anyhow::Result<()>;

    const NAME: &'static str = "package-broker";

    async fn run(self, mut shutdown_signal: ShutdownSignal) -> Self::Output {
        let state = self.state;
        let watcher = PolicyWatcher::new(Arc::clone(&state.policy_store));

        // Bridge the agent's ShutdownSignal to the cancellation token used by subsystems.
        let shutdown = CancellationToken::new();
        state.tracker.clone().spawn_eviction_task(shutdown.clone());
        // UNTESTED: The broker stops holding the operations of the 2.0 encoding once they ended long enough ago.
        // Without this task every ended operation stays in memory, and its request id stays taken, until the broker
        // restarts.
        // No test runs the broker task, so check that this call remains when changing how the task starts.
        state.operations.spawn_eviction_task(&state, shutdown.clone());
        let denial_summary_handle = crate::audit::spawn_denial_summary_task(shutdown.clone());

        // Spawn policy watcher task.
        let watcher_shutdown = shutdown.clone();
        let (watcher_ready_tx, watcher_ready_rx) = tokio::sync::oneshot::channel();
        let watcher_handle = tokio::spawn(async move {
            watcher.watch(watcher_shutdown, watcher_ready_tx).await;
        });
        match watcher_ready_rx.await {
            Ok(Ok(())) => {
                state.policy_store.mark_monitoring_ready().await;
            }
            Ok(Err(failure)) => fail_closed(&state.policy_store, failure).await,
            Err(_) => fail_closed(&state.policy_store, WatcherFailure::TaskTerminated).await,
        }
        let monitor_handle = tokio::spawn(monitor_watcher_task(
            Arc::clone(&state.policy_store),
            shutdown.clone(),
            watcher_handle,
        ));

        // Spawn pipe server.
        let server_shutdown = shutdown.clone();
        let server_handle = tokio::spawn({
            let state = Arc::clone(&state);
            async move { crate::pipe::run_pipe_server(state, server_shutdown).await }
        });

        // Registration stays unavailable, and the broker keeps running, if its pipe cannot be served.
        let registration_handle = tokio::spawn({
            let registration = self.registration;
            let shutdown = shutdown.clone();
            async move {
                if let Err(error) =
                    run_registration_server(&registration, DEFAULT_REGISTRATION_PIPE_NAME, shutdown).await
                {
                    error!(%error, "UniGetUI registration server failed");
                }
            }
        });

        // Wait for agent shutdown signal.
        shutdown_signal.wait().await;
        info!("package broker received shutdown signal");
        shutdown.cancel();

        // Wait for the writers of policy audit events to stop, so the drain below is complete. The
        // pipe server reports a connection it gave up on by keeping an audit lease alive, so the
        // queue is flushed rather than closed and its terminal event is not rejected.
        let result = match server_handle.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(error).context("broker pipe server error"),
            Err(error) => Err(error).context("broker server task panicked"),
        };
        let _ = registration_handle.await;
        let _ = monitor_handle.await;
        let _ = denial_summary_handle.await;
        crate::audit::drain();

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The configuration of a broker hosted by an Agent of version `agent_version`, whose policy file is in `folder`.
    fn config(folder: &tempfile::TempDir, agent_version: &str) -> BrokerTaskConfig {
        BrokerTaskConfig {
            policy_path: Some(folder.path().join("policy.json").to_string_lossy().into_owned()),
            agent_version: agent_version.to_owned(),
            ..Default::default()
        }
    }

    // oracle: mutant giving the state of the task another version than the one of its configuration, such as the version of this crate
    #[tokio::test]
    async fn the_state_of_a_task_has_the_agent_version_of_its_configuration() {
        let folder = tempfile::tempdir().expect("a folder");
        let longest = "9".repeat(128);

        for version in ["2026.3.1", "1", longest.as_str()] {
            let task = BrokerTask::new(config(&folder, version)).expect("a task");

            assert_eq!(task.state().agent_version.as_str(), version);
        }
    }

    // oracle: mutant creating the task of a broker whose capabilities cannot carry the version it was given
    #[tokio::test]
    async fn a_task_is_not_created_with_an_agent_version_the_capabilities_cannot_carry() {
        let folder = tempfile::tempdir().expect("a folder");
        let too_long = "9".repeat(129);

        for (case, version) in [("empty", ""), ("129 bytes", too_long.as_str())] {
            let task = BrokerTask::new(config(&folder, version));

            assert!(task.is_err(), "{case}");
        }
    }
}
