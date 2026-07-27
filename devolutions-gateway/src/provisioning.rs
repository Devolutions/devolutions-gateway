use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Context as _;
use async_trait::async_trait;
use devolutions_gateway_task::{ShutdownSignal, Task};
use parking_lot::Mutex;
use uuid::Uuid;

use crate::credential::{AppCredentials, CleartextAppCredentials};
use crate::target_connection_options::TargetConnectionOptions;

#[derive(Debug, Clone)]
pub(crate) struct ProvisionedConnection {
    pub(crate) credentials: AppCredentials,
    pub(crate) connection_options: Option<TargetConnectionOptions>,
    pub(crate) target_hostname: String,
    pub(crate) expires_at: time::OffsetDateTime,
}

/// Stores credentials and target options provisioned for a session, keyed by association-token JTI.
///
/// This is the credential boundary: cleartext mappings are encrypted on the way in, so entries
/// only ever hold encrypted material and the master key never leaves this module's dependency
/// graph.
#[derive(Debug, Clone)]
pub struct ProvisioningStore {
    entries: Arc<Mutex<HashMap<Uuid, ProvisionedConnection>>>,
}

impl Default for ProvisioningStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ProvisioningStore {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn insert(
        &self,
        token_data: crate::token::CredentialInjectionTokenData,
        credentials: CleartextAppCredentials,
        connection_options: Option<TargetConnectionOptions>,
        time_to_live: time::Duration,
    ) -> anyhow::Result<bool> {
        let credentials = credentials.encrypt().context("encrypt provisioned credentials")?;
        let entry = ProvisionedConnection {
            credentials,
            connection_options,
            target_hostname: token_data.target_hostname,
            expires_at: time::OffsetDateTime::now_utc() + time_to_live,
        };

        Ok(self.entries.lock().insert(token_data.jti, entry).is_some())
    }

    /// Look up the provisioning for a session.
    ///
    /// Entries live until their TTL, not until first use: a jti names a session, and the token
    /// layer allows an RDP session to open several connections (reconnects), each of which needs
    /// the same materials. Expired entries are treated as absent; the cleanup task reclaims them.
    pub(crate) fn get(&self, jti: Uuid) -> Option<ProvisionedConnection> {
        let entries = self.entries.lock();
        let entry = entries.get(&jti)?;

        if time::OffsetDateTime::now_utc() >= entry.expires_at {
            warn!(%jti, "Provisioning expired before the connection arrived");
            return None;
        }

        Some(entry.clone())
    }

    pub fn cleanup_task(&self) -> impl Task<Output = anyhow::Result<()>> + 'static + use<> {
        CleanupTask {
            entries: Arc::clone(&self.entries),
        }
    }
}

struct CleanupTask {
    entries: Arc<Mutex<HashMap<Uuid, ProvisionedConnection>>>,
}

#[async_trait]
impl Task for CleanupTask {
    type Output = anyhow::Result<()>;

    const NAME: &'static str = "provisioning cleanup";

    async fn run(self, shutdown_signal: ShutdownSignal) -> Self::Output {
        cleanup_task(self.entries, shutdown_signal).await;
        Ok(())
    }
}

#[instrument(skip_all)]
async fn cleanup_task(entries: Arc<Mutex<HashMap<Uuid, ProvisionedConnection>>>, mut shutdown_signal: ShutdownSignal) {
    use tokio::time::{Duration, sleep};

    const TASK_INTERVAL: Duration = Duration::from_secs(60 * 15);

    debug!("Task started");

    loop {
        tokio::select! {
            _ = sleep(TASK_INTERVAL) => {}
            _ = shutdown_signal.wait() => {
                break;
            }
        }

        let now = time::OffsetDateTime::now_utc();
        entries.lock().retain(|_, entry| now < entry.expires_at);
    }

    debug!("Task terminated");
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;
    use uuid::Uuid;

    use super::*;
    use crate::credential::CleartextAppCredential;
    use crate::token::CredentialInjectionTokenData;

    fn credentials() -> CleartextAppCredentials {
        CleartextAppCredentials {
            proxy: CleartextAppCredential::UsernamePassword {
                username: "proxy".to_owned(),
                password: SecretString::from("pwd"),
            },
            target: CleartextAppCredential::UsernamePassword {
                username: "target".to_owned(),
                password: SecretString::from("pwd"),
            },
        }
    }

    fn token_data(jti: Uuid) -> CredentialInjectionTokenData {
        CredentialInjectionTokenData {
            jti,
            target_hostname: "target.example".to_owned(),
        }
    }

    #[test]
    fn get_returns_a_live_entry() {
        let store = ProvisioningStore::new();
        let jti = Uuid::new_v4();
        store
            .insert(token_data(jti), credentials(), None, time::Duration::minutes(5))
            .expect("entry inserts");
        assert_eq!(store.get(jti).expect("live entry").target_hostname, "target.example");
    }

    #[test]
    fn get_treats_an_expired_entry_as_absent() {
        let store = ProvisioningStore::new();
        let jti = Uuid::new_v4();
        store
            .insert(token_data(jti), credentials(), None, time::Duration::seconds(-1))
            .expect("entry inserts");
        assert!(store.get(jti).is_none(), "an expired entry must read as absent");
    }
}
