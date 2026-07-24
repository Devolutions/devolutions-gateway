use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Context as _;
use async_trait::async_trait;
use devolutions_gateway_task::{ShutdownSignal, Task};
use parking_lot::Mutex;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
#[error("invalid token")]
pub(crate) struct TokenKeyError(#[source] anyhow::Error);

#[derive(Debug)]
pub(crate) struct TokenKeyedEntry<V> {
    pub(crate) token: String,
    pub(crate) value: V,
    pub(crate) expires_at: time::OffsetDateTime,
}

pub(crate) type ArcTokenKeyedEntry<V> = Arc<TokenKeyedEntry<V>>;

#[derive(Debug)]
struct Store<V> {
    entries: HashMap<Uuid, ArcTokenKeyedEntry<V>>,
}

#[derive(Debug)]
pub(crate) struct TokenKeyedStore<V>(Arc<Mutex<Store<V>>>);

impl<V> Clone for TokenKeyedStore<V> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<V> Default for TokenKeyedStore<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> TokenKeyedStore<V> {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(Store {
            entries: HashMap::new(),
        })))
    }

    pub(crate) fn insert(
        &self,
        token: String,
        value: V,
        time_to_live: time::Duration,
    ) -> Result<Option<ArcTokenKeyedEntry<V>>, TokenKeyError> {
        let jti = crate::token::extract_jti(&token)
            .context("failed to extract token ID")
            .map_err(TokenKeyError)?;
        let entry = TokenKeyedEntry {
            token,
            value,
            expires_at: time::OffsetDateTime::now_utc() + time_to_live,
        };

        let previous = self.0.lock().entries.insert(jti, Arc::new(entry));

        Ok(previous)
    }

    /// Look up an entry by its token JTI.
    ///
    /// This may return an entry that is already past its `expires_at`: eviction is asynchronous
    /// (see [`CleanupTask`]), so a caller that cares about freshness must check `expires_at` itself.
    pub(crate) fn get(&self, jti: Uuid) -> Option<ArcTokenKeyedEntry<V>> {
        self.0.lock().entries.get(&jti).map(Arc::clone)
    }

    fn remove_expired(&self, now: time::OffsetDateTime) {
        self.0.lock().entries.retain(|_, entry| now < entry.expires_at);
    }
}

pub(crate) struct CleanupTask<V> {
    pub(crate) store: TokenKeyedStore<V>,
}

#[async_trait]
impl<V> Task for CleanupTask<V>
where
    V: Send + Sync + 'static,
{
    type Output = anyhow::Result<()>;

    const NAME: &'static str = "token-keyed store cleanup";

    async fn run(self, shutdown_signal: ShutdownSignal) -> Self::Output {
        cleanup_task(self.store, shutdown_signal).await;
        Ok(())
    }
}

#[instrument(skip_all)]
async fn cleanup_task<V>(store: TokenKeyedStore<V>, mut shutdown_signal: ShutdownSignal) {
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

        store.remove_expired(time::OffsetDateTime::now_utc());
    }

    debug!("Task terminated");
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;

    use super::*;

    fn token(jti: Uuid) -> String {
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = engine.encode(r#"{"alg":"RS256"}"#);
        let payload = engine
            .encode(serde_json::to_vec(&serde_json::json!({ "jti": jti })).expect("token payload should serialize"));
        let signature = engine.encode(b"signature");
        format!("{header}.{payload}.{signature}")
    }

    #[test]
    fn stores_opaque_values_by_token_jti() {
        let store = TokenKeyedStore::new();
        let jti = Uuid::new_v4();

        let previous = store
            .insert(token(jti), 42u32, time::Duration::minutes(5))
            .expect("entry inserts");

        assert!(previous.is_none());
        assert_eq!(store.get(jti).expect("entry is indexed").value, 42);
    }

    #[test]
    fn removes_expired_values() {
        let store = TokenKeyedStore::new();
        let jti = Uuid::new_v4();
        store
            .insert(token(jti), (), time::Duration::seconds(-1))
            .expect("entry inserts");

        store.remove_expired(time::OffsetDateTime::now_utc());

        assert!(store.get(jti).is_none());
    }
}
