use std::sync::Weak;

use devolutions_gateway_task::Task;
use uuid::Uuid;

use crate::credential::{AppCredentialMapping, CleartextAppCredentialMapping};
use crate::target_connection_options::TargetConnectionOptions;
use crate::token_keyed_store::{ArcTokenKeyedEntry, TokenKeyError, TokenKeyedEntry, TokenKeyedStore};

#[derive(Debug)]
pub(crate) struct ProvisioningEntry {
    pub(crate) mapping: Option<AppCredentialMapping>,
    pub(crate) connection_options: Option<TargetConnectionOptions>,
}

pub(crate) type ArcProvisioningEntry = ArcTokenKeyedEntry<ProvisioningEntry>;
pub(crate) type WeakProvisioningEntry = Weak<TokenKeyedEntry<ProvisioningEntry>>;

#[derive(Debug, thiserror::Error)]
pub(crate) enum InsertError {
    #[error(transparent)]
    InvalidToken(#[from] TokenKeyError),
    #[error("credential encryption failed")]
    Internal(#[source] anyhow::Error),
}

/// Stores credentials and target options provisioned for a session, keyed by association-token JTI.
///
/// This is the credential boundary: cleartext mappings are encrypted on the way in, so the
/// underlying token-keyed store only ever holds encrypted material and the master key never leaves
/// this module's dependency graph.
#[derive(Debug, Clone)]
pub struct ProvisioningStore {
    entries: TokenKeyedStore<ProvisioningEntry>,
}

impl Default for ProvisioningStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ProvisioningStore {
    pub fn new() -> Self {
        Self {
            entries: TokenKeyedStore::new(),
        }
    }

    pub(crate) fn insert(
        &self,
        token: String,
        mapping: Option<CleartextAppCredentialMapping>,
        connection_options: Option<TargetConnectionOptions>,
        time_to_live: time::Duration,
    ) -> Result<Option<ArcProvisioningEntry>, InsertError> {
        let mapping = mapping
            .map(CleartextAppCredentialMapping::encrypt)
            .transpose()
            .map_err(InsertError::Internal)?;
        let previous = self.entries.insert(
            token,
            ProvisioningEntry {
                mapping,
                connection_options,
            },
            time_to_live,
        )?;
        Ok(previous)
    }

    pub(crate) fn get(&self, jti: Uuid) -> Option<ArcProvisioningEntry> {
        self.entries.get(jti)
    }

    pub fn cleanup_task(&self) -> impl Task<Output = anyhow::Result<()>> + 'static + use<> {
        crate::token_keyed_store::CleanupTask {
            store: self.entries.clone(),
        }
    }
}
