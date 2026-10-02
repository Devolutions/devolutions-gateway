use std::sync::Arc;

use agent_tunnel_proto::{ManagementCommandKind, ManagementEventKind};
use anyhow::{Context as _, bail};
use libsql::{Connection, TransactionBehavior, params};
use ring::aead;
use ring::rand::{SecureRandom as _, SystemRandom};
use tokio::sync::Mutex;
use uuid::Uuid;

const MIGRATION: &str = include_str!("migration.sql");
const SPOOL_BINDING_KEY: &str = "spool_binding";
const NONCE_BYTES: usize = 12;

#[derive(Clone, Copy)]
struct StoreLimits {
    max_bytes: u64,
    metric_max_age_ms: u64,
    resend_after_ms: u64,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_bytes: 2 * 1024 * 1024 * 1024,
            metric_max_age_ms: 24 * 60 * 60 * 1000,
            resend_after_ms: 5_000,
        }
    }
}

#[derive(Clone)]
pub(super) struct Store {
    conn: Arc<Mutex<Connection>>,
    cipher: Arc<aead::LessSafeKey>,
    limits: StoreLimits,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum EnqueueOutcome {
    Accepted,
    Duplicate,
    Conflict,
    Full,
}

pub(super) struct StoredEvent {
    pub(super) message_id: Uuid,
    pub(super) kind: ManagementEventKind,
    pub(super) payload: Vec<u8>,
}

pub(super) enum BeginAttempt {
    New,
    Running,
    Completed(Vec<u8>),
    Conflict,
}

impl Store {
    pub(super) async fn open(path: &str, binding: [u8; 32], encryption_key: [u8; 32]) -> anyhow::Result<Self> {
        Self::open_with_limits(path, binding, encryption_key, StoreLimits::default()).await
    }

    async fn open_with_limits(
        path: &str,
        binding: [u8; 32],
        encryption_key: [u8; 32],
        limits: StoreLimits,
    ) -> anyhow::Result<Self> {
        let database = libsql::Builder::new_local(path)
            .build()
            .await
            .context("build RMM spool database")?;
        let conn = database.connect().context("open RMM spool database")?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            cipher: Arc::new(aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_256_GCM, &encryption_key)
                    .map_err(|_| anyhow::anyhow!("create RMM spool encryption key"))?,
            )),
            limits,
        };
        store.initialize(binding).await?;
        Ok(store)
    }

    async fn initialize(&self, binding: [u8; 32]) -> anyhow::Result<()> {
        let conn = self.conn.lock().await;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 15000;
             PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;",
        )
        .await
        .context("apply RMM spool PRAGMAs")?;
        let row = conn
            .query("PRAGMA user_version", ())
            .await
            .context("query RMM spool schema version")?
            .next()
            .await
            .context("read RMM spool schema version")?
            .context("RMM spool schema version query returned no row")?;
        let version = row.get::<u64>(0).context("decode RMM spool schema version")?;
        match version {
            0 => {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .await
                    .context("begin RMM spool migration")?;
                tx.execute_batch(MIGRATION).await.context("apply RMM spool migration")?;
                tx.execute_batch("PRAGMA user_version = 1")
                    .await
                    .context("record RMM spool schema version")?;
                tx.commit().await.context("commit RMM spool migration")?;
            }
            1 => {}
            _ => bail!("RMM spool schema version {version} is newer than supported version 1"),
        }
        let mut rows = conn
            .query("SELECT value FROM metadata WHERE key = ?1", params![SPOOL_BINDING_KEY])
            .await
            .context("query RMM spool binding")?;
        match rows.next().await.context("read RMM spool binding")? {
            Some(row) => anyhow::ensure!(
                row.get::<Vec<u8>>(0).context("decode RMM spool binding")? == binding,
                "RMM spool belongs to a different Agent or Gateway"
            ),
            None => {
                drop(rows);
                conn.execute(
                    "INSERT INTO metadata (key, value) VALUES (?1, ?2)",
                    params![SPOOL_BINDING_KEY, binding.to_vec()],
                )
                .await
                .context("bind RMM spool to Agent and Gateway")?;
            }
        }
        let row = conn
            .query("PRAGMA quick_check", ())
            .await
            .context("check RMM spool integrity")?
            .next()
            .await
            .context("read RMM spool integrity result")?
            .context("RMM spool integrity check returned no row")?;
        anyhow::ensure!(row.get::<String>(0)? == "ok", "RMM spool integrity check failed");
        Ok(())
    }

    pub(super) async fn enqueue_event(
        &self,
        message_id: Uuid,
        kind: ManagementEventKind,
        payload: &[u8],
        now_ms: u64,
    ) -> anyhow::Result<EnqueueOutcome> {
        let encrypted_payload = self.encrypt(payload)?;
        let payload_bytes = u64::try_from(encrypted_payload.len()).context("convert RMM event payload size")?;
        if payload_bytes > self.limits.max_bytes {
            return Ok(EnqueueOutcome::Full);
        }

        let conn = self.conn.lock().await;
        if let Some((stored_kind, stored_payload)) = query_event(&conn, &self.cipher, message_id).await? {
            return Ok(if stored_kind == kind && stored_payload == payload {
                EnqueueOutcome::Duplicate
            } else {
                EnqueueOutcome::Conflict
            });
        }

        prune_expired_metrics(&conn, now_ms.saturating_sub(self.limits.metric_max_age_ms)).await?;
        free_metric_space(&conn, self.limits.max_bytes.saturating_sub(payload_bytes)).await?;
        if outbox_bytes(&conn).await?.saturating_add(payload_bytes) > self.limits.max_bytes {
            return Ok(EnqueueOutcome::Full);
        }

        conn.execute(
            "INSERT INTO outbox_events
             (message_id, kind, payload, priority, created_at_ms, last_sent_at_ms, payload_bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
            params![
                message_id.to_string(),
                event_kind_number(kind),
                encrypted_payload,
                event_priority(kind),
                to_i64(now_ms, "event timestamp")?,
                to_i64(payload_bytes, "event payload size")?,
            ],
        )
        .await
        .context("enqueue RMM event")?;
        Ok(EnqueueOutcome::Accepted)
    }

    pub(super) async fn next_event(&self, now_ms: u64) -> anyhow::Result<Option<StoredEvent>> {
        let conn = self.conn.lock().await;
        prune_expired_metrics(&conn, now_ms.saturating_sub(self.limits.metric_max_age_ms)).await?;
        let resend_before = now_ms.saturating_sub(self.limits.resend_after_ms);
        let mut rows = conn
            .query(
                "SELECT message_id, kind, payload
                 FROM outbox_events
                 WHERE last_sent_at_ms IS NULL OR last_sent_at_ms <= ?1
                 ORDER BY priority DESC, created_at_ms, message_id
                 LIMIT 1",
                params![to_i64(resend_before, "event retry timestamp")?],
            )
            .await
            .context("query next RMM event")?;
        let Some(row) = rows.next().await.context("read next RMM event")? else {
            return Ok(None);
        };
        let message_id: Uuid = row
            .get::<String>(0)
            .context("decode RMM event ID")?
            .parse()
            .context("parse RMM event ID")?;
        let kind = event_kind_from_number(row.get::<i64>(1).context("decode RMM event kind")?)?;
        let encrypted_payload = row.get::<Vec<u8>>(2).context("decode RMM event payload")?;
        let payload = decrypt(&self.cipher, &encrypted_payload)?;
        drop(rows);
        conn.execute(
            "UPDATE outbox_events SET last_sent_at_ms = ?2 WHERE message_id = ?1",
            params![message_id.to_string(), to_i64(now_ms, "event send timestamp")?],
        )
        .await
        .context("mark RMM event sent")?;
        Ok(Some(StoredEvent {
            message_id,
            kind,
            payload,
        }))
    }

    pub(super) async fn acknowledge(&self, message_id: Uuid) -> anyhow::Result<bool> {
        let changed = self
            .conn
            .lock()
            .await
            .execute(
                "DELETE FROM outbox_events WHERE message_id = ?1",
                params![message_id.to_string()],
            )
            .await
            .context("acknowledge RMM event")?;
        Ok(changed == 1)
    }

    pub(super) async fn begin_attempt(
        &self,
        attempt_id: Uuid,
        kind: ManagementCommandKind,
        payload_sha256: [u8; 32],
        now_ms: u64,
    ) -> anyhow::Result<BeginAttempt> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT kind, payload_sha256, state, result_payload
                 FROM task_attempts WHERE attempt_id = ?1",
                params![attempt_id.to_string()],
            )
            .await
            .context("query RMM task attempt")?;
        if let Some(row) = rows.next().await.context("read RMM task attempt")? {
            let stored_kind = row.get::<i64>(0).context("decode RMM task kind")?;
            let stored_hash = row.get::<Vec<u8>>(1).context("decode RMM task hash")?;
            if stored_kind != command_kind_number(kind) || stored_hash != payload_sha256 {
                return Ok(BeginAttempt::Conflict);
            }
            let state = row.get::<String>(2).context("decode RMM task state")?;
            return match state.as_str() {
                "running" => Ok(BeginAttempt::Running),
                "completed" => {
                    let encrypted_result = row
                        .get::<Option<Vec<u8>>>(3)
                        .context("decode RMM task result")?
                        .context("completed RMM task has no result")?;
                    Ok(BeginAttempt::Completed(decrypt(&self.cipher, &encrypted_result)?))
                }
                _ => bail!("invalid RMM task state {state}"),
            };
        }
        drop(rows);

        conn.execute(
            "INSERT INTO task_attempts
             (attempt_id, kind, payload_sha256, state, result_payload, updated_at_ms)
             VALUES (?1, ?2, ?3, 'running', NULL, ?4)",
            params![
                attempt_id.to_string(),
                command_kind_number(kind),
                payload_sha256.to_vec(),
                to_i64(now_ms, "task timestamp")?,
            ],
        )
        .await
        .context("start RMM task attempt")?;
        Ok(BeginAttempt::New)
    }

    pub(super) async fn complete_attempt(
        &self,
        attempt_id: Uuid,
        result_payload: &[u8],
        now_ms: u64,
    ) -> anyhow::Result<()> {
        let encrypted_attempt_result = self.encrypt(result_payload)?;
        let encrypted_outbox_result = self.encrypt(result_payload)?;
        let conn = self.conn.lock().await;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .await
            .context("begin RMM task completion")?;
        let changed = tx
            .execute(
                "UPDATE task_attempts
                 SET state = 'completed', result_payload = ?2, updated_at_ms = ?3
                 WHERE attempt_id = ?1",
                params![
                    attempt_id.to_string(),
                    encrypted_attempt_result,
                    to_i64(now_ms, "task completion timestamp")?,
                ],
            )
            .await
            .context("complete RMM task attempt")?;
        anyhow::ensure!(changed == 1, "RMM task attempt does not exist");
        tx.execute(
            "INSERT INTO outbox_events
             (message_id, kind, payload, priority, created_at_ms, last_sent_at_ms, payload_bytes)
             VALUES (?1, 7, ?2, 3, ?3, NULL, ?4)
             ON CONFLICT(message_id) DO UPDATE SET
                 kind = excluded.kind,
                 payload = excluded.payload,
                 priority = excluded.priority,
                 created_at_ms = excluded.created_at_ms,
                 last_sent_at_ms = NULL,
                 payload_bytes = excluded.payload_bytes",
            params![
                attempt_id.to_string(),
                encrypted_outbox_result.clone(),
                to_i64(now_ms, "task result timestamp")?,
                to_i64(
                    u64::try_from(encrypted_outbox_result.len()).context("convert task result size")?,
                    "task result size",
                )?,
            ],
        )
        .await
        .context("enqueue RMM task result")?;
        tx.commit().await.context("commit RMM task completion")?;
        Ok(())
    }

    pub(super) async fn requeue_completed_result(
        &self,
        attempt_id: Uuid,
        result_payload: &[u8],
        now_ms: u64,
    ) -> anyhow::Result<()> {
        let _ = self
            .enqueue_event(attempt_id, ManagementEventKind::TaskResult, result_payload, now_ms)
            .await?;
        Ok(())
    }

    pub(super) async fn running_attempts(&self) -> anyhow::Result<Vec<Uuid>> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT attempt_id FROM task_attempts WHERE state = 'running' ORDER BY updated_at_ms",
                (),
            )
            .await
            .context("query interrupted RMM tasks")?;
        let mut attempts = Vec::new();
        while let Some(row) = rows.next().await.context("read interrupted RMM task")? {
            attempts.push(
                row.get::<String>(0)
                    .context("decode interrupted RMM task ID")?
                    .parse()
                    .context("parse interrupted RMM task ID")?,
            );
        }
        Ok(attempts)
    }

    fn encrypt(&self, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_BYTES];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| anyhow::anyhow!("generate RMM spool encryption nonce"))?;
        let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);
        let mut ciphertext = plaintext.to_vec();
        self.cipher
            .seal_in_place_append_tag(nonce, aead::Aad::empty(), &mut ciphertext)
            .map_err(|_| anyhow::anyhow!("encrypt RMM spool payload"))?;
        let mut stored = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
        stored.extend_from_slice(&nonce_bytes);
        stored.extend_from_slice(&ciphertext);
        Ok(stored)
    }
}

async fn query_event(
    conn: &Connection,
    cipher: &aead::LessSafeKey,
    message_id: Uuid,
) -> anyhow::Result<Option<(ManagementEventKind, Vec<u8>)>> {
    let mut rows = conn
        .query(
            "SELECT kind, payload FROM outbox_events WHERE message_id = ?1",
            params![message_id.to_string()],
        )
        .await
        .context("query queued RMM event")?;
    let Some(row) = rows.next().await.context("read queued RMM event")? else {
        return Ok(None);
    };
    let kind = event_kind_from_number(row.get::<i64>(0).context("decode queued RMM event kind")?)?;
    let encrypted_payload = row.get::<Vec<u8>>(1).context("decode queued RMM event payload")?;
    Ok(Some((kind, decrypt(cipher, &encrypted_payload)?)))
}

fn decrypt(cipher: &aead::LessSafeKey, stored: &[u8]) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        stored.len() >= NONCE_BYTES + aead::AES_256_GCM.tag_len(),
        "invalid RMM spool ciphertext"
    );
    let (nonce_bytes, ciphertext) = stored.split_at(NONCE_BYTES);
    let nonce_bytes: [u8; NONCE_BYTES] = nonce_bytes.try_into().context("decode RMM spool nonce")?;
    let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);
    let mut plaintext = ciphertext.to_vec();
    let plaintext = cipher
        .open_in_place(nonce, aead::Aad::empty(), &mut plaintext)
        .map_err(|_| anyhow::anyhow!("decrypt RMM spool payload"))?;
    Ok(plaintext.to_vec())
}

async fn prune_expired_metrics(conn: &Connection, oldest_ms: u64) -> anyhow::Result<()> {
    conn.execute(
        "DELETE FROM outbox_events WHERE kind = 3 AND created_at_ms < ?1",
        params![to_i64(oldest_ms, "metric retention timestamp")?],
    )
    .await
    .context("prune expired RMM metrics")?;
    Ok(())
}

async fn free_metric_space(conn: &Connection, target_bytes: u64) -> anyhow::Result<()> {
    let mut current = outbox_bytes(conn).await?;
    if current <= target_bytes {
        return Ok(());
    }

    let mut rows = conn
        .query(
            "SELECT message_id, payload_bytes
             FROM outbox_events WHERE kind = 3
             ORDER BY created_at_ms, message_id",
            (),
        )
        .await
        .context("query evictable RMM metrics")?;
    let mut evictions = Vec::new();
    while current > target_bytes {
        let Some(row) = rows.next().await.context("read evictable RMM metric")? else {
            break;
        };
        let message_id = row.get::<String>(0).context("decode evictable RMM event ID")?;
        let bytes = row.get::<u64>(1).context("decode evictable RMM event size")?;
        current = current.saturating_sub(bytes);
        evictions.push(message_id);
    }
    drop(rows);
    for message_id in evictions {
        conn.execute("DELETE FROM outbox_events WHERE message_id = ?1", params![message_id])
            .await
            .context("evict RMM metric")?;
    }
    Ok(())
}

async fn outbox_bytes(conn: &Connection) -> anyhow::Result<u64> {
    let row = conn
        .query("SELECT COALESCE(SUM(payload_bytes), 0) FROM outbox_events", ())
        .await
        .context("query RMM outbox size")?
        .next()
        .await
        .context("read RMM outbox size")?
        .context("RMM outbox size query returned no row")?;
    row.get::<u64>(0).context("decode RMM outbox size")
}

fn event_kind_number(kind: ManagementEventKind) -> i64 {
    match kind {
        ManagementEventKind::AgentHello => 1,
        ManagementEventKind::InventorySnapshot => 2,
        ManagementEventKind::MetricBatch => 3,
        ManagementEventKind::ProtocolReadiness => 4,
        ManagementEventKind::TaskAck => 5,
        ManagementEventKind::TaskProgress => 6,
        ManagementEventKind::TaskResult => 7,
    }
}

fn event_kind_from_number(value: i64) -> anyhow::Result<ManagementEventKind> {
    match value {
        1 => Ok(ManagementEventKind::AgentHello),
        2 => Ok(ManagementEventKind::InventorySnapshot),
        3 => Ok(ManagementEventKind::MetricBatch),
        4 => Ok(ManagementEventKind::ProtocolReadiness),
        5 => Ok(ManagementEventKind::TaskAck),
        6 => Ok(ManagementEventKind::TaskProgress),
        7 => Ok(ManagementEventKind::TaskResult),
        _ => bail!("invalid RMM event kind {value}"),
    }
}

fn event_priority(kind: ManagementEventKind) -> i64 {
    match kind {
        ManagementEventKind::MetricBatch => 0,
        ManagementEventKind::InventorySnapshot | ManagementEventKind::ProtocolReadiness => 2,
        ManagementEventKind::AgentHello
        | ManagementEventKind::TaskAck
        | ManagementEventKind::TaskProgress
        | ManagementEventKind::TaskResult => 3,
    }
}

fn command_kind_number(kind: ManagementCommandKind) -> i64 {
    match kind {
        ManagementCommandKind::CollectInventory => 1,
        ManagementCommandKind::CollectHealth => 2,
        ManagementCommandKind::RunScript => 3,
    }
}

fn to_i64(value: u64, field: &str) -> anyhow::Result<i64> {
    i64::try_from(value).with_context(|| format!("{field} exceeds database range"))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store(limits: StoreLimits) -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir().expect("create temp directory");
        let path = directory.path().join("rmm.db");
        let store = Store::open_with_limits(path.to_str().expect("UTF-8 temp path"), [1; 32], [2; 32], limits)
            .await
            .expect("open store");
        (directory, store)
    }

    #[tokio::test]
    async fn outbox_keeps_protected_events_and_evicts_oldest_metrics() {
        let (_directory, store) = store(StoreLimits {
            max_bytes: 62,
            metric_max_age_ms: 1_000,
            resend_after_ms: 5,
        })
        .await;
        let first_metric = Uuid::new_v4();
        let protected = Uuid::new_v4();
        let second_metric = Uuid::new_v4();

        assert_eq!(
            store
                .enqueue_event(first_metric, ManagementEventKind::MetricBatch, b"111", 10)
                .await
                .expect("enqueue first metric"),
            EnqueueOutcome::Accepted
        );
        store
            .enqueue_event(protected, ManagementEventKind::TaskResult, b"222", 11)
            .await
            .expect("enqueue protected event");
        store
            .enqueue_event(second_metric, ManagementEventKind::MetricBatch, b"333", 12)
            .await
            .expect("enqueue second metric");

        assert!(!store.acknowledge(first_metric).await.expect("check evicted metric"));
        assert!(store.acknowledge(protected).await.expect("check protected event"));
        assert!(store.acknowledge(second_metric).await.expect("check newest metric"));
    }

    #[tokio::test]
    async fn acknowledged_event_is_not_delivered_again() {
        let (_directory, store) = store(StoreLimits::default()).await;
        let message_id = Uuid::new_v4();
        store
            .enqueue_event(message_id, ManagementEventKind::AgentHello, b"hello", 10)
            .await
            .expect("enqueue event");

        assert_eq!(
            store
                .next_event(10)
                .await
                .expect("get event")
                .expect("event")
                .message_id,
            message_id
        );
        assert!(store.acknowledge(message_id).await.expect("acknowledge event"));
        assert!(store.next_event(20_000).await.expect("get event after ack").is_none());
    }

    #[tokio::test]
    async fn outbox_payload_is_encrypted_at_rest() {
        let (_directory, store) = store(StoreLimits::default()).await;
        let message_id = Uuid::new_v4();
        store
            .enqueue_event(message_id, ManagementEventKind::AgentHello, b"sensitive-payload", 10)
            .await
            .expect("enqueue encrypted event");

        let conn = store.conn.lock().await;
        let row = conn
            .query(
                "SELECT payload FROM outbox_events WHERE message_id = ?1",
                params![message_id.to_string()],
            )
            .await
            .expect("query encrypted payload")
            .next()
            .await
            .expect("read encrypted payload")
            .expect("encrypted payload row");
        let stored = row.get::<Vec<u8>>(0).expect("decode encrypted payload");
        assert_ne!(stored, b"sensitive-payload");
    }

    #[tokio::test]
    async fn task_attempts_dedupe_by_attempt_id_kind_and_payload_hash() {
        let (_directory, store) = store(StoreLimits::default()).await;
        let attempt_id = Uuid::new_v4();
        let hash = [7; 32];

        assert!(matches!(
            store
                .begin_attempt(attempt_id, ManagementCommandKind::RunScript, hash, 10)
                .await
                .expect("begin task"),
            BeginAttempt::New
        ));
        assert!(matches!(
            store
                .begin_attempt(attempt_id, ManagementCommandKind::RunScript, hash, 11)
                .await
                .expect("repeat task"),
            BeginAttempt::Running
        ));
        assert!(matches!(
            store
                .begin_attempt(attempt_id, ManagementCommandKind::CollectHealth, hash, 12)
                .await
                .expect("conflicting task"),
            BeginAttempt::Conflict
        ));

        store
            .complete_attempt(attempt_id, b"result", 13)
            .await
            .expect("complete task");
        assert!(matches!(
            store
                .begin_attempt(attempt_id, ManagementCommandKind::RunScript, hash, 14)
                .await
                .expect("repeat completed task"),
            BeginAttempt::Completed(payload) if payload == b"result"
        ));
    }
}
