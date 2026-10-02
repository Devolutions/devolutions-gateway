use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub use agent_tunnel_proto::{
    MANAGEMENT_PROTOCOL_VERSION, ManagementCommandKind, ManagementEventKind, current_time_millis,
};
use thiserror::Error;
use tokio::sync::Mutex;
use uuid::Uuid;

pub const MANAGEMENT_COMMAND_QUEUE_CAPACITY: usize = 64;
pub const MANAGEMENT_EVENT_CAPACITY: usize = 4096;
pub const MANAGEMENT_EVENT_CLAIM_LIMIT: usize = 100;
pub const MAX_MANAGEMENT_PAYLOAD_BYTES: usize = 1024 * 1024 - 128;
const MANAGEMENT_EVENT_CLAIM_LEASE: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagementEvent {
    pub agent_id: Uuid,
    pub message_id: Uuid,
    pub kind: ManagementEventKind,
    pub payload: Vec<u8>,
    pub received_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagementCommand {
    pub attempt_id: Uuid,
    pub kind: ManagementCommandKind,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub timeout_ms: u64,
    pub max_output_bytes: u32,
    pub payload_sha256: [u8; 32],
    pub payload: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum ManagementSendError {
    #[error("agent is not connected")]
    NotConnected,
    #[error("agent did not negotiate the management protocol")]
    ProtocolUnavailable,
    #[error("agent management command queue is full")]
    QueueFull,
    #[error("agent management control stream is closed")]
    ControlStreamClosed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishResult {
    Accepted,
    Duplicate,
    Conflict,
    Full,
}

#[derive(Debug)]
struct StoredEvent {
    event: ManagementEvent,
    claimed_until: Option<Instant>,
}

#[derive(Debug, Default)]
struct PendingEvents {
    order: VecDeque<(Uuid, Uuid)>,
    entries: HashMap<(Uuid, Uuid), StoredEvent>,
}

#[derive(Debug)]
pub struct ManagementHub {
    capacity: usize,
    pending: Mutex<PendingEvents>,
}

impl ManagementHub {
    pub fn new() -> Self {
        Self::with_capacity(MANAGEMENT_EVENT_CAPACITY)
    }

    fn with_capacity(capacity: usize) -> Self {
        assert!(capacity > 0, "management event capacity must be greater than zero");
        Self {
            capacity,
            pending: Mutex::new(PendingEvents::default()),
        }
    }

    pub async fn publish(&self, event: ManagementEvent) -> PublishResult {
        let key = (event.agent_id, event.message_id);
        let mut pending = self.pending.lock().await;

        if let Some(stored) = pending.entries.get(&key) {
            return if stored.event.kind == event.kind && stored.event.payload == event.payload {
                PublishResult::Duplicate
            } else {
                PublishResult::Conflict
            };
        }

        if pending.entries.len() == self.capacity {
            return PublishResult::Full;
        }

        pending.order.push_back(key);
        pending.entries.insert(
            key,
            StoredEvent {
                event,
                claimed_until: None,
            },
        );
        PublishResult::Accepted
    }

    pub async fn claim(&self, limit: usize) -> Vec<ManagementEvent> {
        self.claim_at(limit.min(MANAGEMENT_EVENT_CLAIM_LIMIT), Instant::now())
            .await
    }

    async fn claim_at(&self, limit: usize, now: Instant) -> Vec<ManagementEvent> {
        if limit == 0 {
            return Vec::new();
        }

        let claimed_until = now + MANAGEMENT_EVENT_CLAIM_LEASE;
        let mut pending = self.pending.lock().await;
        let keys = pending.order.iter().copied().collect::<Vec<_>>();
        let mut events = Vec::with_capacity(limit.min(keys.len()));

        for key in keys {
            if events.len() == limit {
                break;
            }

            let Some(stored) = pending.entries.get_mut(&key) else {
                continue;
            };
            if stored.claimed_until.is_some_and(|until| now < until) {
                continue;
            }

            stored.claimed_until = Some(claimed_until);
            events.push(stored.event.clone());
        }

        events
    }

    pub async fn contains(&self, agent_id: Uuid, message_id: Uuid) -> bool {
        self.pending.lock().await.entries.contains_key(&(agent_id, message_id))
    }

    pub async fn acknowledge(&self, agent_id: Uuid, message_id: Uuid) -> bool {
        let key = (agent_id, message_id);
        let mut pending = self.pending.lock().await;
        let removed = pending.entries.remove(&key).is_some();
        if removed {
            pending.order.retain(|candidate| *candidate != key);
        }
        removed
    }

    pub async fn remove_agent(&self, agent_id: Uuid) {
        let mut pending = self.pending.lock().await;
        pending.entries.retain(|(candidate, _), _| *candidate != agent_id);
        pending.order.retain(|(candidate, _)| *candidate != agent_id);
    }
}

impl Default for ManagementHub {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(agent_id: Uuid, message_id: Uuid, payload: &[u8]) -> ManagementEvent {
        ManagementEvent {
            agent_id,
            message_id,
            kind: ManagementEventKind::InventorySnapshot,
            payload: payload.to_vec(),
            received_at_ms: 1,
        }
    }

    #[tokio::test]
    async fn capacity_counts_unique_events_and_acknowledgement_releases_space() {
        let hub = ManagementHub::with_capacity(1);
        let agent_id = Uuid::new_v4();
        let message_id = Uuid::new_v4();
        let first = event(agent_id, message_id, b"one");

        assert_eq!(hub.publish(first.clone()).await, PublishResult::Accepted);
        assert_eq!(hub.publish(first).await, PublishResult::Duplicate);
        assert_eq!(
            hub.publish(event(agent_id, message_id, b"different")).await,
            PublishResult::Conflict
        );
        assert_eq!(
            hub.publish(event(agent_id, Uuid::new_v4(), b"two")).await,
            PublishResult::Full
        );
        assert!(hub.acknowledge(agent_id, message_id).await);
        assert_eq!(
            hub.publish(event(agent_id, Uuid::new_v4(), b"two")).await,
            PublishResult::Accepted
        );
    }

    #[tokio::test]
    async fn claim_lease_prevents_parallel_delivery_and_then_expires() {
        let hub = ManagementHub::with_capacity(2);
        let agent_id = Uuid::new_v4();
        let first_id = Uuid::new_v4();
        let second_id = Uuid::new_v4();
        hub.publish(event(agent_id, first_id, b"one")).await;
        hub.publish(event(agent_id, second_id, b"two")).await;
        let now = Instant::now();

        assert_eq!(hub.claim_at(1, now).await[0].message_id, first_id);
        assert_eq!(hub.claim_at(2, now).await[0].message_id, second_id);

        let reclaimed = hub.claim_at(2, now + MANAGEMENT_EVENT_CLAIM_LEASE).await;
        assert_eq!(reclaimed.len(), 2);
        assert_eq!(reclaimed[0].message_id, first_id);
        assert_eq!(reclaimed[1].message_id, second_id);
    }

    #[tokio::test]
    async fn removing_agent_discards_only_that_agents_pending_events() {
        let hub = ManagementHub::with_capacity(2);
        let first_agent = Uuid::new_v4();
        let second_agent = Uuid::new_v4();
        hub.publish(event(first_agent, Uuid::new_v4(), b"one")).await;
        hub.publish(event(second_agent, Uuid::new_v4(), b"two")).await;

        hub.remove_agent(first_agent).await;

        let claimed = hub.claim(2).await;
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].agent_id, second_agent);
    }
}
