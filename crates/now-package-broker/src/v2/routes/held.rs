//! The operations the broker holds for the requests of the 2.0 encoding ([§operations]), and its bypass tokens
//! ([§bypass]).
//!
//! [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
//! [§operations]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#operations

use std::sync::{Arc, OnceLock};

use now_policy_api::v2;
use tokio_util::sync::CancellationToken;

use crate::server::BrokerState;
use crate::v2::bypass::BypassTokens;
use crate::v2::execution::Operations;

/// What the response to the execution request that started an operation says besides the operation ([§execute]).
///
/// A replayed response repeats it.
///
/// [§execute]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#execute
#[derive(Debug, Clone)]
pub(super) struct Decided {
    pub(super) decision: v2::Decision,
    /// The identity of the policy that decided.
    pub(super) policy: v2::PolicyIdentity,
    pub(super) evaluated_at: v2::Timestamp,
}

/// The operations started by execution requests, in which two requests are equal when their package requests are
/// ([§equal-requests]).
///
/// [§equal-requests]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#equal-requests
pub(super) type Executions = Operations<v2::PackageRequest, Decided>;

/// The operations started by bypass requests ([§bypass]).
///
/// The request id of an operation here is the digest of the token whose request started it, as text, because a token
/// starts one operation at most, while the Agent may bind two tokens of one user to one `RequestId`.
/// Two requests are equal when their bodies are, `RequestId` included.
/// Execution requests have a registry of their own, so the `RequestId` of a request of one kind neither conflicts
/// with nor replays a request of the other.
///
/// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
pub(super) type Bypasses = Operations<v2::BypassRequest, ()>;

/// The operations started by the requests of the 2.0 encoding and the bypass tokens the broker holds, which a broker
/// state creates empty.
///
/// The operations of the 1.x routes are not held here, so no request of the 2.0 encoding names one.
/// A clone holds the same operations and tokens.
#[derive(Clone, Default)]
pub struct HeldOperations {
    /// Made when first needed, because the operations run on the executor of the state that holds this value.
    registries: Arc<OnceLock<Registries>>,
}

pub(super) struct Registries {
    pub(super) executions: Executions,
    pub(super) bypasses: Bypasses,
    pub(super) bypass_tokens: BypassTokens,
}

impl HeldOperations {
    /// Returns the registries, whose operations run on the executor of `state` and never remove the Devolutions
    /// Agent that `state` finds installed.
    pub(super) fn of(&self, state: &BrokerState) -> &Registries {
        self.registries.get_or_init(|| Registries {
            executions: Operations::protecting_agent(Arc::clone(&state.executor), state.agent_product_code),
            bypasses: Operations::protecting_agent(Arc::clone(&state.executor), state.agent_product_code),
            bypass_tokens: BypassTokens::default(),
        })
    }

    /// Spawns the task that stops holding ended operations, until `shutdown` is canceled.
    ///
    /// `state` is the broker state that holds this value.
    /// Must be called from a Tokio runtime.
    pub fn spawn_eviction_task(&self, state: &BrokerState, shutdown: CancellationToken) {
        let registries = self.of(state);
        registries.executions.clone().spawn_eviction_task(shutdown.clone());
        registries.bypasses.clone().spawn_eviction_task(shutdown);
    }
}
