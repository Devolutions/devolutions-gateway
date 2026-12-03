//! The operations the broker holds for the requests of the 2.0 encoding ([§operations]), and its bypass tokens
//! ([§bypass]).
//!
//! [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
//! [§operations]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#operations

use std::sync::{Arc, OnceLock};

use anyhow::Context as _;
use now_policy_api::v2;
use tokio_util::sync::CancellationToken;

use super::operations::owner_of;
use crate::auth::{PipeClient, connected_pipe_client_process_id};
use crate::server::BrokerState;
use crate::v2::bypass::BypassTokens;
use crate::v2::execution::{IdentifyPipeClient, Operations};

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
/// The event channel of an operation here sends its frames to the owner of the operation only ([§event-channel]).
///
/// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
/// [§event-channel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#event-channel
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
            bypasses: Operations::protecting_agent_with_events_for_owner(
                Arc::clone(&state.executor),
                state.agent_product_code,
                identify_event_client(state.skip_signature_validation),
            ),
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

/// Returns how the event channel of a bypass operation identifies the process of a connection.
///
/// `skip_signature_validation` is the setting of the broker state for the clients of requests.
// UNTESTED: The event channel of a bypass operation identifies the process of a connection the way the request pipe
// identifies the client of a request: the capture of `PipeClient::from_connected_pipe`, then `validate_connection`
// with the setting of the broker state, and the owner that `Connection::caller` makes of such a client.
// A weaker identification would send the output of a bypassed operation to a process the broker does not
// authenticate as its owner, and an owner made another way would be refused its own frames.
// The tests of the channel identify with a function of their own, and the one test that runs this function connects
// another executable, which gets no frame; none connects a process that this function identifies as the owner,
// because capture does not accept the test process on every machine.
// When changing this, check with a signed client that the process that sent a bypass request reads the frames of its
// operation, and that an unsigned copy of it and another executable of the same user read none.
// The process identified is the one that opened the connection: a handle that process gives to another one is used
// without the broker seeing it.
//
// UNTESTED: The identification keeps the pipe of the channel only while it reads the id of the client process.
// A channel closes its pipe when the identification does not complete in time, and cannot close it while the
// identification keeps it, so an identification that kept the pipe while it reads the executable of the client, or
// validates its signature, and never returned would leave the pipe connected and busy for as long as the broker runs.
// No test makes this identification wait; when changing it, ask the pipe one thing at a time, through the channel.
fn identify_event_client(skip_signature_validation: bool) -> IdentifyPipeClient {
    Arc::new(move |pipe| {
        let client = PipeClient::from_pipe_client_process(&|| {
            pipe.with(connected_pipe_client_process_id)
                .context("the event channel closed its pipe")?
        })?;
        client.validate_connection(skip_signature_validation)?;

        Ok(owner_of(&client))
    })
}

#[cfg(test)]
impl HeldOperations {
    /// Gives the broker of `state` the bypass token `token` with the request and the user it binds, as Devolutions
    /// Agent does, and returns whether the broker holds it for them after that.
    pub(crate) fn give_bypass_token(
        &self,
        state: &BrokerState,
        token: &str,
        request: &serde_json::Value,
        user_sid: win_api_wrappers::identity::sid::Sid,
    ) -> bool {
        self.give_bypass_token_at(state, token, request, user_sid, std::time::Instant::now())
    }

    /// Gives the broker of `state` a bypass token like [`HeldOperations::give_bypass_token`], as Devolutions Agent
    /// did at `given`.
    pub(crate) fn give_bypass_token_at(
        &self,
        state: &BrokerState,
        token: &str,
        request: &serde_json::Value,
        user_sid: win_api_wrappers::identity::sid::Sid,
        given: std::time::Instant,
    ) -> bool {
        let request = crate::v2::wire::read_bypass_request(request.to_string().as_bytes()).expect("a bypass request");

        self.of(state)
            .bypass_tokens
            .hold_at(given, token, request, user_sid)
            .is_ok()
    }
}
