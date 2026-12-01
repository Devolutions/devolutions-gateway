//! The endpoints that start, report and cancel operations ([§execute], [§status], [§cancel]).
//!
//! [§execute]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#execute
//! [§status]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#status
//! [§cancel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#cancel

use axum::http::StatusCode;
use axum::response::Response;
use now_policy_api::v2;

use super::held::Decided;
use super::protection::protected_package;
use super::{Connection, error_response, internal_error, json};
use crate::auth::PipeClient;
use crate::v2::execution::{Caller, Existing, OperationState, Owner, Start, StartedOperation, Status};
use crate::v2::wire;

/// Returns the owner that the client process `client` is ([§def-owner]).
///
/// [§def-owner]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#def-owner
pub(super) fn owner_of(client: &PipeClient) -> Owner {
    Owner::new(client.user_sid(), client.executable_path())
}

impl Connection {
    /// The client as the one its requests start operations for.
    ///
    /// The user and the executable are those of the process on the pipe, never values of a request body.
    pub(super) fn caller(&self) -> Caller {
        let user_sid = self.client.user_sid();

        Caller {
            owner: owner_of(&self.client),
            session_id: self.client.session_id(),
            // The name is for logs only, and resolving the account name may wait for a domain controller.
            display_name: user_sid.to_string(),
        }
    }

    /// Starts the operation of an allowed package request, unless the broker holds one for its `RequestId` ([§execute]).
    ///
    /// [§execute]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#execute
    pub(super) fn execute(&self, request: &v2::ExecutionRequest) -> Response {
        let executions = &self.state.operations.of(&self.state).executions;
        let caller = self.caller();
        let request_id = request.request_id.as_str();
        let package_request = request.package_request();

        // A request the broker holds an operation for is neither evaluated nor started.
        if let Some(existing) = executions.existing(&caller.owner, request_id, &package_request) {
            return existing_execution(existing);
        }

        // A protected uninstall starts nothing, and its `RequestId` stays unused.
        if self.is_protected_uninstall((&package_request).into()) {
            return protected_package();
        }

        let evaluated = match self.decide(&package_request) {
            Ok(evaluated) => evaluated,
            Err(response) => return *response,
        };
        let decided = Decided {
            decision: evaluated.decision,
            policy: evaluated.policy,
            evaluated_at: evaluated.evaluated_at,
        };
        if !evaluated.allowed {
            // A denied request starts nothing, and its `RequestId` stays unused.
            return execution_response(decided, None);
        }

        match executions.start(&caller, request_id, package_request, &evaluated.request, decided) {
            Start::Started(started) => started_execution(started),
            // A request with the same `RequestId` arrived in the meantime and started the operation.
            Start::Existing(existing) => existing_execution(existing),
        }
    }

    /// Reports the operation the path names, when the broker holds it for the client ([§status]).
    ///
    /// [§status]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#status
    pub(super) fn status(&self, route: &wire::Route) -> Response {
        let registries = self.state.operations.of(&self.state);
        let Some(state) = self.held_operation(route, |owner, operation_id| {
            registries
                .executions
                .status(owner, operation_id)
                .or_else(|| registries.bypasses.status(owner, operation_id))
        }) else {
            return operation_not_found();
        };

        match status_response(state) {
            Ok(response) => json(StatusCode::OK, &response),
            Err(error) => internal_error(&error),
        }
    }

    /// Asks the operation the path names to cancel, when the broker holds it for the client ([§cancel]).
    ///
    /// [§cancel]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#cancel
    pub(super) fn cancel(&self, route: &wire::Route) -> Response {
        let registries = self.state.operations.of(&self.state);
        let Some(status) = self.held_operation(route, |owner, operation_id| {
            registries
                .executions
                .cancel(owner, operation_id)
                .or_else(|| registries.bypasses.cancel(owner, operation_id))
        }) else {
            return operation_not_found();
        };

        json(
            StatusCode::OK,
            &v2::CancelResponse {
                status: operation_status(status),
            },
        )
    }

    /// Looks up the operation that the path of `route` names among those the broker holds for the client.
    ///
    /// An operation is one that an execution request or a bypass request started, and no two of them share an id.
    /// A path whose operation id is not an identifier names no operation.
    fn held_operation<T>(&self, route: &wire::Route, lookup: impl FnOnce(&Owner, &str) -> Option<T>) -> Option<T> {
        let operation_id = route.operation.as_ref()?.as_ref().ok()?;

        lookup(&self.caller().owner, operation_id.as_str())
    }
}

fn existing_execution(existing: Existing<Decided>) -> Response {
    match existing {
        Existing::Replayed(started) => started_execution(started),
        Existing::Conflict => error_response(
            v2::ErrorCode::RequestIdConflict,
            "the broker holds an operation started with this request id for a different package request",
        ),
    }
}

/// The response to a request the broker holds `started` for, with the status the operation has now.
fn started_execution(started: StartedOperation<Decided>) -> Response {
    let StartedOperation {
        operation_id,
        status,
        event_pipe,
        context,
    } = started;

    execution_response(context, Some((operation_id, status, event_pipe)))
}

fn execution_response(decided: Decided, operation: Option<(String, Status, Option<String>)>) -> Response {
    let named = operation.map(|(operation_id, status, event_pipe)| {
        Ok::<_, v2::ValueError>((
            v2::Identifier::parse(&operation_id)?,
            operation_status(status),
            event_pipe.as_deref().map(v2::EventPipe::parse).transpose()?,
        ))
    });
    let (operation_id, status, event_pipe) = match named.transpose() {
        Ok(Some((operation_id, status, event_pipe))) => (Some(operation_id), Some(status), event_pipe),
        Ok(None) => (None, None, None),
        Err(error) => return internal_error(&error),
    };

    json(
        StatusCode::OK,
        &v2::ExecutionResponse {
            decision: decided.decision,
            policy: decided.policy,
            evaluated_at: decided.evaluated_at,
            operation_id,
            status,
            event_pipe,
        },
    )
}

// UNTESTED: The response of a `Completed` operation has `StartedAt`.
// A manager process that exited on its own was launched, so a client refuses a `Completed` status without the time
// of its launch ([§status]), and then knows nothing of how the operation ended.
// The registry records a launch only when the executor reports one, and the executor of the broker reports the
// launch of every process whose exit it returns.
// No test checks this of that executor; when changing an executor, or how the registry records a launch, check that
// no exit comes without a launch.
//
// [§status]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#status
fn status_response(state: OperationState) -> Result<v2::StatusResponse, v2::ValueError> {
    Ok(v2::StatusResponse {
        status: operation_status(state.status),
        started_at: state.started_at.map(wire::timestamp).transpose()?,
        completed_at: state.completed_at.map(wire::timestamp).transpose()?,
        exit_code: state.exit_code,
        message: state.message.as_deref().map(wire::message),
    })
}

pub(super) fn operation_status(status: Status) -> v2::OperationStatus {
    match status {
        Status::Starting => v2::OperationStatus::Starting,
        Status::Running => v2::OperationStatus::Running,
        Status::Canceling => v2::OperationStatus::Canceling,
        Status::Completed => v2::OperationStatus::Completed,
        Status::Failed => v2::OperationStatus::Failed,
        Status::Canceled => v2::OperationStatus::Canceled,
    }
}

fn operation_not_found() -> Response {
    error_response(
        v2::ErrorCode::OperationNotFound,
        "the broker holds no such operation for the client",
    )
}
