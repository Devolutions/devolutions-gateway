//! Requests and responses of the 2.0 encoding.
//!
//! The message types are those of [`now_policy_api::v2`].
//! This module matches a request to its endpoint, reads request bodies into those types, converts between them and the
//! evaluator's types, and builds error responses, so the routes only move values.

mod convert;
mod error;
mod read;
mod route;

pub use convert::{decision, evaluator_bypass_request, evaluator_request, policy_error, timestamp};
pub use error::{error_response, invalid_policy, message, not_runnable, policy_state_error};
pub use read::{
    BadRequest, read_bypass_request, read_evaluation_request, read_execution_request, read_replacement_request,
    read_validation_request,
};
pub use route::{OperationNotFound, Route, UnknownEndpoint, route};
