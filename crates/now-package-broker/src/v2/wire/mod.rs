//! Requests and responses of the 2.0 encoding.
//!
//! The message types are those of [`now_policy_api::v2`].
//! This module reads request bodies into them, converts between them and the evaluator's types, and matches a request to its endpoint, so the routes only move values.

mod convert;
mod read;
mod route;

pub use convert::{bypass_package_request, decision, evaluator_request, policy_error, timestamp};
pub use read::{
    BadRequest, read_bypass_request, read_evaluation_request, read_execution_request, read_replacement_request,
    read_validation_request,
};
pub use route::{OperationNotFound, Route, UnknownEndpoint, route};
