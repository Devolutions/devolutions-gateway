//! The endpoints of the 2.0 encoding ([§endpoints]).
//!
//! A request whose path starts with `/v2/` is answered here, with a response of the 2.0 encoding whatever happens to it, and a request with another path never reaches this module ([§transport]).
//!
//! [§endpoints]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#endpoints
//! [§transport]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#transport

mod bypass;
mod capabilities;
mod held;
mod operations;
mod policy;
mod protection;

use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes, HttpBody as _, to_bytes};
use axum::extract::Request;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use chrono::Utc;
use now_policy_api::v2;
use tower_service::Service as _;
use tracing::{error, warn};
use win_api_wrappers::identity::sid::Sid;

pub(crate) use self::bypass::held_bypass_token;
pub use self::held::HeldOperations;
use super::policy::{EvaluationError, is_not_runnable};
use super::wire;
use crate::audit::{DenialReason, WriteAudit};
use crate::auth::PipeClient;
use crate::server::BrokerState;

/// What the path of every request of the 2.0 encoding starts with ([§transport]).
///
/// [§transport]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#transport
const PATH_PREFIX: &str = "/v2/";

/// The body of the response sent when no other response can be written.
const INTERNAL_ERROR_BODY: &str = r#"{"Code":"InternalError","Message":"the broker failed to write its response"}"#;

/// Returns a router that answers the requests of the 2.0 encoding of one connected client, and sends every other request to `other`.
pub(crate) fn route_connection(state: Arc<BrokerState>, client: PipeClient, other: axum::Router) -> axum::Router {
    let connection = Arc::new(Connection { state, client });

    axum::Router::new().fallback(move |request: Request| {
        let connection = Arc::clone(&connection);
        let other = other.clone();

        async move {
            if is_v2(&request) {
                CatchPanic(Box::pin(connection.respond(request))).await
            } else {
                forward(other, request).await
            }
        }
    })
}

/// Returns a router that answers the requests of the 2.0 encoding of one connected client whose process the broker did not identify, and sends every other request to `other`.
///
/// The broker authenticates no such client, so the client gets the answers of one it does not authenticate ([§authentication]).
/// `user_sid` is the user the client process seemed to run as; it names the client in a denial record, and nothing else uses it.
///
/// [§authentication]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#authentication
pub(crate) fn route_unidentified(state: Arc<BrokerState>, user_sid: Sid, other: axum::Router) -> axum::Router {
    let client = Arc::new(UnidentifiedClient { state, user_sid });

    axum::Router::new().fallback(move |request: Request| {
        let client = Arc::clone(&client);
        let other = other.clone();

        async move {
            if is_v2(&request) {
                CatchPanic(Box::pin(client.respond(request))).await
            } else {
                forward(other, request).await
            }
        }
    })
}

/// Returns the response to a request of the 2.0 encoding that is `BrokerBusy` ([§errors]).
///
/// The broker sends it without reading the request body, and starts and changes nothing for the request.
///
/// [§errors]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#errors
pub(crate) fn busy() -> Response {
    error_response(v2::ErrorCode::BrokerBusy, "the broker is busy; send the request again")
}

/// Returns the response to a request of the 2.0 encoding whose endpoint needs an authenticated client, from a client
/// the broker could neither identify nor name the user of ([§authentication]).
///
/// The body of the request is not read.
///
/// [§authentication]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#authentication
pub(crate) fn refuse_unknown_client(request: Request) -> Response {
    let (parts, _body) = request.into_parts();

    match find_endpoint(&parts) {
        Ok(_route) => unauthenticated(),
        Err(response) => *response,
    }
}

/// Tells whether `request` is one of the 2.0 encoding ([§transport]).
///
/// [§transport]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#transport
pub(crate) fn is_v2<B>(request: &axum::http::Request<B>) -> bool {
    request.uri().path().starts_with(PATH_PREFIX)
}

async fn forward(mut other: axum::Router, request: Request) -> Response {
    match other.call(request).await {
        Ok(response) => response,
        Err(infallible) => match infallible {},
    }
}

/// One connected client and the broker it reached.
struct Connection {
    state: Arc<BrokerState>,
    client: PipeClient,
}

impl Connection {
    /// Answers one request whose path starts with [`PATH_PREFIX`].
    ///
    /// The checks run in the order of the outcomes of [§errors], so the earliest outcome that applies is the response.
    /// Nothing reads the body before the client is known to be allowed to send one.
    ///
    /// [§errors]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#errors
    async fn respond(self: Arc<Self>, request: Request) -> Response {
        let (parts, body) = request.into_parts();

        let route = match find_endpoint(&parts) {
            Ok(route) => route,
            Err(response) => return *response,
        };
        let endpoint = route.endpoint;

        if let Some(response) = self.refuse_client(endpoint) {
            return response;
        }

        let body = match read_body(body, endpoint.body_limit()).await {
            Ok(body) => body,
            Err(error) => {
                if endpoint == v2::Endpoint::Replace {
                    self.record_rejected_replacement();
                }
                return unread_body(&error);
            }
        };

        self.serve(&route, &parts.headers, &body).await
    }

    /// Returns the response to a client that `endpoint` does not answer ([§authentication]).
    ///
    /// A client refused the policy replacement leaves a denial record.
    ///
    /// [§authentication]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#authentication
    fn refuse_client(&self, endpoint: v2::Endpoint) -> Option<Response> {
        let must_be_administrator = match endpoint.client() {
            v2::ClientRequirement::Any => return None,
            v2::ClientRequirement::Authenticated => false,
            v2::ClientRequirement::ElevatedAdministrator => true,
        };

        if let Err(error) = self.client.validate_connection(self.state.skip_signature_validation) {
            warn!(error = format!("{error:#}"), "Rejected package broker request");
            if must_be_administrator {
                self.record_replacement_denial(DenialReason::AuthenticationFailed);
            }
            return Some(unauthenticated());
        }

        if must_be_administrator && !self.client.is_elevated_administrator() {
            self.record_replacement_denial(DenialReason::AdministratorRequired);
            return Some(error_response(
                v2::ErrorCode::AdministratorRequired,
                "replacing the policy requires an elevated administrator",
            ));
        }

        None
    }

    fn record_replacement_denial(&self, reason: DenialReason) {
        crate::audit::document_write_denied(
            self.client.user_sid(),
            self.client.executable_path(),
            &configured_policy_path(&self.state),
            reason,
        );
    }

    /// Records the attempt of a client that may replace the policy.
    ///
    /// The returned audit records the rejection of the request when it is dropped before the policy store records a
    /// result in it.
    fn begin_replacement_audit(&self) -> WriteAudit {
        WriteAudit::begin_document(
            self.client.user_sid(),
            self.client.executable_path(),
            &configured_policy_path(&self.state),
        )
    }

    /// Records the attempt and the rejection of a policy replacement refused for its body.
    ///
    /// The request is one of a client that may replace the policy, so it leaves the records a replacement the policy
    /// store refuses does.
    fn record_rejected_replacement(&self) {
        drop(self.begin_replacement_audit());
    }

    /// Names the managers the broker finds for the client's user ([§capabilities]).
    ///
    /// [§capabilities]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#capabilities
    async fn capabilities(&self) -> Response {
        let managers = self.state.probed_manager_capabilities(self.client.user_sid()).await;

        match capabilities::response(&self.state.agent_version, managers) {
            Ok(response) => json(StatusCode::OK, &response),
            Err(error) => internal_error(&error),
        }
    }

    /// Evaluates a package request, and starts and changes nothing ([§evaluate]).
    ///
    /// [§evaluate]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#evaluate
    fn evaluate(&self, request: &v2::EvaluationRequest) -> Response {
        if let Some(protected) = self.protected_uninstall(request.into()) {
            return protected;
        }

        match self.decide(request) {
            Ok(evaluated) => json(
                StatusCode::OK,
                &v2::EvaluationResponse {
                    decision: evaluated.decision,
                    policy: evaluated.policy,
                    evaluated_at: evaluated.evaluated_at,
                },
            ),
            Err(response) => *response,
        }
    }

    /// Evaluates `request` against the accepted policy at the current time.
    ///
    /// The error is the response of a request that gets no evaluation response: `PolicyUnavailable` and `NotRunnable`,
    /// in that order, are the outcomes an evaluation and an execution request share once neither is a protected
    /// uninstall, which the caller answers before it calls this ([§evaluate], [§execute]).
    ///
    /// [§evaluate]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#evaluate
    /// [§execute]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#execute
    fn decide(&self, request: &v2::PackageRequest) -> Result<Evaluated, Box<Response>> {
        self.decide_read(wire::evaluator_request(request))
    }

    /// Evaluates a package request the broker read, given as the evaluator's input for it.
    fn decide_read(&self, request: now_policy_eval::Request) -> Result<Evaluated, Box<Response>> {
        let Some(policy) = self.state.policy_store.accepted_policy() else {
            return Err(Box::new(error_response(
                v2::ErrorCode::PolicyUnavailable,
                "the broker holds no accepted policy",
            )));
        };

        let evaluated_at = Utc::now();
        let decision = match policy.evaluate(&request, evaluated_at) {
            Ok(decision) => decision,
            // The broker read the request as well-formed, so the evaluator that refuses it reads the contract another
            // way than the broker does.
            // `BadRequest` wins over `PolicyUnavailable` and over a replayed response, both decided already, so it
            // is no answer here.
            Err(error @ (EvaluationError::BadRequest | EvaluationError::TimeOutOfRange)) => {
                return Err(Box::new(internal_error(&error)));
            }
        };
        let not_runnable = is_not_runnable(&request, &decision);
        let allowed = decision.outcome == now_policy_eval::Outcome::Allow;
        let decision = wire::decision(&decision).map_err(|error| Box::new(internal_error(&error)))?;
        let evaluated_at = wire::timestamp(evaluated_at).map_err(|error| Box::new(internal_error(&error)))?;

        if not_runnable {
            return Err(Box::new(error_body(&wire::not_runnable(
                decision,
                "the broker never runs a pre-operation or post-operation command with administrator rights",
            ))));
        }

        Ok(Evaluated {
            request,
            allowed,
            decision,
            policy: policy.identity(),
            evaluated_at,
        })
    }

    /// Answers a request that passed every check made before its body is read.
    async fn serve(&self, route: &wire::Route, headers: &HeaderMap, body: &[u8]) -> Response {
        match route.endpoint {
            v2::Endpoint::Health => health(&self.state),
            v2::Endpoint::Capabilities => self.capabilities().await,
            v2::Endpoint::Status => self.status(route),
            v2::Endpoint::Cancel => self.cancel(route),
            v2::Endpoint::Management => self.management(),
            v2::Endpoint::Evaluate => match wire::read_evaluation_request(body) {
                Ok(request) => self.evaluate(&request),
                Err(error) => bad_request(&error),
            },
            v2::Endpoint::Execute => match wire::read_execution_request(body) {
                Ok(request) => self.execute(&request),
                Err(error) => bad_request(&error),
            },
            v2::Endpoint::ExecuteBypass => match wire::read_bypass_request(body) {
                Ok(request) => self.execute_bypass(headers, &request),
                Err(error) => bad_request(&error),
            },
            v2::Endpoint::Validate => match wire::read_validation_request(body) {
                Ok(request) => policy::validate(&request),
                Err(error) => bad_request(&error),
            },
            v2::Endpoint::Replace => match wire::read_replacement_request(body) {
                Ok(request) => self.replace(&request).await,
                Err(error) => {
                    self.record_rejected_replacement();
                    bad_request(&error)
                }
            },
        }
    }
}

/// One connected client whose process the broker did not identify, and the broker it reached.
///
/// Nothing the broker read about such a client is confirmed, so this client owns nothing, starts nothing, and is
/// never named to the policy store.
struct UnidentifiedClient {
    state: Arc<BrokerState>,
    /// The user the client process seemed to run as when it connected.
    user_sid: Sid,
}

impl UnidentifiedClient {
    /// Answers one request whose path starts with [`PATH_PREFIX`].
    ///
    /// The checks run in the order of the outcomes of [§errors].
    /// The broker does not authenticate the client, so a request to an endpoint whose client must be authenticated
    /// is `Unauthenticated`, and its body is never read ([§authentication]).
    ///
    /// [§errors]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#errors
    /// [§authentication]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#authentication
    async fn respond(self: Arc<Self>, request: Request) -> Response {
        let (parts, body) = request.into_parts();

        let endpoint = match find_endpoint(&parts) {
            Ok(route) => route.endpoint,
            Err(response) => return *response,
        };

        match endpoint {
            // The only endpoint that answers any client.
            v2::Endpoint::Health => match read_body(body, endpoint.body_limit()).await {
                Ok(_empty) => health(&self.state),
                Err(error) => unread_body(&error),
            },
            v2::Endpoint::Replace => {
                // The executable of the client is not known, so the record names none.
                crate::audit::document_write_denied(
                    &self.user_sid,
                    Path::new(""),
                    &configured_policy_path(&self.state),
                    DenialReason::AuthenticationFailed,
                );
                unauthenticated()
            }
            v2::Endpoint::Capabilities
            | v2::Endpoint::Evaluate
            | v2::Endpoint::Execute
            | v2::Endpoint::ExecuteBypass
            | v2::Endpoint::Status
            | v2::Endpoint::Cancel
            | v2::Endpoint::Management
            | v2::Endpoint::Validate => unauthenticated(),
        }
    }
}

/// Finds the endpoint of a request, and checks that a request to an endpoint that takes a body gives its media type
/// as JSON.
///
/// The error is the response of a request that meets `UnknownEndpoint` or `UnsupportedMediaType`, the outcomes of
/// [§errors] that come before any about the client.
///
/// [§errors]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#errors
fn find_endpoint(parts: &Parts) -> Result<wire::Route, Box<Response>> {
    let Ok(route) = wire::route(parts.method.as_str(), parts.uri.path()) else {
        return Err(Box::new(error_response(
            v2::ErrorCode::UnknownEndpoint,
            "the method and path match no endpoint",
        )));
    };

    if 0 < route.endpoint.body_limit() && !has_json_media_type(&parts.headers) {
        return Err(Box::new(error_response(
            v2::ErrorCode::UnsupportedMediaType,
            "the content type of the request is not application/json",
        )));
    }

    Ok(route)
}

fn unauthenticated() -> Response {
    error_response(
        v2::ErrorCode::Unauthenticated,
        "the client process is not authenticated",
    )
}

fn configured_policy_path(state: &BrokerState) -> PathBuf {
    PathBuf::from(state.policy_store.management_snapshot().configured_path)
}

/// Tells whether the broker holds an accepted policy ([§health]).
///
/// [§health]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#health
fn health(state: &BrokerState) -> Response {
    let status = if state.policy_store.accepted_policy().is_some() {
        v2::HealthStatus::Ready
    } else {
        v2::HealthStatus::Paused
    };

    json(StatusCode::OK, &v2::HealthResponse { status })
}

/// A package request and the decision the accepted policy gave it.
struct Evaluated {
    /// The request as the evaluator read it, which is what an operation runs.
    request: now_policy_eval::Request,
    /// Whether the outcome of the decision is `Allow`.
    allowed: bool,
    decision: v2::Decision,
    /// The identity of the policy that decided.
    policy: v2::PolicyIdentity,
    evaluated_at: v2::Timestamp,
}

/// Why a request body was not read.
enum BodyError {
    /// The body is larger than the limit of its endpoint.
    TooLarge,
    /// The client stopped sending the body, or framed it wrongly.
    Unreadable,
}

/// Reads a request body of at most `limit` bytes, counted after the transfer coding is decoded ([§endpoints]).
///
/// A body whose declared length is over the limit is refused without waiting for its bytes.
///
/// [§endpoints]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#endpoints
async fn read_body(body: Body, limit: usize) -> Result<Bytes, BodyError> {
    let declared = body.size_hint().lower();
    if !usize::try_from(declared).is_ok_and(|declared| declared <= limit) {
        return Err(BodyError::TooLarge);
    }

    to_bytes(body, limit).await.map_err(|error| {
        let too_large =
            std::error::Error::source(&error).is_some_and(|source| source.is::<http_body_util::LengthLimitError>());
        if too_large {
            BodyError::TooLarge
        } else {
            BodyError::Unreadable
        }
    })
}

/// Returns the response to a request whose body was not read.
fn unread_body(error: &BodyError) -> Response {
    match error {
        BodyError::TooLarge => error_response(
            v2::ErrorCode::RequestTooLarge,
            "the request body is larger than the limit of its endpoint",
        ),
        BodyError::Unreadable => error_response(v2::ErrorCode::BadRequest, "the request body could not be read"),
    }
}

/// Tells whether the request has the media type `application/json`, whatever its parameters ([§transport]).
///
/// [§transport]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#transport
fn has_json_media_type(headers: &HeaderMap) -> bool {
    headers.get(header::CONTENT_TYPE).is_some_and(|value| {
        // The field value is compared as bytes: a parameter may hold bytes from 0x80 to 0xFF, which are no text
        // ([RFC 9110 §5.5]), and no parameter changes the media type.
        //
        // [RFC 9110 §5.5]: https://www.rfc-editor.org/rfc/rfc9110#section-5.5
        let value = value.as_bytes();
        let mut media_type = value.split(|byte| *byte == b';').next().unwrap_or(value);
        while let [b' ' | b'\t', rest @ ..] = media_type {
            media_type = rest;
        }
        while let [rest @ .., b' ' | b'\t'] = media_type {
            media_type = rest;
        }

        media_type.eq_ignore_ascii_case(b"application/json")
    })
}

fn bad_request(error: &wire::BadRequest) -> Response {
    error_response(v2::ErrorCode::BadRequest, &error.to_string())
}

/// The response to a request the broker failed to answer for a reason no other code names ([§errors]).
///
/// The reason goes to the log only, because a message carries no meaning a client may depend on.
///
/// [§errors]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#errors
fn internal_error(error: &dyn std::fmt::Display) -> Response {
    error!(%error, "Failed to answer a package broker request");
    internal_error_response()
}

/// The response of [`internal_error`], for a failure that its caller logs itself.
fn internal_error_response() -> Response {
    error_response(v2::ErrorCode::InternalError, "the broker failed to answer the request")
}

/// Returns the error response for a code whose response has no member besides `Code` and `Message`.
fn error_response(code: v2::ErrorCode, text: &str) -> Response {
    error_body(&wire::error_response(code, text))
}

/// Returns the response that carries `error`, with the HTTP status its code gives ([§errors]).
///
/// [§errors]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#errors
fn error_body(error: &v2::ErrorResponse) -> Response {
    match StatusCode::from_u16(error.code.http_status()) {
        Ok(status) => json(status, error),
        Err(_) => unwritable_response(),
    }
}

/// Returns a response whose body is `value` as JSON ([§transport]).
///
/// [§transport]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#transport
fn json<T: serde::Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => with_json_media_type(status, Body::from(body)),
        Err(error) => {
            error!(%error, "Failed to write a package broker response");
            unwritable_response()
        }
    }
}

fn unwritable_response() -> Response {
    with_json_media_type(StatusCode::INTERNAL_SERVER_ERROR, Body::from(INTERNAL_ERROR_BODY))
}

fn with_json_media_type(status: StatusCode, body: Body) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

/// Answers `InternalError` when answering a request panics, so that a `/v2/` request never goes without a response of the 2.0 encoding.
struct CatchPanic<F>(Pin<Box<F>>);

impl<F: Future<Output = Response>> Future for CatchPanic<F> {
    type Output = Response;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Response> {
        let future = self.0.as_mut();

        match std::panic::catch_unwind(AssertUnwindSafe(|| future.poll(context))) {
            Ok(poll) => poll,
            Err(_) => {
                error!("Answering a package broker request panicked");
                Poll::Ready(error_response(
                    v2::ErrorCode::InternalError,
                    "the broker failed to answer the request",
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests;
