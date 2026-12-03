//! The endpoint that runs the package request a bypass token authorizes ([§bypass]).
//!
//! [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass

use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use now_policy_api::v2;

use super::protection::protected_package;
use super::{Connection, error_response, internal_error, json};
use crate::server::BrokerState;
use crate::v2::bypass::{Reading, TokenDigest, read};
use crate::v2::execution::{Existing, Start, StartedOperation};
use crate::v2::wire;

impl Connection {
    /// Starts the operation of the bypass request `request`, when the token in `headers` authorizes it and nothing
    /// refuses it, unless the broker holds the operation that request started ([§bypass]).
    ///
    /// No policy is evaluated, so this answers the same whether or not the broker holds an accepted policy.
    ///
    /// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
    pub(super) fn execute_bypass(&self, headers: &HeaderMap, request: &v2::BypassRequest) -> Response {
        // No token authorizes a request that has no such header, or several.
        let Some(token) = token_of(headers) else {
            return token_rejected();
        };
        let registries = self.state.operations.of(&self.state);
        let caller = self.caller();
        // A token starts one operation at most, so its digest names that operation among those of its owner.
        let token_name = token.to_hex();

        // UNTESTED: Another request finds either the token held and no operation started with it, or the token used
        // up and the operation it started held, and nothing in between unless the start panics once its registry
        // took the operation.
        // Were the token used up before the operation is held, of two equal requests that arrive together, the second
        // could be answered `BypassTokenRejected` while the first starts the operation, where the contract has it get
        // that operation.
        // Were the operation held before the token is used up, the same request from another executable of the user
        // could start a second operation with the token.
        // Everything from the lookup of the operation to the use of the token happens while the tokens are locked,
        // and a test that sends requests together passes most of the time without that; when changing this function,
        // keep the lock from the lookup until the token is used up.
        let mut tokens = registries.bypass_tokens.lock();

        match registries.bypasses.existing(&caller.owner, &token_name, request) {
            Some(Existing::Replayed(started)) => return bypass_response(started),
            // The token started the operation of another request of this owner, so it is used up, and the request is
            // refused without asking what the token authorizes.
            // For a request of another owner, and once the broker no longer holds that operation, the tokens answer:
            // a used-up token authorizes nothing, and is not held again while the broker remembers it
            // (`BypassTokens::hold`).
            // A token with the same characters that the Agent gives after that is a new token, which its digest does
            // not tell from this one: while the broker holds this operation, a request of this owner with the new
            // token is answered here and above, as one with the token that started the operation.
            Some(Existing::Conflict) => return token_rejected(),
            None => {}
        }

        if !tokens.authorizes(&token, caller.owner.user_sid(), request) {
            return token_rejected();
        }

        // Nothing starts, so the token is not used up.
        if self.is_protected_uninstall(request.into()) {
            return protected_package();
        }

        let package_request = match read(request) {
            Ok(Reading::Readable(package_request)) => package_request,
            Ok(Reading::Unreadable) => {
                return error_response(
                    v2::ErrorCode::BypassRequestUnreadable,
                    "the bypass request is unreadable",
                );
            }
            // The broker read the request as well-formed, so the evaluator that refuses it reads the contract another
            // way than the broker does.
            // `BadRequest` wins over every outcome decided above, so it is no answer here.
            // Nothing starts, so the token is not used up.
            Err(error) => return internal_error(&error),
        };

        // The lifetime of the token may have ended since the tokens were locked: reading the product code of the
        // installed Agent and reading the request take time.
        // A token authorizes no request from 60 seconds after the Agent gave it, so the time is read again here,
        // as late as this function can read it.
        //
        // UNTESTED: Once a token passed this check, its operation is held without a wait: the start plans the
        // operation, which reads the product code of the installed Agent once more, locks its registry, and creates
        // the event pipe, and does nothing else before its registry holds the operation.
        // A token whose 60 seconds end during those steps starts an operation all the same, where the contract has an
        // unused token start none, so every step added there lets a token start an operation later.
        // No test makes those steps take time; when changing the start or this function, keep what waits for another
        // process, or reads what another process can hold, before this check, and nothing between the check and the
        // start.
        tokens.discard_expired();
        if !tokens.holds(&token) {
            return token_rejected();
        }

        let start = registries
            .bypasses
            .start(&caller, &token_name, request.clone(), &package_request, ());
        // The broker holds the operation of the token now, so the token is used up.
        // A start that panics never gets here, so its token still authorizes the request.
        // It holds no operation when it panics before its registry takes the operation.
        // When it panics after that, the registry holds an operation whose token is not used up.
        tokens.use_up(&token);

        match start {
            Start::Started(started) | Start::Existing(Existing::Replayed(started)) => bypass_response(started),
            // Not reached while every operation of this registry starts with the tokens locked, as above.
            Start::Existing(Existing::Conflict) => token_rejected(),
        }
    }
}

/// Returns the digest of the bypass token of `request`, when `request` is a bypass request with exactly one header
/// that carries a token and the broker of `state` holds that token ([§bypass]).
///
/// The broker serves such a request beyond its connection limits, unless it already serves one with the same token.
/// Nothing of the body is read, and the token authorizes nothing here: what the request gets is for its endpoint to
/// say.
///
/// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
pub(crate) fn held_bypass_token<B>(state: &BrokerState, request: &axum::http::Request<B>) -> Option<TokenDigest> {
    let route = wire::route(request.method().as_str(), request.uri().path()).ok()?;
    if route.endpoint != v2::Endpoint::ExecuteBypass {
        return None;
    }
    let token = token_of(request.headers())?;

    state
        .operations
        .of(state)
        .bypass_tokens
        .lock()
        .holds(&token)
        .then_some(token)
}

/// Returns the digest of the bypass token of a request, when the request has exactly one header that carries one
/// ([§bypass]).
///
/// The token is the field value of the header, which has no space or tab at either end ([RFC 9110 §5.5]).
///
/// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
/// [RFC 9110 §5.5]: https://www.rfc-editor.org/rfc/rfc9110#section-5.5
fn token_of(headers: &HeaderMap) -> Option<TokenDigest> {
    let mut values = headers.get_all(v2::BYPASS_TOKEN_HEADER).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }

    let mut value = value.as_bytes();
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }

    Some(TokenDigest::of(value))
}

/// The response to a request the broker holds `started` for, with the status the operation has now.
fn bypass_response(started: StartedOperation<()>) -> Response {
    let response = (|| {
        Ok::<_, v2::ValueError>(v2::BypassResponse {
            operation_id: v2::Identifier::parse(&started.operation_id)?,
            status: started.status,
            event_pipe: started.event_pipe.as_deref().map(v2::EventPipe::parse).transpose()?,
        })
    })();

    match response {
        Ok(response) => json(StatusCode::OK, &response),
        Err(error) => internal_error(&error),
    }
}

/// The response to a request that no bypass token authorizes.
///
/// It is the same whatever the reason, so it tells nothing about any token.
fn token_rejected() -> Response {
    error_response(
        v2::ErrorCode::BypassTokenRejected,
        "no bypass token authorizes the request",
    )
}
