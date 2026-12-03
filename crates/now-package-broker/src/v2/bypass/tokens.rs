//! The bypass tokens the broker holds ([§bypass]).
//!
//! [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass

use std::collections::HashMap;
use std::time::{Duration, Instant};

use now_policy_api::v2;
use parking_lot::{Mutex, MutexGuard};
use sha2::{Digest as _, Sha256};
use win_api_wrappers::identity::sid::Sid;

/// How long after the Agent gave it the broker discards a token that no request used up, and forgets one that a
/// request used up ([§bypass]).
///
/// The contract lets the broker discard an unused token earlier, and the broker holds it for the whole of this time.
///
/// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
const TOKEN_LIFETIME: Duration = Duration::from_secs(60);

/// The most tokens the broker holds at once, so that the tokens it is given never grow its memory without bound.
///
/// A used-up token the broker still remembers counts as one it holds.
const MAX_HELD_TOKENS: usize = 256;

/// The SHA-256 digest of a bypass token.
///
/// The broker keeps and compares digests, never tokens: two digests are equal exactly when their tokens have the
/// same characters, and a digest that leaves the broker, such as in a memory dump, authorizes nothing.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TokenDigest([u8; 32]);

impl TokenDigest {
    /// Returns the digest of the token whose characters are `token`.
    ///
    /// `token` may be any bytes, such as the field value of a request header: bytes that are no token have the
    /// digest of no token the broker holds.
    pub(crate) fn of(token: &[u8]) -> Self {
        Self(Sha256::digest(token).into())
    }

    /// Returns the digest as text, which names the token where a name is needed and gives nothing of the token away.
    pub(crate) fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

/// Why the broker does not hold a token it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HoldError {
    /// The text is not a bypass token.
    NotAToken,
    /// The broker already holds this token, or remembers that a request used it up.
    AlreadyHeld,
    /// The broker holds [`MAX_HELD_TOKENS`] tokens.
    TooManyTokens,
}

impl core::fmt::Display for HoldError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::NotAToken => "the text is not a bypass token",
            Self::AlreadyHeld => "the broker was already given this bypass token",
            Self::TooManyTokens => "the broker holds as many bypass tokens as it allows",
        })
    }
}

impl core::error::Error for HoldError {}

/// A token the broker was given, until the lifetime it was held with ends.
struct Given {
    /// What the token binds while the broker holds it, or `None` once a request used the token up.
    bound: Option<Bound>,
    /// When the lifetime ends, and the broker remembers nothing of the token.
    expires_at: Instant,
}

/// What a token binds.
struct Bound {
    /// The bypass request, `RequestId` included.
    request: v2::BypassRequest,
    /// The SID of the Windows user.
    user_sid: Sid,
}

/// The bypass tokens the broker holds, which a restart of the broker discards.
#[derive(Default)]
pub(crate) struct BypassTokens {
    given: Mutex<HashMap<TokenDigest, Given>>,
}

impl BypassTokens {
    /// Holds `token`, which then authorizes the bypass request `request` of the user `user_sid` once, within
    /// [`TOKEN_LIFETIME`].
    ///
    /// This is how Devolutions Agent gives the broker a token.
    ///
    /// The broker remembers a token that a request used up until the lifetime it was held with ends, and refuses to
    /// hold it until then, so a used-up token authorizes nothing when it is given again.
    /// Once that lifetime has ended the broker remembers nothing of the token, and a token with the same characters
    /// is a new token, which it holds ([§bypass]).
    ///
    /// A token the broker still holds is not held again either, and keeps what it binds.
    ///
    /// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Devolutions Agent does not give the broker a token of the 2.0 encoding yet"
        )
    )]
    pub(crate) fn hold(&self, token: &str, request: v2::BypassRequest, user_sid: Sid) -> Result<(), HoldError> {
        self.hold_at(Instant::now(), token, request, user_sid)
    }

    /// Holds `token` like [`BypassTokens::hold`], as a token the Agent gave at `now`.
    pub(crate) fn hold_at(
        &self,
        now: Instant,
        token: &str,
        request: v2::BypassRequest,
        user_sid: Sid,
    ) -> Result<(), HoldError> {
        let token = v2::BypassToken::parse(token).map_err(|_| HoldError::NotAToken)?;
        let digest = TokenDigest::of(token.expose().as_bytes());

        // `now` may be earlier than the time the tokens are locked at, so the lifetime of the token ends no later.
        // A token whose lifetime ended in between still counts here, and is forgotten when the tokens are next locked.
        let mut given = self.lock_at(now).given;
        if given.contains_key(&digest) {
            return Err(HoldError::AlreadyHeld);
        }
        if !(given.len() < MAX_HELD_TOKENS) {
            return Err(HoldError::TooManyTokens);
        }
        given.insert(
            digest,
            Given {
                bound: Some(Bound { request, user_sid }),
                expires_at: now + TOKEN_LIFETIME,
            },
        );

        Ok(())
    }

    /// Locks the tokens the broker holds now.
    ///
    /// No other request finds a token held or used up while the returned value lives.
    /// A request keeps it from the moment it looks for the operation of its token until it has started one and used
    /// the token up, so that requests with one token that arrive together start one operation, and each of them
    /// finds either the token held or the operation it started ([§bypass]).
    ///
    /// A token whose lifetime has ended is forgotten here, used up or not.
    ///
    /// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
    pub(crate) fn lock(&self) -> HeldTokens<'_> {
        // UNTESTED: The time is read by `lock_with`, once the tokens are locked, and never before this call waits for
        // them.
        // A time read before the wait lets a token authorize a request that waited for the tokens past the end of its
        // 60 seconds.
        // The test of `lock_with` gives it a clock of its own; when changing this function, check that it passes a
        // function that reads the time, and not a time.
        self.lock_with(Instant::now)
    }

    fn lock_at(&self, now: Instant) -> HeldTokens<'_> {
        self.lock_with(|| now)
    }

    /// Locks the tokens like [`BypassTokens::lock`], and reads the time from `clock` once they are locked.
    fn lock_with(&self, clock: impl FnOnce() -> Instant) -> HeldTokens<'_> {
        let mut held = HeldTokens {
            given: self.given.lock(),
        };
        // The time is read once the tokens are locked, however long that took: a request that waited for them past
        // the end of the lifetime of its token finds no token.
        held.discard_expired_at(clock());

        held
    }
}

/// The tokens the broker holds and the used-up ones it remembers, locked ([`BypassTokens::lock`]).
pub(crate) struct HeldTokens<'a> {
    given: MutexGuard<'a, HashMap<TokenDigest, Given>>,
}

impl HeldTokens<'_> {
    /// Tells whether the broker holds the token `token`, which it does until the token is used up or discarded
    /// ([§bypass]).
    ///
    /// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
    pub(crate) fn holds(&self, token: &TokenDigest) -> bool {
        self.given.get(token).is_some_and(|given| given.bound.is_some())
    }

    /// Tells whether the token `token` authorizes the bypass request `request` from an owner whose user is
    /// `owner_sid` ([§bypass]).
    ///
    /// The broker holds the token after this, whatever the answer.
    ///
    /// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
    pub(crate) fn authorizes(&self, token: &TokenDigest, owner_sid: &Sid, request: &v2::BypassRequest) -> bool {
        self.given
            .get(token)
            .and_then(|given| given.bound.as_ref())
            .is_some_and(|bound| bound.user_sid == *owner_sid && bound.request == *request)
    }

    /// Forgets the tokens whose lifetime has ended since the tokens were locked, used up or not.
    ///
    /// A request that kept the tokens locked while it did something that takes time calls this before it lets a token
    /// start an operation ([§bypass]).
    ///
    /// [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass
    pub(crate) fn discard_expired(&mut self) {
        self.discard_expired_at(Instant::now());
    }

    fn discard_expired_at(&mut self, now: Instant) {
        self.given.retain(|_, token| now < token.expires_at);
    }

    /// Uses up the token `token`, which never authorizes a request again.
    ///
    /// The broker remembers the token until the lifetime it was held with ends ([`BypassTokens::hold`]).
    pub(crate) fn use_up(&mut self, token: &TokenDigest) {
        if let Some(given) = self.given.get_mut(token) {
            given.bound = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef";

    fn request(body: &serde_json::Value) -> v2::BypassRequest {
        crate::v2::wire::read_bypass_request(body.to_string().as_bytes()).expect("a bypass request")
    }

    fn install() -> serde_json::Value {
        serde_json::json!({
            "RequestId": "request-1",
            "Operation": "Install",
            "Manager": "Winget",
            "Source": { "Name": "winget" },
            "Package": { "Id": "Git.Git" },
            "Elevation": "NonElevated",
        })
    }

    fn with(mut body: serde_json::Value, member: &str, value: serde_json::Value) -> serde_json::Value {
        body[member] = value;
        body
    }

    fn user() -> Sid {
        Sid::from_well_known(windows::Win32::Security::WinLocalSystemSid, None).expect("a SID")
    }

    fn other_user() -> Sid {
        Sid::from_well_known(windows::Win32::Security::WinLocalServiceSid, None).expect("a SID")
    }

    fn digest(token: &str) -> TokenDigest {
        TokenDigest::of(token.as_bytes())
    }

    /// Tokens that hold [`TOKEN`] for [`install`] and [`user`].
    fn holding() -> BypassTokens {
        let tokens = BypassTokens::default();
        tokens.hold(TOKEN, request(&install()), user()).expect("hold the token");
        tokens
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
    #[test]
    fn a_token_is_1_to_2048_characters_of_its_set_that_start_with_a_letter_or_digit() {
        let longest = "a".repeat(2048);
        let accepted = ["a", "Z", "0", "aZ09._~:-", longest.as_str()];
        let too_long = "a".repeat(2049);
        let refused = [
            "",
            too_long.as_str(),
            ".a",
            "_a",
            "~a",
            ":a",
            "-a",
            "a b",
            "a,b",
            "a/b",
            "a+b",
            "a=b",
            "a\u{e9}",
            " a",
            "a\t",
        ];

        for token in accepted {
            let held = BypassTokens::default().hold(token, request(&install()), user());
            assert_eq!(held, Ok(()), "{} characters", token.len());
        }
        for token in refused {
            let held = BypassTokens::default().hold(token, request(&install()), user());
            assert_eq!(held, Err(HoldError::NotAToken), "{token:?}");
        }
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
    #[test]
    fn a_held_token_authorizes_the_request_it_binds_from_the_user_it_binds() {
        let tokens = holding();
        // Two objects are equal whatever the order of their keys.
        let reordered: serde_json::Value = serde_json::from_str(
            r#"{ "Elevation": "NonElevated", "Package": { "Id": "Git.Git" }, "Source": { "Name": "winget" },
                 "Manager": "Winget", "Operation": "Install", "RequestId": "request-1" }"#,
        )
        .expect("JSON");

        assert!(tokens.lock().authorizes(&digest(TOKEN), &user(), &request(&install())));
        assert!(tokens.lock().authorizes(&digest(TOKEN), &user(), &request(&reordered)));
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
    #[test]
    fn a_token_authorizes_no_request_that_differs_from_what_it_binds() {
        let tokens = holding();
        let held = tokens.lock();
        let bound = request(&install());

        // Another token, and the token with other characters.
        assert!(!held.authorizes(&digest("0123456789abcdee"), &user(), &bound));
        assert!(!held.authorizes(&digest("0123456789ABCDEF"), &user(), &bound));
        assert!(!held.authorizes(&digest("0123456789abcdef "), &user(), &bound));
        // Another user.
        assert!(!held.authorizes(&digest(TOKEN), &other_user(), &bound));
        // Another `RequestId`.
        let other_id = request(&with(install(), "RequestId", serde_json::json!("request-2")));
        assert!(!held.authorizes(&digest(TOKEN), &user(), &other_id));
        // Another body: a member with another value, a member more, and a member less.
        let other_package = request(&with(install(), "Package", serde_json::json!({ "Id": "Git.Git2" })));
        assert!(!held.authorizes(&digest(TOKEN), &user(), &other_package));
        let with_opt_ins = request(&with(install(), "OptIns", serde_json::json!({})));
        assert!(!held.authorizes(&digest(TOKEN), &user(), &with_opt_ins));
        let mut without_source = install();
        without_source.as_object_mut().expect("an object").remove("Source");
        assert!(!held.authorizes(&digest(TOKEN), &user(), &request(&without_source)));
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
    #[test]
    fn a_token_is_held_until_it_is_used_up_and_never_authorizes_again() {
        let tokens = holding();
        let bound = request(&install());

        // Asking whether the token authorizes a request does not use it up.
        assert!(tokens.lock().authorizes(&digest(TOKEN), &user(), &bound));
        assert!(!tokens.lock().authorizes(&digest(TOKEN), &other_user(), &bound));
        assert!(tokens.lock().authorizes(&digest(TOKEN), &user(), &bound));

        tokens.lock().use_up(&digest(TOKEN));

        assert!(!tokens.lock().authorizes(&digest(TOKEN), &user(), &bound));
    }

    // oracle: contract Devolutions/now-libraries@5ca59890e65f:policies/CONTRACT.wire.md §bypass
    #[test]
    fn the_broker_holds_a_token_from_when_it_is_given_until_it_is_used_up_or_discarded() {
        let tokens = BypassTokens::default();
        let given = Instant::now();

        assert!(!tokens.lock_at(given).holds(&digest(TOKEN)));

        tokens
            .hold_at(given, TOKEN, request(&install()), user())
            .expect("hold the token");
        tokens
            .hold_at(given, "another-token", request(&install()), user())
            .expect("hold the other token");
        assert!(tokens.lock_at(given).holds(&digest(TOKEN)));
        assert!(!tokens.lock_at(given).holds(&digest("a-token-never-given")));

        tokens.lock_at(given).use_up(&digest(TOKEN));
        assert!(!tokens.lock_at(given).holds(&digest(TOKEN)));
        assert!(tokens.lock_at(given).holds(&digest("another-token")));

        let sixty_seconds_after = given + Duration::from_secs(60);
        assert!(!tokens.lock_at(sixty_seconds_after).holds(&digest("another-token")));
    }

    #[test]
    fn a_token_is_discarded_when_its_lifetime_ends() {
        let tokens = BypassTokens::default();
        let given = Instant::now();
        tokens
            .hold_at(given, TOKEN, request(&install()), user())
            .expect("hold the token");
        let bound = request(&install());

        // oracle: mutant discarding a token before its lifetime ends
        let just_before = given + TOKEN_LIFETIME - Duration::from_millis(1);
        assert!(tokens.lock_at(just_before).authorizes(&digest(TOKEN), &user(), &bound));
        // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass
        let sixty_seconds_after = given + Duration::from_secs(60);
        assert!(
            !tokens
                .lock_at(sixty_seconds_after)
                .authorizes(&digest(TOKEN), &user(), &bound)
        );
    }

    // oracle: mutant reading the time before it waits for the tokens, which lets a token authorize a request that waited for them past the end of its lifetime
    #[test]
    fn the_time_that_ends_the_lifetime_of_a_token_is_read_once_the_tokens_are_locked() {
        let tokens = holding();
        let locked_when_read = std::cell::Cell::new(false);

        let held = tokens.lock_with(|| {
            locked_when_read.set(tokens.given.is_locked());
            Instant::now()
        });
        drop(held);

        assert!(
            locked_when_read.get(),
            "the time was read before the tokens were locked"
        );
    }

    // oracle: mutant holding a token twice, or more tokens than the bound, or counting discarded tokens in the bound
    #[test]
    fn the_broker_holds_each_token_once_and_a_bounded_number_of_them() {
        let tokens = BypassTokens::default();
        let given = Instant::now();
        for index in 0..MAX_HELD_TOKENS {
            tokens
                .hold_at(given, &format!("token-{index}"), request(&install()), user())
                .expect("hold the token");
        }

        let again = tokens.hold_at(given, "token-0", request(&install()), other_user());
        let one_more = tokens.hold_at(given, "one-more", request(&install()), user());
        // The first binding of a token stands.
        let rebound = tokens
            .lock_at(given)
            .authorizes(&digest("token-0"), &other_user(), &request(&install()));
        let still_bound = tokens
            .lock_at(given)
            .authorizes(&digest("token-0"), &user(), &request(&install()));
        let after_they_expired = tokens.hold_at(given + TOKEN_LIFETIME, "one-more", request(&install()), user());

        assert_eq!(again, Err(HoldError::AlreadyHeld));
        assert_eq!(one_more, Err(HoldError::TooManyTokens));
        assert!(!rebound);
        assert!(still_bound);
        assert_eq!(after_they_expired, Ok(()));
    }

    // oracle: contract Devolutions/now-libraries@77307f5106d9:policies/CONTRACT.wire.md §bypass
    #[test]
    fn a_used_up_token_given_again_is_not_held_and_authorizes_no_request() {
        let tokens = holding();
        let bound = request(&install());
        let other = request(&with(install(), "RequestId", serde_json::json!("request-2")));
        tokens.lock().use_up(&digest(TOKEN));

        let again = tokens.hold(TOKEN, bound.clone(), user());
        let rebound = tokens.hold(TOKEN, other.clone(), other_user());

        assert_eq!(again, Err(HoldError::AlreadyHeld));
        assert_eq!(rebound, Err(HoldError::AlreadyHeld));
        assert!(!tokens.lock().authorizes(&digest(TOKEN), &user(), &bound));
        assert!(!tokens.lock().authorizes(&digest(TOKEN), &other_user(), &other));
    }

    // oracle: contract Devolutions/now-libraries@3014fcbb899d:policies/CONTRACT.wire.md §bypass
    #[test]
    fn a_used_up_token_is_remembered_until_60_seconds_after_it_was_given_and_is_a_new_token_after_that() {
        let tokens = BypassTokens::default();
        let given = Instant::now();
        tokens
            .hold_at(given, TOKEN, request(&install()), user())
            .expect("hold the token");
        // The 60 seconds run from when the token was given, not from when it was used up.
        tokens.lock_at(given + Duration::from_secs(45)).use_up(&digest(TOKEN));
        let other = request(&with(install(), "RequestId", serde_json::json!("request-2")));

        let while_remembered = given + Duration::from_secs(60) - Duration::from_millis(1);
        let again = tokens.hold_at(while_remembered, TOKEN, other.clone(), other_user());
        let authorizes_while_remembered =
            tokens
                .lock_at(while_remembered)
                .authorizes(&digest(TOKEN), &other_user(), &other);
        let after_that = given + Duration::from_secs(61);
        let as_a_new_token = tokens.hold_at(after_that, TOKEN, other.clone(), other_user());

        assert!(again.is_err(), "the broker held a used-up token it remembers");
        assert!(!authorizes_while_remembered);
        assert_eq!(as_a_new_token, Ok(()));
        // The new token authorizes the request it binds, and not the one the used-up token bound.
        assert!(
            tokens
                .lock_at(after_that)
                .authorizes(&digest(TOKEN), &other_user(), &other)
        );
        assert!(
            !tokens
                .lock_at(after_that)
                .authorizes(&digest(TOKEN), &user(), &request(&install()))
        );
    }

    // oracle: mutant leaving a used-up token the broker remembers out of the bound on held tokens, or remembering it at the instant the lifetime it was held with ends
    #[test]
    fn a_used_up_token_is_counted_until_the_lifetime_it_was_held_with_ends() {
        let tokens = BypassTokens::default();
        let given = Instant::now();
        for index in 0..MAX_HELD_TOKENS {
            tokens
                .hold_at(given, &format!("token-{index}"), request(&install()), user())
                .expect("hold the token");
        }
        tokens.lock_at(given + TOKEN_LIFETIME / 2).use_up(&digest("token-0"));

        let just_before = given + TOKEN_LIFETIME - Duration::from_millis(1);
        let one_more = tokens.hold_at(just_before, "one-more", request(&install()), user());
        let after_its_lifetime = tokens.hold_at(given + TOKEN_LIFETIME, "token-0", request(&install()), user());

        assert_eq!(one_more, Err(HoldError::TooManyTokens));
        assert_eq!(after_its_lifetime, Ok(()));
    }
}
