//! Bypass tokens, and how the broker reads the requests they authorize ([§bypass]).
//!
//! The tokens of the 1.x remote operations are held elsewhere and authorize no request read here.
//!
//! [§bypass]: https://github.com/Devolutions/now-libraries/blob/master/policies/CONTRACT.wire.md#bypass

mod reading;
mod tokens;

pub(crate) use self::reading::{Reading, read};
pub(crate) use self::tokens::{BypassTokens, TokenDigest};
