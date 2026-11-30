//! The 2.0 request encoding and the 2.x policy format.
//!
//! Everything the `/v2/` endpoints need lives here, apart from the policy store, the executor and the command builders,
//! which the 1.x routes share until they are removed.

pub(crate) mod bypass;
pub mod execution;
pub mod policy;
pub(crate) mod routes;
pub mod wire;

pub use self::routes::HeldOperations;
