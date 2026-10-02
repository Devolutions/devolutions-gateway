//! QUIC-based agent tunnel (Quinn).
//!
//! Provides a reliable, multiplexed tunnel between the gateway and remote agents
//! using QUIC with mutual TLS authentication.

#[macro_use]
extern crate tracing;

pub mod authorization;
pub mod cert;
pub mod listener;
pub mod management;
pub mod registry;
pub mod routing;
pub mod stream;

pub use listener::{AgentTunnelHandle, AgentTunnelListener};
pub use registry::AgentRegistry;
pub use stream::TunnelStream;
