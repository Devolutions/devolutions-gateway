//! Package broker for the Devolutions Agent.
//!
//! Provides policy evaluation and command execution for package operations,
//! communicating over a Windows named pipe using HTTP/1.1.
//!
//! The broker is only functional on Windows; on other platforms this crate is empty.

#[cfg(windows)]
mod audit;
#[cfg(windows)]
mod auth;
#[cfg(windows)]
pub mod bypass_token;
#[cfg(windows)]
pub mod command_builder;
#[cfg(windows)]
pub mod evaluator;
#[cfg(windows)]
pub mod event_channel;
#[cfg(windows)]
pub mod executor;
#[cfg(windows)]
mod impersonation;
#[cfg(windows)]
pub mod machine_install;
#[cfg(windows)]
pub mod operation_tracker;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod policy_loader;
#[cfg(windows)]
mod policy_security;
#[cfg(windows)]
pub use policy_security::{
    MachineDirectory, MachineRegistryTrust, ResolvedDirectory, is_unaliased_directory, open_machine_directory,
    open_user_entry, path_within, resolve_directory,
};
#[cfg(windows)]
pub mod policy_store;
#[cfg(windows)]
pub mod policy_watcher;
#[cfg(windows)]
pub mod registration;
#[cfg(windows)]
pub mod server;
#[cfg(windows)]
pub mod task;

#[cfg(all(test, windows))]
mod scenario_tests;
