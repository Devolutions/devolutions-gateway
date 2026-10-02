#![allow(clippy::unwrap_used, reason = "test code can panic on errors")]
#![allow(clippy::print_stdout, reason = "test code uses print for diagnostics")]
#![allow(clippy::print_stderr, reason = "test code uses print for diagnostics")]

mod agent_tunnel;
mod cli;
#[cfg(feature = "lab-signals")]
mod lab_signal_compression;
#[cfg(feature = "lab-signals")]
mod lab_signal_dynamic;
#[cfg(feature = "lab-signals")]
mod lab_signal_qoe;
#[cfg(feature = "lab-signals")]
mod lab_signal_rail;
#[cfg(feature = "lab-signals")]
mod lab_signals;
mod mcp_proxy;
mod network_scanner;
#[cfg(windows)]
mod service_accounts;
mod sysevent;
mod timing;
