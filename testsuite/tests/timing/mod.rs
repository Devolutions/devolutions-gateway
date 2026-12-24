mod jmux_flow_control;
// Only Linux delays acknowledgements over loopback. Windows sends them at once, so that these tests pass there whatever
// the Gateway does.
// UNTESTED: that the Gateway does not hold small messages back on Windows and macOS.
#[cfg(target_os = "linux")]
mod small_messages;
