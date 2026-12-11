//! Privileged helper for decruft: the protocol and the unelevated client side.
//!
//! The helper binary is started with `--pipe <token> --user-sid <sid> --client-pid <pid>`
//! followed by exactly one operation (see [`protocol::Operation`]), so the UAC prompt shows what
//! it will do. It creates `\\.\pipe\decruft-helper-<token>`, readable only by `<sid>`, waits up
//! to 30 seconds for process `<pid>` to connect, then carries out the operation, writes one
//! response and exits. It always answers `ping`; it carries out the other operations only when
//! its token is elevated and belongs to `<sid>`, and, in release builds, only when it runs from
//! a location only administrators can change.
#![cfg(windows)]

pub mod client;
pub mod install;
pub mod protocol;
pub mod security;
