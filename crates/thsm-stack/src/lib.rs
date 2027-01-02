//! The Thread node: everything between the radio co-processor and IPv6, as a deterministic
//! state machine without I/O. One [`Node`] is one Thread network on one radio.
//!
//! The owner feeds it bytes from the RCP, IPv6 packets from the host, UDP datagrams for the
//! services it hosts, requests from APIs, and the time; it drains [`Output`]s and asks
//! [`Node::next_timeout`] when to call again.

/// Logs through `tracing` with the node's [`Config::log_prefix`] in front, so the lines of
/// several networks in one process tell apart (with any subscriber, HomeSM's included).
macro_rules! nlog {
    ($node:expr, $level:ident, $($arg:tt)+) => {
        tracing::$level!("{}{}", $node.cfg.log_prefix, format_args!($($arg)+))
    };
}

pub mod addr;
pub mod br;
pub mod coap;
pub mod diag;
pub mod mac;
pub mod mesh;
pub mod meshcop;
pub mod mle;
pub mod netdata;
pub mod node;
pub mod radio;
pub mod random;
pub mod security;
pub mod settings;
pub mod timer;

pub use node::{Config, Event, Node, Output, Role};
pub use random::{Random, TestRandom};
pub use settings::Settings;

#[cfg(test)]
mod tests;
