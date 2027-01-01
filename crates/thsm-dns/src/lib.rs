//! DNS for thsm, without I/O: DNS messages, the SRP server, the mDNS responder and querier,
//! the DNS-SD discovery proxy and the SRP advertising proxy, all as state machines fed with
//! bytes and the time in milliseconds since an arbitrary monotonic start. Nothing here opens a
//! socket, reads a clock, spawns or panics; every table and queue has a limit, written next to
//! it (architecture.md Limits).
//!
//! | Module | What |
//! |---|---|
//! | [`name`] | domain names: wire form, case-insensitive comparison, text form with escapes |
//! | [`message`] | DNS messages: header, questions, records, compression, bounded decoding |
//! | [`srp`] | the SRP server of one Thread network (RFC 9665) |
//! | [`mdns`] | the mDNS responder and querier of the infrastructure link (RFC 6762, 6763) |
//! | [`discovery_proxy`] | the DNS server Thread devices query, proxying to mDNS (RFC 8766) |
//! | [`advertising_proxy`] | SRP registrations published through mDNS |
//!
//! # Wiring
//!
//! One process may run several Thread networks (up to 8). Each network has its own
//! [`srp::Server`] (with [`srp::Config::defer_commit`] while its advertising proxy runs), its own
//! [`discovery_proxy::DiscoveryProxy`] and its own [`advertising_proxy::AdvertisingProxy`] with
//! an [`mdns::Owner`] of its own. All of them share one [`mdns::Mdns`] for the infrastructure
//! link. The border agent's `_meshcop._udp` service of each network and the border router's own
//! host name are ordinary [`mdns::Mdns::register_service`] / [`mdns::Mdns::register_host`]
//! registrations under further owners.
//!
//! After every input (a datagram on the SRP or DNS port of a network, an mDNS datagram, a
//! timer) the daemon drains the outputs until all are quiet:
//!
//! - every [`srp::Event`] of a network to that network's
//!   [`advertising_proxy::AdvertisingProxy::handle_srp_event`] (and to the faces);
//! - every [`mdns::Event`] to every network's
//!   [`advertising_proxy::AdvertisingProxy::handle_mdns_event`] and
//!   [`discovery_proxy::DiscoveryProxy::handle_mdns_event`];
//! - [`srp::Server::poll_response`] and [`discovery_proxy::DiscoveryProxy::poll_response`] to
//!   the Thread devices, [`mdns::Mdns::poll_transmit`] to the mDNS sockets;
//!
//! then sleeps until the earliest `next_timeout()` of all of them, where it calls their
//! `handle_timeout`.

pub mod advertising_proxy;
pub mod discovery_proxy;
pub mod mdns;
pub mod message;
pub mod name;
pub mod srp;

pub use message::{Message, RData, Rcode, Record};
pub use name::Name;
