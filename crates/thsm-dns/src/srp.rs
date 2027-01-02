//! The SRP server (RFC 9665), as OpenThread's `srp_server` implements it.
//!
//! An SRP update registers one host: its name, its KEY (ECDSA P-256), its AAAA addresses and
//! its service instances (PTR for the service type and `_sub` subtypes, SRV, TXT). The update is
//! signed with SIG(0) by that key; the key owns the host and service instance names, so no
//! other key can take them while they are registered or retained. A lease of zero removes the
//! host and its services but keeps the names reserved for the key lease; a key lease of zero
//! releases them as well. The Update Lease option (RFC 9664) carries the requested lease and key
//! lease, granted within [`Config`]'s ranges and echoed in the response.
//!
//! [`Server::handle_update`] answers at once, unless [`Config::defer_commit`] is set: then a
//! valid update waits ([`Event::UpdatePending`]) until [`Server::complete_update`] says whether
//! it was advertised (the advertising proxy's job), or until it times out, and the response comes
//! out of [`Server::poll_response`].
//!
//! Response codes (as OpenThread): malformed message FORMERR; zone not ours, bad signature,
//! wrong key, inconsistent TTLs or other rule violations REFUSED; a name owned by another key
//! YXDOMAIN; a table full SERVFAIL. Messages that are not update requests are dropped.

use std::collections::VecDeque;
use std::net::{Ipv6Addr, SocketAddrV6};

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::message::{
    self, Header, Message, RData, Rcode, Record, UpdateLease, Writer, class, opcode, read_name, rtype,
};
use crate::name::Name;

/// Registered hosts, retained names included (architecture.md Limits).
pub const MAX_HOSTS: usize = 256;
/// Registered service instances over all hosts, retained names included.
pub const MAX_SERVICES: usize = 512;
/// Bytes of registered data (names, keys, addresses, TXT) over all hosts.
pub const MAX_RECORD_BYTES: usize = 64 * 1024;
/// Updates waiting for [`Server::complete_update`]; more are answered SERVFAIL.
pub const MAX_PENDING: usize = 16;
/// Events kept for [`Server::poll_event`]; when full the oldest is dropped (and counted). One
/// call produces at most one event per host and service, so a caller draining after each call
/// never loses any.
pub const MAX_EVENTS: usize = 1024;
/// Deferred responses kept for [`Server::poll_response`]; when full the oldest is dropped (the
/// client retransmits).
pub const MAX_RESPONSES: usize = 32;
/// OpenThread's default wait for the advertising proxy (`SRP_SERVER_SERVICE_UPDATE_TIMEOUT`).
pub const DEFAULT_COMMIT_TIMEOUT_MS: u64 = 1250;
/// UDP payload size advertised in the response's OPT record (1280 - IPv6 - UDP headers).
const UDP_PAYLOAD_SIZE: u16 = 1232;
/// DNSSEC algorithm number of ECDSA P-256 with SHA-256.
const ALGORITHM_ECDSA_P256_SHA256: u8 = 13;
/// Fixed part of SIG RDATA before the signer's name.
const SIG_FIXED_LEN: usize = 18;

/// A range of seconds a requested lease or TTL is clamped to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    /// Smallest value granted (for a non-zero request).
    pub min: u32,
    /// Largest value granted.
    pub max: u32,
}

impl Range {
    /// Clamps a non-zero request into the range; zero stays zero.
    pub fn grant(&self, requested: u32) -> u32 {
        if requested == 0 {
            0
        } else {
            requested.clamp(self.min, self.max.max(self.min))
        }
    }
}

/// Server settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// The zone served: `default.service.arpa.` by default.
    pub domain: Name,
    /// Granted LEASE (OpenThread: 30 s to 27 h).
    pub lease: Range,
    /// Granted KEY-LEASE (OpenThread: 30 s to 189 h).
    pub key_lease: Range,
    /// Granted record TTL, also capped by the granted lease (OpenThread: 30 s to 27 h).
    pub ttl: Range,
    /// Hold valid updates for [`Server::complete_update`] (set while an advertising proxy runs).
    pub defer_commit: bool,
    /// How long an update may wait for [`Server::complete_update`] before it is refused.
    pub commit_timeout_ms: u64,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            domain: Name::from_labels(["default", "service", "arpa"]).unwrap_or_else(|_| Name::root()),
            lease: Range {
                min: 30,
                max: 27 * 3600,
            },
            key_lease: Range {
                min: 30,
                max: 189 * 3600,
            },
            ttl: Range {
                min: 30,
                max: 27 * 3600,
            },
            defer_commit: false,
            commit_timeout_ms: DEFAULT_COMMIT_TIMEOUT_MS,
        }
    }
}

/// What describes a service instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceData {
    /// Full instance name: `<instance>.<service type>`, e.g.
    /// `ABCD-1234._matter._tcp.default.service.arpa.`.
    pub instance: Name,
    /// Full service type name, e.g. `_matter._tcp.default.service.arpa.`.
    pub service_type: Name,
    /// Full subtype names, e.g. `_L3840._sub._matter._tcp.default.service.arpa.`.
    pub subtypes: Vec<Name>,
    /// SRV priority.
    pub priority: u16,
    /// SRV weight.
    pub weight: u16,
    /// SRV port.
    pub port: u16,
    /// TXT data in wire form (length-prefixed strings).
    pub txt: Vec<u8>,
}

impl ServiceData {
    /// The instance label (`ABCD-1234`).
    pub fn instance_label(&self) -> &[u8] {
        self.instance.first_label().unwrap_or_default()
    }

    /// The subtype labels (`_L3840`).
    pub fn subtype_labels(&self) -> impl Iterator<Item = &[u8]> {
        self.subtypes.iter().filter_map(|s| s.first_label())
    }

    fn size(&self) -> usize {
        self.instance.wire_len()
            + self.service_type.wire_len()
            + self.subtypes.iter().map(Name::wire_len).sum::<usize>()
            + self.txt.len()
            + 16
    }
}

/// A registered (or retained) service instance.
#[derive(Debug, Clone)]
pub struct Service {
    data: ServiceData,
    deleted: bool,
    lease: u32,
    key_lease: u32,
    ttl: u32,
    updated_ms: u64,
}

impl Service {
    /// The service's description.
    pub fn data(&self) -> &ServiceData {
        &self.data
    }

    /// Full instance name.
    pub fn instance(&self) -> &Name {
        &self.data.instance
    }

    /// Whether the service was removed and only its name is kept for the key lease.
    pub fn is_deleted(&self) -> bool {
        self.deleted
    }

    /// Granted lease, seconds (0 once deleted).
    pub fn lease_secs(&self) -> u32 {
        self.lease
    }

    /// Granted key lease, seconds.
    pub fn key_lease_secs(&self) -> u32 {
        self.key_lease
    }

    /// Granted TTL, seconds.
    pub fn ttl(&self) -> u32 {
        self.ttl
    }

    fn expire_ms(&self) -> u64 {
        self.updated_ms + u64::from(self.lease) * 1000
    }

    fn key_expire_ms(&self) -> u64 {
        self.updated_ms + u64::from(self.key_lease) * 1000
    }

    /// Milliseconds left of the lease (0 once deleted or expired).
    pub fn remaining_lease_ms(&self, now_ms: u64) -> u64 {
        if self.deleted {
            0
        } else {
            self.expire_ms().saturating_sub(now_ms)
        }
    }

    /// Milliseconds left of the key lease.
    pub fn remaining_key_lease_ms(&self, now_ms: u64) -> u64 {
        self.key_expire_ms().saturating_sub(now_ms)
    }
}

/// A registered (or retained) host.
#[derive(Debug, Clone)]
pub struct Host {
    name: Name,
    key: [u8; 64],
    addresses: Vec<Ipv6Addr>,
    services: Vec<Service>,
    lease: u32,
    key_lease: u32,
    ttl: u32,
    updated_ms: u64,
    deleted: bool,
}

impl Host {
    /// Full host name, e.g. `ot1234.default.service.arpa.`.
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// The host's public key (P-256 x and y).
    pub fn key(&self) -> &[u8; 64] {
        &self.key
    }

    /// Registered addresses (none once deleted).
    pub fn addresses(&self) -> &[Ipv6Addr] {
        &self.addresses
    }

    /// Services, retained ones included (see [`Service::is_deleted`]).
    pub fn services(&self) -> &[Service] {
        &self.services
    }

    /// Services that are registered (not deleted).
    pub fn active_services(&self) -> impl Iterator<Item = &Service> {
        self.services.iter().filter(|s| !s.deleted)
    }

    /// Whether the host was removed and only its name is kept for the key lease.
    pub fn is_deleted(&self) -> bool {
        self.deleted
    }

    /// Granted lease, seconds.
    pub fn lease_secs(&self) -> u32 {
        self.lease
    }

    /// Granted key lease, seconds.
    pub fn key_lease_secs(&self) -> u32 {
        self.key_lease
    }

    /// Granted TTL, seconds.
    pub fn ttl(&self) -> u32 {
        self.ttl
    }

    fn expire_ms(&self) -> u64 {
        self.updated_ms + u64::from(self.lease) * 1000
    }

    fn key_expire_ms(&self) -> u64 {
        self.updated_ms + u64::from(self.key_lease) * 1000
    }

    /// Milliseconds left of the lease (0 once deleted or expired).
    pub fn remaining_lease_ms(&self, now_ms: u64) -> u64 {
        if self.deleted {
            0
        } else {
            self.expire_ms().saturating_sub(now_ms)
        }
    }

    /// Milliseconds left of the key lease.
    pub fn remaining_key_lease_ms(&self, now_ms: u64) -> u64 {
        self.key_expire_ms().saturating_sub(now_ms)
    }

    fn size(&self) -> usize {
        self.name.wire_len()
            + 64
            + 16 * self.addresses.len()
            + self.services.iter().map(|s| s.data.size()).sum::<usize>()
    }

    fn info(&self) -> HostInfo {
        HostInfo {
            name: self.name.clone(),
            addresses: self.addresses.clone(),
            lease: self.lease,
            key_lease: self.key_lease,
            ttl: self.ttl,
            services: self.active_services().map(|s| s.data.clone()).collect(),
        }
    }
}

/// One service instruction of an update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceUpdate {
    /// The service as described (for a deletion only the names are meaningful).
    pub data: ServiceData,
    /// The update removes the service (keeping its name for the key lease).
    pub deleted: bool,
}

#[derive(Debug, Clone)]
struct HostUpdate {
    name: Name,
    key: [u8; 64],
    addresses: Vec<Ipv6Addr>,
    services: Vec<ServiceUpdate>,
    lease: u32,
    key_lease: u32,
    ttl: u32,
    short_lease: bool,
}

/// Identifies an update waiting for [`Server::complete_update`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UpdateId(pub u32);

/// A valid update waiting to be committed.
#[derive(Debug, Clone)]
pub struct PendingUpdate {
    id: UpdateId,
    from: SocketAddrV6,
    request: Header,
    expires_ms: u64,
    update: HostUpdate,
}

impl PendingUpdate {
    /// Its identifier.
    pub fn id(&self) -> UpdateId {
        self.id
    }

    /// Full host name.
    pub fn host_name(&self) -> &Name {
        &self.update.name
    }

    /// Whether the update removes the host (lease or key lease zero).
    pub fn is_removal(&self) -> bool {
        self.update.lease == 0 || self.update.key_lease == 0
    }

    /// The host's addresses after the update.
    pub fn addresses(&self) -> &[Ipv6Addr] {
        &self.update.addresses
    }

    /// The service instructions (services the update does not name stay as they are).
    pub fn services(&self) -> &[ServiceUpdate] {
        &self.update.services
    }
}

/// A host as reported in events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInfo {
    /// Full host name.
    pub name: Name,
    /// Addresses.
    pub addresses: Vec<Ipv6Addr>,
    /// Granted lease, seconds.
    pub lease: u32,
    /// Granted key lease, seconds.
    pub key_lease: u32,
    /// Granted TTL, seconds.
    pub ttl: u32,
    /// Its registered services.
    pub services: Vec<ServiceData>,
}

/// A service as reported in events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    /// Full host name.
    pub host: Name,
    /// The service.
    pub data: ServiceData,
    /// Granted lease, seconds.
    pub lease: u32,
    /// Granted key lease, seconds.
    pub key_lease: u32,
    /// Granted TTL, seconds.
    pub ttl: u32,
}

/// What changed in the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A valid update waits for [`Server::complete_update`] (only with
    /// [`Config::defer_commit`]); read it with [`Server::pending_update`].
    UpdatePending {
        /// The update.
        id: UpdateId,
        /// Its host.
        host: Name,
    },
    /// A waiting update was refused (by [`Server::complete_update`], a failed commit or the
    /// timeout); nothing of it was committed.
    UpdateRejected {
        /// The update.
        id: UpdateId,
        /// Its host.
        host: Name,
        /// The response code sent.
        rcode: Rcode,
    },
    /// A host was registered or refreshed (its services follow as separate events).
    HostRegistered {
        /// The host as now registered.
        host: HostInfo,
        /// It was not registered before (or only retained).
        new: bool,
    },
    /// A host was removed: by its client, by lease expiry (`retained`: the name stays reserved
    /// for the key lease) or by key-lease expiry (`retained` false: the name is free).
    HostRemoved {
        /// Full host name.
        name: Name,
        /// The name stays reserved.
        retained: bool,
    },
    /// A service instance was registered (new, or registered again after removal).
    ServiceAdded(ServiceInfo),
    /// A registered service changed (port, TXT, subtypes, ...).
    ServiceUpdated(ServiceInfo),
    /// A service was removed (`retained`: its name stays reserved; a later event with
    /// `retained` false releases it).
    ServiceRemoved {
        /// Full host name.
        host: Name,
        /// Full instance name.
        instance: Name,
        /// The name stays reserved.
        retained: bool,
    },
}

/// The SRP server for one Thread network.
#[derive(Debug)]
pub struct Server {
    config: Config,
    /// At most [`MAX_HOSTS`] hosts, [`MAX_SERVICES`] services, [`MAX_RECORD_BYTES`] bytes.
    hosts: Vec<Host>,
    /// At most [`MAX_PENDING`].
    pending: Vec<PendingUpdate>,
    /// At most [`MAX_EVENTS`].
    events: VecDeque<Event>,
    /// At most [`MAX_RESPONSES`].
    responses: VecDeque<(SocketAddrV6, Vec<u8>)>,
    next_id: u32,
    events_dropped: u64,
}

type Outcome<T> = Result<T, Rcode>;

impl Server {
    /// A server with `config`.
    pub fn new(config: Config) -> Server {
        Server {
            config,
            hosts: Vec::new(),
            pending: Vec::new(),
            events: VecDeque::new(),
            responses: VecDeque::new(),
            next_id: 1,
            events_dropped: 0,
        }
    }

    /// The settings.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Turns deferred commits on or off. Turning them off commits every waiting update now, as
    /// OpenThread does when its advertising proxy stops.
    pub fn set_defer_commit(&mut self, defer: bool, now_ms: u64) {
        self.config.defer_commit = defer;
        if !defer {
            let ids: Vec<UpdateId> = self.pending.iter().map(|p| p.id).collect();
            for id in ids {
                self.complete_update(id, Ok(()), now_ms);
            }
        }
    }

    /// Handles one datagram received on the SRP port from `from`. Returns the response to send
    /// back to `from`, if one is due now.
    pub fn handle_update(&mut self, from: SocketAddrV6, msg: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        let (header, _) = Header::parse(msg).ok()?;
        if header.response || header.opcode != opcode::UPDATE {
            return None;
        }
        if self
            .pending
            .iter()
            .any(|p| p.from == from && p.request.id == header.id)
        {
            // A retransmission of an update that is still being advertised.
            return None;
        }
        let update = match self.process(msg) {
            Ok(update) => update,
            Err(rcode) => return Some(error_response(&header, rcode)),
        };
        if self.config.defer_commit {
            if self.pending.len() >= MAX_PENDING {
                return Some(error_response(&header, Rcode::SERVFAIL));
            }
            let id = UpdateId(self.next_id);
            self.next_id = self.next_id.wrapping_add(1).max(1);
            let host = update.name.clone();
            self.pending.push(PendingUpdate {
                id,
                from,
                request: header,
                expires_ms: now_ms + self.config.commit_timeout_ms,
                update,
            });
            self.push_event(Event::UpdatePending { id, host });
            return None;
        }
        let short = update.short_lease;
        Some(match self.commit(update, now_ms) {
            Ok((lease, key_lease)) => success_response(&header, lease, key_lease, short),
            Err(rcode) => error_response(&header, rcode),
        })
    }

    /// Finishes a waiting update: `Ok` commits it (unless it now conflicts or does not fit),
    /// `Err` refuses it with that response code. The response is queued for
    /// [`Server::poll_response`]. Returns false for an unknown (finished or expired) update.
    pub fn complete_update(&mut self, id: UpdateId, result: Result<(), Rcode>, now_ms: u64) -> bool {
        let Some(index) = self.pending.iter().position(|p| p.id == id) else {
            return false;
        };
        let p = self.pending.remove(index);
        let host = p.update.name.clone();
        let short = p.update.short_lease;
        let outcome = result.and_then(|()| self.commit(p.update, now_ms));
        let response = match outcome {
            Ok((lease, key_lease)) => success_response(&p.request, lease, key_lease, short),
            Err(rcode) => {
                self.push_event(Event::UpdateRejected { id, host, rcode });
                error_response(&p.request, rcode)
            }
        };
        if self.responses.len() >= MAX_RESPONSES {
            self.responses.pop_front();
        }
        self.responses.push_back((p.from, response));
        true
    }

    /// A deferred response and where to send it.
    pub fn poll_response(&mut self) -> Option<(SocketAddrV6, Vec<u8>)> {
        self.responses.pop_front()
    }

    /// The next registry event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Events dropped because the queue was full.
    pub fn events_dropped(&self) -> u64 {
        self.events_dropped
    }

    /// Updates waiting for [`Server::complete_update`], oldest first.
    pub fn pending_updates(&self) -> &[PendingUpdate] {
        &self.pending
    }

    /// One waiting update.
    pub fn pending_update(&self, id: UpdateId) -> Option<&PendingUpdate> {
        self.pending.iter().find(|p| p.id == id)
    }

    /// Hosts, retained ones included.
    pub fn hosts(&self) -> &[Host] {
        &self.hosts
    }

    /// A host by full name.
    pub fn host(&self, name: &Name) -> Option<&Host> {
        self.hosts.iter().find(|h| h.name == *name)
    }

    /// A service by full instance name, with its host.
    pub fn find_service(&self, instance: &Name) -> Option<(&Host, &Service)> {
        self.hosts.iter().find_map(|h| {
            h.services
                .iter()
                .find(|s| s.data.instance == *instance)
                .map(|s| (h, s))
        })
    }

    /// Number of services, retained ones included.
    pub fn service_count(&self) -> usize {
        self.hosts.iter().map(|h| h.services.len()).sum()
    }

    /// Bytes of registered data, counted against [`MAX_RECORD_BYTES`].
    pub fn record_bytes(&self) -> usize {
        self.hosts.iter().map(Host::size).sum()
    }

    /// Removes a host and its services now, as lease expiry would (`keep_name`) or key-lease
    /// expiry would. Returns false if there is no such host.
    pub fn remove_host(&mut self, name: &Name, keep_name: bool, now_ms: u64) -> bool {
        let Some(index) = self.hosts.iter().position(|h| h.name == *name) else {
            return false;
        };
        if keep_name {
            self.expire_host(index, now_ms);
        } else {
            self.remove_host_fully(index);
        }
        true
    }

    /// When [`Server::handle_timeout`] must next be called.
    pub fn next_timeout(&self) -> Option<u64> {
        let pending = self.pending.iter().map(|p| p.expires_ms);
        let hosts = self.hosts.iter().flat_map(|h| {
            let own = if h.deleted {
                h.key_expire_ms()
            } else {
                h.expire_ms().min(h.key_expire_ms())
            };
            std::iter::once(own).chain(h.services.iter().map(|s| {
                if s.deleted {
                    s.key_expire_ms()
                } else {
                    s.expire_ms().min(s.key_expire_ms())
                }
            }))
        });
        pending.chain(hosts).min()
    }

    /// Expires leases, key leases and waiting updates due by `now_ms`.
    pub fn handle_timeout(&mut self, now_ms: u64) {
        while let Some(index) = self.pending.iter().position(|p| p.expires_ms <= now_ms) {
            let id = self.pending[index].id;
            // OpenThread refuses an update its advertising proxy did not finish in time.
            self.complete_update(id, Err(Rcode::SERVFAIL), now_ms);
        }
        let mut index = 0;
        while index < self.hosts.len() {
            let host = &self.hosts[index];
            if host.key_expire_ms() <= now_ms {
                self.remove_host_fully(index);
                continue;
            }
            if !host.deleted && host.expire_ms() <= now_ms {
                self.expire_host(index, now_ms);
            }
            self.expire_services(index, now_ms);
            index += 1;
        }
    }

    fn expire_services(&mut self, index: usize, now_ms: u64) {
        let mut events = Vec::new();
        let host = &mut self.hosts[index];
        host.services.retain_mut(|s| {
            if s.key_expire_ms() <= now_ms {
                if !s.deleted {
                    events.push(Event::ServiceRemoved {
                        host: host.name.clone(),
                        instance: s.data.instance.clone(),
                        retained: true,
                    });
                }
                events.push(Event::ServiceRemoved {
                    host: host.name.clone(),
                    instance: s.data.instance.clone(),
                    retained: false,
                });
                return false;
            }
            if !s.deleted && s.expire_ms() <= now_ms {
                s.deleted = true;
                events.push(Event::ServiceRemoved {
                    host: host.name.clone(),
                    instance: s.data.instance.clone(),
                    retained: true,
                });
            }
            true
        });
        for e in events {
            self.push_event(e);
        }
    }

    /// Lease expiry (or removal keeping names): the host and its services are deleted, names
    /// kept.
    fn expire_host(&mut self, index: usize, now_ms: u64) {
        let mut events = Vec::new();
        let host = &mut self.hosts[index];
        for s in host.services.iter_mut().filter(|s| !s.deleted) {
            s.deleted = true;
            s.lease = 0;
            events.push(Event::ServiceRemoved {
                host: host.name.clone(),
                instance: s.data.instance.clone(),
                retained: true,
            });
        }
        if !host.deleted {
            // Keep the key lease running from the last update.
            let key_left = host.key_expire_ms().saturating_sub(now_ms);
            host.deleted = true;
            host.addresses.clear();
            host.lease = 0;
            host.updated_ms = now_ms;
            host.key_lease = u32::try_from(key_left.div_ceil(1000)).unwrap_or(u32::MAX);
            events.push(Event::HostRemoved {
                name: host.name.clone(),
                retained: true,
            });
        }
        for e in events {
            self.push_event(e);
        }
    }

    fn remove_host_fully(&mut self, index: usize) {
        let host = self.hosts.remove(index);
        for s in &host.services {
            if !s.deleted {
                self.push_event(Event::ServiceRemoved {
                    host: host.name.clone(),
                    instance: s.data.instance.clone(),
                    retained: true,
                });
            }
            self.push_event(Event::ServiceRemoved {
                host: host.name.clone(),
                instance: s.data.instance.clone(),
                retained: false,
            });
        }
        if !host.deleted {
            self.push_event(Event::HostRemoved {
                name: host.name.clone(),
                retained: true,
            });
        }
        self.push_event(Event::HostRemoved {
            name: host.name,
            retained: false,
        });
    }

    fn push_event(&mut self, event: Event) {
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
            self.events_dropped += 1;
        }
        self.events.push_back(event);
    }

    /// Parses and checks an update (everything but name ownership, which [`Server::commit`]
    /// checks against the registry of the moment).
    fn process(&self, msg: &[u8]) -> Outcome<HostUpdate> {
        let (m, offsets) = Message::parse_with_offsets(msg).map_err(|_| Rcode::FORMERR)?;
        let domain = &self.config.domain;
        // Zone section: exactly one SOA question for our domain.
        let [zone] = m.questions.as_slice() else {
            return Err(Rcode::FORMERR);
        };
        if zone.name != *domain {
            return Err(Rcode::REFUSED);
        }
        if zone.qtype != rtype::SOA {
            return Err(Rcode::FORMERR);
        }
        let zone_class = zone.qclass;
        // RFC 9665 §3.3.2: no prerequisites.
        if !m.answers.is_empty() {
            return Err(Rcode::REFUSED);
        }
        let updates = &m.authorities;
        if updates.iter().any(|r| !r.name.ends_with(domain)) {
            return Err(Rcode::REFUSED);
        }
        let mut ttl: Option<u32> = None;
        let mut check_ttl = |t: u32| -> Outcome<()> {
            match ttl {
                _ if t == 0 => Err(Rcode::REFUSED),
                Some(seen) if seen != t => Err(Rcode::REFUSED),
                _ => {
                    ttl = Some(t);
                    Ok(())
                }
            }
        };

        // Pass 1: service discovery instructions (PTR), so a "delete all RRsets" on a name can
        // be told to be a host or a service instance.
        struct Building {
            update: ServiceUpdate,
            base_seen: bool,
            delete_all: bool,
            srv: bool,
            txt: bool,
        }
        let mut services: Vec<Building> = Vec::new();
        for r in updates {
            let RData::Ptr(instance) = &r.data else { continue };
            let is_delete = r.class == class::NONE;
            if !is_delete && r.class != zone_class {
                return Err(Rcode::FORMERR);
            }
            let is_subtype = r
                .name
                .labels()
                .nth(1)
                .is_some_and(|l| l.eq_ignore_ascii_case(b"_sub"));
            let base = if is_subtype {
                r.name.skip_labels(2).ok_or(Rcode::FORMERR)?
            } else {
                r.name.clone()
            };
            if !instance.is_subdomain_of(&base) || !base.is_subdomain_of(domain) {
                return Err(Rcode::REFUSED);
            }
            let index = match services.iter().position(|b| b.update.data.instance == *instance) {
                Some(i) => i,
                None => {
                    services.push(Building {
                        update: ServiceUpdate {
                            data: ServiceData {
                                instance: instance.clone(),
                                service_type: base.clone(),
                                subtypes: Vec::new(),
                                priority: 0,
                                weight: 0,
                                port: 0,
                                txt: Vec::new(),
                            },
                            deleted: false,
                        },
                        base_seen: false,
                        delete_all: false,
                        srv: false,
                        txt: false,
                    });
                    services.len() - 1
                }
            };
            let b = &mut services[index];
            if is_subtype {
                if b.update.data.subtypes.contains(&r.name) {
                    return Err(Rcode::REFUSED);
                }
                // A subtype delete is ignored: the instance's subtypes are replaced as a whole.
                if !is_delete {
                    b.update.data.subtypes.push(r.name.clone());
                }
            } else {
                if b.base_seen {
                    return Err(Rcode::REFUSED);
                }
                b.base_seen = true;
                b.update.data.service_type = base;
                b.update.deleted = is_delete;
            }
            if !is_delete {
                check_ttl(r.ttl)?;
            }
        }
        for b in &services {
            if !b.base_seen || (b.update.deleted && !b.update.data.subtypes.is_empty()) {
                return Err(Rcode::FORMERR);
            }
            // Subtypes must belong to the instance's own service type.
            if b.update
                .data
                .subtypes
                .iter()
                .any(|s| s.skip_labels(2).as_ref() != Some(&b.update.data.service_type))
            {
                return Err(Rcode::REFUSED);
            }
        }

        // Pass 2: host description instruction (delete all, AAAA, KEY).
        let mut host_name: Option<Name> = None;
        let mut set_host = |name: &Name| -> Outcome<()> {
            match &host_name {
                Some(h) if h != name => Err(Rcode::REFUSED),
                Some(_) => Ok(()),
                None => {
                    host_name = Some(name.clone());
                    Ok(())
                }
            }
        };
        let mut key: Option<[u8; 64]> = None;
        let mut addresses: Vec<Ipv6Addr> = Vec::new();
        for r in updates {
            if r.class == class::ANY {
                if !is_delete_all(r) {
                    return Err(Rcode::REFUSED);
                }
                if !services.iter().any(|b| b.update.data.instance == r.name) {
                    set_host(&r.name)?;
                    addresses.clear();
                }
                continue;
            }
            match &r.data {
                RData::Aaaa(address) => {
                    if r.class != zone_class {
                        return Err(Rcode::REFUSED);
                    }
                    check_ttl(r.ttl)?;
                    set_host(&r.name)?;
                    let usable =
                        !(address.is_multicast() || address.is_unspecified() || address.is_loopback());
                    if usable && !addresses.contains(address) {
                        addresses.push(*address);
                    }
                }
                RData::Key(k) => {
                    if r.class != zone_class {
                        return Err(Rcode::REFUSED);
                    }
                    check_ttl(r.ttl)?;
                    if k.algorithm != ALGORITHM_ECDSA_P256_SHA256 {
                        return Err(Rcode::FORMERR);
                    }
                    let this: [u8; 64] = k.public_key.as_slice().try_into().map_err(|_| Rcode::FORMERR)?;
                    match key {
                        Some(seen) if seen != this => return Err(Rcode::REFUSED),
                        _ => key = Some(this),
                    }
                }
                _ => {}
            }
        }
        let host_name = host_name.ok_or(Rcode::REFUSED)?;
        let key = key.ok_or(Rcode::REFUSED)?;
        if !host_name.is_subdomain_of(domain) {
            return Err(Rcode::REFUSED);
        }

        // Pass 3: service description instructions (delete all, SRV, TXT).
        for r in updates {
            if r.class == class::ANY {
                if let Some(b) = services.iter_mut().find(|b| b.update.data.instance == r.name) {
                    b.delete_all = true;
                }
                continue;
            }
            match &r.data {
                RData::Srv(srv) => {
                    if r.class != zone_class {
                        return Err(Rcode::REFUSED);
                    }
                    check_ttl(r.ttl)?;
                    if srv.target != host_name {
                        return Err(Rcode::REFUSED);
                    }
                    let b = services
                        .iter_mut()
                        .find(|b| b.update.data.instance == r.name)
                        .ok_or(Rcode::REFUSED)?;
                    if b.srv {
                        return Err(Rcode::FORMERR);
                    }
                    b.srv = true;
                    b.update.data.priority = srv.priority;
                    b.update.data.weight = srv.weight;
                    b.update.data.port = srv.port;
                }
                RData::Txt(txt) => {
                    if r.class != zone_class {
                        return Err(Rcode::REFUSED);
                    }
                    check_ttl(r.ttl)?;
                    let b = services
                        .iter_mut()
                        .find(|b| b.update.data.instance == r.name)
                        .ok_or(Rcode::REFUSED)?;
                    if !message::txt_is_valid(txt, false) {
                        return Err(Rcode::FORMERR);
                    }
                    b.txt = true;
                    b.update.data.txt = txt.clone();
                }
                _ => {}
            }
        }
        for b in &services {
            if !b.delete_all || b.srv != b.txt || (!b.update.deleted && !b.srv) {
                return Err(Rcode::REFUSED);
            }
        }

        // Additional section: the Update Lease option, then SIG(0).
        let [opt, sig] = m.additionals.as_slice() else {
            return Err(Rcode::REFUSED);
        };
        let RData::Opt(options) = &opt.data else {
            return Err(Rcode::FORMERR);
        };
        if !opt.name.is_root() {
            return Err(Rcode::FORMERR);
        }
        let lease = UpdateLease::find(options)
            .ok_or(Rcode::FORMERR)?
            .map_err(|_| Rcode::FORMERR)?;
        let mut services: Vec<ServiceUpdate> = services.into_iter().map(|b| b.update).collect();
        if lease.lease == 0 {
            for s in &mut services {
                s.deleted = true;
            }
        } else if addresses.is_empty() {
            return Err(Rcode::REFUSED);
        }
        let RData::Sig(sig_data) = &sig.data else {
            return Err(Rcode::FORMERR);
        };
        if !sig.name.is_root() {
            return Err(Rcode::FORMERR);
        }
        if sig_data.algorithm != ALGORITHM_ECDSA_P256_SHA256 || sig_data.type_covered != 0 {
            return Err(Rcode::REFUSED);
        }
        if sig_data.signature.len() != 64 {
            return Err(Rcode::FORMERR);
        }
        let sig_offset = *offsets.last().ok_or(Rcode::FORMERR)?;
        if !verify_sig0(msg, sig_offset, &key) {
            return Err(Rcode::REFUSED);
        }
        Ok(HostUpdate {
            name: host_name,
            key,
            addresses,
            services,
            lease: lease.lease,
            key_lease: lease.key_lease_or_lease(),
            ttl: ttl.unwrap_or(0),
            short_lease: lease.key_lease.is_none(),
        })
    }

    /// Commits a checked update; returns the granted lease and key lease.
    fn commit(&mut self, update: HostUpdate, now_ms: u64) -> Outcome<(u32, u32)> {
        // Name ownership against the registry of the moment.
        if self
            .hosts
            .iter()
            .any(|h| h.name == update.name && h.key != update.key)
        {
            return Err(Rcode::YXDOMAIN);
        }
        let taken = |s: &ServiceUpdate| {
            self.hosts
                .iter()
                .any(|h| h.key != update.key && h.services.iter().any(|x| x.data.instance == s.data.instance))
        };
        if update.services.iter().any(taken) {
            return Err(Rcode::YXDOMAIN);
        }
        let lease = self.config.lease.grant(update.lease);
        let key_lease = if update.short_lease {
            lease
        } else {
            self.config.key_lease.grant(update.key_lease)
        };
        let ttl = self.config.ttl.grant(update.ttl.min(lease).max(1));
        let existing = self.hosts.iter().position(|h| h.name == update.name);

        if key_lease == 0 {
            if let Some(index) = existing {
                self.remove_host_fully(index);
            }
            return Ok((lease, key_lease));
        }

        // The host as it will be.
        let old = existing.map(|i| &self.hosts[i]);
        let mut services: Vec<Service> = update
            .services
            .iter()
            .map(|s| Service {
                data: s.data.clone(),
                deleted: s.deleted,
                lease: if s.deleted { 0 } else { lease },
                key_lease,
                ttl,
                updated_ms: now_ms,
            })
            .collect();
        if let Some(old) = old {
            for s in &old.services {
                if !services.iter().any(|n| n.data.instance == s.data.instance) {
                    let mut kept = s.clone();
                    if lease == 0 && !kept.deleted {
                        kept.deleted = true;
                        kept.lease = 0;
                        kept.key_lease = key_lease;
                        kept.updated_ms = now_ms;
                    }
                    services.push(kept);
                }
            }
        }
        let host = Host {
            name: update.name.clone(),
            key: update.key,
            addresses: if lease == 0 {
                Vec::new()
            } else {
                update.addresses.clone()
            },
            services,
            lease,
            key_lease,
            ttl,
            updated_ms: now_ms,
            deleted: lease == 0,
        };

        // Services moving here from another host of the same key leave that host.
        let moved: Vec<(usize, Name)> = self
            .hosts
            .iter()
            .enumerate()
            .filter(|(i, h)| Some(*i) != existing && h.key == update.key)
            .flat_map(|(i, h)| {
                h.services
                    .iter()
                    .filter(|s| update.services.iter().any(|u| u.data.instance == s.data.instance))
                    .map(move |s| (i, s.data.instance.clone()))
            })
            .collect();

        // Limits, with the old entry and moved services replaced.
        let others = |h: &(usize, &Host)| Some(h.0) != existing;
        let other_hosts = self.hosts.iter().enumerate().filter(others);
        let services_total: usize = other_hosts
            .clone()
            .map(|(_, h)| h.services.len())
            .sum::<usize>()
            .saturating_sub(moved.len())
            + host.services.len();
        let bytes_total: usize = other_hosts.map(|(_, h)| h.size()).sum::<usize>() + host.size();
        let hosts_total = self.hosts.len() + usize::from(existing.is_none());
        if hosts_total > MAX_HOSTS || services_total > MAX_SERVICES || bytes_total > MAX_RECORD_BYTES {
            return Err(Rcode::SERVFAIL);
        }

        // Events, comparing with what was there.
        let mut events = Vec::new();
        let old_active = |instance: &Name| {
            old.and_then(|h| {
                h.services
                    .iter()
                    .find(|s| s.data.instance == *instance && !s.deleted && !h.deleted)
            })
        };
        for (i, instance) in &moved {
            let from = &self.hosts[*i];
            events.push(Event::ServiceRemoved {
                host: from.name.clone(),
                instance: instance.clone(),
                retained: false,
            });
        }
        if host.deleted {
            for s in &host.services {
                if old_active(&s.data.instance).is_some() {
                    events.push(Event::ServiceRemoved {
                        host: host.name.clone(),
                        instance: s.data.instance.clone(),
                        retained: true,
                    });
                }
            }
            if old.is_some_and(|h| !h.deleted) {
                events.push(Event::HostRemoved {
                    name: host.name.clone(),
                    retained: true,
                });
            }
        } else {
            let new = old.is_none_or(|h| h.deleted);
            events.push(Event::HostRegistered {
                host: host.info(),
                new,
            });
            for s in update.services.iter() {
                let info = || ServiceInfo {
                    host: host.name.clone(),
                    data: s.data.clone(),
                    lease,
                    key_lease,
                    ttl,
                };
                match (old_active(&s.data.instance), s.deleted) {
                    (None, false) => events.push(Event::ServiceAdded(info())),
                    (Some(o), false) if o.data != s.data => events.push(Event::ServiceUpdated(info())),
                    (Some(_), true) => events.push(Event::ServiceRemoved {
                        host: host.name.clone(),
                        instance: s.data.instance.clone(),
                        retained: true,
                    }),
                    _ => {}
                }
            }
        }

        // Apply.
        for (i, instance) in &moved {
            self.hosts[*i].services.retain(|s| s.data.instance != *instance);
        }
        match existing {
            Some(index) => self.hosts[index] = host,
            None => self.hosts.push(host),
        }
        for e in events {
            self.push_event(e);
        }
        Ok((lease, key_lease))
    }
}

fn is_delete_all(r: &Record) -> bool {
    r.class == class::ANY
        && r.ttl == 0
        && matches!(&r.data, RData::Unknown { rtype: rtype::ANY, data } if data.is_empty())
}

/// Verifies the SIG(0) record starting at `sig_offset` (the last record) with `key`, over the
/// data RFC 2931 §3.1 names: the SIG RDATA less the signature (signer's name uncompressed),
/// then the message as it was before the SIG was added (ARCOUNT one less).
fn verify_sig0(msg: &[u8], sig_offset: usize, key: &[u8; 64]) -> bool {
    let check = || -> Option<bool> {
        let (_, after_owner) = read_name(msg, sig_offset).ok()?;
        let rdlen = usize::from(u16::from_be_bytes([
            *msg.get(after_owner + 8)?,
            *msg.get(after_owner + 9)?,
        ]));
        let rdata = after_owner + 10;
        let fixed = msg.get(rdata..rdata + SIG_FIXED_LEN)?;
        let (signer, _) = read_name(msg, rdata + SIG_FIXED_LEN).ok()?;
        let signature = msg.get((rdata + rdlen).checked_sub(64)?..rdata + rdlen)?;
        let mut header: [u8; 12] = msg.get(..12)?.try_into().ok()?;
        let arcount = u16::from_be_bytes([header[10], header[11]]).checked_sub(1)?;
        header[10..12].copy_from_slice(&arcount.to_be_bytes());
        let mut hash = Sha256::new();
        hash.update(fixed);
        hash.update(signer.as_wire());
        hash.update(header);
        hash.update(msg.get(12..sig_offset)?);
        let digest = hash.finalize();
        let mut point = [0u8; 65];
        point[0] = 0x04;
        point[1..].copy_from_slice(key);
        let verifying_key = VerifyingKey::from_sec1_bytes(&point).ok()?;
        let signature = Signature::from_slice(signature).ok()?;
        Some(verifying_key.verify_prehash(&digest, &signature).is_ok())
    };
    check().unwrap_or(false)
}

fn error_response(request: &Header, rcode: Rcode) -> Vec<u8> {
    let header = Header {
        rcode,
        ..Header::response_to(request)
    };
    Writer::new(&header, 512).finish()
}

fn success_response(request: &Header, lease: u32, key_lease: u32, short: bool) -> Vec<u8> {
    let header = Header::response_to(request);
    let mut w = Writer::new(&header, 512);
    let option = UpdateLease {
        lease,
        key_lease: if short { None } else { Some(key_lease) },
    }
    .to_option();
    // RFC 9664: a successful response echoes the Update Lease option. The writer has room.
    let _ = w.record(
        message::Section::Additional,
        &Record::opt(UDP_PAYLOAD_SIZE, 0x8000, vec![option]),
    );
    w.finish()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::message::{Key, Question, Section, Sig, Srv};
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::hazmat::PrehashSigner;

    pub(crate) fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    /// A test SRP client: builds and signs updates the way OpenThread's SRP client does.
    pub(crate) struct Client {
        pub key: SigningKey,
        pub host: Name,
        pub addresses: Vec<Ipv6Addr>,
        pub services: Vec<TestService>,
        pub ttl: u32,
        pub domain: Name,
    }

    #[derive(Clone)]
    pub(crate) struct TestService {
        pub label: &'static str,
        pub service_type: &'static str,
        pub subtypes: Vec<&'static str>,
        pub port: u16,
        pub txt: Vec<u8>,
        pub deleted: bool,
    }

    impl TestService {
        pub(crate) fn new(label: &'static str, service_type: &'static str, port: u16) -> TestService {
            TestService {
                label,
                service_type,
                subtypes: Vec::new(),
                port,
                txt: b"\x05a=xyz".to_vec(),
                deleted: false,
            }
        }
    }

    impl Client {
        pub(crate) fn new(seed: u8, host: &str) -> Client {
            let mut secret = [0u8; 32];
            secret[31] = seed.max(1);
            secret[0] = 0x11;
            let domain = n("default.service.arpa.");
            Client {
                key: SigningKey::from_bytes(&secret.into()).unwrap(),
                host: n(host).join(&domain).unwrap(),
                addresses: vec!["fd00:db8::1".parse().unwrap()],
                services: Vec::new(),
                ttl: 7200,
                domain,
            }
        }

        pub(crate) fn public_key(&self) -> Vec<u8> {
            let point = self.key.verifying_key().to_sec1_point(false);
            point.as_bytes()[1..].to_vec()
        }

        pub(crate) fn update(&self, id: u16, lease: u32, key_lease: Option<u32>) -> Vec<u8> {
            self.build(id, lease, key_lease, |_| {})
        }

        /// Builds an update; `tweak` may change the message before it is signed.
        pub(crate) fn build(
            &self,
            id: u16,
            lease: u32,
            key_lease: Option<u32>,
            tweak: impl FnOnce(&mut Message),
        ) -> Vec<u8> {
            let header = Header {
                id,
                opcode: opcode::UPDATE,
                ..Header::default()
            };
            let mut m = Message {
                header,
                questions: vec![Question::new(self.domain.clone(), rtype::SOA)],
                ..Message::default()
            };
            let any = |name: &Name| Record {
                class: class::ANY,
                ..Record::new(
                    name.clone(),
                    0,
                    RData::Unknown {
                        rtype: rtype::ANY,
                        data: Vec::new(),
                    },
                )
            };
            for s in &self.services {
                let service_type = n(s.service_type).join(&self.domain).unwrap();
                let instance = service_type.prepend(s.label.as_bytes()).unwrap();
                let mut ptr = Record::new(service_type.clone(), self.ttl, RData::Ptr(instance.clone()));
                if s.deleted || lease == 0 {
                    ptr.class = class::NONE;
                    ptr.ttl = 0;
                }
                m.authorities.push(ptr);
                if !s.deleted && lease != 0 {
                    for sub in &s.subtypes {
                        let sub_name = service_type
                            .prepend(b"_sub")
                            .unwrap()
                            .prepend(sub.as_bytes())
                            .unwrap();
                        m.authorities
                            .push(Record::new(sub_name, self.ttl, RData::Ptr(instance.clone())));
                    }
                }
                m.authorities.push(any(&instance));
                if !s.deleted && lease != 0 {
                    m.authorities.push(Record::new(
                        instance.clone(),
                        self.ttl,
                        RData::Srv(Srv {
                            priority: 0,
                            weight: 0,
                            port: s.port,
                            target: self.host.clone(),
                        }),
                    ));
                    m.authorities
                        .push(Record::new(instance.clone(), self.ttl, RData::Txt(s.txt.clone())));
                }
            }
            m.authorities.push(any(&self.host));
            if lease != 0 {
                for a in &self.addresses {
                    m.authorities
                        .push(Record::new(self.host.clone(), self.ttl, RData::Aaaa(*a)));
                }
            }
            m.authorities.push(Record::new(
                self.host.clone(),
                self.ttl,
                RData::Key(Key {
                    flags: 0x0201,
                    protocol: 3,
                    algorithm: 13,
                    public_key: self.public_key(),
                }),
            ));
            m.additionals.push(Record::opt(
                1280,
                0,
                vec![UpdateLease { lease, key_lease }.to_option()],
            ));
            tweak(&mut m);
            self.sign(m)
        }

        pub(crate) fn sign(&self, m: Message) -> Vec<u8> {
            let unsigned = m.to_bytes().unwrap();
            let mut sig = Sig {
                type_covered: 0,
                algorithm: 13,
                labels: 0,
                original_ttl: 0,
                expiration: 0,
                inception: 0,
                key_tag: 0,
                signer: self.host.clone(),
                signature: Vec::new(),
            };
            let mut fixed = RData::Sig(sig.clone()).to_canonical();
            fixed.truncate(SIG_FIXED_LEN);
            let mut hash = Sha256::new();
            hash.update(&fixed);
            hash.update(self.host.as_wire());
            hash.update(&unsigned);
            let signature: Signature = self.key.sign_prehash(&hash.finalize()).unwrap();
            sig.signature = signature.to_bytes().to_vec();
            let mut w = Writer::new(&m.header, 65535);
            for q in &m.questions {
                w.question(q).unwrap();
            }
            for r in &m.answers {
                w.record(Section::Answer, r).unwrap();
            }
            for r in &m.authorities {
                w.record(Section::Authority, r).unwrap();
            }
            for r in &m.additionals {
                w.record(Section::Additional, r).unwrap();
            }
            let sig_record = Record {
                class: class::ANY,
                ..Record::new(Name::root(), 0, RData::Sig(sig))
            };
            w.record(Section::Additional, &sig_record).unwrap();
            let signed = w.finish();
            assert_eq!(
                &signed[12..unsigned.len()],
                &unsigned[12..],
                "signing must not change the prefix"
            );
            signed
        }
    }

    pub(crate) fn from() -> SocketAddrV6 {
        "[fd00:db8::1]:49152".parse().unwrap()
    }

    pub(crate) fn rcode_of(response: &[u8]) -> Rcode {
        Header::parse(response).unwrap().0.rcode
    }

    fn lease_of(response: &[u8]) -> UpdateLease {
        let m = Message::parse(response).unwrap();
        let RData::Opt(options) = &m.additionals[0].data else {
            panic!("no OPT")
        };
        UpdateLease::find(options).unwrap().unwrap()
    }

    fn drain(server: &mut Server) -> Vec<Event> {
        std::iter::from_fn(|| server.poll_event()).collect()
    }

    fn matter_client() -> Client {
        let mut c = Client::new(1, "ot0123456789abcdef");
        let mut s = TestService::new("ABCD-1234", "_matter._tcp", 5540);
        s.subtypes = vec!["_I00AA", "_T1"];
        c.services.push(s);
        c
    }

    #[test]
    fn register_refresh_and_remove() {
        let mut server = Server::new(Config::default());
        let c = matter_client();
        let r = server
            .handle_update(from(), &c.update(1, 7200, Some(7 * 86400)), 0)
            .unwrap();
        assert_eq!(rcode_of(&r), Rcode::NOERROR);
        assert_eq!(Header::parse(&r).unwrap().0.id, 1);
        assert_eq!(
            lease_of(&r),
            UpdateLease {
                lease: 7200,
                key_lease: Some(7 * 86400)
            }
        );
        let events = drain(&mut server);
        assert!(matches!(&events[0], Event::HostRegistered { new: true, host } if host.addresses.len() == 1));
        let Event::ServiceAdded(info) = &events[1] else {
            panic!("{events:?}")
        };
        assert_eq!(
            info.data.instance,
            n("ABCD-1234._matter._tcp.default.service.arpa.")
        );
        assert_eq!(info.data.port, 5540);
        assert_eq!(info.data.subtypes.len(), 2);
        assert_eq!(info.data.instance_label(), b"ABCD-1234");
        let host = server.host(&c.host).unwrap();
        assert_eq!(host.key().as_slice(), c.public_key().as_slice());
        assert_eq!(host.ttl(), 7200);
        assert_eq!(host.remaining_lease_ms(1000), 7_199_000);

        // A refresh with the same data: registered again, no service event.
        let r = server
            .handle_update(from(), &c.update(2, 7200, Some(7 * 86400)), 3_600_000)
            .unwrap();
        assert_eq!(rcode_of(&r), Rcode::NOERROR);
        let events = drain(&mut server);
        assert_eq!(events.len(), 1);
        assert!(matches!(&events[0], Event::HostRegistered { new: false, .. }));

        // A change of port: ServiceUpdated.
        let mut c2 = matter_client();
        c2.services[0].port = 5541;
        server
            .handle_update(from(), &c2.update(3, 7200, Some(7 * 86400)), 3_600_000)
            .unwrap();
        let events = drain(&mut server);
        assert!(matches!(&events[1], Event::ServiceUpdated(i) if i.data.port == 5541));

        // Removal with lease 0 keeps the names for the key lease.
        let r = server
            .handle_update(from(), &c.update(4, 0, Some(7 * 86400)), 3_700_000)
            .unwrap();
        assert_eq!(rcode_of(&r), Rcode::NOERROR);
        let events = drain(&mut server);
        assert!(events.contains(&Event::HostRemoved {
            name: c.host.clone(),
            retained: true
        }));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::ServiceRemoved { retained: true, .. }))
        );
        let host = server.host(&c.host).unwrap();
        assert!(host.is_deleted());
        assert!(host.addresses().is_empty());
        assert!(host.services()[0].is_deleted());

        // Another key cannot take the retained names.
        let mut thief = matter_client();
        thief.key = Client::new(9, "x").key;
        let r = server
            .handle_update(from(), &thief.update(5, 7200, Some(86400)), 3_800_000)
            .unwrap();
        assert_eq!(rcode_of(&r), Rcode::YXDOMAIN);

        // Key lease 0 releases them.
        let r = server
            .handle_update(from(), &c.update(6, 0, Some(0)), 3_900_000)
            .unwrap();
        assert_eq!(rcode_of(&r), Rcode::NOERROR);
        assert!(server.hosts().is_empty());
        let events = drain(&mut server);
        assert!(events.contains(&Event::HostRemoved {
            name: c.host.clone(),
            retained: false
        }));
        let r = server
            .handle_update(from(), &thief.update(7, 7200, Some(86400)), 4_000_000)
            .unwrap();
        assert_eq!(rcode_of(&r), Rcode::NOERROR);
    }

    #[test]
    fn leases_are_clamped_and_short_option_echoed() {
        let mut server = Server::new(Config::default());
        let c = matter_client();
        let r = server
            .handle_update(from(), &c.update(1, 5, Some(1_000_000_000)), 0)
            .unwrap();
        assert_eq!(
            lease_of(&r),
            UpdateLease {
                lease: 30,
                key_lease: Some(189 * 3600)
            }
        );
        // TTL is capped by the granted lease.
        assert_eq!(server.host(&c.host).unwrap().ttl(), 30);
        let r = server.handle_update(from(), &c.update(2, 3600, None), 0).unwrap();
        assert_eq!(
            lease_of(&r),
            UpdateLease {
                lease: 3600,
                key_lease: None
            }
        );
        assert_eq!(server.host(&c.host).unwrap().key_lease_secs(), 3600);
    }

    #[test]
    fn lease_expiry_then_key_lease_expiry() {
        let mut server = Server::new(Config::default());
        let c = matter_client();
        server
            .handle_update(from(), &c.update(1, 120, Some(600)), 1000)
            .unwrap();
        drain(&mut server);
        assert_eq!(server.next_timeout(), Some(121_000));
        server.handle_timeout(120_999);
        assert!(drain(&mut server).is_empty());
        server.handle_timeout(121_000);
        let events = drain(&mut server);
        assert!(events.contains(&Event::HostRemoved {
            name: c.host.clone(),
            retained: true
        }));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::ServiceRemoved { retained: true, .. }))
        );
        assert!(server.host(&c.host).unwrap().is_deleted());
        assert_eq!(server.next_timeout(), Some(601_000));
        server.handle_timeout(601_000);
        let events = drain(&mut server);
        assert!(events.contains(&Event::HostRemoved {
            name: c.host.clone(),
            retained: false
        }));
        assert!(server.hosts().is_empty());
        assert_eq!(server.next_timeout(), None);
    }

    #[test]
    fn service_lease_expires_alone() {
        let mut server = Server::new(Config::default());
        let mut c = matter_client();
        c.services.push(TestService::new("other", "_hap._udp", 80));
        server
            .handle_update(from(), &c.update(1, 100, Some(1000)), 0)
            .unwrap();
        // The host refreshes with only the first service: the second keeps its old lease.
        c.services.truncate(1);
        server
            .handle_update(from(), &c.update(2, 100, Some(1000)), 50_000)
            .unwrap();
        drain(&mut server);
        server.handle_timeout(100_000);
        let events = drain(&mut server);
        assert_eq!(
            events,
            vec![Event::ServiceRemoved {
                host: c.host.clone(),
                instance: n("other._hap._udp.default.service.arpa."),
                retained: true
            }]
        );
        assert!(!server.host(&c.host).unwrap().is_deleted());
    }

    #[test]
    fn service_deletion_keeps_name() {
        let mut server = Server::new(Config::default());
        let mut c = matter_client();
        server
            .handle_update(from(), &c.update(1, 7200, Some(86400)), 0)
            .unwrap();
        drain(&mut server);
        c.services[0].deleted = true;
        let r = server
            .handle_update(from(), &c.update(2, 7200, Some(86400)), 1000)
            .unwrap();
        assert_eq!(rcode_of(&r), Rcode::NOERROR);
        let events = drain(&mut server);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::ServiceRemoved { retained: true, .. }))
        );
        let (_, s) = server
            .find_service(&n("ABCD-1234._matter._tcp.default.service.arpa."))
            .unwrap();
        assert!(s.is_deleted());
    }

    #[test]
    fn bad_signature_and_wrong_key_are_refused() {
        let mut server = Server::new(Config::default());
        let c = matter_client();
        let mut msg = c.update(1, 7200, Some(86400));
        let last = msg.len() - 1;
        msg[last] ^= 1;
        assert_eq!(
            rcode_of(&server.handle_update(from(), &msg, 0).unwrap()),
            Rcode::REFUSED
        );
        // Signed by a key other than the one in the KEY record.
        let mut other = matter_client();
        other.key = Client::new(7, "y").key;
        let honest_key = c.public_key();
        let msg = other.build(2, 7200, Some(86400), |m| {
            for r in &mut m.authorities {
                if let RData::Key(k) = &mut r.data {
                    k.public_key = honest_key.clone();
                }
            }
        });
        assert_eq!(
            rcode_of(&server.handle_update(from(), &msg, 0).unwrap()),
            Rcode::REFUSED
        );
        assert!(server.hosts().is_empty());
        // Registered by c, then another key tries the same host name.
        server
            .handle_update(from(), &c.update(3, 7200, Some(86400)), 0)
            .unwrap();
        let mut thief = Client::new(5, "ot0123456789abcdef");
        thief.services.clear();
        assert_eq!(
            rcode_of(
                &server
                    .handle_update(from(), &thief.update(4, 7200, Some(86400)), 0)
                    .unwrap()
            ),
            Rcode::YXDOMAIN
        );
        // And a different host name but one of c's service instances.
        let mut thief = Client::new(5, "elsewhere");
        thief.services = c.services.clone();
        assert_eq!(
            rcode_of(
                &server
                    .handle_update(from(), &thief.update(5, 7200, Some(86400)), 0)
                    .unwrap()
            ),
            Rcode::YXDOMAIN
        );
    }

    #[test]
    fn malformed_updates() {
        let mut server = Server::new(Config::default());
        let c = matter_client();
        // Wrong zone.
        let msg = c.build(1, 7200, Some(86400), |m| m.questions[0].name = n("example.com."));
        assert_eq!(
            rcode_of(&server.handle_update(from(), &msg, 0).unwrap()),
            Rcode::REFUSED
        );
        // No lease option.
        let msg = c.build(2, 7200, Some(86400), |m| {
            m.additionals[0] = Record::opt(1280, 0, vec![])
        });
        assert_eq!(
            rcode_of(&server.handle_update(from(), &msg, 0).unwrap()),
            Rcode::FORMERR
        );
        // A non-zero lease without addresses.
        let mut nohost = matter_client();
        nohost.addresses.clear();
        assert_eq!(
            rcode_of(
                &server
                    .handle_update(from(), &nohost.update(3, 7200, Some(86400)), 0)
                    .unwrap()
            ),
            Rcode::REFUSED
        );
        // Inconsistent TTLs.
        let msg = c.build(4, 7200, Some(86400), |m| m.authorities[0].ttl = 100);
        assert_eq!(
            rcode_of(&server.handle_update(from(), &msg, 0).unwrap()),
            Rcode::REFUSED
        );
        // SRV pointing at another host.
        let msg = c.build(5, 7200, Some(86400), |m| {
            for r in &mut m.authorities {
                if let RData::Srv(s) = &mut r.data {
                    s.target = n("other.default.service.arpa.");
                }
            }
        });
        assert_eq!(
            rcode_of(&server.handle_update(from(), &msg, 0).unwrap()),
            Rcode::REFUSED
        );
        // Prerequisites.
        let msg = c.build(6, 7200, Some(86400), |m| {
            m.answers
                .push(Record::new(c.host.clone(), 0, RData::Aaaa(Ipv6Addr::LOCALHOST)))
        });
        assert_eq!(
            rcode_of(&server.handle_update(from(), &msg, 0).unwrap()),
            Rcode::REFUSED
        );
        // Truncated: FORMERR with the request's ID.
        let msg = c.update(7, 7200, Some(86400));
        let r = server.handle_update(from(), &msg[..msg.len() / 2], 0).unwrap();
        assert_eq!(rcode_of(&r), Rcode::FORMERR);
        assert_eq!(Header::parse(&r).unwrap().0.id, 7);
        // Too short for a header, a response, a query: dropped.
        assert!(server.handle_update(from(), &msg[..5], 0).is_none());
        let mut response = msg.clone();
        response[2] |= 0x80;
        assert!(server.handle_update(from(), &response, 0).is_none());
        let mut query = msg.clone();
        query[2] &= 0x87;
        assert!(server.handle_update(from(), &query, 0).is_none());
        assert!(server.hosts().is_empty());
    }

    #[test]
    fn deferred_commit() {
        let mut server = Server::new(Config {
            defer_commit: true,
            ..Config::default()
        });
        let c = matter_client();
        let msg = c.update(1, 7200, Some(86400));
        assert!(server.handle_update(from(), &msg, 0).is_none());
        // A retransmission while waiting is dropped.
        assert!(server.handle_update(from(), &msg, 10).is_none());
        let events = drain(&mut server);
        let [Event::UpdatePending { id, host }] = events.as_slice() else {
            panic!("{events:?}")
        };
        assert_eq!(*host, c.host);
        let pending = server.pending_update(*id).unwrap();
        assert_eq!(pending.services().len(), 1);
        assert!(!pending.is_removal());
        assert!(server.hosts().is_empty());
        assert!(server.complete_update(*id, Ok(()), 500));
        let (to, r) = server.poll_response().unwrap();
        assert_eq!(to, from());
        assert_eq!(rcode_of(&r), Rcode::NOERROR);
        assert!(server.host(&c.host).is_some());
        assert!(!server.complete_update(*id, Ok(()), 500));

        // Refused by the proxy.
        let mut c2 = Client::new(3, "second");
        c2.services.push(TestService::new("x", "_hap._tcp", 1));
        drain(&mut server);
        server.handle_update(from(), &c2.update(2, 7200, Some(86400)), 1000);
        let Some(Event::UpdatePending { id, .. }) = drain(&mut server).into_iter().next() else {
            panic!()
        };
        server.complete_update(id, Err(Rcode::YXDOMAIN), 1100);
        assert_eq!(rcode_of(&server.poll_response().unwrap().1), Rcode::YXDOMAIN);
        assert!(drain(&mut server).iter().any(|e| matches!(
            e,
            Event::UpdateRejected {
                rcode: Rcode::YXDOMAIN,
                ..
            }
        )));
        assert!(server.host(&c2.host).is_none());

        // Timed out.
        server.handle_update(from(), &c2.update(3, 7200, Some(86400)), 2000);
        assert_eq!(server.next_timeout(), Some(2000 + DEFAULT_COMMIT_TIMEOUT_MS));
        server.handle_timeout(2000 + DEFAULT_COMMIT_TIMEOUT_MS);
        assert_eq!(rcode_of(&server.poll_response().unwrap().1), Rcode::SERVFAIL);

        // Turning deferral off commits what waits.
        server.handle_update(from(), &c2.update(4, 7200, Some(86400)), 4000);
        server.set_defer_commit(false, 4100);
        assert_eq!(rcode_of(&server.poll_response().unwrap().1), Rcode::NOERROR);
        assert!(server.host(&c2.host).is_some());
    }

    #[test]
    fn limits() {
        let mut server = Server::new(Config::default());
        for i in 0..MAX_HOSTS {
            let c = Client::new(1, &format!("host{i}"));
            let r = server
                .handle_update(from(), &c.update(i as u16, 7200, Some(86400)), 0)
                .unwrap();
            assert_eq!(rcode_of(&r), Rcode::NOERROR, "host {i}");
        }
        let c = Client::new(1, "one-too-many");
        assert_eq!(
            rcode_of(
                &server
                    .handle_update(from(), &c.update(999, 7200, Some(86400)), 0)
                    .unwrap()
            ),
            Rcode::SERVFAIL
        );
        assert_eq!(server.hosts().len(), MAX_HOSTS);
        assert!(server.record_bytes() <= MAX_RECORD_BYTES);
    }

    #[test]
    fn random_damage_never_panics() {
        let mut rng = crate::message::tests::TestRng(42);
        let mut server = Server::new(Config::default());
        let base = matter_client().update(1, 7200, Some(86400));
        for _ in 0..1000 {
            let mut msg = base.clone();
            for _ in 0..1 + rng.below(4) {
                let i = rng.below(msg.len() as u64) as usize;
                msg[i] = rng.next_u64() as u8;
            }
            if rng.below(4) == 0 {
                msg.truncate(rng.below(msg.len() as u64) as usize);
            }
            let _ = server.handle_update(from(), &msg, 0);
        }
    }
}
