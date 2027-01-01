//! Multicast DNS (RFC 6762) with DNS-SD (RFC 6763) for one link: a responder and a querier in
//! one sans-I/O state machine, shared by every Thread network of the process.
//!
//! # Responder
//!
//! Hosts (A/AAAA) and service instances (SRV, TXT, the service type PTR, `_sub` subtype PTRs
//! and the `_services._dns-sd._udp` enumeration PTR) are registered by an [`Owner`] (a Thread
//! network's advertising proxy, its border agent, the border router itself). A new name is
//! probed (three QU probes 250 ms apart after a random 0–250 ms delay, simultaneous-probe
//! tie-breaking of RFC 6762 §8.2), then announced twice, one second apart, and never again unless
//! it changes. Queries are answered at once when every answer is a unique record, after a random
//! 20–120 ms (400–500 ms for truncated queries) when shared records are in the answer, so answers
//! for several queries go out together; known answers suppress answers (§7.1), other responders'
//! answers suppress ours (§7.4), QU questions get unicast answers (§5.4), queries from a port
//! other than 5353 get legacy unicast answers (§6.7). A record is multicast at most once a second
//! (§6). Additional records follow PTR (SRV, TXT, addresses), SRV (addresses) and address answers
//! (the other family), each name with an NSEC listing what it has; a question for a type a name
//! of ours does not have is answered with that NSEC alone (§6.1). Unique records carry the
//! cache-flush bit; removed records are said goodbye to (TTL 0).
//!
//! A conflict (another responder answers with a different record for a name of ours, or a local
//! registration of another owner holds the name) is resolved by the registration's
//! [`ConflictPolicy`]: renamed (`Name (2)` for service instances, `name-2` for hosts) and probed
//! again, or reported ([`Event::Conflict`]) and withdrawn until registered again. A conflict seen
//! after probing restarts probing (§9). Owners never touch each other's registrations; a service
//! whose SRV target is a host registered here follows that host's renames.
//!
//! # Querier
//!
//! [`Mdns::browse`], [`Mdns::resolve_service`] and [`Mdns::resolve_host`] subscribe to
//! questions; identical questions from several subscribers are asked once (reference counted)
//! and their results are fanned out through the shared cache. Questions are asked continuously
//! (§5.2): after 20–120 ms, then 1 s, 2 s, 4 s, ... up to 60 minutes, with known answers; cached
//! records are refreshed at 80, 85, 90 and 95 % of their TTL (plus up to 2 % jitter) while a
//! subscriber wants them, and expire at 100 %. The cache takes answers to active questions and
//! records related to them (SRV/TXT of a browsed instance, addresses of an SRV target); a
//! cache-flush record replaces older records of its name and type after one second (§10.2), a
//! goodbye removes a record after one second (§10.1). Records published here are answered to
//! this querier directly, so networks of the same process find each other without multicast
//! loopback (the caller should turn `IP_MULTICAST_LOOP` off).
//!
//! # I/O
//!
//! The caller owns an IPv4 and an IPv6 socket bound to port 5353 and joined to 224.0.0.251 and
//! ff02::fb on the infrastructure interface. It passes received datagrams to
//! [`Mdns::handle_packet`] with their source, sends what [`Mdns::poll_transmit`] yields, and
//! calls [`Mdns::handle_timeout`] at [`Mdns::next_timeout`]. Random delays come from a generator
//! seeded by the caller ([`Mdns::new`]).

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::message::{
    Header, Message, Nsec, Question, RData, Record, Section, Srv, Writer, class, opcode, rtype,
};
use crate::name::{MAX_LABEL_LEN, Name};

/// The mDNS port.
pub const PORT: u16 = 5353;
/// The IPv4 group.
pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// The IPv6 group.
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
/// Records published over all owners (architecture.md Limits); a registration that would pass
/// it is refused with [`Error::Full`].
pub const MAX_PUBLISHED_RECORDS: usize = 1024;
/// Cached records; when full, the record closest to expiry (preferring ones nobody asks for)
/// is evicted.
pub const MAX_CACHE: usize = 256;
/// Distinct questions asked at once.
pub const MAX_QUESTIONS: usize = 64;
/// Subscriptions ([`QueryId`]s) at once, over all subscribers.
pub const MAX_SUBSCRIPTIONS: usize = 256;
/// Events kept for [`Mdns::poll_event`]; when full the oldest is dropped (and counted).
pub const MAX_EVENTS: usize = 512;
/// Datagrams kept for [`Mdns::poll_transmit`]; when full new ones are dropped (and counted).
pub const MAX_TRANSMITS: usize = 128;
/// Largest datagram accepted (RFC 6762 §17).
pub const MAX_RECEIVE_LEN: usize = 9000;
/// Default largest datagram sent: fits a 1,500-byte MTU with IPv6 and UDP headers.
pub const DEFAULT_MAX_SEND_LEN: usize = 1440;
/// TTL of host address and SRV records (RFC 6762 §10).
pub const HOST_TTL: u32 = 120;
/// TTL of PTR, TXT and NSEC records (RFC 6762 §10).
pub const OTHER_TTL: u32 = 4500;

const PROBE_COUNT: u8 = 3;
const PROBE_INTERVAL_MS: u64 = 250;
const PROBE_MAX_DELAY_MS: u64 = 250;
const PROBE_LOST_DELAY_MS: u64 = 1000;
const CONFLICT_RATE_COUNT: usize = 15;
const CONFLICT_RATE_WINDOW_MS: u64 = 10_000;
const CONFLICT_RATE_DELAY_MS: u64 = 5000;
const ANNOUNCE_COUNT: u8 = 2;
const ANNOUNCE_INTERVAL_MS: u64 = 1000;
const RESPONSE_DELAY_MS: (u64, u64) = (20, 120);
const TRUNCATED_DELAY_MS: (u64, u64) = (400, 500);
const MULTICAST_INTERVAL_MS: u64 = 1000;
const PROBE_DEFENSE_INTERVAL_MS: u64 = 250;
const LEGACY_TTL: u32 = 10;
const QUERY_DELAY_MS: (u64, u64) = (20, 120);
const QUERY_MIN_INTERVAL_MS: u64 = 1000;
const QUERY_MAX_INTERVAL_MS: u64 = 3_600_000;
const OWN_ECHO_MS: u64 = 100;
const GOODBYE_LINGER_MS: u64 = 1000;
const REFRESH_STEPS: u8 = 4;

/// Who registered a record: one Thread network's advertising proxy, its border agent, the
/// border router. Opaque to this module; registrations are keyed by owner and name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Owner(pub u32);

/// What to do when a name is found to be taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    /// Pick the next name (`Name (2)`, `host-2`) and probe again ([`Event::Renamed`]).
    Rename,
    /// Withdraw the registration and report it ([`Event::Conflict`]); registering it again
    /// probes again.
    Report,
}

/// A host or a service instance registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A host name with addresses.
    Host,
    /// A service instance.
    Service,
}

/// Where a registration is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegState {
    /// Its name is being probed.
    Probing,
    /// Its name is ours and its records are published.
    Registered,
    /// Its name is taken ([`ConflictPolicy::Report`]); nothing is published.
    Conflict,
}

/// An address family (which socket).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// IPv4, 224.0.0.251.
    V4,
    /// IPv6, ff02::fb.
    V6,
}

/// Where to send a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    /// The mDNS group of a family, port 5353.
    Multicast(Family),
    /// One host (answers to QU questions and legacy queries).
    Unicast(SocketAddr),
}

/// A datagram to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transmit {
    /// Where.
    pub to: Destination,
    /// The mDNS message.
    pub data: Vec<u8>,
}

/// Settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// Send on IPv4.
    pub ipv4: bool,
    /// Send on IPv6.
    pub ipv6: bool,
    /// Largest datagram sent.
    pub max_send_len: usize,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            ipv4: true,
            ipv6: true,
            max_send_len: DEFAULT_MAX_SEND_LEN,
        }
    }
}

/// A host to publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSpec {
    /// Full name, e.g. `ot1234.local.`.
    pub name: Name,
    /// Addresses (A and AAAA records).
    pub addresses: Vec<IpAddr>,
    /// TTL of the address records.
    pub ttl: u32,
    /// On conflict.
    pub policy: ConflictPolicy,
}

impl HostSpec {
    /// A host with the default TTL and [`ConflictPolicy::Rename`].
    pub fn new(name: Name, addresses: Vec<IpAddr>) -> HostSpec {
        HostSpec {
            name,
            addresses,
            ttl: HOST_TTL,
            policy: ConflictPolicy::Rename,
        }
    }
}

/// A service instance to publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    /// Instance label (UTF-8), e.g. `Living Room`.
    pub instance: Vec<u8>,
    /// Service type, e.g. `_matter._tcp.local.`.
    pub service_type: Name,
    /// Subtype labels, e.g. `_L3840`.
    pub subtypes: Vec<Vec<u8>>,
    /// SRV target host, e.g. `ot1234.local.`.
    pub host: Name,
    /// SRV port.
    pub port: u16,
    /// SRV priority.
    pub priority: u16,
    /// SRV weight.
    pub weight: u16,
    /// TXT data in wire form; empty is published as one empty string.
    pub txt: Vec<u8>,
    /// TTL of the SRV record.
    pub srv_ttl: u32,
    /// TTL of the TXT and PTR records.
    pub other_ttl: u32,
    /// On conflict.
    pub policy: ConflictPolicy,
}

impl ServiceSpec {
    /// A service with default TTLs, no subtypes, priority and weight 0, an empty TXT and
    /// [`ConflictPolicy::Rename`].
    pub fn new(instance: &[u8], service_type: Name, host: Name, port: u16) -> ServiceSpec {
        ServiceSpec {
            instance: instance.to_vec(),
            service_type,
            subtypes: Vec::new(),
            host,
            port,
            priority: 0,
            weight: 0,
            txt: Vec::new(),
            srv_ttl: HOST_TTL,
            other_ttl: OTHER_TTL,
            policy: ConflictPolicy::Rename,
        }
    }

    /// The full instance name the spec asks for.
    pub fn instance_name(&self) -> Result<Name, Error> {
        self.service_type
            .prepend(&self.instance)
            .map_err(|_| Error::BadName)
    }
}

/// Why a call was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// [`MAX_PUBLISHED_RECORDS`] would be passed.
    Full,
    /// A name or label is invalid or too long.
    BadName,
    /// A host without addresses (unregister it instead).
    NoAddresses,
    /// [`MAX_QUESTIONS`] or [`MAX_SUBSCRIPTIONS`] reached.
    TooManyQueries,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Full => "too many published records",
            Error::BadName => "bad name",
            Error::NoAddresses => "host without addresses",
            Error::TooManyQueries => "too many queries",
        })
    }
}

impl std::error::Error for Error {}

/// A subscription made by [`Mdns::browse`], [`Mdns::resolve_service`] or
/// [`Mdns::resolve_host`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QueryId(pub u32);

/// What happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A registration's name was probed and is now published under `name`.
    Registered {
        /// Its owner.
        owner: Owner,
        /// Host or service.
        kind: Kind,
        /// The name it was registered with (its key).
        requested: Name,
        /// The name it is published under.
        name: Name,
    },
    /// A registration's name is taken; it is withdrawn ([`ConflictPolicy::Report`]).
    Conflict {
        /// Its owner.
        owner: Owner,
        /// Host or service.
        kind: Kind,
        /// The name it was registered with.
        requested: Name,
        /// The name that is taken.
        name: Name,
    },
    /// A registration's name was taken and it now probes `new` ([`ConflictPolicy::Rename`]).
    Renamed {
        /// Its owner.
        owner: Owner,
        /// Host or service.
        kind: Kind,
        /// The name it was registered with.
        requested: Name,
        /// The name given up.
        old: Name,
        /// The name now probed.
        new: Name,
    },
    /// A browsed service type has a new instance.
    ServiceFound {
        /// Service type (`_matter._tcp.local.`).
        service_type: Name,
        /// Full instance name.
        instance: Name,
    },
    /// An instance of a browsed service type went away.
    ServiceLost {
        /// Service type.
        service_type: Name,
        /// Full instance name.
        instance: Name,
    },
    /// A resolved service's SRV or TXT appeared or changed ([`Mdns::service_info`]).
    ServiceResolved {
        /// Full instance name.
        instance: Name,
    },
    /// A resolved service's SRV went away.
    ServiceUnresolved {
        /// Full instance name.
        instance: Name,
    },
    /// A resolved host's addresses changed and it has some ([`Mdns::host_addresses`]).
    HostResolved {
        /// Full host name.
        name: Name,
    },
    /// A resolved host has no addresses left.
    HostLost {
        /// Full host name.
        name: Name,
    },
}

/// A resolved service instance, from the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedService {
    /// SRV target.
    pub host: Name,
    /// SRV port.
    pub port: u16,
    /// SRV priority.
    pub priority: u16,
    /// SRV weight.
    pub weight: u16,
    /// SRV TTL left, seconds.
    pub ttl: u32,
    /// TXT data and its TTL left, if cached.
    pub txt: Option<(Vec<u8>, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Probing { sent: u8, next_ms: u64 },
    Announcing { sent: u8, next_ms: u64 },
    Registered,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Spec {
    Host(HostSpec),
    Service(ServiceSpec),
}

#[derive(Debug, Clone)]
struct Published {
    record: Record,
    unique: bool,
    last_multicast: [Option<u64>; 2],
    pending: [Option<u64>; 2],
    /// Who asked for the pending answer, while only one querier did (for known answers in
    /// continuation packets, RFC 6762 §7.2).
    pending_for: [Option<IpAddr>; 2],
}

#[derive(Debug, Clone)]
struct Entry {
    owner: Owner,
    kind: Kind,
    requested: Name,
    name: Name,
    spec: Spec,
    state: State,
    records: Vec<Published>,
    announced: bool,
    /// When a negative answer (NSEC) for this name was last multicast, per family.
    nsec_multicast: [Option<u64>; 2],
}

impl Entry {
    fn policy(&self) -> ConflictPolicy {
        match &self.spec {
            Spec::Host(h) => h.policy,
            Spec::Service(s) => s.policy,
        }
    }

    fn live(&self) -> bool {
        matches!(self.state, State::Announcing { .. } | State::Registered)
    }

    fn reg_state(&self) -> RegState {
        match self.state {
            State::Probing { .. } => RegState::Probing,
            State::Announcing { .. } | State::Registered => RegState::Registered,
            State::Conflict => RegState::Conflict,
        }
    }

    fn unique_records(&self) -> impl Iterator<Item = &Record> {
        self.records.iter().filter(|p| p.unique).map(|p| &p.record)
    }

    fn nsec(&self, legacy: bool) -> Record {
        let mut types: Vec<u16> = self
            .unique_records()
            .filter(|r| r.name == self.name)
            .map(Record::rtype)
            .collect();
        types.sort_unstable();
        types.dedup();
        Record {
            cache_flush: !legacy,
            ..Record::new(
                self.name.clone(),
                if legacy { LEGACY_TTL } else { OTHER_TTL },
                RData::Nsec(Nsec {
                    next: self.name.clone(),
                    types,
                }),
            )
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubKind {
    Browse,
    Service,
    Host,
}

impl SubKind {
    fn types(self) -> &'static [u16] {
        match self {
            SubKind::Browse => &[rtype::PTR],
            SubKind::Service => &[rtype::SRV, rtype::TXT],
            SubKind::Host => &[rtype::AAAA, rtype::A],
        }
    }
}

#[derive(Debug, Clone)]
struct Subscription {
    id: QueryId,
    kind: SubKind,
    name: Name,
}

#[derive(Debug, Clone)]
struct Asked {
    name: Name,
    qtype: u16,
    refs: u16,
    next_ms: u64,
    interval_ms: u64,
    last_sent_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct Cached {
    record: Record,
    received_ms: u64,
    expire_ms: u64,
    refresh_ms: u64,
    refresh_step: u8,
    wanted: bool,
}

impl Cached {
    fn remaining_secs(&self, now_ms: u64) -> u32 {
        u32::try_from(self.expire_ms.saturating_sub(now_ms) / 1000).unwrap_or(u32::MAX)
    }
}

/// The mDNS responder and querier.
#[derive(Debug)]
pub struct Mdns {
    config: Config,
    rng: u64,
    /// Registrations; their records count against [`MAX_PUBLISHED_RECORDS`].
    entries: Vec<Entry>,
    published: usize,
    /// Times of recent conflicts, at most [`CONFLICT_RATE_COUNT`] (RFC 6762 §8.1 rate limit).
    conflicts: VecDeque<u64>,
    /// At most [`MAX_QUESTIONS`].
    questions: Vec<Asked>,
    /// At most [`MAX_SUBSCRIPTIONS`].
    subs: Vec<Subscription>,
    next_sub: u32,
    /// At most [`MAX_CACHE`].
    cache: Vec<Cached>,
    /// At most [`MAX_EVENTS`].
    events: VecDeque<Event>,
    /// At most [`MAX_TRANSMITS`].
    transmits: VecDeque<Transmit>,
    events_dropped: u64,
    transmits_dropped: u64,
}

fn family_index(f: Family) -> usize {
    match f {
        Family::V4 => 0,
        Family::V6 => 1,
    }
}

fn family_of(addr: &SocketAddr) -> Family {
    match addr.ip() {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(a) if a.to_ipv4_mapped().is_some() => Family::V4,
        IpAddr::V6(_) => Family::V6,
    }
}

/// `_services._dns-sd._udp.<domain>` for a service type `_x._tcp.<domain>`.
fn enumeration_name(service_type: &Name) -> Option<Name> {
    let domain = service_type.skip_labels(2)?;
    Name::from_labels(["_services", "_dns-sd", "_udp"])
        .ok()?
        .join(&domain)
        .ok()
}

/// The next name after a conflict: `Name (2)`, `Name (3)` for instances, `host-2` for hosts.
fn next_label(label: &[u8], kind: Kind) -> Vec<u8> {
    let text = String::from_utf8_lossy(label).into_owned();
    let (base, number) = match kind {
        Kind::Service => match text.strip_suffix(')').and_then(|t| t.rsplit_once(" (")) {
            Some((base, n)) if n.parse::<u32>().is_ok_and(|n| n >= 2) => {
                (base.to_string(), n.parse::<u32>().unwrap_or(1))
            }
            _ => (text.clone(), 1),
        },
        Kind::Host => match text.rsplit_once('-') {
            Some((base, n)) if !base.is_empty() && n.parse::<u32>().is_ok_and(|n| n >= 2) => {
                (base.to_string(), n.parse::<u32>().unwrap_or(1))
            }
            _ => (text.clone(), 1),
        },
    };
    let suffix = match kind {
        Kind::Service => format!(" ({})", number.saturating_add(1)),
        Kind::Host => format!("-{}", number.saturating_add(1)),
    };
    let mut base = base;
    while base.len() + suffix.len() > MAX_LABEL_LEN {
        base.pop();
    }
    let mut out = base.into_bytes();
    out.extend_from_slice(suffix.as_bytes());
    out
}

fn build_records(name: &Name, spec: &Spec, target: &Name) -> Result<Vec<Published>, Error> {
    let published = |record: Record, unique: bool| Published {
        record: Record {
            cache_flush: unique,
            ..record
        },
        unique,
        last_multicast: [None; 2],
        pending: [None; 2],
        pending_for: [None; 2],
    };
    let mut out = Vec::new();
    match spec {
        Spec::Host(h) => {
            for a in &h.addresses {
                let data = match a {
                    IpAddr::V4(v4) => RData::A(*v4),
                    IpAddr::V6(v6) => RData::Aaaa(*v6),
                };
                out.push(published(Record::new(name.clone(), h.ttl, data), true));
            }
        }
        Spec::Service(s) => {
            let srv = Srv {
                priority: s.priority,
                weight: s.weight,
                port: s.port,
                target: target.clone(),
            };
            out.push(published(
                Record::new(name.clone(), s.srv_ttl, RData::Srv(srv)),
                true,
            ));
            let txt = if s.txt.is_empty() { vec![0] } else { s.txt.clone() };
            out.push(published(
                Record::new(name.clone(), s.other_ttl, RData::Txt(txt)),
                true,
            ));
            out.push(published(
                Record::new(s.service_type.clone(), s.other_ttl, RData::Ptr(name.clone())),
                false,
            ));
            for sub in &s.subtypes {
                let sub_name = s
                    .service_type
                    .prepend(b"_sub")
                    .and_then(|n| n.prepend(sub))
                    .map_err(|_| Error::BadName)?;
                out.push(published(
                    Record::new(sub_name, s.other_ttl, RData::Ptr(name.clone())),
                    false,
                ));
            }
            let enumeration = enumeration_name(&s.service_type).ok_or(Error::BadName)?;
            out.push(published(
                Record::new(enumeration, s.other_ttl, RData::Ptr(s.service_type.clone())),
                false,
            ));
        }
    }
    Ok(out)
}

/// Byte-wise comparison for simultaneous probe tie-breaking (RFC 6762 §8.2): class, type,
/// then data in uncompressed form, over the sorted record sets.
fn compare_record_sets(ours: &[Record], theirs: &[Record]) -> std::cmp::Ordering {
    let key = |r: &Record| (r.class, r.rtype(), r.data.to_canonical());
    let mut a: Vec<_> = ours.iter().map(key).collect();
    let mut b: Vec<_> = theirs.iter().map(key).collect();
    a.sort();
    b.sort();
    a.cmp(&b)
}

impl Mdns {
    /// A responder and querier with `config`; `seed` starts the generator of random delays
    /// (take it from the system's random source, so that hosts differ).
    pub fn new(config: Config, seed: u64) -> Mdns {
        Mdns {
            config,
            rng: seed | 1,
            entries: Vec::new(),
            published: 0,
            conflicts: VecDeque::new(),
            questions: Vec::new(),
            subs: Vec::new(),
            next_sub: 1,
            cache: Vec::new(),
            events: VecDeque::new(),
            transmits: VecDeque::new(),
            events_dropped: 0,
            transmits_dropped: 0,
        }
    }

    fn random(&mut self, (lo, hi): (u64, u64)) -> u64 {
        // xorshift64*: delays need spread, not secrecy.
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        let r = self.rng.wrapping_mul(0x2545_f491_4f6c_dd1d);
        lo + r % (hi - lo + 1)
    }

    fn families(&self) -> impl Iterator<Item = Family> + use<> {
        let v4 = self.config.ipv4.then_some(Family::V4);
        let v6 = self.config.ipv6.then_some(Family::V6);
        v4.into_iter().chain(v6)
    }

    fn push_event(&mut self, event: Event) {
        // One packet often changes several records of one name: report it once.
        if self.events.back() == Some(&event) {
            return;
        }
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
            self.events_dropped += 1;
        }
        self.events.push_back(event);
    }

    fn push_transmit(&mut self, to: Destination, data: Vec<u8>) {
        if self.transmits.len() >= MAX_TRANSMITS {
            self.transmits_dropped += 1;
            return;
        }
        self.transmits.push_back(Transmit { to, data });
    }

    /// The next datagram to send.
    pub fn poll_transmit(&mut self) -> Option<Transmit> {
        self.transmits.pop_front()
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Events dropped because the queue was full.
    pub fn events_dropped(&self) -> u64 {
        self.events_dropped
    }

    /// Datagrams dropped because the queue was full.
    pub fn transmits_dropped(&self) -> u64 {
        self.transmits_dropped
    }

    /// Records published now (counted against [`MAX_PUBLISHED_RECORDS`]).
    pub fn published_records(&self) -> usize {
        self.published
    }

    /// Records cached now.
    pub fn cached_records(&self) -> usize {
        self.cache.len()
    }

    // ------------------------------------------------------------------------------------
    // Responder: registrations.

    fn find(&self, owner: Owner, kind: Kind, requested: &Name) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.owner == owner && e.kind == kind && e.requested == *requested)
    }

    fn taken_locally(&self, name: &Name, except: Option<usize>) -> bool {
        self.entries
            .iter()
            .enumerate()
            .any(|(i, e)| Some(i) != except && e.state != State::Conflict && e.name == *name)
    }

    fn srv_target(&self, owner: Owner, host: &Name) -> Name {
        let own = self
            .entries
            .iter()
            .find(|e| e.kind == Kind::Host && e.owner == owner && e.requested == *host);
        let other = || {
            self.entries
                .iter()
                .find(|e| e.kind == Kind::Host && e.requested == *host && e.name == e.requested)
        };
        own.or_else(other)
            .map(|e| e.name.clone())
            .unwrap_or_else(|| host.clone())
    }

    /// Publishes a host, or updates a host this owner registered under the same name. Returns
    /// where the registration is; [`Event::Registered`] follows when probing ends.
    pub fn register_host(&mut self, owner: Owner, spec: HostSpec, now_ms: u64) -> Result<RegState, Error> {
        if spec.addresses.is_empty() {
            return Err(Error::NoAddresses);
        }
        let requested = spec.name.clone();
        self.register(owner, Kind::Host, requested, Spec::Host(spec), now_ms)
    }

    /// Publishes a service instance, or updates one this owner registered under the same
    /// instance name.
    pub fn register_service(
        &mut self,
        owner: Owner,
        spec: ServiceSpec,
        now_ms: u64,
    ) -> Result<RegState, Error> {
        let requested = spec.instance_name()?;
        enumeration_name(&spec.service_type).ok_or(Error::BadName)?;
        self.register(owner, Kind::Service, requested, Spec::Service(spec), now_ms)
    }

    fn register(
        &mut self,
        owner: Owner,
        kind: Kind,
        requested: Name,
        spec: Spec,
        now_ms: u64,
    ) -> Result<RegState, Error> {
        if let Some(index) = self.find(owner, kind, &requested) {
            return self.update(index, spec, now_ms);
        }
        let target = match &spec {
            Spec::Service(s) => self.srv_target(owner, &s.host),
            Spec::Host(_) => Name::root(),
        };
        let records = build_records(&requested, &spec, &target)?;
        if self.published + records.len() > MAX_PUBLISHED_RECORDS {
            return Err(Error::Full);
        }
        self.published += records.len();
        let delay = self.random((0, PROBE_MAX_DELAY_MS));
        self.entries.push(Entry {
            owner,
            kind,
            requested: requested.clone(),
            name: requested.clone(),
            spec,
            state: State::Probing {
                sent: 0,
                next_ms: now_ms + delay,
            },
            records,
            announced: false,
            nsec_multicast: [None; 2],
        });
        let index = self.entries.len() - 1;
        if self.taken_locally(&requested, Some(index)) {
            self.conflict(index, now_ms);
        }
        if kind == Kind::Host {
            self.retarget_services(now_ms);
        }
        Ok(self
            .entries
            .get(index)
            .map(Entry::reg_state)
            .unwrap_or(RegState::Conflict))
    }

    fn update(&mut self, index: usize, spec: Spec, now_ms: u64) -> Result<RegState, Error> {
        let entry = &self.entries[index];
        if entry.spec == spec {
            if entry.state == State::Conflict {
                self.restart_probing(index, now_ms);
            }
            return Ok(self.entries[index].reg_state());
        }
        let target = match &spec {
            Spec::Service(s) => self.srv_target(entry.owner, &s.host),
            Spec::Host(_) => Name::root(),
        };
        let records = build_records(&entry.name, &spec, &target)?;
        if self.published - entry.records.len() + records.len() > MAX_PUBLISHED_RECORDS {
            return Err(Error::Full);
        }
        self.published = self.published - entry.records.len() + records.len();
        let entry = &mut self.entries[index];
        entry.spec = spec;
        let old = std::mem::replace(&mut entry.records, records);
        // Rate limits carry over for records that did not change.
        for p in &mut entry.records {
            if let Some(o) = old.iter().find(|o| o.record.same_data(&p.record)) {
                p.last_multicast = o.last_multicast;
            }
        }
        match entry.state {
            State::Conflict => self.restart_probing(index, now_ms),
            State::Probing { .. } => {}
            State::Announcing { .. } | State::Registered => self.records_changed(index, &old, now_ms),
        }
        Ok(self.entries[index].reg_state())
    }

    /// After the records of a published entry changed: goodbye to the ones gone, announce the
    /// new set (RFC 6762 §8.4: no new probe).
    fn records_changed(&mut self, index: usize, old: &[Published], now_ms: u64) {
        let gone: Vec<Record> = old
            .iter()
            .filter(|o| {
                !self.entries[index]
                    .records
                    .iter()
                    .any(|p| p.record.same_data(&o.record))
            })
            .map(|o| o.record.clone())
            .collect();
        self.goodbye(gone, now_ms);
        self.entries[index].state = State::Announcing {
            sent: 0,
            next_ms: now_ms,
        };
    }

    /// Records whose SRV target is a host registered here follow its current name.
    fn retarget_services(&mut self, now_ms: u64) {
        for index in 0..self.entries.len() {
            let entry = &self.entries[index];
            let Spec::Service(spec) = &entry.spec else {
                continue;
            };
            let target = self.srv_target(entry.owner, &spec.host);
            let current = entry.records.iter().find_map(|p| match &p.record.data {
                RData::Srv(s) => Some(&s.target),
                _ => None,
            });
            if current == Some(&target) {
                continue;
            }
            let Ok(records) = build_records(&entry.name, &entry.spec, &target) else {
                continue;
            };
            let old = std::mem::replace(&mut self.entries[index].records, records);
            if self.entries[index].live() {
                self.records_changed(index, &old, now_ms);
            }
        }
    }

    /// Removes a host this owner registered (goodbye if it was announced).
    pub fn unregister_host(&mut self, owner: Owner, name: &Name, now_ms: u64) -> bool {
        match self.find(owner, Kind::Host, name) {
            Some(index) => {
                self.remove(index, now_ms);
                self.retarget_services(now_ms);
                true
            }
            None => false,
        }
    }

    /// Removes a service this owner registered, by the instance name it asked for.
    pub fn unregister_service(&mut self, owner: Owner, instance: &Name, now_ms: u64) -> bool {
        match self.find(owner, Kind::Service, instance) {
            Some(index) => {
                self.remove(index, now_ms);
                true
            }
            None => false,
        }
    }

    /// Removes everything an owner registered.
    pub fn unregister_owner(&mut self, owner: Owner, now_ms: u64) {
        while let Some(index) = self.entries.iter().position(|e| e.owner == owner) {
            self.remove(index, now_ms);
        }
        self.retarget_services(now_ms);
    }

    fn remove(&mut self, index: usize, now_ms: u64) {
        let entry = self.entries.remove(index);
        self.published -= entry.records.len();
        if entry.announced && entry.state != State::Conflict {
            self.goodbye(entry.records.into_iter().map(|p| p.record).collect(), now_ms);
        }
    }

    /// Where a host registration is.
    pub fn host_state(&self, owner: Owner, name: &Name) -> Option<RegState> {
        self.find(owner, Kind::Host, name)
            .map(|i| self.entries[i].reg_state())
    }

    /// Where a service registration is, by the instance name it asked for.
    pub fn service_state(&self, owner: Owner, instance: &Name) -> Option<RegState> {
        self.find(owner, Kind::Service, instance)
            .map(|i| self.entries[i].reg_state())
    }

    /// The name a registration is published (or probed) under, after any renames.
    pub fn current_name(&self, owner: Owner, kind: Kind, requested: &Name) -> Option<&Name> {
        self.find(owner, kind, requested).map(|i| &self.entries[i].name)
    }

    fn restart_probing(&mut self, index: usize, now_ms: u64) {
        let delay = if self.conflicts.len() >= CONFLICT_RATE_COUNT {
            CONFLICT_RATE_DELAY_MS
        } else {
            self.random((0, PROBE_MAX_DELAY_MS))
        };
        self.entries[index].state = State::Probing {
            sent: 0,
            next_ms: now_ms + delay,
        };
    }

    fn note_conflict(&mut self, now_ms: u64) {
        while self
            .conflicts
            .front()
            .is_some_and(|&t| t + CONFLICT_RATE_WINDOW_MS <= now_ms)
        {
            self.conflicts.pop_front();
        }
        if self.conflicts.len() >= CONFLICT_RATE_COUNT {
            self.conflicts.pop_front();
        }
        self.conflicts.push_back(now_ms);
    }

    /// The entry's name is taken.
    fn conflict(&mut self, index: usize, now_ms: u64) {
        let entry = &self.entries[index];
        match entry.state {
            State::Conflict => return,
            State::Announcing { .. } | State::Registered if !self.taken_locally(&entry.name, Some(index)) => {
                // RFC 6762 §9: probe again; a real conflict will then rename or withdraw it.
                self.restart_probing(index, now_ms);
                return;
            }
            _ => {}
        }
        self.note_conflict(now_ms);
        let entry = &self.entries[index];
        let (owner, kind, requested, old_name) = (
            entry.owner,
            entry.kind,
            entry.requested.clone(),
            entry.name.clone(),
        );
        if entry.announced {
            let records: Vec<Record> = entry.records.iter().map(|p| p.record.clone()).collect();
            self.goodbye(records, now_ms);
            self.entries[index].announced = false;
        }
        match self.entries[index].policy() {
            ConflictPolicy::Report => {
                self.entries[index].state = State::Conflict;
                self.push_event(Event::Conflict {
                    owner,
                    kind,
                    requested,
                    name: old_name,
                });
            }
            ConflictPolicy::Rename => {
                let mut name = old_name.clone();
                let mut tries = 0;
                loop {
                    tries += 1;
                    let label = name.first_label().unwrap_or_default();
                    let next = next_label(label, kind);
                    let Some(parent) = name.parent() else { break };
                    let Ok(candidate) = parent.prepend(&next) else {
                        break;
                    };
                    name = candidate;
                    if !self.taken_locally(&name, Some(index)) || tries > 100 {
                        break;
                    }
                }
                let target = match &self.entries[index].spec {
                    Spec::Service(s) => self.srv_target(owner, &s.host),
                    Spec::Host(_) => Name::root(),
                };
                match build_records(&name, &self.entries[index].spec, &target) {
                    Ok(records) if records.len() == self.entries[index].records.len() => {
                        let entry = &mut self.entries[index];
                        entry.records = records;
                        entry.name = name.clone();
                        self.restart_probing(index, now_ms);
                        self.push_event(Event::Renamed {
                            owner,
                            kind,
                            requested,
                            old: old_name,
                            new: name,
                        });
                        if kind == Kind::Host {
                            self.retarget_services(now_ms);
                        }
                    }
                    _ => {
                        self.entries[index].state = State::Conflict;
                        self.push_event(Event::Conflict {
                            owner,
                            kind,
                            requested,
                            name: old_name,
                        });
                    }
                }
            }
        }
    }

    /// Multicasts goodbyes (TTL 0) for records no other registration still publishes.
    fn goodbye(&mut self, records: Vec<Record>, now_ms: u64) {
        let records: Vec<Record> = records
            .into_iter()
            .filter(|r| {
                !self
                    .entries
                    .iter()
                    .any(|e| e.live() && e.records.iter().any(|p| p.record.same_data(r)))
            })
            .map(|r| Record {
                ttl: 0,
                cache_flush: false,
                ..r
            })
            .collect();
        if records.is_empty() {
            return;
        }
        for family in self.families() {
            self.send_records(Destination::Multicast(family), &records, &[], None);
        }
        self.cache_records(&records, now_ms);
    }

    // ------------------------------------------------------------------------------------
    // Sending.

    /// Writes answers (and additionals where they fit) into as many datagrams as needed and
    /// queues them. `legacy` is the query of a legacy unicast response (ID and questions
    /// echoed).
    fn send_records(
        &mut self,
        to: Destination,
        answers: &[Record],
        additionals: &[Record],
        legacy: Option<&Message>,
    ) {
        let header = Header {
            id: legacy.map_or(0, |m| m.header.id),
            response: true,
            authoritative: true,
            ..Header::default()
        };
        let limit = self.config.max_send_len;
        let mut next = 0;
        let mut packets = Vec::new();
        loop {
            let mut w = Writer::new(&header, limit);
            if let Some(query) = legacy {
                for q in &query.questions {
                    let _ = w.question(q);
                }
            }
            let start = next;
            while let Some(r) = answers.get(next) {
                if w.record(Section::Answer, r).is_err() {
                    break;
                }
                next += 1;
            }
            if next == start && next < answers.len() {
                // A record too big for any datagram: skip it.
                next += 1;
                continue;
            }
            if next >= answers.len() {
                for r in additionals {
                    if answers.iter().any(|a| a.same_data(r)) {
                        continue;
                    }
                    let _ = w.record(Section::Additional, r);
                }
            }
            if !w.is_empty() {
                packets.push(w.finish());
            }
            if next >= answers.len() {
                break;
            }
        }
        for p in packets {
            self.push_transmit(to, p);
        }
    }

    // ------------------------------------------------------------------------------------
    // Receiving.

    /// Handles a datagram received from `from` on the socket of `from`'s family.
    pub fn handle_packet(&mut self, from: SocketAddr, data: &[u8], now_ms: u64) {
        if data.len() > MAX_RECEIVE_LEN {
            return;
        }
        let Ok(msg) = Message::parse(data) else { return };
        // RFC 6762 §18.3, §18.11: other opcodes and response codes are ignored.
        if msg.header.opcode != opcode::QUERY || msg.header.rcode.0 != 0 {
            return;
        }
        let family = family_of(&from);
        if msg.header.response {
            // §11: responses come from port 5353 (we send no legacy queries).
            if from.port() == PORT {
                self.process_response(&msg, family, now_ms);
            }
        } else {
            self.process_query(&msg, from, family, now_ms);
        }
    }

    fn process_response(&mut self, msg: &Message, family: Family, now_ms: u64) {
        let records: Vec<&Record> = msg
            .answers
            .iter()
            .chain(msg.additionals.iter())
            .filter(|r| r.class == class::IN)
            .collect();
        // Conflicts (RFC 6762 §9).
        let mut conflicted = Vec::new();
        for r in records.iter().filter(|r| r.ttl > 0) {
            for (index, e) in self.entries.iter().enumerate() {
                if e.state == State::Conflict || e.name != r.name || conflicted.contains(&index) {
                    continue;
                }
                if e.records.iter().any(|p| p.record.same_data(r)) {
                    continue;
                }
                let probing = matches!(e.state, State::Probing { .. });
                let same_type = e.unique_records().any(|u| u.rtype() == r.rtype());
                if (probing && r.rtype() != rtype::NSEC) || same_type {
                    conflicted.push(index);
                }
            }
        }
        // Handle from the last index so earlier indexes stay valid.
        conflicted.sort_unstable();
        for index in conflicted.into_iter().rev() {
            self.conflict(index, now_ms);
        }
        // Duplicate answer suppression (§7.4).
        let fi = family_index(family);
        for e in &mut self.entries {
            for p in &mut e.records {
                if p.pending[fi].is_some()
                    && records
                        .iter()
                        .any(|r| r.same_data(&p.record) && r.ttl >= p.record.ttl / 2)
                {
                    p.pending[fi] = None;
                }
            }
        }
        let owned: Vec<Record> = records.into_iter().cloned().collect();
        self.cache_records(&owned, now_ms);
    }

    fn process_query(&mut self, msg: &Message, from: SocketAddr, family: Family, now_ms: u64) {
        let fi = family_index(family);
        let legacy = from.port() != PORT;
        let known = &msg.answers;
        let is_probe = !msg.authorities.is_empty();

        // Simultaneous probe tie-breaking (§8.2).
        if is_probe && !legacy {
            for q in &msg.questions {
                let theirs: Vec<Record> = msg
                    .authorities
                    .iter()
                    .filter(|r| r.name == q.name && r.class == class::IN)
                    .cloned()
                    .collect();
                if theirs.is_empty() {
                    continue;
                }
                for index in 0..self.entries.len() {
                    let e = &self.entries[index];
                    if !matches!(e.state, State::Probing { .. }) || e.name != q.name {
                        continue;
                    }
                    let ours: Vec<Record> =
                        e.unique_records().filter(|r| r.name == e.name).cloned().collect();
                    if compare_record_sets(&ours, &theirs) == std::cmp::Ordering::Less {
                        self.entries[index].state = State::Probing {
                            sent: 0,
                            next_ms: now_ms + PROBE_LOST_DELAY_MS,
                        };
                    }
                }
            }
        }

        // Duplicate question suppression for our own questions (§7.3).
        for q in msg.questions.iter().filter(|q| !q.unicast_response) {
            let Some(qi) = self
                .questions
                .iter()
                .position(|x| x.name == q.name && x.qtype == q.qtype)
            else {
                continue;
            };
            let ours = self.known_answers(&q.name, q.qtype, now_ms);
            if !ours.iter().all(|o| known.iter().any(|k| k.same_data(o))) {
                continue;
            }
            let question = &mut self.questions[qi];
            if question.last_sent_ms.is_none_or(|t| now_ms >= t + OWN_ECHO_MS) && question.next_ms > now_ms {
                question.last_sent_ms = Some(now_ms);
                question.next_ms = now_ms + question.interval_ms;
                question.interval_ms = (question.interval_ms * 2).min(QUERY_MAX_INTERVAL_MS);
            }
        }

        // A continuation of known answers (§7.2) withdraws answers pending for that querier.
        if msg.questions.is_empty() {
            for e in &mut self.entries {
                for p in &mut e.records {
                    if p.pending[fi].is_some()
                        && p.pending_for[fi] == Some(from.ip())
                        && known
                            .iter()
                            .any(|k| k.same_data(&p.record) && k.ttl >= p.record.ttl / 2)
                    {
                        p.pending[fi] = None;
                    }
                }
            }
            return;
        }

        // Answers.
        let mut answers: Vec<(usize, usize, bool)> = Vec::new();
        let mut negative: Vec<usize> = Vec::new();
        for q in &msg.questions {
            if q.qclass != class::IN && q.qclass != class::ANY {
                continue;
            }
            for (ei, e) in self.entries.iter().enumerate() {
                if !e.live() {
                    continue;
                }
                let mut matched_name = false;
                for (ri, p) in e.records.iter().enumerate() {
                    if p.record.name != q.name {
                        continue;
                    }
                    matched_name = true;
                    if q.qtype != rtype::ANY && q.qtype != p.record.rtype() {
                        continue;
                    }
                    if known
                        .iter()
                        .any(|k| k.same_data(&p.record) && k.ttl >= p.record.ttl / 2)
                    {
                        continue;
                    }
                    if answers
                        .iter()
                        .any(|&(e2, r2, _)| self.entries[e2].records[r2].record.same_data(&p.record))
                    {
                        continue;
                    }
                    answers.push((ei, ri, q.unicast_response));
                }
                // §6.1: a name of ours without the asked type.
                let has_type = e
                    .unique_records()
                    .any(|r| r.name == q.name && (q.qtype == rtype::ANY || r.rtype() == q.qtype));
                if matched_name && e.name == q.name && !has_type && !negative.contains(&ei) {
                    negative.push(ei);
                }
            }
        }
        if answers.is_empty() && negative.is_empty() {
            return;
        }

        if legacy {
            let mut out: Vec<Record> = answers
                .iter()
                .map(|&(e, r, _)| {
                    let rec = &self.entries[e].records[r].record;
                    Record {
                        ttl: rec.ttl.min(LEGACY_TTL),
                        cache_flush: false,
                        ..rec.clone()
                    }
                })
                .collect();
            let plain: Vec<(usize, usize)> = answers.iter().map(|&(e, r, _)| (e, r)).collect();
            let mut extra = self.additionals(&plain, &negative, known, true);
            for r in &mut extra {
                r.ttl = r.ttl.min(LEGACY_TTL);
                r.cache_flush = false;
            }
            if out.is_empty() {
                std::mem::swap(&mut out, &mut extra);
            }
            self.send_records(Destination::Unicast(from), &out, &extra, Some(msg));
            return;
        }

        // Unicast for QU questions when the record was multicast within a quarter of its TTL.
        let mut unicast = Vec::new();
        let mut immediate = Vec::new();
        let mut delayed = Vec::new();
        for &(e, r, qu) in &answers {
            let p = &self.entries[e].records[r];
            let recent = p.last_multicast[fi].is_some_and(|t| now_ms < t + u64::from(p.record.ttl) * 250);
            if qu && recent {
                unicast.push((e, r));
            } else if p.unique {
                immediate.push((e, r));
            } else {
                delayed.push((e, r));
            }
        }
        if !unicast.is_empty() {
            let out: Vec<Record> = unicast
                .iter()
                .map(|&(e, r)| self.entries[e].records[r].record.clone())
                .collect();
            let extra = self.additionals(&unicast, &[], known, false);
            self.send_records(Destination::Unicast(from), &out, &extra, None);
        }
        let min_interval = if is_probe {
            PROBE_DEFENSE_INTERVAL_MS
        } else {
            MULTICAST_INTERVAL_MS
        };
        immediate.retain(|&(e, r)| {
            self.entries[e].records[r].last_multicast[fi].is_none_or(|t| now_ms >= t + min_interval)
        });
        // A negative answer is a unique record too: at once, at most once a second.
        negative.retain(|&ei| self.entries[ei].nsec_multicast[fi].is_none_or(|t| now_ms >= t + min_interval));
        if !immediate.is_empty() || !negative.is_empty() {
            for &ei in &negative {
                self.entries[ei].nsec_multicast[fi] = Some(now_ms);
            }
            self.multicast_answers(family, &immediate, &negative, known, now_ms);
        }
        if !delayed.is_empty() {
            let range = if msg.header.truncated {
                TRUNCATED_DELAY_MS
            } else {
                RESPONSE_DELAY_MS
            };
            let at = now_ms + self.random(range);
            for (e, r) in delayed {
                let p = &mut self.entries[e].records[r];
                if p.last_multicast[fi].is_some_and(|t| now_ms < t + MULTICAST_INTERVAL_MS) {
                    continue;
                }
                p.pending_for[fi] = match (p.pending[fi], p.pending_for[fi]) {
                    (None, _) => Some(from.ip()),
                    (Some(_), Some(ip)) if ip == from.ip() => Some(ip),
                    _ => None,
                };
                p.pending[fi] = Some(p.pending[fi].map_or(at, |t| t.min(at)));
            }
        }
    }

    /// Additional records for a set of answers (RFC 6762 §6.2, RFC 6763 §12), with the NSEC
    /// of every name of ours in the response and of `negative` names.
    fn additionals(
        &self,
        answers: &[(usize, usize)],
        negative: &[usize],
        known: &[Record],
        legacy: bool,
    ) -> Vec<Record> {
        let live = |kind: Kind, name: &Name| {
            self.entries
                .iter()
                .position(|e| e.kind == kind && e.live() && e.name == *name)
        };
        let mut entries_in: Vec<usize> = negative.to_vec();
        let mut extra: Vec<(usize, usize)> = Vec::new();
        let add_entry =
            |ei: usize, extra: &mut Vec<(usize, usize)>, entries_in: &mut Vec<usize>, only: &[u16]| {
                for (ri, p) in self.entries[ei].records.iter().enumerate() {
                    if p.unique && only.contains(&p.record.rtype()) {
                        extra.push((ei, ri));
                    }
                }
                if !entries_in.contains(&ei) {
                    entries_in.push(ei);
                }
            };
        for &(ei, ri) in answers {
            let record = &self.entries[ei].records[ri].record;
            if self.entries[ei].records[ri].unique && !entries_in.contains(&ei) {
                entries_in.push(ei);
            }
            match &record.data {
                RData::Ptr(target) => {
                    if let Some(si) = live(Kind::Service, target) {
                        add_entry(si, &mut extra, &mut entries_in, &[rtype::SRV, rtype::TXT]);
                        let host = self.entries[si]
                            .records
                            .iter()
                            .find_map(|p| match &p.record.data {
                                RData::Srv(s) => Some(s.target.clone()),
                                _ => None,
                            });
                        if let Some(hi) = host.and_then(|h| live(Kind::Host, &h)) {
                            add_entry(hi, &mut extra, &mut entries_in, &[rtype::A, rtype::AAAA]);
                        }
                    }
                }
                RData::Srv(s) => {
                    if let Some(hi) = live(Kind::Host, &s.target) {
                        add_entry(hi, &mut extra, &mut entries_in, &[rtype::A, rtype::AAAA]);
                    }
                }
                RData::A(_) => add_entry(ei, &mut extra, &mut entries_in, &[rtype::AAAA]),
                RData::Aaaa(_) => add_entry(ei, &mut extra, &mut entries_in, &[rtype::A]),
                _ => {}
            }
        }
        let mut out: Vec<Record> = Vec::new();
        for (ei, ri) in extra {
            if answers.contains(&(ei, ri)) {
                continue;
            }
            let r = &self.entries[ei].records[ri].record;
            if known.iter().any(|k| k.same_data(r) && k.ttl >= r.ttl / 2)
                || out.iter().any(|o| o.same_data(r))
            {
                continue;
            }
            out.push(r.clone());
        }
        for ei in entries_in {
            let nsec = self.entries[ei].nsec(legacy);
            if !known.iter().any(|k| k.same_data(&nsec)) {
                out.push(nsec);
            }
        }
        out
    }

    fn multicast_answers(
        &mut self,
        family: Family,
        answers: &[(usize, usize)],
        negative: &[usize],
        known: &[Record],
        now_ms: u64,
    ) {
        let fi = family_index(family);
        let out: Vec<Record> = answers
            .iter()
            .map(|&(e, r)| self.entries[e].records[r].record.clone())
            .collect();
        let extra = self.additionals(answers, negative, known, false);
        let (out, extra) = if out.is_empty() {
            (extra, Vec::new())
        } else {
            (out, extra)
        };
        self.send_records(Destination::Multicast(family), &out, &extra, None);
        for &(e, r) in answers {
            let p = &mut self.entries[e].records[r];
            p.last_multicast[fi] = Some(now_ms);
            p.pending[fi] = None;
        }
        // Additional records sent are as good as multicast for the rate limit's purpose only if
        // answered; they are not marked.
        let mut local = out;
        local.extend(extra);
        self.cache_records(&local, now_ms);
    }

    // ------------------------------------------------------------------------------------
    // Timers.

    /// When [`Mdns::handle_timeout`] must next be called.
    pub fn next_timeout(&self) -> Option<u64> {
        let entries = self.entries.iter().flat_map(|e| {
            let own = match e.state {
                State::Probing { next_ms, .. } | State::Announcing { next_ms, .. } => Some(next_ms),
                _ => None,
            };
            own.into_iter()
                .chain(e.records.iter().flat_map(|p| p.pending.iter().flatten().copied()))
        });
        let questions = self.questions.iter().map(|q| q.next_ms);
        let cache = self.cache.iter().map(|c| {
            if c.wanted {
                c.expire_ms.min(c.refresh_ms)
            } else {
                c.expire_ms
            }
        });
        entries.chain(questions).chain(cache).min()
    }

    /// Does everything due by `now_ms`: probes, announcements, delayed answers, queries, cache
    /// refreshes and expiry.
    pub fn handle_timeout(&mut self, now_ms: u64) {
        self.run_probes(now_ms);
        self.run_announcements(now_ms);
        self.run_delayed_answers(now_ms);
        self.run_queries(now_ms);
        self.expire_cache(now_ms);
    }

    fn run_probes(&mut self, now_ms: u64) {
        let mut probing = Vec::new();
        for index in 0..self.entries.len() {
            let State::Probing { sent, next_ms } = self.entries[index].state else {
                continue;
            };
            if next_ms > now_ms {
                continue;
            }
            if sent >= PROBE_COUNT {
                let e = &mut self.entries[index];
                e.state = State::Announcing {
                    sent: 0,
                    next_ms: now_ms,
                };
                let event = Event::Registered {
                    owner: e.owner,
                    kind: e.kind,
                    requested: e.requested.clone(),
                    name: e.name.clone(),
                };
                self.push_event(event);
                continue;
            }
            // A name another owner here took meanwhile is a conflict before any probe.
            if self.taken_locally(&self.entries[index].name.clone(), Some(index)) {
                self.conflict(index, now_ms);
                continue;
            }
            self.entries[index].state = State::Probing {
                sent: sent + 1,
                next_ms: now_ms + PROBE_INTERVAL_MS,
            };
            probing.push(index);
        }
        if probing.is_empty() {
            return;
        }
        let questions: Vec<Question> = probing
            .iter()
            .map(|&i| Question {
                unicast_response: true,
                ..Question::new(self.entries[i].name.clone(), rtype::ANY)
            })
            .collect();
        let authorities: Vec<Record> = probing
            .iter()
            .flat_map(|&i| self.entries[i].unique_records().cloned().collect::<Vec<_>>())
            .collect();
        let families: Vec<Family> = self.families().collect();
        for family in families {
            let header = Header::default();
            let mut w = Writer::new(&header, self.config.max_send_len);
            let fits = questions.iter().all(|q| w.question(q).is_ok())
                && authorities
                    .iter()
                    .all(|r| w.record(Section::Authority, r).is_ok());
            if fits {
                self.push_transmit(Destination::Multicast(family), w.finish());
                continue;
            }
            // Too much for one datagram: one probe per name.
            for (q, &i) in questions.iter().zip(&probing) {
                let mut w = Writer::new(&header, self.config.max_send_len);
                let _ = w.question(q);
                for r in self.entries[i].unique_records() {
                    let _ = w.record(Section::Authority, r);
                }
                self.push_transmit(Destination::Multicast(family), w.finish());
            }
        }
    }

    fn run_announcements(&mut self, now_ms: u64) {
        let mut announcing = Vec::new();
        for (index, e) in self.entries.iter_mut().enumerate() {
            let State::Announcing { sent, next_ms } = e.state else {
                continue;
            };
            if next_ms > now_ms {
                continue;
            }
            let sent = sent + 1;
            e.state = if sent >= ANNOUNCE_COUNT {
                State::Registered
            } else {
                State::Announcing {
                    sent,
                    next_ms: now_ms + (ANNOUNCE_INTERVAL_MS << (sent - 1)),
                }
            };
            e.announced = true;
            for p in &mut e.records {
                p.last_multicast = [Some(now_ms); 2];
                p.pending = [None; 2];
            }
            announcing.push(index);
        }
        if announcing.is_empty() {
            return;
        }
        let mut records: Vec<Record> = Vec::new();
        for &i in &announcing {
            for p in &self.entries[i].records {
                if !records.iter().any(|r| r.same_data(&p.record)) {
                    records.push(p.record.clone());
                }
            }
        }
        let families: Vec<Family> = self.families().collect();
        for family in families {
            self.send_records(Destination::Multicast(family), &records, &[], None);
        }
        self.cache_records(&records, now_ms);
    }

    fn run_delayed_answers(&mut self, now_ms: u64) {
        for family in [Family::V4, Family::V6] {
            let fi = family_index(family);
            let mut due = Vec::new();
            for (ei, e) in self.entries.iter().enumerate() {
                for (ri, p) in e.records.iter().enumerate() {
                    if p.pending[fi].is_some_and(|t| t <= now_ms) {
                        due.push((ei, ri));
                    }
                }
            }
            if !due.is_empty() {
                self.multicast_answers(family, &due, &[], &[], now_ms);
            }
        }
    }

    // ------------------------------------------------------------------------------------
    // Querier.

    /// Browses a service type (`_matter._tcp.local.`): [`Event::ServiceFound`] and
    /// [`Event::ServiceLost`] for its instances; [`Mdns::browse_results`] lists them.
    pub fn browse(&mut self, service_type: &Name, now_ms: u64) -> Result<QueryId, Error> {
        self.subscribe(SubKind::Browse, service_type, now_ms)
    }

    /// Resolves a service instance's SRV and TXT: [`Event::ServiceResolved`];
    /// [`Mdns::service_info`] reads them.
    pub fn resolve_service(&mut self, instance: &Name, now_ms: u64) -> Result<QueryId, Error> {
        self.subscribe(SubKind::Service, instance, now_ms)
    }

    /// Resolves a host's addresses: [`Event::HostResolved`]; [`Mdns::host_addresses`] reads
    /// them.
    pub fn resolve_host(&mut self, name: &Name, now_ms: u64) -> Result<QueryId, Error> {
        self.subscribe(SubKind::Host, name, now_ms)
    }

    /// Ends a subscription. Questions nobody else asks stop; their cached records stay until
    /// they expire, without refresh queries.
    pub fn stop(&mut self, id: QueryId) {
        let Some(index) = self.subs.iter().position(|s| s.id == id) else {
            return;
        };
        let sub = self.subs.remove(index);
        for &t in sub.kind.types() {
            if let Some(qi) = self
                .questions
                .iter()
                .position(|q| q.name == sub.name && q.qtype == t)
            {
                let q = &mut self.questions[qi];
                q.refs = q.refs.saturating_sub(1);
                if q.refs == 0 {
                    self.questions.remove(qi);
                }
            }
        }
        self.update_wanted();
    }

    fn subscribe(&mut self, kind: SubKind, name: &Name, now_ms: u64) -> Result<QueryId, Error> {
        let new_questions = kind
            .types()
            .iter()
            .filter(|&&t| !self.questions.iter().any(|q| q.name == *name && q.qtype == t))
            .count();
        if self.subs.len() >= MAX_SUBSCRIPTIONS || self.questions.len() + new_questions > MAX_QUESTIONS {
            return Err(Error::TooManyQueries);
        }
        for &t in kind.types() {
            let delay = self.random(QUERY_DELAY_MS);
            match self
                .questions
                .iter_mut()
                .find(|q| q.name == *name && q.qtype == t)
            {
                Some(q) => {
                    q.refs += 1;
                    // New interest in a question that has backed off: ask again soon.
                    if q.interval_ms > QUERY_MIN_INTERVAL_MS
                        && q.last_sent_ms
                            .is_some_and(|s| now_ms >= s + QUERY_MIN_INTERVAL_MS)
                    {
                        q.interval_ms = QUERY_MIN_INTERVAL_MS;
                        q.next_ms = q.next_ms.min(now_ms + delay);
                    }
                }
                None => self.questions.push(Asked {
                    name: name.clone(),
                    qtype: t,
                    refs: 1,
                    next_ms: now_ms + delay,
                    interval_ms: QUERY_MIN_INTERVAL_MS,
                    last_sent_ms: None,
                }),
            }
        }
        let id = QueryId(self.next_sub);
        self.next_sub = self.next_sub.wrapping_add(1).max(1);
        self.subs.push(Subscription {
            id,
            kind,
            name: name.clone(),
        });
        self.update_wanted();
        // What the cache already knows.
        match kind {
            SubKind::Browse => {
                for (instance, _) in self.browse_results(name, now_ms) {
                    self.push_event(Event::ServiceFound {
                        service_type: name.clone(),
                        instance,
                    });
                }
            }
            SubKind::Service => {
                if self.service_info(name, now_ms).is_some() {
                    self.push_event(Event::ServiceResolved {
                        instance: name.clone(),
                    });
                }
            }
            SubKind::Host => {
                if !self.host_addresses(name, now_ms).is_empty() {
                    self.push_event(Event::HostResolved { name: name.clone() });
                }
            }
        }
        Ok(id)
    }

    fn update_wanted(&mut self) {
        for c in &mut self.cache {
            c.wanted = self
                .questions
                .iter()
                .any(|q| q.name == c.record.name && q.qtype == c.record.rtype());
        }
    }

    fn live_cached(&self, name: &Name, t: u16, now_ms: u64) -> impl Iterator<Item = &Cached> {
        self.cache
            .iter()
            .filter(move |c| c.expire_ms > now_ms && c.record.rtype() == t && c.record.name == *name)
    }

    /// Instances of a service type in the cache, with their PTR's TTL left in seconds.
    pub fn browse_results(&self, service_type: &Name, now_ms: u64) -> Vec<(Name, u32)> {
        self.live_cached(service_type, rtype::PTR, now_ms)
            .filter_map(|c| match &c.record.data {
                RData::Ptr(target) => Some((target.clone(), c.remaining_secs(now_ms))),
                _ => None,
            })
            .collect()
    }

    /// A service instance's SRV (and TXT) from the cache.
    pub fn service_info(&self, instance: &Name, now_ms: u64) -> Option<ResolvedService> {
        let (srv, ttl) =
            self.live_cached(instance, rtype::SRV, now_ms)
                .find_map(|c| match &c.record.data {
                    RData::Srv(s) => Some((s.clone(), c.remaining_secs(now_ms))),
                    _ => None,
                })?;
        let txt = self
            .live_cached(instance, rtype::TXT, now_ms)
            .find_map(|c| match &c.record.data {
                RData::Txt(t) => Some((t.clone(), c.remaining_secs(now_ms))),
                _ => None,
            });
        Some(ResolvedService {
            host: srv.target,
            port: srv.port,
            priority: srv.priority,
            weight: srv.weight,
            ttl,
            txt,
        })
    }

    /// TXT data of a service instance from the cache, with its TTL left.
    pub fn txt(&self, instance: &Name, now_ms: u64) -> Option<(Vec<u8>, u32)> {
        self.live_cached(instance, rtype::TXT, now_ms)
            .find_map(|c| match &c.record.data {
                RData::Txt(t) => Some((t.clone(), c.remaining_secs(now_ms))),
                _ => None,
            })
    }

    /// A host's addresses from the cache, with their TTL left in seconds.
    pub fn host_addresses(&self, name: &Name, now_ms: u64) -> Vec<(IpAddr, u32)> {
        let v6 = self.live_cached(name, rtype::AAAA, now_ms);
        let v4 = self.live_cached(name, rtype::A, now_ms);
        v6.chain(v4)
            .filter_map(|c| match &c.record.data {
                RData::Aaaa(a) => Some((IpAddr::V6(*a), c.remaining_secs(now_ms))),
                RData::A(a) => Some((IpAddr::V4(*a), c.remaining_secs(now_ms))),
                _ => None,
            })
            .collect()
    }

    /// Whether a question is being asked.
    fn asked(&self, name: &Name, t: u16) -> bool {
        self.questions.iter().any(|q| q.name == *name && q.qtype == t)
    }

    fn known_answers(&self, name: &Name, t: u16, now_ms: u64) -> Vec<Record> {
        self.cache
            .iter()
            .filter(|c| c.record.name == *name && (t == rtype::ANY || c.record.rtype() == t))
            .filter(|c| {
                let total = c.expire_ms.saturating_sub(c.received_ms);
                c.expire_ms > now_ms && c.expire_ms - now_ms > total / 2
            })
            .map(|c| Record {
                ttl: c.remaining_secs(now_ms),
                ..c.record.clone()
            })
            .collect()
    }

    /// Takes records into the cache: answers to our questions and records related to them
    /// (received, or published here).
    fn cache_records(&mut self, records: &[Record], now_ms: u64) {
        if self.questions.is_empty() && self.cache.is_empty() {
            return;
        }
        let mut ptr_targets: Vec<Name> = Vec::new();
        let mut srv_targets: Vec<Name> = Vec::new();
        let mut accepted: Vec<&Record> = Vec::new();
        let cached_ptr_to = |cache: &[Cached], name: &Name| {
            cache
                .iter()
                .any(|c| matches!(&c.record.data, RData::Ptr(t) if t == name))
        };
        let cached_srv_to = |cache: &[Cached], name: &Name| {
            cache
                .iter()
                .any(|c| matches!(&c.record.data, RData::Srv(s) if s.target == *name))
        };
        let in_cache = |cache: &[Cached], r: &Record| cache.iter().any(|c| c.record.same_data(r));
        for r in records.iter().filter(|r| r.rtype() == rtype::PTR) {
            if self.asked(&r.name, rtype::PTR) || in_cache(&self.cache, r) {
                if let RData::Ptr(t) = &r.data {
                    ptr_targets.push(t.clone());
                }
                accepted.push(r);
            }
        }
        for r in records
            .iter()
            .filter(|r| r.rtype() == rtype::SRV || r.rtype() == rtype::TXT)
        {
            if self.asked(&r.name, r.rtype())
                || in_cache(&self.cache, r)
                || ptr_targets.contains(&r.name)
                || cached_ptr_to(&self.cache, &r.name)
            {
                if let RData::Srv(s) = &r.data {
                    srv_targets.push(s.target.clone());
                }
                accepted.push(r);
            }
        }
        for r in records
            .iter()
            .filter(|r| r.rtype() == rtype::A || r.rtype() == rtype::AAAA)
        {
            if self.asked(&r.name, r.rtype())
                || in_cache(&self.cache, r)
                || srv_targets.contains(&r.name)
                || cached_srv_to(&self.cache, &r.name)
            {
                accepted.push(r);
            }
        }
        let accepted: Vec<Record> = accepted.into_iter().cloned().collect();
        for r in accepted {
            self.cache_one(r, now_ms);
        }
    }

    fn refresh_time(&mut self, received_ms: u64, ttl_ms: u64, step: u8) -> u64 {
        if step >= REFRESH_STEPS {
            return u64::MAX;
        }
        let jitter = self.random((0, ttl_ms / 50));
        received_ms + ttl_ms * (80 + 5 * u64::from(step)) / 100 + jitter
    }

    fn cache_one(&mut self, r: Record, now_ms: u64) {
        let existing = self.cache.iter().position(|c| c.record.same_data(&r));
        if r.ttl == 0 {
            if let Some(i) = existing {
                let c = &mut self.cache[i];
                c.expire_ms = c.expire_ms.min(now_ms + GOODBYE_LINGER_MS);
                c.refresh_ms = u64::MAX;
            }
            return;
        }
        if r.cache_flush {
            // RFC 6762 §10.2: older records of the set go in a second.
            for c in &mut self.cache {
                if c.record.name == r.name
                    && c.record.rtype() == r.rtype()
                    && c.record.data != r.data
                    && c.received_ms + GOODBYE_LINGER_MS <= now_ms
                {
                    c.expire_ms = c.expire_ms.min(now_ms + GOODBYE_LINGER_MS);
                    c.refresh_ms = u64::MAX;
                }
            }
        }
        let ttl_ms = u64::from(r.ttl) * 1000;
        if let Some(i) = existing {
            let refresh = self.refresh_time(now_ms, ttl_ms, 0);
            let c = &mut self.cache[i];
            c.received_ms = now_ms;
            c.expire_ms = now_ms + ttl_ms;
            c.refresh_ms = refresh;
            c.refresh_step = 0;
            c.record.ttl = r.ttl;
            return;
        }
        if self.cache.len() >= MAX_CACHE {
            let victim = self
                .cache
                .iter()
                .enumerate()
                .min_by_key(|(_, c)| (c.wanted, c.expire_ms))
                .map(|(i, _)| i);
            if let Some(i) = victim {
                let gone = self.cache.swap_remove(i);
                self.cache_changed(&gone.record, now_ms);
            }
        }
        let refresh = self.refresh_time(now_ms, ttl_ms, 0);
        let wanted = self
            .questions
            .iter()
            .any(|q| q.name == r.name && q.qtype == r.rtype());
        let record = Record {
            cache_flush: false,
            ..r
        };
        self.cache.push(Cached {
            record: record.clone(),
            received_ms: now_ms,
            expire_ms: now_ms + ttl_ms,
            refresh_ms: refresh,
            refresh_step: 0,
            wanted,
        });
        self.cache_changed(&record, now_ms);
    }

    /// Events for subscribers after `record` was added to or removed from the cache.
    fn cache_changed(&mut self, record: &Record, now_ms: u64) {
        let subscribed = |kind: SubKind| self.subs.iter().any(|s| s.kind == kind && s.name == record.name);
        let event = match &record.data {
            RData::Ptr(instance) if subscribed(SubKind::Browse) => {
                let present = self
                    .browse_results(&record.name, now_ms)
                    .iter()
                    .any(|(i, _)| i == instance);
                Some(if present {
                    Event::ServiceFound {
                        service_type: record.name.clone(),
                        instance: instance.clone(),
                    }
                } else {
                    Event::ServiceLost {
                        service_type: record.name.clone(),
                        instance: instance.clone(),
                    }
                })
            }
            RData::Srv(_) | RData::Txt(_) if subscribed(SubKind::Service) => {
                Some(if self.service_info(&record.name, now_ms).is_some() {
                    Event::ServiceResolved {
                        instance: record.name.clone(),
                    }
                } else {
                    Event::ServiceUnresolved {
                        instance: record.name.clone(),
                    }
                })
            }
            RData::A(_) | RData::Aaaa(_) if subscribed(SubKind::Host) => {
                Some(if self.host_addresses(&record.name, now_ms).is_empty() {
                    Event::HostLost {
                        name: record.name.clone(),
                    }
                } else {
                    Event::HostResolved {
                        name: record.name.clone(),
                    }
                })
            }
            _ => None,
        };
        if let Some(event) = event {
            self.push_event(event);
        }
    }

    fn expire_cache(&mut self, now_ms: u64) {
        while let Some(i) = self.cache.iter().position(|c| c.expire_ms <= now_ms) {
            let gone = self.cache.swap_remove(i);
            self.cache_changed(&gone.record, now_ms);
        }
    }

    fn run_queries(&mut self, now_ms: u64) {
        let mut asked: Vec<(Name, u16)> = Vec::new();
        for q in &mut self.questions {
            if q.next_ms <= now_ms {
                asked.push((q.name.clone(), q.qtype));
                q.last_sent_ms = Some(now_ms);
                q.next_ms = now_ms + q.interval_ms;
                q.interval_ms = (q.interval_ms * 2).min(QUERY_MAX_INTERVAL_MS);
            }
        }
        // Refresh queries at 80, 85, 90, 95 % of TTL (§5.2).
        let mut refresh = Vec::new();
        for i in 0..self.cache.len() {
            let c = &self.cache[i];
            if c.wanted && c.refresh_ms <= now_ms && c.expire_ms > now_ms {
                refresh.push(i);
            }
        }
        for i in refresh {
            let (received, ttl_ms, step) = {
                let c = &self.cache[i];
                (c.received_ms, c.expire_ms - c.received_ms, c.refresh_step + 1)
            };
            let next = self.refresh_time(received, ttl_ms, step);
            let c = &mut self.cache[i];
            c.refresh_step = step;
            c.refresh_ms = next;
            let key = (c.record.name.clone(), c.record.rtype());
            if !asked.contains(&key) {
                asked.push(key);
            }
        }
        if asked.is_empty() {
            return;
        }
        let questions: Vec<Question> = asked.iter().map(|(n, t)| Question::new(n.clone(), *t)).collect();
        let mut known: Vec<Record> = Vec::new();
        for (n, t) in &asked {
            for r in self.known_answers(n, *t, now_ms) {
                if !known.iter().any(|k| k.same_data(&r)) {
                    known.push(r);
                }
            }
        }
        let families: Vec<Family> = self.families().collect();
        for family in families {
            let packets = self.query_packets(&questions, &known);
            for p in packets {
                self.push_transmit(Destination::Multicast(family), p);
            }
        }
        // Records published here answer our own questions directly.
        let mut local: Vec<Record> = Vec::new();
        for (n, t) in &asked {
            for e in self.entries.iter().filter(|e| e.live()) {
                for p in &e.records {
                    if p.record.name == *n && p.record.rtype() == *t {
                        local.push(p.record.clone());
                    }
                }
            }
        }
        if !local.is_empty() {
            let answers: Vec<(usize, usize)> = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| e.live())
                .flat_map(|(ei, e)| {
                    e.records
                        .iter()
                        .enumerate()
                        .filter(|(_, p)| local.iter().any(|l| l.same_data(&p.record)))
                        .map(move |(ri, _)| (ei, ri))
                })
                .collect();
            let extra = self.additionals(&answers, &[], &[], false);
            local.extend(extra);
            self.cache_records(&local, now_ms);
        }
    }

    /// Questions with known answers, split with TC over several datagrams if needed (§7.2).
    fn query_packets(&self, questions: &[Question], known: &[Record]) -> Vec<Vec<u8>> {
        let limit = self.config.max_send_len;
        let mut packets = Vec::new();
        let mut w = Writer::new(&Header::default(), limit);
        for q in questions {
            if w.question(q).is_err() {
                packets.push(w.finish());
                w = Writer::new(&Header::default(), limit);
                let _ = w.question(q);
            }
        }
        for k in known {
            if w.record(Section::Answer, k).is_err() {
                w.set_truncated(true);
                packets.push(w.finish());
                w = Writer::new(&Header::default(), limit);
                let _ = w.record(Section::Answer, k);
            }
        }
        if !w.is_empty() {
            packets.push(w.finish());
        }
        packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::tests::TestRng;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    const OWNER: Owner = Owner(1);

    fn peer() -> SocketAddr {
        "[fe80::99]:5353".parse().unwrap()
    }

    fn mdns() -> Mdns {
        Mdns::new(
            Config {
                ipv4: false,
                ..Config::default()
            },
            7,
        )
    }

    fn drain(m: &mut Mdns) -> Vec<(Destination, Message)> {
        std::iter::from_fn(|| m.poll_transmit())
            .map(|t| (t.to, Message::parse(&t.data).unwrap()))
            .collect()
    }

    fn events(m: &mut Mdns) -> Vec<Event> {
        std::iter::from_fn(|| m.poll_event()).collect()
    }

    /// Runs timers up to `until`, collecting what is sent with the time it was sent.
    fn run(m: &mut Mdns, from: u64, until: u64) -> Vec<(u64, Destination, Message)> {
        let mut out = Vec::new();
        let mut now = from;
        while let Some(t) = m.next_timeout() {
            if t > until {
                break;
            }
            now = now.max(t);
            m.handle_timeout(now);
            for (to, msg) in drain(m) {
                out.push((now, to, msg));
            }
        }
        out
    }

    fn host_spec() -> HostSpec {
        HostSpec::new(n("thsm.local."), vec!["fd00::1".parse().unwrap()])
    }

    fn service_spec(label: &str) -> ServiceSpec {
        let mut s = ServiceSpec::new(label.as_bytes(), n("_matter._tcp.local."), n("thsm.local."), 5540);
        s.subtypes = vec![b"_L1".to_vec()];
        s.txt = b"\x04a=bc".to_vec();
        s
    }

    fn send(m: &mut Mdns, from: SocketAddr, msg: &Message, now: u64) {
        m.handle_packet(from, &msg.to_bytes().unwrap(), now);
    }

    fn query(name: &str, qtype: u16) -> Message {
        Message {
            questions: vec![Question::new(n(name), qtype)],
            ..Message::default()
        }
    }

    fn registered(m: &mut Mdns) -> u64 {
        m.register_host(OWNER, host_spec(), 0).unwrap();
        m.register_service(OWNER, service_spec("Lamp"), 0).unwrap();
        let sent = run(&mut *m, 0, 5000);
        assert!(!sent.is_empty());
        events(m);
        5000
    }

    #[test]
    fn probe_then_announce_twice() {
        let mut m = mdns();
        assert_eq!(m.register_host(OWNER, host_spec(), 0), Ok(RegState::Probing));
        let first = m.next_timeout().unwrap();
        assert!(first <= PROBE_MAX_DELAY_MS);
        let sent = run(&mut m, 0, 10_000);
        let probes: Vec<_> = sent.iter().filter(|(_, _, msg)| !msg.header.response).collect();
        assert_eq!(probes.len(), 3);
        for (i, (t, to, msg)) in probes.iter().enumerate() {
            assert_eq!(*t, first + 250 * i as u64);
            assert_eq!(*to, Destination::Multicast(Family::V6));
            assert_eq!(msg.questions[0].qtype, rtype::ANY);
            assert!(msg.questions[0].unicast_response);
            assert_eq!(msg.authorities[0].data, RData::Aaaa("fd00::1".parse().unwrap()));
        }
        let announcements: Vec<_> = sent.iter().filter(|(_, _, msg)| msg.header.response).collect();
        assert_eq!(announcements.len(), 2);
        assert_eq!(announcements[0].0, first + 750);
        assert_eq!(announcements[1].0, first + 1750);
        assert!(announcements[0].2.answers[0].cache_flush);
        assert!(announcements[0].2.header.authoritative);
        assert_eq!(
            events(&mut m),
            vec![Event::Registered {
                owner: OWNER,
                kind: Kind::Host,
                requested: n("thsm.local."),
                name: n("thsm.local.")
            }]
        );
        assert_eq!(m.host_state(OWNER, &n("thsm.local.")), Some(RegState::Registered));
        // Nothing periodic afterwards.
        assert_eq!(m.next_timeout(), None);
    }

    #[test]
    fn answers_unique_now_and_shared_later() {
        let mut m = mdns();
        let now = registered(&mut m);
        // AAAA question: unique, answered at once, with the NSEC saying there is no A.
        send(&mut m, peer(), &query("thsm.local.", rtype::AAAA), now);
        let out = drain(&mut m);
        assert_eq!(out.len(), 1);
        let (to, msg) = &out[0];
        assert_eq!(*to, Destination::Multicast(Family::V6));
        assert_eq!(msg.answers.len(), 1);
        assert!(matches!(&msg.additionals[0].data, RData::Nsec(nsec) if nsec.types == vec![rtype::AAAA]));
        // Asked again within a second: not multicast again.
        send(&mut m, peer(), &query("thsm.local.", rtype::AAAA), now + 500);
        assert!(drain(&mut m).is_empty());

        // PTR question: shared, delayed 20–120 ms, with SRV, TXT, AAAA as additionals.
        send(
            &mut m,
            peer(),
            &query("_matter._tcp.local.", rtype::PTR),
            now + 2000,
        );
        assert!(drain(&mut m).is_empty());
        let at = m.next_timeout().unwrap();
        assert!((now + 2020..=now + 2120).contains(&at));
        let sent = run(&mut m, now + 2000, now + 3000);
        assert_eq!(sent.len(), 1);
        let msg = &sent[0].2;
        assert_eq!(msg.answers[0].data, RData::Ptr(n("Lamp._matter._tcp.local.")));
        let types: Vec<u16> = msg.additionals.iter().map(Record::rtype).collect();
        assert!(types.contains(&rtype::SRV) && types.contains(&rtype::TXT) && types.contains(&rtype::AAAA));
        assert_eq!(types.iter().filter(|&&t| t == rtype::NSEC).count(), 2);

        // A subtype and the service type enumeration.
        send(
            &mut m,
            peer(),
            &query("_L1._sub._matter._tcp.local.", rtype::PTR),
            now + 4000,
        );
        send(
            &mut m,
            peer(),
            &query("_services._dns-sd._udp.local.", rtype::PTR),
            now + 4001,
        );
        let sent = run(&mut m, now + 4001, now + 5000);
        let answers: Vec<&Record> = sent.iter().flat_map(|(_, _, msg)| msg.answers.iter()).collect();
        assert!(
            answers
                .iter()
                .any(|r| r.name == n("_L1._sub._matter._tcp.local."))
        );
        assert!(
            answers
                .iter()
                .any(|r| r.data == RData::Ptr(n("_matter._tcp.local.")))
        );
    }

    #[test]
    fn known_answers_and_duplicate_answers_suppress() {
        let mut m = mdns();
        let now = registered(&mut m);
        let ptr = Record::new(
            n("_matter._tcp.local."),
            4500,
            RData::Ptr(n("Lamp._matter._tcp.local.")),
        );
        let mut q = query("_matter._tcp.local.", rtype::PTR);
        q.answers.push(ptr.clone());
        send(&mut m, peer(), &q, now + 2000);
        assert_eq!(m.next_timeout(), None);
        // A known answer with less than half the TTL does not suppress.
        q.answers[0].ttl = 2000;
        send(&mut m, peer(), &q, now + 3000);
        assert!(m.next_timeout().is_some());
        // Another responder answers first: ours is withdrawn.
        let other = Message {
            header: Header {
                response: true,
                ..Header::default()
            },
            answers: vec![ptr],
            ..Message::default()
        };
        send(&mut m, "[fe80::5]:5353".parse().unwrap(), &other, now + 3010);
        assert_eq!(m.next_timeout(), None);
        assert!(drain(&mut m).is_empty());
    }

    #[test]
    fn qu_and_legacy_unicast() {
        let mut m = mdns();
        let now = registered(&mut m);
        // QU right after the announcement: unicast to the asker.
        let mut q = query("Lamp._matter._tcp.local.", rtype::SRV);
        q.questions[0].unicast_response = true;
        send(&mut m, peer(), &q, now);
        let out = drain(&mut m);
        assert_eq!(out[0].0, Destination::Unicast(peer()));
        assert!(out[0].1.additionals.iter().any(|r| r.rtype() == rtype::AAAA));
        // Legacy: from another port, ID and question echoed, TTL capped, no cache-flush.
        let from: SocketAddr = "[fe80::7]:40000".parse().unwrap();
        let mut q = query("thsm.local.", rtype::AAAA);
        q.header.id = 0x4242;
        send(&mut m, from, &q, now + 10);
        let out = drain(&mut m);
        let (to, msg) = &out[0];
        assert_eq!(*to, Destination::Unicast(from));
        assert_eq!(msg.header.id, 0x4242);
        assert_eq!(msg.questions.len(), 1);
        assert_eq!(msg.answers[0].ttl, LEGACY_TTL);
        assert!(!msg.answers[0].cache_flush);
    }

    #[test]
    fn negative_answer_with_nsec() {
        let mut m = mdns();
        let now = registered(&mut m);
        send(&mut m, peer(), &query("thsm.local.", rtype::A), now);
        let out = drain(&mut m);
        assert_eq!(out.len(), 1);
        let msg = &out[0].1;
        assert!(
            msg.answers
                .iter()
                .any(|r| matches!(&r.data, RData::Nsec(x) if x.types == vec![rtype::AAAA]))
        );
        // Not again within a second.
        send(&mut m, peer(), &query("thsm.local.", rtype::A), now + 100);
        assert!(drain(&mut m).is_empty());
        // Names we do not have get nothing.
        send(&mut m, peer(), &query("other.local.", rtype::A), now);
        assert!(drain(&mut m).is_empty());
    }

    fn conflicting_response(name: &str, data: RData) -> Message {
        Message {
            header: Header {
                response: true,
                ..Header::default()
            },
            answers: vec![Record {
                cache_flush: true,
                ..Record::new(n(name), 120, data)
            }],
            ..Message::default()
        }
    }

    #[test]
    fn conflict_while_probing_renames() {
        let mut m = mdns();
        m.register_host(OWNER, host_spec(), 0).unwrap();
        m.register_service(OWNER, service_spec("Lamp"), 0).unwrap();
        m.handle_timeout(m.next_timeout().unwrap());
        drain(&mut m);
        // Someone else owns thsm.local. and Lamp._matter._tcp.local.
        let r = conflicting_response("thsm.local.", RData::Aaaa("fd00::2".parse().unwrap()));
        send(&mut m, peer(), &r, 300);
        let srv = Srv {
            priority: 0,
            weight: 0,
            port: 1,
            target: n("x.local."),
        };
        send(
            &mut m,
            peer(),
            &conflicting_response("Lamp._matter._tcp.local.", RData::Srv(srv)),
            300,
        );
        let ev = events(&mut m);
        assert!(ev.contains(&Event::Renamed {
            owner: OWNER,
            kind: Kind::Host,
            requested: n("thsm.local."),
            old: n("thsm.local."),
            new: n("thsm-2.local."),
        }));
        assert!(ev.contains(&Event::Renamed {
            owner: OWNER,
            kind: Kind::Service,
            requested: n("Lamp._matter._tcp.local."),
            old: n("Lamp._matter._tcp.local."),
            new: n("Lamp (2)._matter._tcp.local."),
        }));
        let sent = run(&mut m, 300, 10_000);
        let ev = events(&mut m);
        assert!(
            ev.iter()
                .any(|e| matches!(e, Event::Registered { name, .. } if *name == n("thsm-2.local.")))
        );
        assert!(ev.iter().any(
            |e| matches!(e, Event::Registered { name, .. } if *name == n("Lamp (2)._matter._tcp.local."))
        ));
        // The SRV follows the renamed host.
        let srv_targets: Vec<Name> = sent
            .iter()
            .flat_map(|(_, _, msg)| msg.answers.iter())
            .filter_map(|r| match &r.data {
                RData::Srv(s) => Some(s.target.clone()),
                _ => None,
            })
            .collect();
        assert!(!srv_targets.is_empty());
        assert!(srv_targets.iter().all(|t| *t == n("thsm-2.local.")));
        assert_eq!(
            m.current_name(OWNER, Kind::Host, &n("thsm.local.")),
            Some(&n("thsm-2.local."))
        );
    }

    #[test]
    fn conflict_reported_and_reprobed_on_register() {
        let mut m = mdns();
        let mut spec = host_spec();
        spec.policy = ConflictPolicy::Report;
        m.register_host(OWNER, spec.clone(), 0).unwrap();
        m.handle_timeout(m.next_timeout().unwrap());
        send(
            &mut m,
            peer(),
            &conflicting_response("thsm.local.", RData::Aaaa("fd00::2".parse().unwrap())),
            300,
        );
        assert_eq!(
            events(&mut m),
            vec![Event::Conflict {
                owner: OWNER,
                kind: Kind::Host,
                requested: n("thsm.local."),
                name: n("thsm.local.")
            }]
        );
        assert_eq!(m.host_state(OWNER, &n("thsm.local.")), Some(RegState::Conflict));
        drain(&mut m);
        assert_eq!(m.next_timeout(), None);
        // Registering again probes again.
        assert_eq!(m.register_host(OWNER, spec, 5000), Ok(RegState::Probing));
        run(&mut m, 5000, 10_000);
        assert_eq!(m.host_state(OWNER, &n("thsm.local.")), Some(RegState::Registered));
    }

    #[test]
    fn identical_records_are_no_conflict() {
        let mut m = mdns();
        m.register_host(OWNER, host_spec(), 0).unwrap();
        m.handle_timeout(m.next_timeout().unwrap());
        send(
            &mut m,
            peer(),
            &conflicting_response("thsm.local.", RData::Aaaa("fd00::1".parse().unwrap())),
            300,
        );
        assert!(events(&mut m).is_empty());
    }

    #[test]
    fn conflict_after_registration_reprobes() {
        let mut m = mdns();
        let now = registered(&mut m);
        send(
            &mut m,
            peer(),
            &conflicting_response("thsm.local.", RData::Aaaa("fd00::2".parse().unwrap())),
            now,
        );
        assert_eq!(m.host_state(OWNER, &n("thsm.local.")), Some(RegState::Probing));
        // The other host keeps claiming it during our probes: renamed.
        m.handle_timeout(m.next_timeout().unwrap());
        send(
            &mut m,
            peer(),
            &conflicting_response("thsm.local.", RData::Aaaa("fd00::2".parse().unwrap())),
            now + 300,
        );
        assert!(
            events(&mut m)
                .iter()
                .any(|e| matches!(e, Event::Renamed { new, .. } if *new == n("thsm-2.local.")))
        );
        // The old name's records were said goodbye to.
        let goodbyes: Vec<Record> = drain(&mut m)
            .into_iter()
            .flat_map(|(_, msg)| msg.answers)
            .filter(|r| r.ttl == 0)
            .collect();
        assert!(goodbyes.iter().any(|r| r.name == n("thsm.local.")));
    }

    #[test]
    fn simultaneous_probe_tie_break() {
        let mut m = mdns();
        m.register_host(OWNER, host_spec(), 0).unwrap();
        let t = m.next_timeout().unwrap();
        m.handle_timeout(t);
        drain(&mut m);
        // A probe with a greater address: we lose and wait a second.
        let probe = |addr: &str| Message {
            questions: vec![Question {
                unicast_response: true,
                ..Question::new(n("thsm.local."), rtype::ANY)
            }],
            authorities: vec![Record::new(
                n("thsm.local."),
                120,
                RData::Aaaa(addr.parse().unwrap()),
            )],
            ..Message::default()
        };
        send(&mut m, peer(), &probe("fd00::0"), t + 10);
        assert_eq!(m.next_timeout(), Some(t + PROBE_INTERVAL_MS));
        send(&mut m, peer(), &probe("fd00::9"), t + 20);
        assert_eq!(m.next_timeout(), Some(t + 20 + PROBE_LOST_DELAY_MS));
    }

    #[test]
    fn goodbye_on_unregister() {
        let mut m = mdns();
        let now = registered(&mut m);
        assert!(m.unregister_service(OWNER, &n("Lamp._matter._tcp.local."), now));
        let out = drain(&mut m);
        let records: Vec<&Record> = out.iter().flat_map(|(_, msg)| msg.answers.iter()).collect();
        assert!(records.iter().all(|r| r.ttl == 0));
        assert!(records.iter().any(|r| r.rtype() == rtype::SRV));
        assert!(
            records
                .iter()
                .any(|r| r.name == n("_services._dns-sd._udp.local."))
        );
        // The enumeration PTR stays while another service of the type is published.
        m.register_service(OWNER, service_spec("A"), now).unwrap();
        m.register_service(OWNER, service_spec("B"), now).unwrap();
        run(&mut m, now, now + 5000);
        m.unregister_service(OWNER, &n("A._matter._tcp.local."), now + 5000);
        let records: Vec<Record> = drain(&mut m)
            .into_iter()
            .flat_map(|(_, msg)| msg.answers)
            .collect();
        assert!(
            !records
                .iter()
                .any(|r| r.name == n("_services._dns-sd._udp.local."))
        );
        assert!(m.published_records() > 0);
        m.unregister_owner(OWNER, now + 6000);
        assert_eq!(m.published_records(), 0);
    }

    #[test]
    fn update_reannounces_and_says_goodbye_to_old_records() {
        let mut m = mdns();
        let now = registered(&mut m);
        let mut spec = host_spec();
        spec.addresses = vec!["fd00::3".parse().unwrap()];
        assert_eq!(m.register_host(OWNER, spec, now), Ok(RegState::Registered));
        let out = drain(&mut m);
        assert!(
            out[0]
                .1
                .answers
                .iter()
                .any(|r| r.ttl == 0 && r.data == RData::Aaaa("fd00::1".parse().unwrap()))
        );
        let sent = run(&mut m, now, now + 5000);
        assert_eq!(sent.len(), 2);
        assert!(
            sent[0]
                .2
                .answers
                .iter()
                .any(|r| r.data == RData::Aaaa("fd00::3".parse().unwrap()))
        );
    }

    #[test]
    fn owners_collide_like_any_conflict() {
        let mut m = mdns();
        let now = registered(&mut m);
        // Another network registers the same instance name: renamed, the first keeps its own.
        let other = Owner(2);
        assert_eq!(
            m.register_service(other, service_spec("Lamp"), now),
            Ok(RegState::Probing)
        );
        assert!(events(&mut m).iter().any(|e| matches!(e, Event::Renamed { owner, new, .. } if *owner == other && *new == n("Lamp (2)._matter._tcp.local."))));
        assert_eq!(
            m.service_state(OWNER, &n("Lamp._matter._tcp.local.")),
            Some(RegState::Registered)
        );
        // With Report it is withdrawn instead, and the other owner's unregistering removes
        // nothing of the first.
        let mut spec = service_spec("Lamp");
        spec.policy = ConflictPolicy::Report;
        m.register_service(Owner(3), spec, now).unwrap();
        assert_eq!(
            m.service_state(Owner(3), &n("Lamp._matter._tcp.local.")),
            Some(RegState::Conflict)
        );
        m.unregister_owner(Owner(3), now);
        m.unregister_owner(other, now);
        assert_eq!(
            m.service_state(OWNER, &n("Lamp._matter._tcp.local.")),
            Some(RegState::Registered)
        );
        send(
            &mut m,
            peer(),
            &query("Lamp._matter._tcp.local.", rtype::SRV),
            now + 2000,
        );
        assert_eq!(drain(&mut m).len(), 1);
    }

    fn response(records: Vec<Record>) -> Message {
        Message {
            header: Header {
                response: true,
                ..Header::default()
            },
            answers: records,
            ..Message::default()
        }
    }

    #[test]
    fn browse_resolve_and_cache() {
        let mut m = mdns();
        let ty = n("_hap._tcp.local.");
        let id = m.browse(&ty, 0).unwrap();
        let sent = run(&mut m, 0, 200);
        assert_eq!(sent.len(), 1);
        assert!((20..=120).contains(&sent[0].0));
        assert_eq!(sent[0].2.questions[0].qtype, rtype::PTR);
        // An answer with additionals.
        let inst = n("Fan._hap._tcp.local.");
        let srv = Srv {
            priority: 0,
            weight: 0,
            port: 80,
            target: n("fan.local."),
        };
        let msg = Message {
            header: Header {
                response: true,
                ..Header::default()
            },
            answers: vec![Record::new(ty.clone(), 4500, RData::Ptr(inst.clone()))],
            additionals: vec![
                Record {
                    cache_flush: true,
                    ..Record::new(inst.clone(), 120, RData::Srv(srv))
                },
                Record::new(inst.clone(), 4500, RData::Txt(b"\x01x".to_vec())),
                Record::new(n("fan.local."), 120, RData::Aaaa("fd00::7".parse().unwrap())),
                Record::new(
                    n("unrelated.local."),
                    120,
                    RData::Aaaa("fd00::8".parse().unwrap()),
                ),
            ],
            ..Message::default()
        };
        send(&mut m, peer(), &msg, 150);
        assert_eq!(
            events(&mut m),
            vec![Event::ServiceFound {
                service_type: ty.clone(),
                instance: inst.clone()
            }]
        );
        assert_eq!(m.cached_records(), 4);
        // Resolving uses what came along.
        let sid = m.resolve_service(&inst, 160).unwrap();
        assert_eq!(
            events(&mut m),
            vec![Event::ServiceResolved {
                instance: inst.clone()
            }]
        );
        let info = m.service_info(&inst, 160).unwrap();
        assert_eq!(info.port, 80);
        assert_eq!(info.txt.as_ref().unwrap().0, b"\x01x".to_vec());
        let hid = m.resolve_host(&n("fan.local."), 170).unwrap();
        assert_eq!(
            events(&mut m),
            vec![Event::HostResolved {
                name: n("fan.local.")
            }]
        );
        assert_eq!(m.host_addresses(&n("fan.local."), 170).len(), 1);
        // The next PTR query carries the known answer; intervals double.
        let sent = run(&mut m, 170, 4000);
        let ptr_queries: Vec<_> = sent
            .iter()
            .filter(|(_, _, q)| q.questions.iter().any(|q| q.qtype == rtype::PTR))
            .collect();
        assert!(ptr_queries.len() >= 2);
        assert!(
            ptr_queries[0]
                .2
                .answers
                .iter()
                .any(|r| r.data == RData::Ptr(inst.clone()))
        );
        let gap1 = ptr_queries[1].0 - sent[0].0.min(ptr_queries[0].0);
        assert!(gap1 >= 1000);
        // A goodbye removes the instance after a second.
        send(
            &mut m,
            peer(),
            &response(vec![Record::new(ty.clone(), 0, RData::Ptr(inst.clone()))]),
            5000,
        );
        m.handle_timeout(6000);
        assert!(events(&mut m).contains(&Event::ServiceLost {
            service_type: ty.clone(),
            instance: inst.clone()
        }));
        m.stop(id);
        m.stop(sid);
        m.stop(hid);
        drain(&mut m);
        // With nothing subscribed, no more queries: only the TXT's expiry is left.
        m.handle_timeout(200_000);
        assert_eq!(m.next_timeout(), Some(150 + 4_500_000));
    }

    #[test]
    fn cache_refresh_queries_then_expiry() {
        let mut m = mdns();
        let host = n("fan.local.");
        m.resolve_host(&host, 0).unwrap();
        run(&mut m, 0, 200);
        send(
            &mut m,
            peer(),
            &response(vec![Record::new(
                host.clone(),
                100,
                RData::Aaaa("fd00::7".parse().unwrap()),
            )]),
            200,
        );
        events(&mut m);
        // Queries for the host are sent at the 80, 85, 90, 95 % points (plus up to 2 %).
        let sent = run(&mut m, 200, 100_199);
        let refresh: Vec<u64> = sent
            .iter()
            .filter(|(t, _, q)| *t > 60_000 && q.questions.iter().any(|q| q.qtype == rtype::AAAA))
            .map(|(t, _, _)| *t)
            .collect();
        for (i, pct) in [80u64, 85, 90, 95].iter().enumerate() {
            let at = 200 + pct * 1000;
            assert!(
                refresh.iter().any(|&t| t >= at && t <= at + 2000),
                "refresh {i} at {pct}%: {refresh:?}"
            );
        }
        m.handle_timeout(100_200);
        assert_eq!(events(&mut m), vec![Event::HostLost { name: host.clone() }]);
        assert!(m.host_addresses(&host, 100_200).is_empty());
    }

    #[test]
    fn shared_queries_and_local_answers() {
        let mut m = mdns();
        let now = registered(&mut m);
        // Two subscribers (two discovery proxies) ask the same question: asked once.
        let ty = n("_matter._tcp.local.");
        let a = m.browse(&ty, now).unwrap();
        let b = m.browse(&ty, now).unwrap();
        assert_ne!(a, b);
        let sent = run(&mut m, now, now + 200);
        let queries: Vec<_> = sent.iter().filter(|(_, _, q)| !q.header.response).collect();
        assert_eq!(queries.len(), 1);
        // Our own published instance is found without multicast loopback.
        assert!(
            m.browse_results(&ty, now + 200)
                .iter()
                .any(|(i, _)| *i == n("Lamp._matter._tcp.local."))
        );
        assert!(
            events(&mut m)
                .iter()
                .any(|e| matches!(e, Event::ServiceFound { .. }))
        );
        m.stop(a);
        assert!(!m.questions.is_empty());
        m.stop(b);
        assert!(m.questions.is_empty());
    }

    #[test]
    fn duplicate_question_suppression() {
        let mut m = mdns();
        let ty = n("_hap._tcp.local.");
        m.browse(&ty, 0).unwrap();
        let first = run(&mut m, 0, 200);
        assert_eq!(first.len(), 1);
        let next = m.next_timeout().unwrap();
        // Someone else asks the same question before our next one.
        send(
            &mut m,
            "[fe80::3]:5353".parse().unwrap(),
            &query("_hap._tcp.local.", rtype::PTR),
            next - 100,
        );
        assert!(m.next_timeout().unwrap() > next);
    }

    #[test]
    fn random_packets_never_panic() {
        let mut rng = TestRng(1234);
        let mut m = mdns();
        let now = registered(&mut m);
        m.browse(&n("_matter._tcp.local."), now).unwrap();
        let samples: Vec<Vec<u8>> = vec![
            query("thsm.local.", rtype::ANY).to_bytes().unwrap(),
            conflicting_response("Lamp._matter._tcp.local.", RData::Txt(b"\x01a".to_vec()))
                .to_bytes()
                .unwrap(),
        ];
        for i in 0..5000u64 {
            let mut data = samples[(i % 2) as usize].clone();
            for _ in 0..rng.below(6) {
                let at = rng.below(data.len() as u64) as usize;
                data[at] = rng.next_u64() as u8;
            }
            if i % 7 == 0 {
                data = vec![0; rng.below(64) as usize];
                rng.fill(&mut data);
            }
            let from: SocketAddr = if i % 3 == 0 {
                "10.0.0.2:5353".parse().unwrap()
            } else {
                peer()
            };
            m.handle_packet(from, &data, now + i);
            if m.next_timeout().is_some_and(|t| t <= now + i) {
                m.handle_timeout(now + i);
            }
            drain(&mut m);
            events(&mut m);
        }
        assert!(m.published_records() <= MAX_PUBLISHED_RECORDS);
        assert!(m.cached_records() <= MAX_CACHE);
    }

    #[test]
    fn large_answers_are_split_and_known_answers_truncate() {
        let config = Config {
            ipv4: false,
            max_send_len: 512,
            ..Config::default()
        };
        let mut m = Mdns::new(config.clone(), 7);
        m.register_host(OWNER, host_spec(), 0).unwrap();
        for i in 0..30 {
            m.register_service(OWNER, service_spec(&format!("Lamp {i}")), 0)
                .unwrap();
        }
        let mut now = 0;
        let mut raw = Vec::new();
        while let Some(t) = m.next_timeout().filter(|&t| t <= 5000) {
            now = t;
            m.handle_timeout(now);
            raw.extend(std::iter::from_fn(|| m.poll_transmit()));
        }
        assert!(raw.iter().all(|t| t.data.len() <= 512));
        events(&mut m);
        // A PTR question: 30 answers over several datagrams, none over the limit.
        send(
            &mut m,
            peer(),
            &query("_matter._tcp.local.", rtype::PTR),
            now + 2000,
        );
        let mut answered = Vec::new();
        while let Some(t) = m.next_timeout().filter(|&t| t <= now + 3000) {
            m.handle_timeout(t);
            for tx in std::iter::from_fn(|| m.poll_transmit()) {
                assert!(tx.data.len() <= 512);
                let msg = Message::parse(&tx.data).unwrap();
                answered.extend(msg.answers.into_iter().filter(|r| r.rtype() == rtype::PTR));
            }
        }
        assert!(raw.len() > 2);
        assert_eq!(answered.len(), 30);

        // The querier: 30 known answers do not fit one 512-byte query, so TC is set and the
        // rest follow in a second datagram.
        let mut q = Mdns::new(config, 9);
        let ty = n("_matter._tcp.local.");
        q.browse(&ty, 0).unwrap();
        while let Some(t) = q.next_timeout().filter(|&t| t <= 200) {
            q.handle_timeout(t);
        }
        drain(&mut q);
        let ptrs: Vec<Record> = answered
            .iter()
            .map(|r| Record {
                cache_flush: false,
                ..r.clone()
            })
            .collect();
        send(&mut q, peer(), &response(ptrs), 300);
        let next = q.next_timeout().unwrap();
        q.handle_timeout(next);
        let out: Vec<Transmit> = std::iter::from_fn(|| q.poll_transmit()).collect();
        assert!(out.len() >= 2);
        let first = Message::parse(&out[0].data).unwrap();
        assert!(first.header.truncated);
        assert_eq!(first.questions.len(), 1);
        let rest = Message::parse(&out[out.len() - 1].data).unwrap();
        assert!(rest.questions.is_empty() && !rest.header.truncated);
        let known: usize = out
            .iter()
            .map(|t| Message::parse(&t.data).unwrap().answers.len())
            .sum();
        assert_eq!(known, 30);
        // A responder receiving the first part waits 400-500 ms for the rest.
        let mut r = Mdns::new(
            Config {
                ipv4: false,
                ..Config::default()
            },
            5,
        );
        r.register_host(OWNER, host_spec(), 0).unwrap();
        r.register_service(OWNER, service_spec("Other"), 0).unwrap();
        run(&mut r, 0, 5000);
        r.handle_packet(peer(), &out[0].data, 10_000);
        let at = r.next_timeout().unwrap();
        assert!((10_400..=10_500).contains(&at));
    }

    #[test]
    fn next_labels() {
        assert_eq!(next_label(b"Lamp", Kind::Service), b"Lamp (2)".to_vec());
        assert_eq!(next_label(b"Lamp (2)", Kind::Service), b"Lamp (3)".to_vec());
        assert_eq!(next_label(b"Lamp (x)", Kind::Service), b"Lamp (x) (2)".to_vec());
        assert_eq!(next_label(b"host", Kind::Host), b"host-2".to_vec());
        assert_eq!(next_label(b"host-9", Kind::Host), b"host-10".to_vec());
        assert_eq!(next_label(b"ab-cd", Kind::Host), b"ab-cd-2".to_vec());
        assert_eq!(next_label(&[b'a'; 63], Kind::Service).len(), 63);
    }

    #[test]
    fn limits_are_enforced() {
        let mut m = mdns();
        let mut count = 0;
        loop {
            let spec = HostSpec::new(
                n(&format!("h{count}.local.")),
                vec!["fd00::1".parse().unwrap(); 4],
            );
            match m.register_host(OWNER, spec, 0) {
                Ok(_) => count += 1,
                Err(e) => {
                    assert_eq!(e, Error::Full);
                    break;
                }
            }
        }
        assert_eq!(count, MAX_PUBLISHED_RECORDS / 4);
        for i in 0..MAX_QUESTIONS / 2 {
            m.resolve_host(&n(&format!("x{i}.local.")), 0).unwrap();
        }
        assert_eq!(
            m.resolve_host(&n("one-more.local."), 0),
            Err(Error::TooManyQueries)
        );
    }
}
