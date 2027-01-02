//! The DNS server Thread devices query, with the discovery proxy (RFC 8766), as OpenThread's
//! `dnssd_server` implements it.
//!
//! A query for a name under the SRP domain (`default.service.arpa.`) is answered from the
//! network's SRP registry when the name is registered there: PTR for a service type or subtype
//! (with SRV, TXT and AAAA of the instance as additional records when there is one), SRV and TXT
//! for an instance (AAAA of its host as additional records), AAAA (and KEY) for a host. Any
//! other name is translated to `.local.` and asked of the shared [`Mdns`] querier: browse, then
//! SRV, TXT and the host's addresses one after the other as OpenThread does, the answer going
//! out when the chain is complete or after [`DEFAULT_QUERY_TIMEOUT_MS`] with what was found.
//! Answers from mDNS have their names translated back and their TTLs capped at 10 s (RFC 8766
//! §5.5.1); link-local, multicast, loopback and unspecified addresses are left out.
//!
//! Response codes as OpenThread: a name outside the domain NXDOMAIN (no upstream forwarding),
//! a name not registered and no mDNS NXDOMAIN, a malformed query FORMERR (also truncated
//! queries and question sets other than one question or SRV+TXT of one name), another opcode
//! NOTIMP, too many queries in flight SERVFAIL. Responses are not authoritative.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv6Addr, SocketAddrV6};

use crate::mdns::{self, Mdns, QueryId};
use crate::message::{
    Header, Key, Message, Question, RData, Rcode, Record, Section, Srv, Writer, opcode, rtype,
};
use crate::name::Name;
use crate::srp;

/// Queries waiting for mDNS (architecture.md Limits); more are answered SERVFAIL.
pub const MAX_IN_FLIGHT: usize = 32;
/// OpenThread's `DNSSD_QUERY_TIMEOUT`.
pub const DEFAULT_QUERY_TIMEOUT_MS: u64 = 6000;
/// Deferred responses kept for [`DiscoveryProxy::poll_response`] (at most one per query in
/// flight).
pub const MAX_RESPONSES: usize = MAX_IN_FLIGHT;
/// Largest response: what fits a 1,280-byte IPv6 packet with the UDP header.
pub const DEFAULT_MAX_RESPONSE_LEN: usize = 1232;
/// TTL cap of answers proxied from mDNS (RFC 8766 §5.5.1).
const PROXY_MAX_TTL: u32 = 10;
/// KEY flags OpenThread uses: authentication and confidentiality permitted, non-zone owner,
/// general signatory.
const KEY_FLAGS: u16 = 0x0201;

/// Settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// The SRP domain, `default.service.arpa.`.
    pub domain: Name,
    /// How long a query may wait for mDNS.
    pub query_timeout_ms: u64,
    /// Largest response sent.
    pub max_response_len: usize,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            domain: srp::Config::default().domain,
            query_timeout_ms: DEFAULT_QUERY_TIMEOUT_MS,
            max_response_len: DEFAULT_MAX_RESPONSE_LEN,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Stage {
    /// Waiting for instances of a service type (mDNS name).
    Browse(Name),
    /// Waiting for an instance's SRV.
    Srv(Name),
    /// Waiting for an instance's TXT; then the host's addresses if `Some`.
    Txt(Name, Option<Name>),
    /// Waiting for a host's addresses (AAAA, or A when `ipv4`).
    Address { host: Name, ipv4: bool },
}

#[derive(Debug)]
struct Pending {
    from: SocketAddrV6,
    request: Header,
    questions: Vec<Question>,
    stage: Stage,
    subscription: Option<QueryId>,
    expires_ms: u64,
    answers: Vec<Record>,
    additionals: Vec<Record>,
}

impl Pending {
    fn asks(&self, t: u16) -> bool {
        self.questions.iter().any(|q| q.qtype == t)
    }

    fn section_for(&self, t: u16) -> Section {
        if self.asks(t) || self.asks(rtype::ANY) {
            Section::Answer
        } else {
            Section::Additional
        }
    }

    fn push(&mut self, section: Section, record: Record) {
        match section {
            Section::Answer => self.answers.push(record),
            _ => self.additionals.push(record),
        }
    }
}

/// The DNS server and discovery proxy of one Thread network.
#[derive(Debug)]
pub struct DiscoveryProxy {
    config: Config,
    local: Name,
    /// At most [`MAX_IN_FLIGHT`].
    pending: Vec<Pending>,
    /// At most [`MAX_RESPONSES`].
    responses: VecDeque<(SocketAddrV6, Vec<u8>)>,
}

fn proxy_address_ok(a: &Ipv6Addr) -> bool {
    !(a.is_unicast_link_local() || a.is_multicast() || a.is_unspecified() || a.is_loopback())
}

impl DiscoveryProxy {
    /// A server with `config`.
    pub fn new(config: Config) -> DiscoveryProxy {
        DiscoveryProxy {
            config,
            local: Name::from_labels(["local"]).unwrap_or_else(|_| Name::root()),
            pending: Vec::new(),
            responses: VecDeque::new(),
        }
    }

    /// Queries waiting for mDNS.
    pub fn in_flight(&self) -> usize {
        self.pending.len()
    }

    fn mdns_name(&self, name: &Name) -> Option<Name> {
        name.replace_suffix(&self.config.domain, &self.local)
    }

    fn srp_name(&self, name: &Name) -> Name {
        name.replace_suffix(&self.local, &self.config.domain)
            .unwrap_or_else(|| name.clone())
    }

    /// Handles a DNS query from a Thread device. Returns the response if it is ready now;
    /// otherwise the query waits for mDNS and its response comes from
    /// [`DiscoveryProxy::poll_response`]. `mdns` is `None` when the proxy to the infrastructure
    /// link is off.
    pub fn handle_query(
        &mut self,
        from: SocketAddrV6,
        msg: &[u8],
        now_ms: u64,
        srp: &srp::Server,
        mdns: Option<&mut Mdns>,
    ) -> Option<Vec<u8>> {
        let (header, _) = Header::parse(msg).ok()?;
        if header.response {
            return None;
        }
        if header.opcode != opcode::QUERY {
            return Some(self.respond(&header, &[], Rcode::NOTIMP, &[], &[]));
        }
        let Ok(m) = Message::parse(msg) else {
            return Some(self.respond(&header, &[], Rcode::FORMERR, &[], &[]));
        };
        let questions = m.questions;
        let shape_ok = match questions.as_slice() {
            [_] => true,
            [a, b] => {
                a.name == b.name
                    && ((a.qtype == rtype::SRV && b.qtype == rtype::TXT)
                        || (a.qtype == rtype::TXT && b.qtype == rtype::SRV))
            }
            _ => false,
        };
        if header.truncated || !shape_ok {
            return Some(self.respond(&header, &[], Rcode::FORMERR, &[], &[]));
        }
        if self
            .pending
            .iter()
            .any(|p| p.from == from && p.request.id == header.id)
        {
            return None;
        }
        let qname = questions[0].name.clone();
        if !qname.ends_with(&self.config.domain) {
            return Some(self.respond(&header, &questions, Rcode::NXDOMAIN, &[], &[]));
        }
        let mut p = Pending {
            from,
            request: header,
            questions,
            stage: Stage::Browse(Name::root()),
            subscription: None,
            expires_ms: now_ms + self.config.query_timeout_ms,
            answers: Vec::new(),
            additionals: Vec::new(),
        };
        if self.resolve_by_srp(&mut p, &qname, srp, now_ms) {
            return Some(self.finish(p, Rcode::NOERROR));
        }
        if qname == self.config.domain {
            return Some(self.finish(p, Rcode::NOERROR));
        }
        let Some(mdns) = mdns else {
            return Some(self.finish(p, Rcode::NXDOMAIN));
        };
        let Some(mdns_name) = self.mdns_name(&qname) else {
            return Some(self.finish(p, Rcode::NXDOMAIN));
        };
        p.stage = if p.asks(rtype::PTR) {
            Stage::Browse(mdns_name)
        } else if p.asks(rtype::SRV) {
            Stage::Srv(mdns_name)
        } else if p.asks(rtype::TXT) {
            Stage::Txt(mdns_name, None)
        } else if p.asks(rtype::AAAA) {
            Stage::Address {
                host: mdns_name,
                ipv4: false,
            }
        } else if p.asks(rtype::A) {
            Stage::Address {
                host: mdns_name,
                ipv4: true,
            }
        } else {
            // Other types are not proxied.
            return Some(self.finish(p, Rcode::NOERROR));
        };
        if self.pending.len() >= MAX_IN_FLIGHT {
            return Some(self.finish(p, Rcode::SERVFAIL));
        }
        if self.subscribe(&mut p, mdns, now_ms).is_err() {
            return Some(self.finish(p, Rcode::SERVFAIL));
        }
        match self.advance(&mut p, mdns, now_ms) {
            Ok(false) => {
                self.pending.push(p);
                None
            }
            Ok(true) => {
                Self::unsubscribe(&mut p, mdns);
                Some(self.finish(p, Rcode::NOERROR))
            }
            Err(()) => {
                Self::unsubscribe(&mut p, mdns);
                Some(self.finish(p, Rcode::SERVFAIL))
            }
        }
    }

    /// Lets waiting queries look at what mDNS found; call it with every [`mdns::Event`].
    pub fn handle_mdns_event(&mut self, event: &mdns::Event, mdns: &mut Mdns, now_ms: u64) {
        let relevant = matches!(
            event,
            mdns::Event::ServiceFound { .. }
                | mdns::Event::ServiceResolved { .. }
                | mdns::Event::HostResolved { .. }
        );
        if !relevant || self.pending.is_empty() {
            return;
        }
        for mut p in std::mem::take(&mut self.pending) {
            match self.advance(&mut p, mdns, now_ms) {
                Ok(false) => self.pending.push(p),
                Ok(true) => {
                    Self::unsubscribe(&mut p, mdns);
                    self.queue(p, Rcode::NOERROR);
                }
                Err(()) => {
                    Self::unsubscribe(&mut p, mdns);
                    self.queue(p, Rcode::SERVFAIL);
                }
            }
        }
    }

    /// When [`DiscoveryProxy::handle_timeout`] must next be called.
    pub fn next_timeout(&self) -> Option<u64> {
        self.pending.iter().map(|p| p.expires_ms).min()
    }

    /// Answers queries whose time is up with what was found.
    pub fn handle_timeout(&mut self, now_ms: u64, mdns: &mut Mdns) {
        while let Some(index) = self.pending.iter().position(|p| p.expires_ms <= now_ms) {
            let mut p = self.pending.swap_remove(index);
            Self::unsubscribe(&mut p, mdns);
            self.queue(p, Rcode::NOERROR);
        }
    }

    /// Drops every waiting query (the proxy is stopping) and their mDNS questions.
    pub fn stop(&mut self, mdns: &mut Mdns) {
        for mut p in std::mem::take(&mut self.pending) {
            Self::unsubscribe(&mut p, mdns);
        }
    }

    /// A deferred response and where to send it.
    pub fn poll_response(&mut self) -> Option<(SocketAddrV6, Vec<u8>)> {
        self.responses.pop_front()
    }

    fn queue(&mut self, p: Pending, rcode: Rcode) {
        let from = p.from;
        let response = self.finish(p, rcode);
        if self.responses.len() >= MAX_RESPONSES {
            self.responses.pop_front();
        }
        self.responses.push_back((from, response));
    }

    fn subscribe(&self, p: &mut Pending, mdns: &mut Mdns, now_ms: u64) -> Result<(), mdns::Error> {
        let id = match &p.stage {
            Stage::Browse(t) => mdns.browse(t, now_ms)?,
            Stage::Srv(i) | Stage::Txt(i, _) => mdns.resolve_service(i, now_ms)?,
            Stage::Address { host, .. } => mdns.resolve_host(host, now_ms)?,
        };
        p.subscription = Some(id);
        Ok(())
    }

    fn unsubscribe(p: &mut Pending, mdns: &mut Mdns) {
        if let Some(id) = p.subscription.take() {
            mdns.stop(id);
        }
    }

    /// Moves a query along its chain with what the cache holds. `Ok(true)` when complete.
    fn advance(&self, p: &mut Pending, mdns: &mut Mdns, now_ms: u64) -> Result<bool, ()> {
        let qname = p.questions[0].name.clone();
        loop {
            let stage = p.stage.clone();
            let next = match &stage {
                Stage::Browse(service_type) => {
                    let found = mdns.browse_results(service_type, now_ms);
                    if found.is_empty() {
                        return Ok(false);
                    }
                    for (instance, ttl) in &found {
                        let record = Record::new(
                            qname.clone(),
                            (*ttl).min(PROXY_MAX_TTL),
                            RData::Ptr(self.srp_name(instance)),
                        );
                        p.answers.push(record);
                    }
                    // One instance: its SRV, TXT and addresses follow as additional records.
                    // Service type enumeration lists types, which have no SRV.
                    let enumeration = service_type
                        .first_label()
                        .is_some_and(|l| l.eq_ignore_ascii_case(b"_services"));
                    match found.as_slice() {
                        [(instance, _)] if !enumeration => Stage::Srv(instance.clone()),
                        _ => return Ok(true),
                    }
                }
                Stage::Srv(instance) => {
                    let Some(info) = mdns.service_info(instance, now_ms) else {
                        return Ok(false);
                    };
                    let srv = Srv {
                        priority: info.priority,
                        weight: info.weight,
                        port: info.port,
                        target: self.srp_name(&info.host),
                    };
                    let record = Record::new(
                        self.srp_name(instance),
                        info.ttl.min(PROXY_MAX_TTL),
                        RData::Srv(srv),
                    );
                    p.push(p.section_for(rtype::SRV), record);
                    if p.asks(rtype::SRV) && !p.asks(rtype::TXT) {
                        Stage::Address {
                            host: info.host,
                            ipv4: false,
                        }
                    } else {
                        Stage::Txt(instance.clone(), Some(info.host))
                    }
                }
                Stage::Txt(instance, host) => {
                    let Some((txt, ttl)) = mdns.txt(instance, now_ms) else {
                        return Ok(false);
                    };
                    let record =
                        Record::new(self.srp_name(instance), ttl.min(PROXY_MAX_TTL), RData::Txt(txt));
                    p.push(p.section_for(rtype::TXT), record);
                    match host {
                        Some(host) if !(p.asks(rtype::TXT) && !p.asks(rtype::SRV)) => Stage::Address {
                            host: host.clone(),
                            ipv4: false,
                        },
                        _ => return Ok(true),
                    }
                }
                Stage::Address { host, ipv4 } => {
                    let addresses = mdns.host_addresses(host, now_ms);
                    let wanted: Vec<(IpAddr, u32)> = addresses
                        .into_iter()
                        .filter(|(a, _)| a.is_ipv4() == *ipv4)
                        .collect();
                    if wanted.is_empty() {
                        return Ok(false);
                    }
                    let name = self.srp_name(host);
                    let section = p.section_for(if *ipv4 { rtype::A } else { rtype::AAAA });
                    for (address, ttl) in wanted {
                        let data = match address {
                            IpAddr::V6(a) if proxy_address_ok(&a) => RData::Aaaa(a),
                            IpAddr::V4(a) => RData::A(a),
                            IpAddr::V6(_) => continue,
                        };
                        p.push(section, Record::new(name.clone(), ttl.min(PROXY_MAX_TTL), data));
                    }
                    return Ok(true);
                }
            };
            Self::unsubscribe(p, mdns);
            p.stage = next;
            self.subscribe(p, mdns, now_ms).map_err(|_| ())?;
        }
    }

    /// Answers from the SRP registry (OpenThread's `ResolveBySrp`); false if the name is not
    /// registered.
    fn resolve_by_srp(&self, p: &mut Pending, qname: &Name, srp: &srp::Server, now_ms: u64) -> bool {
        let ttl_of =
            |ttl: u32, remaining_ms: u64| ttl.min(u32::try_from(remaining_ms / 1000).unwrap_or(u32::MAX));
        let mut matched: Vec<(&srp::Host, &srp::Service)> = Vec::new();
        for host in srp.hosts().iter().filter(|h| !h.is_deleted()) {
            let host_ttl = ttl_of(host.ttl(), host.remaining_lease_ms(now_ms));
            if host.name() == qname {
                if p.asks(rtype::AAAA) || p.asks(rtype::A) || p.asks(rtype::ANY) {
                    let section = p.section_for(rtype::AAAA);
                    for a in host.addresses() {
                        p.push(
                            section,
                            Record::new(host.name().clone(), host_ttl, RData::Aaaa(*a)),
                        );
                    }
                }
                if p.asks(rtype::KEY) || p.asks(rtype::ANY) {
                    p.push(Section::Answer, key_record(host, host_ttl));
                }
                return true;
            }
            for service in host.active_services() {
                let data = service.data();
                if data.instance == *qname {
                    if p.asks(rtype::KEY) || p.asks(rtype::ANY) {
                        p.push(Section::Answer, key_record(host, host_ttl));
                    }
                    if p.asks(rtype::SRV) || p.asks(rtype::TXT) || p.asks(rtype::ANY) {
                        self.service_records(p, host, service, now_ms);
                    }
                    return true;
                }
                let browsed = data.service_type == *qname || data.subtypes.contains(qname);
                if browsed && (p.asks(rtype::PTR) || p.asks(rtype::ANY)) {
                    let ttl = ttl_of(service.ttl(), service.remaining_lease_ms(now_ms));
                    p.answers
                        .push(Record::new(qname.clone(), ttl, RData::Ptr(data.instance.clone())));
                    matched.push((host, service));
                }
            }
        }
        if matched.is_empty() {
            return false;
        }
        if let [(host, service)] = matched.as_slice()
            && p.asks(rtype::PTR)
        {
            self.service_records(p, host, service, now_ms);
        }
        true
    }

    /// SRV and TXT (each in the answer section if asked, else additional), then the host's
    /// addresses as additional records (none for ANY), as OpenThread's
    /// `AppendServiceRecords`.
    fn service_records(&self, p: &mut Pending, host: &srp::Host, service: &srp::Service, now_ms: u64) {
        let data = service.data();
        let ttl = service
            .ttl()
            .min(u32::try_from(service.remaining_lease_ms(now_ms) / 1000).unwrap_or(u32::MAX));
        let srv = Srv {
            priority: data.priority,
            weight: data.weight,
            port: data.port,
            target: host.name().clone(),
        };
        let txt = if data.txt.is_empty() {
            vec![0]
        } else {
            data.txt.clone()
        };
        let any = p.asks(rtype::ANY);
        let srv_section = p.section_for(rtype::SRV);
        let txt_section = p.section_for(rtype::TXT);
        p.push(
            srv_section,
            Record::new(data.instance.clone(), ttl, RData::Srv(srv)),
        );
        p.push(
            txt_section,
            Record::new(data.instance.clone(), ttl, RData::Txt(txt)),
        );
        if !any {
            let host_ttl = host
                .ttl()
                .min(u32::try_from(host.remaining_lease_ms(now_ms) / 1000).unwrap_or(u32::MAX));
            for a in host.addresses() {
                p.additionals
                    .push(Record::new(host.name().clone(), host_ttl, RData::Aaaa(*a)));
            }
        }
    }

    fn finish(&self, p: Pending, rcode: Rcode) -> Vec<u8> {
        if rcode == Rcode::SERVFAIL {
            // OpenThread sends a failure with no records at all.
            return self.respond(&p.request, &[], rcode, &[], &[]);
        }
        self.respond(&p.request, &p.questions, rcode, &p.answers, &p.additionals)
    }

    fn respond(
        &self,
        request: &Header,
        questions: &[Question],
        rcode: Rcode,
        answers: &[Record],
        additionals: &[Record],
    ) -> Vec<u8> {
        let header = Header {
            rcode,
            ..Header::response_to(request)
        };
        let mut w = Writer::new(&header, self.config.max_response_len);
        for q in questions {
            let _ = w.question(q);
        }
        for r in answers {
            if w.record(Section::Answer, r).is_err() {
                w.set_truncated(true);
                return w.finish();
            }
        }
        for r in additionals {
            let _ = w.record(Section::Additional, r);
        }
        w.finish()
    }
}

fn key_record(host: &srp::Host, ttl: u32) -> Record {
    Record::new(
        host.name().clone(),
        ttl,
        RData::Key(Key {
            flags: KEY_FLAGS,
            protocol: 3,
            algorithm: 13,
            public_key: host.key().to_vec(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mdns::{Config as MdnsConfig, Destination};
    use crate::srp::tests::{Client, TestService, from, n, rcode_of};

    fn device() -> SocketAddrV6 {
        "[fd00:db8::99]:40000".parse().unwrap()
    }

    fn query(id: u16, name: &str, types: &[u16]) -> Vec<u8> {
        Message {
            header: Header {
                id,
                recursion_desired: true,
                ..Header::default()
            },
            questions: types.iter().map(|&t| Question::new(n(name), t)).collect(),
            ..Message::default()
        }
        .to_bytes()
        .unwrap()
    }

    fn srp_with_matter() -> srp::Server {
        let mut server = srp::Server::new(srp::Config::default());
        let mut c = Client::new(1, "ot01");
        let mut s = TestService::new("ABCD-1234", "_matter._tcp", 5540);
        s.subtypes = vec!["_I00AA"];
        c.services.push(s);
        c.addresses = vec!["fd00:db8::1".parse().unwrap(), "fd11:22::5".parse().unwrap()];
        let r = server
            .handle_update(from(), &c.update(1, 7200, Some(86400)), 0)
            .unwrap();
        assert_eq!(rcode_of(&r), Rcode::NOERROR);
        server
    }

    #[test]
    fn answers_from_srp() {
        let srp = srp_with_matter();
        let mut dp = DiscoveryProxy::new(Config::default());
        // PTR browse: one instance, so SRV, TXT and AAAA follow as additional records.
        let r = dp
            .handle_query(
                device(),
                &query(1, "_matter._tcp.default.service.arpa.", &[rtype::PTR]),
                1000,
                &srp,
                None,
            )
            .unwrap();
        let m = Message::parse(&r).unwrap();
        assert_eq!(m.header.id, 1);
        assert!(m.header.response && m.header.recursion_desired);
        assert_eq!(m.header.rcode, Rcode::NOERROR);
        assert_eq!(m.questions.len(), 1);
        assert_eq!(m.answers.len(), 1);
        assert_eq!(
            m.answers[0].data,
            RData::Ptr(n("ABCD-1234._matter._tcp.default.service.arpa."))
        );
        assert_eq!(m.answers[0].ttl, 7199);
        let types: Vec<u16> = m.additionals.iter().map(Record::rtype).collect();
        assert_eq!(types, vec![rtype::SRV, rtype::TXT, rtype::AAAA, rtype::AAAA]);
        // Subtype.
        let r = dp
            .handle_query(
                device(),
                &query(2, "_I00AA._sub._matter._tcp.default.service.arpa.", &[rtype::PTR]),
                1000,
                &srp,
                None,
            )
            .unwrap();
        assert_eq!(Message::parse(&r).unwrap().answers.len(), 1);
        // SRV + TXT of the instance.
        let inst = "ABCD-1234._matter._tcp.default.service.arpa.";
        let r = dp
            .handle_query(
                device(),
                &query(3, inst, &[rtype::SRV, rtype::TXT]),
                1000,
                &srp,
                None,
            )
            .unwrap();
        let m = Message::parse(&r).unwrap();
        assert_eq!(
            m.answers.iter().map(Record::rtype).collect::<Vec<_>>(),
            vec![rtype::SRV, rtype::TXT]
        );
        assert_eq!(m.additionals.len(), 2);
        assert!(
            matches!(&m.answers[0].data, RData::Srv(s) if s.port == 5540 && s.target == n("ot01.default.service.arpa."))
        );
        // TXT only: SRV goes to the additional section.
        let r = dp
            .handle_query(device(), &query(4, inst, &[rtype::TXT]), 1000, &srp, None)
            .unwrap();
        let m = Message::parse(&r).unwrap();
        assert_eq!(m.answers[0].rtype(), rtype::TXT);
        assert_eq!(m.additionals[0].rtype(), rtype::SRV);
        // AAAA of the host; TTL shrinks with the lease.
        let r = dp
            .handle_query(
                device(),
                &query(5, "ot01.default.service.arpa.", &[rtype::AAAA]),
                7_000_000,
                &srp,
                None,
            )
            .unwrap();
        let m = Message::parse(&r).unwrap();
        assert_eq!(m.answers.len(), 2);
        assert_eq!(m.answers[0].ttl, 200);
        // KEY.
        let r = dp
            .handle_query(
                device(),
                &query(6, "ot01.default.service.arpa.", &[rtype::KEY]),
                1000,
                &srp,
                None,
            )
            .unwrap();
        assert!(
            matches!(&Message::parse(&r).unwrap().answers[0].data, RData::Key(k) if k.public_key.len() == 64)
        );
        // A registered name without the asked type: NOERROR, nothing.
        let r = dp
            .handle_query(
                device(),
                &query(7, "ot01.default.service.arpa.", &[rtype::TXT]),
                1000,
                &srp,
                None,
            )
            .unwrap();
        let m = Message::parse(&r).unwrap();
        assert_eq!(m.header.rcode, Rcode::NOERROR);
        assert!(m.answers.is_empty());
    }

    #[test]
    fn response_codes() {
        let srp = srp_with_matter();
        let mut dp = DiscoveryProxy::new(Config::default());
        let rcode = |r: Option<Vec<u8>>| rcode_of(&r.unwrap());
        assert_eq!(
            rcode(dp.handle_query(device(), &query(1, "example.com.", &[rtype::A]), 0, &srp, None)),
            Rcode::NXDOMAIN
        );
        assert_eq!(
            rcode(dp.handle_query(
                device(),
                &query(1, "nope.default.service.arpa.", &[rtype::AAAA]),
                0,
                &srp,
                None
            )),
            Rcode::NXDOMAIN
        );
        assert_eq!(
            rcode(dp.handle_query(
                device(),
                &query(1, "default.service.arpa.", &[rtype::SOA]),
                0,
                &srp,
                None
            )),
            Rcode::NOERROR
        );
        let mut update = query(1, "x.default.service.arpa.", &[rtype::A]);
        update[2] = 5 << 3;
        assert_eq!(
            rcode(dp.handle_query(device(), &update, 0, &srp, None)),
            Rcode::NOTIMP
        );
        assert_eq!(
            rcode(dp.handle_query(
                device(),
                &query(1, "a.default.service.arpa.", &[rtype::A, rtype::AAAA]),
                0,
                &srp,
                None
            )),
            Rcode::FORMERR
        );
        assert_eq!(
            rcode(dp.handle_query(device(), &query(1, "a.default.service.arpa.", &[]), 0, &srp, None)),
            Rcode::FORMERR
        );
        let q = query(1, "a.default.service.arpa.", &[rtype::A]);
        assert_eq!(
            rcode(dp.handle_query(device(), &q[..q.len() - 2], 0, &srp, None)),
            Rcode::FORMERR
        );
        let mut response = q.clone();
        response[2] |= 0x80;
        assert!(dp.handle_query(device(), &response, 0, &srp, None).is_none());
    }

    fn lan() -> std::net::SocketAddr {
        "[fe80::50]:5353".parse().unwrap()
    }

    fn mdns_response(records: Vec<Record>) -> Vec<u8> {
        Message {
            header: Header {
                response: true,
                ..Header::default()
            },
            answers: records,
            ..Message::default()
        }
        .to_bytes()
        .unwrap()
    }

    /// Feeds mDNS events to the proxy until none are left.
    fn pump(dp: &mut DiscoveryProxy, mdns: &mut Mdns, now: u64) {
        while let Some(e) = mdns.poll_event() {
            dp.handle_mdns_event(&e, mdns, now);
        }
    }

    #[test]
    fn proxies_to_mdns() {
        let srp = srp::Server::new(srp::Config::default());
        let mut mdns = Mdns::new(MdnsConfig::default(), 3);
        let mut dp = DiscoveryProxy::new(Config::default());
        let r = dp.handle_query(
            device(),
            &query(9, "_hap._tcp.default.service.arpa.", &[rtype::PTR]),
            0,
            &srp,
            Some(&mut mdns),
        );
        assert!(r.is_none());
        assert_eq!(dp.in_flight(), 1);
        // The browse question goes out on the infrastructure link.
        let t = mdns.next_timeout().unwrap();
        mdns.handle_timeout(t);
        let sent: Vec<_> = std::iter::from_fn(|| mdns.poll_transmit()).collect();
        assert!(
            sent.iter()
                .any(|t| t.to == Destination::Multicast(mdns::Family::V6))
        );
        let q = Message::parse(&sent[0].data).unwrap();
        assert_eq!(q.questions[0].name, n("_hap._tcp.local."));
        // A responder on the LAN answers PTR with SRV, TXT and addresses.
        let inst = n("Fan._hap._tcp.local.");
        let srv = Srv {
            priority: 0,
            weight: 0,
            port: 80,
            target: n("fan.local."),
        };
        let records = vec![
            Record::new(n("_hap._tcp.local."), 4500, RData::Ptr(inst.clone())),
            Record::new(inst.clone(), 120, RData::Srv(srv)),
            Record::new(inst.clone(), 4500, RData::Txt(b"\x03c=1".to_vec())),
            Record::new(n("fan.local."), 120, RData::Aaaa("fe80::1".parse().unwrap())),
            Record::new(n("fan.local."), 120, RData::Aaaa("fd00:aa::1".parse().unwrap())),
        ];
        mdns.handle_packet(lan(), &mdns_response(records), t + 30);
        pump(&mut dp, &mut mdns, t + 30);
        let (to, r) = dp.poll_response().unwrap();
        assert_eq!(to, device());
        let m = Message::parse(&r).unwrap();
        assert_eq!(m.header.id, 9);
        assert_eq!(
            m.answers[0].data,
            RData::Ptr(n("Fan._hap._tcp.default.service.arpa."))
        );
        assert_eq!(m.answers[0].ttl, 10);
        let srv = m.additionals.iter().find_map(|r| match &r.data {
            RData::Srv(s) => Some(s.clone()),
            _ => None,
        });
        assert_eq!(srv.unwrap().target, n("fan.default.service.arpa."));
        let addresses: Vec<&RData> = m
            .additionals
            .iter()
            .filter(|r| r.rtype() == rtype::AAAA)
            .map(|r| &r.data)
            .collect();
        assert_eq!(addresses, vec![&RData::Aaaa("fd00:aa::1".parse().unwrap())]);
        assert_eq!(dp.in_flight(), 0);
        // Its questions were stopped; a second query is answered at once from the cache.
        let r = dp
            .handle_query(
                device(),
                &query(10, "fan.default.service.arpa.", &[rtype::AAAA]),
                t + 100,
                &srp,
                Some(&mut mdns),
            )
            .unwrap();
        assert_eq!(Message::parse(&r).unwrap().answers.len(), 1);
    }

    #[test]
    fn two_proxies_share_one_querier() {
        let srp = srp::Server::new(srp::Config::default());
        let mut mdns = Mdns::new(
            MdnsConfig {
                ipv4: false,
                ..MdnsConfig::default()
            },
            3,
        );
        let mut a = DiscoveryProxy::new(Config::default());
        let mut b = DiscoveryProxy::new(Config::default());
        let name = "lamp.default.service.arpa.";
        assert!(
            a.handle_query(
                device(),
                &query(1, name, &[rtype::AAAA]),
                0,
                &srp,
                Some(&mut mdns)
            )
            .is_none()
        );
        assert!(
            b.handle_query(
                device(),
                &query(2, name, &[rtype::AAAA]),
                0,
                &srp,
                Some(&mut mdns)
            )
            .is_none()
        );
        let mut sent = Vec::new();
        let mut t = 0;
        while let Some(next) = mdns.next_timeout().filter(|&next| next <= 200) {
            t = next;
            mdns.handle_timeout(t);
            sent.extend(std::iter::from_fn(|| mdns.poll_transmit()));
        }
        let aaaa_questions = sent
            .iter()
            .flat_map(|t| Message::parse(&t.data).unwrap().questions)
            .filter(|q| q.qtype == rtype::AAAA)
            .count();
        assert_eq!(aaaa_questions, 1);
        mdns.handle_packet(
            lan(),
            &mdns_response(vec![Record::new(
                n("lamp.local."),
                120,
                RData::Aaaa("fd00::4".parse().unwrap()),
            )]),
            t + 5,
        );
        while let Some(e) = mdns.poll_event() {
            a.handle_mdns_event(&e, &mut mdns, t + 5);
            b.handle_mdns_event(&e, &mut mdns, t + 5);
        }
        assert_eq!(
            Message::parse(&a.poll_response().unwrap().1).unwrap().header.id,
            1
        );
        assert_eq!(
            Message::parse(&b.poll_response().unwrap().1).unwrap().header.id,
            2
        );
    }

    #[test]
    fn times_out_with_nothing() {
        let srp = srp::Server::new(srp::Config::default());
        let mut mdns = Mdns::new(MdnsConfig::default(), 3);
        let mut dp = DiscoveryProxy::new(Config::default());
        assert!(
            dp.handle_query(
                device(),
                &query(4, "gone.default.service.arpa.", &[rtype::AAAA]),
                100,
                &srp,
                Some(&mut mdns)
            )
            .is_none()
        );
        // A retransmission while waiting is dropped.
        assert!(
            dp.handle_query(
                device(),
                &query(4, "gone.default.service.arpa.", &[rtype::AAAA]),
                200,
                &srp,
                Some(&mut mdns)
            )
            .is_none()
        );
        assert_eq!(dp.next_timeout(), Some(100 + DEFAULT_QUERY_TIMEOUT_MS));
        dp.handle_timeout(100 + DEFAULT_QUERY_TIMEOUT_MS, &mut mdns);
        let (_, r) = dp.poll_response().unwrap();
        let m = Message::parse(&r).unwrap();
        assert_eq!(m.header.rcode, Rcode::NOERROR);
        assert!(m.answers.is_empty());
        assert_eq!(dp.next_timeout(), None);
    }

    #[test]
    fn in_flight_limit() {
        let srp = srp::Server::new(srp::Config::default());
        let mut mdns = Mdns::new(MdnsConfig::default(), 3);
        let mut dp = DiscoveryProxy::new(Config::default());
        for i in 0..MAX_IN_FLIGHT {
            let q = query(i as u16, &format!("h{i}.default.service.arpa."), &[rtype::AAAA]);
            assert!(dp.handle_query(device(), &q, 0, &srp, Some(&mut mdns)).is_none());
        }
        let q = query(999, "late.default.service.arpa.", &[rtype::AAAA]);
        assert_eq!(
            rcode_of(&dp.handle_query(device(), &q, 0, &srp, Some(&mut mdns)).unwrap()),
            Rcode::SERVFAIL
        );
        dp.stop(&mut mdns);
        assert_eq!(dp.in_flight(), 0);
    }

    #[test]
    fn random_queries_never_panic() {
        let srp = srp_with_matter();
        let mut mdns = Mdns::new(MdnsConfig::default(), 3);
        let mut dp = DiscoveryProxy::new(Config::default());
        let mut rng = crate::message::tests::TestRng(77);
        let base = query(
            1,
            "ABCD-1234._matter._tcp.default.service.arpa.",
            &[rtype::SRV, rtype::TXT],
        );
        for i in 0..3000u64 {
            let mut q = base.clone();
            for _ in 0..1 + rng.below(4) {
                let at = rng.below(q.len() as u64) as usize;
                q[at] = rng.next_u64() as u8;
            }
            let _ = dp.handle_query(device(), &q, i, &srp, Some(&mut mdns));
            dp.handle_timeout(i, &mut mdns);
        }
        assert!(dp.in_flight() <= MAX_IN_FLIGHT);
    }
}
