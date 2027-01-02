//! The advertising proxy: publishes on the infrastructure link, through the shared [`Mdns`],
//! what Thread devices registered with one network's SRP server, as OpenThread's
//! `srp_advertising_proxy` does.
//!
//! `<host>.default.service.arpa.` becomes `<host>.local.` with the host's addresses that pass
//! the caller's filter (the border router passes "not link-local, not mesh-local");
//! `<instance>.<type>.default.service.arpa.` becomes `<instance>.<type>.local.` with its
//! subtypes, its SRV pointing at `<host>.local.` and its TXT unchanged. TTLs are mDNS's own
//! (120 s for addresses and SRV, 4,500 s for TXT and PTR).
//!
//! With [`srp::Config::defer_commit`] set, an SRP update is held until mDNS has probed its new
//! names: the proxy registers what the update would leave in place, and when every name is
//! published it commits the update ([`srp::Server::complete_update`]); a name taken on the link
//! (or by another network of this process) refuses the update with YXDOMAIN under
//! [`ConflictPolicy::Report`] (OpenThread's behaviour: the device retries, and succeeds once the
//! other holder is gone), or is renamed under [`ConflictPolicy::Rename`]. Whatever happens, the
//! proxy then makes mDNS match the registry again (committed state plus updates still
//! waiting), so a refused update leaves nothing behind and removals, expiries and changes are
//! followed. Registrations carry the proxy's [`Owner`], so networks sharing the [`Mdns`] never
//! touch each other's records.

use std::net::{IpAddr, Ipv6Addr};

use crate::mdns::{self, ConflictPolicy, HOST_TTL, HostSpec, Mdns, OTHER_TTL, Owner, RegState, ServiceSpec};
use crate::message::Rcode;
use crate::name::Name;
use crate::srp::{self, ServiceData, UpdateId};

/// Which host addresses are published on the infrastructure link.
pub type AddressFilter = Box<dyn Fn(&Ipv6Addr) -> bool + Send>;

/// Settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// The owner of this proxy's mDNS registrations (one per Thread network).
    pub owner: Owner,
    /// The SRP domain, `default.service.arpa.`.
    pub srp_domain: Name,
    /// What a taken name does: [`ConflictPolicy::Report`] (default, OpenThread's) refuses the
    /// SRP update; [`ConflictPolicy::Rename`] publishes under another name.
    pub policy: ConflictPolicy,
}

impl Config {
    /// The defaults for `owner`.
    pub fn new(owner: Owner) -> Config {
        Config {
            owner,
            srp_domain: srp::Config::default().domain,
            policy: ConflictPolicy::Report,
        }
    }
}

#[derive(Debug, Clone)]
struct Advertised {
    srp_host: Name,
    host_published: bool,
    /// mDNS instance names registered for this host (as requested, before any rename).
    services: Vec<Name>,
}

#[derive(Debug, Default)]
struct Desired {
    addresses: Vec<Ipv6Addr>,
    services: Vec<ServiceData>,
}

/// The advertising proxy of one Thread network.
pub struct AdvertisingProxy {
    config: Config,
    local: Name,
    filter: AddressFilter,
    /// One per SRP host with something published: at most [`srp::MAX_HOSTS`], with at most
    /// [`srp::MAX_SERVICES`] services over all.
    hosts: Vec<Advertised>,
}

impl std::fmt::Debug for AdvertisingProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdvertisingProxy")
            .field("config", &self.config)
            .field("hosts", &self.hosts)
            .finish()
    }
}

/// The filter OpenThread applies, given the mesh-local prefix: no link-local and no
/// mesh-local addresses.
pub fn default_filter(mesh_local_prefix: [u8; 8]) -> AddressFilter {
    Box::new(move |a: &Ipv6Addr| !a.is_unicast_link_local() && a.octets()[..8] != mesh_local_prefix)
}

impl AdvertisingProxy {
    /// A proxy with `config` publishing the addresses `filter` accepts.
    pub fn new(config: Config, filter: AddressFilter) -> AdvertisingProxy {
        AdvertisingProxy {
            config,
            local: Name::from_labels(["local"]).unwrap_or_else(|_| Name::root()),
            filter,
            hosts: Vec::new(),
        }
    }

    /// Its owner in the [`Mdns`].
    pub fn owner(&self) -> Owner {
        self.config.owner
    }

    /// Whether an SRP host has something published.
    pub fn is_advertised(&self, srp_host: &Name) -> bool {
        self.hosts.iter().any(|h| h.srp_host == *srp_host)
    }

    /// Replaces the address filter (the mesh-local prefix changed) and republishes.
    pub fn set_address_filter(
        &mut self,
        filter: AddressFilter,
        srp: &mut srp::Server,
        mdns: &mut Mdns,
        now_ms: u64,
    ) {
        self.filter = filter;
        self.resync_all(srp, mdns, now_ms);
    }

    /// Makes mDNS match the whole registry (at start, or after the link came back).
    pub fn resync_all(&mut self, srp: &mut srp::Server, mdns: &mut Mdns, now_ms: u64) {
        let mut names: Vec<Name> = srp.hosts().iter().map(|h| h.name().clone()).collect();
        names.extend(srp.pending_updates().iter().map(|p| p.host_name().clone()));
        names.extend(self.hosts.iter().map(|h| h.srp_host.clone()));
        names.dedup();
        for name in names {
            self.sync(&name, srp, mdns, now_ms);
        }
        self.check_pending(srp, mdns, now_ms);
    }

    /// Withdraws everything this proxy published (the network or the link stops). The caller
    /// also turns [`srp::Config::defer_commit`] off.
    pub fn stop(&mut self, mdns: &mut Mdns, now_ms: u64) {
        mdns.unregister_owner(self.config.owner, now_ms);
        self.hosts.clear();
    }

    /// Follows an SRP server event; call it with every [`srp::Event`] of this network.
    pub fn handle_srp_event(
        &mut self,
        event: &srp::Event,
        srp: &mut srp::Server,
        mdns: &mut Mdns,
        now_ms: u64,
    ) {
        let host = match event {
            srp::Event::UpdatePending { host, .. } | srp::Event::UpdateRejected { host, .. } => host,
            srp::Event::HostRegistered { host, .. } => &host.name,
            srp::Event::HostRemoved { name, .. } => name,
            srp::Event::ServiceAdded(info) | srp::Event::ServiceUpdated(info) => &info.host,
            srp::Event::ServiceRemoved { host, .. } => host,
        };
        self.sync(host, srp, mdns, now_ms);
        self.check_pending(srp, mdns, now_ms);
    }

    /// Follows an mDNS event; call it with every [`mdns::Event`] (others' are ignored).
    pub fn handle_mdns_event(
        &mut self,
        event: &mdns::Event,
        srp: &mut srp::Server,
        mdns: &mut Mdns,
        now_ms: u64,
    ) {
        let owner = match event {
            mdns::Event::Registered { owner, .. }
            | mdns::Event::Conflict { owner, .. }
            | mdns::Event::Renamed { owner, .. } => *owner,
            _ => return,
        };
        if owner == self.config.owner {
            self.check_pending(srp, mdns, now_ms);
        }
    }

    fn to_local(&self, name: &Name) -> Option<Name> {
        name.replace_suffix(&self.config.srp_domain, &self.local)
    }

    /// The registry's state of a host with the updates still waiting applied in order.
    fn desired(srp: &srp::Server, host: &Name) -> Desired {
        let mut d = Desired::default();
        if let Some(h) = srp.host(host).filter(|h| !h.is_deleted()) {
            d.addresses = h.addresses().to_vec();
            d.services = h.active_services().map(|s| s.data().clone()).collect();
        }
        for p in srp.pending_updates().iter().filter(|p| p.host_name() == host) {
            if p.is_removal() {
                d = Desired::default();
                continue;
            }
            d.addresses = p.addresses().to_vec();
            for s in p.services() {
                d.services.retain(|x| x.instance != s.data.instance);
                if !s.deleted {
                    d.services.push(s.data.clone());
                }
            }
        }
        d
    }

    fn service_spec(&self, s: &ServiceData, mdns_host: &Name) -> Option<ServiceSpec> {
        Some(ServiceSpec {
            instance: s.instance_label().to_vec(),
            service_type: self.to_local(&s.service_type)?,
            subtypes: s.subtype_labels().map(<[u8]>::to_vec).collect(),
            host: mdns_host.clone(),
            port: s.port,
            priority: s.priority,
            weight: s.weight,
            txt: s.txt.clone(),
            srv_ttl: HOST_TTL,
            other_ttl: OTHER_TTL,
            policy: self.config.policy,
        })
    }

    fn sync(&mut self, srp_host: &Name, srp: &srp::Server, mdns: &mut Mdns, now_ms: u64) {
        let Some(mdns_host) = self.to_local(srp_host) else {
            return;
        };
        let d = Self::desired(srp, srp_host);
        let addresses: Vec<IpAddr> = d
            .addresses
            .iter()
            .filter(|a| (self.filter)(a))
            .map(|a| IpAddr::V6(*a))
            .collect();
        let owner = self.config.owner;
        let index = match self.hosts.iter().position(|h| h.srp_host == *srp_host) {
            Some(i) => i,
            None if addresses.is_empty() && d.services.is_empty() => return,
            None => {
                self.hosts.push(Advertised {
                    srp_host: srp_host.clone(),
                    host_published: false,
                    services: Vec::new(),
                });
                self.hosts.len() - 1
            }
        };
        let published = if addresses.is_empty() {
            false
        } else {
            let spec = HostSpec {
                name: mdns_host.clone(),
                addresses,
                ttl: HOST_TTL,
                policy: self.config.policy,
            };
            mdns.register_host(owner, spec, now_ms).is_ok()
        };
        if !published && self.hosts[index].host_published {
            mdns.unregister_host(owner, &mdns_host, now_ms);
        }
        self.hosts[index].host_published = published;

        let mut names = Vec::new();
        for s in &d.services {
            let Some(spec) = self.service_spec(s, &mdns_host) else {
                continue;
            };
            let Ok(name) = spec.instance_name() else { continue };
            // A failed registration leaves no state, which refuses a waiting update.
            let _ = mdns.register_service(owner, spec, now_ms);
            // An instance moving between hosts of the same key now belongs to this one.
            for (i, other) in self.hosts.iter_mut().enumerate() {
                if i != index {
                    other.services.retain(|n| *n != name);
                }
            }
            names.push(name);
        }
        let gone: Vec<Name> = self.hosts[index]
            .services
            .iter()
            .filter(|n| !names.contains(n))
            .cloned()
            .collect();
        for name in gone {
            mdns.unregister_service(owner, &name, now_ms);
        }
        self.hosts[index].services = names;
        self.hosts.retain(|h| h.host_published || !h.services.is_empty());
    }

    /// Commits or refuses waiting updates whose names are all published or one is taken.
    fn check_pending(&mut self, srp: &mut srp::Server, mdns: &Mdns, now_ms: u64) {
        let owner = self.config.owner;
        let mut done: Vec<(UpdateId, Result<(), Rcode>)> = Vec::new();
        for p in srp.pending_updates() {
            if p.is_removal() {
                done.push((p.id(), Ok(())));
                continue;
            }
            let Some(mdns_host) = self.to_local(p.host_name()) else {
                done.push((p.id(), Err(Rcode::SERVFAIL)));
                continue;
            };
            let mut states: Vec<Option<RegState>> = Vec::new();
            if p.addresses().iter().any(|a| (self.filter)(a)) {
                states.push(mdns.host_state(owner, &mdns_host));
            }
            for s in p.services().iter().filter(|s| !s.deleted) {
                let name = self
                    .service_spec(&s.data, &mdns_host)
                    .and_then(|spec| spec.instance_name().ok());
                states.push(name.and_then(|n| mdns.service_state(owner, &n)));
            }
            if states.contains(&None) {
                done.push((p.id(), Err(Rcode::SERVFAIL)));
            } else if states.contains(&Some(RegState::Conflict)) {
                done.push((p.id(), Err(Rcode::YXDOMAIN)));
            } else if states.iter().all(|s| *s == Some(RegState::Registered)) {
                done.push((p.id(), Ok(())));
            }
        }
        for (id, result) in done {
            srp.complete_update(id, result, now_ms);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mdns::{Config as MdnsConfig, Kind};
    use crate::message::{Header, Message, RData, Record, rtype};
    use crate::srp::tests::{Client, TestService, from, n, rcode_of};

    const MESH_LOCAL: [u8; 8] = [0xfd, 0x00, 0x0d, 0xb8, 0, 0, 0, 0];

    struct Net {
        srp: srp::Server,
        adv: AdvertisingProxy,
    }

    impl Net {
        fn new(owner: u32, policy: ConflictPolicy) -> Net {
            let srp = srp::Server::new(srp::Config {
                defer_commit: true,
                ..srp::Config::default()
            });
            let adv = AdvertisingProxy::new(
                Config {
                    policy,
                    ..Config::new(Owner(owner))
                },
                default_filter(MESH_LOCAL),
            );
            Net { srp, adv }
        }
    }

    /// The daemon's loop: events of every network and of mDNS to the proxies, until quiet.
    fn pump(nets: &mut [&mut Net], mdns: &mut Mdns, now: u64) {
        loop {
            let mut progress = false;
            for net in nets.iter_mut() {
                while let Some(e) = net.srp.poll_event() {
                    net.adv.handle_srp_event(&e, &mut net.srp, mdns, now);
                    progress = true;
                }
            }
            while let Some(e) = mdns.poll_event() {
                for net in nets.iter_mut() {
                    net.adv.handle_mdns_event(&e, &mut net.srp, mdns, now);
                }
                progress = true;
            }
            if !progress {
                break;
            }
        }
    }

    /// Runs all timers up to `until`; returns what mDNS sent.
    fn run(nets: &mut [&mut Net], mdns: &mut Mdns, from: u64, until: u64) -> Vec<Message> {
        let mut sent = Vec::new();
        let mut now = from;
        pump(nets, mdns, now);
        loop {
            let next = nets
                .iter()
                .filter_map(|n| n.srp.next_timeout())
                .chain(mdns.next_timeout())
                .min();
            let Some(t) = next.filter(|&t| t <= until) else {
                break;
            };
            now = now.max(t);
            mdns.handle_timeout(now);
            for net in nets.iter_mut() {
                net.srp.handle_timeout(now);
            }
            pump(nets, mdns, now);
            sent.extend(
                std::iter::from_fn(|| mdns.poll_transmit()).map(|t| Message::parse(&t.data).unwrap()),
            );
        }
        sent.extend(std::iter::from_fn(|| mdns.poll_transmit()).map(|t| Message::parse(&t.data).unwrap()));
        sent
    }

    fn client(seed: u8) -> Client {
        let mut c = Client::new(seed, "ot01");
        c.addresses = vec![
            "fe80::1".parse().unwrap(),
            "fd00:db8::ff:fe00:1".parse().unwrap(), // mesh-local
            "fd11:22::1".parse().unwrap(),          // OMR
        ];
        let mut s = TestService::new("ABCD-1234", "_matter._tcp", 5540);
        s.subtypes = vec!["_I00AA"];
        s.txt = b"\x07SII=500".to_vec();
        c.services.push(s);
        c
    }

    fn answers(sent: &[Message]) -> Vec<Record> {
        sent.iter()
            .filter(|m| m.header.response)
            .flat_map(|m| m.answers.clone())
            .collect()
    }

    #[test]
    fn publishes_what_srp_registered() {
        let mut net = Net::new(1, ConflictPolicy::Report);
        let mut mdns = Mdns::new(
            MdnsConfig {
                ipv4: false,
                ..MdnsConfig::default()
            },
            11,
        );
        let c = client(1);
        assert!(
            net.srp
                .handle_update(from(), &c.update(1, 7200, Some(86400)), 0)
                .is_none()
        );
        let sent = run(&mut [&mut net], &mut mdns, 0, 1100);
        // Committed once mDNS probed the names, within OpenThread's 1.25 s.
        let (_, r) = net.srp.poll_response().unwrap();
        assert_eq!(rcode_of(&r), Rcode::NOERROR);
        assert!(net.srp.host(&c.host).is_some());
        assert!(net.adv.is_advertised(&c.host));
        let records = answers(&sent);
        let aaaa: Vec<&RData> = records
            .iter()
            .filter(|r| r.name == n("ot01.local."))
            .map(|r| &r.data)
            .collect();
        assert_eq!(aaaa, vec![&RData::Aaaa("fd11:22::1".parse().unwrap())]);
        let inst = n("ABCD-1234._matter._tcp.local.");
        assert!(records.iter().any(|r| matches!(&r.data, RData::Srv(s) if r.name == inst && s.target == n("ot01.local.") && s.port == 5540)));
        assert!(
            records
                .iter()
                .any(|r| r.name == inst && r.data == RData::Txt(b"\x07SII=500".to_vec()))
        );
        assert!(
            records
                .iter()
                .any(|r| r.name == n("_matter._tcp.local.") && r.data == RData::Ptr(inst.clone()))
        );
        assert!(
            records
                .iter()
                .any(|r| r.name == n("_I00AA._sub._matter._tcp.local."))
        );

        // A refresh with the same data is committed at once.
        net.srp
            .handle_update(from(), &c.update(2, 7200, Some(86400)), 5000);
        pump(&mut [&mut net], &mut mdns, 5000);
        assert_eq!(rcode_of(&net.srp.poll_response().unwrap().1), Rcode::NOERROR);

        // Removal: goodbyes, committed at once.
        net.srp.handle_update(from(), &c.update(3, 0, Some(86400)), 6000);
        pump(&mut [&mut net], &mut mdns, 6000);
        assert_eq!(rcode_of(&net.srp.poll_response().unwrap().1), Rcode::NOERROR);
        let goodbyes = answers(
            &std::iter::from_fn(|| mdns.poll_transmit())
                .map(|t| Message::parse(&t.data).unwrap())
                .collect::<Vec<_>>(),
        );
        assert!(goodbyes.iter().all(|r| r.ttl == 0));
        assert!(goodbyes.iter().any(|r| r.name == inst));
        assert!(goodbyes.iter().any(|r| r.name == n("ot01.local.")));
        assert_eq!(mdns.published_records(), 0);
        assert!(!net.adv.is_advertised(&c.host));
    }

    #[test]
    fn lease_expiry_unpublishes() {
        let mut net = Net::new(1, ConflictPolicy::Report);
        let mut mdns = Mdns::new(MdnsConfig::default(), 11);
        let c = client(1);
        net.srp.handle_update(from(), &c.update(1, 60, Some(600)), 0);
        run(&mut [&mut net], &mut mdns, 0, 5000);
        assert!(mdns.published_records() > 0);
        run(&mut [&mut net], &mut mdns, 5000, 61_000);
        assert_eq!(mdns.published_records(), 0);
        assert!(net.srp.host(&c.host).unwrap().is_deleted());
    }

    #[test]
    fn name_taken_on_the_link_refuses_the_update() {
        let mut net = Net::new(1, ConflictPolicy::Report);
        let mut mdns = Mdns::new(MdnsConfig::default(), 11);
        let c = client(1);
        net.srp.handle_update(from(), &c.update(1, 7200, Some(86400)), 0);
        pump(&mut [&mut net], &mut mdns, 0);
        // Another responder holds ot01.local.
        let claim = Message {
            header: Header {
                response: true,
                ..Header::default()
            },
            answers: vec![Record {
                cache_flush: true,
                ..Record::new(n("ot01.local."), 120, RData::Aaaa("fd99::1".parse().unwrap()))
            }],
            ..Message::default()
        };
        mdns.handle_packet("[fe80::77]:5353".parse().unwrap(), &claim.to_bytes().unwrap(), 10);
        pump(&mut [&mut net], &mut mdns, 10);
        assert_eq!(rcode_of(&net.srp.poll_response().unwrap().1), Rcode::YXDOMAIN);
        assert!(net.srp.host(&c.host).is_none());
        // Nothing of the refused update is left in mDNS.
        assert_eq!(mdns.published_records(), 0);
        assert!(!net.adv.is_advertised(&c.host));
    }

    #[test]
    fn two_networks_share_mdns() {
        let mut a = Net::new(1, ConflictPolicy::Report);
        let mut b = Net::new(2, ConflictPolicy::Report);
        let mut mdns = Mdns::new(MdnsConfig::default(), 11);
        a.srp
            .handle_update(from(), &client(1).update(1, 7200, Some(86400)), 0);
        run(&mut [&mut a, &mut b], &mut mdns, 0, 2000);
        assert_eq!(rcode_of(&a.srp.poll_response().unwrap().1), Rcode::NOERROR);
        // Network B gets a device with the same names (another key): taken, refused.
        b.srp
            .handle_update(from(), &client(2).update(1, 7200, Some(86400)), 3000);
        run(&mut [&mut a, &mut b], &mut mdns, 3000, 5000);
        assert_eq!(rcode_of(&b.srp.poll_response().unwrap().1), Rcode::YXDOMAIN);
        // Network A's records are untouched.
        assert_eq!(
            mdns.host_state(Owner(1), &n("ot01.local.")),
            Some(RegState::Registered)
        );
        assert_eq!(
            mdns.service_state(Owner(1), &n("ABCD-1234._matter._tcp.local.")),
            Some(RegState::Registered)
        );
        // Once A's device is gone, B's retry succeeds.
        a.srp.remove_host(&client(1).host, false, 6000);
        run(&mut [&mut a, &mut b], &mut mdns, 6000, 6000);
        b.srp
            .handle_update(from(), &client(2).update(2, 7200, Some(86400)), 7000);
        run(&mut [&mut a, &mut b], &mut mdns, 7000, 9000);
        assert_eq!(rcode_of(&b.srp.poll_response().unwrap().1), Rcode::NOERROR);
        assert_eq!(
            mdns.host_state(Owner(2), &n("ot01.local.")),
            Some(RegState::Registered)
        );
    }

    #[test]
    fn rename_policy_publishes_under_another_name() {
        let mut a = Net::new(1, ConflictPolicy::Rename);
        let mut b = Net::new(2, ConflictPolicy::Rename);
        let mut mdns = Mdns::new(MdnsConfig::default(), 11);
        a.srp
            .handle_update(from(), &client(1).update(1, 7200, Some(86400)), 0);
        run(&mut [&mut a, &mut b], &mut mdns, 0, 2000);
        b.srp
            .handle_update(from(), &client(2).update(1, 7200, Some(86400)), 3000);
        let sent = run(&mut [&mut a, &mut b], &mut mdns, 3000, 6000);
        assert_eq!(rcode_of(&b.srp.poll_response().unwrap().1), Rcode::NOERROR);
        assert_eq!(
            mdns.current_name(Owner(2), Kind::Host, &n("ot01.local.")),
            Some(&n("ot01-2.local."))
        );
        let inst = n("ABCD-1234 (2)._matter._tcp.local.");
        assert_eq!(
            mdns.current_name(Owner(2), Kind::Service, &n("ABCD-1234._matter._tcp.local.")),
            Some(&inst)
        );
        // B's SRV points at B's renamed host.
        let records = answers(&sent);
        assert!(
            records.iter().any(
                |r| matches!(&r.data, RData::Srv(s) if r.name == inst && s.target == n("ot01-2.local."))
            )
        );
        assert!(records.iter().all(|r| r.rtype() != rtype::KEY));
    }
}
