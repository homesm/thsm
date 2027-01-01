//! Network data: the leader's merged data with versions and 6LoWPAN contexts, each server's
//! registration (TMF `a/sd`), what this node publishes (OMR prefix, routes, the SRP server),
//! and the lookups routing needs.

use crate::node::{Event, Node, Role};
use crate::timer::TimerId;
use std::net::Ipv6Addr;
use thsm_proto::ip6::{self, Prefix};
use thsm_proto::meshcop::SteeringData;
use thsm_proto::netdata::{
    self as nd, BorderRouter, HasRoute, NetworkData, PrefixEntry, Server, ServiceEntry,
    THREAD_ENTERPRISE_NUMBER,
};
use thsm_proto::tlv::Writer;
use thsm_proto::tmf;

/// A released 6LoWPAN context ID is kept (not compressing) this long before reuse (Thread:
/// 48 hours).
pub const CONTEXT_REUSE_DELAY_MS: u64 = 48 * 3600 * 1000;
/// Retry of a server data registration that was not acknowledged.
pub const SERVER_DATA_RETRY_MS: u64 = 5000;
/// Delay before registering after a change, to batch changes.
pub const SERVER_DATA_DELAY_MS: u64 = 300;
/// How long a leader that took its role back after a restart waits for a router to send the
/// partition's network data.
pub const LEADER_SYNC_TIMEOUT_MS: u64 = 3000;

/// What this node publishes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalData {
    /// On-mesh prefixes this border router serves (the OMR prefix), with flags.
    pub prefixes: Vec<(Prefix, BorderRouter)>,
    /// Off-mesh routes through this node.
    pub routes: Vec<(Prefix, HasRoute)>,
    /// Thread services this node serves: service data and server data.
    pub services: Vec<(Vec<u8>, Vec<u8>)>,
}

#[derive(Default)]
pub(crate) struct NetdataState {
    /// The network data of the partition (the leader's, or as received).
    pub data: NetworkData,
    pub local: LocalData,
    /// What was last registered with the leader (to avoid repeating).
    registered: Option<Vec<u8>>,
    /// The leader's contexts being retired: ID and when it may be reused.
    retiring: Vec<(u8, u64)>,
    /// The SRP server's port, when the owner runs one.
    pub srp_port: Option<u16>,
    /// The port it had last, also before a restart.
    pub last_srp_port: Option<u16>,
    pub changes: u64,
    /// A restored leader waits (until this time) for the partition's network data from a
    /// router before it publishes its own entries.
    leader_sync_until: Option<u64>,
}

impl Node {
    // ---- What the node publishes ---------------------------------------------------------

    /// The port the owner's SRP server had last, also before a restart.
    pub fn last_srp_port(&self) -> Option<u16> {
        self.netdata.last_srp_port
    }

    /// The owner runs an SRP server on this port (or none): published as Thread's DNS/SRP
    /// unicast service with this node's mesh-local EID.
    pub fn set_srp_server(&mut self, port: Option<u16>, now: u64) {
        self.now = now;
        self.netdata.srp_port = port;
        if port.is_some() && port != self.netdata.last_srp_port {
            self.netdata.last_srp_port = port;
            self.persist();
        }
        if let Some(p) = port
            && !self.cfg.udp_ports.contains(&p)
        {
            self.cfg.udp_ports.push(p);
        }
        self.netdata_publish_local();
        self.after_input();
    }

    pub(crate) fn netdata_build_local(&mut self) {
        let mut local = self.br_local_netdata();
        if let (Some(port), Some(mleid)) = (self.netdata.srp_port, self.ml_eid()) {
            let mut server = mleid.octets().to_vec();
            server.extend_from_slice(&port.to_be_bytes());
            local.services.push((vec![nd::service::DNS_SRP_UNICAST], server));
        }
        self.netdata.local = local;
    }

    /// Publishes this node's entries: as leader into the network data at once, otherwise by
    /// registering them with the leader.
    pub(crate) fn netdata_publish_local(&mut self) {
        // A restored leader publishes once it has the partition's network data.
        if !self.mle.role.is_attached() || self.netdata.leader_sync_until.is_some() {
            return;
        }
        self.netdata_build_local();
        if self.mle.role == Role::Leader {
            let entries = self.local_as_netdata(self.mle.rloc16);
            self.netdata_leader_replace_server(self.mle.rloc16, &entries);
        } else if self.mle.role.is_router_or_leader()
            || !self.netdata.local.prefixes.is_empty()
            || !self.netdata.local.services.is_empty()
        {
            self.timers
                .set(TimerId::NetworkData, self.now + SERVER_DATA_DELAY_MS);
        }
    }

    fn local_as_netdata(&self, rloc16: u16) -> NetworkData {
        let mut d = NetworkData::default();
        for (p, br) in &self.netdata.local.prefixes {
            let mut br = *br;
            br.rloc16 = rloc16;
            d.prefixes.push(PrefixEntry {
                stable: true,
                domain_id: 0,
                prefix: *p,
                border_routers: vec![(true, br)],
                routes: Vec::new(),
                context: None,
            });
        }
        for (p, hr) in &self.netdata.local.routes {
            let mut hr = *hr;
            hr.rloc16 = rloc16;
            if let Some(e) = d.prefixes.iter_mut().find(|e| e.prefix == *p) {
                e.routes.push((true, hr));
            } else {
                d.prefixes.push(PrefixEntry {
                    stable: true,
                    domain_id: 0,
                    prefix: *p,
                    border_routers: Vec::new(),
                    routes: vec![(true, hr)],
                    context: None,
                });
            }
        }
        for (sd, server) in &self.netdata.local.services {
            d.services.push(ServiceEntry {
                stable: true,
                service_id: 0,
                enterprise: THREAD_ENTERPRISE_NUMBER,
                data: sd.clone(),
                servers: vec![Server {
                    stable: true,
                    rloc16,
                    data: server.clone(),
                }],
            });
        }
        d
    }

    /// Registers our entries with the leader (TMF Server Data).
    pub(crate) fn netdata_timer(&mut self) {
        let now = self.now;
        // The leader retires contexts.
        if self.mle.role == Role::Leader {
            if self.netdata.leader_sync_until.is_some_and(|t| t <= now) {
                // No router sent the network data: start from this node's own entries.
                self.netdata_leader_synced(
                    &[],
                    self.mle.leader_data.data_version,
                    self.mle.leader_data.stable_data_version,
                );
            }
            let before = self.netdata.retiring.len();
            let due: Vec<u8> = self
                .netdata
                .retiring
                .iter()
                .filter(|(_, t)| *t <= now)
                .map(|(id, _)| *id)
                .collect();
            self.netdata.retiring.retain(|(_, t)| *t > now);
            if !due.is_empty() {
                for p in &mut self.netdata.data.prefixes {
                    if p.context.is_some_and(|c| due.contains(&c.id)) {
                        p.context = None;
                    }
                }
                self.netdata
                    .data
                    .prefixes
                    .retain(|p| !p.border_routers.is_empty() || !p.routes.is_empty() || p.context.is_some());
                self.netdata_leader_changed(true);
            }
            let _ = before;
            if let Some(t) = self.netdata.retiring.iter().map(|(_, t)| *t).min() {
                self.timers.set(TimerId::NetworkData, t);
            }
            return;
        }
        if !self.mle.role.is_attached() {
            return;
        }
        let local = self.local_as_netdata(self.mle.rloc16);
        let bytes = local.bytes(false);
        if self.netdata.registered.as_ref() == Some(&bytes) && self.netdata_contains_ours(&local) {
            return;
        }
        let Some(leader) = self.aloc(ip6::aloc::LEADER) else {
            return;
        };
        let mut w = Writer::new();
        w.tlv(tmf::tlv_type::THREAD_NETWORK_DATA, &bytes);
        w.u16(tmf::tlv_type::RLOC16, self.mle.rloc16);
        self.coap_request(
            leader,
            tmf::uri::SERVER_DATA,
            w.finish(),
            crate::coap::Purpose::ServerData(bytes),
        );
        self.timers
            .set(TimerId::NetworkData, now + SERVER_DATA_RETRY_MS * 6);
    }

    pub(crate) fn netdata_server_data_acked(&mut self, bytes: Vec<u8>) {
        self.netdata.registered = Some(bytes);
    }

    fn netdata_contains_ours(&self, local: &NetworkData) -> bool {
        let me = self.mle.rloc16;
        local.prefixes.iter().all(|lp| {
            self.netdata.data.prefixes.iter().any(|p| {
                p.prefix == lp.prefix
                    && lp.border_routers.iter().all(|(_, b)| {
                        p.border_routers
                            .iter()
                            .any(|(_, x)| x.rloc16 == me && x.slaac == b.slaac)
                    })
                    && lp.routes.iter().all(|(_, r)| {
                        p.routes
                            .iter()
                            .any(|(_, x)| x.rloc16 == me && x.preference == r.preference)
                    })
            })
        }) && local.services.iter().all(|ls| {
            self.netdata
                .data
                .services
                .iter()
                .any(|s| s.data == ls.data && s.servers.iter().any(|x| x.rloc16 == me))
        })
    }

    // ---- The leader ----------------------------------------------------------------------

    pub(crate) fn netdata_leader_start(&mut self) {
        self.netdata.data = NetworkData::default();
        self.netdata.registered = None;
        self.netdata.retiring.clear();
        self.netdata.leader_sync_until = None;
    }

    /// The leader role taken back after a restart: the network data a router sent along,
    /// or a wait for it.
    pub(crate) fn netdata_leader_restore(&mut self, data: Option<&[u8]>) {
        self.netdata_leader_start();
        let ld = self.mle.leader_data;
        match data {
            Some(nd) => {
                self.netdata.leader_sync_until = Some(self.now);
                self.netdata_leader_synced(nd, ld.data_version, ld.stable_data_version);
            }
            None => {
                let until = self.now + LEADER_SYNC_TIMEOUT_MS;
                self.netdata.leader_sync_until = Some(until);
                self.timers.set(TimerId::NetworkData, until);
            }
        }
    }

    pub(crate) fn netdata_leader_syncing(&self) -> bool {
        self.netdata.leader_sync_until.is_some()
    }

    /// The partition's network data reached a restored leader (or the wait ended): it is the
    /// leader's from now on, with this node's own entries put in.
    pub(crate) fn netdata_leader_synced(&mut self, data: &[u8], version: u8, stable_version: u8) {
        if self.netdata.leader_sync_until.take().is_none() {
            return;
        }
        if let Ok(d) = NetworkData::parse(data) {
            self.netdata.data = d;
            self.mle.leader_data.data_version = version;
            self.mle.leader_data.stable_data_version = stable_version;
            self.netdata.changes += 1;
            self.event(Event::NetworkDataChanged);
        }
        nlog!(self, info, "network data restored from the partition");
        self.netdata_publish_local();
        self.netdata_after_change();
    }

    /// Replaces everything one server (an RLOC16) has in the network data.
    pub(crate) fn netdata_leader_replace_server(&mut self, rloc16: u16, new: &NetworkData) {
        let before = self.netdata.data.clone();
        let stable_before = before.bytes(true);
        let data = &mut self.netdata.data;
        // Remove the server's old entries.
        for p in &mut data.prefixes {
            p.border_routers.retain(|(_, b)| b.rloc16 != rloc16);
            p.routes.retain(|(_, r)| r.rloc16 != rloc16);
        }
        for s in &mut data.services {
            s.servers.retain(|x| x.rloc16 != rloc16);
        }
        data.services.retain(|s| !s.servers.is_empty());
        // Add the new ones.
        for np in &new.prefixes {
            let e = match data.prefixes.iter_mut().position(|p| p.prefix == np.prefix) {
                Some(i) => &mut data.prefixes[i],
                None => {
                    data.prefixes.push(PrefixEntry {
                        stable: np.stable,
                        domain_id: np.domain_id,
                        prefix: np.prefix,
                        border_routers: Vec::new(),
                        routes: Vec::new(),
                        context: None,
                    });
                    let n = data.prefixes.len() - 1;
                    &mut data.prefixes[n]
                }
            };
            for (st, b) in &np.border_routers {
                let mut b = *b;
                b.rloc16 = rloc16;
                e.border_routers.push((*st, b));
            }
            for (st, r) in &np.routes {
                let mut r = *r;
                r.rloc16 = rloc16;
                e.routes.push((*st, r));
            }
            e.stable |= np.stable;
        }
        for ns in &new.services {
            let i = match data
                .services
                .iter()
                .position(|s| s.enterprise == ns.enterprise && s.data == ns.data)
            {
                Some(i) => i,
                None => {
                    let used: Vec<u8> = data.services.iter().map(|s| s.service_id).collect();
                    let Some(id) = (0..16u8).find(|i| !used.contains(i)) else {
                        continue;
                    };
                    data.services.push(ServiceEntry {
                        stable: ns.stable,
                        service_id: id,
                        enterprise: ns.enterprise,
                        data: ns.data.clone(),
                        servers: Vec::new(),
                    });
                    data.services.len() - 1
                }
            };
            for sv in &ns.servers {
                let mut sv = sv.clone();
                sv.rloc16 = rloc16;
                data.services[i].servers.push(sv);
            }
        }
        self.netdata_leader_contexts();
        // Never above the Thread limit: drop the newest server's additions.
        if self.netdata.data.bytes(false).len() > nd::MAX_LEN {
            nlog!(
                self,
                warn,
                "network data full: registration of {rloc16:04x} refused"
            );
            self.netdata.data = before;
            return;
        }
        if self.netdata.data != before {
            let stable_changed = self.netdata.data.bytes(true) != stable_before;
            self.netdata_leader_changed(stable_changed);
        }
    }

    /// Context IDs for on-mesh prefixes; contexts of prefixes gone are retired.
    fn netdata_leader_contexts(&mut self) {
        let now = self.now;
        let mut used: Vec<u8> = self
            .netdata
            .data
            .prefixes
            .iter()
            .filter_map(|p| p.context.map(|c| c.id))
            .collect();
        used.extend(self.netdata.retiring.iter().map(|(id, _)| *id));
        let mut newly_retiring = Vec::new();
        for p in &mut self.netdata.data.prefixes {
            let on_mesh = p.border_routers.iter().any(|(_, b)| b.on_mesh);
            match (&mut p.context, on_mesh) {
                (None, true) => {
                    if let Some(id) = (1..16u8).find(|i| !used.contains(i)) {
                        used.push(id);
                        p.context = Some(nd::Context {
                            stable: true,
                            compress: true,
                            id,
                            length: p.prefix.len.min(64),
                        });
                    }
                }
                (Some(c), true) => c.compress = true,
                (Some(c), false) => {
                    if c.compress {
                        c.compress = false;
                        newly_retiring.push((c.id, now + CONTEXT_REUSE_DELAY_MS));
                    }
                }
                (None, false) => {}
            }
        }
        for r in newly_retiring {
            if !self.netdata.retiring.iter().any(|(id, _)| *id == r.0) {
                self.netdata.retiring.push(r);
            }
        }
        self.netdata
            .data
            .prefixes
            .retain(|p| !p.border_routers.is_empty() || !p.routes.is_empty() || p.context.is_some());
        if let Some(t) = self.netdata.retiring.iter().map(|(_, t)| *t).min() {
            self.timers.set_earlier(TimerId::NetworkData, t);
        }
    }

    pub(crate) fn netdata_leader_changed(&mut self, stable_changed: bool) {
        self.mle.leader_data.data_version = self.mle.leader_data.data_version.wrapping_add(1);
        if stable_changed {
            self.mle.leader_data.stable_data_version =
                self.mle.leader_data.stable_data_version.wrapping_add(1);
        }
        self.netdata.changes += 1;
        self.event(Event::NetworkDataChanged);
        self.mle_netdata_changed();
        self.netdata_after_change();
    }

    /// Removes a router's (and its children's) entries.
    pub(crate) fn netdata_remove_router(&mut self, router_rloc16: u16) {
        if self.mle.role != Role::Leader {
            return;
        }
        let rid = crate::mle::router_id_of(router_rloc16);
        let before = self.netdata.data.clone();
        let stable_before = before.bytes(true);
        for p in &mut self.netdata.data.prefixes {
            p.border_routers
                .retain(|(_, b)| crate::mle::router_id_of(b.rloc16) != rid);
            p.routes
                .retain(|(_, r)| crate::mle::router_id_of(r.rloc16) != rid);
        }
        for s in &mut self.netdata.data.services {
            s.servers.retain(|x| crate::mle::router_id_of(x.rloc16) != rid);
        }
        self.netdata.data.services.retain(|s| !s.servers.is_empty());
        self.netdata_leader_contexts();
        if self.netdata.data != before {
            let st = self.netdata.data.bytes(true) != stable_before;
            self.netdata_leader_changed(st);
        }
    }

    /// TMF Server Data at the leader.
    pub(crate) fn netdata_handle_server_data(&mut self, payload: &[u8]) -> bool {
        if self.mle.role != Role::Leader {
            return false;
        }
        let rloc = thsm_proto::tlv::find(payload, tmf::tlv_type::RLOC16).and_then(thsm_proto::tlv::be_u16);
        let data = thsm_proto::tlv::find(payload, tmf::tlv_type::THREAD_NETWORK_DATA);
        match (rloc, data) {
            (Some(r), Some(d)) => match NetworkData::parse(d) {
                Ok(n) => {
                    self.netdata_leader_replace_server(r, &n);
                    true
                }
                Err(_) => false,
            },
            (Some(r), None) => {
                // An empty registration removes the server's entries.
                self.netdata_leader_replace_server(r, &NetworkData::default());
                true
            }
            _ => false,
        }
    }

    /// The commissioning data (set by the leader when a commissioner petitions).
    pub(crate) fn netdata_set_commissioning(&mut self, tlvs: Option<Vec<u8>>) {
        if self.mle.role != Role::Leader || self.netdata.data.commissioning == tlvs {
            return;
        }
        self.netdata.data.commissioning = tlvs;
        self.netdata_leader_changed(false);
    }

    // ---- Followers -------------------------------------------------------------------------

    /// Network data from the leader (through MLE).
    pub(crate) fn netdata_set_from_leader(&mut self, bytes: &[u8], _version: u8, _stable_version: u8) {
        let Ok(d) = NetworkData::parse(bytes) else { return };
        if d == self.netdata.data {
            return;
        }
        self.netdata.data = d;
        self.netdata.changes += 1;
        self.event(Event::NetworkDataChanged);
        self.mle_netdata_changed();
        self.netdata_after_change();
        // Our entries must be there; register again when they are not.
        let local = self.local_as_netdata(self.mle.rloc16);
        if (!local.prefixes.is_empty() || !local.services.is_empty()) && !self.netdata_contains_ours(&local) {
            self.netdata.registered = None;
            self.timers
                .set(TimerId::NetworkData, self.now + SERVER_DATA_DELAY_MS);
        }
    }

    fn netdata_after_change(&mut self) {
        self.br_netdata_changed();
        self.meshcop_netdata_changed();
    }

    pub(crate) fn netdata_role_changed(&mut self) {
        match self.mle.role {
            Role::Disabled | Role::Detached => {
                self.netdata.registered = None;
            }
            _ => {}
        }
    }

    pub(crate) fn netdata_bytes(&self, stable_only: bool) -> Vec<u8> {
        self.netdata.data.bytes(stable_only)
    }

    // ---- Lookups ---------------------------------------------------------------------------

    pub(crate) fn netdata_contexts(&self) -> Vec<thsm_proto::lowpan::Context> {
        self.netdata.data.contexts()
    }

    /// An address under an on-mesh prefix (it is reached inside the mesh).
    pub(crate) fn netdata_is_on_mesh(&self, a: &Ipv6Addr) -> bool {
        self.netdata
            .data
            .prefixes
            .iter()
            .any(|p| p.prefix.contains(a) && p.border_routers.iter().any(|(_, b)| b.on_mesh))
    }

    /// The border router to use for an off-mesh destination: the longest matching route,
    /// then the highest preference, then the nearest.
    pub(crate) fn netdata_route_for(&self, a: &Ipv6Addr) -> Option<u16> {
        let mut best: Option<(u8, i8, u8, u16)> = None;
        for p in &self.netdata.data.prefixes {
            if !p.prefix.contains(a) {
                continue;
            }
            let candidates = p.routes.iter().map(|(_, r)| (r.preference, r.rloc16)).chain(
                p.border_routers
                    .iter()
                    .filter(|(_, b)| b.default_route)
                    .map(|(_, b)| (b.preference, b.rloc16)),
            );
            for (pref, rloc) in candidates {
                let cost = if rloc == self.mle.rloc16 {
                    0
                } else {
                    self.mle_route_cost(crate::mle::router_id_of(rloc))
                        .unwrap_or(crate::mle::MAX_ROUTE_COST)
                };
                let key = (p.prefix.len, pref, u8::MAX - cost, rloc);
                if best.is_none_or(|b| (key.0, key.1, key.2) > (b.0, b.1, b.2)) {
                    best = Some(key);
                }
            }
        }
        best.map(|b| b.3)
    }

    pub(crate) fn netdata_service_rloc16(&self, service_id: u8) -> Option<u16> {
        let s = self
            .netdata
            .data
            .services
            .iter()
            .find(|s| s.service_id == service_id)?;
        s.servers.iter().map(|x| x.rloc16).min_by_key(|r| {
            if *r == self.mle.rloc16 {
                0
            } else {
                self.mle_route_cost(crate::mle::router_id_of(*r))
                    .unwrap_or(u8::MAX)
            }
        })
    }

    pub(crate) fn netdata_our_service_ids(&self) -> Vec<u8> {
        let me = self.mle.rloc16;
        self.netdata
            .data
            .services
            .iter()
            .filter(|s| s.servers.iter().any(|x| x.rloc16 == me))
            .map(|s| s.service_id)
            .collect()
    }

    pub(crate) fn netdata_commissioner_rloc16(&self) -> Option<u16> {
        let c = self.netdata.data.commissioning.as_ref()?;
        thsm_proto::tlv::find_meshcop(c, thsm_proto::meshcop::tlv_type::BORDER_AGENT_LOCATOR)
            .and_then(thsm_proto::tlv::be_u16)
    }

    pub(crate) fn netdata_steering_data(&self) -> Option<SteeringData> {
        let c = self.netdata.data.commissioning.as_ref()?;
        thsm_proto::tlv::find_meshcop(c, thsm_proto::meshcop::tlv_type::STEERING_DATA)
            .map(|v| SteeringData(v.to_vec()))
    }

    pub(crate) fn netdata_commissioning_session(&self) -> Option<u16> {
        let c = self.netdata.data.commissioning.as_ref()?;
        thsm_proto::tlv::find_meshcop(c, thsm_proto::meshcop::tlv_type::COMMISSIONER_SESSION_ID)
            .and_then(thsm_proto::tlv::be_u16)
    }

    /// Our SLAAC addresses: one per on-mesh prefix with SLAAC (the OMR prefixes).
    pub(crate) fn netdata_slaac_addresses(&self) -> Vec<Ipv6Addr> {
        let mut v = Vec::new();
        for p in &self.netdata.data.prefixes {
            if p.prefix.len != 64 || !p.border_routers.iter().any(|(_, b)| b.slaac && b.on_mesh) {
                continue;
            }
            let iid = slaac_iid(&p.prefix.prefix64(), &self.ml_iid);
            let a = ip6::from_parts(&p.prefix.prefix64(), &iid);
            if !v.contains(&a) && v.len() < 4 {
                v.push(a);
            }
        }
        v
    }

    /// The network data, for the APIs.
    pub fn network_data(&self) -> &NetworkData {
        &self.netdata.data
    }

    pub fn network_data_version(&self) -> (u8, u8) {
        (
            self.mle.leader_data.data_version,
            self.mle.leader_data.stable_data_version,
        )
    }
}

/// A stable SLAAC IID per prefix (RFC 7217 in spirit): from the prefix and the node's secret
/// mesh-local IID.
fn slaac_iid(prefix: &[u8; 8], secret: &[u8; 8]) -> [u8; 8] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(prefix);
    h.update(secret);
    h.update(b"thsm-slaac");
    let d = h.finalize();
    let mut iid = [0u8; 8];
    iid.copy_from_slice(&d[..8]);
    // Not a locator, not reserved.
    if iid[..6] == [0, 0, 0, 0xff, 0xfe, 0] {
        iid[0] ^= 0x01;
    }
    iid
}
