//! The border routing manager: the OMR prefix and routes this border router publishes in
//! network data, router advertisements on the infrastructure link (RIO for the OMR prefixes,
//! PIO for a local on-link prefix when the link has none), and what other routers there
//! advertise.

use crate::netdata::LocalData;
use crate::node::{Node, Output};
use crate::timer::TimerId;
use std::net::Ipv6Addr;
use thsm_proto::ip6::{self, Prefix};
use thsm_proto::netdata::{BorderRouter, HasRoute};

/// Router advertisement timing (OpenThread): three initial ones 16 s apart, then every 3 min.
pub const INITIAL_RA_COUNT: u32 = 3;
pub const INITIAL_RA_INTERVAL_MS: u64 = 16_000;
pub const INITIAL_RA_JITTER_MS: u64 = 2000;
pub const RA_INTERVAL_MS: u64 = 180_000;
pub const RA_JITTER_MS: u64 = 15_000;
pub const MIN_RA_GAP_MS: u64 = 3000;
pub const RS_REPLY_DELAY_MS: u64 = 250;
/// Prefix lifetimes in advertisements, seconds.
pub const OMR_LIFETIME_S: u32 = 1800;
pub const ON_LINK_LIFETIME_S: u32 = 1800;
/// Routers on the infrastructure link remembered.
pub const MAX_INFRA_ROUTERS: usize = 16;
/// Prefixes remembered per router.
pub const MAX_PREFIXES_PER_ROUTER: usize = 8;
/// A router heard from is forgotten after this long without an advertisement.
pub const STALE_ROUTER_MS: u64 = 600_000 * 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfraRouter {
    pub address: Ipv6Addr,
    pub last_heard: u64,
    /// The router announces itself as a default router.
    pub default_route: bool,
    /// A Thread border router (the S flag of its advertisements).
    pub stub_router: bool,
    /// On-link prefixes it advertises (PIO with SLAAC), with when they expire.
    pub on_link: Vec<(Prefix, u64)>,
    /// Routes it advertises (RIO): other Thread networks' OMR prefixes.
    pub routes: Vec<(Prefix, u64)>,
}

#[derive(Default)]
pub(crate) struct BrState {
    ula48: Option<[u8; 6]>,
    infra_up: bool,
    infra_addrs: Vec<Ipv6Addr>,
    running: bool,
    ras_sent: u32,
    last_ra: u64,
    next_ra: Option<u64>,
    pub routers: Vec<InfraRouter>,
    /// Our local on-link prefix is being advertised.
    advertising_on_link: bool,
    /// Old on-link prefixes being deprecated (advertised with preferred lifetime 0).
    old_on_link: Vec<(Prefix, u64)>,
    pub ras_received: u64,
    pub rs_received: u64,
}

impl BrState {
    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn settings(&self) -> crate::settings::BorderRouterInfo {
        crate::settings::BorderRouterInfo {
            ula_prefix: self.ula48.map(|u| {
                let mut o = [0u8; 16];
                o[..6].copy_from_slice(&u);
                format!("{}/48", Ipv6Addr::from(o))
            }),
            old_on_link_prefixes: self
                .old_on_link
                .iter()
                .map(|(p, t)| (p.to_string(), *t))
                .collect(),
        }
    }

    pub fn restore(&mut self, s: &crate::settings::BorderRouterInfo) {
        if let Some(p) = s.ula_prefix.as_deref().and_then(Prefix::parse)
            && p.len == 48
            && p.addr.octets()[0] == 0xfd
        {
            let mut u = [0u8; 6];
            u.copy_from_slice(&p.addr.octets()[..6]);
            self.ula48 = Some(u);
        }
    }
}

impl Node {
    fn ula48(&mut self) -> [u8; 6] {
        if let Some(u) = self.br.ula48 {
            return u;
        }
        let mut u = [0u8; 6];
        self.rng.fill(&mut u);
        u[0] = 0xfd;
        self.br.ula48 = Some(u);
        self.persist();
        u
    }

    /// This border router's own OMR prefix: the BR ULA with subnet 1.
    pub fn local_omr_prefix(&mut self) -> Prefix {
        let u = self.ula48();
        let mut o = [0u8; 16];
        o[..6].copy_from_slice(&u);
        o[6..8].copy_from_slice(&1u16.to_be_bytes());
        Prefix::new(Ipv6Addr::from(o), 64)
    }

    /// The local on-link prefix for the infrastructure link, from the extended PAN ID
    /// (OpenThread's rule): `fd` + its first 5 bytes, the last 2 bytes as subnet.
    pub fn local_on_link_prefix(&self) -> Option<Prefix> {
        let x = self.active.as_ref()?.ext_pan_id?;
        let mut o = [0u8; 16];
        o[0] = 0xfd;
        o[1..6].copy_from_slice(&x[..5]);
        o[6..8].copy_from_slice(&x[6..8]);
        Some(Prefix::new(Ipv6Addr::from(o), 64))
    }

    pub(crate) fn br_start(&mut self) {
        if self.cfg.border_router {
            let _ = self.ula48();
        }
        self.br_evaluate();
    }

    pub(crate) fn br_stop(&mut self) {
        if self.br.running {
            // Withdraw what we advertised.
            self.br_send_ra(ip6::LINK_LOCAL_ALL_NODES, true);
        }
        self.br.running = false;
        self.timers.stop(TimerId::BorderRouting);
    }

    pub(crate) fn br_infra_state(&mut self, up: bool, addrs: Vec<Ipv6Addr>) {
        self.br.infra_up = up;
        self.br.infra_addrs = addrs.into_iter().take(32).collect();
        self.br_evaluate();
    }

    pub(crate) fn br_role_changed(&mut self) {
        self.br_evaluate();
    }

    pub(crate) fn br_netdata_changed(&mut self) {
        if self.br.running {
            // OMR prefixes in RIOs follow the network data.
            self.br_schedule_ra(500);
        }
    }

    fn br_evaluate(&mut self) {
        let should =
            self.cfg.border_router && self.enabled && self.br.infra_up && self.mle.role.is_attached();
        if should == self.br.running {
            return;
        }
        self.br.running = should;
        nlog!(
            self,
            info,
            "border routing {}",
            if should { "running" } else { "stopped" }
        );
        if should {
            self.br.ras_sent = 0;
            // Ask the link's routers first; our first advertisement follows soon.
            self.br_send_rs();
            self.br_schedule_ra(1000);
        } else {
            self.timers.stop(TimerId::BorderRouting);
        }
        self.netdata_publish_local();
    }

    fn br_schedule_ra(&mut self, delay: u64) {
        let at = (self.now + delay).max(self.br.last_ra + MIN_RA_GAP_MS);
        if self.br.next_ra.is_none_or(|t| at < t) {
            self.br.next_ra = Some(at);
        }
        self.timers.set_earlier(TimerId::BorderRouting, at);
    }

    pub(crate) fn br_timer(&mut self) {
        if !self.br.running {
            return;
        }
        let now = self.now;
        // Forget silent routers and expired prefixes.
        self.br
            .routers
            .retain(|r| now.saturating_sub(r.last_heard) < STALE_ROUTER_MS);
        for r in &mut self.br.routers {
            r.on_link.retain(|(_, t)| *t > now);
            r.routes.retain(|(_, t)| *t > now);
        }
        self.br.old_on_link.retain(|(_, t)| *t > now);
        if self.br.next_ra.is_some_and(|t| t <= now) {
            self.br.next_ra = None;
            self.br_send_ra(ip6::LINK_LOCAL_ALL_NODES, false);
            let (base, jitter) = if self.br.ras_sent < INITIAL_RA_COUNT {
                (INITIAL_RA_INTERVAL_MS, INITIAL_RA_JITTER_MS)
            } else {
                (RA_INTERVAL_MS, RA_JITTER_MS)
            };
            let j = self.random_u64(0, jitter * 2);
            self.br.next_ra = Some(now + base - jitter + j);
        }
        if let Some(t) = self.br.next_ra {
            self.timers.set(TimerId::BorderRouting, t);
        }
    }

    /// Whether another router on the link gives the link a usable on-link prefix.
    fn infra_has_on_link_prefix(&self) -> bool {
        self.br
            .routers
            .iter()
            .any(|r| !r.stub_router && !r.on_link.is_empty())
    }

    fn infra_has_default_route(&self) -> bool {
        self.br.routers.iter().any(|r| r.default_route && !r.stub_router)
            || self
                .br
                .infra_addrs
                .iter()
                .any(|a| !ip6::is_link_local(a) && (a.segments()[0] & 0xe000) == 0x2000)
    }

    /// What this border router publishes in network data.
    pub(crate) fn br_local_netdata(&mut self) -> LocalData {
        let mut d = LocalData::default();
        if !self.br.running {
            return d;
        }
        let omr = self.local_omr_prefix();
        if self.br_should_publish_omr(&omr) {
            d.prefixes.push((
                omr,
                BorderRouter {
                    rloc16: 0,
                    preference: -1,
                    preferred: true,
                    slaac: true,
                    dhcp: false,
                    configure: false,
                    default_route: false,
                    on_mesh: true,
                    nd_dns: false,
                    domain_prefix: false,
                },
            ));
        }
        let adv_pio = !self.infra_has_on_link_prefix();
        let route = if self.infra_has_default_route() {
            Prefix::new(Ipv6Addr::UNSPECIFIED, 0)
        } else {
            Prefix::parse("fc00::/7").unwrap_or(Prefix::new(Ipv6Addr::UNSPECIFIED, 0))
        };
        d.routes.push((
            route,
            HasRoute {
                rloc16: 0,
                preference: 0,
                nat64: false,
                adv_pio,
            },
        ));
        d
    }

    /// Our OMR prefix is published unless another border router's is favoured (a higher
    /// preference, or the same and a smaller prefix), as OpenThread decides.
    fn br_should_publish_omr(&self, ours: &Prefix) -> bool {
        let me = self.mle.rloc16;
        for p in &self.netdata.data.prefixes {
            if p.prefix == *ours {
                continue;
            }
            for (_, b) in &p.border_routers {
                if b.rloc16 == me || !(b.on_mesh && b.slaac && b.preferred) || p.prefix.len != 64 {
                    continue;
                }
                if b.preference > -1 || (b.preference == -1 && p.prefix < *ours) {
                    return false;
                }
            }
        }
        true
    }

    /// The OMR prefixes of the network (for RIOs and the host's routes).
    pub fn omr_prefixes(&self) -> Vec<Prefix> {
        let mut v: Vec<Prefix> = self
            .netdata
            .data
            .prefixes
            .iter()
            .filter(|p| p.prefix.len == 64 && p.border_routers.iter().any(|(_, b)| b.on_mesh && b.slaac))
            .map(|p| p.prefix)
            .collect();
        v.sort();
        v.dedup();
        v
    }

    fn br_send_rs(&mut self) {
        // Type 133, code 0, checksum (kernel), reserved.
        let icmp = vec![ip6::icmp::ROUTER_SOLICIT, 0, 0, 0, 0, 0, 0, 0];
        self.emit(Output::Infra {
            dst: ip6::LINK_LOCAL_ALL_ROUTERS,
            icmp,
        });
    }

    /// A router advertisement: RIOs for the OMR prefixes, the local on-link prefix's PIO
    /// when the link needs one, the S flag. `withdraw` sends zero lifetimes.
    fn br_send_ra(&mut self, dst: Ipv6Addr, withdraw: bool) {
        let mut m = vec![
            ip6::icmp::ROUTER_ADVERT,
            0,
            0,
            0,
            0,
            0x02,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let need_on_link = !self.infra_has_on_link_prefix();
        if let Some(p) = self.local_on_link_prefix()
            && (need_on_link || self.br.advertising_on_link)
        {
            let (valid, preferred) = if withdraw {
                (0, 0)
            } else if need_on_link {
                (ON_LINK_LIFETIME_S, ON_LINK_LIFETIME_S)
            } else {
                // Another router now gives the link a prefix: deprecate ours.
                (ON_LINK_LIFETIME_S, 0)
            };
            push_pio(&mut m, &p, valid, preferred);
            if !need_on_link && !withdraw && self.br.advertising_on_link {
                let until = self.now + u64::from(ON_LINK_LIFETIME_S) * 1000;
                self.br.old_on_link.push((p, until));
            }
            self.br.advertising_on_link = need_on_link && !withdraw;
        }
        let now = self.now;
        for (p, until) in self.br.old_on_link.clone() {
            if Some(p) != self.local_on_link_prefix() {
                let left = (until.saturating_sub(now) / 1000) as u32;
                push_pio(&mut m, &p, if withdraw { 0 } else { left }, 0);
            }
        }
        for p in self.omr_prefixes() {
            push_rio(&mut m, &p, if withdraw { 0 } else { OMR_LIFETIME_S }, 0);
        }
        self.br.last_ra = self.now;
        self.br.ras_sent = self.br.ras_sent.saturating_add(1);
        self.emit(Output::Infra { dst, icmp: m });
    }

    /// An ICMPv6 message from the infrastructure link.
    pub(crate) fn br_infra_icmp(&mut self, src: Ipv6Addr, icmp: &[u8]) {
        if !self.br.running || icmp.len() < 8 {
            return;
        }
        if self.br.infra_addrs.contains(&src) {
            // Our own advertisement, looped back.
            return;
        }
        match icmp[0] {
            ip6::icmp::ROUTER_SOLICIT => {
                self.br.rs_received += 1;
                let j = self.random_u64(0, RS_REPLY_DELAY_MS);
                self.br_schedule_ra(RS_REPLY_DELAY_MS + j);
            }
            ip6::icmp::ROUTER_ADVERT if icmp.len() >= 16 => {
                self.br.ras_received += 1;
                self.br_handle_ra(src, icmp);
            }
            _ => {}
        }
    }

    fn br_handle_ra(&mut self, src: Ipv6Addr, m: &[u8]) {
        let now = self.now;
        let lifetime = u16::from_be_bytes([m[6], m[7]]);
        let stub = m[5] & 0x02 != 0;
        let had_on_link = self.infra_has_on_link_prefix();
        let had_default = self.infra_has_default_route();
        let idx = match self.br.routers.iter().position(|r| r.address == src) {
            Some(i) => i,
            None => {
                if self.br.routers.len() >= MAX_INFRA_ROUTERS
                    && let Some(i) = self
                        .br
                        .routers
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, r)| r.last_heard)
                        .map(|(i, _)| i)
                {
                    self.br.routers.remove(i);
                }
                self.br.routers.push(InfraRouter {
                    address: src,
                    last_heard: now,
                    default_route: false,
                    stub_router: false,
                    on_link: Vec::new(),
                    routes: Vec::new(),
                });
                self.br.routers.len() - 1
            }
        };
        let r = &mut self.br.routers[idx];
        r.last_heard = now;
        r.default_route = lifetime > 0;
        r.stub_router = stub;
        let mut i = 16;
        while i + 2 <= m.len() {
            let t = m[i];
            let len = usize::from(m[i + 1]) * 8;
            if len == 0 || i + len > m.len() {
                break;
            }
            let o = &m[i..i + len];
            match t {
                3 if len >= 32 => {
                    let plen = o[2];
                    let flags = o[3];
                    let valid = u32::from_be_bytes([o[4], o[5], o[6], o[7]]);
                    let preferred = u32::from_be_bytes([o[8], o[9], o[10], o[11]]);
                    let Some(p) = Prefix::from_bytes(&o[16..32], plen) else {
                        break;
                    };
                    // A usable on-link prefix: on-link, SLAAC, /64, preferred, not link-local.
                    let usable = flags & 0x80 != 0
                        && flags & 0x40 != 0
                        && plen == 64
                        && preferred > 0
                        && !ip6::is_link_local(&p.addr);
                    r.on_link.retain(|(x, _)| *x != p);
                    if usable && r.on_link.len() < MAX_PREFIXES_PER_ROUTER {
                        r.on_link.push((p, now + u64::from(valid.min(preferred)) * 1000));
                    }
                }
                24 if len >= 8 => {
                    let plen = o[2];
                    let lifetime = u32::from_be_bytes([o[4], o[5], o[6], o[7]]);
                    let Some(p) = Prefix::from_bytes(&o[8..], plen) else {
                        break;
                    };
                    r.routes.retain(|(x, _)| *x != p);
                    if lifetime > 0 && r.routes.len() < MAX_PREFIXES_PER_ROUTER {
                        r.routes.push((p, now + u64::from(lifetime) * 1000));
                    }
                }
                _ => {}
            }
            i += len;
        }
        if had_on_link != self.infra_has_on_link_prefix() || had_default != self.infra_has_default_route() {
            // What we publish depends on what the link offers.
            self.netdata_publish_local();
            self.br_schedule_ra(500);
        }
    }

    /// Prefixes the host must route to the Thread interface: the mesh-local prefix and the
    /// on-mesh prefixes of network data.
    pub fn host_routes(&self) -> Vec<Prefix> {
        let mut v = Vec::new();
        if let Some(p) = self.ml_prefix() {
            v.push(Prefix::new(ip6::from_parts(&p, &[0; 8]), 64));
        }
        for p in &self.netdata.data.prefixes {
            if p.border_routers.iter().any(|(_, b)| b.on_mesh) && !v.contains(&p.prefix) {
                v.push(p.prefix);
            }
        }
        v
    }

    /// The addresses the host interface should carry: this node's, except link-local (the
    /// interface has its own) and ALOCs.
    pub fn host_addresses(&self) -> Vec<Ipv6Addr> {
        let mut v = Vec::new();
        if let Some(a) = self.ml_eid() {
            v.push(a);
        }
        if let Some(a) = self.rloc() {
            v.push(a);
        }
        v.extend(self.netdata_slaac_addresses());
        v
    }

    pub fn infra_routers(&self) -> &[InfraRouter] {
        &self.br.routers
    }

    pub fn border_routing_running(&self) -> bool {
        self.br.running
    }

    pub fn advertising_on_link_prefix(&self) -> bool {
        self.br.advertising_on_link
    }
}

fn push_pio(m: &mut Vec<u8>, p: &Prefix, valid: u32, preferred: u32) {
    m.extend_from_slice(&[3, 4, p.len, 0xc0]);
    m.extend_from_slice(&valid.to_be_bytes());
    m.extend_from_slice(&preferred.to_be_bytes());
    m.extend_from_slice(&[0; 4]);
    m.extend_from_slice(&p.addr.octets());
}

fn push_rio(m: &mut Vec<u8>, p: &Prefix, lifetime: u32, preference: i8) {
    let n = usize::from(p.len).div_ceil(64);
    let len = 1 + n as u8;
    let prf = thsm_proto::netdata::preference_bits(preference) << 3;
    m.extend_from_slice(&[24, len, p.len, prf]);
    m.extend_from_slice(&lifetime.to_be_bytes());
    m.extend_from_slice(&p.addr.octets()[..n * 8]);
}
