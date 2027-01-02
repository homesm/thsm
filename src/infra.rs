//! The infrastructure link (the home network): one task for all Thread networks. It holds
//! the mDNS responder and querier (shared), each network's SRP server, DNS server with its
//! discovery proxy and advertising proxy, the `_meshcop._udp` advertisement of each network,
//! router advertisements on a raw ICMPv6 socket (Linux), and the interface's addresses.

use crate::config::Infrastructure;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};
use thsm_dns::advertising_proxy::{self, AdvertisingProxy};
use thsm_dns::discovery_proxy::{self, DiscoveryProxy};
use thsm_dns::mdns::{self, Mdns, Owner};
use thsm_dns::{Name, Rcode, srp};
use tokio::sync::{mpsc, oneshot};

/// Messages waiting for the infrastructure task.
pub const QUEUE: usize = 256;
/// mDNS datagrams received are at most this long.
pub const MDNS_MAX: usize = 9000;
/// Our own recent mDNS packets, recognised when they come back.
pub const ECHO_RING: usize = 16;

/// What a network tells the infrastructure task about itself.
#[derive(Clone, Debug)]
pub struct NetworkInfo {
    pub network: String,
    pub running: bool,
    pub network_name: Option<String>,
    pub ext_pan_id: Option<[u8; 8]>,
    pub mesh_local_prefix: Option<[u8; 8]>,
    pub active_timestamp: Option<[u8; 8]>,
    pub partition_id: u32,
    pub role: thsm_stack::Role,
    pub border_agent_id: [u8; 16],
    pub ext_address: [u8; 8],
    pub omr_prefix: Option<String>,
}

pub enum InfraMsg {
    /// A network task starts: where its answers go.
    Register {
        network: String,
        tx: mpsc::Sender<NetMsg>,
    },
    Unregister {
        network: String,
    },
    NetworkInfo(Box<NetworkInfo>),
    /// A datagram from the mesh for the SRP server or the DNS server.
    Datagram {
        network: String,
        local: SocketAddrV6,
        remote: SocketAddrV6,
        data: Vec<u8>,
    },
    /// A router advertisement or solicitation for the infrastructure link.
    SendIcmp {
        dst: Ipv6Addr,
        icmp: Vec<u8>,
    },
    /// The SRP registrations of a network, for the APIs.
    SrpHosts {
        network: String,
        reply: oneshot::Sender<Vec<serde_json::Value>>,
    },
    /// Thread border routers heard on the link (`_meshcop._udp`).
    BorderRouters {
        reply: oneshot::Sender<Vec<serde_json::Value>>,
    },
}

/// What the infrastructure task sends a network.
pub enum NetMsg {
    Datagram {
        local: SocketAddrV6,
        remote: SocketAddrV6,
        data: Vec<u8>,
    },
    Icmp {
        src: Ipv6Addr,
        icmp: Vec<u8>,
    },
    InfraState {
        up: bool,
        addresses: Vec<Ipv6Addr>,
    },
    SrpHosts(usize),
}

struct Svc {
    tx: mpsc::Sender<NetMsg>,
    srp: srp::Server,
    dp: DiscoveryProxy,
    ap: AdvertisingProxy,
    meshcop: Owner,
    info: Option<NetworkInfo>,
    meshcop_name: Option<Name>,
    hosts: usize,
    /// The addresses the SRP and DNS requests came to: answers leave from them, as clients
    /// take answers only from the address they asked (OpenThread's SRP client connects).
    srp_local: SocketAddrV6,
    dns_local: Ipv6Addr,
}

pub struct Infra {
    cfg: Infrastructure,
    started: Instant,
    mdns: Mdns,
    v6: Option<tokio::net::UdpSocket>,
    v4: Option<tokio::net::UdpSocket>,
    icmp: Option<crate::netif::RaSocket>,
    if_index: u32,
    addrs: Vec<IpAddr>,
    nets: HashMap<String, Svc>,
    next_owner: u32,
    host_name: Name,
    host_owner: Owner,
    echo: VecDeque<u64>,
    meshcop_browse: Option<mdns::QueryId>,
}

fn name(s: &str) -> Option<Name> {
    Name::parse(s).ok()
}

/// Why the SRP server refuses a registration with `response`, or `None`.
fn refusal(response: &[u8]) -> Option<String> {
    match Rcode(response.get(3)? & 0x0f) {
        Rcode::NOERROR => None,
        Rcode::YXDOMAIN => Some("another device on the home network has its name".into()),
        r => Some(r.to_string()),
    }
}

/// A refused device tries again and again without a word: the log says why.
fn log_refused(network: &str, device: &SocketAddrV6, response: &[u8]) {
    if let Some(why) = refusal(response) {
        tracing::warn!("network {network}: the registration of {device} is refused: {why}");
    }
}

impl Infra {
    pub fn new(mut cfg: Infrastructure) -> Infra {
        if cfg.interface == crate::config::AUTO_INTERFACE {
            cfg.interface = crate::netif::default_route_interface();
            if cfg.interface.is_empty() {
                tracing::warn!("no default route: the networks run without an infrastructure link");
            } else {
                tracing::info!(
                    "the infrastructure link is {} (the default route's)",
                    cfg.interface
                );
            }
        }
        let seed = u64::from_le_bytes(crate::random::bytes::<8>());
        let mdns = Mdns::new(
            mdns::Config {
                ipv4: true,
                ipv6: true,
                max_send_len: 1440,
            },
            seed,
        );
        // Four hex digits always parse; the root name is only a type-level fallback.
        let host_name = name(&format!("thsm-{:04x}.local.", seed as u16)).unwrap_or_else(Name::root);
        Infra {
            cfg,
            started: Instant::now(),
            mdns,
            v6: None,
            v4: None,
            icmp: None,
            if_index: 0,
            addrs: Vec::new(),
            nets: HashMap::new(),
            next_owner: 10,
            host_name,
            host_owner: Owner(1),
            echo: VecDeque::new(),
            meshcop_browse: None,
        }
    }

    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64 + 1000
    }

    /// Opens the sockets of the interface.
    fn open(&mut self) {
        let iface = self.cfg.interface.clone();
        let (index, addrs) = crate::netif::interface_addresses(&iface);
        self.if_index = index;
        self.addrs = addrs;
        if self.cfg.mdns {
            self.v6 = crate::netif::mdns_socket_v6(index)
                .map_err(|e| tracing::warn!("mDNS (IPv6) not available: {e}"))
                .ok();
            let v4addr = self.addrs.iter().find_map(|a| match a {
                IpAddr::V4(v) => Some(*v),
                _ => None,
            });
            self.v4 = crate::netif::mdns_socket_v4(v4addr.unwrap_or(Ipv4Addr::UNSPECIFIED))
                .map_err(|e| tracing::warn!("mDNS (IPv4) not available: {e}"))
                .ok();
        }
        if !iface.is_empty() {
            self.icmp = crate::netif::RaSocket::open(&iface, index)
                .map_err(|e| tracing::warn!("router advertisements on {iface} not available: {e}"))
                .ok();
        }
        let now = self.now();
        let spec = mdns::HostSpec::new(self.host_name.clone(), self.addrs.clone());
        let _ = self.mdns.register_host(self.host_owner, spec, now);
        if let Some(t) = name("_meshcop._udp.local.")
            && let Ok(q) = self.mdns.browse(&t, now)
        {
            self.meshcop_browse = Some(q);
        }
        tracing::info!(
            "infrastructure interface {:?} (index {index}): {} addresses",
            iface,
            self.addrs.len()
        );
    }

    fn infra_ipv6(&self) -> Vec<Ipv6Addr> {
        self.addrs
            .iter()
            .filter_map(|a| match a {
                IpAddr::V6(v) => Some(*v),
                _ => None,
            })
            .collect()
    }

    pub async fn run(mut self, mut rx: mpsc::Receiver<InfraMsg>) {
        self.open();
        let mut addr_watch = crate::netif::AddressWatch::open().ok();
        let mut b6 = vec![0u8; MDNS_MAX];
        let mut b4 = vec![0u8; MDNS_MAX];
        let mut bi = vec![0u8; 1500];
        loop {
            self.pump().await;
            let deadline = self
                .next_timeout()
                .map(|t| self.started + Duration::from_millis(t.saturating_sub(1000)));
            tokio::select! {
                m = rx.recv() => {
                    let Some(m) = m else { return };
                    self.message(m);
                }
                r = async { match &self.v6 { Some(s) => s.recv_from(&mut b6).await, None => std::future::pending().await } } => {
                    if let Ok((n, from)) = r {
                        let d = b6[..n].to_vec();
                        self.mdns_in(from, &d);
                    }
                }
                r = async { match &self.v4 { Some(s) => s.recv_from(&mut b4).await, None => std::future::pending().await } } => {
                    if let Ok((n, from)) = r {
                        let d = b4[..n].to_vec();
                        self.mdns_in(from, &d);
                    }
                }
                r = async { match &self.icmp { Some(s) => s.recv(&mut bi).await, None => std::future::pending().await } } => {
                    if let Ok((n, src)) = r {
                        let d = bi[..n].to_vec();
                        for s in self.nets.values() {
                            let _ = s.tx.try_send(NetMsg::Icmp { src, icmp: d.clone() });
                        }
                    }
                }
                changed = async { match addr_watch.as_mut() { Some(w) => w.changed().await, None => std::future::pending().await } } => {
                    if changed.is_err() {
                        addr_watch = None;
                    }
                    self.addresses_changed();
                }
                _ = async { match deadline { Some(t) => tokio::time::sleep_until(t.into()).await, None => std::future::pending().await } } => {
                    let now = self.now();
                    self.mdns.handle_timeout(now);
                    for s in self.nets.values_mut() {
                        s.srp.handle_timeout(now);
                        s.dp.handle_timeout(now, &mut self.mdns);
                    }
                }
            }
        }
    }

    fn next_timeout(&self) -> Option<u64> {
        let mut t = self.mdns.next_timeout();
        for s in self.nets.values() {
            for x in [s.srp.next_timeout(), s.dp.next_timeout()].into_iter().flatten() {
                t = Some(t.map_or(x, |y| y.min(x)));
            }
        }
        t
    }

    fn addresses_changed(&mut self) {
        let (index, addrs) = crate::netif::interface_addresses(&self.cfg.interface);
        if addrs == self.addrs && index == self.if_index {
            return;
        }
        self.if_index = index;
        self.addrs = addrs;
        let now = self.now();
        let spec = mdns::HostSpec::new(self.host_name.clone(), self.addrs.clone());
        let _ = self.mdns.register_host(self.host_owner, spec, now);
        let up = !self.addrs.is_empty() && !self.cfg.interface.is_empty();
        let v6 = self.infra_ipv6();
        for s in self.nets.values() {
            let _ = s.tx.try_send(NetMsg::InfraState {
                up,
                addresses: v6.clone(),
            });
        }
    }

    fn mdns_in(&mut self, from: SocketAddr, data: &[u8]) {
        let h = hash(data);
        if self.echo.contains(&h) {
            return;
        }
        let now = self.now();
        self.mdns.handle_packet(from, data, now);
    }

    fn message(&mut self, m: InfraMsg) {
        let now = self.now();
        match m {
            InfraMsg::Register { network, tx } => {
                let owner = Owner(self.next_owner);
                let meshcop = Owner(self.next_owner + 1);
                self.next_owner += 2;
                let srp = srp::Server::new(srp::Config {
                    defer_commit: true,
                    ..srp::Config::default()
                });
                let dp = DiscoveryProxy::new(discovery_proxy::Config::default());
                let ap = AdvertisingProxy::new(
                    advertising_proxy::Config::new(owner),
                    advertising_proxy::default_filter([0xfd, 0, 0, 0, 0, 0, 0, 0]),
                );
                let up = !self.cfg.interface.is_empty() && !self.addrs.is_empty();
                let _ = tx.try_send(NetMsg::InfraState {
                    up,
                    addresses: self.infra_ipv6(),
                });
                self.nets.insert(
                    network,
                    Svc {
                        tx,
                        srp,
                        dp,
                        ap,
                        meshcop,
                        info: None,
                        meshcop_name: None,
                        hosts: 0,
                        srp_local: SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0),
                        dns_local: Ipv6Addr::UNSPECIFIED,
                    },
                );
            }
            InfraMsg::Unregister { network } => {
                if let Some(mut s) = self.nets.remove(&network) {
                    s.ap.stop(&mut self.mdns, now);
                    s.dp.stop(&mut self.mdns);
                    self.mdns.unregister_owner(s.meshcop, now);
                }
            }
            InfraMsg::NetworkInfo(info) => self.network_info(*info),
            InfraMsg::Datagram {
                network,
                local,
                remote,
                data,
            } => {
                let Some(s) = self.nets.get_mut(&network) else {
                    return;
                };
                match local.port() {
                    p if crate::network::SRP_PORTS.contains(&p) => {
                        s.srp_local = local;
                        if let Some(resp) = s.srp.handle_update(remote, &data, now) {
                            log_refused(&network, &remote, &resp);
                            let _ = s.tx.try_send(NetMsg::Datagram {
                                local,
                                remote,
                                data: resp,
                            });
                        }
                    }
                    crate::network::DNS_PORT => {
                        s.dns_local = *local.ip();
                        if let Some(resp) =
                            s.dp.handle_query(remote, &data, now, &s.srp, Some(&mut self.mdns))
                        {
                            let _ = s.tx.try_send(NetMsg::Datagram {
                                local,
                                remote,
                                data: resp,
                            });
                        }
                    }
                    _ => {}
                }
            }
            InfraMsg::SendIcmp { dst, icmp } => {
                if let Some(sock) = &self.icmp {
                    let _ = sock.send(dst, &icmp);
                }
            }
            InfraMsg::SrpHosts { network, reply } => {
                let v = self
                    .nets
                    .get(&network)
                    .map(|s| srp_json(&s.srp, now))
                    .unwrap_or_default();
                let _ = reply.send(v);
            }
            InfraMsg::BorderRouters { reply } => {
                let mut out = Vec::new();
                if let Some(t) = name("_meshcop._udp.local.") {
                    for (inst, _) in self.mdns.browse_results(&t, now) {
                        let info = self.mdns.service_info(&inst, now);
                        let txt = info
                            .as_ref()
                            .and_then(|i| i.txt.as_ref())
                            .map(|(t, _)| txt_map(t))
                            .unwrap_or_default();
                        out.push(serde_json::json!({
                            "instance": inst.to_string(),
                            "host": info.as_ref().map(|i| i.host.to_string()),
                            "port": info.as_ref().map(|i| i.port),
                            "txt": txt,
                        }));
                    }
                }
                let _ = reply.send(out);
            }
        }
    }

    fn network_info(&mut self, info: NetworkInfo) {
        let now = self.now();
        let Some(s) = self.nets.get_mut(&info.network) else {
            return;
        };
        if let Some(p) = info.mesh_local_prefix {
            s.ap.set_address_filter(
                advertising_proxy::default_filter(p),
                &mut s.srp,
                &mut self.mdns,
                now,
            );
        }
        // The _meshcop._udp advertisement: what Home Assistant's Thread integration and phones
        // find border routers by.
        let instance = format!("thsm {}", info.network);
        let txt = meshcop_txt(&info);
        let st = name("_meshcop._udp.local.");
        if let Some(st) = st {
            let mut spec = mdns::ServiceSpec::new(instance.as_bytes(), st, self.host_name.clone(), 49191);
            spec.txt = txt;
            spec.policy = mdns::ConflictPolicy::Rename;
            match self.mdns.register_service(s.meshcop, spec, now) {
                Ok(_) => s.meshcop_name = name(&format!("{instance}._meshcop._udp.local.")),
                Err(e) => tracing::warn!("network {}: _meshcop._udp not advertised: {e:?}", info.network),
            }
        }
        s.info = Some(info);
    }

    /// Moves events and datagrams between the parts until nothing is left.
    async fn pump(&mut self) {
        let now = self.now();
        for _ in 0..64 {
            let mut moved = false;
            let names: Vec<String> = self.nets.keys().cloned().collect();
            for n in &names {
                let Some(s) = self.nets.get_mut(n) else { continue };
                while let Some(e) = s.srp.poll_event() {
                    moved = true;
                    s.ap.handle_srp_event(&e, &mut s.srp, &mut self.mdns, now);
                }
                while let Some((to, data)) = s.srp.poll_response() {
                    moved = true;
                    log_refused(n, &to, &data);
                    let _ = s.tx.try_send(NetMsg::Datagram {
                        local: s.srp_local,
                        remote: to,
                        data,
                    });
                }
                while let Some((to, data)) = s.dp.poll_response() {
                    moved = true;
                    let local = SocketAddrV6::new(s.dns_local, crate::network::DNS_PORT, 0, 0);
                    let _ = s.tx.try_send(NetMsg::Datagram {
                        local,
                        remote: to,
                        data,
                    });
                }
                let hosts = s.srp.hosts().iter().filter(|h| !h.is_deleted()).count();
                if hosts != s.hosts {
                    s.hosts = hosts;
                    let _ = s.tx.try_send(NetMsg::SrpHosts(hosts));
                }
            }
            while let Some(e) = self.mdns.poll_event() {
                moved = true;
                for s in self.nets.values_mut() {
                    s.ap.handle_mdns_event(&e, &mut s.srp, &mut self.mdns, now);
                    s.dp.handle_mdns_event(&e, &mut self.mdns, now);
                }
            }
            while let Some(t) = self.mdns.poll_transmit() {
                moved = true;
                self.send_mdns(t).await;
            }
            if !moved {
                break;
            }
        }
    }

    async fn send_mdns(&mut self, t: mdns::Transmit) {
        if self.echo.len() >= ECHO_RING {
            self.echo.pop_front();
        }
        self.echo.push_back(hash(&t.data));
        let (sock, to) = match t.to {
            mdns::Destination::Multicast(mdns::Family::V6) => (
                self.v6.as_ref(),
                SocketAddr::V6(SocketAddrV6::new(
                    "ff02::fb".parse().unwrap_or(Ipv6Addr::UNSPECIFIED),
                    5353,
                    0,
                    self.if_index,
                )),
            ),
            mdns::Destination::Multicast(mdns::Family::V4) => (
                self.v4.as_ref(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353),
            ),
            mdns::Destination::Unicast(a @ SocketAddr::V6(_)) => (self.v6.as_ref(), a),
            mdns::Destination::Unicast(a) => (self.v4.as_ref(), a),
        };
        if let Some(s) = sock {
            let _ = s.send_to(&t.data, to).await;
        }
    }
}

fn hash(d: &[u8]) -> u64 {
    // FNV-1a: enough to recognise our own packets coming back.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in d {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The TXT record of `_meshcop._udp` as OpenThread's border agent writes it.
fn meshcop_txt(i: &NetworkInfo) -> Vec<u8> {
    let mut entries: Vec<(&str, Vec<u8>)> = Vec::new();
    entries.push(("id", i.border_agent_id.to_vec()));
    entries.push(("rv", b"1".to_vec()));
    // State bitmap: connection mode disabled (no external commissioner yet), interface state,
    // availability high, role.
    let if_state: u32 = if i.running {
        2
    } else if i.network_name.is_some() {
        1
    } else {
        0
    };
    let role: u32 = match i.role {
        thsm_stack::Role::Child => 1,
        thsm_stack::Role::Router => 2,
        thsm_stack::Role::Leader => 3,
        _ => 0,
    };
    let sb: u32 = (if_state << 3) | (1 << 5) | (role << 9);
    entries.push(("sb", sb.to_be_bytes().to_vec()));
    entries.push(("tv", b"1.4.0".to_vec()));
    entries.push(("xa", i.ext_address.to_vec()));
    if let Some(x) = i.ext_pan_id {
        entries.push(("xp", x.to_vec()));
    }
    if let Some(n) = &i.network_name {
        entries.push(("nn", n.as_bytes().to_vec()));
    }
    if i.running {
        entries.push(("pt", i.partition_id.to_be_bytes().to_vec()));
        if let Some(t) = i.active_timestamp {
            entries.push(("at", t.to_vec()));
        }
    }
    if let Some(p) = i.omr_prefix.as_deref().and_then(thsm_proto::ip6::Prefix::parse) {
        let mut v = vec![p.len];
        v.extend_from_slice(&p.bytes());
        entries.push(("omr", v));
    }
    entries.push(("vn", b"HomeSM".to_vec()));
    entries.push(("mn", b"thsm".to_vec()));
    let mut out = Vec::new();
    for (k, v) in entries {
        let len = k.len() + 1 + v.len();
        if len > 255 {
            continue;
        }
        out.push(len as u8);
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(&v);
    }
    out
}

/// TXT entries as text (binary values in hex).
fn txt_map(txt: &[u8]) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    let mut i = 0;
    while i < txt.len() {
        let n = usize::from(txt[i]);
        let Some(e) = txt.get(i + 1..i + 1 + n) else { break };
        i += 1 + n;
        let (k, v) = match e.iter().position(|b| *b == b'=') {
            Some(p) => (&e[..p], &e[p + 1..]),
            None => (e, &[][..]),
        };
        let key = String::from_utf8_lossy(k).into_owned();
        let val = match std::str::from_utf8(v) {
            Ok(s)
                if s.chars().all(|c| !c.is_control())
                    && matches!(key.as_str(), "nn" | "vn" | "mn" | "rv" | "tv" | "dn") =>
            {
                s.to_string()
            }
            _ => thsm_proto::hex::encode(v),
        };
        m.insert(key, serde_json::Value::String(val));
    }
    m
}

fn srp_json(s: &srp::Server, now: u64) -> Vec<serde_json::Value> {
    s.hosts()
        .iter()
        .filter(|h| !h.is_deleted())
        .map(|h| {
            serde_json::json!({
                "name": h.name().to_string(),
                "addresses": h.addresses().iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                "lease_s": h.lease_secs(),
                "remaining_s": h.remaining_lease_ms(now) / 1000,
                "services": h.active_services().map(|sv| {
                    let d = sv.data();
                    serde_json::json!({
                        "instance": sv.instance().to_string(),
                        "type": d.service_type.to_string(),
                        "subtypes": d.subtypes.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
                        "port": d.port,
                        "txt": txt_map(&d.txt),
                    })
                }).collect::<Vec<_>>(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_registration_says_why() {
        let answer = |rcode: Rcode| [0x12, 0x34, 0xa8, rcode.0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(refusal(&answer(Rcode::NOERROR)), None);
        assert_eq!(
            refusal(&answer(Rcode::YXDOMAIN)).as_deref(),
            Some("another device on the home network has its name")
        );
        assert_eq!(refusal(&answer(Rcode::SERVFAIL)).as_deref(), Some("SERVFAIL"));
        assert_eq!(refusal(&[]), None);
    }
}
