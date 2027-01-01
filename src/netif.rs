//! The host's network interfaces: the Thread interface (a tun device with the node's
//! addresses and routes, Linux), the infrastructure interface's addresses and changes, the mDNS
//! sockets, and the raw ICMPv6 socket for router advertisements (Linux).
//!
//! Linux calls go through `nix` and `socket2` (no `unsafe` here); on other systems the Thread
//! interface and router advertisements are not available and the mesh runs without them.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use thsm_proto::ip6::Prefix;

/// The route metric of the Thread interface's prefixes (as the SMHUB's OpenThread build sets
/// it: below NetworkManager's 128 for learned routes).
#[cfg(target_os = "linux")]
pub const ROUTE_METRIC: u32 = 64;

// ---- The infrastructure interface ------------------------------------------------------------

/// Interfaces that are never the infrastructure link: loopback, Thread, VPNs.
fn is_infrastructure_candidate(name: &str) -> bool {
    !(name == "lo"
        || name.starts_with("wpan")
        || name.starts_with("tailscale")
        || name.starts_with("tun")
        || name.starts_with("wg"))
}

/// The interface the default route goes through (IPv4 first, then IPv6); empty when none.
/// Read once at start (Linux: `/proc/net/route`, `/proc/net/ipv6_route`).
pub fn default_route_interface() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(t) = std::fs::read_to_string("/proc/net/route") {
            for l in t.lines().skip(1) {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() > 2 && f[1] == "00000000" && is_infrastructure_candidate(f[0]) {
                    return f[0].to_string();
                }
            }
        }
        if let Ok(t) = std::fs::read_to_string("/proc/net/ipv6_route") {
            for l in t.lines() {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() >= 10
                    && f[0] == "00000000000000000000000000000000"
                    && f[1] == "00"
                    && is_infrastructure_candidate(f[9])
                {
                    return f[9].to_string();
                }
            }
        }
    }
    let _ = is_infrastructure_candidate;
    String::new()
}

/// The interfaces that can be the infrastructure link, with their addresses (at most 16
/// interfaces of 8 addresses each); the default route's first.
pub fn infrastructure_interfaces() -> Vec<(String, Vec<IpAddr>)> {
    let mut out: Vec<(String, Vec<IpAddr>)> = Vec::new();
    #[cfg(target_os = "linux")]
    if let Ok(it) = nix::ifaddrs::getifaddrs() {
        for i in it {
            if !is_infrastructure_candidate(&i.interface_name) {
                continue;
            }
            let pos = match out.iter().position(|(n, _)| *n == i.interface_name) {
                Some(p) => p,
                None if out.len() < 16 => {
                    out.push((i.interface_name.clone(), Vec::new()));
                    out.len() - 1
                }
                None => continue,
            };
            let ip = i.address.and_then(|a| {
                a.as_sockaddr_in6()
                    .map(|s| IpAddr::V6(s.ip()))
                    .or_else(|| a.as_sockaddr_in().map(|s| IpAddr::V4(s.ip())))
            });
            if let Some(ip) = ip
                && out[pos].1.len() < 8
                && !out[pos].1.contains(&ip)
            {
                out[pos].1.push(ip);
            }
        }
    }
    let default = default_route_interface();
    out.sort_by_key(|(n, _)| (*n != default, n.clone()));
    out
}

/// The interface's index and addresses (empty name: every interface's).
pub fn interface_addresses(name: &str) -> (u32, Vec<IpAddr>) {
    #[cfg(target_os = "linux")]
    {
        let index = if name.is_empty() {
            0
        } else {
            nix::net::if_::if_nametoindex(name).unwrap_or(0)
        };
        let mut v = Vec::new();
        if let Ok(it) = nix::ifaddrs::getifaddrs() {
            for i in it {
                if !name.is_empty() && i.interface_name != name {
                    continue;
                }
                let Some(a) = i.address else { continue };
                if let Some(s6) = a.as_sockaddr_in6() {
                    let ip = s6.ip();
                    if !ip.is_loopback() {
                        v.push(IpAddr::V6(ip));
                    }
                } else if let Some(s4) = a.as_sockaddr_in() {
                    let ip = s4.ip();
                    if !ip.is_loopback() {
                        v.push(IpAddr::V4(ip));
                    }
                }
            }
        }
        v.sort();
        v.dedup();
        v.truncate(32);
        (index, v)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        (0, Vec::new())
    }
}

/// Tells when the machine's addresses change (rtnetlink on Linux; never elsewhere).
pub struct AddressWatch {
    #[cfg(target_os = "linux")]
    nl: linux::Netlink,
}

impl AddressWatch {
    pub fn open() -> io::Result<AddressWatch> {
        #[cfg(target_os = "linux")]
        {
            // RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR
            Ok(AddressWatch {
                nl: linux::Netlink::open(0x1 | 0x10 | 0x100)?,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "address changes are not watched here",
            ))
        }
    }

    pub async fn changed(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let mut buf = [0u8; 8192];
            self.nl.recv(&mut buf).await.map(|_| ())
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::future::pending::<()>().await;
            Ok(())
        }
    }
}

// ---- mDNS sockets ----------------------------------------------------------------------------

/// A socket on port 5353 shared with other responders, joined to `ff02::fb` on the interface.
pub fn mdns_socket_v6(if_index: u32) -> io::Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris")))]
    s.set_reuse_port(true)?;
    s.set_only_v6(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 5353, 0, 0)).into())?;
    let group: Ipv6Addr = "ff02::fb".parse().map_err(|_| io::Error::other("bad group"))?;
    s.join_multicast_v6(&group, if_index)?;
    if if_index != 0 {
        s.set_multicast_if_v6(if_index)?;
    }
    s.set_multicast_hops_v6(255)?;
    // Other programs on this machine (HomeSM's Matter module, avahi) see what we announce;
    // our own packets coming back are recognised and dropped.
    s.set_multicast_loop_v6(true)?;
    tokio::net::UdpSocket::from_std(s.into())
}

pub fn mdns_socket_v4(if_addr: Ipv4Addr) -> io::Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris")))]
    s.set_reuse_port(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 5353).into())?;
    s.join_multicast_v4(&Ipv4Addr::new(224, 0, 0, 251), &if_addr)?;
    if !if_addr.is_unspecified() {
        s.set_multicast_if_v4(&if_addr)?;
    }
    s.set_multicast_ttl_v4(255)?;
    s.set_multicast_loop_v4(true)?;
    tokio::net::UdpSocket::from_std(s.into())
}

// ---- Router advertisements -----------------------------------------------------------------

/// A raw ICMPv6 socket on the infrastructure interface for router advertisements and
/// solicitations (needs `CAP_NET_RAW`).
pub struct RaSocket {
    #[cfg(target_os = "linux")]
    fd: tokio::io::unix::AsyncFd<socket2::Socket>,
    #[allow(dead_code)]
    if_index: u32,
}

impl RaSocket {
    pub fn open(iface: &str, if_index: u32) -> io::Result<RaSocket> {
        #[cfg(target_os = "linux")]
        {
            use socket2::{Domain, Protocol, Socket, Type};
            let s = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
            s.bind_device(Some(iface.as_bytes()))?;
            s.set_nonblocking(true)?;
            s.set_multicast_hops_v6(255)?;
            s.set_unicast_hops_v6(255)?;
            s.set_multicast_loop_v6(false)?;
            s.set_multicast_if_v6(if_index)?;
            // Router solicitations go to all routers.
            s.join_multicast_v6(&thsm_proto::ip6::LINK_LOCAL_ALL_ROUTERS, if_index)?;
            #[allow(deprecated)]
            let fd = tokio::io::unix::AsyncFd::new(s)?;
            Ok(RaSocket { fd, if_index })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (iface, if_index);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "router advertisements need Linux",
            ))
        }
    }

    pub fn send(&self, dst: Ipv6Addr, icmp: &[u8]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let to = nix::sys::socket::SockaddrIn6::from(SocketAddrV6::new(dst, 0, 0, self.if_index));
            nix::sys::socket::sendto(
                self.fd.get_ref().as_raw_fd(),
                icmp,
                &to,
                nix::sys::socket::MsgFlags::MSG_DONTWAIT,
            )
            .map(|_| ())
            .map_err(|e| io::Error::from_raw_os_error(e as i32))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (dst, icmp);
            Ok(())
        }
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Ipv6Addr)> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|fd| {
                    nix::sys::socket::recvfrom::<nix::sys::socket::SockaddrIn6>(fd.get_ref().as_raw_fd(), buf)
                        .map_err(|e| io::Error::from_raw_os_error(e as i32))
                }) {
                    Ok(Ok((n, Some(from)))) => return Ok((n, from.ip())),
                    Ok(Ok((_, None))) => continue,
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => continue,
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = buf;
            std::future::pending::<io::Result<(usize, Ipv6Addr)>>().await
        }
    }
}

// ---- The Thread interface --------------------------------------------------------------------

/// The Thread network's interface on the host (a tun device on Linux).
pub struct NetIf {
    #[cfg(target_os = "linux")]
    tun: tokio_tun::Tun,
    #[cfg(target_os = "linux")]
    index: u32,
    #[cfg(target_os = "linux")]
    nl: linux::Netlink,
    addresses: Vec<Ipv6Addr>,
    routes: Vec<Prefix>,
}

impl NetIf {
    pub fn open(name: &str) -> io::Result<NetIf> {
        #[cfg(target_os = "linux")]
        {
            let tun = tokio_tun::Tun::builder()
                .name(name)
                .mtu(thsm_proto::ip6::MTU as i32)
                .up()
                .build()
                .map_err(|e| io::Error::other(e.to_string()))?
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::other("no tun queue"))?;
            let index =
                nix::net::if_::if_nametoindex(name).map_err(|e| io::Error::from_raw_os_error(e as i32))?;
            let nl = linux::Netlink::open(0)?;
            Ok(NetIf {
                tun,
                index,
                nl,
                addresses: Vec::new(),
                routes: Vec::new(),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the Thread interface needs Linux",
            ))
        }
    }

    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        #[cfg(target_os = "linux")]
        {
            let mut buf = vec![0u8; 1500];
            loop {
                let n = self.tun.recv(&mut buf).await?.len();
                if n >= 40 && buf[0] >> 4 == 6 {
                    buf.truncate(n);
                    return Ok(buf);
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::future::pending::<io::Result<Vec<u8>>>().await
        }
    }

    pub fn send(&self, p: &[u8]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            // Writes to a tun device do not block for long; a full queue drops the packet.
            match self.tun.try_send(p) {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
                Err(e) => Err(e),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = p;
            Ok(())
        }
    }

    /// Makes the interface carry exactly these addresses and routes.
    pub fn sync(&mut self, addresses: &[Ipv6Addr], routes: &[Prefix]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            for a in self.addresses.clone() {
                if !addresses.contains(&a) {
                    let _ = self.nl.address(false, self.index, a, 64);
                }
            }
            for a in addresses {
                if !self.addresses.contains(a) {
                    self.nl.address(true, self.index, *a, 64)?;
                }
            }
            for r in self.routes.clone() {
                if !routes.contains(&r) {
                    let _ = self.nl.route(false, self.index, &r);
                }
            }
            for r in routes {
                if !self.routes.contains(r) {
                    let _ = self.nl.route(true, self.index, r);
                }
            }
        }
        self.addresses = addresses.to_vec();
        self.routes = routes.to_vec();
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use nix::sys::socket::{self, AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType};
    use std::os::fd::{AsRawFd, OwnedFd};
    use tokio::io::unix::AsyncFd;

    const RTM_NEWADDR: u16 = 20;
    const RTM_DELADDR: u16 = 21;
    const RTM_NEWROUTE: u16 = 24;
    const RTM_DELROUTE: u16 = 25;
    const NLM_F_REQUEST: u16 = 0x1;
    const NLM_F_ACK: u16 = 0x4;
    const NLM_F_REPLACE: u16 = 0x100;
    const NLM_F_CREATE: u16 = 0x400;
    const AF_INET6: u8 = 10;

    pub struct Netlink {
        fd: AsyncFd<OwnedFd>,
        seq: u32,
    }

    impl Netlink {
        pub fn open(groups: u32) -> io::Result<Netlink> {
            let fd = socket::socket(
                AddressFamily::Netlink,
                SockType::Raw,
                SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
                SockProtocol::NetlinkRoute,
            )
            .map_err(|e| io::Error::from_raw_os_error(e as i32))?;
            socket::bind(fd.as_raw_fd(), &NetlinkAddr::new(0, groups))
                .map_err(|e| io::Error::from_raw_os_error(e as i32))?;
            #[allow(deprecated)]
            let fd = AsyncFd::new(fd)?;
            Ok(Netlink { fd, seq: 1 })
        }

        pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|fd| {
                    socket::recv(fd.as_raw_fd(), buf, MsgFlags::MSG_DONTWAIT)
                        .map_err(|e| io::Error::from_raw_os_error(e as i32))
                }) {
                    Ok(r) => return r,
                    Err(_would_block) => continue,
                }
            }
        }

        fn request(&mut self, ty: u16, flags: u16, body: &[u8]) -> io::Result<()> {
            self.seq = self.seq.wrapping_add(1);
            let len = (16 + body.len()) as u32;
            let mut m = Vec::with_capacity(len as usize);
            m.extend_from_slice(&len.to_ne_bytes());
            m.extend_from_slice(&ty.to_ne_bytes());
            m.extend_from_slice(&(flags | NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
            m.extend_from_slice(&self.seq.to_ne_bytes());
            m.extend_from_slice(&0u32.to_ne_bytes());
            m.extend_from_slice(body);
            socket::send(self.fd.get_ref().as_raw_fd(), &m, MsgFlags::MSG_DONTWAIT)
                .map_err(|e| io::Error::from_raw_os_error(e as i32))?;
            // The kernel answers at once; read the acknowledgement (or an error) without waiting.
            let mut buf = [0u8; 1024];
            for _ in 0..50 {
                match socket::recv(self.fd.get_ref().as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT) {
                    Ok(n) if n >= 20 => {
                        let mt = u16::from_ne_bytes([buf[4], buf[5]]);
                        if mt == 2 {
                            let err = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
                            // 0 is success; -17 (EEXIST) and -3 (ESRCH) mean nothing to do.
                            if err == 0 || err == -17 || err == -3 || err == -99 {
                                return Ok(());
                            }
                            return Err(io::Error::from_raw_os_error(-err));
                        }
                    }
                    Ok(_) => {}
                    Err(nix::errno::Errno::EAGAIN) => std::thread::sleep(std::time::Duration::from_millis(1)),
                    Err(e) => return Err(io::Error::from_raw_os_error(e as i32)),
                }
            }
            Ok(())
        }

        pub fn address(&mut self, add: bool, index: u32, a: Ipv6Addr, plen: u8) -> io::Result<()> {
            let mut b = vec![AF_INET6, plen, 0x02 /* IFA_F_NODAD */, 0];
            b.extend_from_slice(&index.to_ne_bytes());
            rtattr(&mut b, 1 /* IFA_ADDRESS */, &a.octets());
            rtattr(&mut b, 2 /* IFA_LOCAL */, &a.octets());
            if add {
                self.request(RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE, &b)
            } else {
                self.request(RTM_DELADDR, 0, &b)
            }
        }

        pub fn route(&mut self, add: bool, index: u32, p: &Prefix) -> io::Result<()> {
            // rtmsg: family, dst_len, src_len, tos, table (main), protocol (static), scope
            // (universe), type (unicast), flags.
            let mut b = vec![AF_INET6, p.len, 0, 0, 254, 4, 0, 1];
            b.extend_from_slice(&0u32.to_ne_bytes());
            rtattr(&mut b, 1 /* RTA_DST */, &p.addr.octets());
            rtattr(&mut b, 4 /* RTA_OIF */, &index.to_ne_bytes());
            rtattr(
                &mut b,
                6, /* RTA_PRIORITY */
                &super::ROUTE_METRIC.to_ne_bytes(),
            );
            if add {
                self.request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &b)
            } else {
                self.request(RTM_DELROUTE, 0, &b)
            }
        }
    }

    fn rtattr(b: &mut Vec<u8>, ty: u16, v: &[u8]) {
        let len = (4 + v.len()) as u16;
        b.extend_from_slice(&len.to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(v);
        while !b.len().is_multiple_of(4) {
            b.push(0);
        }
    }
}
