//! Interoperability check of [`thsm_dns::mdns`] against another mDNS implementation (avahi):
//! publishes a host and a service, browses a service type, resolves what it finds and prints
//! every event. One family (that of the address given), one interface; meant to run in a
//! container beside the other implementation.
//!
//! Usage: `mdns_interop <own IPv4 or IPv6 address> <seconds> [<host label> <instance label>]` —
//! the optional labels, names the other implementation already holds, are registered as a
//! second host and as an instance of `_avahitest._tcp`, to see the conflicts resolved by
//! renaming.

use std::error::Error;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use thsm_dns::Name;
use thsm_dns::mdns::{
    Config, Destination, Event, Family, GROUP_V4, GROUP_V6, HostSpec, Mdns, Owner, PORT, ServiceSpec,
};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    let address: IpAddr = args.get(1).ok_or("own address missing")?.parse()?;
    let seconds: u64 = args.get(2).ok_or("seconds missing")?.parse()?;
    let taken = args.get(3).zip(args.get(4));

    let (socket, group, family) = match address {
        IpAddr::V4(v4) => {
            let socket = UdpSocket::bind(("0.0.0.0", PORT))?;
            socket.join_multicast_v4(&GROUP_V4, &v4)?;
            socket.set_multicast_loop_v4(false)?;
            socket.set_multicast_ttl_v4(255)?;
            (socket, SocketAddr::from((GROUP_V4, PORT)), Family::V4)
        }
        IpAddr::V6(_) => {
            let socket = UdpSocket::bind(("::", PORT))?;
            socket.join_multicast_v6(&GROUP_V6, 0)?;
            socket.set_multicast_loop_v6(false)?;
            (socket, SocketAddr::from((GROUP_V6, PORT)), Family::V6)
        }
    };

    let seed = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64;
    let config = Config {
        ipv4: family == Family::V4,
        ipv6: family == Family::V6,
        ..Config::default()
    };
    let mut mdns = Mdns::new(config, seed);
    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let owner = Owner(1);

    let host = Name::parse("thsm-interop.local.")?;
    mdns.register_host(owner, HostSpec::new(host.clone(), vec![address]), now())?;
    let service_type = Name::parse("_thsmtest._tcp.local.")?;
    let mut service = ServiceSpec::new(b"thsm interop", service_type, host.clone(), 1234);
    service.txt = b"\x05a=b c\x05ver=1".to_vec();
    service.subtypes = vec![b"_sub1".to_vec()];
    mdns.register_service(owner, service, now())?;
    if let Some((host_label, instance_label)) = taken {
        let name = Name::parse(&format!("{host_label}.local."))?;
        mdns.register_host(Owner(2), HostSpec::new(name, vec![address]), now())?;
        let service_type = Name::parse("_avahitest._tcp.local.")?;
        let other = ServiceSpec::new(instance_label.as_bytes(), service_type, host.clone(), 999);
        mdns.register_service(Owner(2), other, now())?;
    }
    mdns.browse(&Name::parse("_avahitest._tcp.local.")?, now())?;

    let mut buf = vec![0u8; 9000];
    loop {
        send_all(&mut mdns, &socket, group, family)?;
        while let Some(event) = mdns.poll_event() {
            println!("{:>6} ms  {event:?}", now());
            match &event {
                Event::ServiceFound { instance, .. } => {
                    mdns.resolve_service(instance, now())?;
                }
                Event::ServiceResolved { instance } => {
                    if let Some(info) = mdns.service_info(instance, now()) {
                        println!(
                            "          {instance} -> {}:{} txt {:?}",
                            info.host, info.port, info.txt
                        );
                        mdns.resolve_host(&info.host, now())?;
                    }
                }
                Event::HostResolved { name } => {
                    println!("          {name} = {:?}", mdns.host_addresses(name, now()));
                }
                _ => {}
            }
        }
        if now() >= seconds * 1000 {
            break;
        }
        let wait = mdns
            .next_timeout()
            .map_or(1000, |t| t.saturating_sub(now()))
            .clamp(1, 1000);
        socket.set_read_timeout(Some(Duration::from_millis(wait)))?;
        if let Ok((len, from)) = socket.recv_from(&mut buf) {
            mdns.handle_packet(from, buf.get(..len).unwrap_or_default(), now());
        }
        if mdns.next_timeout().is_some_and(|t| t <= now()) {
            mdns.handle_timeout(now());
        }
    }
    mdns.unregister_owner(Owner(1), now());
    mdns.unregister_owner(Owner(2), now());
    send_all(&mut mdns, &socket, group, family)?;
    println!("{:>6} ms  goodbye sent", now());
    Ok(())
}

fn send_all(mdns: &mut Mdns, socket: &UdpSocket, group: SocketAddr, family: Family) -> std::io::Result<()> {
    while let Some(t) = mdns.poll_transmit() {
        let to = match t.to {
            Destination::Multicast(f) if f == family => group,
            Destination::Multicast(_) => continue,
            Destination::Unicast(a) => a,
        };
        socket.send_to(&t.data, to)?;
    }
    Ok(())
}
