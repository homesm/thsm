//! Whole-network tests on the simulated radio medium.

pub mod sim;

use crate::node::{Config, Event, Output, Role};
use sim::Sim;
use std::net::Ipv6Addr;

pub fn init_logs() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

fn router_cfg() -> Config {
    Config {
        border_router: false,
        ..Config::default()
    }
}

fn events(s: &Sim, i: usize) -> Vec<Event> {
    s.nodes[i]
        .outputs
        .iter()
        .filter_map(|o| match o {
            Output::Event(e) => Some(e.clone()),
            _ => None,
        })
        .collect()
}

/// A leader forms the network; a second node attaches to it and becomes a router.
#[test]
fn form_attach_and_upgrade() {
    init_logs();
    let mut s = Sim::new();
    let a = s.add(router_cfg(), 1);
    s.run(100);
    assert!(s.nodes[a].node.radio_is_ready(), "radio ready");
    let ds = s.nodes[a]
        .node
        .new_dataset(Some("test-net"), Some(15), Some(0x1234));
    s.nodes[a].node.set_active_dataset(ds.clone()).unwrap();
    let now = s.now;
    s.nodes[a].node.start(now).unwrap();
    s.run(10_000);
    assert_eq!(s.nodes[a].node.role(), Role::Leader, "a is leader");
    let b = s.add(router_cfg(), 2);
    s.run(100);
    s.nodes[b].node.set_active_dataset(ds).unwrap();
    let now = s.now;
    s.nodes[b].node.start(now).unwrap();
    s.run(5_000);
    assert!(
        s.nodes[b].node.role().is_attached(),
        "b attached: {:?}",
        s.nodes[b].node.role()
    );
    s.run(130_000);
    assert_eq!(s.nodes[b].node.role(), Role::Router, "b router");
    assert_eq!(s.nodes[a].node.role(), Role::Leader, "a still leader");
    // Both have a link with each other.
    let ra = s.nodes[a].node.routers_info();
    assert_eq!(ra.iter().filter(|r| r.link).count(), 1, "{ra:?}");
    // Ping b's mesh-local EID from a (address resolution, then the echo).
    let dst: Ipv6Addr = s.nodes[b].node.ml_eid().unwrap();
    let now = s.now;
    s.nodes[a].node.ping(dst, 8, now);
    s.run(3000);
    let now = s.now;
    s.nodes[a].node.ping(dst, 8, now);
    s.run(3000);
    assert!(!s.nodes[a].node.ping_replies().is_empty(), "ping reply");
    // The network-wide diagnostic query: both routers answer, the asker for itself too.
    let now = s.now;
    s.nodes[a].node.diag_query_network(now);
    s.run(3000);
    let from: Vec<Ipv6Addr> = events(&s, a)
        .into_iter()
        .filter_map(|e| match e {
            Event::DiagnosticAnswer { from, .. } => Some(from),
            _ => None,
        })
        .collect();
    let (ra, rb) = (s.nodes[a].node.rloc(), s.nodes[b].node.rloc());
    assert!(
        ra.is_some_and(|r| from.contains(&r)) && rb.is_some_and(|r| from.contains(&r)),
        "answers from {from:?}, routers {ra:?} {rb:?}"
    );
}

/// A leader that is its own commissioner admits a joiner the moment it is added: its own
/// petition is answered at once, and the steering data must already include the joiner.
#[test]
fn lone_leader_admits_a_joiner() {
    init_logs();
    let mut s = Sim::new();
    let a = s.add(router_cfg(), 1);
    s.run(100);
    let ds = s.nodes[a]
        .node
        .new_dataset(Some("test-net"), Some(15), Some(0x1234));
    s.nodes[a].node.set_active_dataset(ds).unwrap();
    let now = s.now;
    s.nodes[a].node.start(now).unwrap();
    s.run(10_000);
    assert_eq!(s.nodes[a].node.role(), Role::Leader);
    let now = s.now;
    s.nodes[a]
        .node
        .commissioner_add_joiner(None, None, "J01NME", 120, now)
        .unwrap();
    s.run(2_000);
    assert_eq!(
        s.nodes[a].node.netdata_steering_data().map(|d| d.0),
        Some(thsm_proto::meshcop::SteeringData::permit_all().0),
        "any joiner is admitted"
    );
}

/// A realm-local multicast survives a lost frame: the seed transmits it twice, and a router
/// forwards it twice to the router behind it (MPL, as OpenThread does). Routers a - b - c in a
/// line (a and c do not hear each other); a's first transmission of the topology query is
/// lost, and both b and c answer, c once.
#[test]
fn mpl_sends_twice_through_a_lost_frame() {
    init_logs();
    let mut s = Sim::new();
    let a = s.add(router_cfg(), 1);
    s.run(100);
    let ds = s.nodes[a]
        .node
        .new_dataset(Some("test-net"), Some(15), Some(0x1234));
    s.nodes[a].node.set_active_dataset(ds.clone()).unwrap();
    let now = s.now;
    s.nodes[a].node.start(now).unwrap();
    s.run(10_000);
    let b = s.add(router_cfg(), 2);
    let c = s.add(router_cfg(), 3);
    s.blocked.push((a, c));
    s.run(100);
    s.nodes[b].node.set_active_dataset(ds.clone()).unwrap();
    let now = s.now;
    s.nodes[b].node.start(now).unwrap();
    s.run(135_000);
    assert_eq!(s.nodes[b].node.role(), Role::Router, "b router");
    s.nodes[c].node.set_active_dataset(ds).unwrap();
    let now = s.now;
    s.nodes[c].node.start(now).unwrap();
    s.run(135_000);
    assert_eq!(s.nodes[c].node.role(), Role::Router, "c router");
    s.nodes[a].outputs.clear();
    s.lose_broadcasts = Some((a, 1));
    let now = s.now;
    s.nodes[a].node.diag_query_network(now);
    s.run(5000);
    assert_eq!(s.lose_broadcasts, Some((a, 0)), "a's first transmission was lost");
    let from: Vec<Ipv6Addr> = events(&s, a)
        .into_iter()
        .filter_map(|e| match e {
            Event::DiagnosticAnswer { from, .. } => Some(from),
            _ => None,
        })
        .collect();
    let (rb, rc) = (s.nodes[b].node.rloc(), s.nodes[c].node.rloc());
    assert!(rb.is_some_and(|r| from.contains(&r)), "b answers: {from:?}");
    assert_eq!(
        from.iter().filter(|f| Some(**f) == rc).count(),
        1,
        "c answers once: {from:?}"
    );
}

/// A parent that answers the Parent Request but never the Child ID Request (an OpenThread
/// REED child whose leader has gone cannot become a router to take a child) leaves a
/// router-eligible node to form its own partition once its Child ID Requests are spent, as
/// OpenThread's reattach does, rather than to ask for parents again.
#[test]
fn a_parent_that_never_takes_the_child_leaves_the_node_to_lead() {
    use crate::mle::attach::{Attach, CHILD_ID_RESPONSE_TIMEOUT_MS, Candidate, MAX_CHILD_ID_REQUESTS};
    use crate::timer::TimerId;
    init_logs();
    let mut s = Sim::new();
    let a = s.add(router_cfg(), 1);
    s.run(100);
    let ds = s.nodes[a]
        .node
        .new_dataset(Some("test-net"), Some(15), Some(0x1234));
    s.nodes[a].node.set_active_dataset(ds).unwrap();
    let now = s.now;
    s.nodes[a].node.start(now).unwrap();
    // As if the first Parent Request had found such a parent.
    let n = &mut s.nodes[a].node;
    n.mle.attach = Attach::ChildIdRequest {
        cand: Box::new(Candidate {
            nb: crate::mle::tables::Neighbor::new(thsm_proto::mac::ExtAddr([2; 8]), 0x0401, now),
            leader_data: Default::default(),
            connectivity: Default::default(),
            their_margin: 20,
            challenge: vec![1; 8],
        }),
        attempts: 0,
        cycle: 0,
        better_partition: None,
    };
    n.timers.set(TimerId::Attach, now + CHILD_ID_RESPONSE_TIMEOUT_MS);
    s.run(u64::from(MAX_CHILD_ID_REQUESTS) * CHILD_ID_RESPONSE_TIMEOUT_MS + 200);
    assert_eq!(s.nodes[a].node.role(), Role::Leader);
}

/// A leader on its own, up and running, and its dataset.
fn lone_leader(cfg: Config) -> (Sim, usize, thsm_proto::meshcop::Dataset) {
    init_logs();
    let mut s = Sim::new();
    let a = s.add(cfg, 1);
    s.run(100);
    let ds = s.nodes[a]
        .node
        .new_dataset(Some("test-net"), Some(15), Some(0x1234));
    s.nodes[a].node.set_active_dataset(ds.clone()).unwrap();
    let now = s.now;
    s.nodes[a].node.start(now).unwrap();
    s.run(10_000);
    assert_eq!(s.nodes[a].node.role(), Role::Leader);
    (s, a, ds)
}

/// used before, and below the one on disk.
#[test]
fn a_radio_reset_repeats_no_frame_counter() {
    let (mut s, a, _) = lone_leader(router_cfg());
    let traffic = |s: &mut Sim| {
        for _ in 0..40 {
            let now = s.now;
            s.nodes[a].node.diag_query_network(now);
            s.run(1000);
        }
    };
    traffic(&mut s);
    let used = s.nodes[a].rcp.fc;
    assert!(used > 10, "frames went out: {used}");
    s.nodes[a].rcp.reset_by_itself();
    s.run(1);
    let after = s.nodes[a].rcp.fc;
    assert!(
        after >= used,
        "the counter was {used}, after the reset it is {after}"
    );
    traffic(&mut s);
    let (now, stored) = (
        s.nodes[a].rcp.fc,
        s.nodes[a].settings.as_ref().unwrap().mac_frame_counter,
    );
    assert!(now > after, "frames still go out");
    assert!(stored > now, "stored {stored}, used {now}");
}

/// keeps both, any other start from zero takes a new address.
#[test]
fn the_same_dataset_again_repeats_no_frame_counter() {
    let (mut s, a, ds) = lone_leader(router_cfg());
    s.run(120_000);
    let n = &mut s.nodes[a].node;
    let (now, before) = (s.now, n.settings());
    n.stop(now);
    n.set_active_dataset(ds.clone()).unwrap();
    let after = n.settings();
    assert_eq!(after.ext_address, before.ext_address);
    assert!(after.mac_frame_counter >= before.mac_frame_counter);
    assert!(after.mle_frame_counter >= before.mle_frame_counter && before.mle_frame_counter > 0);
    n.factory_reset(now);
    n.set_active_dataset(ds).unwrap();
    assert_ne!(n.settings().ext_address, before.ext_address);
}

/// An address of the mesh with interface identifier `n`.
fn mesh_address(s: &Sim, i: usize, n: u16) -> Ipv6Addr {
    let mut a = s.nodes[i].node.ml_eid().unwrap().octets();
    a[8..].copy_from_slice(&[2, 0, 0, 0, 0, 1, (n >> 8) as u8, n as u8]);
    a.into()
}

/// the host forwards, gets no answer there and reaches no other node's.
#[test]
fn the_host_reaches_no_management_port() {
    use thsm_proto::{coap, ip6, tmf};
    let (mut s, a, ds) = lone_leader(Config::default());
    let key = ds.network_key.unwrap();
    let now = s.now;
    s.nodes[a]
        .node
        .infra_state(true, vec!["fe80::1".parse().unwrap()], now);
    s.run(1000);
    let ours = s.nodes[a].node.ml_eid().unwrap();
    let ask = coap::Message::post(true, 7, &[1], tmf::uri::ACTIVE_GET, Vec::new()).encode();
    for dport in [tmf::PORT, thsm_proto::mle::PORT] {
        for dst in [ours, s.nodes[a].node.rloc().unwrap(), mesh_address(&s, a, 1)] {
            s.nodes[a].outputs.clear();
            let queries = s.nodes[a].node.addr.queries;
            let p = ip6::build_udp(ours, 5000, dst, dport, 64, &ask);
            let now = s.now;
            s.nodes[a].node.host_input(&p, now);
            s.run(100);
            assert!(
                !s.nodes[a].outputs.iter().any(|o| matches!(o, Output::Host(_))),
                "{dst} port {dport} answers"
            );
            assert_eq!(
                s.nodes[a].node.addr.queries, queries,
                "{dst} port {dport} is sent on"
            );
        }
    }
    // Another port of the same address is the host's own.
    let p = ip6::build_udp(ours, 5000, ours, 5540, 64, b"hello");
    let now = s.now;
    s.nodes[a].node.host_input(&p, now);
    s.run(100);
    assert!(s.nodes[a].outputs.iter().any(|o| matches!(o, Output::Host(_))));
    // A policy that forbids giving out the network key is honoured in the mesh as well.
    let n = &mut s.nodes[a].node;
    let has_key = |b: &[u8]| b.windows(16).any(|w| w == key);
    assert!(has_key(&n.meshcop_mgmt_get(&[], false)));
    n.active.as_mut().unwrap().security_policy = Some(thsm_proto::meshcop::SecurityPolicy {
        obtain_network_key: false,
        ..Default::default()
    });
    assert!(!has_key(&n.meshcop_mgmt_get(&[], false)));
    let named = [
        thsm_proto::meshcop::tlv_type::GET,
        1,
        thsm_proto::meshcop::tlv_type::NETWORK_KEY,
    ];
    assert!(!has_key(&n.meshcop_mgmt_get(&named, false)));
}

/// Settings that could not be written are written later, without a try at every input.
#[test]
fn a_failed_write_is_tried_again() {
    let (mut s, a, _) = lone_leader(router_cfg());
    s.nodes[a].settings = None;
    s.fail_writes = true;
    s.writes = 0;
    s.nodes[a].node.persist();
    s.run(600_000);
    assert!((5..30).contains(&s.writes), "{} tries in ten minutes", s.writes);
    s.fail_writes = false;
    s.run(61_000);
    assert!(s.nodes[a].settings.is_some(), "written once the disk takes it");
}

/// What the cache knows of a device's place follows the device.
#[test]
fn a_moved_device_is_found_again() {
    use crate::mesh::Hop;
    use thsm_proto::{ip6, mac::Address};
    let (mut s, a, _) = lone_leader(router_cfg());
    let eid = mesh_address(&s, a, 1);
    let place = |s: &Sim| {
        let c = s.nodes[a].node.address_cache();
        c.iter().find(|e| e.0 == eid).and_then(|e| e.1)
    };
    let own = s.nodes[a].node.rloc16();
    let mut others = [0x0400, 0x0800, 0x0c00].into_iter().filter(|r| *r != own);
    let (one, two) = (others.next().unwrap(), others.next().unwrap());
    s.nodes[a].node.addr_snoop(eid, one);
    assert_eq!(place(&s), Some(one));
    // It sends from another place: that is where it is now.
    s.nodes[a].node.addr_snoop(eid, two);
    assert_eq!(place(&s), Some(two));
    // The router there is not known (any more): the mesh is asked again.
    assert_eq!(s.nodes[a].node.route(&eid), Hop::Resolve(eid));
    // The old router says that it has no way to the device: forgotten.
    let ours = s.nodes[a].node.ml_eid().unwrap();
    let lost = ip6::build_udp(ours, 5000, eid, 5540, 64, b"hello");
    let mut body = vec![0u8; 4];
    body.extend_from_slice(&lost);
    let from = mesh_address(&s, a, 2);
    let p = ip6::build_icmp(from, ours, 64, ip6::icmp::DST_UNREACHABLE, 0, &body);
    s.nodes[a].node.ip_receive(&p, true, Address::Short(one));
    assert_eq!(place(&s), None);
}

/// and cost no known device its entry.
#[test]
fn unknown_addresses_flood_neither_mesh_nor_cache() {
    use crate::addr::{MAX_CACHE, MAX_QUERIES};
    use thsm_proto::ip6;
    let (mut s, a, _) = lone_leader(Config::default());
    let origin = if s.nodes[a].node.rloc16() == 0x0400 {
        0x0800
    } else {
        0x0400
    };
    for i in 0..MAX_CACHE as u16 {
        let known = mesh_address(&s, a, i);
        s.nodes[a].node.addr_snoop(known, origin);
    }
    let ours = s.nodes[a].node.ml_eid().unwrap();
    let before = s.nodes[a].node.addr.queries;
    for i in 0..400u16 {
        let dst = mesh_address(&s, a, 0x4000 + i);
        let p = ip6::build_udp(ours, 5000, dst, 5540, 64, b"hello");
        let now = s.now;
        s.nodes[a].node.host_input(&p, now);
        if i == 199 {
            assert_eq!(s.nodes[a].node.addr.queries - before, MAX_QUERIES as u64);
            s.run(4000);
        }
    }
    assert_eq!(s.nodes[a].node.addr.queries - before, 2 * MAX_QUERIES as u64);
    let c = s.nodes[a].node.address_cache();
    assert_eq!(c.iter().filter(|e| e.2 == "cached").count(), MAX_CACHE);
}

/// A planned change of the network still happens when this node restarts before it.
#[test]
fn a_pending_dataset_survives_a_restart() {
    let (mut s, a, _) = lone_leader(router_cfg());
    let now = s.now;
    s.nodes[a].node.change_channel(20, Some(60_000), now).unwrap();
    s.run(20_000);
    let now = s.now;
    s.nodes[a].node.handle_timeout(now);
    let stored = s.nodes[a].node.settings();
    let left = thsm_proto::meshcop::Dataset::parse(
        &thsm_proto::hex::decode(stored.pending_dataset.as_deref().unwrap()).unwrap(),
    )
    .unwrap()
    .delay_timer
    .unwrap();
    assert!((39_000..=41_000).contains(&left), "{left} ms left");
    let mut t = Sim::new();
    let b = t.add(router_cfg(), 2);
    t.nodes[b].node.restore(&stored).unwrap();
    t.run(100);
    let now = t.now;
    t.nodes[b].node.start(now).unwrap();
    t.run(30_000);
    let channel = |t: &Sim| t.nodes[b].node.active_dataset().unwrap().channel;
    assert_eq!(channel(&t), Some((0, 15)));
    t.run(15_000);
    assert_eq!(channel(&t), Some((0, 20)));
    assert!(t.nodes[b].node.pending_dataset().is_none());
    assert_eq!(t.nodes[b].rcp.channel, 20);
}

/// Pieces of a packet sent without encryption neither mix with encrypted ones nor push them out.
#[test]
fn plain_fragments_leave_secured_ones_alone() {
    use crate::mesh::{MAX_REASSEMBLY, OutMsg};
    use thsm_proto::{ip6, mac::Address};
    let cfg = Config {
        udp_ports: vec![5353],
        ..router_cfg()
    };
    let (mut s, a, _) = lone_leader(cfg);
    let ours = s.nodes[a].node.ml_eid().unwrap();
    let (src, dst) = (Address::Short(0x0401), Address::Short(s.nodes[a].node.rloc16()));
    let from = mesh_address(&s, a, 1);
    let now = s.now;
    let n = &mut s.nodes[a].node;
    let pieces = |n: &mut crate::node::Node, tag: u16| {
        let p = ip6::build_udp(from, 5000, ours, 5353, 64, &[7; 200]);
        let mut m = OutMsg::ip6(p, dst, true, now);
        m.tag = tag;
        let mut v = Vec::new();
        loop {
            let (f, last) = n.mesh_next_fragment(&mut m, &src, &dst, 90).unwrap();
            v.push(f);
            if last {
                return v;
            }
        }
    };
    let good = pieces(n, 1);
    assert!(good.len() > 2);
    // The same datagram's first piece in the clear, before the real one.
    n.mesh_receive(&good[0], src, dst, false, None, 0);
    n.mesh_receive(&good[0], src, dst, true, None, 0);
    // More datagrams in the clear than there are places.
    for tag in 2..2 + 2 * MAX_REASSEMBLY as u16 {
        let bad = pieces(n, tag);
        n.mesh_receive(&bad[0], src, dst, false, None, 0);
    }
    for f in &good[1..] {
        n.mesh_receive(f, src, dst, true, None, 0);
    }
    s.run(10);
    let got = s.nodes[a]
        .outputs
        .iter()
        .filter(|o| matches!(o, Output::Udp { .. }));
    assert_eq!(got.count(), 1, "the secured datagram arrives");
}

/// Routers take a leader whose router ID sequence stands still for gone after 120 s and start a
/// partition of their own (OpenThread): the leader counts it up every 10 s. That alone does not
/// make the routers advertise more often.
#[test]
fn the_leader_counts_up_the_router_id_sequence() {
    let (mut s, a, ds) = lone_leader(router_cfg());
    let b = s.add(router_cfg(), 2);
    s.run(100);
    s.nodes[b].node.set_active_dataset(ds).unwrap();
    let now = s.now;
    s.nodes[b].node.start(now).unwrap();
    s.run(135_000);
    assert_eq!(s.nodes[b].node.role(), Role::Router);
    let sequence = |s: &Sim, i: usize| s.nodes[i].node.mle.router_id_sequence;
    let sent = |s: &Sim, i: usize| s.nodes[i].node.mle.counters.tx;
    s.run(60_000);
    let (first, before) = (sequence(&s, a), sent(&s, b));
    s.run(600_000);
    assert_eq!(sequence(&s, a).wrapping_sub(first), 60);
    // The router follows, an advertisement of the leader behind at most.
    assert!(sequence(&s, a).wrapping_sub(sequence(&s, b)) <= 4);
    let sent = sent(&s, b) - before;
    assert!(
        (20..=70).contains(&sent),
        "{sent} messages of the router in 10 minutes"
    );
}
