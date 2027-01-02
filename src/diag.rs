//! Network diagnostics and network data as JSON for the APIs.

use serde_json::{Value, json};
use std::net::Ipv6Addr;
use thsm_proto::hex;
use thsm_proto::mle::{Connectivity, LeaderData, Mode, Route64};
use thsm_proto::netdata::NetworkData;
use thsm_proto::tlv::{self, Iter};
use thsm_proto::tmf::diag as d;

/// A diagnostic answer's TLVs as JSON.
pub fn decode(from: &Ipv6Addr, tlvs: &[u8]) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("from".into(), json!(from.to_string()));
    for t in Iter::new(tlvs) {
        let v = t.value;
        let val: Value = match t.kind {
            d::EXT_ADDRESS | d::EUI64 => json!(hex::encode(v)),
            d::SHORT_ADDRESS => json!(tlv::be_u16(v)),
            d::MODE => {
                let mo = Mode(v.first().copied().unwrap_or(0));
                json!({ "rx_on_when_idle": mo.rx_on_when_idle(), "device_type_ftd": mo.ftd(), "full_network_data": mo.full_network_data() })
            }
            d::TIMEOUT | d::MAX_CHILD_TIMEOUT => json!(tlv::be_u32(v)),
            d::CONNECTIVITY => Connectivity::parse(v).map_or(Value::Null, |c| {
                json!({ "parent_priority": c.parent_priority, "link_quality_3": c.link_quality_3, "link_quality_2": c.link_quality_2,
                        "link_quality_1": c.link_quality_1, "leader_cost": c.leader_cost, "id_sequence": c.id_sequence, "active_routers": c.active_routers })
            }),
            d::ROUTE => Route64::parse(v).map_or(Value::Null, |r| {
                json!({ "id_sequence": r.id_sequence, "routes": r.entries.iter().map(|e| json!({
                    "router_id": e.router_id, "rloc16": u16::from(e.router_id) << 10, "lq_out": e.lq_out, "lq_in": e.lq_in, "cost": e.cost })).collect::<Vec<_>>() })
            }),
            d::LEADER_DATA => LeaderData::parse(v).map_or(Value::Null, |l| {
                json!({ "partition_id": l.partition_id, "weighting": l.weighting, "data_version": l.data_version,
                        "stable_data_version": l.stable_data_version, "leader_router_id": l.leader_router_id })
            }),
            d::NETWORK_DATA => NetworkData::parse(v).map_or(json!(hex::encode(v)), |nd| netdata_json(&nd)),
            d::IP6_ADDR_LIST => json!(
                v.as_chunks::<16>()
                    .0
                    .iter()
                    .map(|b| Ipv6Addr::from(*b).to_string())
                    .collect::<Vec<_>>()
            ),
            d::CHILD_TABLE => json!(
                v.as_chunks::<3>()
                    .0
                    .iter()
                    .map(|c| {
                        let w = u16::from_be_bytes([c[0], c[1]]);
                        let exp = w >> 11;
                        json!({ "timeout": 1u32 << (exp + 4).min(31), "link_quality": (w >> 9) & 3, "child_id": w & 0x1ff, "mode": c[2] })
                    })
                    .collect::<Vec<_>>()
            ),
            d::VERSION => json!(tlv::be_u16(v)),
            d::VENDOR_NAME | d::VENDOR_MODEL | d::VENDOR_SW_VERSION | d::THREAD_STACK_VERSION | d::VENDOR_APP_URL => {
                json!(String::from_utf8_lossy(v))
            }
            d::BATTERY_LEVEL => json!(v.first()),
            d::SUPPLY_VOLTAGE => json!(tlv::be_u16(v)),
            _ => json!(hex::encode(v)),
        };
        m.insert(d::name(t.kind).to_string(), val);
    }
    Value::Object(m)
}

pub fn netdata_json(nd: &NetworkData) -> Value {
    json!({
        "prefixes": nd.prefixes.iter().map(|p| json!({
            "prefix": p.prefix.to_string(),
            "stable": p.stable,
            "border_routers": p.border_routers.iter().map(|(st, b)| json!({
                "rloc16": b.rloc16, "stable": st, "preference": b.preference, "preferred": b.preferred, "slaac": b.slaac,
                "dhcp": b.dhcp, "configure": b.configure, "default_route": b.default_route, "on_mesh": b.on_mesh, "nd_dns": b.nd_dns,
            })).collect::<Vec<_>>(),
            "routes": p.routes.iter().map(|(st, r)| json!({ "rloc16": r.rloc16, "stable": st, "preference": r.preference, "nat64": r.nat64, "adv_pio": r.adv_pio })).collect::<Vec<_>>(),
            "context": p.context.map(|c| json!({ "id": c.id, "compress": c.compress, "length": c.length })),
        })).collect::<Vec<_>>(),
        "services": nd.services.iter().map(|s| json!({
            "service_id": s.service_id, "enterprise": s.enterprise, "data": hex::encode(&s.data), "stable": s.stable,
            "kind": match s.data.first() { Some(0x5c) => "dns_srp_anycast", Some(0x5d) => "dns_srp_unicast", Some(0x01) => "backbone_router", _ => "other" },
            "servers": s.servers.iter().map(|x| json!({ "rloc16": x.rloc16, "data": hex::encode(&x.data), "stable": x.stable })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "commissioning": nd.commissioning.as_ref().map(|c| hex::encode(c)),
        "srp_servers": nd.srp_servers().iter().map(|s| match s {
            thsm_proto::netdata::SrpServer::Unicast { address, port, rloc16 } => json!({ "kind": "unicast", "address": address.to_string(), "port": port, "rloc16": rloc16 }),
            thsm_proto::netdata::SrpServer::Anycast { service_id, sequence } => json!({ "kind": "anycast", "service_id": service_id, "sequence": sequence }),
        }).collect::<Vec<_>>(),
    })
}
