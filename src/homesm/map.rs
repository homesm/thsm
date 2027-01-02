//! A network's map on HomeSM's request (HomeSM's module protocol, "A network's map"):
//! `operation.start` with the kind `network_map` and the network's id as `options.network`.
//!
//! Each map is read fresh: the network asks every router for its route and child tables
//! (`Cmd::Topology`, a network-wide diagnostic query), and the answers that arrive within
//! [`ANSWER_WAIT`], or until every router answered, become the links ([`links`]):
//!
//! - this border router is the network's radio (`{"radio": "rcp"}`, as `health` names it); its
//!   own links come from its router and child tables, or from its parent while it is a child;
//! - a router's route table gives a link to each router it has a link with, by how well it
//!   hears that router (its link quality in), the other being its `sibling`;
//! - a router's child table gives a link to each of its children (`child`); a child that
//!   answered while its parent did not gives a link to its `parent`;
//! - every other node is a device named by its extended address (16 hex digits), or by its
//!   RLOC16 (`0x5c01`) while no answer or table gives its extended address, as for a sleepy
//!   child of another router.
//!
//! Thread's link quality 0 to 3 (none, poor, fair, good) is the link's `lqi`: 0, 64, 128, 255.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use homesm_protocol::{MAX_MAP_LINKS, MapEnd, MapLink, NetworkMap};
use serde_json::Value;
use tokio::sync::broadcast::error::RecvError;

use crate::manager::Manager;
use crate::network::{Cmd, Details};

/// The network's radio, as `health` names it: this border router.
pub const RADIO: &str = "rcp";
/// How long the routers have to answer: a query crosses the mesh in well under a second, and
/// each router answers at once.
pub const ANSWER_WAIT: Duration = Duration::from_secs(6);
/// Answers taken into one map: the most a network keeps (Limits, "Diagnostic answers").
const MAX_ANSWERS: usize = 64;
/// Thread's link quality (none, poor, fair, good) as HomeSM's `lqi`.
const LQI: [u8; 4] = [0, 64, 128, 255];

/// What this border router knows of its own links.
#[derive(Debug, Default, PartialEq)]
pub struct Own {
    rloc16: u16,
    /// Attached as a child: it has a parent, no router table, and waits the whole time.
    child: bool,
    /// The routers it has a link with: RLOC16, extended address, link quality in.
    routers: Vec<(u16, Option<String>, u8)>,
    /// The network's other routers, which the map waits for.
    others: BTreeSet<u16>,
    /// Its children: RLOC16, extended address, link quality.
    children: Vec<(u16, String, u8)>,
    /// Its parent while it is a child: RLOC16, extended address, link quality.
    parent: Option<(u16, String, u8)>,
}

impl Own {
    /// From the network's tables; None while it is not attached.
    pub fn of(d: &Details) -> Option<Own> {
        let rloc16 = d.snapshot.rloc16?;
        let child = rloc16 & 0x1ff != 0;
        let mut own = Own {
            rloc16,
            child,
            ..Default::default()
        };
        if !child {
            for r in d.routers.iter().filter(|r| r.rloc16 != rloc16) {
                own.others.insert(r.rloc16);
                if r.link {
                    own.routers
                        .push((r.rloc16, r.ext_address.clone(), r.lq_in.unwrap_or(0)));
                }
            }
        }
        own.children = d
            .children
            .iter()
            .map(|c| (c.rloc16, c.ext_address.clone(), c.lq))
            .collect();
        own.parent = d.parent.as_ref().filter(|_| child).and_then(|p| {
            Some((
                u16::try_from(p["rloc16"].as_u64()?).ok()?,
                p["ext_address"].as_str()?.to_owned(),
                u8::try_from(p["lq"].as_u64().unwrap_or(0)).unwrap_or(0),
            ))
        });
        Some(own)
    }
}

/// One node's diagnostic answer, as much of it as the map needs.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    rloc16: u16,
    ext: Option<String>,
    /// The routers it has a link with: router ID, link quality in.
    routes: Vec<(u8, u8)>,
    /// Its children: child ID, link quality.
    children: Vec<(u16, u8)>,
}

impl Answer {
    /// From an answer as the network decodes it (`crate::diag::decode`); None without its RLOC16.
    pub fn of(v: &Value) -> Option<Answer> {
        let rloc16 = u16::try_from(v["rloc16"].as_u64()?).ok()?;
        let me = rloc16 >> 10;
        let small = |v: &Value| v.as_u64().and_then(|n| u8::try_from(n).ok()).unwrap_or(0);
        let routes = v["route"]["routes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                let id = u8::try_from(r["router_id"].as_u64()?).ok()?;
                let (lq_in, lq_out) = (small(&r["lq_in"]), small(&r["lq_out"]));
                (u16::from(id) != me && (lq_in > 0 || lq_out > 0)).then_some((id, lq_in))
            })
            .collect();
        let children = v["childTable"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| {
                let id = u16::try_from(c["child_id"].as_u64()?).ok()? & 0x1ff;
                (id != 0).then(|| (id, small(&c["link_quality"])))
            })
            .collect();
        Some(Answer {
            rloc16,
            ext: v["extAddress"].as_str().map(str::to_ascii_lowercase),
            routes,
            children,
        })
    }
}

/// The map's links, and whether there were more than HomeSM takes.
pub fn links(own: &Own, answers: &[Answer]) -> (Vec<MapLink>, bool) {
    let mut names: HashMap<u16, &str> = HashMap::new();
    for (r, e, _) in &own.routers {
        if let Some(e) = e {
            names.insert(*r, e);
        }
    }
    for (r, e, _) in own.children.iter().chain(own.parent.iter()) {
        names.insert(*r, e);
    }
    for a in answers {
        if let Some(e) = &a.ext {
            names.insert(a.rloc16, e);
        }
    }
    let end = |rloc16: u16| {
        if rloc16 == own.rloc16 {
            MapEnd::Radio(RADIO.into())
        } else {
            match names.get(&rloc16) {
                Some(e) => MapEnd::Device((*e).to_owned()),
                None => MapEnd::Device(format!("0x{rloc16:04x}")),
            }
        }
    };
    let link = |from: u16, to: u16, lq: Option<u8>, relation: &str| {
        MapLink::new(end(from), end(to))
            .lqi(lq.map(|q| LQI[usize::from(q.min(3))]))
            .relation(relation.to_owned())
    };
    let mut out = Vec::new();
    let mut more = false;
    let mut push = |l: MapLink| {
        if out.len() < MAX_MAP_LINKS {
            out.push(l);
        } else {
            more = true;
        }
    };
    let me = own.rloc16;
    if let Some((p, _, lq)) = &own.parent {
        push(link(me, *p, Some(*lq), "parent"));
    }
    for (r, _, lq) in &own.routers {
        push(link(me, *r, Some(*lq), "sibling"));
    }
    for (c, _, lq) in &own.children {
        push(link(me, *c, Some(*lq), "child"));
    }
    let mut sorted: Vec<&Answer> = answers.iter().filter(|a| a.rloc16 != me).collect();
    sorted.sort_by_key(|a| a.rloc16);
    for a in &sorted {
        for (id, lq) in &a.routes {
            push(link(a.rloc16, u16::from(*id) << 10, Some(*lq), "sibling"));
        }
        for (c, lq) in &a.children {
            push(link(a.rloc16, (a.rloc16 & 0xfc00) | c, Some(*lq), "child"));
        }
        // A child whose parent did not say it has it.
        let parent = a.rloc16 & 0xfc00;
        if a.rloc16 != parent && parent != me && !answers.iter().any(|p| p.rloc16 == parent) {
            push(link(a.rloc16, parent, None, "parent"));
        }
    }
    (out, more)
}

/// Reads the network's map: the map and what it rests on in plain words, or why it was not read.
pub async fn read(m: &Manager, id: &str, title: &str) -> Result<(NetworkMap, String), String> {
    let Some(h) = m.network(id).await else {
        return Err(format!("“{title}” does not run."));
    };
    // Subscribed before the query is sent, so that no answer comes before it listens.
    let mut events = m.subscribe();
    let details = h
        .ask(Cmd::Details)
        .await
        .map_err(|e| format!("“{title}” did not answer: {e}."))?;
    let own =
        Own::of(&details).ok_or_else(|| format!("“{title}” is not attached to its Thread network yet."))?;
    drop(details);
    let asked = h
        .ask(Cmd::Topology)
        .await
        .map_err(|e| format!("“{title}” did not ask its routers: {e}."))?;
    if asked == 0 {
        return Err(format!("“{title}” is not attached to its Thread network yet."));
    }
    let mut answers: Vec<Answer> = Vec::new();
    let all_in =
        |answers: &[Answer]| !own.child && own.others.iter().all(|r| answers.iter().any(|a| a.rloc16 == *r));
    let end = tokio::time::Instant::now() + ANSWER_WAIT;
    while !all_in(&answers) {
        match tokio::time::timeout_at(end, events.recv()).await {
            Err(_) | Ok(Err(RecvError::Closed)) => break,
            // Answers it missed count as not given.
            Ok(Err(RecvError::Lagged(_))) => {}
            Ok(Ok(ev)) => {
                if ev.kind != "diagnostics" || ev.network.as_deref() != Some(id) {
                    continue;
                }
                let Some(a) = Answer::of(&ev.data) else {
                    continue;
                };
                answers.retain(|x| x.rloc16 != a.rloc16);
                if answers.len() < MAX_ANSWERS {
                    answers.push(a);
                }
            }
        }
    }
    drop(events);
    let read_at = homesm_base::time::now_ms();
    let answered = own
        .others
        .iter()
        .filter(|r| answers.iter().any(|a| a.rloc16 == **r))
        .count();
    let (links, more) = links(&own, &answers);
    let total = own.others.len();
    if links.is_empty() && total > 0 {
        return Err(format!(
            "None of the {total} other routers of “{title}” answered in {} seconds.",
            ANSWER_WAIT.as_secs()
        ));
    }
    let n = plural(links.len(), "link", "links");
    let evidence = if own.child {
        format!("“{title}” is attached as a child; the map has {n}.")
    } else if total == 0 {
        format!("“{title}” has no other router; the map has {n}, from the border router's own tables.")
    } else {
        let others = plural(total, "other router", "other routers");
        format!("{answered} of {others} of “{title}” answered; the map has {n}.")
    };
    let truncated = more || answered < total;
    Ok((NetworkMap::new(read_at, links).truncated(truncated), evidence))
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use thsm_stack::mle::router::RouterInfo;

    fn router(router_id: u8, ext: Option<&str>, link: Option<u8>) -> RouterInfo {
        RouterInfo {
            router_id,
            rloc16: u16::from(router_id) << 10,
            ext_address: ext.map(str::to_owned),
            is_self: false,
            link: link.is_some(),
            next_hop: None,
            path_cost: None,
            lq_in: link,
            lq_out: link,
            rssi: None,
            age_s: None,
            version: None,
        }
    }

    fn device(e: &str) -> MapEnd {
        MapEnd::Device(e.into())
    }

    fn radio() -> MapEnd {
        MapEnd::Radio(RADIO.into())
    }

    /// The border router (router 0, 0x0000) hears router 5 well; router 5 hears it and router
    /// 9 (0x2400), which never answered; router 5 has a sleepy child (0x1401) that answers no
    /// query; a REED child of router 9 (0x2402) answered.
    #[test]
    fn diagnostic_answers_become_links() {
        let mut d = Details::default();
        d.snapshot.rloc16 = Some(0x0000);
        d.routers = vec![
            router(0, Some("aaaaaaaaaaaaaaaa"), None),
            router(5, Some("bbbbbbbbbbbbbbbb"), Some(3)),
            router(9, None, None),
        ];
        let own = Own::of(&d).unwrap();
        assert_eq!(own.others, BTreeSet::from([0x1400, 0x2400]));
        let answers: Vec<Answer> = [
            // Its own answer: its links come from its tables, not from this.
            json!({"from": "fd00::ff:fe00:0", "rloc16": 0x0000, "extAddress": "aaaaaaaaaaaaaaaa",
                   "route": {"id_sequence": 1, "routes": [{"router_id": 5, "rloc16": 0x1400, "lq_in": 3, "lq_out": 3, "cost": 1}]}}),
            json!({"from": "fd00::ff:fe00:1400", "rloc16": 0x1400, "extAddress": "BBBBBBBBBBBBBBBB",
                   "route": {"id_sequence": 1, "routes": [
                       {"router_id": 0, "rloc16": 0, "lq_in": 2, "lq_out": 3, "cost": 1},
                       {"router_id": 5, "rloc16": 0x1400, "lq_in": 0, "lq_out": 0, "cost": 0},
                       {"router_id": 9, "rloc16": 0x2400, "lq_in": 1, "lq_out": 1, "cost": 1}]},
                   "childTable": [{"timeout": 240, "link_quality": 2, "child_id": 1, "mode": 4}]}),
            json!({"from": "fd00::ff:fe00:2402", "rloc16": 0x2402, "extAddress": "cccccccccccccccc"}),
            json!({"from": "fd00::1"}),
        ]
        .iter()
        .filter_map(Answer::of)
        .collect();
        assert_eq!(answers.len(), 3, "an answer without its RLOC16 is left out");
        let (links, more) = links(&own, &answers);
        assert!(!more);
        let got: Vec<_> = links
            .iter()
            .map(|l| (l.from.clone(), l.to.clone(), l.lqi, l.relation.as_deref()))
            .collect();
        assert_eq!(
            got,
            vec![
                (radio(), device("bbbbbbbbbbbbbbbb"), Some(255), Some("sibling")),
                (device("bbbbbbbbbbbbbbbb"), radio(), Some(128), Some("sibling")),
                (
                    device("bbbbbbbbbbbbbbbb"),
                    device("0x2400"),
                    Some(64),
                    Some("sibling")
                ),
                (
                    device("bbbbbbbbbbbbbbbb"),
                    device("0x1401"),
                    Some(128),
                    Some("child")
                ),
                (device("cccccccccccccccc"), device("0x2400"), None, Some("parent")),
            ]
        );
    }

    #[test]
    fn its_own_children_and_parent() {
        let mut d = Details::default();
        d.snapshot.rloc16 = Some(0x0800);
        d.routers = vec![router(2, Some("aaaaaaaaaaaaaaaa"), None)];
        d.children = vec![thsm_stack::diag::ChildInfo {
            ext_address: "dddddddddddddddd".into(),
            rloc16: 0x0801,
            mode: "rn".into(),
            sleepy: true,
            timeout_s: 240,
            age_s: 3,
            rssi: Some(-60),
            link_margin: 40,
            lq: 3,
            version: 5,
            addresses: vec![],
            queued: 0,
            polls: 0,
            supervision_interval_s: 0,
        }];
        let own = Own::of(&d).unwrap();
        assert!(
            own.others.is_empty(),
            "a network of one router waits for no answer"
        );
        let (mine, _) = links(&own, &[]);
        assert_eq!(mine.len(), 1);
        assert_eq!(
            (mine[0].from.clone(), mine[0].to.clone()),
            (radio(), device("dddddddddddddddd"))
        );
        assert_eq!(mine[0].relation.as_deref(), Some("child"));

        // Attached as a child: the link to its parent, and it waits for every answer.
        let mut d = Details::default();
        d.snapshot.rloc16 = Some(0x1403);
        d.parent = Some(json!({"ext_address": "bbbbbbbbbbbbbbbb", "rloc16": 0x1400, "rssi": -70, "lq": 2}));
        let own = Own::of(&d).unwrap();
        assert!(own.child);
        let (up, _) = links(&own, &[]);
        assert_eq!(up.len(), 1);
        assert_eq!(
            (up[0].to.clone(), up[0].lqi, up[0].relation.as_deref()),
            (device("bbbbbbbbbbbbbbbb"), Some(128), Some("parent"))
        );

        // Not attached: no map.
        assert_eq!(Own::of(&Details::default()), None);
    }

    #[test]
    fn at_most_the_links_homesm_takes() {
        let own = Own {
            rloc16: 0,
            ..Default::default()
        };
        let routes: Vec<Value> = (1..=40)
            .map(|id| json!({"router_id": id, "lq_in": 3, "lq_out": 3}))
            .collect();
        let children: Vec<Value> = (1..=60)
            .map(|id| json!({"child_id": id, "link_quality": 3}))
            .collect();
        let answers: Vec<Answer> = (1..=40u16)
            .filter_map(|r| {
                Answer::of(&json!({"rloc16": r << 10, "route": {"routes": routes}, "childTable": children}))
            })
            .collect();
        let (links, more) = links(&own, &answers);
        assert_eq!(links.len(), MAX_MAP_LINKS);
        assert!(more);
    }
}
