//! Topic names. thsm's own topics are under `<base>/bridge`, each network's under
//! `<base>/<network id>/bridge`, as zeesm puts each network under its own base topic. A network
//! id never makes a topic of thsm's own: `<base>/bridge/bridge/…` is the network `bridge`.

use crate::config::valid_id;

/// Whom a request is for.
#[derive(Debug, PartialEq, Eq)]
pub enum Target<'a> {
    Bridge,
    Network(&'a str),
}

pub struct Topics {
    /// `[mqtt].base_topic`.
    pub base: String,
    /// `[mqtt].discovery_prefix`.
    pub prefix: String,
}

impl Topics {
    /// `<base>/bridge/<leaf>`: `state`, `info`, `event`, `response/<op>`.
    pub fn bridge(&self, leaf: &str) -> String {
        format!("{}/bridge/{leaf}", self.base)
    }

    /// `<base>/<id>`: the network's own base topic.
    pub fn network_base(&self, id: &str) -> String {
        format!("{}/{id}", self.base)
    }

    /// `<base>/<id>/bridge/<leaf>`: `info`, `event`, `response/<op>`.
    pub fn network(&self, id: &str, leaf: &str) -> String {
        format!("{}/{id}/bridge/{leaf}", self.base)
    }

    pub fn response(&self, target: &Target<'_>, op: &str) -> String {
        match target {
            Target::Bridge => self.bridge(&format!("response/{op}")),
            Target::Network(id) => self.network(id, &format!("response/{op}")),
        }
    }

    /// Home Assistant's birth and last-will topic.
    pub fn status(&self) -> String {
        format!("{}/status", self.prefix)
    }

    /// What the connector subscribes to: thsm's and every network's requests (one filter for
    /// all networks, so adding a network subscribes to nothing), and Home Assistant's status.
    pub fn subscriptions(&self, discovery: bool) -> Vec<String> {
        let mut v = vec![
            format!("{}/bridge/request/#", self.base),
            format!("{}/+/bridge/request/#", self.base),
        ];
        if discovery {
            v.push(self.status());
        }
        v
    }

    /// The request a topic carries: `<base>/bridge/request/<op>` or
    /// `<base>/<id>/bridge/request/<op>`, with a known-shaped operation name.
    pub fn request<'a>(&self, topic: &'a str) -> Option<(Target<'a>, &'a str)> {
        let rest = topic.strip_prefix(self.base.as_str())?.strip_prefix('/')?;
        let (target, op) = if let Some(op) = rest.strip_prefix("bridge/request/") {
            (Target::Bridge, op)
        } else {
            let (id, tail) = rest.split_once('/')?;
            let op = tail.strip_prefix("bridge/request/")?;
            if !valid_id(id) {
                return None;
            }
            (Target::Network(id), op)
        };
        let shaped = !op.is_empty()
            && op.len() <= 64
            && !op.starts_with('/')
            && !op.ends_with('/')
            && !op.contains("//")
            && op
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'/');
        shaped.then_some((target, op))
    }
}

/// A Home Assistant discovery topic: `<prefix>/<component>/thsm_<id>_<role>/config`.
pub fn discovery(prefix: &str, component: &str, id: &str, role: &str) -> String {
    format!("{prefix}/{component}/thsm_{id}_{role}/config")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t() -> Topics {
        Topics {
            base: "thsm".into(),
            prefix: "homeassistant".into(),
        }
    }

    #[test]
    fn names() {
        let t = t();
        assert_eq!(t.bridge("state"), "thsm/bridge/state");
        assert_eq!(t.network("home", "info"), "thsm/home/bridge/info");
        assert_eq!(t.network_base("home"), "thsm/home");
        assert_eq!(
            t.response(&Target::Network("home"), "joiner/add"),
            "thsm/home/bridge/response/joiner/add"
        );
        assert_eq!(
            t.response(&Target::Bridge, "networks"),
            "thsm/bridge/response/networks"
        );
        assert_eq!(t.status(), "homeassistant/status");
        assert_eq!(
            t.subscriptions(true),
            [
                "thsm/bridge/request/#",
                "thsm/+/bridge/request/#",
                "homeassistant/status"
            ]
        );
        assert_eq!(t.subscriptions(false).len(), 2);
        assert_eq!(
            discovery("homeassistant", "sensor", "home", "role"),
            "homeassistant/sensor/thsm_home_role/config"
        );
    }

    #[test]
    fn requests() {
        let t = t();
        assert_eq!(
            t.request("thsm/bridge/request/networks"),
            Some((Target::Bridge, "networks"))
        );
        assert_eq!(
            t.request("thsm/home/bridge/request/joiner/add"),
            Some((Target::Network("home"), "joiner/add"))
        );
        // A network called `bridge` has its own topics.
        assert_eq!(
            t.request("thsm/bridge/bridge/request/start"),
            Some((Target::Network("bridge"), "start"))
        );
        assert_eq!(t.request("thsm/home/bridge/response/start"), None);
        assert_eq!(t.request("thsm/Home/bridge/request/start"), None);
        assert_eq!(t.request("thsm/home/bridge/request/"), None);
        assert_eq!(t.request("thsm/home/bridge/request/Start"), None);
        assert_eq!(t.request("thsm/home/bridge/request/a//b"), None);
        assert_eq!(t.request("thsmx/home/bridge/request/start"), None);
        assert_eq!(t.request("other/home/bridge/request/start"), None);
        let nested = Topics {
            base: "site/thsm".into(),
            prefix: "ha".into(),
        };
        assert_eq!(
            nested.request("site/thsm/office/bridge/request/stop"),
            Some((Target::Network("office"), "stop"))
        );
    }
}
