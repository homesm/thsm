//! Which networks have retained topics on the broker, kept in `<data>/mqtt-topics.json`, so
//! that the topics of a network removed (or of discovery switched off, or of an earlier base
//! topic or discovery prefix) are cleared even when that happened while the broker was away.
//! An entry is added before a network's retained topics are first published and dropped once
//! the broker has echoed the last of their removals.

use super::payload::discovery_topics;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Entries kept: the networks of thsm and those waiting to be cleared.
pub const MAX_ENTRIES: usize = 32;
/// The file is read up to this size.
const MAX_FILE: u64 = 64 * 1024;

/// A network's retained topics: `<base>/bridge/info`, and its discovery records under
/// `discovery_prefix` (empty: none).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub network: String,
    pub base: String,
    #[serde(default)]
    pub discovery_prefix: String,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct File {
    topics: Vec<Entry>,
}

pub struct Ledger {
    path: PathBuf,
    entries: Vec<Entry>,
}

impl Ledger {
    pub fn load(path: PathBuf) -> Ledger {
        let read = || -> Result<Vec<Entry>, String> {
            match std::fs::metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => return Err(e.to_string()),
                Ok(m) if m.len() > MAX_FILE => return Err("too long".into()),
                Ok(_) => {}
            }
            let b = std::fs::read(&path).map_err(|e| e.to_string())?;
            let f: File = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
            Ok(f.topics)
        };
        let mut entries = read().unwrap_or_else(|e| {
            tracing::warn!("MQTT: {}: {e}; starting a new list", path.display());
            Vec::new()
        });
        entries.truncate(MAX_ENTRIES);
        Ledger { path, entries }
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Records an entry and writes the file when it is new; the oldest entry gives way when
    /// the list is full.
    pub fn add(&mut self, e: Entry) {
        if self.entries.contains(&e) {
            return;
        }
        if self.entries.len() >= MAX_ENTRIES {
            let old = self.entries.remove(0);
            tracing::warn!(
                "MQTT: too many networks with retained topics; {} under {} is forgotten",
                old.network,
                old.base
            );
        }
        self.entries.push(e);
        self.save();
    }

    pub fn remove(&mut self, e: &Entry) {
        let before = self.entries.len();
        self.entries.retain(|x| x != e);
        if self.entries.len() != before {
            self.save();
        }
    }

    fn save(&self) {
        let f = File {
            topics: self.entries.clone(),
        };
        let res = serde_json::to_vec_pretty(&f)
            .map_err(|e| e.to_string())
            .and_then(|b| crate::storage::write_atomic(&self.path, &b).map_err(|e| e.to_string()));
        if let Err(e) = res {
            tracing::warn!("MQTT: {}: {e}", self.path.display());
        }
    }
}

/// The retained topics of `e` that none of `desired` publishes, in the order they are
/// cleared: discovery records first, the network's state last (the removal is confirmed by
/// the broker's echo of the last one). Empty when `e` is still published or has nothing left.
pub fn plan(e: &Entry, desired: &[Entry]) -> Vec<String> {
    let mut topics = Vec::new();
    if !e.discovery_prefix.is_empty()
        && !desired
            .iter()
            .any(|d| d.network == e.network && d.discovery_prefix == e.discovery_prefix)
    {
        topics.extend(discovery_topics(&e.discovery_prefix, &e.network));
    }
    if !desired.iter().any(|d| d.base == e.base) {
        topics.push(format!("{}/bridge/info", e.base));
    }
    topics
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(network: &str, base: &str, prefix: &str) -> Entry {
        Entry {
            network: network.into(),
            base: base.into(),
            discovery_prefix: prefix.into(),
        }
    }

    #[test]
    fn plans() {
        let home = entry("home", "thsm/home", "homeassistant");
        let n = discovery_topics("homeassistant", "home").len();
        // Still published: nothing to clear.
        assert!(plan(&home, std::slice::from_ref(&home)).is_empty());
        // Removed: its discovery records, then its state.
        let p = plan(&home, &[]);
        assert_eq!(p.len(), n + 1);
        assert_eq!(p.last().map(String::as_str), Some("thsm/home/bridge/info"));
        // Discovery switched off: the records only.
        let p = plan(&home, &[entry("home", "thsm/home", "")]);
        assert_eq!(p.len(), n);
        assert!(p.iter().all(|t| t.starts_with("homeassistant/")));
        // Another prefix: the old records.
        assert_eq!(plan(&home, &[entry("home", "thsm/home", "ha")]).len(), n);
        // Another base topic: the old state only, the records are replaced.
        assert_eq!(
            plan(&home, &[entry("home", "site/home", "homeassistant")]),
            ["thsm/home/bridge/info"]
        );
        // An entry without discovery that is superseded leaves nothing.
        assert!(plan(&entry("home", "thsm/home", ""), &[home]).is_empty());
    }

    #[test]
    fn file() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("mqtt-topics.json");
        let mut l = Ledger::load(path.clone());
        assert!(l.entries().is_empty());
        l.add(entry("a", "thsm/a", "homeassistant"));
        l.add(entry("a", "thsm/a", "homeassistant"));
        l.add(entry("b", "thsm/b", ""));
        let back = Ledger::load(path.clone());
        assert_eq!(back.entries(), l.entries());
        l.remove(&entry("a", "thsm/a", "homeassistant"));
        assert_eq!(Ledger::load(path.clone()).entries(), [entry("b", "thsm/b", "")]);
        for i in 0..MAX_ENTRIES + 3 {
            l.add(entry(&format!("n{i}"), "thsm/n", ""));
        }
        assert_eq!(l.entries().len(), MAX_ENTRIES);
        std::fs::write(&path, b"not json").unwrap();
        assert!(Ledger::load(path).entries().is_empty());
    }
}
