//! What a node keeps across restarts: the datasets, its identity on the network, the key
//! sequence and frame counters (stored ahead of use), its last role and children, and the
//! border router's prefixes. The program writes it atomically whenever the node says so.

use serde::{Deserialize, Serialize};

/// The format of the stored document; a reader refuses a later one it does not know.
pub const FORMAT: u32 = 1;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub format: u32,
    /// The active operational dataset as hexadecimal TLVs.
    pub active_dataset: Option<String>,
    /// The pending one, its delay timer saying the time left when it was stored.
    pub pending_dataset: Option<String>,
    /// This node's extended address on the network (hex), random per network.
    pub ext_address: Option<String>,
    /// The interface identifier of its mesh-local EID (hex).
    pub ml_iid: Option<String>,
    pub key_sequence: u32,
    /// Outgoing frame counters, stored ahead of use: they continue from here.
    pub mac_frame_counter: u32,
    pub mle_frame_counter: u32,
    pub role: Option<String>,
    pub rloc16: Option<u16>,
    pub previous_partition_id: Option<u32>,
    /// The port of the owner's SRP server.
    pub srp_port: Option<u16>,
    pub parent: Option<ParentInfo>,
    pub children: Vec<ChildInfo>,
    pub border_router: BorderRouterInfo,
    /// The node was started by a person (a network is formed or joined, the radio is on).
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ParentInfo {
    pub ext_address: String,
    pub version: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChildInfo {
    pub ext_address: String,
    pub rloc16: u16,
    pub timeout: u32,
    pub mode: u8,
    pub version: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BorderRouterInfo {
    /// The /48 ULA the OMR and NAT64 prefixes come from (`fdxx:xxxx:xxxx::/48`).
    pub ula_prefix: Option<String>,
    /// Old on-link prefixes still being deprecated, with when they expire (ms since 1970).
    pub old_on_link_prefixes: Vec<(String, u64)>,
}

impl Settings {
    pub fn new() -> Self {
        Settings {
            format: FORMAT,
            ..Default::default()
        }
    }
}
