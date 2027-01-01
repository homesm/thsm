//! The Thread Management Framework: CoAP on UDP port 61631, its URIs and TLV types; and the
//! network diagnostic TLVs carried by `d/*`.

pub const PORT: u16 = 61631;

pub mod uri {
    pub const ADDRESS_ERROR: &str = "a/ae";
    pub const ADDRESS_NOTIFY: &str = "a/an";
    pub const ADDRESS_QUERY: &str = "a/aq";
    pub const ADDRESS_RELEASE: &str = "a/ar";
    pub const ADDRESS_SOLICIT: &str = "a/as";
    pub const SERVER_DATA: &str = "a/sd";
    pub const ANYCAST_LOCATE: &str = "a/yl";
    pub const BACKBONE_MLR: &str = "b/bmr";
    pub const ANNOUNCE_BEGIN: &str = "c/ab";
    pub const ACTIVE_GET: &str = "c/ag";
    pub const ACTIVE_REPLACE: &str = "c/ar";
    pub const ACTIVE_SET: &str = "c/as";
    pub const COMMISSIONER_KEEP_ALIVE: &str = "c/ca";
    pub const COMMISSIONER_GET: &str = "c/cg";
    pub const COMMISSIONER_PETITION: &str = "c/cp";
    pub const COMMISSIONER_SET: &str = "c/cs";
    pub const DATASET_CHANGED: &str = "c/dc";
    pub const ENERGY_REPORT: &str = "c/er";
    pub const ENERGY_SCAN: &str = "c/es";
    pub const JOINER_ENTRUST: &str = "c/je";
    pub const JOINER_FINALIZE: &str = "c/jf";
    pub const LEADER_KEEP_ALIVE: &str = "c/la";
    pub const LEADER_PETITION: &str = "c/lp";
    pub const PANID_CONFLICT: &str = "c/pc";
    pub const PENDING_GET: &str = "c/pg";
    pub const PANID_QUERY: &str = "c/pq";
    pub const PENDING_SET: &str = "c/ps";
    pub const RELAY_RX: &str = "c/rx";
    pub const RELAY_TX: &str = "c/tx";
    pub const PROXY_RX: &str = "c/ur";
    pub const PROXY_TX: &str = "c/ut";
    pub const DIAG_GET_ANSWER: &str = "d/da";
    pub const DIAG_GET_REQUEST: &str = "d/dg";
    pub const DIAG_GET_QUERY: &str = "d/dq";
    pub const DIAG_RESET: &str = "d/dr";
    pub const MLR: &str = "n/mr";
    pub const DUA_REGISTRATION: &str = "n/dr";
}

/// TLV types of TMF messages (Thread TLVs).
pub mod tlv_type {
    pub const TARGET_EID: u8 = 0;
    pub const EXT_MAC_ADDRESS: u8 = 1;
    pub const RLOC16: u8 = 2;
    pub const ML_EID: u8 = 3;
    pub const STATUS: u8 = 4;
    pub const LAST_TRANSACTION_TIME: u8 = 6;
    pub const ROUTER_MASK: u8 = 7;
    pub const ND_OPTION: u8 = 8;
    pub const ND_DATA: u8 = 9;
    pub const THREAD_NETWORK_DATA: u8 = 10;
    pub const TIMEOUT: u8 = 11;
    pub const NETWORK_NAME: u8 = 12;
    pub const IP6_ADDRESSES: u8 = 14;
    pub const COMMISSIONER_SESSION_ID: u8 = 15;
}

/// Status values of the Address Solicit response.
pub mod address_solicit_status {
    pub const SUCCESS: u8 = 0;
    pub const NO_ADDRESS_AVAILABLE: u8 = 1;
    pub const TOO_FEW_ROUTERS: u8 = 2;
    pub const HAVE_CHILD_ID_REQUEST: u8 = 3;
    pub const PARENT_PARTITION_CHANGE: u8 = 4;
    pub const BORDER_ROUTER_REQUEST: u8 = 5;
}

/// Reasons a device gives in an Address Solicit (Status TLV of the request).
pub mod address_solicit_reason {
    pub const HAVE_CHILD_ID_REQUEST: u8 = 3;
    pub const PARENT_PARTITION_CHANGE: u8 = 4;
    pub const BORDER_ROUTER_REQUEST: u8 = 5;
}

/// Network diagnostic TLV types.
pub mod diag {
    pub const EXT_ADDRESS: u8 = 0;
    pub const SHORT_ADDRESS: u8 = 1;
    pub const MODE: u8 = 2;
    pub const TIMEOUT: u8 = 3;
    pub const CONNECTIVITY: u8 = 4;
    pub const ROUTE: u8 = 5;
    pub const LEADER_DATA: u8 = 6;
    pub const NETWORK_DATA: u8 = 7;
    pub const IP6_ADDR_LIST: u8 = 8;
    pub const MAC_COUNTERS: u8 = 9;
    pub const BATTERY_LEVEL: u8 = 14;
    pub const SUPPLY_VOLTAGE: u8 = 15;
    pub const CHILD_TABLE: u8 = 16;
    pub const CHANNEL_PAGES: u8 = 17;
    pub const TYPE_LIST: u8 = 18;
    pub const MAX_CHILD_TIMEOUT: u8 = 19;
    pub const EUI64: u8 = 23;
    pub const VERSION: u8 = 24;
    pub const VENDOR_NAME: u8 = 25;
    pub const VENDOR_MODEL: u8 = 26;
    pub const VENDOR_SW_VERSION: u8 = 27;
    pub const THREAD_STACK_VERSION: u8 = 28;
    pub const CHILD: u8 = 29;
    pub const CHILD_IP6_ADDR_LIST: u8 = 30;
    pub const ROUTER_NEIGHBOR: u8 = 31;
    pub const ANSWER: u8 = 32;
    pub const QUERY_ID: u8 = 33;
    pub const MLE_COUNTERS: u8 = 34;
    pub const VENDOR_APP_URL: u8 = 35;
    pub const NON_PREFERRED_CHANNELS: u8 = 36;
    pub const ENHANCED_ROUTE: u8 = 37;
    pub const BR_STATE: u8 = 38;
    pub const BR_IF_ADDRS: u8 = 39;
    pub const BR_LOCAL_OMR_PREFIX: u8 = 40;
    pub const BR_DHCP6_PD_OMR_PREFIX: u8 = 41;
    pub const BR_LOCAL_OL_PREFIX: u8 = 42;
    pub const BR_FAVORED_OL_PREFIX: u8 = 43;

    pub fn name(t: u8) -> &'static str {
        match t {
            EXT_ADDRESS => "extAddress",
            SHORT_ADDRESS => "rloc16",
            MODE => "mode",
            TIMEOUT => "timeout",
            CONNECTIVITY => "connectivity",
            ROUTE => "route",
            LEADER_DATA => "leaderData",
            NETWORK_DATA => "networkData",
            IP6_ADDR_LIST => "ip6AddressList",
            MAC_COUNTERS => "macCounters",
            BATTERY_LEVEL => "batteryLevel",
            SUPPLY_VOLTAGE => "supplyVoltage",
            CHILD_TABLE => "childTable",
            CHANNEL_PAGES => "channelPages",
            MAX_CHILD_TIMEOUT => "maxChildTimeout",
            EUI64 => "eui64",
            VERSION => "version",
            VENDOR_NAME => "vendorName",
            VENDOR_MODEL => "vendorModel",
            VENDOR_SW_VERSION => "vendorSwVersion",
            THREAD_STACK_VERSION => "threadStackVersion",
            CHILD => "child",
            CHILD_IP6_ADDR_LIST => "childIp6AddressList",
            ROUTER_NEIGHBOR => "routerNeighbor",
            MLE_COUNTERS => "mleCounters",
            VENDOR_APP_URL => "vendorAppUrl",
            NON_PREFERRED_CHANNELS => "nonPreferredChannels",
            ENHANCED_ROUTE => "enhancedRoute",
            BR_STATE => "brState",
            BR_IF_ADDRS => "brIfAddresses",
            BR_LOCAL_OMR_PREFIX => "brLocalOmrPrefix",
            BR_DHCP6_PD_OMR_PREFIX => "brDhcp6PdOmrPrefix",
            BR_LOCAL_OL_PREFIX => "brLocalOnLinkPrefix",
            BR_FAVORED_OL_PREFIX => "brFavoredOnLinkPrefix",
            _ => "unknown",
        }
    }
}
