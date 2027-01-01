//! MeshCoP: TLV types, the operational dataset (active and pending), the security policy, the
//! channel mask and the steering data of joiners.

use crate::mle::Timestamp;
use crate::tlv::{self, Iter, Writer};

pub mod tlv_type {
    pub const CHANNEL: u8 = 0;
    pub const PAN_ID: u8 = 1;
    pub const EXT_PAN_ID: u8 = 2;
    pub const NETWORK_NAME: u8 = 3;
    pub const PSKC: u8 = 4;
    pub const NETWORK_KEY: u8 = 5;
    pub const NETWORK_KEY_SEQUENCE: u8 = 6;
    pub const MESH_LOCAL_PREFIX: u8 = 7;
    pub const STEERING_DATA: u8 = 8;
    pub const BORDER_AGENT_LOCATOR: u8 = 9;
    pub const COMMISSIONER_ID: u8 = 10;
    pub const COMMISSIONER_SESSION_ID: u8 = 11;
    pub const SECURITY_POLICY: u8 = 12;
    pub const GET: u8 = 13;
    pub const ACTIVE_TIMESTAMP: u8 = 14;
    pub const COMMISSIONER_UDP_PORT: u8 = 15;
    pub const STATE: u8 = 16;
    pub const JOINER_DTLS_ENCAPSULATION: u8 = 17;
    pub const JOINER_UDP_PORT: u8 = 18;
    pub const JOINER_IID: u8 = 19;
    pub const JOINER_ROUTER_LOCATOR: u8 = 20;
    pub const JOINER_ROUTER_KEK: u8 = 21;
    pub const DURATION: u8 = 23;
    pub const PROVISIONING_URL: u8 = 32;
    pub const VENDOR_NAME: u8 = 33;
    pub const VENDOR_MODEL: u8 = 34;
    pub const VENDOR_SW_VERSION: u8 = 35;
    pub const VENDOR_DATA: u8 = 36;
    pub const VENDOR_STACK_VERSION: u8 = 37;
    pub const UDP_ENCAPSULATION: u8 = 48;
    pub const IPV6_ADDRESS: u8 = 49;
    pub const PENDING_TIMESTAMP: u8 = 51;
    pub const DELAY_TIMER: u8 = 52;
    pub const CHANNEL_MASK: u8 = 53;
    pub const COUNT: u8 = 54;
    pub const PERIOD: u8 = 55;
    pub const SCAN_DURATION: u8 = 56;
    pub const ENERGY_LIST: u8 = 57;
    pub const THREAD_DOMAIN_NAME: u8 = 59;
    pub const WAKEUP_CHANNEL: u8 = 74;
    pub const DISCOVERY_REQUEST: u8 = 128;
    pub const DISCOVERY_RESPONSE: u8 = 129;
    pub const JOINER_ADVERTISEMENT: u8 = 241;
}

/// State TLV values.
pub mod state {
    pub const REJECT: u8 = 0xff;
    pub const PENDING: u8 = 0;
    pub const ACCEPT: u8 = 1;
}

/// Ports.
pub const DEFAULT_JOINER_UDP_PORT: u16 = 1000;

pub const DEFAULT_KEY_ROTATION_HOURS: u16 = 672;

/// The security policy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SecurityPolicy {
    pub rotation_hours: u16,
    pub obtain_network_key: bool,
    pub native_commissioning: bool,
    pub routers: bool,
    pub external_commissioning: bool,
    pub commercial_commissioning: bool,
    pub autonomous_enrollment: bool,
    pub network_key_provisioning: bool,
    pub toble_link: bool,
    pub non_ccm_routers: bool,
    pub version_threshold_for_routing: u8,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        SecurityPolicy {
            rotation_hours: DEFAULT_KEY_ROTATION_HOURS,
            obtain_network_key: true,
            native_commissioning: true,
            routers: true,
            external_commissioning: true,
            commercial_commissioning: false,
            autonomous_enrollment: false,
            network_key_provisioning: false,
            toble_link: true,
            non_ccm_routers: false,
            version_threshold_for_routing: 0,
        }
    }
}

impl SecurityPolicy {
    pub fn parse(v: &[u8]) -> Option<Self> {
        if v.len() < 3 {
            return None;
        }
        let mut p = SecurityPolicy {
            rotation_hours: tlv::be_u16(v)?,
            ..Default::default()
        };
        let f0 = v[2];
        p.obtain_network_key = f0 & 0x80 != 0;
        p.native_commissioning = f0 & 0x40 != 0;
        p.routers = f0 & 0x20 != 0;
        p.external_commissioning = f0 & 0x10 != 0;
        p.commercial_commissioning = f0 & 0x04 == 0;
        p.autonomous_enrollment = f0 & 0x02 == 0;
        p.network_key_provisioning = f0 & 0x01 == 0;
        if let Some(&f1) = v.get(3) {
            p.toble_link = f1 & 0x80 != 0;
            p.non_ccm_routers = f1 & 0x40 == 0;
            p.version_threshold_for_routing = f1 & 0x07;
        }
        Some(p)
    }

    pub fn bytes(&self) -> [u8; 4] {
        let mut f0 = 0u8;
        if self.obtain_network_key {
            f0 |= 0x80;
        }
        if self.native_commissioning {
            f0 |= 0x40;
        }
        if self.routers {
            f0 |= 0x20;
        }
        if self.external_commissioning {
            f0 |= 0x10;
        }
        if !self.commercial_commissioning {
            f0 |= 0x04;
        }
        if !self.autonomous_enrollment {
            f0 |= 0x02;
        }
        if !self.network_key_provisioning {
            f0 |= 0x01;
        }
        let mut f1 = 0x38u8 | (self.version_threshold_for_routing & 0x07);
        if self.toble_link {
            f1 |= 0x80;
        }
        if !self.non_ccm_routers {
            f1 |= 0x40;
        }
        let r = self.rotation_hours.to_be_bytes();
        [r[0], r[1], f0, f1]
    }
}

/// A channel mask entry: page 0 channels as a 32-bit mask (bit `n` = channel `n`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChannelMask {
    pub page: u8,
    pub mask: u32,
}

/// All 2.4 GHz channels (11 to 26).
pub const CHANNELS_2_4_GHZ: u32 = 0x07ff_f800;

pub fn parse_channel_mask(v: &[u8]) -> Vec<ChannelMask> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 <= v.len() {
        let page = v[i];
        let len = usize::from(v[i + 1]);
        let Some(m) = v.get(i + 2..i + 2 + len) else { break };
        if len == 4 {
            // Bits are written with channel 0 as the most significant bit of the first byte.
            let w = u32::from_be_bytes([m[0], m[1], m[2], m[3]]);
            out.push(ChannelMask {
                page,
                mask: w.reverse_bits(),
            });
        }
        i += 2 + len;
        if out.len() >= 4 {
            break;
        }
    }
    out
}

pub fn channel_mask_bytes(masks: &[ChannelMask]) -> Vec<u8> {
    let mut v = Vec::new();
    for m in masks {
        v.push(m.page);
        v.push(4);
        v.extend_from_slice(&m.mask.reverse_bits().to_be_bytes());
    }
    v
}

/// An operational dataset (active or pending). Unknown TLVs are kept as they came.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Dataset {
    pub active_timestamp: Option<Timestamp>,
    pub pending_timestamp: Option<Timestamp>,
    pub network_key: Option<[u8; 16]>,
    pub network_name: Option<String>,
    pub ext_pan_id: Option<[u8; 8]>,
    pub mesh_local_prefix: Option<[u8; 8]>,
    /// Milliseconds until a pending dataset takes effect.
    pub delay_timer: Option<u32>,
    pub pan_id: Option<u16>,
    /// Channel page and channel.
    pub channel: Option<(u8, u16)>,
    pub wakeup_channel: Option<(u8, u16)>,
    pub pskc: Option<[u8; 16]>,
    pub security_policy: Option<SecurityPolicy>,
    pub channel_mask: Option<Vec<ChannelMask>>,
    pub other: Vec<(u8, Vec<u8>)>,
}

/// The largest dataset accepted (OpenThread's `kMaxLength`).
pub const MAX_DATASET_LEN: usize = 254;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DatasetError {
    Malformed,
    TooLong,
    /// A TLV has the wrong length (a 15-byte network key).
    BadValue(u8),
}

impl std::fmt::Display for DatasetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DatasetError::Malformed => f.write_str("the dataset's TLVs are malformed"),
            DatasetError::TooLong => f.write_str("the dataset is longer than 254 bytes"),
            DatasetError::BadValue(t) => write!(f, "TLV {t} of the dataset has a wrong value"),
        }
    }
}

impl std::error::Error for DatasetError {}

fn arr<const N: usize>(v: &[u8], t: u8) -> Result<[u8; N], DatasetError> {
    v.try_into().map_err(|_| DatasetError::BadValue(t))
}

impl Dataset {
    pub fn parse(data: &[u8]) -> Result<Self, DatasetError> {
        if data.len() > MAX_DATASET_LEN {
            return Err(DatasetError::TooLong);
        }
        if !tlv::well_formed(data, true) {
            return Err(DatasetError::Malformed);
        }
        let mut d = Dataset::default();
        for t in Iter::meshcop(data) {
            use tlv_type::*;
            let v = t.value;
            match t.kind {
                ACTIVE_TIMESTAMP => {
                    d.active_timestamp = Some(Timestamp::parse(v).ok_or(DatasetError::BadValue(t.kind))?)
                }
                PENDING_TIMESTAMP => {
                    d.pending_timestamp = Some(Timestamp::parse(v).ok_or(DatasetError::BadValue(t.kind))?)
                }
                NETWORK_KEY => d.network_key = Some(arr(v, t.kind)?),
                NETWORK_NAME => {
                    if v.is_empty() || v.len() > 16 {
                        return Err(DatasetError::BadValue(t.kind));
                    }
                    d.network_name = Some(String::from_utf8_lossy(v).into_owned());
                }
                EXT_PAN_ID => d.ext_pan_id = Some(arr(v, t.kind)?),
                MESH_LOCAL_PREFIX => d.mesh_local_prefix = Some(arr(v, t.kind)?),
                DELAY_TIMER => d.delay_timer = Some(tlv::be_u32(v).ok_or(DatasetError::BadValue(t.kind))?),
                PAN_ID => d.pan_id = Some(tlv::be_u16(v).ok_or(DatasetError::BadValue(t.kind))?),
                CHANNEL => {
                    if v.len() < 3 {
                        return Err(DatasetError::BadValue(t.kind));
                    }
                    d.channel = Some((v[0], u16::from_be_bytes([v[1], v[2]])));
                }
                WAKEUP_CHANNEL => {
                    if v.len() < 3 {
                        return Err(DatasetError::BadValue(t.kind));
                    }
                    d.wakeup_channel = Some((v[0], u16::from_be_bytes([v[1], v[2]])));
                }
                PSKC => d.pskc = Some(arr(v, t.kind)?),
                SECURITY_POLICY => {
                    d.security_policy = Some(SecurityPolicy::parse(v).ok_or(DatasetError::BadValue(t.kind))?)
                }
                CHANNEL_MASK => d.channel_mask = Some(parse_channel_mask(v)),
                _ => {
                    if d.other.len() < 16 {
                        d.other.push((t.kind, v.to_vec()));
                    }
                }
            }
        }
        Ok(d)
    }

    /// The TLVs, in the order OpenThread writes them (`Dataset::WriteTlvsFrom`), so a dataset
    /// made here is byte for byte what an OpenThread border router would produce; TLVs it does
    /// not know follow.
    pub fn bytes(&self) -> Vec<u8> {
        use tlv_type::*;
        let mut w = Writer::new();
        if let Some(t) = &self.active_timestamp {
            w.tlv(ACTIVE_TIMESTAMP, &t.bytes());
        }
        if let Some(t) = &self.pending_timestamp {
            w.tlv(PENDING_TIMESTAMP, &t.bytes());
        }
        if let Some(d) = self.delay_timer {
            w.u32(DELAY_TIMER, d);
        }
        if let Some((page, ch)) = self.channel {
            let c = ch.to_be_bytes();
            w.tlv(CHANNEL, &[page, c[0], c[1]]);
        }
        if let Some((page, ch)) = self.wakeup_channel {
            let c = ch.to_be_bytes();
            w.tlv(WAKEUP_CHANNEL, &[page, c[0], c[1]]);
        }
        if let Some(m) = &self.channel_mask {
            w.tlv(CHANNEL_MASK, &channel_mask_bytes(m));
        }
        if let Some(x) = &self.ext_pan_id {
            w.tlv(EXT_PAN_ID, x);
        }
        if let Some(p) = &self.mesh_local_prefix {
            w.tlv(MESH_LOCAL_PREFIX, p);
        }
        if let Some(k) = &self.network_key {
            w.tlv(NETWORK_KEY, k);
        }
        if let Some(n) = &self.network_name {
            let b = n.as_bytes();
            w.tlv(NETWORK_NAME, &b[..b.len().min(16)]);
        }
        if let Some(p) = self.pan_id {
            w.u16(PAN_ID, p);
        }
        if let Some(p) = &self.pskc {
            w.tlv(PSKC, p);
        }
        if let Some(s) = &self.security_policy {
            w.tlv(SECURITY_POLICY, &s.bytes());
        }
        for (t, v) in &self.other {
            w.tlv(*t, v);
        }
        w.finish()
    }

    /// Whether it holds everything a network needs to run (OpenThread's "complete" active
    /// dataset).
    pub fn is_complete_active(&self) -> bool {
        self.active_timestamp.is_some()
            && self.network_key.is_some()
            && self.network_name.is_some()
            && self.ext_pan_id.is_some()
            && self.mesh_local_prefix.is_some()
            && self.pan_id.is_some()
            && self.channel.is_some()
            && self.pskc.is_some()
            && self.security_policy.is_some()
            && self.channel_mask.is_some()
    }

    /// The channel number (page 0).
    pub fn channel_number(&self) -> Option<u8> {
        self.channel.and_then(|(_, c)| u8::try_from(c).ok())
    }

    /// Copies the fields `other` has over this dataset's (a MGMT set, a pending dataset's
    /// content over the active one).
    pub fn merge_from(&mut self, o: &Dataset) {
        macro_rules! take {
            ($f:ident) => {
                if o.$f.is_some() {
                    self.$f = o.$f.clone();
                }
            };
        }
        take!(active_timestamp);
        take!(pending_timestamp);
        take!(network_key);
        take!(network_name);
        take!(ext_pan_id);
        take!(mesh_local_prefix);
        take!(delay_timer);
        take!(pan_id);
        take!(channel);
        take!(wakeup_channel);
        take!(pskc);
        take!(security_policy);
        take!(channel_mask);
        for (t, v) in &o.other {
            self.other.retain(|(k, _)| k != t);
            self.other.push((*t, v.clone()));
        }
    }
}

/// CRC-16 MSB-first with a zero start, as OpenThread's steering data uses it.
fn crc16(poly: u16, data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ poly
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Steering data: a Bloom filter of the joiners a commissioner admits, 1 to 16 bytes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SteeringData(pub Vec<u8>);

impl SteeringData {
    /// Admits any joiner: one byte of ones.
    pub fn permit_all() -> Self {
        SteeringData(vec![0xff])
    }

    pub fn empty(len: usize) -> Self {
        SteeringData(vec![0; len.clamp(1, 16)])
    }

    fn bits(&self, joiner_id: &[u8; 8]) -> [usize; 2] {
        let n = self.0.len() * 8;
        let a = usize::from(crc16(0x1021, joiner_id)) % n;
        let b = usize::from(crc16(0x8005, joiner_id)) % n;
        [a, b]
    }

    fn set_bit(&mut self, bit: usize) {
        let len = self.0.len();
        self.0[len - 1 - bit / 8] |= 1 << (bit % 8);
    }

    fn bit(&self, bit: usize) -> bool {
        let len = self.0.len();
        self.0[len - 1 - bit / 8] & (1 << (bit % 8)) != 0
    }

    pub fn add(&mut self, joiner_id: &[u8; 8]) {
        for b in self.bits(joiner_id) {
            self.set_bit(b);
        }
    }

    pub fn contains(&self, joiner_id: &[u8; 8]) -> bool {
        if self.0.is_empty() {
            return false;
        }
        self.bits(joiner_id).iter().all(|&b| self.bit(b))
    }

    pub fn is_permit_all(&self) -> bool {
        !self.0.is_empty() && self.0.iter().all(|&b| b == 0xff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    #[test]
    fn openthread_style_dataset_round_trip() {
        // A dataset as `ot-ctl dataset active -x` prints one (OpenThread's documentation).
        let x = "0e080000000000010000000300001435060004001fffe00208dead00beef00cafe0708fddead00beef0000051000112233445566778899aabbccddeeff030f4f70656e5468726561642d31323334010212340410fc8b2a0f07e5d9e1cdc3c6b1d9a5c0ce0c0402a0f7f8";
        let b = hex::decode(x).unwrap();
        let d = Dataset::parse(&b).unwrap();
        assert_eq!(d.network_name.as_deref(), Some("OpenThread-1234"));
        assert_eq!(d.pan_id, Some(0x1234));
        assert_eq!(d.channel, Some((0, 20)));
        assert_eq!(d.security_policy, Some(SecurityPolicy::default()));
        assert_eq!(
            d.channel_mask,
            Some(vec![ChannelMask {
                page: 0,
                mask: CHANNELS_2_4_GHZ
            }])
        );
        assert!(d.is_complete_active());
        assert_eq!(hex::encode(&d.bytes()), x);
    }

    #[test]
    fn steering_data_bloom() {
        let id = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        let mut s = SteeringData::empty(16);
        assert!(!s.contains(&id));
        s.add(&id);
        assert!(s.contains(&id));
        assert!(SteeringData::permit_all().contains(&id));
    }

    #[test]
    fn bad_datasets() {
        assert!(Dataset::parse(&[5, 3, 1, 2, 3]).is_err());
        assert!(Dataset::parse(&[5, 16, 1]).is_err());
    }
}
