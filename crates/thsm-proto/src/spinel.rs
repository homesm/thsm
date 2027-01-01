//! Spinel, the host↔co-processor protocol of OpenThread's RCP: frame header, packed integers,
//! the commands, statuses, capabilities and properties a host stack uses, and the data types.
//!
//! Integers are little-endian; a packed unsigned integer is base-128 with the high bit marking
//! continuation (at most 3 bytes, values below 2^21). A frame is `header ‖ command ‖ [property ‖
//! value]`; the header is `0b10 ‖ IID (2 bits) ‖ TID (4 bits)`.

/// Spinel protocol version this host speaks (OpenThread: 4.3).
pub const PROTOCOL_MAJOR: u32 = 4;
pub const PROTOCOL_MINOR: u32 = 3;
/// The RCP API version this host implements (OpenThread's `SPINEL_RCP_API_VERSION`).
pub const RCP_API_VERSION: u32 = 11;
/// The oldest RCP API version this host works with (`SPINEL_MIN_HOST_SUPPORTED_RCP_API_VERSION`).
pub const MIN_RCP_API_VERSION: u32 = 5;

pub mod cmd {
    pub const NOOP: u32 = 0;
    pub const RESET: u32 = 1;
    pub const PROP_VALUE_GET: u32 = 2;
    pub const PROP_VALUE_SET: u32 = 3;
    pub const PROP_VALUE_INSERT: u32 = 4;
    pub const PROP_VALUE_REMOVE: u32 = 5;
    pub const PROP_VALUE_IS: u32 = 6;
    pub const PROP_VALUE_INSERTED: u32 = 7;
    pub const PROP_VALUE_REMOVED: u32 = 8;
}

pub mod status {
    pub const OK: u32 = 0;
    pub const FAILURE: u32 = 1;
    pub const UNIMPLEMENTED: u32 = 2;
    pub const INVALID_ARGUMENT: u32 = 3;
    pub const INVALID_STATE: u32 = 4;
    pub const INVALID_COMMAND: u32 = 5;
    pub const INTERNAL_ERROR: u32 = 7;
    pub const SECURITY_ERROR: u32 = 8;
    pub const PARSE_ERROR: u32 = 9;
    pub const IN_PROGRESS: u32 = 10;
    pub const NOMEM: u32 = 11;
    pub const BUSY: u32 = 12;
    pub const PROP_NOT_FOUND: u32 = 13;
    pub const DROPPED: u32 = 14;
    pub const EMPTY: u32 = 15;
    pub const CMD_TOO_BIG: u32 = 16;
    pub const NO_ACK: u32 = 17;
    pub const CCA_FAILURE: u32 = 18;
    pub const ALREADY: u32 = 19;
    pub const ITEM_NOT_FOUND: u32 = 20;
    pub const RESPONSE_TIMEOUT: u32 = 24;
    pub const RESET_BEGIN: u32 = 112;
    pub const RESET_POWER_ON: u32 = 112;
    pub const RESET_EXTERNAL: u32 = 113;
    pub const RESET_SOFTWARE: u32 = 114;
    pub const RESET_FAULT: u32 = 115;
    pub const RESET_CRASH: u32 = 116;
    pub const RESET_ASSERT: u32 = 117;
    pub const RESET_OTHER: u32 = 118;
    pub const RESET_UNKNOWN: u32 = 119;
    pub const RESET_WATCHDOG: u32 = 120;
    pub const RESET_END: u32 = 128;

    /// A plain-words name of a status, for logs.
    pub fn name(s: u32) -> &'static str {
        match s {
            OK => "ok",
            FAILURE => "failure",
            UNIMPLEMENTED => "unimplemented",
            INVALID_ARGUMENT => "invalid argument",
            INVALID_STATE => "invalid state",
            INVALID_COMMAND => "invalid command",
            INTERNAL_ERROR => "internal error",
            SECURITY_ERROR => "security error",
            PARSE_ERROR => "parse error",
            IN_PROGRESS => "in progress",
            NOMEM => "out of memory",
            BUSY => "busy",
            PROP_NOT_FOUND => "property not found",
            DROPPED => "dropped",
            EMPTY => "empty",
            CMD_TOO_BIG => "command too big",
            NO_ACK => "no acknowledgement",
            CCA_FAILURE => "channel busy (CCA failure)",
            ALREADY => "already",
            ITEM_NOT_FOUND => "item not found",
            RESPONSE_TIMEOUT => "response timeout",
            RESET_POWER_ON => "reset: power on",
            RESET_EXTERNAL => "reset: external",
            RESET_SOFTWARE => "reset: software",
            RESET_FAULT => "reset: fault",
            RESET_CRASH => "reset: crash",
            RESET_ASSERT => "reset: assert",
            RESET_OTHER => "reset: other",
            RESET_UNKNOWN => "reset: unknown",
            RESET_WATCHDOG => "reset: watchdog",
            _ => "other status",
        }
    }

    pub fn is_reset(s: u32) -> bool {
        (RESET_BEGIN..RESET_END).contains(&s)
    }
}

pub mod cap {
    pub const CONFIG_RADIO: u32 = 34;
    pub const RCP_API_VERSION: u32 = 64;
    pub const RCP_MIN_HOST_API_VERSION: u32 = 65;
    pub const RCP_RESET_TO_BOOTLOADER: u32 = 66;
    pub const RCP_LOG_CRASH_DUMP: u32 = 67;
    pub const MAC_RAW: u32 = 513;
    pub const OPENTHREAD_LOG_METADATA: u32 = 518;
}

/// Radio capabilities (`PROP_RADIO_CAPS`, OpenThread's `otRadioCaps`).
pub mod radio_caps {
    pub const ACK_TIMEOUT: u32 = 1 << 0;
    pub const ENERGY_SCAN: u32 = 1 << 1;
    pub const TRANSMIT_RETRIES: u32 = 1 << 2;
    pub const CSMA_BACKOFF: u32 = 1 << 3;
    pub const SLEEP_TO_TX: u32 = 1 << 4;
    pub const TRANSMIT_SEC: u32 = 1 << 5;
    pub const TRANSMIT_TIMING: u32 = 1 << 6;
    pub const RECEIVE_TIMING: u32 = 1 << 7;
    pub const RX_ON_WHEN_IDLE: u32 = 1 << 8;
    pub const TRANSMIT_FRAME_POWER: u32 = 1 << 9;
}

pub mod prop {
    pub const LAST_STATUS: u32 = 0;
    pub const PROTOCOL_VERSION: u32 = 1;
    pub const NCP_VERSION: u32 = 2;
    pub const INTERFACE_TYPE: u32 = 3;
    pub const VENDOR_ID: u32 = 4;
    pub const CAPS: u32 = 5;
    pub const HWADDR: u32 = 8;
    pub const PHY_ENABLED: u32 = 0x20;
    pub const PHY_CHAN: u32 = 0x21;
    pub const PHY_CHAN_SUPPORTED: u32 = 0x22;
    pub const PHY_CCA_THRESHOLD: u32 = 0x24;
    pub const PHY_TX_POWER: u32 = 0x25;
    pub const PHY_RSSI: u32 = 0x26;
    pub const PHY_RX_SENSITIVITY: u32 = 0x27;
    pub const PHY_CHAN_PREFERRED: u32 = 0x29;
    pub const PHY_FEM_LNA_GAIN: u32 = 0x2a;
    pub const PHY_CHAN_MAX_POWER: u32 = 0x2b;
    pub const PHY_REGION_CODE: u32 = 0x2c;
    pub const MAC_SCAN_STATE: u32 = 0x30;
    pub const MAC_SCAN_MASK: u32 = 0x31;
    pub const MAC_SCAN_PERIOD: u32 = 0x32;
    pub const MAC_15_4_LADDR: u32 = 0x34;
    pub const MAC_15_4_SADDR: u32 = 0x35;
    pub const MAC_15_4_PANID: u32 = 0x36;
    pub const MAC_RAW_STREAM_ENABLED: u32 = 0x37;
    pub const MAC_PROMISCUOUS_MODE: u32 = 0x38;
    pub const MAC_ENERGY_SCAN_RESULT: u32 = 0x39;
    pub const MAC_RX_ON_WHEN_IDLE_MODE: u32 = 0x3b;
    pub const MAC_15_4_ALT_SADDR: u32 = 0x3c;
    pub const MAC_RX_AT: u32 = 0x3d;
    pub const STREAM_DEBUG: u32 = 0x70;
    pub const STREAM_RAW: u32 = 0x71;
    pub const STREAM_LOG: u32 = 0x74;
    pub const RCP_API_VERSION: u32 = 0xb0;
    pub const RCP_MIN_HOST_API_VERSION: u32 = 0xb1;
    pub const RCP_LOG_CRASH_DUMP: u32 = 0xb2;
    pub const RCP_MAC_KEY: u32 = 0x800;
    pub const RCP_MAC_FRAME_COUNTER: u32 = 0x801;
    pub const RCP_TIMESTAMP: u32 = 0x802;
    pub const RCP_ENH_ACK_PROBING: u32 = 0x803;
    pub const RCP_CSL_ACCURACY: u32 = 0x804;
    pub const RCP_CSL_UNCERTAINTY: u32 = 0x805;
    pub const RADIO_CAPS: u32 = 0x120b;
    pub const RADIO_COEX_METRICS: u32 = 0x120c;
    pub const RADIO_COEX_ENABLE: u32 = 0x120d;
    pub const MAC_SRC_MATCH_ENABLED: u32 = 0x1303;
    pub const MAC_SRC_MATCH_SHORT_ADDRESSES: u32 = 0x1304;
    pub const MAC_SRC_MATCH_EXTENDED_ADDRESSES: u32 = 0x1305;
    pub const RCP_VERSION: u32 = 0x180c;
}

/// `PROP_MAC_SCAN_STATE` values.
pub mod scan_state {
    pub const IDLE: u8 = 0;
    pub const BEACON: u8 = 1;
    pub const ENERGY: u8 = 2;
}

/// Flags of a received frame's metadata.
pub mod md_flag {
    pub const TX: u16 = 0x0001;
    pub const BAD_FCS: u16 = 0x0004;
    pub const DUPE: u16 = 0x0008;
    pub const ACKED_FP: u16 = 0x0010;
    pub const ACKED_SEC: u16 = 0x0020;
}

/// The header byte of a frame for interface `iid` (0 unless the RCP serves several stacks)
/// and transaction `tid` (0 for unsolicited, 1..=15 to correlate a response).
pub fn header(iid: u8, tid: u8) -> u8 {
    0x80 | ((iid & 3) << 4) | (tid & 0x0f)
}

/// The transaction ID of a header, or `None` when it is not a Spinel header.
pub fn header_tid(h: u8) -> Option<u8> {
    (h & 0xc0 == 0x80).then_some(h & 0x0f)
}

/// The interface ID of a header.
pub fn header_iid(h: u8) -> u8 {
    (h >> 4) & 3
}

/// Errors reading a Spinel value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The value ended before a field.
    Truncated,
    /// A field is not well formed (a packed integer longer than 3 bytes, text without its end).
    Malformed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Truncated => "truncated Spinel value",
            Error::Malformed => "malformed Spinel value",
        })
    }
}

impl std::error::Error for Error {}

/// Writes Spinel values into a growing buffer.
#[derive(Debug, Default, Clone)]
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    /// A frame's beginning: header, command and (when not `None`) property.
    pub fn frame(tid: u8, command: u32, property: Option<u32>) -> Self {
        let mut w = Self {
            buf: Vec::with_capacity(32),
        };
        w.buf.push(header(0, tid));
        w.packed(command);
        if let Some(p) = property {
            w.packed(p);
        }
        w
    }

    pub fn packed(&mut self, mut v: u32) -> &mut Self {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.buf.push(b);
                break;
            }
            self.buf.push(b | 0x80);
        }
        self
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub fn i8(&mut self, v: i8) -> &mut Self {
        self.buf.push(v.to_le_bytes()[0]);
        self
    }

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.buf.push(u8::from(v));
        self
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_le_bytes());
        self
    }

    /// An EUI-64 or extended address, in the order it is given (over the air order is the
    /// reverse; Spinel carries the big-endian form, as OpenThread's `otExtAddress`).
    pub fn eui64(&mut self, v: &[u8; 8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    /// Data with a 16-bit length in front (`d`).
    pub fn data_wlen(&mut self, v: &[u8]) -> &mut Self {
        let n = u16::try_from(v.len()).unwrap_or(u16::MAX);
        self.u16(n);
        self.buf.extend_from_slice(&v[..usize::from(n)]);
        self
    }

    /// Data to the end of the frame (`D`).
    pub fn data(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Reads Spinel values from a slice.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn remaining(&self) -> &'a [u8] {
        self.data
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.data.len() < n {
            return Err(Error::Truncated);
        }
        let (a, b) = self.data.split_at(n);
        self.data = b;
        Ok(a)
    }

    pub fn packed(&mut self) -> Result<u32, Error> {
        let mut v: u32 = 0;
        for i in 0..3 {
            let b = *self.data.first().ok_or(Error::Truncated)?;
            self.data = &self.data[1..];
            v |= u32::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(Error::Malformed)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    pub fn i8(&mut self) -> Result<i8, Error> {
        Ok(i8::from_le_bytes([self.take(1)?[0]]))
    }

    pub fn bool(&mut self) -> Result<bool, Error> {
        Ok(self.u8()? != 0)
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&mut self) -> Result<u64, Error> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    pub fn eui64(&mut self) -> Result<[u8; 8], Error> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(a)
    }

    pub fn data_wlen(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    /// A struct (`t(...)`): a 16-bit length and that many bytes, read with its own reader.
    pub fn structure(&mut self) -> Result<Reader<'a>, Error> {
        Ok(Reader::new(self.data_wlen()?))
    }

    /// NUL-terminated UTF-8 text (`U`); invalid UTF-8 is replaced.
    pub fn utf8(&mut self) -> Result<String, Error> {
        let end = self.data.iter().position(|&b| b == 0).ok_or(Error::Malformed)?;
        let s = String::from_utf8_lossy(&self.data[..end]).into_owned();
        self.data = &self.data[end + 1..];
        Ok(s)
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let r = self.data;
        self.data = &[];
        r
    }
}

/// A decoded frame: its transaction, command, and for property commands the property and value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub iid: u8,
    pub tid: u8,
    pub command: u32,
    pub property: Option<u32>,
    pub value: &'a [u8],
}

/// Splits a Spinel frame (HDLC payload) into its parts.
pub fn parse(frame: &[u8]) -> Result<Frame<'_>, Error> {
    let h = *frame.first().ok_or(Error::Truncated)?;
    let tid = header_tid(h).ok_or(Error::Malformed)?;
    let mut r = Reader::new(&frame[1..]);
    let command = r.packed()?;
    let property = match command {
        cmd::PROP_VALUE_GET
        | cmd::PROP_VALUE_SET
        | cmd::PROP_VALUE_INSERT
        | cmd::PROP_VALUE_REMOVE
        | cmd::PROP_VALUE_IS
        | cmd::PROP_VALUE_INSERTED
        | cmd::PROP_VALUE_REMOVED => Some(r.packed()?),
        _ => None,
    };
    Ok(Frame {
        iid: header_iid(h),
        tid,
        command,
        property,
        value: r.rest(),
    })
}

/// Reads a list of packed unsigned integers to the end (the `CAPS` property).
pub fn packed_list(value: &[u8]) -> Result<Vec<u32>, Error> {
    let mut r = Reader::new(value);
    let mut out = Vec::new();
    while !r.is_empty() {
        out.push(r.packed()?);
        if out.len() > 256 {
            return Err(Error::Malformed);
        }
    }
    Ok(out)
}

/// What a host sends to transmit a radio frame (`PROP_STREAM_RAW` set), OpenThread's order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxRequest<'a> {
    /// The PSDU including two FCS bytes (the radio computes the FCS).
    pub psdu: &'a [u8],
    pub channel: u8,
    pub max_csma_backoffs: u8,
    pub max_frame_retries: u8,
    pub csma_ca: bool,
    pub header_updated: bool,
    pub is_retransmission: bool,
    pub security_processed: bool,
    pub tx_delay: u32,
    pub tx_delay_base_time: u32,
    pub rx_channel_after_tx_done: u8,
    /// Transmit power for this frame, dBm; 127 for the radio's default.
    pub tx_power: i8,
}

impl TxRequest<'_> {
    pub fn encode(&self, tid: u8) -> Vec<u8> {
        let mut w = Writer::frame(tid, cmd::PROP_VALUE_SET, Some(prop::STREAM_RAW));
        w.data_wlen(self.psdu)
            .u8(self.channel)
            .u8(self.max_csma_backoffs)
            .u8(self.max_frame_retries)
            .bool(self.csma_ca)
            .bool(self.header_updated)
            .bool(self.is_retransmission)
            .bool(self.security_processed)
            .u32(self.tx_delay)
            .u32(self.tx_delay_base_time)
            .u8(self.rx_channel_after_tx_done)
            .i8(self.tx_power);
        w.finish()
    }
}

/// A received radio frame (`PROP_STREAM_RAW` value), with its metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RxFrame<'a> {
    /// The PSDU including its two FCS bytes.
    pub psdu: &'a [u8],
    /// dBm; `None` when the radio measured none (127).
    pub rssi: Option<i8>,
    pub noise_floor: i8,
    pub flags: u16,
    pub channel: u8,
    pub lqi: u8,
    /// The radio's time of reception in microseconds.
    pub timestamp_us: u64,
    /// A receive error the radio reported (OpenThread error code), 0 for none.
    pub error: u32,
    /// For a frame acknowledged with a secured enhanced ACK: the key index and frame counter
    /// the radio used for that ACK (radios with transmit security only).
    pub ack_security: Option<(u8, u32)>,
}

impl RxFrame<'_> {
    pub fn acked_with_frame_pending(&self) -> bool {
        self.flags & md_flag::ACKED_FP != 0
    }
    pub fn acked_with_security(&self) -> bool {
        self.flags & md_flag::ACKED_SEC != 0
    }
}

/// Parses a radio frame and its metadata. `transmit_security` is whether the radio has
/// [`radio_caps::TRANSMIT_SEC`], which adds the ACK key index and frame counter.
pub fn parse_rx_frame(value: &[u8], transmit_security: bool) -> Result<RxFrame<'_>, Error> {
    let mut r = Reader::new(value);
    let psdu = r.data_wlen()?;
    let rssi = r.i8()?;
    let noise_floor = r.i8()?;
    let flags = r.u16()?;
    let mut phy = r.structure()?;
    let channel = phy.u8()?;
    let lqi = phy.u8()?;
    let timestamp_us = phy.u64()?;
    let mut vendor = r.structure()?;
    let error = vendor.packed()?;
    let mut ack_security = None;
    if transmit_security && !r.is_empty() {
        let mut mac = r.structure()?;
        let key = mac.u8()?;
        let counter = mac.u32()?;
        ack_security = Some((key, counter));
    }
    Ok(RxFrame {
        psdu,
        rssi: (rssi != 127).then_some(rssi),
        noise_floor,
        flags,
        channel,
        lqi,
        timestamp_us,
        error,
        ack_security,
    })
}

/// The end of a transmission (`LAST_STATUS` in answer to a `STREAM_RAW` set).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxDone<'a> {
    pub status: u32,
    pub frame_pending: bool,
    pub header_updated: bool,
    /// The ACK the radio received, when the frame was acknowledged.
    pub ack: Option<RxFrame<'a>>,
    /// The key index and frame counter the radio put into the frame (radios with transmit
    /// security, when it updated the header).
    pub security: Option<(u8, u32)>,
}

pub fn parse_tx_done(value: &[u8], transmit_security: bool) -> Result<TxDone<'_>, Error> {
    let mut r = Reader::new(value);
    let status = r.packed()?;
    // Old RCPs send only the status.
    if r.is_empty() {
        return Ok(TxDone {
            status,
            frame_pending: false,
            header_updated: false,
            ack: None,
            security: None,
        });
    }
    let frame_pending = r.bool()?;
    let header_updated = r.bool()?;
    let mut ack = None;
    if status == status::OK {
        // The ACK frame and its metadata, in the same form as a received frame.
        let start = r.remaining();
        let parsed = parse_rx_frame_prefix(start, transmit_security)?;
        let consumed = parsed.1;
        ack = Some(parsed.0);
        r = Reader::new(&start[consumed..]);
    }
    let mut security = None;
    if transmit_security && header_updated && r.remaining().len() >= 5 {
        let key = r.u8()?;
        let counter = r.u32()?;
        security = Some((key, counter));
    }
    Ok(TxDone {
        status,
        frame_pending,
        header_updated,
        ack,
        security,
    })
}

/// Like [`parse_rx_frame`], also returning how many bytes it read.
fn parse_rx_frame_prefix(value: &[u8], transmit_security: bool) -> Result<(RxFrame<'_>, usize), Error> {
    let mut r = Reader::new(value);
    let psdu = r.data_wlen()?;
    let rssi = r.i8()?;
    let noise_floor = r.i8()?;
    let flags = r.u16()?;
    let mut phy = r.structure()?;
    let channel = phy.u8()?;
    let lqi = phy.u8()?;
    let timestamp_us = phy.u64()?;
    let mut vendor = r.structure()?;
    let error = vendor.packed()?;
    let mut ack_security = None;
    if transmit_security {
        let mut mac = r.structure()?;
        let key = mac.u8()?;
        let counter = mac.u32()?;
        ack_security = Some((key, counter));
    }
    let used = value.len() - r.remaining().len();
    Ok((
        RxFrame {
            psdu,
            rssi: (rssi != 127).then_some(rssi),
            noise_floor,
            flags,
            channel,
            lqi,
            timestamp_us,
            error,
            ack_security,
        },
        used,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_integers() {
        for v in [0u32, 1, 127, 128, 0x3fff, 0x4000, 0x1f_ffff] {
            let mut w = Writer::new();
            w.packed(v);
            assert!(w.buf.len() <= 3);
            assert_eq!(Reader::new(&w.buf).packed(), Ok(v));
        }
        assert_eq!(Reader::new(&[0x8b, 0x24]).packed(), Ok(0x120b));
        assert_eq!(
            Reader::new(&[0x80, 0x80, 0x80, 0x01]).packed(),
            Err(Error::Malformed)
        );
        assert_eq!(Reader::new(&[0x80]).packed(), Err(Error::Truncated));
    }

    #[test]
    fn answers_of_a_real_rcp() {
        // An EFR32MG21 with SL-OPENTHREAD 2.4.5.0.
        let f = parse(&[0x81, 0x06, 0x01, 0x04, 0x03]).unwrap();
        assert_eq!(
            (f.tid, f.command, f.property),
            (1, cmd::PROP_VALUE_IS, Some(prop::PROTOCOL_VERSION))
        );
        let mut r = Reader::new(f.value);
        assert_eq!((r.packed(), r.packed()), (Ok(4), Ok(3)));
        let caps = [
            0x81, 0x06, 0x05, 0x05, 0x0c, 0x18, 0x22, 0x81, 0x04, 0x40, 0x41, 0x42, 0x43, 0x86, 0x04,
        ];
        let f = parse(&caps).unwrap();
        let list = packed_list(f.value).unwrap();
        assert!(list.contains(&cap::CONFIG_RADIO));
        assert!(list.contains(&cap::MAC_RAW));
        assert!(list.contains(&cap::RCP_API_VERSION));
        let mut text = vec![0x81, 0x06, 0x02];
        text.extend(b"SL-OPENTHREAD/2.4.5.0_GitHub-797150858; EFR32\0");
        let f = parse(&text).unwrap();
        assert_eq!(
            Reader::new(f.value).utf8().unwrap(),
            "SL-OPENTHREAD/2.4.5.0_GitHub-797150858; EFR32"
        );
    }

    #[test]
    fn rx_frame_round_trip() {
        let mut w = Writer::new();
        w.data_wlen(&[1, 2, 3, 0, 0])
            .i8(-60)
            .i8(-100)
            .u16(md_flag::ACKED_FP);
        let mut phy = Writer::new();
        phy.u8(15).u8(200).u64(123_456);
        w.data_wlen(&phy.buf);
        let mut vendor = Writer::new();
        vendor.packed(0);
        w.data_wlen(&vendor.buf);
        let f = parse_rx_frame(&w.buf, false).unwrap();
        assert_eq!(f.psdu, [1, 2, 3, 0, 0]);
        assert_eq!(f.rssi, Some(-60));
        assert_eq!(f.channel, 15);
        assert_eq!(f.lqi, 200);
        assert!(f.acked_with_frame_pending());
        // Truncations never panic.
        for n in 0..w.buf.len() {
            let _ = parse_rx_frame(&w.buf[..n], true);
            let _ = parse_tx_done(&w.buf[..n], true);
        }
    }

    #[test]
    fn tx_request_layout() {
        let req = TxRequest {
            psdu: &[0x41, 0xd8, 0x01, 0, 0],
            channel: 11,
            max_csma_backoffs: 4,
            max_frame_retries: 3,
            csma_ca: true,
            header_updated: false,
            is_retransmission: false,
            security_processed: false,
            tx_delay: 0,
            tx_delay_base_time: 0,
            rx_channel_after_tx_done: 11,
            tx_power: 127,
        };
        let enc = req.encode(3);
        let f = parse(&enc).unwrap();
        assert_eq!(
            (f.tid, f.command, f.property),
            (3, cmd::PROP_VALUE_SET, Some(prop::STREAM_RAW))
        );
        assert_eq!(f.value.len(), 2 + 5 + 7 + 8 + 2);
    }
}
