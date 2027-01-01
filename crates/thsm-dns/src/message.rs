//! DNS messages (RFC 1035 §4): header, questions and resource records, decoded with bounds and
//! pointer checks and encoded with name compression.
//!
//! Record data is decoded for the types thsm uses (A, AAAA, PTR, NS, CNAME, SOA, SRV, TXT, KEY,
//! SIG, OPT with the Update Lease option, NSEC); any other type is kept as raw bytes. In
//! questions and records the top bit of the class is split off: it is mDNS's unicast-response
//! bit (questions) and cache-flush bit (records), RFC 6762 §18.12–18.13. OPT keeps its class
//! whole, as it holds the UDP payload size there.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::name::{MAX_NAME_LEN, Name};

/// Largest message this codec reads or writes (16-bit offsets).
pub const MAX_MESSAGE_LEN: usize = 65_535;
/// Size of the fixed header.
pub const HEADER_LEN: usize = 12;
/// Compression pointers followed in one name before it is refused (each must also point
/// strictly before the previous target, so this only bounds the work).
const MAX_POINTER_JUMPS: usize = 64;

/// Resource record types used here.
pub mod rtype {
    /// IPv4 address.
    pub const A: u16 = 1;
    /// Name server.
    pub const NS: u16 = 2;
    /// Canonical name.
    pub const CNAME: u16 = 5;
    /// Start of authority.
    pub const SOA: u16 = 6;
    /// Domain name pointer.
    pub const PTR: u16 = 12;
    /// Text strings.
    pub const TXT: u16 = 16;
    /// Signature (SIG(0), RFC 2931).
    pub const SIG: u16 = 24;
    /// Public key (RFC 2535).
    pub const KEY: u16 = 25;
    /// IPv6 address.
    pub const AAAA: u16 = 28;
    /// Service location.
    pub const SRV: u16 = 33;
    /// EDNS(0) pseudo-record (RFC 6891).
    pub const OPT: u16 = 41;
    /// Next secure (in mDNS: which types a name has, RFC 6762 §6.1).
    pub const NSEC: u16 = 47;
    /// Any type (queries; "delete all RRsets" in updates).
    pub const ANY: u16 = 255;
}

/// Classes.
pub mod class {
    /// Internet.
    pub const IN: u16 = 1;
    /// None (DNS UPDATE: delete one RR, RFC 2136 §2.5.4).
    pub const NONE: u16 = 254;
    /// Any (queries; DNS UPDATE deletes).
    pub const ANY: u16 = 255;
}

/// Operation codes.
pub mod opcode {
    /// Standard query.
    pub const QUERY: u8 = 0;
    /// Dynamic update (RFC 2136).
    pub const UPDATE: u8 = 5;
}

/// EDNS(0) option code of the Update Lease option (RFC 9664).
pub const OPTION_UPDATE_LEASE: u16 = 2;

/// A response code (the low four bits of the header's RCODE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct Rcode(pub u8);

impl Rcode {
    /// No error.
    pub const NOERROR: Rcode = Rcode(0);
    /// Format error.
    pub const FORMERR: Rcode = Rcode(1);
    /// Server failure.
    pub const SERVFAIL: Rcode = Rcode(2);
    /// Name does not exist.
    pub const NXDOMAIN: Rcode = Rcode(3);
    /// Not implemented.
    pub const NOTIMP: Rcode = Rcode(4);
    /// Refused.
    pub const REFUSED: Rcode = Rcode(5);
    /// Name exists when it should not (RFC 2136).
    pub const YXDOMAIN: Rcode = Rcode(6);
}

impl fmt::Display for Rcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            6 => "YXDOMAIN",
            7 => "YXRRSET",
            8 => "NXRRSET",
            9 => "NOTAUTH",
            10 => "NOTZONE",
            n => return write!(f, "RCODE{n}"),
        };
        f.write_str(name)
    }
}

/// Why a message could not be read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The message ends inside a field.
    Truncated,
    /// A name has a bad label type or is longer than 255 bytes.
    BadName,
    /// A compression pointer does not point strictly backwards.
    BadPointer,
    /// Record data does not match its type or its length.
    BadRdata,
    /// The message is longer than [`MAX_MESSAGE_LEN`].
    TooLong,
    /// Writing: the item does not fit within the writer's limit (nothing was written).
    NoSpace,
    /// Writing: sections must be written in order.
    BadOrder,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "message truncated",
            Error::BadName => "bad name",
            Error::BadPointer => "bad compression pointer",
            Error::BadRdata => "bad record data",
            Error::TooLong => "message too long",
            Error::NoSpace => "no space left in message",
            Error::BadOrder => "sections written out of order",
        })
    }
}

impl std::error::Error for Error {}

/// The message header, less the section counts (those follow the sections).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    /// Message ID.
    pub id: u16,
    /// QR: this is a response.
    pub response: bool,
    /// OPCODE ([`opcode`]).
    pub opcode: u8,
    /// AA: authoritative answer.
    pub authoritative: bool,
    /// TC: truncated (in mDNS queries: more known answers follow, RFC 6762 §7.2).
    pub truncated: bool,
    /// RD: recursion desired.
    pub recursion_desired: bool,
    /// RA: recursion available.
    pub recursion_available: bool,
    /// The Z, AD and CD bits as received (bits 6..4 of the second flags byte).
    pub z: u8,
    /// RCODE.
    pub rcode: Rcode,
}

impl Header {
    fn to_flags(self) -> u16 {
        (u16::from(self.response) << 15)
            | (u16::from(self.opcode & 0x0f) << 11)
            | (u16::from(self.authoritative) << 10)
            | (u16::from(self.truncated) << 9)
            | (u16::from(self.recursion_desired) << 8)
            | (u16::from(self.recursion_available) << 7)
            | (u16::from(self.z & 0x07) << 4)
            | u16::from(self.rcode.0 & 0x0f)
    }

    fn from_flags(id: u16, flags: u16) -> Header {
        Header {
            id,
            response: flags & 0x8000 != 0,
            opcode: ((flags >> 11) & 0x0f) as u8,
            authoritative: flags & 0x0400 != 0,
            truncated: flags & 0x0200 != 0,
            recursion_desired: flags & 0x0100 != 0,
            recursion_available: flags & 0x0080 != 0,
            z: ((flags >> 4) & 0x07) as u8,
            rcode: Rcode((flags & 0x0f) as u8),
        }
    }

    /// Reads the header and the section counts.
    pub fn parse(msg: &[u8]) -> Result<(Header, Counts), Error> {
        let b = msg.get(..HEADER_LEN).ok_or(Error::Truncated)?;
        let word = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        let header = Header::from_flags(word(0), word(2));
        let counts = Counts {
            questions: word(4),
            answers: word(6),
            authorities: word(8),
            additionals: word(10),
        };
        Ok((header, counts))
    }

    /// A response header for a request: same ID and opcode, QR set, RD copied.
    pub fn response_to(request: &Header) -> Header {
        Header {
            id: request.id,
            response: true,
            opcode: request.opcode,
            recursion_desired: request.recursion_desired,
            ..Header::default()
        }
    }
}

/// The section counts of a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// QDCOUNT (ZOCOUNT in an update).
    pub questions: u16,
    /// ANCOUNT (PRCOUNT in an update).
    pub answers: u16,
    /// NSCOUNT (UPCOUNT in an update).
    pub authorities: u16,
    /// ARCOUNT.
    pub additionals: u16,
}

/// A question (in an update: the zone).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// QNAME.
    pub name: Name,
    /// QTYPE.
    pub qtype: u16,
    /// QCLASS without the top bit.
    pub qclass: u16,
    /// The top bit of QCLASS: mDNS "QU", unicast response requested.
    pub unicast_response: bool,
}

impl Question {
    /// A question of class IN.
    pub fn new(name: Name, qtype: u16) -> Question {
        Question {
            name,
            qtype,
            qclass: class::IN,
            unicast_response: false,
        }
    }
}

/// SRV record data (RFC 2782).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv {
    /// Priority.
    pub priority: u16,
    /// Weight.
    pub weight: u16,
    /// Port.
    pub port: u16,
    /// Target host.
    pub target: Name,
}

/// KEY record data (RFC 2535 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// Flags.
    pub flags: u16,
    /// Protocol (3: DNSSEC).
    pub protocol: u8,
    /// Algorithm (13: ECDSA P-256 with SHA-256).
    pub algorithm: u8,
    /// The public key (for algorithm 13: x and y, 64 bytes).
    pub public_key: Vec<u8>,
}

/// SIG record data (RFC 2535 §4.1, used as SIG(0) by RFC 2931).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sig {
    /// Type covered (0 for SIG(0)).
    pub type_covered: u16,
    /// Algorithm.
    pub algorithm: u8,
    /// Labels.
    pub labels: u8,
    /// Original TTL.
    pub original_ttl: u32,
    /// Signature expiration.
    pub expiration: u32,
    /// Signature inception.
    pub inception: u32,
    /// Key tag.
    pub key_tag: u16,
    /// Signer's name.
    pub signer: Name,
    /// The signature (for algorithm 13: r and s, 64 bytes).
    pub signature: Vec<u8>,
}

/// SOA record data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Soa {
    /// Primary server.
    pub mname: Name,
    /// Responsible mailbox.
    pub rname: Name,
    /// Serial.
    pub serial: u32,
    /// Refresh.
    pub refresh: u32,
    /// Retry.
    pub retry: u32,
    /// Expire.
    pub expire: u32,
    /// Minimum (negative caching TTL).
    pub minimum: u32,
}

/// NSEC record data (RFC 4034 §4; mDNS uses it to list the types a name has).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec {
    /// Next domain name (in mDNS: the record's own name).
    pub next: Name,
    /// The types present, ascending.
    pub types: Vec<u16>,
}

/// One EDNS(0) option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdnsOption {
    /// Option code.
    pub code: u16,
    /// Option data.
    pub data: Vec<u8>,
}

/// The Update Lease option (RFC 9664): the lease for the records and, in the long form, for
/// the KEY record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateLease {
    /// LEASE, seconds.
    pub lease: u32,
    /// KEY-LEASE, seconds; `None` for the short (4-byte) form.
    pub key_lease: Option<u32>,
}

impl UpdateLease {
    /// Finds and checks the option among `options` as OpenThread does: 4 bytes, or at least 8
    /// with LEASE not above KEY-LEASE. `None` when absent.
    pub fn find(options: &[EdnsOption]) -> Option<Result<UpdateLease, Error>> {
        let option = options.iter().find(|o| o.code == OPTION_UPDATE_LEASE)?;
        let d = &option.data;
        let word = |i: usize| {
            d.get(i..i + 4)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        };
        Some(match d.len() {
            4 => word(0)
                .map(|lease| UpdateLease {
                    lease,
                    key_lease: None,
                })
                .ok_or(Error::BadRdata),
            n if n >= 8 => match (word(0), word(4)) {
                (Some(lease), Some(key)) if lease <= key => Ok(UpdateLease {
                    lease,
                    key_lease: Some(key),
                }),
                _ => Err(Error::BadRdata),
            },
            _ => Err(Error::BadRdata),
        })
    }

    /// The KEY-LEASE, which for the short form equals the LEASE.
    pub fn key_lease_or_lease(&self) -> u32 {
        self.key_lease.unwrap_or(self.lease)
    }

    /// Encodes the option.
    pub fn to_option(&self) -> EdnsOption {
        let mut data = self.lease.to_be_bytes().to_vec();
        if let Some(key) = self.key_lease {
            data.extend_from_slice(&key.to_be_bytes());
        }
        EdnsOption {
            code: OPTION_UPDATE_LEASE,
            data,
        }
    }
}

/// Record data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    /// IPv4 address.
    A(Ipv4Addr),
    /// IPv6 address.
    Aaaa(Ipv6Addr),
    /// Pointer.
    Ptr(Name),
    /// Name server.
    Ns(Name),
    /// Canonical name.
    Cname(Name),
    /// Service location.
    Srv(Srv),
    /// TXT data in wire form: length-prefixed strings.
    Txt(Vec<u8>),
    /// Public key.
    Key(Key),
    /// Signature.
    Sig(Sig),
    /// EDNS(0) options.
    Opt(Vec<EdnsOption>),
    /// Next secure (type list).
    Nsec(Nsec),
    /// Start of authority.
    Soa(Soa),
    /// Any other type, or a record with empty data (DNS UPDATE deletes): raw bytes.
    Unknown {
        /// The type.
        rtype: u16,
        /// The data, uncompressed as received.
        data: Vec<u8>,
    },
}

impl RData {
    /// The record type of this data.
    pub fn rtype(&self) -> u16 {
        match self {
            RData::A(_) => rtype::A,
            RData::Aaaa(_) => rtype::AAAA,
            RData::Ptr(_) => rtype::PTR,
            RData::Ns(_) => rtype::NS,
            RData::Cname(_) => rtype::CNAME,
            RData::Srv(_) => rtype::SRV,
            RData::Txt(_) => rtype::TXT,
            RData::Key(_) => rtype::KEY,
            RData::Sig(_) => rtype::SIG,
            RData::Opt(_) => rtype::OPT,
            RData::Nsec(_) => rtype::NSEC,
            RData::Soa(_) => rtype::SOA,
            RData::Unknown { rtype, .. } => *rtype,
        }
    }

    /// The data in uncompressed wire form (names with their case), as mDNS compares data in
    /// probe tie-breaking (RFC 6762 §8.2) and as SIG(0) signs it.
    pub fn to_canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_rdata(&mut out, None, self);
        out
    }
}

/// A resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Owner name.
    pub name: Name,
    /// CLASS without the top bit (for OPT: the whole field, the UDP payload size).
    pub class: u16,
    /// The top bit of CLASS: mDNS cache-flush (always false for OPT).
    pub cache_flush: bool,
    /// TTL, seconds (for OPT: extended RCODE, version and flags).
    pub ttl: u32,
    /// Data.
    pub data: RData,
}

impl Record {
    /// A record of class IN.
    pub fn new(name: Name, ttl: u32, data: RData) -> Record {
        Record {
            name,
            class: class::IN,
            cache_flush: false,
            ttl,
            data,
        }
    }

    /// The record type.
    pub fn rtype(&self) -> u16 {
        self.data.rtype()
    }

    /// An OPT pseudo-record: root name, `udp_payload` in the class, `flags` (the 16 low bits of
    /// the TTL; 0x8000 is DO) and options.
    pub fn opt(udp_payload: u16, flags: u16, options: Vec<EdnsOption>) -> Record {
        Record {
            name: Name::root(),
            class: udp_payload,
            cache_flush: false,
            ttl: u32::from(flags),
            data: RData::Opt(options),
        }
    }

    /// Whether name, type, class and data equal those of `other` (TTL and flags ignored).
    pub fn same_data(&self, other: &Record) -> bool {
        self.name == other.name && self.class == other.class && self.data == other.data
    }
}

/// A whole message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    /// Header.
    pub header: Header,
    /// Question section (zone in an update).
    pub questions: Vec<Question>,
    /// Answer section (prerequisites in an update).
    pub answers: Vec<Record>,
    /// Authority section (updates in an update).
    pub authorities: Vec<Record>,
    /// Additional section.
    pub additionals: Vec<Record>,
}

impl Message {
    /// Reads a message. Fails on anything malformed; bytes after the last record are ignored.
    pub fn parse(msg: &[u8]) -> Result<Message, Error> {
        Ok(Message::parse_with_offsets(msg)?.0)
    }

    /// Reads a message and also returns the offset at which each record starts (answers, then
    /// authorities, then additionals), as SIG(0) verification needs.
    pub fn parse_with_offsets(msg: &[u8]) -> Result<(Message, Vec<usize>), Error> {
        if msg.len() > MAX_MESSAGE_LEN {
            return Err(Error::TooLong);
        }
        let (header, counts) = Header::parse(msg)?;
        let mut pos = HEADER_LEN;
        let mut message = Message {
            header,
            ..Message::default()
        };
        let mut offsets = Vec::new();
        // Vectors grow with what is actually present: the counts are not trusted for capacity.
        for _ in 0..counts.questions {
            let (q, next) = read_question(msg, pos)?;
            message.questions.push(q);
            pos = next;
        }
        for (count, section) in [
            (counts.answers, &mut message.answers),
            (counts.authorities, &mut message.authorities),
            (counts.additionals, &mut message.additionals),
        ] {
            for _ in 0..count {
                offsets.push(pos);
                let (r, next) = read_record(msg, pos)?;
                section.push(r);
                pos = next;
            }
        }
        Ok((message, offsets))
    }

    /// Writes the message without a size limit (up to [`MAX_MESSAGE_LEN`]).
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new(&self.header, MAX_MESSAGE_LEN);
        for q in &self.questions {
            w.question(q)?;
        }
        for (section, records) in [
            (Section::Answer, &self.answers),
            (Section::Authority, &self.authorities),
            (Section::Additional, &self.additionals),
        ] {
            for r in records {
                w.record(section, r)?;
            }
        }
        Ok(w.finish())
    }
}

/// Reads a name at `start`, following compression pointers; returns it and the offset after it.
pub fn read_name(msg: &[u8], start: usize) -> Result<(Name, usize), Error> {
    let mut wire = Vec::with_capacity(32);
    let mut pos = start;
    let mut end = None;
    let mut bound = start;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos).ok_or(Error::Truncated)?;
        match len & 0xc0 {
            0x00 if len == 0 => {
                wire.push(0);
                let end = end.unwrap_or(pos + 1);
                return Ok((Name::from_wire_unchecked(wire), end));
            }
            0x00 => {
                let n = usize::from(len);
                let label = msg.get(pos + 1..pos + 1 + n).ok_or(Error::Truncated)?;
                if wire.len() + 1 + n + 1 > MAX_NAME_LEN {
                    return Err(Error::BadName);
                }
                wire.push(len);
                wire.extend_from_slice(label);
                pos += 1 + n;
            }
            0xc0 => {
                let low = *msg.get(pos + 1).ok_or(Error::Truncated)?;
                let target = (usize::from(len & 0x3f) << 8) | usize::from(low);
                jumps += 1;
                if target >= bound || jumps > MAX_POINTER_JUMPS {
                    return Err(Error::BadPointer);
                }
                end.get_or_insert(pos + 2);
                bound = target;
                pos = target;
            }
            _ => return Err(Error::BadName),
        }
    }
}

fn read_u16(msg: &[u8], pos: usize) -> Result<u16, Error> {
    let b = msg.get(pos..pos + 2).ok_or(Error::Truncated)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn read_u32(msg: &[u8], pos: usize) -> Result<u32, Error> {
    let b = msg.get(pos..pos + 4).ok_or(Error::Truncated)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_question(msg: &[u8], pos: usize) -> Result<(Question, usize), Error> {
    let (name, pos) = read_name(msg, pos)?;
    let qtype = read_u16(msg, pos)?;
    let qclass = read_u16(msg, pos + 2)?;
    Ok((
        Question {
            name,
            qtype,
            qclass: qclass & 0x7fff,
            unicast_response: qclass & 0x8000 != 0,
        },
        pos + 4,
    ))
}

/// Reads one record at `pos`; returns it and the offset after it.
pub fn read_record(msg: &[u8], pos: usize) -> Result<(Record, usize), Error> {
    let (name, pos) = read_name(msg, pos)?;
    let rt = read_u16(msg, pos)?;
    let raw_class = read_u16(msg, pos + 2)?;
    let ttl = read_u32(msg, pos + 4)?;
    let rdlen = usize::from(read_u16(msg, pos + 8)?);
    let start = pos + 10;
    let end = start + rdlen;
    if end > msg.len() {
        return Err(Error::Truncated);
    }
    let data = read_rdata(msg, start, end, rt)?;
    let (class, cache_flush) = if rt == rtype::OPT {
        (raw_class, false)
    } else {
        (raw_class & 0x7fff, raw_class & 0x8000 != 0)
    };
    Ok((
        Record {
            name,
            class,
            cache_flush,
            ttl,
            data,
        },
        end,
    ))
}

fn read_rdata(msg: &[u8], start: usize, end: usize, rt: u16) -> Result<RData, Error> {
    let raw = msg.get(start..end).ok_or(Error::Truncated)?;
    let name_at = |pos: usize| -> Result<(Name, usize), Error> {
        let (name, next) = read_name(msg, pos)?;
        if next > end {
            Err(Error::BadRdata)
        } else {
            Ok((name, next))
        }
    };
    let exact = |next: usize| if next == end { Ok(()) } else { Err(Error::BadRdata) };
    if raw.is_empty() && rt != rtype::TXT && rt != rtype::OPT {
        return Ok(RData::Unknown {
            rtype: rt,
            data: Vec::new(),
        });
    }
    Ok(match rt {
        rtype::A => {
            let b: [u8; 4] = raw.try_into().map_err(|_| Error::BadRdata)?;
            RData::A(Ipv4Addr::from(b))
        }
        rtype::AAAA => {
            let b: [u8; 16] = raw.try_into().map_err(|_| Error::BadRdata)?;
            RData::Aaaa(Ipv6Addr::from(b))
        }
        rtype::PTR | rtype::NS | rtype::CNAME => {
            let (name, next) = name_at(start)?;
            exact(next)?;
            match rt {
                rtype::PTR => RData::Ptr(name),
                rtype::NS => RData::Ns(name),
                _ => RData::Cname(name),
            }
        }
        rtype::SRV => {
            if raw.len() < 7 {
                return Err(Error::BadRdata);
            }
            let (target, next) = name_at(start + 6)?;
            exact(next)?;
            RData::Srv(Srv {
                priority: read_u16(msg, start)?,
                weight: read_u16(msg, start + 2)?,
                port: read_u16(msg, start + 4)?,
                target,
            })
        }
        rtype::TXT => RData::Txt(raw.to_vec()),
        rtype::KEY => {
            if raw.len() < 4 {
                return Err(Error::BadRdata);
            }
            RData::Key(Key {
                flags: u16::from_be_bytes([raw[0], raw[1]]),
                protocol: raw[2],
                algorithm: raw[3],
                public_key: raw[4..].to_vec(),
            })
        }
        rtype::SIG => {
            if raw.len() < 19 {
                return Err(Error::BadRdata);
            }
            let (signer, next) = name_at(start + 18)?;
            RData::Sig(Sig {
                type_covered: u16::from_be_bytes([raw[0], raw[1]]),
                algorithm: raw[2],
                labels: raw[3],
                original_ttl: read_u32(msg, start + 4)?,
                expiration: read_u32(msg, start + 8)?,
                inception: read_u32(msg, start + 12)?,
                key_tag: read_u16(msg, start + 16)?,
                signer,
                signature: msg.get(next..end).ok_or(Error::BadRdata)?.to_vec(),
            })
        }
        rtype::OPT => {
            let mut options = Vec::new();
            let mut pos = 0;
            while pos < raw.len() {
                let head = raw.get(pos..pos + 4).ok_or(Error::BadRdata)?;
                let code = u16::from_be_bytes([head[0], head[1]]);
                let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
                let data = raw.get(pos + 4..pos + 4 + len).ok_or(Error::BadRdata)?;
                options.push(EdnsOption {
                    code,
                    data: data.to_vec(),
                });
                pos += 4 + len;
            }
            RData::Opt(options)
        }
        rtype::NSEC => {
            let (next_name, mut pos) = name_at(start)?;
            let mut types = Vec::new();
            let mut last_window = None;
            while pos < end {
                let window = *msg.get(pos).ok_or(Error::BadRdata)?;
                let len = usize::from(*msg.get(pos + 1).ok_or(Error::BadRdata)?);
                if len == 0 || len > 32 || last_window.is_some_and(|w| window <= w) {
                    return Err(Error::BadRdata);
                }
                last_window = Some(window);
                let bitmap = msg
                    .get(pos + 2..pos + 2 + len)
                    .filter(|_| pos + 2 + len <= end)
                    .ok_or(Error::BadRdata)?;
                for (i, byte) in bitmap.iter().enumerate() {
                    for bit in 0..8 {
                        if byte & (0x80 >> bit) != 0 {
                            types.push((u16::from(window) << 8) | (i as u16 * 8 + bit));
                        }
                    }
                }
                pos += 2 + len;
            }
            RData::Nsec(Nsec {
                next: next_name,
                types,
            })
        }
        rtype::SOA => {
            let (mname, pos) = name_at(start)?;
            let (rname, pos) = name_at(pos)?;
            exact(pos + 20)?;
            RData::Soa(Soa {
                mname,
                rname,
                serial: read_u32(msg, pos)?,
                refresh: read_u32(msg, pos + 4)?,
                retry: read_u32(msg, pos + 8)?,
                expire: read_u32(msg, pos + 12)?,
                minimum: read_u32(msg, pos + 16)?,
            })
        }
        _ => RData::Unknown {
            rtype: rt,
            data: raw.to_vec(),
        },
    })
}

/// Message sections, in the order they must be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Section {
    /// Questions (zone).
    Question = 0,
    /// Answers (prerequisites).
    Answer = 1,
    /// Authority (updates).
    Authority = 2,
    /// Additional records.
    Additional = 3,
}

/// Names already written, for compression: each suffix's offset in the message and where its
/// uncompressed bytes are in `arena`.
#[derive(Default)]
struct Compressor {
    arena: Vec<u8>,
    entries: Vec<(u16, u32, u16)>,
}

impl Compressor {
    fn find(&self, suffix: &[u8]) -> Option<u16> {
        self.entries.iter().find_map(|&(offset, start, len)| {
            let start = start as usize;
            let stored = self.arena.get(start..start + usize::from(len))?;
            (usize::from(len) == suffix.len() && stored.eq_ignore_ascii_case(suffix)).then_some(offset)
        })
    }
}

fn encode_name(out: &mut Vec<u8>, comp: Option<&mut Compressor>, name: &Name) {
    let wire = name.as_wire();
    let mut starts = Vec::with_capacity(8);
    let mut pos = 0;
    while let Some(&len) = wire.get(pos) {
        if len == 0 {
            break;
        }
        starts.push(pos);
        pos += 1 + usize::from(len);
    }
    let Some(comp) = comp else {
        out.extend_from_slice(wire);
        return;
    };
    let matched = starts
        .iter()
        .enumerate()
        .find_map(|(i, &s)| comp.find(wire.get(s..)?).map(|off| (i, off)));
    let upto = matched
        .and_then(|(i, _)| starts.get(i).copied())
        .unwrap_or(wire.len().saturating_sub(1));
    let base = out.len();
    let arena_start = comp.arena.len();
    comp.arena.extend_from_slice(wire);
    for &s in starts.iter().take_while(|&&s| s < upto) {
        let offset = base + s;
        if offset <= 0x3fff {
            comp.entries
                .push((offset as u16, (arena_start + s) as u32, (wire.len() - s) as u16));
        }
    }
    out.extend_from_slice(wire.get(..upto).unwrap_or_default());
    match matched {
        Some((_, ptr)) => out.extend_from_slice(&(0xc000 | ptr).to_be_bytes()),
        None => out.push(0),
    }
}

fn encode_rdata(out: &mut Vec<u8>, mut comp: Option<&mut Compressor>, data: &RData) {
    match data {
        RData::A(a) => out.extend_from_slice(&a.octets()),
        RData::Aaaa(a) => out.extend_from_slice(&a.octets()),
        RData::Ptr(n) | RData::Ns(n) | RData::Cname(n) => encode_name(out, comp, n),
        RData::Srv(s) => {
            out.extend_from_slice(&s.priority.to_be_bytes());
            out.extend_from_slice(&s.weight.to_be_bytes());
            out.extend_from_slice(&s.port.to_be_bytes());
            encode_name(out, comp, &s.target);
        }
        RData::Txt(t) => out.extend_from_slice(t),
        RData::Key(k) => {
            out.extend_from_slice(&k.flags.to_be_bytes());
            out.push(k.protocol);
            out.push(k.algorithm);
            out.extend_from_slice(&k.public_key);
        }
        RData::Sig(s) => {
            out.extend_from_slice(&s.type_covered.to_be_bytes());
            out.push(s.algorithm);
            out.push(s.labels);
            out.extend_from_slice(&s.original_ttl.to_be_bytes());
            out.extend_from_slice(&s.expiration.to_be_bytes());
            out.extend_from_slice(&s.inception.to_be_bytes());
            out.extend_from_slice(&s.key_tag.to_be_bytes());
            // RFC 2931 §3.1: the signer's name is not compressed.
            encode_name(out, None, &s.signer);
            out.extend_from_slice(&s.signature);
        }
        RData::Opt(options) => {
            for o in options {
                out.extend_from_slice(&o.code.to_be_bytes());
                out.extend_from_slice(&(o.data.len().min(usize::from(u16::MAX)) as u16).to_be_bytes());
                out.extend_from_slice(&o.data);
            }
        }
        RData::Nsec(n) => {
            // Next domain names are written uncompressed (RFC 4034 §4.1.1).
            encode_name(out, None, &n.next);
            let mut types = n.types.clone();
            types.sort_unstable();
            types.dedup();
            let mut i = 0;
            while let Some(&first) = types.get(i) {
                let window = first >> 8;
                let mut bitmap = [0u8; 32];
                let mut used = 0;
                while let Some(&t) = types.get(i) {
                    if t >> 8 != window {
                        break;
                    }
                    let low = usize::from(t & 0xff);
                    bitmap[low / 8] |= 0x80 >> (low % 8);
                    used = used.max(low / 8 + 1);
                    i += 1;
                }
                out.push(window as u8);
                out.push(used as u8);
                out.extend_from_slice(&bitmap[..used]);
            }
        }
        RData::Soa(s) => {
            encode_name(out, comp.as_deref_mut(), &s.mname);
            encode_name(out, comp, &s.rname);
            for v in [s.serial, s.refresh, s.retry, s.expire, s.minimum] {
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
        RData::Unknown { data, .. } => out.extend_from_slice(data),
    }
}

/// Writes a message section by section, compressing names, within a size limit.
///
/// An item that would take the message past the limit is not written and
/// [`Error::NoSpace`] is returned, so a caller can stop, set TC or start another message.
pub struct Writer {
    buf: Vec<u8>,
    limit: usize,
    counts: [u16; 4],
    section: Section,
    comp: Compressor,
}

impl Writer {
    /// Starts a message with `header`, at most `limit` bytes long (capped at
    /// [`MAX_MESSAGE_LEN`]).
    pub fn new(header: &Header, limit: usize) -> Writer {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(&header.id.to_be_bytes());
        buf.extend_from_slice(&header.to_flags().to_be_bytes());
        buf.extend_from_slice(&[0; 8]);
        Writer {
            buf,
            limit: limit.clamp(HEADER_LEN, MAX_MESSAGE_LEN),
            counts: [0; 4],
            section: Section::Question,
            comp: Compressor::default(),
        }
    }

    fn enter(&mut self, section: Section) -> Result<(), Error> {
        if section < self.section {
            return Err(Error::BadOrder);
        }
        self.section = section;
        Ok(())
    }

    fn commit_or_rollback(
        &mut self,
        section: Section,
        len: usize,
        arena: usize,
        entries: usize,
    ) -> Result<(), Error> {
        let index = section as usize;
        if self.buf.len() > self.limit || self.counts[index] == u16::MAX {
            self.buf.truncate(len);
            self.comp.arena.truncate(arena);
            self.comp.entries.truncate(entries);
            return Err(Error::NoSpace);
        }
        self.counts[index] += 1;
        Ok(())
    }

    /// Appends a question.
    pub fn question(&mut self, q: &Question) -> Result<(), Error> {
        self.enter(Section::Question)?;
        let (len, arena, entries) = (self.buf.len(), self.comp.arena.len(), self.comp.entries.len());
        encode_name(&mut self.buf, Some(&mut self.comp), &q.name);
        self.buf.extend_from_slice(&q.qtype.to_be_bytes());
        let qclass = (q.qclass & 0x7fff) | if q.unicast_response { 0x8000 } else { 0 };
        self.buf.extend_from_slice(&qclass.to_be_bytes());
        self.commit_or_rollback(Section::Question, len, arena, entries)
    }

    /// Appends a record to `section` (not [`Section::Question`]).
    pub fn record(&mut self, section: Section, r: &Record) -> Result<(), Error> {
        if section == Section::Question {
            return Err(Error::BadOrder);
        }
        self.enter(section)?;
        let (len, arena, entries) = (self.buf.len(), self.comp.arena.len(), self.comp.entries.len());
        encode_name(&mut self.buf, Some(&mut self.comp), &r.name);
        let rt = r.rtype();
        self.buf.extend_from_slice(&rt.to_be_bytes());
        let class = if rt == rtype::OPT {
            r.class
        } else {
            (r.class & 0x7fff) | if r.cache_flush { 0x8000 } else { 0 }
        };
        self.buf.extend_from_slice(&class.to_be_bytes());
        self.buf.extend_from_slice(&r.ttl.to_be_bytes());
        let rdlen_at = self.buf.len();
        self.buf.extend_from_slice(&[0, 0]);
        encode_rdata(&mut self.buf, Some(&mut self.comp), &r.data);
        // Data longer than 65,535 bytes also makes the message longer than the limit, so it is
        // rolled back below; the length is only patched when it fits.
        if let Ok(n) = u16::try_from(self.buf.len() - rdlen_at - 2) {
            self.buf[rdlen_at..rdlen_at + 2].copy_from_slice(&n.to_be_bytes());
        }
        self.commit_or_rollback(section, len, arena, entries)
    }

    /// Number of items written to `section`.
    pub fn count(&self, section: Section) -> u16 {
        self.counts[section as usize]
    }

    /// Bytes written so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether nothing but the header has been written.
    pub fn is_empty(&self) -> bool {
        self.counts.iter().all(|&c| c == 0)
    }

    /// Sets or clears the TC bit.
    pub fn set_truncated(&mut self, truncated: bool) {
        if truncated {
            self.buf[2] |= 0x02;
        } else {
            self.buf[2] &= !0x02;
        }
    }

    /// Sets the RCODE.
    pub fn set_rcode(&mut self, rcode: Rcode) {
        self.buf[3] = (self.buf[3] & 0xf0) | (rcode.0 & 0x0f);
    }

    /// The finished message.
    pub fn finish(mut self) -> Vec<u8> {
        for (i, c) in self.counts.iter().enumerate() {
            self.buf[4 + 2 * i..6 + 2 * i].copy_from_slice(&c.to_be_bytes());
        }
        self.buf
    }
}

/// Checks TXT data: a sequence of length-prefixed strings that ends exactly at the end
/// (RFC 1035 §3.3.14); `allow_empty` accepts zero bytes.
pub fn txt_is_valid(data: &[u8], allow_empty: bool) -> bool {
    if data.is_empty() {
        return allow_empty;
    }
    let mut pos = 0;
    while pos < data.len() {
        pos += 1 + usize::from(data[pos]);
    }
    pos == data.len()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A small deterministic generator for tests (xorshift64*).
    pub(crate) struct TestRng(pub u64);

    impl TestRng {
        pub(crate) fn next_u64(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        pub(crate) fn below(&mut self, n: u64) -> u64 {
            self.next_u64() % n.max(1)
        }

        pub(crate) fn fill(&mut self, buf: &mut [u8]) {
            for b in buf {
                *b = self.next_u64() as u8;
            }
        }
    }

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    fn sample() -> Message {
        let host = n("host1.default.service.arpa.");
        let inst = n("Lamp (2)._hap._tcp.default.service.arpa.");
        Message {
            header: Header {
                id: 0x1234,
                response: true,
                authoritative: true,
                ..Header::default()
            },
            questions: vec![Question::new(n("_hap._tcp.default.service.arpa."), rtype::PTR)],
            answers: vec![
                Record::new(
                    n("_hap._tcp.default.service.arpa."),
                    120,
                    RData::Ptr(inst.clone()),
                ),
                Record {
                    cache_flush: true,
                    ..Record::new(
                        inst.clone(),
                        120,
                        RData::Srv(Srv {
                            priority: 1,
                            weight: 2,
                            port: 5683,
                            target: host.clone(),
                        }),
                    )
                },
                Record::new(inst.clone(), 4500, RData::Txt(b"\x05a=xyz\x01b".to_vec())),
            ],
            authorities: vec![Record::new(
                n("default.service.arpa."),
                10,
                RData::Soa(Soa {
                    mname: n("ns.default.service.arpa."),
                    rname: n("postmaster.default.service.arpa."),
                    serial: 1,
                    refresh: 2,
                    retry: 3,
                    expire: 4,
                    minimum: 5,
                }),
            )],
            additionals: vec![
                Record::new(host.clone(), 120, RData::Aaaa("fd00::1".parse().unwrap())),
                Record::new(host.clone(), 120, RData::A(Ipv4Addr::new(192, 168, 1, 2))),
                Record::new(
                    host.clone(),
                    120,
                    RData::Nsec(Nsec {
                        next: host.clone(),
                        types: vec![1, 28, 47, 300],
                    }),
                ),
                Record::new(
                    host.clone(),
                    120,
                    RData::Key(Key {
                        flags: 0x0201,
                        protocol: 3,
                        algorithm: 13,
                        public_key: vec![7; 64],
                    }),
                ),
                Record::new(
                    n("x.local."),
                    1,
                    RData::Unknown {
                        rtype: 99,
                        data: vec![1, 2, 3],
                    },
                ),
                Record::new(n("y.local."), 1, RData::Cname(n("z.local."))),
                Record::opt(
                    1232,
                    0x8000,
                    vec![
                        UpdateLease {
                            lease: 7200,
                            key_lease: Some(86400),
                        }
                        .to_option(),
                    ],
                ),
                Record {
                    class: class::ANY,
                    ..Record::new(
                        Name::root(),
                        0,
                        RData::Sig(Sig {
                            type_covered: 0,
                            algorithm: 13,
                            labels: 0,
                            original_ttl: 0,
                            expiration: 9,
                            inception: 8,
                            key_tag: 7,
                            signer: host.clone(),
                            signature: vec![5; 64],
                        }),
                    )
                },
            ],
        }
    }

    #[test]
    fn round_trip_and_compression() {
        let m = sample();
        let bytes = m.to_bytes().unwrap();
        let back = Message::parse(&bytes).unwrap();
        assert_eq!(back, m);
        // Compression: "default.service.arpa." is written in full once for the first name, and
        // again only where compression is not allowed (the SIG signer, the NSEC next name).
        let needle = b"\x07default\x07service\x04arpa\x00";
        let count = bytes.windows(needle.len()).filter(|w| w == needle).count();
        assert_eq!(count, 3);
        assert!(bytes.len() < 600);
    }

    #[test]
    fn header_flags() {
        let h = Header {
            id: 7,
            response: true,
            opcode: opcode::UPDATE,
            authoritative: false,
            truncated: true,
            recursion_desired: true,
            recursion_available: false,
            z: 0b101,
            rcode: Rcode::YXDOMAIN,
        };
        let bytes = Writer::new(&h, 512).finish();
        assert_eq!(Header::parse(&bytes).unwrap().0, h);
        assert_eq!(Rcode::YXDOMAIN.to_string(), "YXDOMAIN");
    }

    #[test]
    fn writer_limit_rolls_back() {
        // 12 header + 48 for the first record + 18 for the compressed third.
        let mut w = Writer::new(&Header::default(), 78);
        let r = Record::new(
            n("a-rather-long-name.example.local."),
            1,
            RData::A(Ipv4Addr::LOCALHOST),
        );
        w.record(Section::Answer, &r).unwrap();
        let len = w.len();
        assert_eq!(
            w.record(
                Section::Answer,
                &Record::new(n("other.zzz."), 1, RData::Txt(vec![9; 40]))
            ),
            Err(Error::NoSpace)
        );
        assert_eq!(w.len(), len);
        // The compression table was rolled back too: the next name compresses against the first.
        w.record(
            Section::Answer,
            &Record::new(n("b.example.local."), 1, RData::A(Ipv4Addr::LOCALHOST)),
        )
        .unwrap();
        assert_eq!(w.question(&Question::new(n("q."), 1)), Err(Error::BadOrder));
        let msg = Message::parse(&w.finish()).unwrap();
        assert_eq!(msg.answers.len(), 2);
        assert_eq!(msg.answers[1].name, n("b.example.local."));
    }

    #[test]
    fn pointer_loops_are_refused() {
        // A name that points at itself.
        let mut m = vec![0u8; 12];
        m[5] = 1; // one question
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(Message::parse(&m), Err(Error::BadPointer));
        // Two pointers bouncing between each other.
        let mut m = vec![0u8; 12];
        m[5] = 1;
        m.extend_from_slice(&[1, b'a', 0xc0, 16, 0xc0, 12, 0, 1, 0, 1]);
        assert!(Message::parse(&m).is_err());
        // A forward pointer.
        let mut m = vec![0u8; 12];
        m[5] = 1;
        m.extend_from_slice(&[0xc0, 20, 0, 1, 0, 1, 0, 0, 0]);
        assert_eq!(Message::parse(&m), Err(Error::BadPointer));
        // An extended label type.
        let mut m = vec![0u8; 12];
        m[5] = 1;
        m.extend_from_slice(&[0x41, 0, 0, 1, 0, 1]);
        assert_eq!(Message::parse(&m), Err(Error::BadName));
    }

    #[test]
    fn long_names_are_refused() {
        // 130 labels of one byte each make a 261-byte name.
        let mut m = vec![0u8; 12];
        m[5] = 1;
        for _ in 0..130 {
            m.extend_from_slice(&[1, b'x']);
        }
        m.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert_eq!(Message::parse(&m), Err(Error::BadName));
    }

    #[test]
    fn mdns_class_bits() {
        let m = Message {
            questions: vec![Question {
                unicast_response: true,
                ..Question::new(n("a.local."), rtype::ANY)
            }],
            answers: vec![Record {
                cache_flush: true,
                ..Record::new(n("a.local."), 120, RData::A(Ipv4Addr::LOCALHOST))
            }],
            ..Message::default()
        };
        let bytes = m.to_bytes().unwrap();
        let back = Message::parse(&bytes).unwrap();
        assert!(back.questions[0].unicast_response);
        assert_eq!(back.questions[0].qclass, class::IN);
        assert!(back.answers[0].cache_flush);
        assert_eq!(back.answers[0].class, class::IN);
    }

    #[test]
    fn update_lease() {
        let short = UpdateLease {
            lease: 30,
            key_lease: None,
        };
        assert_eq!(UpdateLease::find(&[short.to_option()]), Some(Ok(short)));
        assert_eq!(short.key_lease_or_lease(), 30);
        let bad = UpdateLease {
            lease: 40,
            key_lease: Some(30),
        };
        assert_eq!(UpdateLease::find(&[bad.to_option()]), Some(Err(Error::BadRdata)));
        assert_eq!(
            UpdateLease::find(&[EdnsOption {
                code: 2,
                data: vec![1, 2]
            }]),
            Some(Err(Error::BadRdata))
        );
        assert_eq!(
            UpdateLease::find(&[EdnsOption {
                code: 3,
                data: vec![]
            }]),
            None
        );
    }

    #[test]
    fn txt_validation() {
        assert!(txt_is_valid(b"\x03abc\x00", false));
        assert!(!txt_is_valid(b"\x04abc", false));
        assert!(!txt_is_valid(b"", false));
        assert!(txt_is_valid(b"", true));
    }

    #[test]
    fn truncations_never_panic() {
        let bytes = sample().to_bytes().unwrap();
        for len in 0..bytes.len() {
            let _ = Message::parse(&bytes[..len]);
        }
        assert!(Message::parse(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn random_input_never_panics() {
        let mut rng = TestRng(0x9e37_79b9_7f4a_7c15);
        let base = sample().to_bytes().unwrap();
        for round in 0..20_000 {
            let mut m = if round % 2 == 0 {
                let mut v = vec![0u8; rng.below(300) as usize];
                rng.fill(&mut v);
                v
            } else {
                base.clone()
            };
            // Flip a few bytes.
            for _ in 0..rng.below(8) {
                if !m.is_empty() {
                    let i = rng.below(m.len() as u64) as usize;
                    m[i] = rng.next_u64() as u8;
                }
            }
            if let Ok(parsed) = Message::parse(&m) {
                // Whatever parses can be written and read back.
                if let Ok(bytes) = parsed.to_bytes() {
                    let again = Message::parse(&bytes).unwrap();
                    assert_eq!(again.questions.len(), parsed.questions.len());
                }
            }
        }
    }
}
