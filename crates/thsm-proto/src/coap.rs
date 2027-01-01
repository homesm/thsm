//! CoAP messages (RFC 7252) as Thread's management protocol (TMF) and MeshCoP use them:
//! confirmable and non-confirmable requests, piggy-backed and separate responses, tokens,
//! Uri-Path, Content-Format and Uri-Query options, payload.

use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Type {
    Confirmable,
    NonConfirmable,
    Ack,
    Reset,
}

impl Type {
    fn bits(self) -> u8 {
        match self {
            Type::Confirmable => 0,
            Type::NonConfirmable => 1,
            Type::Ack => 2,
            Type::Reset => 3,
        }
    }
    fn from_bits(b: u8) -> Self {
        match b & 3 {
            0 => Type::Confirmable,
            1 => Type::NonConfirmable,
            2 => Type::Ack,
            _ => Type::Reset,
        }
    }
}

/// Codes: class.detail as one byte.
pub mod code {
    pub const EMPTY: u8 = 0x00;
    pub const GET: u8 = 0x01;
    pub const POST: u8 = 0x02;
    pub const PUT: u8 = 0x03;
    pub const DELETE: u8 = 0x04;
    pub const CREATED: u8 = 0x41;
    pub const DELETED: u8 = 0x42;
    pub const VALID: u8 = 0x43;
    pub const CHANGED: u8 = 0x44;
    pub const CONTENT: u8 = 0x45;
    pub const BAD_REQUEST: u8 = 0x80;
    pub const UNAUTHORIZED: u8 = 0x81;
    pub const BAD_OPTION: u8 = 0x82;
    pub const FORBIDDEN: u8 = 0x83;
    pub const NOT_FOUND: u8 = 0x84;
    pub const METHOD_NOT_ALLOWED: u8 = 0x85;
    pub const NOT_ACCEPTABLE: u8 = 0x86;
    pub const REQUEST_TOO_LARGE: u8 = 0x8d;
    pub const INTERNAL_ERROR: u8 = 0xa0;
    pub const NOT_IMPLEMENTED: u8 = 0xa1;
    pub const SERVICE_UNAVAILABLE: u8 = 0xa3;

    pub fn is_request(c: u8) -> bool {
        (1..=31).contains(&c)
    }
    pub fn is_response(c: u8) -> bool {
        c >= 0x40
    }
}

pub mod option {
    pub const IF_MATCH: u16 = 1;
    pub const URI_HOST: u16 = 3;
    pub const ETAG: u16 = 4;
    pub const OBSERVE: u16 = 6;
    pub const URI_PORT: u16 = 7;
    pub const URI_PATH: u16 = 11;
    pub const CONTENT_FORMAT: u16 = 12;
    pub const MAX_AGE: u16 = 14;
    pub const URI_QUERY: u16 = 15;
    pub const ACCEPT: u16 = 17;
    pub const BLOCK2: u16 = 23;
    pub const BLOCK1: u16 = 27;
    pub const SIZE1: u16 = 60;
}

/// Content-Format of Thread's TLV payloads (`application/octet-stream`).
pub const FORMAT_OCTET_STREAM: u16 = 42;

/// Default CoAP transmission parameters (RFC 7252 §4.8), as OpenThread uses them.
pub const ACK_TIMEOUT_MS: u64 = 2000;
pub const ACK_RANDOM_FACTOR_NUM: u64 = 3;
pub const ACK_RANDOM_FACTOR_DEN: u64 = 2;
pub const MAX_RETRANSMIT: u8 = 4;
/// How long a message ID is remembered for de-duplication (EXCHANGE_LIFETIME), ms.
pub const EXCHANGE_LIFETIME_MS: u64 = 247_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Truncated,
    Malformed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "truncated CoAP message",
            Error::Malformed => "malformed CoAP message",
        })
    }
}

impl std::error::Error for Error {}

/// A CoAP message. Options are kept sorted by number.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Message {
    pub kind: Type,
    pub code: u8,
    pub message_id: u16,
    /// 0 to 8 bytes.
    pub token: Vec<u8>,
    pub options: Vec<(u16, Vec<u8>)>,
    pub payload: Vec<u8>,
}

/// At most this many options are read from a message.
pub const MAX_OPTIONS: usize = 16;

impl Message {
    pub fn new(kind: Type, code: u8, message_id: u16, token: &[u8]) -> Self {
        Message {
            kind,
            code,
            message_id,
            token: token.to_vec(),
            options: Vec::new(),
            payload: Vec::new(),
        }
    }

    /// A confirmable POST to a Uri-Path such as `a/as`, with TLV payload.
    pub fn post(confirmable: bool, message_id: u16, token: &[u8], path: &str, payload: Vec<u8>) -> Self {
        let kind = if confirmable {
            Type::Confirmable
        } else {
            Type::NonConfirmable
        };
        let mut m = Message::new(kind, code::POST, message_id, token);
        m.set_path(path);
        if !payload.is_empty() {
            m.payload = payload;
        }
        m
    }

    /// The response to `req`: piggy-backed on an ACK for a confirmable request, otherwise a
    /// non-confirmable message with a new message ID.
    pub fn response_to(req: &Message, code: u8, new_message_id: u16) -> Self {
        let (kind, id) = match req.kind {
            Type::Confirmable => (Type::Ack, req.message_id),
            _ => (Type::NonConfirmable, new_message_id),
        };
        Message::new(kind, code, id, &req.token)
    }

    /// An empty ACK for a confirmable message (a separate response follows).
    pub fn empty_ack(message_id: u16) -> Self {
        Message::new(Type::Ack, code::EMPTY, message_id, &[])
    }

    pub fn add_option(&mut self, number: u16, value: &[u8]) {
        let pos = self
            .options
            .iter()
            .position(|(n, _)| *n > number)
            .unwrap_or(self.options.len());
        self.options.insert(pos, (number, value.to_vec()));
    }

    pub fn set_path(&mut self, path: &str) {
        self.options.retain(|(n, _)| *n != option::URI_PATH);
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            self.add_option(option::URI_PATH, seg.as_bytes());
        }
    }

    /// The Uri-Path joined with `/`.
    pub fn path(&self) -> String {
        let segs: Vec<String> = self
            .options
            .iter()
            .filter(|(n, _)| *n == option::URI_PATH)
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .collect();
        segs.join("/")
    }

    pub fn option(&self, number: u16) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|(n, _)| *n == number)
            .map(|(_, v)| v.as_slice())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.payload.len());
        let tkl = self.token.len().min(8) as u8;
        out.push((1 << 6) | (self.kind.bits() << 4) | tkl);
        out.push(self.code);
        out.extend_from_slice(&self.message_id.to_be_bytes());
        out.extend_from_slice(&self.token[..usize::from(tkl)]);
        let mut prev = 0u16;
        for (n, v) in &self.options {
            let delta = n - prev;
            prev = *n;
            let (dn, dext) = nibble(u32::from(delta));
            let (ln, lext) = nibble(v.len() as u32);
            out.push((dn << 4) | ln);
            out.extend_from_slice(&dext);
            out.extend_from_slice(&lext);
            out.extend_from_slice(v);
        }
        if !self.payload.is_empty() {
            out.push(0xff);
            out.extend_from_slice(&self.payload);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() < 4 {
            return Err(Error::Truncated);
        }
        if b[0] >> 6 != 1 {
            return Err(Error::Malformed);
        }
        let kind = Type::from_bits(b[0] >> 4);
        let tkl = usize::from(b[0] & 0x0f);
        if tkl > 8 {
            return Err(Error::Malformed);
        }
        let code = b[1];
        let message_id = u16::from_be_bytes([b[2], b[3]]);
        let token = b.get(4..4 + tkl).ok_or(Error::Truncated)?.to_vec();
        let mut i = 4 + tkl;
        let mut options = Vec::new();
        let mut number = 0u32;
        let mut payload = Vec::new();
        while i < b.len() {
            if b[i] == 0xff {
                if i + 1 == b.len() {
                    return Err(Error::Malformed);
                }
                payload = b[i + 1..].to_vec();
                break;
            }
            let dn = b[i] >> 4;
            let ln = b[i] & 0x0f;
            i += 1;
            let delta = read_ext(dn, b, &mut i)?;
            let len = read_ext(ln, b, &mut i)? as usize;
            number += delta;
            if number > u32::from(u16::MAX) {
                return Err(Error::Malformed);
            }
            let v = b.get(i..i + len).ok_or(Error::Truncated)?;
            i += len;
            if options.len() >= MAX_OPTIONS {
                return Err(Error::Malformed);
            }
            options.push((number as u16, v.to_vec()));
        }
        Ok(Message {
            kind,
            code,
            message_id,
            token,
            options,
            payload,
        })
    }
}

fn nibble(v: u32) -> (u8, Vec<u8>) {
    if v < 13 {
        (v as u8, vec![])
    } else if v < 269 {
        (13, vec![(v - 13) as u8])
    } else {
        (14, ((v - 269) as u16).to_be_bytes().to_vec())
    }
}

fn read_ext(n: u8, b: &[u8], i: &mut usize) -> Result<u32, Error> {
    match n {
        0..=12 => Ok(u32::from(n)),
        13 => {
            let v = *b.get(*i).ok_or(Error::Truncated)?;
            *i += 1;
            Ok(u32::from(v) + 13)
        }
        14 => {
            let v = b.get(*i..*i + 2).ok_or(Error::Truncated)?;
            *i += 2;
            Ok(u32::from(u16::from_be_bytes([v[0], v[1]])) + 269)
        }
        _ => Err(Error::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_tmf_request() {
        let mut m = Message::post(true, 0x1234, &[1, 2], "a/as", vec![0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        m.add_option(option::CONTENT_FORMAT, &[]);
        let e = m.encode();
        let d = Message::decode(&e).unwrap();
        assert_eq!(d, m);
        assert_eq!(d.path(), "a/as");
        let r = Message::response_to(&d, code::CHANGED, 9);
        assert_eq!(
            (r.kind, r.message_id, r.token.as_slice()),
            (Type::Ack, 0x1234, &[1u8, 2][..])
        );
    }

    #[test]
    fn long_options_and_garbage() {
        let mut m = Message::new(Type::NonConfirmable, code::GET, 1, &[]);
        m.add_option(option::URI_QUERY, &[b'x'; 300]);
        m.add_option(option::SIZE1, &[1]);
        let d = Message::decode(&m.encode()).unwrap();
        assert_eq!(d, m);
        let e = m.encode();
        for n in 0..e.len() {
            let _ = Message::decode(&e[..n]);
        }
        assert!(Message::decode(&[0x40, 1, 0, 0, 0xff]).is_err());
    }
}
