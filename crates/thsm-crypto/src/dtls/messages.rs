//! Handshake messages of `TLS_ECJPAKE_WITH_AES_128_CCM_8`, as mbedTLS writes and accepts
//! them: hellos with their extensions, HelloVerifyRequest, and the constants.

use super::reassembly::{HS_HEADER_LEN, put_header};
use crate::codec::Reader;

pub(crate) const HELLO_REQUEST: u8 = 0;
pub(crate) const CLIENT_HELLO: u8 = 1;
pub(crate) const SERVER_HELLO: u8 = 2;
pub(crate) const HELLO_VERIFY_REQUEST: u8 = 3;
pub(crate) const SERVER_KEY_EXCHANGE: u8 = 12;
pub(crate) const SERVER_HELLO_DONE: u8 = 14;
pub(crate) const CLIENT_KEY_EXCHANGE: u8 = 16;
pub(crate) const FINISHED: u8 = 20;

pub(crate) const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
pub(crate) const EXT_EC_POINT_FORMATS: u16 = 0x000b;
pub(crate) const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
pub(crate) const EXT_ECJPAKE_KKPP: u16 = 0x0100;
pub(crate) const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

/// TLS_ECJPAKE_WITH_AES_128_CCM_8.
pub(crate) const CIPHER_SUITE: u16 = 0xc0ff;
/// TLS_EMPTY_RENEGOTIATION_INFO_SCSV, which mbedTLS clients always offer.
pub(crate) const RENEGOTIATION_SCSV: u16 = 0x00ff;
/// The named group secp256r1.
pub(crate) const SECP256R1: u16 = 23;
/// The uncompressed point format.
pub(crate) const UNCOMPRESSED: u8 = 0;

/// DTLS 1.0 as a version number (older versions are numerically larger).
pub(crate) const DTLS_1_0: u16 = 0xfeff;
/// DTLS 1.2.
pub(crate) const DTLS_1_2: u16 = 0xfefd;

pub(crate) mod alert {
    pub(crate) const WARNING: u8 = 1;
    pub(crate) const FATAL: u8 = 2;

    pub(crate) const CLOSE_NOTIFY: u8 = 0;
    pub(crate) const UNEXPECTED_MESSAGE: u8 = 10;
    pub(crate) const BAD_RECORD_MAC: u8 = 20;
    pub(crate) const HANDSHAKE_FAILURE: u8 = 40;
    pub(crate) const ILLEGAL_PARAMETER: u8 = 47;
    pub(crate) const DECODE_ERROR: u8 = 50;
    pub(crate) const DECRYPT_ERROR: u8 = 51;
    pub(crate) const PROTOCOL_VERSION: u8 = 70;
    pub(crate) const INTERNAL_ERROR: u8 = 80;
    pub(crate) const NO_RENEGOTIATION: u8 = 100;
    pub(crate) const UNSUPPORTED_EXTENSION: u8 = 110;
}

/// A whole handshake message: header (one fragment) and body.
pub(crate) fn handshake_message(msg_type: u8, seq: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HS_HEADER_LEN + body.len());
    put_header(&mut out, msg_type, seq, body.len() as u32);
    out.extend_from_slice(body);
    out
}

fn put_extension(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

/// The part of our ClientHello after the cookie: cipher suites, compression methods and
/// extensions in mbedTLS's order (supported_groups, ec_point_formats, ecjpake_kkpp,
/// extended_master_secret).
pub(crate) fn client_hello_tail(kkpp: &[u8], offer_ems: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + kkpp.len() + 24);
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
    out.extend_from_slice(&RENEGOTIATION_SCSV.to_be_bytes());
    out.extend_from_slice(&[1, 0]);
    let mut ext = Vec::with_capacity(kkpp.len() + 24);
    put_extension(&mut ext, EXT_SUPPORTED_GROUPS, &[0, 2, 0, SECP256R1 as u8]);
    put_extension(&mut ext, EXT_EC_POINT_FORMATS, &[1, UNCOMPRESSED]);
    put_extension(&mut ext, EXT_ECJPAKE_KKPP, kkpp);
    if offer_ems {
        put_extension(&mut ext, EXT_EXTENDED_MASTER_SECRET, &[]);
    }
    out.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    out.extend_from_slice(&ext);
    out
}

/// A ClientHello body: version, random, an empty session ID, the cookie, then `tail`.
pub(crate) fn client_hello_body(random: &[u8; 32], cookie: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36 + cookie.len() + tail.len());
    out.extend_from_slice(&DTLS_1_2.to_be_bytes());
    out.extend_from_slice(random);
    out.push(0);
    out.push(cookie.len() as u8);
    out.extend_from_slice(cookie);
    out.extend_from_slice(tail);
    out
}

/// A ClientHello's fields.
pub(crate) struct ClientHello<'a> {
    pub(crate) version: u16,
    pub(crate) random: [u8; 32],
    pub(crate) cookie: &'a [u8],
    pub(crate) cipher_suites: &'a [u8],
    pub(crate) extensions: &'a [u8],
}

/// Parses a ClientHello body; `None` if it is malformed.
pub(crate) fn parse_client_hello(body: &[u8]) -> Option<ClientHello<'_>> {
    let mut r = Reader::new(body);
    let version = r.u16()?;
    let random = r.array::<32>()?;
    let session_id = r.vec8()?;
    if session_id.len() > 32 {
        return None;
    }
    let cookie = r.vec8()?;
    let cipher_suites = r.vec16()?;
    if cipher_suites.is_empty() || !cipher_suites.len().is_multiple_of(2) {
        return None;
    }
    let compression = r.vec8()?;
    if compression.is_empty() {
        return None;
    }
    let extensions = if r.is_empty() { &[][..] } else { r.vec16()? };
    if !r.is_empty() {
        return None;
    }
    Some(ClientHello {
        version,
        random,
        cookie,
        cipher_suites,
        extensions,
    })
}

/// A ServerHello's fields.
pub(crate) struct ServerHello<'a> {
    pub(crate) version: u16,
    pub(crate) random: [u8; 32],
    pub(crate) cipher_suite: u16,
    pub(crate) compression: u8,
    pub(crate) extensions: &'a [u8],
}

/// Parses a ServerHello body; `None` if it is malformed.
pub(crate) fn parse_server_hello(body: &[u8]) -> Option<ServerHello<'_>> {
    let mut r = Reader::new(body);
    let version = r.u16()?;
    let random = r.array::<32>()?;
    let session_id = r.vec8()?;
    if session_id.len() > 32 {
        return None;
    }
    let cipher_suite = r.u16()?;
    let compression = r.u8()?;
    let extensions = if r.is_empty() { &[][..] } else { r.vec16()? };
    if !r.is_empty() {
        return None;
    }
    Some(ServerHello {
        version,
        random,
        cipher_suite,
        compression,
        extensions,
    })
}

/// The extensions a ServerHello carries.
pub(crate) struct ServerExtensions<'a> {
    pub(crate) renegotiation_info: bool,
    pub(crate) extended_master_secret: bool,
    pub(crate) point_formats: bool,
    pub(crate) kkpp: &'a [u8],
}

/// A ServerHello body: version, random, a 32-byte session ID, the suite, no compression,
/// and the extensions in mbedTLS's order (renegotiation_info, extended_master_secret,
/// ec_point_formats, ecjpake_kkpp).
pub(crate) fn server_hello_body(
    random: &[u8; 32],
    session_id: &[u8; 32],
    ext: &ServerExtensions<'_>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(100 + ext.kkpp.len());
    out.extend_from_slice(&DTLS_1_2.to_be_bytes());
    out.extend_from_slice(random);
    out.push(32);
    out.extend_from_slice(session_id);
    out.extend_from_slice(&CIPHER_SUITE.to_be_bytes());
    out.push(0);
    let mut e = Vec::with_capacity(32 + ext.kkpp.len());
    if ext.renegotiation_info {
        put_extension(&mut e, EXT_RENEGOTIATION_INFO, &[0]);
    }
    if ext.extended_master_secret {
        put_extension(&mut e, EXT_EXTENDED_MASTER_SECRET, &[]);
    }
    if ext.point_formats {
        put_extension(&mut e, EXT_EC_POINT_FORMATS, &[1, UNCOMPRESSED]);
    }
    put_extension(&mut e, EXT_ECJPAKE_KKPP, ext.kkpp);
    out.extend_from_slice(&(e.len() as u16).to_be_bytes());
    out.extend_from_slice(&e);
    out
}

/// A HelloVerifyRequest body.
pub(crate) fn hello_verify_request_body(cookie: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + cookie.len());
    out.extend_from_slice(&DTLS_1_2.to_be_bytes());
    out.push(cookie.len() as u8);
    out.extend_from_slice(cookie);
    out
}

/// Calls `f` with each extension's type and body. A malformed list or a type seen twice is a
/// decode error.
pub(crate) fn for_each_extension<'a>(
    list: &'a [u8],
    mut f: impl FnMut(u16, &'a [u8]) -> Result<(), u8>,
) -> Result<(), u8> {
    let mut r = Reader::new(list);
    // Types already seen; a ClientHello has a handful of extensions, so a small list will do.
    let mut seen: Vec<u16> = Vec::new();
    while !r.is_empty() {
        let ext_type = r.u16().ok_or(alert::DECODE_ERROR)?;
        let body = r.vec16().ok_or(alert::DECODE_ERROR)?;
        if seen.contains(&ext_type) || seen.len() >= 64 {
            return Err(alert::DECODE_ERROR);
        }
        seen.push(ext_type);
        f(ext_type, body)?;
    }
    Ok(())
}

/// Whether a list of 16-bit values (cipher suites, named groups) contains `value`.
pub(crate) fn list16_contains(list: &[u8], value: u16) -> bool {
    list.as_chunks::<2>()
        .0
        .iter()
        .any(|pair| u16::from_be_bytes(*pair) == value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_round_trip() {
        let tail = client_hello_tail(&[9; 330], true);
        let body = client_hello_body(&[5; 32], &[1, 2, 3], &tail);
        let ch = parse_client_hello(&body).unwrap();
        assert_eq!(ch.version, DTLS_1_2);
        assert_eq!(ch.random, [5; 32]);
        assert_eq!(ch.cookie, &[1, 2, 3]);
        assert!(list16_contains(ch.cipher_suites, CIPHER_SUITE));
        assert!(list16_contains(ch.cipher_suites, RENEGOTIATION_SCSV));
        let mut types = Vec::new();
        for_each_extension(ch.extensions, |t, b| {
            types.push((t, b.len()));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            types,
            [
                (EXT_SUPPORTED_GROUPS, 4),
                (EXT_EC_POINT_FORMATS, 2),
                (EXT_ECJPAKE_KKPP, 330),
                (EXT_EXTENDED_MASTER_SECRET, 0)
            ]
        );
        // Truncated or padded bodies do not parse.
        assert!(parse_client_hello(&body[..body.len() - 1]).is_none());
        let mut longer = body.clone();
        longer.push(0);
        assert!(parse_client_hello(&longer).is_none());
    }

    #[test]
    fn duplicate_extensions_are_rejected() {
        let mut list = Vec::new();
        put_extension(&mut list, EXT_EXTENDED_MASTER_SECRET, &[]);
        put_extension(&mut list, EXT_EXTENDED_MASTER_SECRET, &[]);
        assert_eq!(for_each_extension(&list, |_, _| Ok(())), Err(alert::DECODE_ERROR));
        assert_eq!(
            for_each_extension(&[0, 1, 0], |_, _| Ok(())),
            Err(alert::DECODE_ERROR)
        );
    }

    #[test]
    fn server_hello_round_trip() {
        let ext = ServerExtensions {
            renegotiation_info: true,
            extended_master_secret: false,
            point_formats: true,
            kkpp: &[7; 330],
        };
        let body = server_hello_body(&[3; 32], &[4; 32], &ext);
        let sh = parse_server_hello(&body).unwrap();
        assert_eq!(
            (sh.version, sh.cipher_suite, sh.compression),
            (DTLS_1_2, CIPHER_SUITE, 0)
        );
        assert_eq!(sh.random, [3; 32]);
        let mut types = Vec::new();
        for_each_extension(sh.extensions, |t, _| {
            types.push(t);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            types,
            [EXT_RENEGOTIATION_INFO, EXT_EC_POINT_FORMATS, EXT_ECJPAKE_KKPP]
        );
    }
}
