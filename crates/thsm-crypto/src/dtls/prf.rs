//! The TLS 1.2 pseudorandom function with SHA-256 (RFC 5246 section 5).

use crate::hash::HmacSha256;

/// Fills `out` with P_SHA256(secret, label ‖ seed), the seed given in parts.
pub(crate) fn prf(secret: &[u8], label: &[u8], seed: &[&[u8]], out: &mut [u8]) {
    let keyed = HmacSha256::new(secret);
    // A(1) = HMAC(secret, label ‖ seed).
    let mut a = {
        let mut mac = keyed.clone();
        mac.update(label);
        for part in seed {
            mac.update(part);
        }
        mac.finalize()
    };
    for chunk in out.chunks_mut(32) {
        let mut mac = keyed.clone();
        mac.update(&a);
        mac.update(label);
        for part in seed {
            mac.update(part);
        }
        let block = mac.finalize();
        chunk.copy_from_slice(&block[..chunk.len()]);
        let mut next = keyed.clone();
        next.update(&a);
        a = next.finalize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::hex;

    // The TLS 1.2 PRF (SHA-256) test vector published on the IETF TLS list.
    #[test]
    fn tls12_prf_sha256_vector() {
        let mut out = [0u8; 100];
        prf(
            &hex("9bbe436ba940f017b17652849a71db35"),
            b"test label",
            &[&hex("a0ba9f936cda311827a6f796ffd5198c")],
            &mut out,
        );
        assert_eq!(
            out.to_vec(),
            hex(
                "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af\
                 0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187\
                 347b66"
            )
        );
    }
}
