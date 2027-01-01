//! Password hashes in HomeSM's format: `argon2id$m=8192,t=2,p=1$<salt hex>$<hash hex>`.

use argon2::{Algorithm, Argon2, Params, Version};

const M_KIB: u32 = 8 * 1024;
const T: u32 = 2;
const P: u32 = 1;
const HASH_LEN: usize = 32;

fn argon(m: u32, t: u32, p: u32) -> Option<Argon2<'static>> {
    // Bounds keep a crafted stored hash from asking for a huge amount of memory.
    if !(8..=64 * 1024).contains(&m) || !(1..=10).contains(&t) || !(1..=4).contains(&p) {
        return None;
    }
    let params = Params::new(m, t, p, Some(HASH_LEN)).ok()?;
    Some(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

pub fn hash(password: &str) -> Result<String, String> {
    let salt = crate::random::bytes::<16>();
    let a = argon(M_KIB, T, P).ok_or("argon2 parameters")?;
    let mut out = [0u8; HASH_LEN];
    a.hash_password_into(password.as_bytes(), &salt, &mut out)
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "argon2id$m={M_KIB},t={T},p={P}${}${}",
        thsm_proto::hex::encode(&salt),
        thsm_proto::hex::encode(&out)
    ))
}

pub fn verify(password: &str, stored: &str) -> bool {
    let mut it = stored.split('$');
    let (Some("argon2id"), Some(params), Some(salt), Some(hash), None) =
        (it.next(), it.next(), it.next(), it.next(), it.next())
    else {
        return false;
    };
    let (mut m, mut t, mut p) = (M_KIB, T, P);
    for kv in params.split(',') {
        match kv.split_once('=') {
            Some(("m", v)) => m = v.parse().unwrap_or(0),
            Some(("t", v)) => t = v.parse().unwrap_or(0),
            Some(("p", v)) => p = v.parse().unwrap_or(0),
            _ => return false,
        }
    }
    let (Some(salt), Some(hash)) = (thsm_proto::hex::decode(salt), thsm_proto::hex::decode(hash)) else {
        return false;
    };
    if hash.len() != HASH_LEN || salt.len() < 8 {
        return false;
    }
    let Some(a) = argon(m, t, p) else { return false };
    let mut out = [0u8; HASH_LEN];
    if a.hash_password_into(password.as_bytes(), &salt, &mut out)
        .is_err()
    {
        return false;
    }
    out.iter().zip(hash.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

#[cfg(test)]
mod tests {
    #[test]
    fn round_trip() {
        let h = super::hash("correct horse").unwrap();
        assert!(h.starts_with("argon2id$m=8192,t=2,p=1$"));
        assert!(super::verify("correct horse", &h));
        assert!(!super::verify("wrong", &h));
        assert!(!super::verify(
            "correct horse",
            "argon2id$m=99999999,t=2,p=1$00$00"
        ));
    }
}
