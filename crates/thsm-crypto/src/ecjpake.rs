//! EC-JPAKE on secp256r1 with SHA-256, as Thread's commissioning uses it inside the DTLS
//! handshake (draft-cragie-tls-ecjpake-01), byte-compatible with mbedTLS's `ecjpake.c`.
//!
//! The four messages:
//!
//! - round one (both sides, in the `ecjpake_kkpp` hello extension): two public keys, each
//!   with a Schnorr proof of its private key;
//! - round two (the server's in ServerKeyExchange, prefixed with the ECParameters of
//!   secp256r1; the client's in ClientKeyExchange, without them): one public key on the
//!   combined generator, with its proof;
//! - [`EcJpake::derive_secret`]: SHA-256 of the x coordinate of the shared point, the TLS
//!   premaster secret.
//!
//! Every received point is checked to be on the curve and not the identity; every received
//! scalar to be below the group order.

use crate::codec::Reader;
use crate::{Error, Random};
use p256::elliptic_curve::ops::{LinearCombination, Reduce};
use p256::elliptic_curve::point::AffineCoordinates;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::elliptic_curve::{Field, Group, PrimeField};
use p256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};

/// The longest password (the PSKc, a joiner's PSKd, an ephemeral key) accepted, in bytes.
pub const MAX_PASSWORD_LEN: usize = 64;

/// Length of an uncompressed SEC1 point on secp256r1.
const POINT_LEN: usize = 65;

/// TLS ECParameters for secp256r1: curve type `named_curve` (3), named curve 23.
pub(crate) const EC_PARAMETERS: [u8; 3] = [3, 0, 23];

/// How many times a random scalar is drawn before giving up (each draw fails with
/// probability below 2^-32, so this never happens with a working source).
const SCALAR_ATTEMPTS: usize = 16;

/// Which side of the exchange this is; the side names enter the proofs' hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The DTLS client (the commissioner or the joiner).
    Client,
    /// The DTLS server (the border agent or the commissioner).
    Server,
}

impl Role {
    fn id(self) -> &'static [u8] {
        match self {
            Role::Client => b"client",
            Role::Server => b"server",
        }
    }

    fn peer(self) -> Role {
        match self {
            Role::Client => Role::Server,
            Role::Server => Role::Client,
        }
    }
}

/// One side of an EC-JPAKE exchange. It holds four scalars and up to five points, about
/// 500 bytes; nothing grows.
pub struct EcJpake {
    role: Role,
    /// The password as a scalar (its big-endian value modulo the group order).
    secret: Scalar,
    x1: Scalar,
    x2: Scalar,
    pub1: AffinePoint,
    pub2: AffinePoint,
    peer1: Option<AffinePoint>,
    peer2: Option<AffinePoint>,
    peer_round_two: Option<AffinePoint>,
}

impl core::fmt::Debug for EcJpake {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EcJpake")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// The password's big-endian value modulo the group order.
pub(crate) fn password_scalar(password: &[u8]) -> Result<Scalar, Error> {
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(Error::InvalidInput);
    }
    let base = Scalar::from(256u32);
    let mut s = Scalar::ZERO;
    for &b in password {
        s = s * base + Scalar::from(u32::from(b));
    }
    if bool::from(s.is_zero()) {
        return Err(Error::InvalidInput);
    }
    Ok(s)
}

/// A uniformly random scalar in [1, n - 1].
fn random_scalar(rng: &mut dyn Random) -> Result<Scalar, Error> {
    for _ in 0..SCALAR_ATTEMPTS {
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes);
        let candidate: Option<Scalar> = Scalar::from_repr(FieldBytes::from(bytes)).into();
        if let Some(s) = candidate
            && !bool::from(s.is_zero())
        {
            return Ok(s);
        }
    }
    Err(Error::RandomUnavailable)
}

fn encode_point(p: &AffinePoint) -> Result<[u8; POINT_LEN], Error> {
    let encoded = p.to_sec1_point(false);
    <[u8; POINT_LEN]>::try_from(encoded.as_bytes()).map_err(|_| Error::InvalidPoint)
}

/// Reads a TLS ECPoint (a one-byte length, then the SEC1 encoding) and validates it.
fn read_point(r: &mut Reader<'_>) -> Result<(AffinePoint, [u8; POINT_LEN]), Error> {
    let data = r.vec8().ok_or(Error::Decode)?;
    match data {
        [] => Err(Error::Decode),
        // The identity's SEC1 encoding.
        [0] => Err(Error::InvalidPoint),
        [4, ..] if data.len() == POINT_LEN => {
            let point: AffinePoint = AffinePoint::from_sec1_bytes(data).map_err(|_| Error::InvalidPoint)?;
            if bool::from(point.is_identity()) {
                return Err(Error::InvalidPoint);
            }
            let mut bytes = [0u8; POINT_LEN];
            bytes.copy_from_slice(data);
            Ok((point, bytes))
        }
        // Compressed points and other formats are not used: both sides announce only the
        // uncompressed format.
        _ => Err(Error::Decode),
    }
}

fn write_point(out: &mut Vec<u8>, encoded: &[u8; POINT_LEN]) {
    out.push(POINT_LEN as u8);
    out.extend_from_slice(encoded);
}

/// The proof's challenge: SHA-256 of the generator, the commitment, the public key (each
/// with a 4-byte length) and the prover's name, modulo the group order.
fn challenge(g: &[u8; POINT_LEN], v: &[u8; POINT_LEN], x: &[u8; POINT_LEN], id: &[u8]) -> Scalar {
    let mut h = Sha256::new();
    for point in [g, v, x] {
        h.update((POINT_LEN as u32).to_be_bytes());
        h.update(point);
    }
    h.update((id.len() as u32).to_be_bytes());
    h.update(id);
    let digest: [u8; 32] = h.finalize().into();
    <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(digest))
}

/// Writes a Schnorr proof (ECSchnorrZKP: the commitment V, then r with a one-byte length)
/// that `x` is the private key of `big_x` on generator `g`.
fn write_proof(
    out: &mut Vec<u8>,
    g: &AffinePoint,
    x: &Scalar,
    big_x: &[u8; POINT_LEN],
    id: &[u8],
    rng: &mut dyn Random,
) -> Result<(), Error> {
    let g_bytes = encode_point(g)?;
    for _ in 0..SCALAR_ATTEMPTS {
        let v = random_scalar(rng)?;
        let commitment = (ProjectivePoint::from(*g) * v).to_affine();
        let v_bytes = encode_point(&commitment)?;
        let h = challenge(&g_bytes, &v_bytes, big_x, id);
        let r = v - *x * h;
        let r_bytes: [u8; 32] = r.to_repr().into();
        // r with leading zero bytes removed, as mbedTLS writes it; a zero r cannot be
        // written (a zero length is invalid), so draw again.
        let start = r_bytes.iter().position(|&b| b != 0);
        if let Some(start) = start {
            write_point(out, &v_bytes);
            let r_min = &r_bytes[start..];
            out.push(r_min.len() as u8);
            out.extend_from_slice(r_min);
            return Ok(());
        }
    }
    Err(Error::RandomUnavailable)
}

/// Reads a Schnorr proof for `big_x` on generator `g` and checks V == r·G + h·X.
fn read_proof(
    r: &mut Reader<'_>,
    g: &AffinePoint,
    big_x: &AffinePoint,
    big_x_bytes: &[u8; POINT_LEN],
    id: &[u8],
) -> Result<(), Error> {
    let (commitment, v_bytes) = read_point(r)?;
    let r_bytes = r.vec8().ok_or(Error::Decode)?;
    if r_bytes.is_empty() {
        return Err(Error::Decode);
    }
    let start = r_bytes.iter().position(|&b| b != 0).unwrap_or(r_bytes.len());
    let significant = &r_bytes[start..];
    if significant.len() > 32 {
        return Err(Error::InvalidScalar);
    }
    let mut padded = [0u8; 32];
    padded[32 - significant.len()..].copy_from_slice(significant);
    let r_scalar: Option<Scalar> = Scalar::from_repr(FieldBytes::from(padded)).into();
    let r_scalar = r_scalar.ok_or(Error::InvalidScalar)?;

    let g_bytes = encode_point(g)?;
    let h = challenge(&g_bytes, &v_bytes, big_x_bytes, id);
    let expected = ProjectivePoint::lincomb_vartime(&[
        (ProjectivePoint::from(*g), r_scalar),
        (ProjectivePoint::from(*big_x), h),
    ]);
    if expected == ProjectivePoint::from(commitment) {
        Ok(())
    } else {
        Err(Error::ProofFailed)
    }
}

/// Reads an ECJPAKEKeyKP: a public key and its proof on generator `g`.
fn read_key_with_proof(r: &mut Reader<'_>, g: &AffinePoint, id: &[u8]) -> Result<AffinePoint, Error> {
    let (point, bytes) = read_point(r)?;
    read_proof(r, g, &point, &bytes, id)?;
    Ok(point)
}

/// The sum of three points, which must not be the identity (it is used as a generator).
fn sum3(a: &AffinePoint, b: &AffinePoint, c: &AffinePoint) -> Result<AffinePoint, Error> {
    let sum = ProjectivePoint::from(*a) + ProjectivePoint::from(*b) + ProjectivePoint::from(*c);
    if bool::from(sum.is_identity()) {
        return Err(Error::InvalidPoint);
    }
    Ok(sum.to_affine())
}

impl EcJpake {
    /// Starts an exchange: draws the two private keys of round one.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] if the password is empty, longer than [`MAX_PASSWORD_LEN`],
    /// or zero modulo the group order.
    pub fn new(role: Role, password: &[u8], rng: &mut dyn Random) -> Result<Self, Error> {
        let secret = password_scalar(password)?;
        Self::with_secret(role, secret, rng)
    }

    pub(crate) fn with_secret(role: Role, secret: Scalar, rng: &mut dyn Random) -> Result<Self, Error> {
        let x1 = random_scalar(rng)?;
        let x2 = random_scalar(rng)?;
        Ok(Self::from_keys(role, secret, x1, x2))
    }

    fn from_keys(role: Role, secret: Scalar, x1: Scalar, x2: Scalar) -> Self {
        let pub1 = (ProjectivePoint::GENERATOR * x1).to_affine();
        let pub2 = (ProjectivePoint::GENERATOR * x2).to_affine();
        EcJpake {
            role,
            secret,
            x1,
            x2,
            pub1,
            pub2,
            peer1: None,
            peer2: None,
            peer_round_two: None,
        }
    }

    /// This side's role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Appends round one (ECJPAKEKeyKPPairList, 330 bytes in practice) to `out`.
    ///
    /// # Errors
    /// [`Error::RandomUnavailable`] if no usable nonce could be drawn.
    pub fn write_round_one(&self, out: &mut Vec<u8>, rng: &mut dyn Random) -> Result<(), Error> {
        let g = AffinePoint::GENERATOR;
        for (x, big_x) in [(&self.x1, &self.pub1), (&self.x2, &self.pub2)] {
            let bytes = encode_point(big_x)?;
            write_point(out, &bytes);
            write_proof(out, &g, x, &bytes, self.role.id(), rng)?;
        }
        Ok(())
    }

    /// Reads and verifies the peer's round one.
    ///
    /// # Errors
    /// [`Error::Decode`] for a malformed message or trailing bytes, [`Error::InvalidPoint`]
    /// for a point off the curve or the identity, [`Error::InvalidScalar`],
    /// [`Error::ProofFailed`] for a proof that does not verify.
    pub fn read_round_one(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut r = Reader::new(data);
        let g = AffinePoint::GENERATOR;
        let id = self.role.peer().id();
        let peer1 = read_key_with_proof(&mut r, &g, id)?;
        let peer2 = read_key_with_proof(&mut r, &g, id)?;
        if !r.is_empty() {
            return Err(Error::Decode);
        }
        self.peer1 = Some(peer1);
        self.peer2 = Some(peer2);
        Ok(())
    }

    /// Appends round two to `out`: for the server, the ECParameters of secp256r1 followed
    /// by the key and proof (ServerECJPAKEParams); for the client, the key and proof only.
    ///
    /// # Errors
    /// [`Error::InvalidState`] before the peer's round one was read.
    pub fn write_round_two(&self, out: &mut Vec<u8>, rng: &mut dyn Random) -> Result<(), Error> {
        let (Some(peer1), Some(peer2)) = (&self.peer1, &self.peer2) else {
            return Err(Error::InvalidState);
        };
        // Client: GA = X1 + X3 + X4, xs = x2·s. Server: GB = X3 + X1 + X2, xs = x4·s.
        let g = sum3(peer1, peer2, &self.pub1)?;
        let x = self.x2 * self.secret;
        let big_x = (ProjectivePoint::from(g) * x).to_affine();
        let bytes = encode_point(&big_x)?;
        if self.role == Role::Server {
            out.extend_from_slice(&EC_PARAMETERS);
        }
        write_point(out, &bytes);
        write_proof(out, &g, &x, &bytes, self.role.id(), rng)
    }

    /// Reads and verifies the peer's round two (with the ECParameters prefix when this side
    /// is the client).
    ///
    /// # Errors
    /// As [`EcJpake::read_round_one`]; [`Error::Decode`] also for ECParameters other than
    /// named curve secp256r1; [`Error::InvalidState`] before the peer's round one.
    pub fn read_round_two(&mut self, data: &[u8]) -> Result<(), Error> {
        let Some(peer1) = &self.peer1 else {
            return Err(Error::InvalidState);
        };
        let g = sum3(&self.pub1, &self.pub2, peer1)?;
        let mut r = Reader::new(data);
        if self.role == Role::Client {
            let params = r.array::<3>().ok_or(Error::Decode)?;
            if params != EC_PARAMETERS {
                return Err(Error::Decode);
            }
        }
        let point = read_key_with_proof(&mut r, &g, self.role.peer().id())?;
        if !r.is_empty() {
            return Err(Error::Decode);
        }
        self.peer_round_two = Some(point);
        Ok(())
    }

    /// The premaster secret: SHA-256 of the x coordinate of K = (Xp − X4·x2·s)·x2, as
    /// `mbedtls_ecjpake_derive_secret` computes it.
    ///
    /// # Errors
    /// [`Error::InvalidState`] before the peer's round two; [`Error::InvalidPoint`] if K
    /// would be the identity.
    pub fn derive_secret(&self) -> Result<[u8; 32], Error> {
        let (Some(peer2), Some(round_two)) = (&self.peer2, &self.peer_round_two) else {
            return Err(Error::InvalidState);
        };
        let t = ProjectivePoint::from(*round_two) - ProjectivePoint::from(*peer2) * (self.x2 * self.secret);
        if bool::from(t.is_identity()) {
            return Err(Error::InvalidPoint);
        }
        let k = (t * self.x2).to_affine();
        if bool::from(k.is_identity()) {
            return Err(Error::InvalidPoint);
        }
        Ok(Sha256::digest(k.x()).into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestRandom;
    use crate::codec::hex;

    // mbedTLS library/ecjpake.c self-test vectors.
    const PASSWORD: &str = "7468726561646a70616b6574657374";
    const X1: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f21";
    const X2: &str = "6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f81";
    const X3: &str = "6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f81";
    const X4: &str = "c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe1";
    const CLI_ONE: &str = "\
        4104accf0106ef858fa2d919331346805a78b58bbad0b844e5c7892879146187dd2666ada781bb7f111372251a891062\
        1f634df128ac48e381fd6ef9060731f694a441041dd0bd5d4566c9bed9ce7de701b5e82e08e84b730466018ab903c79e\
        b982172236c0c1728ae4bf73610d34de44246ef3d9c05a2236fb66a6583d7449308babce2072fe16662992e9235c2500\
        2f11b15087b82738e03c945bf7a2995dda1e98345841047ea6e3a4487037a9e0dbd79262b2cc273e779930fc18409ac5\
        361c5fe669d702e147790aeb4ce7fd6575ab0f6c7fd1c335939aa863ba37ec91b7e32bb013bb2b4104a49558d32ed1eb\
        fc1816af4ff09b55fcb4ca47b2a02d1e7caf1179ea3fe1395b22b861964016fabaf72c975695d93d4df0e5197fe9f040\
        634ed59764937787be20bc4deebbf9b8d60a335f046ca3aa941e45864c7cadef9cf75b3d8b010e443ef0";
    const SRV_ONE: &str = "\
        41047ea6e3a4487037a9e0dbd79262b2cc273e779930fc18409ac5361c5fe669d702e147790aeb4ce7fd6575ab0f6c7f\
        d1c335939aa863ba37ec91b7e32bb013bb2b410409f85b3d20ebd7885ce464c08d056d6428fe4dd9287aa365f131f436\
        0ff386d846898bc4b41583c2a5197f65d78742746c12a5ec0a4ffe2f270a750a1d8fb51620934d74eb43e54df424fd96\
        306c0117bf131afabf90a9d33d1198d905193735144104190a07700ffa4be6ae1d79ee0f06aeb544cd5addaabedf70f8\
        623321332c54f355f0fbfec783ed359e5d0bf7377a0fc4ea7ace473c9c112b41ccd41ac56a56124104360a1cea33fce6\
        41156458e0a4eac219e96831e6aebc88b3f3752f93a0281d1bf1fb106051db9694a8d6e862a5ef1324a3d9e27894f1ee\
        4f7c59199965a8dd4a2091847d2d22df3ee55faa2a3fb33fd2d1e055a07a7c61ecfb8d80ec00c2c9eb12";
    const SRV_TWO: &str = "\
        03001741040fb22b1d5d1123e0ef9feb9d8a2e590a1f4d7ced2c2b06586e8f2a16d4eb2fda4328a20b07d8fd667654ca\
        18c54e32a333a0845451e926ee8804fd7af0aaa7a641045516ea3e54a0d5d8b2ce786b38d383370029a5dbe4459c9dd6\
        01b408a24ae6465c8ac905b9eb03b5d3691c139ef83f1cd4200f6c9cd4ec392218a59ed243d3c820ff724a9a70b88cb8\
        6f20b434c6865aa1cd7906dd7c9bce3525f508276f26836c";
    const CLI_TWO: &str = "\
        410469d54ee85e90ce3f1246742de507e939e81d1dc1c5cb988b58c310c9fdd9524d93720b45541c83ee8841191da7ce\
        d86e3312d43623c1d63e74989aba4affd1ee4104077e8c31e20e6bedb760c13593e69f15be85c27d68cd09ccb8c41836\
        08917c5c3d409fac39fefee82f7292d36f0d23e055913f45a52b85dd8a2052e9e129bb4d200f011f19483535a6e89a58\
        0c9b0003baf21462ece91a82cc38dbdcae60d9c54c";
    const PMS: &str = "f3d47f599844db92a569bbe7981e39d931fd743bf22e98f9b438f719d3c4f351";

    fn scalar(h: &str) -> Scalar {
        let bytes: [u8; 32] = hex(h).try_into().unwrap();
        Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(bytes))).unwrap()
    }

    fn fixed(role: Role, a: &str, b: &str) -> EcJpake {
        EcJpake::from_keys(
            role,
            password_scalar(&hex(PASSWORD)).unwrap(),
            scalar(a),
            scalar(b),
        )
    }

    /// The public keys of a round-one message, at their fixed offsets (each key is followed
    /// by a 65-byte commitment and r with its length byte).
    fn round_one_points(msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut r = Reader::new(msg);
        let a = read_point(&mut r).unwrap().1.to_vec();
        read_point(&mut r).unwrap();
        r.vec8().unwrap();
        let b = read_point(&mut r).unwrap().1.to_vec();
        (a, b)
    }

    #[test]
    fn client_matches_mbedtls() {
        let mut rng = TestRandom::new(1);
        let mut cli = fixed(Role::Client, X1, X2);
        let mut one = Vec::new();
        cli.write_round_one(&mut one, &mut rng).unwrap();
        assert_eq!(one.len(), 330);
        assert_eq!(round_one_points(&one), round_one_points(&hex(CLI_ONE)));

        cli.read_round_one(&hex(SRV_ONE)).unwrap();
        cli.read_round_two(&hex(SRV_TWO)).unwrap();
        assert_eq!(cli.derive_secret().unwrap().to_vec(), hex(PMS));

        // The client's round-two key is deterministic; only its proof uses randomness.
        let mut two = Vec::new();
        cli.write_round_two(&mut two, &mut rng).unwrap();
        assert_eq!(two[..66], hex(CLI_TWO)[..66]);
    }

    #[test]
    fn server_matches_mbedtls() {
        let mut rng = TestRandom::new(2);
        let mut srv = fixed(Role::Server, X3, X4);
        let mut one = Vec::new();
        srv.write_round_one(&mut one, &mut rng).unwrap();
        assert_eq!(round_one_points(&one), round_one_points(&hex(SRV_ONE)));

        srv.read_round_one(&hex(CLI_ONE)).unwrap();
        let mut two = Vec::new();
        srv.write_round_two(&mut two, &mut rng).unwrap();
        assert_eq!(two[..69], hex(SRV_TWO)[..69]);

        srv.read_round_two(&hex(CLI_TWO)).unwrap();
        assert_eq!(srv.derive_secret().unwrap().to_vec(), hex(PMS));
    }

    #[test]
    fn our_messages_verify_on_the_other_side() {
        for (seed, same) in [(10u64, true), (20, false)] {
            let mut rng = TestRandom::new(seed);
            let mut cli = EcJpake::new(Role::Client, b"J01NME", &mut rng).unwrap();
            let other: &[u8] = if same { b"J01NME" } else { b"J01NMF" };
            let mut srv = EcJpake::new(Role::Server, other, &mut rng).unwrap();
            let (mut c1, mut s1, mut s2, mut c2) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            cli.write_round_one(&mut c1, &mut rng).unwrap();
            srv.write_round_one(&mut s1, &mut rng).unwrap();
            srv.read_round_one(&c1).unwrap();
            cli.read_round_one(&s1).unwrap();
            srv.write_round_two(&mut s2, &mut rng).unwrap();
            cli.write_round_two(&mut c2, &mut rng).unwrap();
            cli.read_round_two(&s2).unwrap();
            srv.read_round_two(&c2).unwrap();
            assert_eq!(cli.derive_secret().unwrap() == srv.derive_secret().unwrap(), same);
        }
    }

    #[test]
    fn round_one_errors_match_mbedtls_cases() {
        let mut cli = fixed(Role::Client, X1, X2);
        // A client reading a client's message (role mismatch): the names in the proofs differ.
        assert_eq!(cli.read_round_one(&hex(CLI_ONE)), Err(Error::ProofFailed));
        let mut trailing = hex(SRV_ONE);
        trailing.push(0);
        assert_eq!(cli.read_round_one(&trailing), Err(Error::Decode));
        for (case, err) in [
            ("", Error::Decode),
            ("00", Error::Decode),
            ("01", Error::Decode),
            ("0104", Error::Decode),
            ("0100", Error::InvalidPoint),
        ] {
            assert_eq!(cli.read_round_one(&hex(case)), Err(err), "case {case:?}");
        }
        let srv_one = hex(SRV_ONE);
        // Unknown point format.
        let mut bad = srv_one.clone();
        bad[1] = 5;
        assert_eq!(cli.read_round_one(&bad), Err(Error::Decode));
        // X not on the curve.
        let mut bad = srv_one.clone();
        bad[65] ^= 1;
        assert_eq!(cli.read_round_one(&bad), Err(Error::InvalidPoint));
        // Corrupted r of the first proof.
        let mut bad = srv_one.clone();
        bad[164] ^= 1;
        assert_eq!(cli.read_round_one(&bad), Err(Error::ProofFailed));
        // Zero-length r.
        let mut bad = srv_one[..133].to_vec();
        bad[132] = 0;
        assert_eq!(cli.read_round_one(&bad), Err(Error::Decode));
        // Nothing failed above changed the state: the valid message still reads.
        cli.read_round_one(&srv_one).unwrap();
    }

    #[test]
    fn round_two_errors_match_mbedtls_cases() {
        let mut cli = fixed(Role::Client, X1, X2);
        assert_eq!(cli.read_round_two(&hex(SRV_TWO)), Err(Error::InvalidState));
        cli.read_round_one(&hex(SRV_ONE)).unwrap();
        let srv_two = hex(SRV_TWO);
        let mut trailing = srv_two.clone();
        trailing.push(0);
        assert_eq!(cli.read_round_two(&trailing), Err(Error::Decode));
        for case in ["", "0300", "010017", "030016", "030017", "03001700", "0300170104"] {
            assert_eq!(
                cli.read_round_two(&hex(case)),
                Err(Error::Decode),
                "case {case:?}"
            );
        }
        assert_eq!(cli.read_round_two(&hex("0300170100")), Err(Error::InvalidPoint));
        let mut bad = srv_two.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(cli.read_round_two(&bad), Err(Error::ProofFailed));
        let mut bad = srv_two.clone();
        bad[68] ^= 1;
        assert_eq!(cli.read_round_two(&bad), Err(Error::InvalidPoint));
        assert_eq!(cli.derive_secret(), Err(Error::InvalidState));
        cli.read_round_two(&srv_two).unwrap();

        let mut srv = fixed(Role::Server, X3, X4);
        srv.read_round_one(&hex(CLI_ONE)).unwrap();
        let mut bad = hex(CLI_TWO);
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(srv.read_round_two(&bad), Err(Error::ProofFailed));
        // A server does not accept ECParameters in front of the client's key.
        let mut prefixed = EC_PARAMETERS.to_vec();
        prefixed.extend_from_slice(&hex(CLI_TWO));
        assert_eq!(srv.read_round_two(&prefixed), Err(Error::Decode));
        srv.read_round_two(&hex(CLI_TWO)).unwrap();
    }

    #[test]
    fn password_limits() {
        assert_eq!(password_scalar(b"").err(), Some(Error::InvalidInput));
        assert_eq!(password_scalar(&[0u8; 4]).err(), Some(Error::InvalidInput));
        assert!(password_scalar(&[0xffu8; MAX_PASSWORD_LEN]).is_ok());
        assert_eq!(
            password_scalar(&[1u8; MAX_PASSWORD_LEN + 1]).err(),
            Some(Error::InvalidInput)
        );
        // A password longer than 32 bytes is reduced modulo the order.
        let long = [0xffu8; 40];
        let short = password_scalar(&long[..32]).unwrap();
        let mut expected = short;
        for _ in 0..8 {
            expected = expected * Scalar::from(256u32) + Scalar::from(255u32);
        }
        assert_eq!(password_scalar(&long).unwrap(), expected);
    }
}
