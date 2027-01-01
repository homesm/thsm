//! Thread's cryptography for thsm, without I/O and without reading a clock.
//!
//! | Item | What |
//! |---|---|
//! | [`ccm_encrypt`], [`ccm_decrypt`], [`nonce`] | AES-128-CCM* as IEEE 802.15.4 MAC frames and MLE messages use it |
//! | [`derive_keys`], [`kek_from_key_block`], [`joiner_id`] | Thread key derivation (MLE and MAC keys, the KEK, the joiner ID) |
//! | [`pskc`] | the PSKc from a commissioning passphrase (PBKDF2 with AES-CMAC-PRF-128) |
//! | [`sha256`], [`hmac_sha256`], [`HmacSha256`], [`hkdf_sha256`] | hash helpers |
//! | [`EcJpake`] | EC-JPAKE on secp256r1 with SHA-256, byte-compatible with mbedTLS |
//! | [`Dtls`] | DTLS 1.2 client and server with `TLS_ECJPAKE_WITH_AES_128_CCM_8`, as MeshCoP uses it |
//! | [`Random`], [`OsRandom`], [`TestRandom`] | the randomness the caller passes in |
//!
//! Nothing here reads a clock or does I/O: time comes in as milliseconds of a monotonic clock,
//! datagrams come in as byte slices and leave as byte vectors. Every buffer and queue has a
//! limit, written next to it.

mod aes_ccm;
mod cmac;
mod codec;
pub mod dtls;
mod ecjpake;
mod error;
mod hash;
mod keys;
mod pskc;
mod random;

pub use aes_ccm::{MAX_TAG_LEN, ccm_decrypt, ccm_encrypt, nonce};
pub use dtls::{Dtls, DtlsConfig, Failure, HelloCheck, State};
pub use ecjpake::{EcJpake, MAX_PASSWORD_LEN, Role};
pub use error::Error;
pub use hash::{HmacSha256, hkdf_sha256, hmac_sha256, sha256};
pub use keys::{KEY_BLOCK_LEN, ThreadKeys, derive_keys, joiner_id, kek_from_key_block};
pub use pskc::pskc;
pub use random::{OsRandom, Random, TestRandom};
