//! Thread wire formats, without I/O: HDLC and Spinel to the radio co-processor, IEEE 802.15.4
//! frames, 6LoWPAN, IPv6/UDP/ICMPv6, CoAP, and the TLVs of MLE, MeshCoP (with the operational
//! dataset), network data and TMF. Every parser takes untrusted bytes and returns an error
//! instead of panicking; the tests feed them truncated and corrupted input.

pub mod coap;
pub mod hdlc;
pub mod hex;
pub mod ip6;
pub mod lowpan;
pub mod mac;
pub mod meshcop;
pub mod mle;
pub mod netdata;
pub mod spinel;
pub mod tlv;
pub mod tmf;
