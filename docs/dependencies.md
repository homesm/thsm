# Dependencies

Every direct dependency of thsm and its crates, with why it is there. Versions follow HomeSM's
workspace where both use a crate, so the module build links one copy of each.

| Crate | Version | Used by | Reason | Licence |
|---|---|---|---|---|
| tokio | 1.54 | thsm | The single-threaded runtime: sockets, timers, channels, the RCP child process, signals | MIT |
| tokio-serial | 5.5 | thsm | The RCP on a serial port | MIT |
| tokio-tun | 1.0 | thsm (Linux) | The Thread host interface (tun) | MIT OR Apache-2.0 |
| socket2 | 0.6.5 | thsm | Raw ICMPv6 and mDNS sockets with the options the standard library does not set | MIT OR Apache-2.0 |
| nix | 0.31 | thsm (Linux) | Interface indexes and addresses; sending and receiving on raw sockets | MIT |
| axum | 0.8.9 | thsm | The HTTP server: web UI, JSON API and its event WebSocket, OTBR-compatible REST API | MIT |
| serde | 1.0.229 | thsm, thsm-stack | Configuration, state and API payloads | MIT OR Apache-2.0 |
| serde_json | 1.0.154 | thsm | `state.json`, the JSON APIs, MQTT payloads | MIT OR Apache-2.0 |
| toml | 0.9 | thsm | `thsm.toml` | MIT OR Apache-2.0 |
| tracing | 0.1.44 | thsm, thsm-stack | Logging | MIT |
| tracing-subscriber | 0.3.23 | thsm | The log filter and writer (standard error and the UI's log ring) | MIT |
| argon2 | 0.6 | thsm | The administrator's password hash | MIT OR Apache-2.0 |
| getrandom | 0.4 | thsm, thsm-crypto | The operating system's randomness | MIT OR Apache-2.0 |
| sha2 | 0.11 | thsm, thsm-crypto, thsm-dns, thsm-stack | SHA-256: Thread key derivation, DTLS, SRP signatures, the border agent id | MIT OR Apache-2.0 |
| aes | 0.9 | thsm-crypto, thsm-stack | AES for AES-CCM* and the PSKc | MIT OR Apache-2.0 |
| ccm | 0.6 | thsm-stack | AES-CCM* for MAC and MLE frames | Apache-2.0 OR MIT |
| hmac | 0.13 | thsm-stack | HMAC-SHA256 for Thread key derivation | MIT OR Apache-2.0 |
| p256 | 0.14 | thsm-crypto, thsm-dns | EC-JPAKE on P-256; SRP's ECDSA signatures | Apache-2.0 OR MIT |
| rumqttc | 0.25 | thsm (feature `mqtt`) | The MQTT 3.1.1 client: one connection with a Last Will, a bounded request queue, inflight window and packet sizes; the version zeesm uses, built from a copy without a second certificate verifier (`vendor/rumqttc`, with its `PROVENANCE.md`) | Apache-2.0 |
| rustls | 0.23.46 | thsm (feature `mqtt-tls`) | TLS 1.2 and 1.3 for an `mqtts://` broker, on ring, with rumqttc's `use-rustls-no-provider`; as HomeSM builds it (ring is Apache-2.0 AND ISC) | Apache-2.0 OR ISC OR MIT |
| homesm-modkit, homesm-protocol, homesm-base | `homesm-kit/` | thsm (feature `homesm-module`) | The module role: HomeSM's module protocol and its helpers | Apache-2.0 |
| tempfile | 3 | thsm (tests) | Folders for tests that write files | MIT OR Apache-2.0 |
