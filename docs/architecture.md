# Architecture

thsm is a Thread border router: one Rust program that runs the Thread protocol on the host
for an IEEE 802.15.4 radio co-processor (RCP) speaking Spinel, routes IPv6 between the Thread
network and the home network, and runs the services Thread devices expect from a border
router: SRP registration, DNS-SD discovery, advertising on the home network, commissioning.
It does the work of OpenThread's border router (`ot-br-posix`, which embeds the OpenThread
stack) and of Home Assistant's `otbr` and `thread` integrations, written anew in Rust.

It runs in two roles of the same program:

| Role | Started as | Faces |
|---|---|---|
| Standalone | `thsm run --config <file>` | its web UI, its JSON API with events, the OTBR-compatible REST API (what Home Assistant and Matter controllers use), MQTT with Home Assistant discovery ([interfaces](interfaces.md), [MQTT](mqtt.md)) |
| HomeSM's Thread module | `thsm module --endpoint <socket> --data <folder>` | the [module protocol](homesm-module.md); the OTBR-compatible REST reads on a Unix socket for HomeSM's Matter module; no network listener |

**Several networks.** One thsm runs any number of Thread networks at once, up to the limit
below, each on its own radio and fully separate: its own credentials and keys, its own host
interface (`wpan0`, `wpan1`, …), its own OMR prefix, SRP server and advertising, its own
saved state. They share the process, the HTTP server and one mDNS responder on the
infrastructure link. Each network has a stable id (`[a-z0-9-]`, at most 32 characters) chosen
when it is set up. The engine (`thsm_stack::Node`) is one value per network with no global
state, so a second network is a second `Node` and its I/O tasks. In HomeSM every network is a
`thread` network of the module; Multihome's homes on one installation each get their own.

Matter is not part of thsm. A Matter controller (HomeSM's Matter module `mtsm`, Home
Assistant's Matter server) commissions a Matter device over Bluetooth with the Thread
network's credentials, which it reads from thsm's REST API (`GET /node/dataset/active`), finds
the device through ordinary mDNS (thsm's advertising proxy publishes what the device
registered with SRP), and reaches it through the kernel's route to the Thread network.

## Priorities

1. **Stability.** Nothing panics outside tests (`unwrap`, `expect`, `panic!` and `unsafe` are
   refused by the lints). Every queue, table, buffer and cache has a limit written next to it
   and in [Limits](#limits). The Thread engine is deterministic and sans-I/O, so every
   protocol path runs in tests with a virtual clock. A radio that resets or disappears is
   reopened and restored without a restart. State that matters (keys, frame counters) is
   written before it is used.
2. **Least memory.** One process, one single-threaded Tokio runtime, fixed-size tables, frames
   in reused buffers, no SQLite: the state is a few kilobytes written atomically to one file.
3. **Least CPU.** Nothing polls: the engine says when it next needs time, the daemon sleeps
   until then or until input arrives. Advertisements and mDNS follow the specifications'
   timers, never faster.

## Layers

```text
            web UI   JSON API + events   OTBR REST   MQTT/HA   HomeSM module protocol
                \         |                  |          |          /
                 +------------------- daemon (src/) --------------+
                 |  config, storage, logging, roles, I/O tasks      |
                 |  RCP transport | tun | infra ICMPv6 | mDNS sockets|
                 +---------------------+----------------------------+
                                       |
        thsm-dns (SRP server, mDNS, discovery proxy, advertising proxy)  thsm-crypto
                                       |                                   |
                 thsm-stack: the Thread node (sans-I/O) ------------------+
                 radio | MAC | mesh forwarder | IPv6 | MLE | network data |
                 address resolution | TMF | MeshCoP | border routing
                                       |
                 thsm-proto: Spinel/HDLC, 802.15.4 frames, 6LoWPAN, IPv6/UDP/ICMPv6,
                 CoAP, Thread TLVs (MLE, MeshCoP and datasets, network data, TMF, diagnostics)
```

| Crate | Holds | I/O |
|---|---|---|
| `thsm-proto` | wire formats only: encode and decode, with checks | none |
| `thsm-crypto` | AES-CCM* for MAC and MLE, Thread key derivation, PSKc, EC-JPAKE, DTLS 1.2 with `TLS_ECJPAKE_WITH_AES_128_CCM_8` (checked against mbedTLS by `tools/dtls-interop.sh`) | none |
| `thsm-dns` | DNS messages, the SRP server, the mDNS responder and querier, the discovery proxy and the advertising proxy, as state machines | none |
| `thsm-stack` | the Thread node: everything between the radio and IPv6, as a state machine fed with bytes and time | none |
| `thsm` (src/) | the program: roles, configuration, storage, the RCP's serial port, TCP socket or child process, the tun interface, the infrastructure interface's ICMPv6 and mDNS sockets, the HTTP server, MQTT, the module role | all of it |

### The engine contract (sans-I/O)

`thsm_stack::Node` owns all protocol state. The daemon calls it with input and the current
monotonic time in milliseconds, and drains what it wants done:

- input: bytes from the RCP; an IPv6 packet from the host (tun); an ICMPv6 message from the
  infrastructure interface; a UDP datagram for a service; a request from an API; a timer that
  fired;
- output (`Node::poll_output`): bytes for the RCP; an IPv6 packet for the host; an ICMPv6
  message for the infrastructure interface; a UDP datagram for a local service (SRP, DNS,
  border agent); state to persist; events for the faces (role changed, a child attached, a
  dataset changed);
- `Node::next_timeout()`: the earliest time it needs to be called again, or none.

The engine never blocks, allocates only within its limits and never reads a clock itself, so
a test drives several nodes and a simulated radio channel in one thread.

## The Thread node

What thsm implements of Thread 1.4, as a border router (a Full Thread Device that is router
eligible, normally the leader of a network it formed):

| Area | What |
|---|---|
| Radio (Spinel) | reset and restore, capabilities, RCP API version, PHY, PAN ID, extended and short address, MAC keys and frame counter for RCP-side security, channel, receive-on-when-idle, source-match tables for sleepy children, CCA threshold, transmit power, energy scan, transmit with CSMA and retries in the RCP (a broadcast is sent again only when the channel was busy), acknowledgements with frame pending |
| MAC | IEEE 802.15.4-2006 and -2015 frames with header IEs (CSL), AES-CCM* security with key ID mode 1 (and mode 0 with the KEK for a joiner's entrust), key sequence and key switch guard, frame counters per neighbour with replay checks, direct and indirect transmission, data polls, energy scans |
| Mesh | 6LoWPAN IPHC with contexts from network data, UDP header compression, fragmentation and bounded reassembly, mesh header for multi-hop, broadcast, MPL for realm-local and larger multicast (a router transmits each message twice, at random moments of two 64 ms intervals, as OpenThread does), priority queues |
| IPv6 | link-local, mesh-local EID, RLOC and ALOC addresses, OMR SLAAC address, multicast subscriptions, ICMPv6 echo and errors, UDP demultiplexing, forwarding between mesh and host |
| MLE | every role (disabled, detached, child, router, leader), attach and re-attach (a router-eligible node that finds no parent, or whose parent never answers its Child ID Requests, forms its own partition), parent selection, child ID assignment, child update and keep-alive, router links, advertisements with trickle timers, route64 and route costs, router ID assignment and release through the leader, the router ID sequence counted up by the leader every 10 s (without it other routers leave after 120 s), router upgrade and downgrade, partitions and their merging, network data distribution, discovery and announce |
| Network data | the leader's full and stable data, versions, context IDs with reuse delay, server data registration, prefixes, routes, services (SRP unicast and anycast, backbone router), commissioning data |
| Address resolution | EID-to-RLOC cache, address query, notification and error; a device's own packets correct its entry, and an entry whose router is gone or answers "no route" is asked for again |
| TMF (CoAP on port 61631, for the mesh's nodes: packets from the host to it or to MLE's port are dropped) | address solicit, server data, address query and notification, network diagnostics, MGMT active and pending get (the network key only where the security policy allows it) and set, commissioner petition, keep-alive and set, relay of joiner traffic, energy scan |
| MeshCoP | active and pending datasets with timestamps and delay timer (channel changes; a restart goes on with the time left when the state was last written), PSKc, an on-mesh commissioner (petition, steering data, joiner sessions over DTLS with EC-JPAKE, JOIN_FIN, entrust with the KEK), joiner router |
| Border routing | OMR prefix from a generated ULA, on-link prefix on the infrastructure link when no router offers one, route information in router advertisements, routes in network data, infrastructure routers tracked from their advertisements |
| Services | SRP server (registrations with leases, signed updates; kept in memory, on the next of ports 53535 to 53554 at each start, so that devices register again), advertising proxy into mDNS, discovery proxy from Thread DNS queries to mDNS, `_meshcop._udp` advertisement |

A leader that restarts takes its role back in the same partition when a router answers its
Link Request (the router IDs and network data come from the partition); alone, it forms the
network again under the same dataset and its children re-attach.

Not built: the border agent's DTLS service for an external commissioner (a phone app taking
the network's credentials over port 49191, which `_meshcop._udp` names) and its ephemeral key
(ePSKc), PAN ID query and announce begin (answered without effect), NAT64 (prefix and
translator), TREL (Thread over the infrastructure link), DHCPv6 prefix delegation, Thread 1.2
multicast registration as a primary backbone router, and the wake-up frames of Thread 1.4. A
Matter controller does not need them: it reads the credentials from the REST API or, in
HomeSM, from the credentials socket.

## The daemon

| Task | Does |
|---|---|
| RCP | a serial port (115,200 to 2,000,000 baud, optional flow control), a TCP address (a network radio such as an SLZB device running an RCP), or, in a build with the feature `simulated-radio`, a child process (OpenThread's simulated `ot-rcp`); other builds refuse such an address; HDLC framing; reopens after an error, and when the radio no longer answers, with growing pauses (2 to 60 s) and restores the radio |
| Host interface (Linux) | a tun interface (`wpan0` unless set otherwise, MTU 1,280) carrying the node's addresses; routes for the mesh-local and OMR prefixes; IPv6 forwarding between it and the infrastructure interface is the kernel's |
| Infrastructure | a raw ICMPv6 socket on the infrastructure interface for router advertisements and solicitations; mDNS sockets (IPv6 and IPv4, port 5353, shared with other responders) |
| Storage | `thsm.toml` (settings people change) and `state.json` (the network: datasets, frame counters, key sequence, children, prefixes), written atomically (temporary file, `fsync`, rename) and readable by thsm's user only (0600, the folders thsm makes 0700); a failed write of the state is tried again after 1 to 60 s |
| Faces | the HTTP server (UI, own API, events, OTBR-compatible REST), MQTT, or in the module role the module protocol and the credentials socket |

The infrastructure interface is set by name, or `auto`: the interface the default route goes
through, found at start (the module role's default).

A radio that stops answering (a request, a transmission or an energy scan without its answer)
is reset; after 3 failed recoveries it is reported failed and the port is opened again with
growing pauses. Some RCP firmware hangs in an energy scan (SL-OPENTHREAD 2.4.5 on an EFR32MG21
does, under stock OpenThread too): the scan ends without a measurement and the radio goes
through this recovery; a hung chip needs a hardware reset, which thsm cannot do.

On Windows the program runs without the host interface and router advertisements: the
Thread network, its services and the APIs work; IPv6 between the PC and Thread devices does
not.

## Storage and frame counters

Frame counters must never repeat under one key. thsm keeps the MAC and MLE frame counters
1,000 ahead on disk: before a counter passes the stored value, the next value 1,000 higher is
written and synced. After a restart, and when the radio lost its own counter (it reset or was
opened again), they go on from the stored value. A key sequence change resets them, as the
specification requires. Setting the dataset of the same network again keeps the counters, the
key sequence and the node's address; any other dataset gets a new random address and counters
from zero.

## Limits

| What | Limit |
|---|---|
| Thread networks in one thsm | 8, one radio each |
| Children of the border router | 64 (Thread allows up to 511; a home has far fewer) |
| Routers | 32 router IDs (Thread's maximum is 63 IDs, 32 active routers) |
| Neighbour frame counters | one per child and router |
| EID-to-RLOC cache | 128 known devices, 32 addresses asked for or not found; 8 address queries open at once (packets to further unknown addresses are dropped) |
| Messages waiting for address resolution | 16, each for at most 15 s |
| Indirect frames per sleepy child | 4 messages |
| Reassembly | 8 datagrams in flight, 1,280 bytes each, 2 s each; those without link security give way first |
| Transmit queue | 64 frames |
| MPL | 128 seed and sequence pairs remembered; 8 multicast messages waiting for their next transmission |
| Diagnostic answers | 64 per network, the last one of each node |
| Network data | 254 bytes (the Thread maximum) |
| SRP | 256 hosts, 512 services, 64 KiB of records per network; 16 updates waiting for the advertising proxy, 1.25 s each; 1,024 events and 32 deferred responses queued |
| mDNS | 1,024 records published, 256 cached, shared by all networks; 64 questions asked, 256 subscriptions; 128 datagrams and 512 events queued; datagrams of 9,000 bytes received, 1,440 sent |
| Discovery proxy | 32 queries in flight per network, 6 s each; responses of 1,232 bytes |
| HTTP | 64 connections open at once per listener (the next waits), each ended after two minutes in which nothing came; one password checked at a time, half a second after a wrong one; request bodies of 64 KiB, 8 event subscribers (more get 503), 32 sign-in sessions |
| Events | 256 buffered for subscribers (a slow one misses some and is told) |
| Radio | 128 requests queued; answers within 2 s, transmissions within 5 s, a reset within 3 s, an energy scan within twice its duration plus 1 s; 3 recoveries before it is reported failed |
| Commissioner | 4 joiner sessions at once, 120 s each; 32 joiner notes waiting for the APIs; a joiner admitted for 30 s to 1 hour |
| MQTT | see [MQTT](mqtt.md#limits): 1 broker connection, packets of 64 KiB, 8 requests at once, a network's state at most once a second |
| Module role | 8 set-up conversations, each ending after 30 minutes without an answer; 40 s for a radio to answer, 30 s for a network to come up, 15 s for the commissioner, 5 minutes for a joiner; one stop, start or restart per network at a time, 70 s for a started network to come up; one map read per network at a time, taking the answers of 6 s (at most 64, as the network keeps) and sending at most 2,000 links; the credentials socket holds 8 connections |
| Logs kept for the UI | 2,000 lines in a ring |
