# Testing

## Unit and engine tests

`sh tools/cargo.sh cargo test --workspace` (and `--features homesm-module`): the wire formats,
the crypto (with test vectors), DNS, SRP and mDNS, the radio driver against a simulated RCP
(probe, restore after a reset, timeouts, a hung energy scan), and whole Thread networks of
engine nodes on a simulated medium (forming, attaching, router upgrade, a lone leader
admitting a joiner, a realm-local multicast through a lost frame, a parent that never answers
the Child ID Request), and the module role's networks stopped, kept stopped and started again
on a radio of their own.

## Against stock OpenThread, simulated

`tools/otsim/Dockerfile` builds OpenThread (a pinned commit) into the image `thsm-otsim:1`:
the simulated `ot-rcp`, `ot-cli-ftd` and `ot-cli-mtd`, and the posix `ot-cli` for a real RCP.

```bash
docker build -t thsm-otsim:1 tools/otsim
sh tools/cargo.sh cargo build --features simulated-radio
sh tools/sim-interop.sh
```

A radio address that starts a program (`spawn:///ot/ot-rcp?args=1`) works in a build with the
feature `simulated-radio` only; every other build refuses it.

`tools/sim-interop.sh` (`tools/sim/interop.py`): thsm drives a simulated RCP and forms a
network; an OpenThread FTD attaches with the dataset and becomes a router; pings both ways
(leader ALOC, ML-EID); SRP registration with thsm's server; a joiner joins through thsm's
commissioner with a joiner code; a sleepy end device attaches and pings; network diagnostics;
the router stays in the partition for longer than its 120 s limit for a silent leader;
thsm restarts and takes the leader role back in the same partition. `QUICK=1` stops after the
first pings; `KEEP=1` keeps the container and its logs (`/work`).

`tools/homesm-e2e.sh`: HomeSM's core with thsm as its Thread module, through HomeSM's API
([HomeSM module](homesm-module.md#tested)).

## Over the air

`tools/air-interop.sh` (`tools/sim/air.py`): thsm runs with its radio somewhere (`THSM_API`);
OpenThread's posix CLI drives a second RCP reached over TCP (`RCP_TCP`, for example a hub's
other radio served by ser2net), here through a socat pty, and joins thsm's network with a joiner
code (or with the dataset, `ATTACH=dataset`), then pings, registers SRP and answers
diagnostics. A run checks that the node joined the network under test (its extended PAN ID)
and answered the diagnostics query itself (thsm keeps the last answer of every node), uses SRP
names of its own and removes them, and closes its joiner however it ends: a name another key
holds stays taken, and an open joiner lets the next run's node into the wrong network.
`tools/sim/otpair.py` runs two stock OpenThread nodes on two such RCPs, without
thsm, to check that the radios hear each other; `tools/sim/otenergy.py` and
`tools/sim/txpower.py` measure one radio with the other.

On an SMHUB Essential the CC2652P (ttyS1) runs thsm and the EFR32MG21 (ttyS2), served
by ser2net, runs the OpenThread node; all twelve checks pass there over the air. The radios need
their antennas on the SMA connectors: without them the MG21 heard almost nothing the CC2652P sent.

With a network on each of the hub's radios (CC2652P on channel 25, MG21 on channel 20), an
SLZB-Ultima3's EFR32MG24 (OpenThread RCP 3.1.1, over TCP) joins each in turn. On the MG21's
network all twelve checks pass. On the CC2652P's it joins and passes all but the router upgrade:
the CC2652P hears it at −95 dBm with no link margin where the MG21 beside it hears −60 dBm, the
Ultima hears the CC2652P as weakly, and an OpenThread node becomes a router only with a
neighbour 10 dB above the noise floor. The CC2652P's radio path, not thsm, is the difference.

`tools/homesm-e2e.sh` takes real radios too: `RADIO` (the network's, for example
`tcp://192.168.1.62:6638`), `CHANNEL`, `JOINER_RCP` (the joiner's RCP over TCP); `HOLD` keeps
HomeSM running afterwards and `PUBLISH` puts its web UI on that port of 127.0.0.1.

## Other checks

- `tools/dtls-interop.sh`: thsm's DTLS with EC-JPAKE against mbedTLS.
- The web UI: `npm run dev:mock` in `ui/` runs it on mock data; `npm run build` checks types
  and builds it.
- MQTT and Home Assistant discovery: [MQTT](mqtt.md) says how they were checked against
  Mosquitto and Home Assistant.
