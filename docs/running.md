# Running thsm

## What it needs

- A radio with **OpenThread RCP firmware** (Spinel over HDLC-lite): an SMHUB radio flashed with
  it, an SLZB device serving one over TCP, or a USB stick (nRF52840, EFR32, CC2652). Zigbee
  firmware does not work: the radio does not answer as an RCP. One radio per Thread network.
- Linux for the Thread interface and border routing, with `CAP_NET_ADMIN` (the `wpanN`
  interface, its addresses and routes) and `CAP_NET_RAW` (router advertisements on the home
  network), or root. Without them, or on Windows, the Thread network, its services and the
  APIs run, but this machine and the home network do not reach Thread devices.
- The home network's interface for border routing (`[infrastructure] interface`, `auto` for
  the default route's).

## Standalone

```bash
thsm run --config /etc/thsm/thsm.toml
```

A missing config file starts thsm with the defaults; networks are added in the web UI or the
API. The UI's files are found in `THSM_UI`, `ui` next to the program, `../share/thsm/ui`, or
`ui/dist` (build them with `npm ci && npm run build` in `ui/`). `THSM_LOG` overrides the log
level (`info`, `debug`, `trace`, or a filter); a network's lines begin with `network <id>:`.

```toml
data_dir = "/var/lib/thsm"          # networks/<id>/state.json; relative to this file

[server]
listen = "0.0.0.0:8091"             # web UI, JSON API, events, OTBR REST
otbr_listen = "0.0.0.0:8081"        # OTBR REST alone (Home Assistant's default port); "" for none
ui = true
names = []                          # names on the internet it is opened with (a reverse proxy's)

[auth]
password_hash = ""                  # set in the UI's settings; empty: open access
otbr_writes = true                  # Home Assistant forms networks through the REST API

[infrastructure]
interface = "auto"                  # or "eth0"; "" for mesh only
mdns = true

[mqtt]                              # docs/mqtt.md
enabled = false
url = "mqtt://127.0.0.1:1883"

[[networks]]
id = "home"                         # [a-z0-9-], at most 32
name = "Home"
radio = "serial:///dev/ttyS1?baud=460800"   # or tcp://192.168.1.20:6638
interface = "wpan0"
```

At most 8 networks; two networks never share a radio or an interface. In HomeSM, a network
HomeSM stopped carries `stopped = true`: it does not run and its radio stays closed until it
is started ([HomeSM module](homesm-module.md#stopping-and-starting-a-network)).

### With Home Assistant

Add Home Assistant's **Open Thread Border Router** integration with the URL
`http://<thsm host>:8081`. Home Assistant then reads the network's credentials, can form a
network if there is none, and its Thread integration and the companion app share the
credentials with phones; Matter devices commissioned through Home Assistant join thsm's
network. thsm's MQTT discovery adds a device per network with its state and controls
([MQTT](mqtt.md)).

## In HomeSM

HomeSM finds `thsm` next to its program (or `--thsm <file>` / `HOMESM_THSM`) and offers the
module `thread`; on an SMHUB and with HomeSM's Linux units it runs as the service
`homesm-thread` with the two capabilities ([HomeSM module](homesm-module.md)). `homesm-kit/packaging/module.sh <folder>`
builds it.

## Builds

All builds run in the builder image (`sh homesm-kit/packaging/build-image.sh`) through `tools/cargo.sh`:

| What | Command |
|---|---|
| Development | `sh tools/cargo.sh cargo build` |
| SMHUB (RISC-V), standalone | `sh tools/cargo.sh cargo zigbuild --release --target riscv64gc-unknown-linux-musl` |
| SMHUB, module role | `sh tools/cargo.sh cargo zigbuild --profile module --target riscv64gc-unknown-linux-musl --no-default-features --features homesm-module` |
| Linux x86-64, static | `--target x86_64-unknown-linux-musl` |
| Windows | `--target x86_64-pc-windows-gnu` |

The standalone SMHUB build is about 3.8 MB; on an SMHUB with one network it holds 3.7 MB of
memory (peak) and used 0.3 s of CPU in its first 40 minutes; with a network on each of its two
radios it holds 3.8 MB (peak).
