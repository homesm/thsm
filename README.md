# thsm

**Thread system manager**: a Thread border router written in Rust.

thsm runs the Thread protocol on the host for an IEEE 802.15.4 radio co-processor running
OpenThread's RCP firmware (Spinel over a serial port or TCP), forms and keeps a Thread
network, routes IPv6 between it and the home network, and runs what Thread devices need from
a border router: SRP registration, DNS-SD discovery and advertising on the home network,
commissioning. Matter controllers commission Thread devices with the network's credentials
from thsm's OTBR-compatible REST API.

It runs standalone, with its own web UI, JSON API, OTBR-compatible REST API and MQTT with
Home Assistant discovery, or as the Thread module of HomeSM.

**Used in [HomeSM](https://home-sm.com/)**, a home automation system, as its Thread part.
thsm also runs on its own, without HomeSM.

| Estimated RAM use | |
|---|---|
| In HomeSM, no devices yet | **about 3 MB** |
| On its own, one Thread network | **about 4 MB** |

Resident memory on an SMHUB (RISC-V, 512 MB): in HomeSM measured on 30 December 2026, on its
own as in [Running](docs/running.md).

| Document | What it holds |
|---|---|
| [Architecture](docs/architecture.md) | roles, layers, the engine, what of Thread is implemented, storage, limits |
| [Interfaces](docs/interfaces.md) | the JSON API and events, the OTBR-compatible REST API |
| [MQTT](docs/mqtt.md) | topics, requests and Home Assistant discovery |
| [HomeSM module](docs/homesm-module.md) | thsm as HomeSM's Thread module |
| [Running](docs/running.md) | installing and running on an SMHUB, Linux and Windows; configuration |
| [Testing](docs/testing.md) | unit tests, the simulated network with OpenThread nodes, the hub |
| [Dependencies](docs/dependencies.md) | every direct dependency and its reason |

Build and check, in the builder image, made once:

```bash
sh homesm-kit/packaging/build-image.sh
```

```bash
sh tools/cargo.sh cargo test --workspace
```

```bash
sh tools/cargo.sh sh tools/check.sh
```

`sh homesm-kit/packaging/module.sh out/module` builds the module for every machine, and a target
after the folder for that one. GitHub does so after every merge and releases it under the next
number, `0.1.0-dev.1`. "Run workflow" of `release` makes a beta of a dev build, `0.1.0-beta.1`, and
with "stable" releases `0.1.0`: of the newest beta that waits for it, or else of the newest dev
build; neither is made unless somebody asks for it. Nobody types a number: `version` in `Cargo.toml`
is the one the work is on its way to, and is raised after a stable release. HomeSM takes betas and
stable versions, and until there is one the newest dev build.

[`homesm-kit/`](homesm-kit/README.md) is a copy of what the build needs of HomeSM. It is never edited
here: HomeSM's `node tools/module-kit.mjs <this checkout>` writes it anew.

## Licence

Apache-2.0: [LICENSE](LICENSE). Other libraries and projects included in it are under their
own licences. OpenThread and ot-br-posix (BSD-3-Clause) were read as references for protocol
behaviour; their notices are in `third_party/licenses/`.
