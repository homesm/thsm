# Interfaces

What thsm answers on in its standalone role (`thsm run`): the web UI and its JSON API with
events, the OTBR-compatible REST API, and MQTT ([MQTT](mqtt.md)). In the module role thsm
speaks only HomeSM's module protocol and the credentials socket ([HomeSM module](homesm-module.md)).

| Listener | Default | Carries |
|---|---|---|
| `[server] listen` | `0.0.0.0:8091` | the web UI, the JSON API (`/api/v1/…`), the events, and the OTBR-compatible REST API |
| `[server] otbr_listen` | `0.0.0.0:8081` | the OTBR-compatible REST API alone (Home Assistant's OTBR integration looks for port 8081); empty for none |

Each listener holds 64 connections at once (the next waits), ends one from which nothing came for
two minutes, and takes request bodies of 64 KiB.

Both refuse (403) what a web page from elsewhere sends through a browser at home: a request whose
`Origin` is not the address it was sent to, and one whose `Host` may be registered on the
internet. Addresses, names without a dot and names ending in `.local`, `.localhost`, `.lan`,
`.home.arpa` or `.internal` are taken; others, such as a reverse proxy's, go into
`[server] names`.

## Signing in

With `[auth] password_hash` empty, the JSON API is open (for a trusted network only). With a
password set, everything under `/api/v1/` except `GET /api/v1/info` and `/api/v1/auth/*`
needs a session: `POST /api/v1/auth/login {"password": "…"}` answers `{"token": "…"}` and
sets the cookie `thsm_session` (HttpOnly, SameSite=Strict, 30 days); either the cookie or
`Authorization: Bearer <token>` signs a request in. Passwords are checked one at a
time; a wrong one answers 401 after half a second, in which no other is checked. 32 sessions are kept; `POST /api/v1/auth/logout` ends one. The password is stored as
`argon2id$m=8192,t=2,p=1$<salt hex>$<hash hex>`, HomeSM's format.

The OTBR-compatible REST API needs no sign-in, as OpenThread's border router; its writes are
allowed while `[auth] otbr_writes` is true (Home Assistant forms and changes networks through
them), and answer 403 otherwise.

## JSON API

Answers are JSON. An error is `{"error": "…"}` with 400 (a bad request), 401 (sign in), 404
(no such network), 409 (the network refused: not running, a commissioner already active, …)
or 503 (a service did not answer).

| Request | Answer |
|---|---|
| `GET /api/v1/info` | `{name, version, networks: [id], auth: {required, signed_in}, host: {os, thread_interface}, uptime_s}` |
| `GET /api/v1/networks` | every network's snapshot (below) |
| `POST /api/v1/networks` | adds a network: `{id, name, radio, interface?, enabled?, srp?}` (`interface` defaults to the first free `wpanN`); 409 when the id exists |
| `GET /api/v1/networks/{id}` | its snapshot |
| `PUT /api/v1/networks/{id}` | changes its settings (the same fields); it restarts with them |
| `DELETE /api/v1/networks/{id}` | removes it; its state is kept as `networks/<id>.removed-<time>` |
| `GET /api/v1/networks/{id}/config` | its settings |
| `GET /api/v1/networks/{id}/details` | the snapshot with the tables: routers, children, parent, addresses, network data, address cache, counters (MAC, MLE, mesh, radio), border routing (OMR prefixes, the on-link prefix thsm advertises, routes, infrastructure routers), joiners, the last diagnostics answers, energy scan results, ping replies |
| `POST /api/v1/networks/{id}/form` | forms a new Thread network: `{name?, channel?, pan_id?}`; answers its dataset |
| `POST /api/v1/networks/{id}/start`, `/stop` | starts or stops the node |
| `POST /api/v1/networks/{id}/factory-reset` | forgets the dataset, counters and children |
| `GET /api/v1/networks/{id}/dataset` | `{active, pending}`, each `{tlvs: "<hex>", fields: {…}, delay_ms, pending_timestamp}` or null; a pending dataset's `delay_ms` is the time left until it applies |
| `PUT /api/v1/networks/{id}/dataset/active` | takes a network over: `{tlvs: "<hex>"}` or `{fields: {…}}` (OTBR's JSON); the dataset must be complete |
| `POST /api/v1/networks/{id}/channel` | moves the network: `{channel, delay_s?}` through a pending dataset; answers the delay in ms |
| `POST /api/v1/networks/{id}/joiners` | admits a joiner: `{pskd, eui64?, timeout_s?}` (`eui64` empty, `*` or `any`: any device; `timeout_s` 30 to 3,600, default 120); starts the commissioner when it is off |
| `DELETE /api/v1/networks/{id}/joiners/{eui64}` | removes one (`*` for the any-device joiner) |
| `POST /api/v1/networks/{id}/commissioner` | `{enable: true|false}` |
| `POST /api/v1/networks/{id}/energy-scan` | `{channels?: [11…26], duration_ms?}`; the results come as the event `energy_scan` and in the details |
| `POST /api/v1/networks/{id}/ping` | `{address, size?}` (size at most 1,200); the reply is in the details' `pings` |
| `POST /api/v1/networks/{id}/topology` | asks every router for its diagnostics; the answers come as `diagnostics` events and in the details |
| `POST /api/v1/networks/{id}/diagnostics` | asks one node: `{address, types?}` (Network Diagnostic TLV types, at most 32) |
| `GET /api/v1/networks/{id}/services` | the SRP registrations: hosts with addresses, leases and services (instance, type, subtypes, port, TXT) |
| `GET /api/v1/networks/{id}/backup` | the network's state (`state.json`) as it is now |
| `GET /api/v1/border-routers` | Thread border routers heard on the home network (`_meshcop._udp`): instance, host, port, TXT |
| `GET /api/v1/radios` | `{serial_ports, bauds}` |
| `GET /api/v1/interfaces` | the interfaces that can be the infrastructure link: `[{name, default_route, addresses}]`, the default route's first |
| `GET /api/v1/settings` | the settings, the MQTT password left out |
| `PUT /api/v1/settings` | `{server?, mqtt?, infrastructure?, log?, otbr_writes?, password?}`; saved, and most apply after a restart (`restart_needed`); a password applies at once (empty removes it) |
| `GET /api/v1/logs` | the last 2,000 log lines |

### A network's snapshot

`{id, name, enabled, radio: {address, state, version, eui64, spinel, rcp_api, transmit_security, resets, frames_in, frames_out}, role, rloc16, ext_address, network_name, channel, pan_id, ext_pan_id, mesh_local_prefix, partition_id, leader_router_id, routers, children, devices, has_dataset, commissioner, joiners, border_routing, omr_prefixes, border_agent_id, srp_hosts, interface, interface_up, uptime_s, last_error}`.

`radio.state` is `not set`, `closed`, `starting`, `ready`, `unreachable`, `reopening` or
`failed`; `role` is `disabled`, `detached`, `child`, `router` or `leader`; `commissioner` is
`disabled`, `petitioning` or `active`.

## Events

`GET /api/v1/events` upgrades to a WebSocket (8 subscribers at once; more get 503). The first
message is `{kind: "hello", networks: [snapshot]}`; each later one is `{network, kind, data}`
and, for a network's event, `snapshot`: the network's snapshot after it. A ping every 30 s
keeps it open. A subscriber that falls more than 256 events behind gets
`{kind: "gap"}` and reads again.

| `kind` | `data` |
|---|---|
| `networks` (no network) | `{}`: a network was added, changed or removed |
| `snapshot` | `{}`: what the snapshot shows changed (role, radio, channel, devices, commissioner, …; not the traffic counters) |
| `role` | `{role, rloc16}`: the node's new role |
| `partition` | `{partition_id}` |
| `radio` | `{state: "ready", version}`, `{state: "reset", status}` (it reset by itself), `{state: "failed", reason}` |
| `device_joined`, `device_left` | `{ext_address, rloc16}`: a child attached or left |
| `router_added`, `router_removed` | `{router_id}` |
| `network_data`, `dataset` | `{}`, `{which: "active"|"pending"}` |
| `commissioner` | `{active}` |
| `joiner` | `{joiner_id, eui64, state, vendor?, model?, text}`; `state` is `connecting`, `accepted` (its JOIN_FIN), `entrusted` (it has the credentials), `failed` (DTLS failed: most often a wrong joiner code), `unexpected` (no joiner with its ID is admitted) or `refused` (another commissioner holds the network) |
| `energy_scan` | `{results: [[channel, max_rssi]]}` (127: no measurement) |
| `diagnostics` | one node's answer, decoded |

## OTBR-compatible REST API

The paths and answers of OpenThread's border router (ot-br-posix 2026.07.0), so that Home
Assistant's OTBR and Thread integrations and Matter controllers work with thsm unchanged. They
are served for the first network at `/`, and for each network at `/networks/{id}/…`.

| Request | Answer |
|---|---|
| `GET /node` | `{baId, extAddress, extPanId, leaderData, meshLocalPrefix, networkName, numOfRouter, rloc16, rlocAddress, state}` |
| `DELETE /node` | factory reset (a write) |
| `GET /node/state`, `PUT /node/state` | `"leader"`; `"enable"` or `"disable"` starts or stops the node (a write) |
| `GET /node/dataset/active`, `/pending` | JSON (`Accept: application/json`) or hex TLVs (`Accept: text/plain`); 204 when there is none |
| `PUT /node/dataset/active` | sets the active dataset (JSON or hex): 201 when there was none, 200 otherwise, 409 while the node runs, 412 with `If-None-Match: *` when one exists |
| `PUT /node/dataset/pending`, `DELETE` | `{activeDataset, delay, pendingTimestamp}` or hex: schedules a change; DELETE drops it |
| `GET`, `PUT /node/commissioner/state` | the commissioner: `"active"`, `"disabled"`; `"enable"` or `"disable"` (a write) |
| `GET`, `POST`, `DELETE /node/commissioner/joiner` | the admitted joiners; admits one (`{pskd, eui64?, timeout?}`) or removes one (writes) |
| `GET /node/ba-id`, `/ext-address`, `/network-name`, `/leader-data`, `/num-of-router`, `/ext-panid`, `/rloc16`, `/rloc` | the single values, JSON |
| `GET /node/coprocessor/version` | the RCP's version |
| `GET`, `POST /api/actions` | GET answers 200 (it tells clients the camelCase API); POST answers 501: actions go through thsm's own API |
| `GET /api/devices`, `/api/node`, `/api/diagnostics` | the devices and diagnostics collections |

Values are camelCase, hexadecimal is upper case, as OTBR sends them.
