# MQTT

thsm publishes each Thread network's state and events on an MQTT broker, takes requests for
the networks there, and announces each network to Home Assistant with MQTT discovery. The
broker is outside thsm. The layout follows zeesm's: thsm's own topics are under
`<base>/bridge`, each network has its own base topic `<base>/<network id>`, and the topic
names, the bridge availability and the request envelope are those Zigbee2MQTT and zeesm use.
MQTT runs in the standalone role (`thsm run`) when `[mqtt].enabled` is set; the code is in
`src/mqtt.rs` and `src/mqtt/`.

Thread end devices are not on MQTT: a Matter controller commissions and controls them. What
MQTT shows is each network and its border router.

## Settings

`[mqtt]` in `thsm.toml`; MQTT reads them when it starts.

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Connect to the broker |
| `url` | `mqtt://127.0.0.1:1883` | `mqtt://host[:port]` (1883) or `mqtts://host[:port]` (TLS, 8883); an IPv6 address in brackets. A user name and password go in the next two settings, never in the URL |
| `username`, `password` | empty | Broker credentials; a password needs a user name |
| `client_id` | `thsm` | 1 to 128 characters; each thsm on one broker needs its own |
| `base_topic` | `thsm` | 1 to 64 characters, no `+`, `#` or empty levels; each thsm on one broker needs its own |
| `discovery` | `true` | Home Assistant MQTT discovery |
| `discovery_prefix` | `homeassistant` | 1 to 64 letters, digits, `_` or `-`: the first level of discovery topics and of Home Assistant's `status` topic |
| `ca_file` | empty | TLS: the certificate authorities (PEM) the broker's certificate is checked against; needed for `mqtts://` |
| `cert_file`, `key_file` | empty | TLS: this client's certificate and private key (PEM) for a broker that asks for one; both or neither |
| `destructive_requests` | `false` | Serve the [destructive requests](#destructive-requests) |

Settings that do not pass these checks keep MQTT off, with the reason in the log. TLS needs
a build with the `mqtt-tls` feature (rustls on ring, TLS 1.2 and 1.3); a build without it
refuses an `mqtts://` URL.

## The connection

One connection serves thsm and all its networks: MQTT 3.1.1, a clean session, a 30-second
keep-alive and a 5-second connection timeout. Its Last Will is `{"state":"offline"}`,
retained, on `<base>/bridge/state`; once connected thsm publishes `{"state":"online"}` there.
A broker that answers the clean session with Session Present set is disconnected, as MQTT
3.1.1 requires.

A lost connection is retried after 1 second, doubling to 60 seconds, each with up to 250 ms
of jitter. Nothing is queued while the broker is away: publications that wait in the client
are dropped with the connection, and the next connection subscribes again and publishes the
current state once (bridge state and information, every network's state and its discovery
records), so changes made meanwhile are merged into one publication. Events of the outage
are not replayed, and a request's answer that could not be published is not kept.

Every publication is QoS 1. Retained: `bridge/state`, `bridge/info`, each network's
`bridge/info` and the discovery records. Events and answers are never retained.

## Topics

`<base>` is `[mqtt].base_topic`, `<id>` a network's id.

| Topic | Retained | Payload |
|---|---|---|
| `<base>/bridge/state` | yes | `{"state":"online"}`, or `{"state":"offline"}` (Last Will) |
| `<base>/bridge/info` | yes | thsm's version, its networks and their base topics, the requests, the discovery settings |
| `<base>/bridge/event` | no | `{"type":…, "data":…}`: `network_added` and `network_removed` (`{"id"}`), `event_gap` (`{"missed"}`: events thsm could not keep up with) |
| `<base>/bridge/request/<op>` | — | thsm's [requests](#requests) |
| `<base>/bridge/response/<op>` | no | their answers |
| `<base>/<id>/bridge/info` | yes | the network's [state](#a-networks-state) |
| `<base>/<id>/bridge/event` | no | the network's [events](#events) |
| `<base>/<id>/bridge/request/<op>` | — | the network's [requests](#requests) |
| `<base>/<id>/bridge/response/<op>` | no | their answers |
| `<prefix>/<component>/thsm_<id>_<role>/config` | yes | [discovery](#home-assistant-discovery) records |

A network may be called `bridge`: its topics are `<base>/bridge/bridge/…`, apart from
thsm's own.

## A network's state

`<base>/<id>/bridge/info` holds the network's state as the web UI shows it, without what
changes all the time (uptime, frame counters) and without connection settings (the radio's
address). It is published when it differs from the last one published, at most once a second
per network; changes in between are merged.

```json
{"implementation":"thsm","version":"0.1.0","network_id":"home","name":"Home",
 "availability_topic":"thsm/bridge/state","supported_operations":["start","stop","…"],
 "enabled":true,"role":"leader","rloc16":1024,"ext_address":"5eecdb9f4187c117","has_dataset":true,
 "network":{"name":"home-thread","channel":20,"pan_id":11185,"extended_pan_id":"a94c0b93bf9e34ef",
   "mesh_local_prefix":"fddf:7730:87fb::/64","partition_id":3638109477,"leader_router_id":1},
 "radio":{"state":"ready","version":"OPENTHREAD/…","eui64":"…","spinel":"4.3","rcp_api":11,
   "transmit_security":true,"resets":0},
 "routers":1,"children":3,"devices":3,"srp_hosts":2,"commissioner":"disabled","joiners":0,
 "border_routing":true,"omr_prefixes":["fd12:3456:789a:1::/64"],"border_agent_id":"…",
 "interface":"wpan0","interface_up":true,"last_error":null}
```

`role` is `disabled`, `detached`, `child`, `router` or `leader`; `radio.state` is `not set`,
`closed`, `starting`, `ready`, `unreachable`, `reopening` or `failed`; `commissioner` is
`disabled`, `petitioning` or `active`; `devices` counts the children and the other routers.
Values not known yet are null. The network key and other credentials are never published.

## Events

Each network's events go to `<base>/<id>/bridge/event` as `{"type":…, "data":…}` while thsm
is connected:

| Type | Data |
|---|---|
| `role` | `role`, `rloc16` |
| `partition` | `partition_id` |
| `network_data` | `{}` (the network data changed) |
| `dataset` | `which`: `active` or `pending` (a dataset changed; its contents are not published) |
| `device_joined`, `device_left` | a child's `ext_address` and `rloc16` |
| `router_added`, `router_removed` | `router_id` |
| `radio` | `state` `ready` with `version`, `reset` with `status`, or `failed` with `reason` |
| `commissioner` | `active` |
| `joiner` | `text`: what happened to a joiner |
| `energy_scan` | `results`: `[channel, maximum RSSI]` pairs |
| `diagnostics` | a network diagnostic answer, decoded as the HTTP API shows it |

## Requests

A request is a JSON object published to a `request/<op>` topic; an empty message (or `""`) is
a request without fields. The answer goes to the matching `response/<op>` topic:

```json
{"data": {…}, "status": "ok", "transaction": "abc"}
{"data": {}, "status": "error", "error": "the reason", "transaction": "abc"}
```

`transaction` is optional: a text of at most 128 bytes or a whole number, given back in the
answer. Unknown fields, payloads over 4 KiB and other JSON than an object are refused with an
answer. A request for a network id thsm does not have is answered `no such network`. A
retained message is never a request, so a command left on the broker does not run on every
connection; broker policy should still keep clients from retaining on request topics, because
MQTT 3.1.1 delivers a retained publication to subscribers that are already connected as an
ordinary one. At most 8 requests run at once; another is answered `too many requests are
running`. Requests are not deduplicated: QoS 1 may deliver one twice.

A network's requests take the JSON API's fields and checks (`/api/v1/networks/<id>/…`):

| Operation | Fields | Answer `data` |
|---|---|---|
| `start` | — | `{}` |
| `stop` | — | `{}` |
| `enable` | `enable` (true starts, false stops) | `{}` |
| `restart` | — (stop, then start) | `{}` |
| `form` | `name` (1 to 16 bytes), `channel` (11 to 26), `pan_id`, `replace_network` | the new network's `network_name`, `channel`, `pan_id`, `extended_pan_id` (never its keys) |
| `channel` | `channel` (11 to 26), `delay_s` (the pending dataset's delay; 300 s when not given, at least 30) | `channel` |
| `commissioner` | `enable` | `{}` |
| `joiner/add` | `pskd` (the joiner code), `eui64` (16 hexadecimal digits, or `*` or absent for any joiner), `timeout_s` (30 to 3,600, default 120) | `eui64`, `timeout_s` |
| `joiner/remove` | `eui64` | `eui64` |
| `energy_scan` | `channels` (11 to 26; all when empty), `duration_ms` (default 300) | `{}`; the results come as an `energy_scan` event |
| `topology` | — | `query`; the answers come as `diagnostics` events |
| `health_check` | — | `healthy`: the radio is ready and the network attached |

thsm's own requests:

| Operation | Answer `data` |
|---|---|
| `networks` | each network's `id`, `name`, `base_topic`, `enabled`, `role`, `channel`, `radio` (state) and `healthy` |
| `health_check` | `healthy` (every network healthy) and `networks` (`id` → healthy) |

The joiner code is never repeated in an answer or written to the log. Datasets, backups,
factory resets and adding or removing networks are not served over MQTT (`dataset`, `backup`,
`factory_reset` and `remove` are answered with the reason): they belong to the web UI and the
HTTP API, which have their own sign-in.

### Destructive requests

Anything that may publish to the request topics can run the requests, so the broker's access
rules are the boundary. Two requests can strand a network's devices: `form` over a network
that already has a dataset (it must say `replace_network: true`), and `channel` (devices that
are away while the network moves stay on the old channel). They are served only with
`[mqtt].destructive_requests = true`; otherwise they are answered with the reason. `form`
without `replace_network` on a network with a dataset is refused either way.

## Home Assistant discovery

With `[mqtt].discovery` each network is one Home Assistant device, its border router:
identifiers `thsm_<id>`, name `thsm <network name>` (the id when the network has no name),
manufacturer `thsm`, model `Thread border router`, the version as software. Every record has
`origin` (`thsm` and its version), a unique id `thsm_<id>_<role>` and the topic
`<prefix>/<component>/thsm_<id>_<role>/config`. Entities read `<base>/<id>/bridge/info` and are
available while `<base>/bridge/state` says `online`.

| Role | Component | Entity |
|---|---|---|
| `connection_state` | `binary_sensor` | Connection state (thsm connected to the broker; diagnostic) |
| `role` | `sensor` | Role (enumeration) |
| `routers`, `children`, `devices`, `srp_hosts` | `sensor` | Routers, Children, Devices, SRP hosts (measurements) |
| `network_name`, `channel`, `pan_id`, `extended_pan_id`, `partition_id` | `sensor` | the network's identity (diagnostic; the PAN ID as `0x` and four hexadecimal digits) |
| `omr_prefix` | `sensor` | the first OMR prefix (diagnostic) |
| `radio_state`, `radio_firmware` | `sensor` | the radio (diagnostic) |
| `last_error` | `sensor` | the last error, at most 255 characters (diagnostic) |
| `radio` | `binary_sensor` | Radio: connected while its state is `ready` (diagnostic) |
| `border_routing` | `binary_sensor` | Border routing running |
| `network` | `switch` | Thread network: on while enabled; `enable` (configuration) |
| `commissioner` | `switch` | Commissioner: on while petitioning or active; `commissioner` (configuration) |
| `restart` | `button` | Restart network: `restart` (configuration) |

Values a network does not have yet show as unknown; a cleared topic changes no state. When
Home Assistant publishes `online` on `<prefix>/status` (its birth message, not a retained
one), thsm publishes its discovery records and states again after 2 seconds plus up to 5,
so Home Assistant has subscribed to the entities' topics and many publishers restarting
together spread their load. A network's records are published again when its name changes.

## Retained topics of networks that are gone

thsm keeps a list of the networks it has published retained topics for in
`<data>/mqtt-topics.json`: the network, its base topic and the discovery prefix used (at most
32 entries; the oldest gives way). An entry is written before the network's retained topics
are first published. When the list names topics no current network publishes — a network was
removed, discovery switched off, the base topic or the discovery prefix changed, also while
thsm or the broker was not running — thsm clears them once connected: it subscribes to the
last of them, publishes an empty retained message to each (the discovery records first, the
network's `bridge/info` last) and drops the entry when the broker echoes the last one. One
network is cleared at a time; without an echo within 10 seconds the entry stays for the next
connection. The broker's access rules must let thsm read these topics. thsm's own
`bridge/state` and `bridge/info` under an earlier base topic are not cleared.

## Limits

| What | Limit |
|---|---|
| Broker connections | 1, for thsm and all its networks |
| Packets | 64 KiB received (a larger packet ends the connection, which is opened again), 64 KiB sent (a larger publication is not sent) |
| Requests | 4 KiB each; 8 running at once; each command waits at most 10 s for its network |
| Messages from the broker waiting for thsm | 16; more are dropped, with a warning at most every 5 seconds |
| Requests to the MQTT client (publications, subscriptions) | 8 waiting, 4 QoS 1 publications unacknowledged; a publication waits at most 5 s for room, then the pass is tried again after 1 s |
| A network's state | at most one publication a second, only when it changed |
| Events | as the networks emit them, through the program's 256-event buffer; a gap is announced |
| Reconnection | 1 s, doubling to 60 s, plus up to 250 ms |
| Home Assistant birth | one republication 2 to 7 s after it |
| Clearing gone networks' topics | one network at a time, 10 s for the broker's echo |
| `mqtt-topics.json` | 32 entries, read up to 64 KiB |
| Tasks | the connection, the connector, one snapshot watcher per network, and the requests running |
