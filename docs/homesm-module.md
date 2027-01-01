# The HomeSM module role

`thsm module` is HomeSM's Thread module (`thread`), built with the feature `homesm-module`. It
speaks HomeSM's [module protocol](https://github.com/homesm/homesm/blob/main/docs/contracts/module-protocol.md) through
HomeSM's module kit (`homesm-modkit`, `homesm-protocol`, `homesm-base`, the copies in
[`homesm-kit/`](../homesm-kit/README.md)). HomeSM describes it for its users in
`docs/modules/thread.md`; this page is thsm's side.

```text
thsm module --endpoint <socket or pipe> --data <folder> [--memory-mib <n>] [--core-uid <uid>] [--service]
```

- Started by the core, its standard input is the core's pipe: when it closes, the module stops
  in order (the networks store their state, the radios close) and exits at the latest 10 s
  later.
- `--service`: a service manager runs it (for `CAP_NET_ADMIN` and `CAP_NET_RAW`, which its
  Thread interfaces, routes and router advertisements need and the core does not hold); it
  keeps running and the core connects to it (`--service-module thread`). HomeSM's SMHUB
  package and Linux units do this when thsm is installed (`homesm-thread`).
- A second thsm on the same data folder is refused (`module.lock`).
- No HTTP API, web UI or MQTT runs; logs go to standard error (`HOMESM_LOG`).

## What it tells the core

`hello`: module `thread`, offers `setup`, connects `thread`, three set-up flows:

| Flow | Purpose | What it does |
|---|---|---|
| `network` | `network` (connects `thread`) | the radio (name and port or address), then forming a new Thread network or restoring one from its dataset (hex TLVs) |
| `network_settings` | | for one network: show its credentials, move it to another channel (30 s delay), change its radio or name, remove it; with no Thread network on its radio, form or restore instead of the first two |
| `joiner` | | for a running network: a joiner code and optional EUI-64; the network admits the device for 5 minutes, and the conversation follows it to "The device joined" |

`health` lists every network (type `thread`; title, its radio with the RCP's version, channel,
devices: the other routers and the children; `backup`; `control`; `map`; no `pairing`) with its
state:
`running` (leader, router or child), `starting` (the radio opens, or the node looks for its
network), `stopped` (stopped by HomeSM, or no Thread network on the radio yet), `failed` (the
radio does not answer, or a start HomeSM asked for did not come up). The module is `ok` when
every network runs or was stopped by HomeSM. It is sent again whenever a network's snapshot
changes.

No devices are reported: a Matter device on a Thread network is the Matter module's.

`backup` writes `thsm.toml` and each network's state as the network writes it at that moment
(`networks/<id>/state.json`); a stopped network's is the one it stored when it stopped.

## Stopping and starting a network

Every network has `control`: `operation.start` with `network_stop`, `network_start` or
`network_restart` and the network's id as `options.network` (the only network when it is left
out) is accepted at once, or refused with 1001 (no such network), 1003 (several networks and
none named) or 1004 (a stop or start of it is under way, or a set-up conversation is working
on it: starting its radio, waiting for a joiner).

- **Stop:** the network stores its state, closes its radio (the serial port or TCP
  connection; a simulated RCP's process ends) and its Thread interface, and its task ends;
  then the operation is `done` and the network `stopped`. `stopped = true` in its
  `[[networks]]` entry keeps it stopped when the module or the machine starts again.
- **Start:** `stopped` is cleared and the network's task starts; `done` once it runs (leader,
  router or child). **Restart:** the task ends and starts again; a stopped network is started.
- A start or restart that does not come up within 70 s (40 s for the radio, 30 s for the
  network), whose radio fails, or whose radio holds no Thread network ends `failed` with the
  reason in plain words, and the network is `failed` with it until it runs (its task keeps
  opening the radio meanwhile) or is stopped.
- A network already as asked ends `done` at once.
- While stopped, `joiner` on it is refused with 1006, and `network_settings` offers only
  changing its radio or name (saved; it stays stopped) and removing it.

## A network's map

Every network has `map`: HomeSM's Plan page draws who hears whom on it (`src/homesm/map.rs`).
`operation.start` with `network_map` and the network's id as `options.network` (the only
network when it is left out) is accepted at once, or refused with 1001 (no such network), 1003
(several networks and none named), 1004 (its map is being read) or 1006 (it does not run, or a
stop or start of it is under way). The operation is `running` while the map is read.

Each map is read fresh, from a network-wide diagnostic query (as "Ask every router" on the web
UI's Topology page): every router answers with its route table and its child table. The module
takes the answers that arrive within 6 s, or until every router in the border router's router
table answered (a border router attached as a child waits the whole 6 s), and ends `done` with
`map`:

- **The ends.** The border router is the network's radio, `{"radio": "rcp"}` as `health` names
  it. Every other node is `{"device": …}` by its extended address (16 lowercase hex digits), or
  by its RLOC16 (`0x5c01`) while no answer or table gives its extended address: a sleepy child
  of another router answers no query, and its parent's child table holds its RLOC16 alone.
- **The links.** The border router's own come from its tables: each router it has a link with
  (`sibling`), each of its children (`child`), its parent while it is a child (`parent`). Each
  other router's answer gives a link to each router its route table has a link with (`sibling`,
  how well it hears that router: its link quality in) and to each child in its child table
  (`child`); a child that answered while its parent did not gives a link to its parent
  (`parent`, without `lqi`). A link says what `from` hears of `to`, so two routers that hear each
  other give a link each way.
- **`lqi`.** Thread's link quality 0 to 3 (none, poor, fair, good) is 0, 64, 128 and 255:
  weak, fair and good on HomeSM's plan.
- **`read_at`** is when the answers were taken; **`truncated`** says a router did not answer in
  time or there were more than 2,000 links (the first 2,000 are sent, the border router's own
  first).

It ends `failed` with why when the network stopped meanwhile, is not attached, or none of its
other routers answered and the border router has no link of its own. A border router alone on
its network ends `done` with its children's links, or none. The module keeps no map: HomeSM
keeps the last one in memory.

Since no Thread devices are reported, HomeSM's `GET /modules/thread/networks/<id>/map` leaves
every link to a device out and counts it (`hidden`): the Plan page draws them only once HomeSM
knows the Thread nodes as devices.

## Conversations

Each conversation is a task: its first step answers `setup.start`; a step that follows work
(the radio answering, the network coming up, the joiner's progress) is sent as
`setup.updated`. While a conversation works, an answer to it (HomeSM asks with an empty input
for a step the module sent by itself) gets the current progress step back and is not taken
as the answer to the next question. A conversation ends after 30 minutes without an answer; 8
are open at once.

A radio is typed as `/dev/ttyS1`, `COM3` (serial, 460,800 baud), `192.168.1.20:6638` (TCP) or
a full address (`serial://…?baud=…`, `tcp://…`). A network's id is made
from its name (`[a-z0-9-]`, unique), its Thread interface is the first free `wpanN`, and the
home network is `auto`: the default route's interface.

## The credentials socket

For HomeSM's Matter module, which commissions Matter devices onto the Thread network: a Unix
socket next to the module endpoint, `<runtime dir>/modules/thread-credentials.sock`, mode
0600, 8 connections at once. HTTP/1.1, the OTBR-compatible REST API's reads (writes answer
403):

| Request | Answer |
|---|---|
| `GET /networks` | `[{id, name, state, networkName, extPanId, panId, channel, hasDataset}]` |
| `GET /networks/<id>/node/dataset/active` | hex TLVs with `Accept: text/plain`, JSON otherwise; 204 without a dataset |
| `GET /networks/<id>/node/state` | `"leader"`, … |
| any other OTBR read, per network or for the first one at `/` | as [interfaces](interfaces.md#otbr-compatible-rest-api) |

The Matter module finds it from its own endpoint's folder. Unix only.

## Tested

`tools/homesm-e2e.sh` runs HomeSM's core with thsm as its module in the simulator image:
the module is listed and turned on, a network is added through `network` on OpenThread's
simulated RCP, "Networks" shows it running, the credentials socket answers (list, hex dataset,
mode, refused write), a stock OpenThread joiner joins through `joiner` and is counted,
its map is read through HomeSM's API (`done`, kept, the joined device's link counted),
`network_settings` shows the credentials, and the network is stopped (its simulated RCP's
process ends, a joiner and a map are refused), stays stopped across a restart of the module,
is started and restarted through HomeSM's API, and the joined device is back on it; made a
router, it answers the map's query and the map holds a link each way ([testing](testing.md)).
