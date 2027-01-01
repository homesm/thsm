// Dev-only fake thsm: answers fetch('/api/v1/…') and the /api/v1/events WebSocket with sample
// data, as src/api.rs would. Loaded only by `npm run dev:mock` (see vite.config.ts); never built.
// One formed network ("home", leader with routers, children and SRP services) and one without
// a dataset ("lab"). Open with `?signin` to try the sign-in page (password: thread-demo).
type Json = Record<string, any>;

const t0 = Date.now();
const hex = (n: number) => Array.from(crypto.getRandomValues(new Uint8Array(n)), b => b.toString(16).padStart(2, '0')).join('');
const later = (ms: number, f: () => void) => { setTimeout(f, ms); };

// ---- Datasets as hex TLVs (MeshCoP) ----
const tlv = (t: number, v: string) => t.toString(16).padStart(2, '0') + (v.length / 2).toString(16).padStart(2, '0') + v;
const u16 = (n: number) => n.toString(16).padStart(4, '0');
const utf8 = (s: string) => Array.from(new TextEncoder().encode(s), b => b.toString(16).padStart(2, '0')).join('');
function dataset(d: {name: string; channel: number; pan: number; xp: string; mlp: string; key: string; pskc: string; ts: number}) {
  const tlvs = tlv(0x0e, d.ts.toString(16).padStart(12, '0') + '0000') + tlv(0x00, '00' + u16(d.channel)) + '35060004001fffe0' + tlv(0x02, d.xp) + tlv(0x07, d.mlp)
    + tlv(0x05, d.key) + tlv(0x03, utf8(d.name)) + tlv(0x01, u16(d.pan)) + tlv(0x04, d.pskc) + '0c0402a0f7f8';
  const p = d.mlp.match(/..../g)!.map(g => g.replace(/^0+(?=.)/, '')).join(':');
  return {tlvs, fields: {activeTimestamp: {seconds: d.ts, ticks: 0, authoritative: false}, networkKey: d.key.toUpperCase(), networkName: d.name, extPanId: d.xp.toUpperCase(),
    meshLocalPrefix: `${p}::/64`, panId: d.pan, channel: d.channel, pskc: d.pskc.toUpperCase(),
    securityPolicy: {rotationTime: 672, obtainNetworkKey: true, nativeCommissioning: true, routers: true, externalCommissioning: true, commercialCommissioning: false, autonomousEnrollment: false, networkKeyProvisioning: false, tobleLink: true, nonCcmRouters: false},
    channelMask: 0x07fff800}};
}
function readTlvs(h: string) {
  const b = h.match(/../g)!.map(x => parseInt(x, 16)), v: Record<number, string> = {};
  for (let i = 0; i + 2 <= b.length; i += 2 + b[i + 1]) v[b[i]] = h.slice((i + 2) * 2, (i + 2 + b[i + 1]) * 2);
  if (!v[5] || !v[3] || !v[1] || !v[0]) return null;
  return {name: new TextDecoder().decode(new Uint8Array(v[3].match(/../g)!.map(x => parseInt(x, 16)))), channel: parseInt(v[0].slice(2), 16), pan: parseInt(v[1], 16),
    xp: v[2] ?? hex(8), mlp: v[7] ?? 'fd' + hex(7), key: v[5], pskc: v[4] ?? hex(16), ts: v[0x0e] ? parseInt(v[0x0e].slice(0, 12), 16) : 1};
}

// ---- The networks ----
const radio = (address: string, version: string, eui64: string) => ({address, state: 'ready', version, eui64, spinel: '4.3', rcp_api: 11, transmit_security: true, resets: 1, frames_in: 0, frames_out: 0});
const empty = {rloc16: null, ext_address: hex(8), network_name: null, channel: null, pan_id: null, ext_pan_id: null, mesh_local_prefix: null, partition_id: null, leader_router_id: null,
  routers: 0, children: 0, devices: 0, has_dataset: false, commissioner: 'disabled', joiners: 0, border_routing: false, omr_prefixes: [], border_agent_id: hex(16), srp_hosts: 0, last_error: null};
type Net = {s: Json; cfg: Json; active: Json | null; pending: Json | null; children: Json[]; routers: Json[]; joiners: Json[]; energy: [number, number][]; diag: Json[]; pings: Json[]; hosts: Json[]};
const nets: Net[] = [];

const homeDataset = dataset({name: 'thsm-home', channel: 15, pan: 0x5a3c, xp: '1d7b3f9e2a6c4b80', mlp: 'fd3e9a1b7c2d4e5f', key: '6e2f1a9c4b7d3e8f0a5c2b9d1e7f4a3c', pskc: 'c3a1f09e7d2b4c6a8e1f3d5b7a9c0e2f', ts: Math.floor(t0 / 1000) - 86400 * 12});
const homeChildren = [
  {ext_address: '5e2a91c4f0b37d18', rloc16: 0x5c01, mode: 'n', sleepy: true, timeout_s: 240, age_s: 41, rssi: -62, link_margin: 33, lq: 3, version: 4, addresses: ['fd8b:41a2:93c7:1:5e2a:91c4:f0b3:7d18', 'fd3e:9a1b:7c2d:4e5f:9b1:22aa:31c0:1f'], queued: 0, polls: 312, supervision_interval_s: 129},
  {ext_address: 'a61f0e3d27c95b40', rloc16: 0x5c02, mode: 'rdn', sleepy: false, timeout_s: 240, age_s: 3, rssi: -55, link_margin: 40, lq: 3, version: 5, addresses: ['fd8b:41a2:93c7:1:a61f:e3d:27c9:5b40'], queued: 0, polls: 0, supervision_interval_s: 0},
  {ext_address: '0c77b2e9a4d1f356', rloc16: 0x5c03, mode: 'n', sleepy: true, timeout_s: 3600, age_s: 512, rssi: -84, link_margin: 11, lq: 1, version: 4, addresses: ['fd8b:41a2:93c7:1:c77:b2e9:a4d1:f356'], queued: 1, polls: 48, supervision_interval_s: 129},
  {ext_address: 'f2d4a8c1093e7b65', rloc16: 0x5c04, mode: 'n', sleepy: true, timeout_s: 240, age_s: 77, rssi: -71, link_margin: 24, lq: 2, version: 3, addresses: ['fd8b:41a2:93c7:1:f2d4:a8c1:93e:7b65'], queued: 0, polls: 140, supervision_interval_s: 0},
];
const homeRouters = [
  {router_id: 7, rloc16: 0x1c00, ext_address: '9a3c5e7f1b2d4068', is_self: false, link: true, next_hop: null, path_cost: 1, lq_in: 3, lq_out: 3, rssi: -58, age_s: 12, version: 4},
  {router_id: 23, rloc16: 0x5c00, ext_address: 'ae3f1c2b9d0e4471', is_self: true, link: false, next_hop: null, path_cost: 0, lq_in: null, lq_out: null, rssi: null, age_s: null, version: 5},
  {router_id: 41, rloc16: 0xa400, ext_address: '27e1d9b3c5a7f804', is_self: false, link: true, next_hop: null, path_cost: 3, lq_in: 2, lq_out: 1, rssi: -79, age_s: 25, version: 4},
];
const svc = (instance: string, type: string, port: number, txt: Json, subtypes: string[] = []) => ({instance, type, subtypes, port, txt});
const homeHosts = [
  {name: 'E2A3F1C09B4D7781.default.service.arpa.', addresses: ['fd8b:41a2:93c7:1:5e2a:91c4:f0b3:7d18'], lease_s: 7200, remaining_s: 5321,
    services: [svc('7C6B91A0D2E3F455-00000000A1B2C3D4._matter._tcp.default.service.arpa.', '_matter._tcp.default.service.arpa.', 5540, {SII: '800', SAI: '800', T: '0'}, ['_IA1B2C3D4E5F6A7B8._sub'])]},
  {name: 'Nanoleaf-Essentials-A19.default.service.arpa.', addresses: ['fd8b:41a2:93c7:1:a61f:e3d:27c9:5b40'], lease_s: 7200, remaining_s: 6870,
    services: [svc('7C6B91A0D2E3F455-00000000A1B2C3D5._matter._tcp.default.service.arpa.', '_matter._tcp.default.service.arpa.', 5540, {SII: '5000', SAI: '300', T: '1'}),
      svc('Nanoleaf A19 3F2C._hap._udp.default.service.arpa.', '_hap._udp.default.service.arpa.', 5683, {'c#': '4', ff: '2', id: '3F:2C:91:0A:44:BE', md: 'NL45', s: '1', sf: '0', ci: '5'})]},
  {name: '0C77B2E9A4D1F356.default.service.arpa.', addresses: ['fd8b:41a2:93c7:1:c77:b2e9:a4d1:f356'], lease_s: 7200, remaining_s: 1204,
    services: [svc('7C6B91A0D2E3F455-00000000A1B2C3D6._matter._tcp.default.service.arpa.', '_matter._tcp.default.service.arpa.', 5540, {SII: '4000', SAI: '300', T: '0'})]},
  {name: 'F2D4A8C1093E7B65.default.service.arpa.', addresses: ['fd8b:41a2:93c7:1:f2d4:a8c1:93e:7b65'], lease_s: 7200, remaining_s: 4410, services: []},
];
nets.push({
  s: {id: 'home', name: 'Home', enabled: true, radio: {...radio('/dev/ttyS2 at 460800 baud', 'SL-OPENTHREAD/2.4.4.0_GitHub-7074a43e4; EFR32; Jan 15 2025 10:00:00', '0c4314fffe7a2b91'), frames_in: 1849302, frames_out: 1203381},
    ...empty, role: 'leader', rloc16: 0x5c00, ext_address: 'ae3f1c2b9d0e4471', network_name: 'thsm-home', channel: 15, pan_id: 0x5a3c, ext_pan_id: '1d7b3f9e2a6c4b80',
    mesh_local_prefix: 'fd3e:9a1b:7c2d:4e5f::/64', partition_id: 1734920117, leader_router_id: 23, routers: 3, children: 4, devices: 6, has_dataset: true, border_routing: true,
    omr_prefixes: ['fd8b:41a2:93c7:1::/64'], srp_hosts: 4, interface: 'wpan0', interface_up: true, uptime_s: 0},
  cfg: {id: 'home', name: 'Home', radio: 'serial:///dev/ttyS2?baud=460800', interface: 'wpan0', enabled: true, srp: true},
  active: homeDataset, pending: null, children: homeChildren, routers: homeRouters, joiners: [],
  energy: [], diag: [], pings: [], hosts: homeHosts,
});
nets.push({
  s: {id: 'lab', name: 'Lab bench', enabled: true, radio: radio('tcp 192.168.1.41:6638', 'OPENTHREAD/thread-reference-20250612; CC2652P; Jun 12 2025 08:30:00', '00124b0029a8c3f1'),
    ...empty, role: 'disabled', interface: 'wpan1', interface_up: false, uptime_s: 0},
  cfg: {id: 'lab', name: 'Lab bench', radio: 'tcp://192.168.1.41:6638', interface: 'wpan1', enabled: true, srp: true},
  active: null, pending: null, children: [], routers: [], joiners: [], energy: [], diag: [], pings: [], hosts: [],
});

function snap(n: Net) {
  const s = n.s;
  s.uptime_s = Math.round((Date.now() - t0) / 1000) + 3 * 86400 + 4000;
  s.children = n.children.length; s.routers = n.routers.length; s.devices = n.children.length + n.routers.filter(r => !r.is_self).length;
  s.joiners = n.joiners.length; s.srp_hosts = n.hosts.length;
  s.radio.frames_in += 37; s.radio.frames_out += 21;
  return structuredClone(s);
}

// ---- Events ----
const sockets = new Set<MockSocket>();
function emit(n: Net | null, kind: string, data: Json = {}) {
  const m = {network: n ? n.s.id : null, kind, data, ...(n ? {snapshot: snap(n)} : {})};
  for (const s of sockets) s.push(m);
}
class MockSocket {
  static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
  readyState = 0; onopen: any = null; onmessage: any = null; onclose: any = null; onerror: any = null;
  constructor(public url: string) {
    later(60, () => {
      if (auth.required && !auth.signed_in) { this.readyState = 3; this.onclose?.({code: 1006}); return; }
      sockets.add(this); this.readyState = 1; this.onopen?.({});
      this.push({kind: 'hello', networks: nets.map(snap)});
    });
  }
  push(m: Json) { later(5, () => { if (this.readyState === 1) this.onmessage?.({data: JSON.stringify(m)}); }); }
  send() {}
  close() { if (this.readyState >= 2) return; this.readyState = 3; sockets.delete(this); later(0, () => this.onclose?.({code: 1000})); }
}
// From the console: thsmMock.drop() ends the event stream as a restarting daemon would.
(window as any).thsmMock = {drop: () => { for (const s of [...sockets]) { s.readyState = 3; sockets.delete(s); s.onclose?.({code: 1006}); } }};
const RealWebSocket = window.WebSocket;
window.WebSocket = function (url: string, protocols?: string | string[]) {
  return url.includes('/api/v1/events') ? new MockSocket(url) : new RealWebSocket(url, protocols);
} as any;
Object.assign(window.WebSocket, {CONNECTING: 0, OPEN: 1, CLOSING: 2, CLOSED: 3});

// ---- Logs (tracing's format, as thsm writes them) ----
const logs: string[] = [];
function log(level: string, text: string) {
  logs.push(`${new Date().toISOString().slice(0, 23)}456Z ${level.padStart(5)} ${text}`);
  if (logs.length > 2000) logs.shift();
}
log('INFO', 'thsm 0.1.0 starting with 2 network(s)');
log('INFO', 'network home: radio open: /dev/ttyS2 at 460800 baud');
log('INFO', 'network lab: radio open: tcp 192.168.1.41:6638');
log('INFO', 'web UI and API on http://0.0.0.0:8091');
log('INFO', 'OTBR-compatible REST API on http://0.0.0.0:8081');
log('INFO', 'network home: host interface wpan0 up');
log('WARN', 'network home: router 41 link quality dropped to 1');
log('DEBUG', 'network home: SRP update from fd8b:41a2:93c7:1:5e2a:91c4:f0b3:7d18 accepted');
log('ERROR', 'mqtt: connection refused by 192.168.1.10:1883');

// ---- Settings and sign-in ----
const auth = {required: new URLSearchParams(location.search).has('signin'), signed_in: false};
const settings: Json = {
  data_dir: '/var/lib/thsm', server: {listen: '0.0.0.0:8091', otbr_listen: '0.0.0.0:8081', ui: true},
  auth: {otbr_writes: true, password_set: auth.required},
  mqtt: {enabled: false, url: 'mqtt://127.0.0.1:1883', username: '', password: '', client_id: 'thsm', base_topic: 'thsm', discovery: true, discovery_prefix: 'homeassistant', ca_file: '', cert_file: '', key_file: '', destructive_requests: false},
  infrastructure: {interface: 'eth0', mdns: true}, log: {level: 'info'},
};

// ---- Routes ----
class Fail extends Error { constructor(public status: number, message: string) { super(message); } }
const net = (id: string) => { const n = nets.find(x => x.s.id === id); if (!n) throw new Fail(404, 'no such network'); return n; };
const attach = (n: Net) => {
  n.s.role = 'detached'; emit(n, 'role', {role: 'detached', rloc16: 0xfffe});
  later(1500, () => {
    if (n.s.role !== 'detached') return;
    Object.assign(n.s, {role: 'leader', rloc16: n.s.rloc16 ?? 0x2c00, partition_id: Math.floor(Math.random() * 2 ** 31), leader_router_id: (n.s.rloc16 ?? 0x2c00) >> 10, border_routing: true});
    if (!n.routers.length) n.routers = [{router_id: n.s.leader_router_id, rloc16: n.s.rloc16, ext_address: n.s.ext_address, is_self: true, link: false, next_hop: null, path_cost: 0, lq_in: null, lq_out: null, rssi: null, age_s: null, version: 5}];
    if (!n.s.omr_prefixes.length) n.s.omr_prefixes = [`fd${hex(1)}:${hex(2)}:${hex(2)}:1::/64`];
    emit(n, 'role', {role: 'leader', rloc16: n.s.rloc16});
    emit(n, 'network_data');
  });
};
function useDataset(n: Net, d: Json) {
  n.active = d;
  Object.assign(n.s, {has_dataset: true, network_name: d.fields.networkName, channel: d.fields.channel, pan_id: d.fields.panId, ext_pan_id: d.fields.extPanId.toLowerCase(), mesh_local_prefix: d.fields.meshLocalPrefix});
  emit(n, 'dataset', {which: 'active'});
}
function details(n: Net) {
  return {snapshot: snap(n), routers: n.routers, children: n.children, parent: null,
    addresses: n.s.has_dataset && n.s.role !== 'disabled' ? [`fe80::${n.s.ext_address.match(/..../g).map((g: string) => g.replace(/^0+(?=.)/, '')).join(':')}`, `${n.s.mesh_local_prefix.replace('::/64', '')}:0:ff:fe00:${n.s.rloc16.toString(16)}`, `${n.s.mesh_local_prefix.replace('::/64', '')}:7a2c:19e4:b3d1:5f06`, ...n.s.omr_prefixes.map((p: string) => p.replace('::/64', ':41f:c39a:1e27:d804'))] : [],
    network_data: {prefixes: n.s.omr_prefixes.map((p: string) => ({prefix: p, stable: true, border_routers: [{rloc16: n.s.rloc16, stable: true, preference: 0, preferred: true, slaac: true, dhcp: false, configure: false, default_route: false, on_mesh: true, nd_dns: false}], routes: [], context: {id: 1, compress: true, length: 64}}))
      .concat(n.s.has_dataset ? [{prefix: 'fd8b:41a2:93c7:2::/96', stable: true, border_routers: [], routes: [{rloc16: n.s.rloc16, stable: true, preference: 0, nat64: true, adv_pio: false}], context: null}] : []),
      services: [{service_id: 0, enterprise: 44970, data: '5d', stable: true, kind: 'dns_srp_unicast', servers: [{rloc16: n.s.rloc16, data: '', stable: true}]}], commissioning: null, srp_servers: []},
    address_cache: [],
    counters: {mac: {tx_total: 120233, tx_unicast: 80122, tx_broadcast: 40111, tx_acked: 79001, tx_no_ack: 1121, tx_err_cca: 12, rx_total: 190211, rx_err_security: 3, rx_duplicated: 210},
      mle: {rx: 12011, tx: 11903, attach_attempts: 1, partition_changes: 0, role_leader: 1}, mesh: {tx_messages: 50122, tx_failed: 31, forwarded: 1203, to_host: 22011, from_host: 21877, dropped_no_route: 4},
      radio: {frames_in: n.s.radio.frames_in, frames_out: n.s.radio.frames_out, bad_frames: 0, resets: 1, timeouts: 0, tx_ok: 80001, tx_no_ack: 1121, tx_busy: 3, tx_other: 0, rx: 190211}},
    border_routing: {running: n.s.border_routing, advertising_on_link_prefix: false, omr_prefixes: n.s.omr_prefixes,
      infra_routers: n.s.has_dataset ? [
        {address: 'fe80::1a2b:3cff:fe4d:5e6f', age_s: 42, default_route: true, stub_router: false, on_link_prefixes: ['2001:db8:1200:4e00::/64'], routes: []},
        {address: 'fe80::8c1:d2ff:fe0a:b77c', age_s: 130, default_route: false, stub_router: true, on_link_prefixes: [], routes: ['fd5c:13aa:9b20:1::/64']}] : [],
      host_routes: n.s.has_dataset ? [n.s.mesh_local_prefix, ...n.s.omr_prefixes] : []},
    joiners: n.joiners.map(j => ({eui64: j.eui64, expires_in_s: Math.max(0, Math.round((j.until - Date.now()) / 1000))})),
    energy_scan: n.energy, diagnostics: n.diag, pings: n.pings};
}
function answer(n: Net, r: Json): Json {
  const self = r.is_self, kids = self ? n.children : r.router_id === 7 ? [{child_id: 1, link_quality: 3, timeout: 240, mode: 4}] : [];
  return {from: `${n.s.mesh_local_prefix.replace('::/64', '')}::ff:fe00:${r.rloc16.toString(16)}`, extAddress: r.ext_address, rloc16: r.rloc16,
    mode: {rx_on_when_idle: true, device_type_ftd: true, full_network_data: true},
    route: {id_sequence: 112, routes: n.routers.map(x => ({router_id: x.router_id, rloc16: x.rloc16, lq_out: x.rloc16 === r.rloc16 ? 0 : x.router_id === 41 || r.router_id === 41 ? 1 : 3, lq_in: x.rloc16 === r.rloc16 ? 0 : x.router_id === 41 || r.router_id === 41 ? 2 : 3, cost: 1}))},
    leaderData: {partition_id: n.s.partition_id, weighting: 64, data_version: 18, stable_data_version: 9, leader_router_id: n.s.leader_router_id},
    ip6AddressList: [`${n.s.mesh_local_prefix.replace('::/64', '')}::ff:fe00:${r.rloc16.toString(16)}`],
    childTable: kids.map((c: Json) => 'child_id' in c ? c : {timeout: c.timeout_s, link_quality: c.lq, child_id: c.rloc16 & 0x1ff, mode: c.sleepy ? 4 : 15}),
    version: r.version, vendorName: self ? 'HomeSM' : r.router_id === 7 ? 'Nanoleaf' : 'Eve Systems', vendorModel: self ? 'thsm' : r.router_id === 7 ? 'Essentials A19' : 'Eve Energy',
    vendorSwVersion: self ? '0.1.0' : '3.5.1', macCounters: '00000000000001f400000000'};
}

type Handler = (m: RegExpMatchArray, body: Json) => any;
const routes: [string, RegExp, Handler][] = [
  ['GET', /^info$/, () => ({name: 'thsm', version: '0.1.0', networks: nets.map(n => n.s.id), auth, host: {os: 'linux', thread_interface: true}, uptime_s: Math.round((Date.now() - t0) / 1000) + 300000})],
  ['POST', /^auth\/login$/, (_, b) => { if (!auth.required) return {token: ''}; if (b.password !== 'thread-demo') throw new Fail(401, 'wrong password'); auth.signed_in = true; return {token: hex(24)}; }],
  ['POST', /^auth\/logout$/, () => { auth.signed_in = false; return {}; }],
  ['GET', /^networks$/, () => nets.map(snap)],
  ['POST', /^networks$/, (_, b) => {
    if (!/^[a-z0-9-]{1,32}$/.test(b.id)) throw new Fail(400, 'the id is a-z, 0-9 and -, at most 32 characters');
    if (nets.some(n => n.s.id === b.id)) throw new Fail(409, 'a network with this id exists');
    if (nets.length >= 8) throw new Fail(409, 'at most 8 networks');
    const cfg = {interface: `wpan${nets.length}`, enabled: true, srp: true, ...b};
    const n: Net = {s: {id: b.id, name: b.name, enabled: true, radio: {...radio(b.radio.replace(/^serial:\/\/(.*?)\?baud=(\d+).*/, '$1 at $2 baud'), 'OPENTHREAD/1.4.0; CC2652P; Mar 3 2025 12:00:00', '00124b00' + hex(4)), state: 'starting'}, ...empty, ext_address: hex(8), role: 'disabled', interface: cfg.interface, interface_up: false, uptime_s: 0},
      cfg, active: null, pending: null, children: [], routers: [], joiners: [], energy: [], diag: [], pings: [], hosts: []};
    nets.push(n); emit(null, 'networks');
    later(1800, () => { n.s.radio.state = 'ready'; emit(n, 'radio', {state: 'ready', version: n.s.radio.version}); });
    return null;
  }],
  ['GET', /^networks\/([a-z0-9-]+)$/, m => snap(net(m[1]))],
  ['PUT', /^networks\/([a-z0-9-]+)$/, (m, b) => { const n = net(m[1]); n.cfg = {...b, id: m[1]}; n.s.name = b.name; emit(null, 'networks'); return null; }],
  ['DELETE', /^networks\/([a-z0-9-]+)$/, m => { nets.splice(nets.indexOf(net(m[1])), 1); emit(null, 'networks'); return null; }],
  ['GET', /^networks\/([a-z0-9-]+)\/config$/, m => net(m[1]).cfg],
  ['GET', /^networks\/([a-z0-9-]+)\/details$/, m => details(net(m[1]))],
  ['POST', /^networks\/([a-z0-9-]+)\/form$/, (m, b) => {
    const n = net(m[1]);
    if (b.channel !== undefined && (b.channel < 11 || b.channel > 26)) throw new Fail(400, 'the channel must be 11 to 26');
    const ch = b.channel ?? [15, 20, 25][Math.floor(Math.random() * 3)];
    const d = dataset({name: b.name ?? `thsm-${hex(2)}`, channel: ch, pan: b.pan_id ?? parseInt(hex(2), 16) & 0xfffe, xp: hex(8), mlp: 'fd' + hex(7), key: hex(16), pskc: hex(16), ts: 1});
    n.s.rloc16 = (Math.floor(Math.random() * 62) + 1) << 10;
    useDataset(n, d); attach(n);
    return d.fields;
  }],
  ['POST', /^networks\/([a-z0-9-]+)\/start$/, m => { const n = net(m[1]); if (!n.active) throw new Fail(409, 'there is no active dataset'); attach(n); return null; }],
  ['POST', /^networks\/([a-z0-9-]+)\/stop$/, m => { const n = net(m[1]); Object.assign(n.s, {role: 'disabled', border_routing: false, partition_id: null, leader_router_id: null}); emit(n, 'role', {role: 'disabled', rloc16: 0xfffe}); return null; }],
  ['POST', /^networks\/([a-z0-9-]+)\/factory-reset$/, m => {
    const n = net(m[1]);
    Object.assign(n.s, {...empty, ext_address: n.s.ext_address, role: 'disabled'}); Object.assign(n, {active: null, pending: null, children: [], routers: [], joiners: [], hosts: [], diag: []});
    emit(n, 'role', {role: 'disabled', rloc16: 0xfffe}); emit(n, 'dataset', {which: 'active'}); return null;
  }],
  ['GET', /^networks\/([a-z0-9-]+)\/dataset$/, m => { const n = net(m[1]); return {active: n.active, pending: n.pending}; }],
  ['PUT', /^networks\/([a-z0-9-]+)\/dataset\/active$/, (m, b) => {
    const n = net(m[1]);
    if (n.s.role !== 'disabled') throw new Fail(409, 'the network is running; stop it first or use a pending dataset');
    let d: Json | null = null;
    if (b.tlvs) { const r = /^([0-9a-f]{2})+$/i.test(b.tlvs) ? readTlvs(b.tlvs.toLowerCase()) : null; if (!r) throw new Fail(400, 'the dataset is not complete (key, name, PAN, channel, prefixes, PSKc, policy, mask, timestamp)'); d = dataset(r); }
    else if (b.fields?.networkKey && b.fields.networkName && b.fields.channel) {
      const f = b.fields; d = dataset({name: f.networkName, channel: f.channel, pan: f.panId ?? 0x1234, xp: (f.extPanId ?? hex(8)).toLowerCase(), mlp: 'fd' + hex(7), key: f.networkKey.toLowerCase(), pskc: (f.pskc ?? hex(16)).toLowerCase(), ts: f.activeTimestamp?.seconds ?? 1});
    } else throw new Fail(400, 'the dataset is not complete (key, name, PAN, channel, prefixes, PSKc, policy, mask, timestamp)');
    n.s.rloc16 = (Math.floor(Math.random() * 62) + 1) << 10;
    useDataset(n, d); return null;
  }],
  ['POST', /^networks\/([a-z0-9-]+)\/channel$/, (m, b) => {
    const n = net(m[1]);
    if (b.channel < 11 || b.channel > 26) throw new Fail(409, 'the channel must be 11 to 26');
    if (n.s.role === 'disabled') throw new Fail(409, 'the network is not running');
    const delay = Math.max(30, b.delay_s ?? 300);
    n.pending = structuredClone(n.active); n.pending!.fields.channel = b.channel; emit(n, 'dataset', {which: 'pending'});
    later(Math.min(delay, 45) * 1000, () => {
      if (!n.pending) return;
      n.active = dataset({...readTlvs(n.active!.tlvs)!, channel: b.channel}); n.pending = null; n.s.channel = b.channel;
      emit(n, 'dataset', {which: 'active'});
    });
    return 7;
  }],
  ['POST', /^networks\/([a-z0-9-]+)\/joiners$/, (m, b) => {
    const n = net(m[1]), code = String(b.pskd || '').trim().toUpperCase();
    if (!/^[0-9A-HJ-NPR-Y]{6,32}$/.test(code)) throw new Fail(409, 'the joiner code is 6 to 32 characters: digits and capital letters except I, O, Q, Z');
    const eui = b.eui64 === '*' || !b.eui64 ? null : String(b.eui64).replace(/[:-]/g, '').toLowerCase();
    n.joiners = n.joiners.filter(j => j.eui64 !== eui); n.joiners.push({eui64: eui, until: Date.now() + (b.timeout_s ?? 120) * 1000});
    if (n.s.commissioner === 'disabled') {
      n.s.commissioner = 'petitioning';
      later(600, () => { n.s.commissioner = 'active'; emit(n, 'commissioner', {active: true}); });
    }
    const jid = hex(8);
    later(4000, () => emit(n, 'joiner', {joiner_id: jid, state: 'connecting', text: `joiner ${jid} is connecting`}));
    if (code.startsWith('BAD')) later(6500, () => emit(n, 'joiner', {joiner_id: jid, state: 'failed', text: `joiner ${jid}: DTLS failed (BadFinished); is the joiner code right?`}));
    else {
      later(7000, () => emit(n, 'joiner', {joiner_id: jid, state: 'accepted', vendor: 'Nordic Semiconductor', model: 'nRF52840-DK', text: `joiner ${jid} (Nordic Semiconductor nRF52840-DK) accepted`}));
      later(9500, () => {
        const ext = eui ?? hex(8), rloc16 = (n.s.rloc16 & 0xfc00) | (n.children.length + 1);
        n.children.push({ext_address: ext, rloc16, mode: 'rdn', sleepy: false, timeout_s: 240, age_s: 1, rssi: -66, link_margin: 29, lq: 3, version: 5, addresses: [], queued: 0, polls: 0, supervision_interval_s: 0});
        emit(n, 'device_joined', {ext_address: ext, rloc16});
      });
    }
    return null;
  }],
  ['DELETE', /^networks\/([a-z0-9-]+)\/joiners\/([^/]+)$/, m => { const n = net(m[1]), e = m[2] === 'any' || m[2] === '*' ? null : m[2].toLowerCase(); n.joiners = n.joiners.filter(j => j.eui64 !== e); return null; }],
  ['POST', /^networks\/([a-z0-9-]+)\/commissioner$/, (m, b) => {
    const n = net(m[1]); n.s.commissioner = b.enable ? 'active' : 'disabled'; if (!b.enable) n.joiners = [];
    emit(n, 'commissioner', {active: !!b.enable}); return null;
  }],
  ['POST', /^networks\/([a-z0-9-]+)\/energy-scan$/, m => {
    const n = net(m[1]);
    if (n.s.radio.state !== 'ready') throw new Fail(409, 'the radio is not ready');
    later(2200, () => {
      const busy: Record<number, number> = {11: -62, 12: -66, 13: -71, 16: -78, 17: -69, 18: -74, 21: -82, 22: -76, 23: -80};
      n.energy = Array.from({length: 16}, (_, i) => [i + 11, (busy[i + 11] ?? -94) + Math.floor(Math.random() * 5) - 2] as [number, number]);
      emit(n, 'energy_scan', {results: n.energy});
    });
    return null;
  }],
  ['POST', /^networks\/([a-z0-9-]+)\/ping$/, (m, b) => {
    const n = net(m[1]); if (!/:/.test(b.address)) throw new Fail(400, 'not an IPv6 address');
    if (n.s.role === 'disabled') throw new Fail(409, 'no source address');
    const id = n.pings.length + 1;
    if (!b.address.startsWith('fd00:dead')) later(40, () => { n.pings = [...n.pings.slice(-15), {from: b.address, id, rtt_ms: 18 + Math.floor(Math.random() * 40)}]; });
    return id;
  }],
  ['POST', /^networks\/([a-z0-9-]+)\/topology$/, m => {
    const n = net(m[1]); if (!n.s.mesh_local_prefix) return 0;
    n.routers.forEach((r, i) => later(300 + i * 450, () => { const a = answer(n, r); n.diag = [...n.diag.filter(x => x.from !== a.from), a]; emit(n, 'diagnostics', a); }));
    return 3;
  }],
  ['POST', /^networks\/([a-z0-9-]+)\/diagnostics$/, (m, b) => {
    const n = net(m[1]); if (!/:/.test(b.address)) throw new Fail(400, 'not an IPv6 address');
    const targets = b.address.startsWith('ff') ? n.routers : [n.routers.find(r => b.address.endsWith(`fe00:${r.rloc16.toString(16)}`)) ?? n.routers[0]];
    targets.filter(Boolean).forEach((r, i) => later(400 + i * 300, () => { const a = answer(n, r); n.diag = [...n.diag.filter(x => x.from !== a.from), a]; emit(n, 'diagnostics', a); }));
    return 4;
  }],
  ['GET', /^networks\/([a-z0-9-]+)\/services$/, m => net(m[1]).hosts.map(h => ({...h, remaining_s: Math.max(0, h.remaining_s - Math.round((Date.now() - t0) / 1000))}))],
  ['GET', /^networks\/([a-z0-9-]+)\/backup$/, m => { const n = net(m[1]); return {format: 1, active_dataset: n.active?.tlvs ?? null, pending_dataset: null, mac_frame_counter: 1203000, mle_frame_counter: 52000, key_sequence: 0, ext_address: n.s.ext_address, rloc16: n.s.rloc16, children: []}; }],
  ['GET', /^border-routers$/, () => [
    ...nets.filter(n => n.s.has_dataset && n.s.role !== 'disabled').map(n => ({instance: `thsm ${n.s.border_agent_id.slice(0, 4).toUpperCase()}._meshcop._udp.local.`, host: 'smhub.local.', port: 49154, txt: {nn: n.s.network_name, xp: n.s.ext_pan_id, vn: 'HomeSM', mn: 'thsm', rv: '1', tv: '1.4.0', sb: '000009b1', id: n.s.border_agent_id}})),
    {instance: 'HomePod._meshcop._udp.local.', host: 'HomePod.local.', port: 49191, txt: {nn: 'MyHome1023', xp: '9e1a77c2d03f5b61', vn: 'Apple Inc.', mn: 'HomePod', rv: '1', tv: '1.3.0'}},
  ]],
  ['GET', /^radios$/, () => ({serial_ports: ['/dev/ttyS1', '/dev/ttyS2', '/dev/ttyUSB0'], bauds: [115200, 230400, 460800, 921600]})],
  ['GET', /^interfaces$/, () => [{name: 'eth0', default_route: true, addresses: ['192.168.1.146', 'fe80::c9d6:1c1f:b06f:21c8']}, {name: 'wlan0', default_route: false, addresses: []}]],
  ['GET', /^settings$/, () => ({...structuredClone(settings), mqtt: {...settings.mqtt, password: settings.mqtt.password ? '********' : ''}})],
  ['PUT', /^settings$/, (_, b) => {
    if (b.mqtt) settings.mqtt = {...b.mqtt, password: b.mqtt.password === '********' ? settings.mqtt.password : b.mqtt.password};
    if (b.infrastructure) settings.infrastructure = b.infrastructure;
    if (b.log) settings.log = b.log;
    if (b.otbr_writes !== undefined) settings.auth.otbr_writes = b.otbr_writes;
    if (b.password !== undefined) {
      if (b.password && b.password.length < 8) throw new Fail(400, 'the password is at least 8 characters');
      settings.auth.password_set = !!b.password; auth.required = !!b.password; auth.signed_in = false;
    }
    return {saved: true, restart_needed: true};
  }],
  ['GET', /^logs$/, () => logs.slice()],
];

const realFetch = window.fetch.bind(window);
window.fetch = async (input: RequestInfo | URL, init: RequestInit = {}) => {
  const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
  const path = new URL(url, location.href).pathname;
  if (!path.startsWith('/api/v1/')) return realFetch(input, init);
  const rest = path.slice(8), method = (init.method || 'GET').toUpperCase();
  const reply = (status: number, value: unknown) => new Response(value === null ? '' : JSON.stringify(value), {status, headers: {'Content-Type': 'application/json'}});
  await new Promise(r => setTimeout(r, 80 + Math.random() * 120));
  if (auth.required && !auth.signed_in && rest !== 'info' && !rest.startsWith('auth/')) return reply(401, {error: 'sign in first'});
  for (const [verb, pattern, handler] of routes) {
    const m = rest.match(pattern);
    if (!m || verb !== method) continue;
    try {
      const body = typeof init.body === 'string' && init.body ? JSON.parse(init.body) : {};
      const value = await handler(m, body);
      log('DEBUG', `api: ${method} /api/v1/${rest}`);
      return reply(200, value === undefined ? null : value);
    } catch (e) {
      if (e instanceof Fail) return reply(e.status, {error: e.message});
      throw e;
    }
  }
  console.info('[mock] unhandled', method, rest);
  return reply(404, {error: `not in the mock: ${method} ${rest}`});
};
