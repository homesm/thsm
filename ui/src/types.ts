// The shapes of thsm's JSON API (src/api.rs, src/network.rs, src/config.rs, src/infra.rs).

export type RadioStatus = {
  address: string; state: string; version: string; eui64: string; spinel: string;
  rcp_api: number | null; transmit_security: boolean; resets: number; frames_in: number; frames_out: number;
};

/** `GET /api/v1/networks/{id}`, the `hello` list and each event's `snapshot`. */
export type Snapshot = {
  id: string; name: string; enabled: boolean; radio: RadioStatus; role: string;
  rloc16: number | null; ext_address: string; network_name: string | null; channel: number | null;
  pan_id: number | null; ext_pan_id: string | null; mesh_local_prefix: string | null;
  partition_id: number | null; leader_router_id: number | null; routers: number; children: number;
  devices: number; has_dataset: boolean; commissioner: string; joiners: number; border_routing: boolean;
  omr_prefixes: string[]; border_agent_id: string; srp_hosts: number; interface: string;
  interface_up: boolean; uptime_s: number; last_error: string | null;
  /** Set by the UI: when this snapshot arrived (ms since 1970). */
  at?: number;
};

export type RouterInfo = {
  router_id: number; rloc16: number; ext_address: string | null; is_self: boolean; link: boolean;
  next_hop: number | null; path_cost: number | null; lq_in: number | null; lq_out: number | null;
  rssi: number | null; age_s: number | null; version: number | null;
};

export type ChildInfo = {
  ext_address: string; rloc16: number; mode: string; sleepy: boolean; timeout_s: number; age_s: number;
  rssi: number | null; link_margin: number; lq: number; version: number; addresses: string[];
  queued: number; polls: number; supervision_interval_s: number;
};

export type InfraRouter = {
  address: string; age_s: number; default_route: boolean; stub_router: boolean;
  on_link_prefixes: string[]; routes: string[];
};

export type NetDataPrefix = {
  prefix: string; stable: boolean;
  border_routers: {rloc16: number; preference: number; preferred: boolean; slaac: boolean; default_route: boolean; on_mesh: boolean}[];
  routes: {rloc16: number; preference: number; nat64: boolean}[];
};

/** `GET /api/v1/networks/{id}/details`. */
export type Details = {
  snapshot: Snapshot; routers: RouterInfo[]; children: ChildInfo[];
  parent: {ext_address: string; rloc16: number; rssi: number; lq: number} | null;
  addresses: string[];
  network_data: {prefixes?: NetDataPrefix[]; services?: {kind: string; servers: {rloc16: number}[]}[]; srp_servers?: Record<string, any>[]};
  address_cache: {eid: string; rloc16: number; state: string}[];
  counters: Record<string, Record<string, number>>;
  border_routing: {running: boolean; advertising_on_link_prefix: boolean; on_link_prefix?: string | null; omr_prefixes: string[]; infra_routers: InfraRouter[]; host_routes: string[]};
  joiners: {eui64: string | null; expires_in_s: number}[];
  energy_scan: [number, number][];
  diagnostics: DiagAnswer[];
  pings: {from: string; id: number; rtt_ms: number}[];
};

/** A Network Diagnostic answer as src/diag.rs decodes it (keys are the TLV names). */
export type DiagAnswer = {
  from: string; extAddress?: string; rloc16?: number; eui64?: string; version?: number;
  vendorName?: string; vendorModel?: string; vendorSwVersion?: string; threadStackVersion?: string;
  mode?: {rx_on_when_idle: boolean; device_type_ftd: boolean; full_network_data: boolean};
  route?: {id_sequence: number; routes: {router_id: number; rloc16: number; lq_out: number; lq_in: number; cost: number}[]};
  leaderData?: {partition_id: number; leader_router_id: number};
  ip6AddressList?: string[];
  childTable?: {timeout: number; link_quality: number; child_id: number; mode: number}[];
  [key: string]: unknown;
};

/** OTBR's dataset JSON (src/otbr.rs `dataset_json`). */
export type DatasetFields = {
  activeTimestamp?: {seconds: number; ticks: number; authoritative: boolean};
  networkKey?: string; networkName?: string; extPanId?: string; meshLocalPrefix?: string;
  panId?: number; channel?: number; pskc?: string; channelMask?: number;
  securityPolicy?: Record<string, number | boolean>;
};
/** `delay_ms`: for a pending dataset, the time left until it applies (when it was read). */
export type DatasetView = {tlvs: string; fields: DatasetFields; delay_ms?: number | null; pending_timestamp?: number | null};

export type SrpHost = {
  name: string; addresses: string[]; lease_s: number; remaining_s: number;
  services: {instance: string; type: string; subtypes: string[]; port: number; txt: Record<string, string>}[];
};

export type HeardBorderRouter = {instance: string; host: string | null; port: number | null; txt: Record<string, string>};

/** `GET /api/v1/networks/{id}/config`; also the body of POST and PUT. */
export type NetworkConfig = {id: string; name: string; radio: string; interface: string; enabled: boolean; srp: boolean};

export type Mqtt = {
  enabled: boolean; url: string; username: string; password: string; client_id: string;
  base_topic: string; discovery: boolean; discovery_prefix: string;
  /** TLS (mqtts://): PEM files on the thsm host. */
  ca_file: string; cert_file: string; key_file: string;
  /** Serve channel changes and forming over an existing network from the request topics. */
  destructive_requests: boolean;
};
export type Settings = {
  data_dir: string;
  server: {listen: string; otbr_listen: string; ui: boolean};
  auth: {otbr_writes: boolean; password_set: boolean};
  mqtt: Mqtt;
  infrastructure: {interface: string; mdns: boolean};
  log: {level: string};
};

export type Info = {
  name: string; version: string; networks: string[];
  auth: {required: boolean; signed_in: boolean};
  host: {os: string; thread_interface: boolean}; uptime_s: number;
};

/** One message of `GET /api/v1/events`. */
export type ApiEvent = {network: string | null; kind: string; data: any; snapshot?: Snapshot; networks?: Snapshot[]};
