// One network's page: set up when it has no dataset, otherwise its views.
import {useState} from 'preact/hooks';
import {api} from './api';
import AddDevice from './AddDevice';
import Credentials from './Credentials';
import {useDetails} from './details';
import NetworkEditor from './NetworkEditor';
import {RemoveNetwork, useEditNetwork} from './Networks';
import {BorderRouting, Services} from './Services';
import Setup from './Setup';
import {StateBadges, modeText, radioState, running} from './status';
import {setSnapshot, useStore} from './store';
import {go, href, type View} from './route';
import Tools from './Tools';
import Topology from './Topology';
import type {Details, Snapshot} from './types';
import {ConfirmDialog, Rows, download, duration, hex4, pairs, plural, useAction, when} from './ui';

const LABELS: Record<View, string> = {
  overview: 'Overview', credentials: 'Credentials', 'add-device': 'Add device', topology: 'Topology',
  services: 'Services', 'border-routing': 'Border routing', tools: 'Tools',
};
/** The views that show the network's tables. */
const DETAIL_VIEWS: View[] = ['overview', 'add-device', 'topology', 'border-routing', 'tools'];

function StartStop({s}: {s: Snapshot}) {
  const {busy, error, run} = useAction();
  const on = s.role !== 'disabled';
  async function toggle() {
    await run(async () => {
      await api(`networks/${s.id}/${on ? 'stop' : 'start'}`, 'POST');
      setSnapshot(await api<Snapshot>(`networks/${s.id}`));
    });
  }
  return <>{error && <span class="error" role="alert">{error}</span>}
    <button type="button" class={on ? '' : 'primary'} onClick={toggle} disabled={busy}>{busy ? (on ? 'Stopping…' : 'Starting…') : on ? 'Stop network' : 'Start network'}</button></>;
}

function Counters({counters}: {counters: Details['counters']}) {
  const names: Record<string, string> = {mac: 'MAC', mle: 'MLE', mesh: 'Mesh', radio: 'Radio'};
  return <details class="panel counters"><summary><h2>Counters</h2></summary>
    <div class="counter-grid">{Object.entries(counters || {}).map(([group, values]) => <section key={group}><h3>{names[group] ?? group}</h3>
      <table><tbody>{Object.entries(values || {}).map(([k, v]) => <tr key={k}><th scope="row">{k.replace(/_/g, ' ')}</th><td class="num">{Number(v).toLocaleString()}</td></tr>)}</tbody></table></section>)}</div>
  </details>;
}

function Maintenance({s}: {s: Snapshot}) {
  const [reset, setReset] = useState(false), [remove, setRemove] = useState(false);
  const edit = useEditNetwork(), store = useStore(), resetting = useAction();
  const saving = useAction();
  // Read through fetch, so an error shows here instead of downloading as the file.
  const backup = () => saving.run(async () => download(`thsm-${s.id}.json`, JSON.stringify(await api(`networks/${s.id}/backup`), null, 2) + '\n', 'application/json'));
  return <section class="panel" aria-labelledby="maintenance">
    <h2 id="maintenance">Maintenance</h2>
    <div class="maintenance">
      {s.has_dataset && <div><button type="button" onClick={backup} disabled={saving.busy}>{saving.busy ? 'Reading…' : 'Download backup'}</button><p class="hint">This network's saved state: datasets, keys, frame counters. Keep it private.</p>{saving.error && <p class="error" role="alert">{saving.error}</p>}</div>}
      <div><button type="button" onClick={() => edit.open(s.id)}>Change radio or name</button><p class="hint">The radio address, name, host interface and services.</p></div>
      {s.has_dataset && <div><button type="button" class="danger-outline" onClick={() => setReset(true)}>Factory reset</button><p class="hint">Forgets the Thread network: stops it and clears its credentials.</p></div>}
      <div><button type="button" class="danger-outline" onClick={() => setRemove(true)}>Remove network</button><p class="hint">Removes it from thsm.</p></div>
    </div>
    {edit.error && <p class="error" role="alert">{edit.error}</p>}
    {edit.editing && <NetworkEditor existing={edit.editing} count={store.networks.length} onClose={edit.close}/>}
    {reset && <ConfirmDialog title={`Factory reset ${s.name || s.id}?`} confirmLabel="Factory reset" busy={resetting.busy} error={resetting.error} onCancel={() => setReset(false)}
      description="thsm stops this Thread network and forgets its credentials and tables. Devices that joined it cannot reach it through thsm again until it is restored from its dataset. Copy the credentials first if you may need them."
      onConfirm={async () => { if (await resetting.run(async () => { await api(`networks/${s.id}/factory-reset`, 'POST'); setSnapshot(await api<Snapshot>(`networks/${s.id}`)); return true; })) setReset(false); }}/>}
    {remove && <RemoveNetwork s={s} onClose={() => setRemove(false)} onDone={() => go(href('networks'))}/>}
  </section>;
}

function Overview({s, details}: {s: Snapshot; details: (Details & {at: number}) | null}) {
  const r = s.radio, [radioText] = radioState(s);
  const parent = details?.parent;
  return <div class="grid-2">
    <section class="panel" aria-labelledby="thread-h">
      <h2 id="thread-h">Thread network</h2>
      <Rows rows={[
        ['Name', s.network_name], ['Channel', s.channel ? String(s.channel) : ''], ['PAN ID', hex4(s.pan_id)],
        ['Extended PAN ID', s.ext_pan_id && <code>{s.ext_pan_id}</code>], ['Mesh-local prefix', s.mesh_local_prefix && <code>{s.mesh_local_prefix}</code>],
        ['Role', s.role], ['RLOC16', hex4(s.rloc16)], ['Partition', s.partition_id !== null ? String(s.partition_id) : ''],
        ['Leader', s.leader_router_id !== null ? `router ${s.leader_router_id}` : ''],
        ['Devices', `${plural(s.devices - s.children, 'other router', 'other routers')}, ${plural(s.children, 'child', 'children')}`],
        ['Commissioner', s.commissioner], ['SRP hosts', String(s.srp_hosts)],
        ['Border routing', s.border_routing ? `on · ${s.omr_prefixes.join(', ') || 'no OMR prefix yet'}` : 'off'],
        ['Started', s.at ? when(s.at - s.uptime_s * 1000) : ''],
      ]}/>
      {parent && <p class="muted">Parent: {pairs(parent.ext_address)} ({hex4(parent.rloc16)}), RSSI {parent.rssi} dBm</p>}
    </section>
    <section class="panel" aria-labelledby="radio-h">
      <h2 id="radio-h">Radio</h2>
      <Rows rows={[
        ['State', radioText], ['Address', r.address && <code>{r.address}</code>], ['Firmware', r.version], ['EUI-64', r.eui64 && <code>{pairs(r.eui64)}</code>],
        ['Spinel', r.spinel], ['RCP API', r.rcp_api !== null ? String(r.rcp_api) : ''], ['Frame security', r.transmit_security ? 'in the radio' : 'in thsm'],
        ['Resets', String(r.resets)], ['Frames', `${r.frames_in.toLocaleString()} in, ${r.frames_out.toLocaleString()} out`],
        ['Host interface', s.interface ? `${s.interface} · ${s.interface_up ? 'up' : 'down'}` : 'none'],
      ]}/>
      {s.last_error && <p class="warning">{s.last_error}</p>}
    </section>
    {details && details.addresses.length > 0 && <section class="panel" aria-labelledby="addr-h">
      <h2 id="addr-h">Addresses of this border router</h2>
      <ul class="plain mono">{details.addresses.map(a => <li key={a}>{a}</li>)}</ul>
    </section>}
    {details && details.children.length > 0 && <section class="panel" aria-labelledby="kids-h">
      <h2 id="kids-h">Children</h2>
      <ul class="plain">{details.children.map(c => <li key={c.ext_address}><code>{pairs(c.ext_address)}</code> · {modeText(c.mode, c.sleepy)} · seen {duration(c.age_s)} ago</li>)}</ul>
    </section>}
    <Maintenance s={s}/>
    {details && <Counters counters={details.counters}/>}
  </div>;
}

export default function Network({id, view}: {id: string; view: View}) {
  const store = useStore(), s = store.networks.find(n => n.id === id);
  const shown: View = s && !s.has_dataset ? 'overview' : view;
  const {details, error, reload} = useDetails(id, !!s && s.has_dataset && DETAIL_VIEWS.includes(shown));
  if (!s) return <><header class="page-head"><div><p class="eyebrow">Networks</p><h1 tabIndex={-1}>No network “{id}”</h1></div></header>
    <p>This thsm has no network with this id. <a href={href('networks')}>See all networks</a>.</p></>;
  return <>
    <header class="page-head">
      <div><p class="eyebrow"><a href={href('networks')}>Networks</a> / {s.id}</p><h1 tabIndex={-1}>{s.name || s.id}</h1></div>
      <div class="actions"><StateBadges s={s}/>{s.has_dataset && <StartStop s={s}/>}</div>
    </header>
    {!s.has_dataset ? <><Setup s={s}/><Maintenance s={s}/></> : <>
      <nav class="view-switch" aria-label="Network views">
        {(Object.keys(LABELS) as View[]).map(v => <a key={v} href={href('network', id, v)} aria-current={shown === v ? 'page' : undefined}>{LABELS[v]}</a>)}
      </nav>
      {error && DETAIL_VIEWS.includes(shown) && <p class="error" role="alert">{error} <button type="button" class="link" onClick={reload}>Try again</button></p>}
      {!running(s) && s.role === 'disabled' && <p class="notice">This network is stopped. Start it to reach its devices.</p>}
      {shown === 'overview' && <Overview s={s} details={details}/>}
      {shown === 'credentials' && <Credentials s={s}/>}
      {shown === 'add-device' && <AddDevice s={s} details={details} reload={reload}/>}
      {shown === 'topology' && <Topology s={s} details={details} reload={reload}/>}
      {shown === 'services' && <Services s={s}/>}
      {shown === 'border-routing' && <BorderRouting s={s} details={details}/>}
      {shown === 'tools' && <Tools s={s} details={details} reload={reload}/>}
    </>}
  </>;
}
