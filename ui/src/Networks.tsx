// Every Thread network of this thsm, with its state at a glance; add, change and remove.
import {useState} from 'preact/hooks';
import {api} from './api';
import NetworkEditor from './NetworkEditor';
import {StateBadges, radioState, running} from './status';
import {refreshNetworks, useStore} from './store';
import {href} from './route';
import type {Info, NetworkConfig, Snapshot} from './types';
import {Badge, ConfirmDialog, hex4, plural, useAction} from './ui';

/** The most networks one thsm runs (src/config.rs MAX_NETWORKS). */
export const MAX_NETWORKS = 8;

export function RemoveNetwork({s, onClose, onDone}: {s: Snapshot; onClose: () => void; onDone?: () => void}) {
  const {busy, error, run} = useAction();
  return <ConfirmDialog title={`Remove ${s.name || s.id}?`} confirmLabel="Remove network" busy={busy} error={error} onCancel={onClose}
    description="thsm stops this network and forgets its settings. Thread devices on it keep their credentials but lose this border router. Copy the credentials or download a backup first if you want to set it up again."
    onConfirm={async () => { if (await run(async () => { await api(`networks/${s.id}`, 'DELETE'); await refreshNetworks(); return true; })) { onClose(); onDone?.(); } }}/>;
}

export function useEditNetwork() {
  const [editing, setEditing] = useState<NetworkConfig | null>(null);
  const {error, run} = useAction();
  const open = (id: string) => run(async () => setEditing(await api<NetworkConfig>(`networks/${id}/config`)));
  return {editing, close: () => setEditing(null), open, error};
}

function Card({s, onEdit, onRemove}: {s: Snapshot; onEdit: () => void; onRemove: () => void}) {
  const facts: [string, string, boolean?][] = s.has_dataset ? [
    ['Thread name', s.network_name ?? ''], ['Channel', s.channel ? String(s.channel) : ''], ['PAN ID', hex4(s.pan_id)],
    ['Devices', `${plural(s.devices - s.children, 'router', 'routers')}, ${plural(s.children, 'child', 'children')}`],
    ['SRP hosts', String(s.srp_hosts)], ['Border routing', s.border_routing ? 'on' : 'off'],
  ] : [['Radio', radioState(s)[0]], ['Radio firmware', s.radio.version || '—', true]];
  return <section class="panel network-card" aria-labelledby={`card-${s.id}`}>
    <div class="card-head"><h2 id={`card-${s.id}`}><a href={href('network', s.id)}>{s.name || s.id}</a></h2><StateBadges s={s}/></div>
    <p class="muted mono">{s.id} · {s.radio.address || 'no radio'}</p>
    <dl class="facts">{facts.map(([k, v, wide]) => <div key={k} class={wide ? 'wide' : undefined}><dt>{k}</dt><dd>{v || '—'}</dd></div>)}</dl>
    {s.last_error && <p class="warning">{s.last_error}</p>}
    <div class="actions">
      <a class="button primary" href={href('network', s.id)}>{s.has_dataset ? 'Open' : 'Set up'}</a>
      <button type="button" onClick={onEdit}>Change</button>
      <button type="button" onClick={onRemove}>Remove</button>
    </div>
  </section>;
}

export default function Networks({info}: {info: Info}) {
  const store = useStore(), nets = store.networks;
  const [adding, setAdding] = useState(false), [removing, setRemoving] = useState<Snapshot | null>(null);
  const edit = useEditNetwork();
  const up = nets.filter(running).length;
  return <>
    <header class="page-head"><div><p class="eyebrow">thsm</p><h1 tabIndex={-1}>Networks</h1></div>
      <div class="actions"><Badge tone={up ? 'success' : ''}>{nets.length ? `${up} of ${plural(nets.length, 'network', 'networks')} running` : 'No networks'}</Badge>
        <button type="button" class="primary" onClick={() => setAdding(true)} disabled={nets.length >= MAX_NETWORKS} title={nets.length >= MAX_NETWORKS ? `At most ${MAX_NETWORKS} networks` : undefined}>Add network</button></div></header>
    {!info.host.thread_interface && <p class="notice">thsm runs here without Thread network interfaces (they need Linux). Thread networks, their services and the APIs work; this computer itself cannot reach Thread devices over IPv6.</p>}
    {edit.error && <p class="error" role="alert">{edit.error}</p>}
    {nets.length === 0 ? <section class="panel empty-state">
      <h2>No Thread network yet</h2>
      <p>A Thread network runs on an OpenThread radio co-processor (RCP): a USB stick, a radio inside this device, or a network radio such as an SLZB device. Add a network, pick its radio, then form a new Thread network or restore one you have.</p>
      <button type="button" class="primary" onClick={() => setAdding(true)}>Add network</button>
    </section> : <div class="cards">{nets.map(s => <Card key={s.id} s={s} onEdit={() => edit.open(s.id)} onRemove={() => setRemoving(s)}/>)}</div>}
    {adding && <NetworkEditor count={nets.length} onClose={() => setAdding(false)}/>}
    {edit.editing && <NetworkEditor existing={edit.editing} count={nets.length} onClose={edit.close}/>}
    {removing && <RemoveNetwork s={removing} onClose={() => setRemoving(null)}/>}
  </>;
}
