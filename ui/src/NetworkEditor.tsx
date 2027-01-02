// Adding a network or changing one: its name, id, radio, host interface and services.
import {useEffect, useState} from 'preact/hooks';
import {api} from './api';
import {refreshNetworks} from './store';
import {go, href} from './route';
import type {NetworkConfig} from './types';
import {Modal, Switch, useAction} from './ui';

type Kind = 'serial' | 'tcp' | 'other';
type Radio = {kind: Kind; port: string; baud: number; flow: boolean; host: string; tcpPort: string; other: string};

export function parseRadio(a: string): Radio {
  const r: Radio = {kind: 'serial', port: '', baud: 460800, flow: false, host: '', tcpPort: '6638', other: ''};
  const m = a.match(/^([a-z+]+):\/\/([^?]*)(?:\?(.*))?$/);
  if (!a) return r;
  if (!m) return {...r, kind: 'other', other: a};
  const q = new URLSearchParams(m[3] || '');
  if (m[1] === 'serial' || m[1] === 'spinel+hdlc+uart') {
    const flow = q.get('flow') ?? q.get('uart-flow-control');
    return {...r, port: m[2], baud: Number(q.get('baud') || q.get('uart-baudrate') || 460800), flow: flow === '' || flow === '1' || flow === 'true'};
  }
  const t = m[1] === 'tcp' && m[2].match(/^\[?(.*?)\]?:(\d+)$/);
  if (t) return {...r, kind: 'tcp', host: t[1], tcpPort: t[2]};
  return {...r, kind: 'other', other: a};
}

export function radioAddress(r: Radio) {
  if (r.kind === 'serial') return r.port.trim() ? `serial://${r.port.trim()}?baud=${r.baud}${r.flow ? '&flow=1' : ''}` : '';
  if (r.kind === 'tcp') { const h = r.host.trim(); return h ? `tcp://${h.includes(':') ? `[${h}]` : h}:${r.tcpPort.trim()}` : ''; }
  return r.other.trim();
}

const slug = (s: string) => s.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);

function RadioPicker({radio, set}: {radio: Radio; set: (r: Radio) => void}) {
  const [ports, setPorts] = useState<string[] | null>(null), [bauds, setBauds] = useState([115200, 230400, 460800, 921600]);
  const [finding, setFinding] = useState(false);
  async function find() {
    setFinding(true);
    try { const r = await api<{serial_ports: string[]; bauds: number[]}>('radios'); setPorts(r.serial_ports); if (r.bauds?.length) setBauds(r.bauds); }
    catch { setPorts([]); } finally { setFinding(false); }
  }
  useEffect(() => { if (radio.kind === 'serial') void find(); }, [radio.kind === 'serial']);
  const up = (p: Partial<Radio>) => set({...radio, ...p});
  return <fieldset class="radio-picker">
    <legend>Radio</legend>
    <p class="hint">The OpenThread radio co-processor (RCP) this network runs on: one radio per network.</p>
    <div class="segmented" role="radiogroup" aria-label="How the radio is connected">
      {([['serial', 'Serial or USB port'], ['tcp', 'Network radio (TCP)'], ['other', 'Other address']] as [Kind, string][]).map(([k, label]) =>
        <label key={k} class={radio.kind === k ? 'active' : ''}><input type="radio" name="radio-kind" checked={radio.kind === k} onChange={() => up({kind: k})}/>{label}</label>)}
    </div>
    {radio.kind === 'serial' && <div class="field-row">
      <label>Port<input value={radio.port} list="serial-ports" placeholder="/dev/ttyS2" onInput={e => up({port: e.currentTarget.value})} required spellcheck={false}/></label>
      <datalist id="serial-ports">{(ports || []).map(p => <option key={p} value={p}/>)}</datalist>
      <label>Speed<select value={radio.baud} onChange={e => up({baud: Number(e.currentTarget.value)})}>
        {[...new Set([...bauds, radio.baud])].sort((a, b) => a - b).map(b => <option key={b} value={b}>{b.toLocaleString()} baud</option>)}</select></label>
      <label class="check"><input type="checkbox" checked={radio.flow} onChange={e => up({flow: e.currentTarget.checked})}/>Hardware flow control</label>
      <p class="hint wide">{finding ? 'Looking for serial ports…' : ports === null ? '' : ports.length ? `Found: ${ports.join(', ')}.` : 'No serial ports found on this computer; type the path.'}
        {' '}<button type="button" class="link" onClick={find} disabled={finding}>Look again</button></p>
    </div>}
    {radio.kind === 'tcp' && <div class="field-row">
      <label>Host<input value={radio.host} placeholder="192.168.1.40" onInput={e => up({host: e.currentTarget.value})} required spellcheck={false}/></label>
      <label>Port<input value={radio.tcpPort} inputMode="numeric" pattern="[0-9]{1,5}" onInput={e => up({tcpPort: e.currentTarget.value})} required/></label>
      <p class="hint wide">A radio on the network, for example an SLZB device running OpenThread RCP firmware.</p>
    </div>}
    {radio.kind === 'other' && <label>Address<input value={radio.other} placeholder="serial:///dev/ttyACM0?baud=460800" onInput={e => up({other: e.currentTarget.value})} required spellcheck={false}/>
      <span class="hint">serial://… or tcp://host:port.</span></label>}
    <p class="hint">Radio address: <code>{radioAddress(radio) || '—'}</code></p>
  </fieldset>;
}

export default function NetworkEditor({existing, count, onClose}: {existing?: NetworkConfig; count: number; onClose: () => void}) {
  const [name, setName] = useState(existing?.name ?? ''), [id, setId] = useState(existing?.id ?? ''), [idEdited, setIdEdited] = useState(!!existing);
  const [radio, setRadio] = useState(() => parseRadio(existing?.radio ?? ''));
  const [iface, setIface] = useState(existing?.interface ?? ''), [enabled, setEnabled] = useState(existing?.enabled ?? true), [srp, setSrp] = useState(existing?.srp ?? true);
  const {busy, error, setError, run} = useAction();
  async function save(e: Event) {
    e.preventDefault();
    const finalId = existing ? existing.id : id;
    if (!/^[a-z0-9-]{1,32}$/.test(finalId)) { setError('The id is 1 to 32 characters: a to z, 0 to 9 and -.'); return; }
    if (iface && !/^[A-Za-z0-9_-]{1,15}$/.test(iface)) { setError('The interface name is up to 15 letters, digits, - and _.'); return; }
    const body: NetworkConfig = {id: finalId, name: name.trim(), radio: radioAddress(radio), interface: iface.trim(), enabled, srp};
    const ok = await run(async () => {
      if (existing) await api(`networks/${finalId}`, 'PUT', body); else await api('networks', 'POST', body);
      await refreshNetworks();
      return true;
    });
    if (ok) { onClose(); if (!existing) go(href('network', finalId)); }
  }
  return <Modal title={existing ? `Change ${existing.name || existing.id}` : 'Add a Thread network'} onClose={onClose} wide>
    <form class="form" onSubmit={save}>
      <label>Name<input value={name} maxLength={60} placeholder="Home" onInput={e => { const v = e.currentTarget.value; setName(v); if (!idEdited) setId(slug(v)); }} required/>
        <span class="hint">What people see here. The Thread network name devices see is chosen when the network is formed.</span></label>
      {!existing && <label>Id<input value={id} maxLength={32} pattern="[a-z0-9\-]{1,32}" spellcheck={false} onInput={e => { setId(e.currentTarget.value); setIdEdited(true); }} required/>
        <span class="hint">Stable, used in addresses such as /networks/{id || 'home'}: a to z, 0 to 9 and -.</span></label>}
      <RadioPicker radio={radio} set={setRadio}/>
      <details class="advanced"><summary>More settings</summary>
        <label>Host interface<input value={iface} maxLength={15} placeholder={existing?.interface || `wpan${count}`} spellcheck={false} onInput={e => setIface(e.currentTarget.value)}/>
          <span class="hint">The Linux network interface for this Thread network. Empty picks wpan{count}.</span></label>
        <Switch label="Start with thsm" checked={enabled} onChange={setEnabled}/>
        <Switch label="Service registration (SRP) and discovery (DNS-SD)" checked={srp} onChange={setSrp} hint="Matter devices need it: they register their services here and controllers find them on the home network."/>
      </details>
      {existing && <p class="warning">Saving restarts this network's radio and Thread network.</p>}
      {error && <p class="error" role="alert">{error}</p>}
      <div class="actions end"><button type="button" onClick={onClose}>Cancel</button><button class="primary" disabled={busy}>{busy ? 'Saving…' : existing ? 'Save' : 'Add network'}</button></div>
    </form>
  </Modal>;
}
