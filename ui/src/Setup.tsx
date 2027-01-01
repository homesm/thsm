// A network without credentials: form a new Thread network or restore one from its dataset.
import {useState} from 'preact/hooks';
import {api} from './api';
import {radioState} from './status';
import {setSnapshot} from './store';
import {go, href} from './route';
import {EnergyScan} from './Tools';
import type {Snapshot} from './types';
import {hex4, useAction} from './ui';

const bytes = (s: string) => new TextEncoder().encode(s).length;

/** The names a dataset in hex TLVs carries, to show what a restore brings. */
export function peekDataset(hex: string): {name?: string; channel?: number; pan?: number} | null {
  if (!/^([0-9a-f]{2})+$/i.test(hex)) return null;
  const b = hex.match(/../g)!.map(x => parseInt(x, 16)), out: {name?: string; channel?: number; pan?: number} = {};
  for (let i = 0; i + 2 <= b.length;) {
    const t = b[i], n = b[i + 1], v = b.slice(i + 2, i + 2 + n);
    if (v.length < n) return null;
    if (t === 3) out.name = new TextDecoder().decode(new Uint8Array(v));
    if (t === 0 && n === 3) out.channel = (v[1] << 8) | v[2];
    if (t === 1 && n === 2) out.pan = (v[0] << 8) | v[1];
    i += 2 + n;
  }
  return out;
}

/** The pasted text as the API takes it: hex TLVs, or OTBR's dataset JSON. */
export function datasetBody(text: string): {tlvs: string} | {fields: unknown} {
  const t = text.trim();
  if (t.startsWith('{')) {
    try { return {fields: JSON.parse(t)}; } catch { throw Error('This looks like JSON but does not read as JSON.'); }
  }
  const hex = t.replace(/^0x/i, '').replace(/[\s:]/g, '');
  if (!/^([0-9a-f]{2})+$/i.test(hex)) throw Error('The dataset is hexadecimal digits (the active dataset TLVs), or OTBR’s dataset JSON.');
  return {tlvs: hex};
}

function Form({s, ready}: {s: Snapshot; ready: boolean}) {
  const [name, setName] = useState(''), [channel, setChannel] = useState(''), [pan, setPan] = useState('');
  const {busy, error, setError, run} = useAction();
  async function submit(e: Event) {
    e.preventDefault();
    if (name && bytes(name) > 16) { setError('The Thread network name is at most 16 bytes.'); return; }
    const p = pan.trim().replace(/^0x/i, '');
    if (p && (!/^[0-9a-f]{1,4}$/i.test(p) || parseInt(p, 16) === 0xffff)) { setError('The PAN ID is up to 4 hexadecimal digits, not ffff.'); return; }
    const body = {...(name.trim() ? {name: name.trim()} : {}), ...(channel ? {channel: Number(channel)} : {}), ...(p ? {pan_id: parseInt(p, 16)} : {})};
    const ok = await run(async () => { await api(`networks/${s.id}/form`, 'POST', body); setSnapshot(await api<Snapshot>(`networks/${s.id}`)); return true; });
    if (ok) go(href('network', s.id, 'add-device'));
  }
  return <section class="panel" aria-labelledby="form-h">
    <h2 id="form-h">Form a new network</h2>
    <p>thsm makes new credentials (network key, extended PAN ID, mesh-local prefix) and starts the network as its leader. Everything left empty is chosen for you.</p>
    <form class="form" onSubmit={submit}>
      <label>Thread network name<input value={name} maxLength={16} placeholder="Chosen for you" onInput={e => setName(e.currentTarget.value)}/>
        <span class="hint">What controllers and phones show, 1 to 16 bytes.</span></label>
      <div class="field-row">
        <label>Channel<select value={channel} onChange={e => setChannel(e.currentTarget.value)}>
          <option value="">Chosen for you</option>{Array.from({length: 16}, (_, i) => i + 11).map(c => <option key={c} value={c}>{c}</option>)}</select></label>
        <label>PAN ID<input value={pan} maxLength={6} placeholder="Chosen for you" spellcheck={false} onInput={e => setPan(e.currentTarget.value)}/>
          <span class="hint">Hexadecimal, for example 0x1a2b.</span></label>
      </div>
      <EnergyScan id={s.id} compact onPick={c => setChannel(String(c))} disabled={!ready}/>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="actions"><button class="primary" disabled={busy || !ready}>{busy ? 'Forming…' : 'Form network'}</button></div>
    </form>
  </section>;
}

function Restore({s, ready}: {s: Snapshot; ready: boolean}) {
  const [text, setText] = useState(''), [start, setStart] = useState(true);
  const {busy, error, run} = useAction();
  let preview = null;
  try { const b = text.trim() ? datasetBody(text) : null; preview = b && 'tlvs' in b ? peekDataset(b.tlvs) : null; } catch { preview = null; }
  async function file(e: Event) {
    const f = (e.currentTarget as HTMLInputElement).files?.[0];
    if (f && f.size <= 64 * 1024) setText((await f.text()).trim());
  }
  async function submit(e: Event) {
    e.preventDefault();
    const ok = await run(async () => {
      await api(`networks/${s.id}/dataset/active`, 'PUT', datasetBody(text));
      if (start) await api(`networks/${s.id}/start`, 'POST');
      setSnapshot(await api<Snapshot>(`networks/${s.id}`));
      return true;
    });
    if (ok) go(href('network', s.id));
  }
  return <section class="panel" aria-labelledby="restore-h">
    <h2 id="restore-h">Restore a network</h2>
    <p>Bring an existing Thread network to this border router with its active dataset, as Home Assistant, a phone app or another OpenThread border router exports it (<code>ot-ctl dataset active -x</code>). Devices already on that network keep working through thsm.</p>
    <form class="form" onSubmit={submit}>
      <label>Active dataset<textarea rows={4} value={text} spellcheck={false} placeholder="0e080000000000010000000300000f35060004001fffe0…" onInput={e => setText(e.currentTarget.value)} required/>
        <span class="hint">Hexadecimal TLVs, or the JSON of OTBR's <code>/node/dataset/active</code>.</span></label>
      <label class="file">Or read it from a file<input type="file" accept=".txt,.json,text/plain,application/json" onChange={file}/></label>
      {preview && (preview.name || preview.channel) && <p class="notice">This is the network <strong>{preview.name ?? '(no name)'}</strong>{preview.channel ? ` on channel ${preview.channel}` : ''}{preview.pan !== undefined ? `, PAN ID ${hex4(preview.pan)}` : ''}.</p>}
      <label class="check"><input type="checkbox" checked={start} onChange={e => setStart(e.currentTarget.checked)}/>Start the network after restoring</label>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="actions"><button class="primary" disabled={busy || !ready}>{busy ? 'Restoring…' : 'Restore network'}</button></div>
    </form>
  </section>;
}

export default function Setup({s}: {s: Snapshot}) {
  const ready = s.radio.state === 'ready', [radioText] = radioState(s);
  return <>
    {!ready && <p class="warning">{radioText}{s.last_error ? `: ${s.last_error}` : ''}. Forming and restoring wait for a ready radio; check its address under Maintenance → Change radio or name.</p>}
    {ready && <p class="notice">The radio is ready{s.radio.version ? ` (${s.radio.version})` : ''}. This network has no Thread credentials yet: form a new network, or restore one you already have.</p>}
    <div class="grid-2"><Form s={s} ready={ready}/><Restore s={s} ready={ready}/></div>
  </>;
}
