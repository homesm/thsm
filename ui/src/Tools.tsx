// Channel change, energy scan, ping and a diagnostic query.
import {useEffect, useRef, useState} from 'preact/hooks';
import {api} from './api';
import {rlocAddress} from './details';
import {useEvents} from './store';
import {DiagAnswers, useDiagAnswers} from './Topology';
import type {Details, Snapshot} from './types';
import {clock, hex4, useAction} from './ui';

/** A scan covers 16 channels; with 300 ms each it ends in about 5 s. Past this, it is lost. */
const SCAN_LIMIT_MS = 60000;
const level = (rssi: number) => rssi <= -85 ? 'quiet' : rssi < -70 ? 'moderate' : 'busy';

export function EnergyScan({id, initial = [], onPick, compact, disabled}: {id: string; initial?: [number, number][]; onPick?: (c: number) => void; compact?: boolean; disabled?: boolean}) {
  const [results, setResults] = useState<[number, number][]>(initial), [scanning, setScanning] = useState(false);
  const [at, setAt] = useState(0);
  const {error, setError, run} = useAction(), limit = useRef<number>();
  useEffect(() => () => clearTimeout(limit.current), []);
  useEffect(() => { if (!scanning && initial.length && !results.length) setResults(initial); }, [initial]);
  useEvents(e => {
    if (e.network === id && e.kind === 'energy_scan') { setResults(e.data.results || []); setAt(Date.now()); setScanning(false); clearTimeout(limit.current); }
  }, [id]);
  async function scan() {
    await run(async () => {
      await api(`networks/${id}/energy-scan`, 'POST', {});
      setScanning(true);
      clearTimeout(limit.current);
      limit.current = window.setTimeout(() => { setScanning(false); setError('No scan result arrived. Try again.'); }, SCAN_LIMIT_MS);
    });
  }
  const sorted = results.slice().sort((a, b) => a[0] - b[0]);
  const best = sorted.length ? sorted.reduce((q, r) => r[1] < q[1] ? r : q)[0] : null;
  const summary = sorted.length ? `Energy per channel. Quietest: channel ${best}.` : 'No scan yet.';
  return <div class={`energy${compact ? ' compact' : ''}`}>
    <div class="actions"><button type="button" onClick={scan} disabled={scanning || disabled}>{scanning ? 'Scanning…' : sorted.length ? 'Scan again' : 'Scan channels'}</button>
      <span class="muted" role="status">{scanning ? 'Listening on each channel…' : best !== null ? `Quietest: channel ${best}${at ? ` (at ${clock(at)})` : ''}` : compact ? 'Find a quiet channel: the radio listens on channels 11 to 26.' : ''}</span>
      {onPick && best !== null && !scanning && <button type="button" class="link" onClick={() => onPick(best)}>Use channel {best}</button>}</div>
    {sorted.length > 0 && <figure class={`bars${scanning ? ' scanning' : ''}`} role="img" aria-label={`${summary} ${sorted.map(([c, r]) => `channel ${c} ${r} dBm`).join(', ')}`}>
      {sorted.map(([c, r]) => <div key={c} class={`bar ${level(r)}${c === best ? ' best' : ''}`} title={`Channel ${c}: ${r} dBm`}>
        <span class="v">{r}</span><i style={{height: `${Math.max(4, Math.min(100, ((r + 100) / 70) * 100))}%`}}/><span class="c">{c}</span></div>)}
      <figcaption class="hint">dBm per channel; lower is quieter. Green ≤ −85, amber to −70, red above.</figcaption>
    </figure>}
    {error && <p class="error" role="alert">{error}</p>}
  </div>;
}

function ChannelChange({s}: {s: Snapshot}) {
  const [channel, setChannel] = useState(String(s.channel ?? 15)), [delay, setDelay] = useState('300');
  const [done, setDone] = useState('');
  const {busy, error, run} = useAction();
  async function submit(e: Event) {
    e.preventDefault(); setDone('');
    const ok = await run(async () => { await api(`networks/${s.id}/channel`, 'POST', {channel: Number(channel), delay_s: Number(delay)}); return true; });
    if (ok) setDone(`Every device moves to channel ${channel} at about ${clock(Date.now() + Number(delay) * 1000)}. The pending dataset under Credentials shows the change until then.`);
  }
  return <section class="panel" aria-labelledby="ch-h">
    <h2 id="ch-h">Change channel</h2>
    <p>The whole network moves together after a delay, so every device, including sleepy ones, hears about it first.</p>
    <form class="form" onSubmit={submit}>
      <div class="field-row">
        <label>New channel<select value={channel} onChange={e => setChannel(e.currentTarget.value)}>
          {Array.from({length: 16}, (_, i) => i + 11).map(c => <option key={c} value={c}>{c}{c === s.channel ? ' (now)' : ''}</option>)}</select></label>
        <label>Delay<select value={delay} onChange={e => setDelay(e.currentTarget.value)}>
          {[[30, '30 seconds'], [60, '1 minute'], [120, '2 minutes'], [300, '5 minutes'], [600, '10 minutes'], [1800, '30 minutes']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
      </div>
      <p class="hint">Five minutes or more is safe for sleepy devices; thsm never uses less than 30 seconds.</p>
      {error && <p class="error" role="alert">{error}</p>}
      {done && <p class="success" role="status">{done}</p>}
      <div class="actions"><button class="primary" disabled={busy || Number(channel) === s.channel}>{busy ? 'Scheduling…' : 'Change channel'}</button></div>
    </form>
  </section>;
}

/** Addresses to pick from: every router's and child's routing locator, and children's addresses. */
function targets(s: Snapshot, details: Details | null): [string, string][] {
  if (!details) return [];
  const out: [string, string][] = [];
  for (const r of details.routers) if (!r.is_self) { const a = rlocAddress(s.mesh_local_prefix, r.rloc16); if (a) out.push([a, `router ${r.router_id} (${hex4(r.rloc16)})`]); }
  for (const c of details.children) {
    const a = rlocAddress(s.mesh_local_prefix, c.rloc16); if (a) out.push([a, `child ${hex4(c.rloc16)}`]);
    for (const x of c.addresses) out.push([x, `child ${hex4(c.rloc16)}`]);
  }
  return out;
}

function Ping({s, details, reload}: {s: Snapshot; details: (Details & {at: number}) | null; reload: () => void}) {
  const [address, setAddress] = useState(''), [size, setSize] = useState('16'), [sent, setSent] = useState<{id: number; to: string; at: number}[]>([]);
  const {busy, error, run} = useAction();
  const [live, setLive] = useState<{from: string; id: number; rtt_ms: number}[]>([]);
  // thsm does not announce ping replies yet; a `ping` event, when it does, shows them at once.
  useEvents(e => { if (e.network === s.id && e.kind === 'ping' && e.data?.from) setLive(l => [...l.slice(-15), e.data]); }, [s.id]);
  async function submit(e: Event) {
    e.preventDefault();
    const id = await run(() => api<number>(`networks/${s.id}/ping`, 'POST', {address: address.trim(), size: Number(size) || 16}));
    if (id !== undefined) setSent(x => [...x.slice(-7), {id, to: address.trim(), at: Date.now()}]);
  }
  const replies = [...(details?.pings ?? []), ...live];
  const ids = new Set(sent.map(x => x.id));
  return <section class="panel" aria-labelledby="ping-h">
    <h2 id="ping-h">Ping</h2>
    <form class="form" onSubmit={submit}>
      <div class="field-row">
        <label class="grow">Address<input value={address} list="ping-targets" placeholder="fd…" spellcheck={false} onInput={e => setAddress(e.currentTarget.value)} required/></label>
        <label>Size<input type="number" min={0} max={1200} value={size} onInput={e => setSize(e.currentTarget.value)}/></label>
      </div>
      <datalist id="ping-targets">{targets(s, details).map(([a, l]) => <option key={a} value={a}>{l}</option>)}</datalist>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="actions"><button class="primary" disabled={busy}>Send ping</button>{sent.length > 0 && <button type="button" onClick={reload}>Show replies</button>}</div>
    </form>
    {sent.length > 0 && <ul class="plain">{sent.map(x => {
      const r = replies.find(p => p.id === x.id);
      return <li key={x.id}>#{x.id} to <code>{x.to}</code> at {clock(x.at)}: {r ? <strong class="success">reply in {r.rtt_ms} ms</strong> : <span class="muted">no reply shown yet</span>}</li>;
    })}</ul>}
    {replies.filter(p => !ids.has(p.id)).length > 0 && <p class="muted">Earlier replies: {replies.filter(p => !ids.has(p.id)).map(p => `${p.from} ${p.rtt_ms} ms`).join(' · ')}</p>}
  </section>;
}

function Diagnose({s, details}: {s: Snapshot; details: Details | null}) {
  const [address, setAddress] = useState(''), [asked, setAsked] = useState<number | null>(null);
  const {busy, error, run} = useAction();
  const answers = useDiagAnswers(s.id, details);
  async function submit(e: Event) {
    e.preventDefault();
    const a = address.trim();
    const at = Date.now();
    if (await run(async () => { await api(`networks/${s.id}/diagnostics`, 'POST', {address: a}); return true; })) setAsked(at);
  }
  // The answers that arrived since the question.
  const shown = asked === null ? [] : answers.filter(x => x.at >= asked);
  return <section class="panel" aria-labelledby="diag-h">
    <h2 id="diag-h">Ask a device for diagnostics</h2>
    <p>A Thread network diagnostic query: the device answers with its addresses, links, children, version and vendor. <code>ff03::2</code> asks every router.</p>
    <form class="form" onSubmit={submit}>
      <label>Address<input value={address} list="diag-targets" placeholder="ff03::2" spellcheck={false} onInput={e => setAddress(e.currentTarget.value)} required/></label>
      <datalist id="diag-targets"><option value="ff03::2">every router</option>{targets(s, details).map(([a, l]) => <option key={a} value={a}>{l}</option>)}</datalist>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="actions"><button class="primary" disabled={busy}>Ask</button>{asked !== null && <span class="muted" role="status">{shown.length ? `${shown.length} answer${shown.length === 1 ? '' : 's'}` : 'Waiting for an answer…'}</span>}</div>
    </form>
    {shown.length > 0 && <DiagAnswers answers={shown} s={s}/>}
  </section>;
}

export default function Tools({s, details, reload}: {s: Snapshot; details: (Details & {at: number}) | null; reload: () => void}) {
  return <div class="grid-2">
    <ChannelChange s={s}/>
    <section class="panel" aria-labelledby="scan-h"><h2 id="scan-h">Energy scan</h2>
      <p>The radio listens on each channel and reports the strongest energy it heard: Wi-Fi, Zigbee and other Thread networks.</p>
      <EnergyScan id={s.id} initial={details?.energy_scan ?? []}/></section>
    <Ping s={s} details={details} reload={reload}/>
    <Diagnose s={s} details={details}/>
  </div>;
}
