// The two ways a device joins: Matter devices through a Matter controller that has this network's
// credentials, and Thread joiners (MeshCoP) admitted here with their joiner code.
import {useEffect, useState} from 'preact/hooks';
import {api} from './api';
import {useDataset} from './Credentials';
import {useEvents, useStore} from './store';
import type {Details, Settings, Snapshot} from './types';
import {Badge, CopyButton, clock, pairs, useAction} from './ui';

/** Joiner progress lines kept on the page. */
const MAX_PROGRESS = 50;
const PSKD = /^[0-9A-HJ-NPR-Y]{6,32}$/;

/** Where Home Assistant reaches this network's OTBR REST API. */
function otbrUrl(listen: string | undefined, id: string) {
  let base = `${location.protocol}//${location.host}`;
  if (listen) {
    const i = listen.lastIndexOf(':'), host = listen.slice(0, i), port = listen.slice(i + 1);
    base = `http://${host === '0.0.0.0' || host === '[::]' || host === '' ? location.hostname : host}:${port}`;
  }
  return {base, network: `${base}/networks/${id}`};
}

function Matter({s}: {s: Snapshot}) {
  const store = useStore();
  const [settings, setSettings] = useState<Settings | null>(null);
  const {data} = useDataset(s.id);
  useEffect(() => { api<Settings>('settings').then(setSettings).catch(() => {}); }, []);
  const url = otbrUrl(settings?.server.otbr_listen, s.id), first = store.networks[0]?.id === s.id;
  return <section class="panel path" aria-labelledby="matter-h">
    <h2 id="matter-h"><span class="step-tag">1</span> Matter devices</h2>
    <p>A Matter device joins over Bluetooth with a Matter controller: Home Assistant, HomeSM, or a phone with Apple Home or Google Home. The controller gives the device this network's Thread credentials, so it needs them first.</p>
    <ol class="steps">
      <li><strong>Give the controller this network.</strong>
        <ul class="plain spaced">
          <li>Home Assistant: add the <em>Open Thread Border Router</em> integration with the address <code>{url.network}</code> <CopyButton text={url.network}/>
            {first && <span class="hint"> This is thsm's first network, so <code>{url.base}</code> works too.</span>}
            {settings && !settings.auth.otbr_writes && <span class="hint"> Changes through that API are off (Settings), so Home Assistant can read the network but not change it.</span>}</li>
          <li>A phone: once Home Assistant knows the network, use <em>Sync Thread credentials</em> in its companion app (on Android: Settings → Companion app → Troubleshooting).</li>
          <li>HomeSM or another controller: it reads the same API, or paste the dataset: {data?.active ? <CopyButton text={data.active.tlvs} label="Copy dataset (hex)"/> : <span class="muted">loading…</span>}</li>
        </ul></li>
      <li><strong>Add the device in the controller</strong>: scan its Matter QR code (or type its pairing code) and keep the phone close to it.</li>
      <li><strong>Done</strong>: the device joins this Thread network, registers its services here and appears under Topology and Services.</li>
    </ol>
  </section>;
}

function Joiner({s, details, reload}: {s: Snapshot; details: (Details & {at: number}) | null; reload: () => void}) {
  const [any, setAny] = useState(false), [eui, setEui] = useState(''), [pskd, setPskd] = useState(''), [timeout, setTimeoutS] = useState('300');
  const [progress, setProgress] = useState<{at: number; text: string; tone?: 'success' | 'danger'}[]>([]);
  const {busy, error, setError, run} = useAction(), removing = useAction(), stopping = useAction();
  useEvents(e => {
    if (e.network !== s.id) return;
    let line: {text: string; tone?: 'success' | 'danger'} | null = null;
    if (e.kind === 'joiner') {
      const st = String(e.data?.state ?? '');
      line = {text: String(e.data?.text ?? ''), tone: st === 'accepted' || st === 'entrusted' ? 'success' : st === 'failed' || st === 'unexpected' || st === 'refused' ? 'danger' : undefined};
    }
    if (e.kind === 'commissioner') line = {text: e.data?.active ? 'The commissioner is active: joiners can join now.' : 'The commissioner stopped.'};
    if (e.kind === 'device_joined') line = {text: `A device attached: ${pairs(String(e.data?.ext_address ?? ''))}`, tone: 'success'};
    if (line) setProgress(p => [...p.slice(1 - MAX_PROGRESS), {at: Date.now(), ...line!}]);
  }, [s.id]);
  async function submit(e: Event) {
    e.preventDefault();
    const code = pskd.trim().toUpperCase(), id = eui.replace(/[\s:-]/g, '').toLowerCase();
    if (!PSKD.test(code)) { setError('The joiner code is 6 to 32 characters: digits and capital letters except I, O, Q and Z.'); return; }
    if (!any && !/^[0-9a-f]{16}$/.test(id)) { setError('The EUI-64 is 16 hexadecimal digits, for example 00:12:4b:00:1c:a1:b2:c3.'); return; }
    const ok = await run(async () => { await api(`networks/${s.id}/joiners`, 'POST', {eui64: any ? '*' : id, pskd: code, timeout_s: Number(timeout)}); return true; });
    if (ok) {
      setProgress(p => [...p.slice(1 - MAX_PROGRESS), {at: Date.now(), text: `Waiting for ${any ? 'any device' : pairs(id)} until ${clock(Date.now() + Number(timeout) * 1000)}. Start joining on the device now.`}]);
      setPskd(''); reload();
    }
  }
  const joiners = details?.joiners ?? [], now = Date.now();
  return <section class="panel path" aria-labelledby="joiner-h">
    <h2 id="joiner-h"><span class="step-tag">2</span> Thread devices with a joiner code</h2>
    <p>Thread devices that are not Matter devices, and many development boards, join with a joiner code (PSKd) printed on the device or its box. thsm admits the device for a while; then start joining on the device (for example <code>joiner start &lt;code&gt;</code>).</p>
    <form class="form" onSubmit={submit}>
      <fieldset class="plain-fieldset"><legend>Which device</legend>
        <label class="check"><input type="radio" name="which" checked={!any} onChange={() => setAny(false)}/>This device:</label>
        <input aria-label="EUI-64 of the device" value={eui} disabled={any} placeholder="EUI-64, for example 00:12:4b:00:1c:a1:b2:c3" spellcheck={false} onInput={e => setEui(e.currentTarget.value)}/>
        <label class="check"><input type="radio" name="which" checked={any} onChange={() => setAny(true)}/>Any device that has the code</label>
      </fieldset>
      <div class="field-row">
        <label class="grow">Joiner code<input value={pskd} autoComplete="off" autoCapitalize="characters" spellcheck={false} maxLength={32} onInput={e => setPskd(e.currentTarget.value.toUpperCase())} required/></label>
        <label>Allow for<select value={timeout} onChange={e => setTimeoutS(e.currentTarget.value)}>
          {[[120, '2 minutes'], [300, '5 minutes'], [600, '10 minutes'], [1800, '30 minutes'], [3600, '1 hour']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></label>
      </div>
      <p class="hint">6 to 32 digits and capital letters, without I, O, Q and Z.</p>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="actions"><button class="primary" disabled={busy}>{busy ? 'Admitting…' : 'Allow the device to join'}</button></div>
    </form>
    <div class="commissioner">
      <span>Commissioner: <Badge tone={s.commissioner === 'active' ? 'success' : s.commissioner === 'petitioning' ? 'warning' : ''}>{s.commissioner}</Badge></span>
      {s.commissioner !== 'disabled' && <button type="button" class="small" disabled={stopping.busy} onClick={() => stopping.run(() => api(`networks/${s.id}/commissioner`, 'POST', {enable: false}))}>Stop commissioner</button>}
      {stopping.error && <span class="error" role="alert">{stopping.error}</span>}
    </div>
    {joiners.length > 0 && <table class="joiners"><caption>Devices allowed to join</caption>
      <thead><tr><th>Device</th><th>Until</th><th><span class="visually-hidden">Actions</span></th></tr></thead>
      <tbody>{joiners.map(j => {
        const until = (details?.at ?? now) + j.expires_in_s * 1000;
        return <tr key={j.eui64 ?? '*'}><td class="mono">{j.eui64 ? pairs(j.eui64) : 'any device'}</td><td>{until <= now ? 'expired' : clock(until)}</td>
          <td><button type="button" class="small" disabled={removing.busy} onClick={() => removing.run(async () => { await api(`networks/${s.id}/joiners/${j.eui64 ?? 'any'}`, 'DELETE'); reload(); })}>Remove</button></td></tr>;
      })}</tbody></table>}
    {removing.error && <p class="error" role="alert">{removing.error}</p>}
    <h3>Progress</h3>
    <ol class="progress" role="log" aria-live="polite">{progress.length ? progress.map((p, i) => <li key={i} class={p.tone ?? ''}><time>{clock(p.at)}</time> {p.text}</li>) : <li class="muted">Nothing yet. Steps appear here as the device joins.</li>}</ol>
  </section>;
}

export default function AddDevice({s, details, reload}: {s: Snapshot; details: (Details & {at: number}) | null; reload: () => void}) {
  return <div class="grid-2"><Matter s={s}/><Joiner s={s} details={details} reload={reload}/></div>;
}
