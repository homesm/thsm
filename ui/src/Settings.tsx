// thsm's settings (thsm.toml): MQTT, the home network, the OTBR REST API, logging, the password.
// Each panel saves its own part; thsm answers whether a restart is needed.
import {useEffect, useState} from 'preact/hooks';
import {api, checkSession, message} from './api';
import type {Mqtt, Settings as S} from './types';
import {ConfirmDialog, Switch, useAction} from './ui';

const MASK = '********';

function useSave() {
  const a = useAction(), [done, setDone] = useState('');
  // thsm answers restart_needed for every save, but a password applies at once (src/api.rs).
  async function save(body: Record<string, unknown>, applied = 'Saved.', appliesNow = false) {
    setDone('');
    const r = await a.run(() => api<{saved: boolean; restart_needed: boolean}>('settings', 'PUT', body));
    if (r) setDone(r.restart_needed && !appliesNow ? `${applied} Restart thsm to apply it.` : applied);
    return r;
  }
  return {...a, done, save};
}

function Saved({busy, error, done}: {busy: boolean; error: string; done: string}) {
  return <>{error && <p class="error" role="alert">{error}</p>}{done && !busy && <p class="success" role="status">{done}</p>}</>;
}

function MqttPanel({initial}: {initial: Mqtt}) {
  const [m, setM] = useState<Mqtt>({...initial, password: ''}), [clear, setClear] = useState(false);
  const had = initial.password === MASK, s = useSave();
  const up = (p: Partial<Mqtt>) => setM(x => ({...x, ...p}));
  const tls = /^(mqtts|ssl):\/\//.test(m.url.trim());
  async function submit(e: Event) {
    e.preventDefault();
    if (m.username === '' && (m.password || (had && !clear))) { s.setError('An MQTT password needs a user name.'); return; }
    if ((m.cert_file === '') !== (m.key_file === '')) { s.setError('A client certificate needs its key, and a key its certificate.'); return; }
    await s.save({mqtt: {...m, password: m.password ? m.password : had && !clear ? MASK : ''}});
  }
  return <section class="panel" aria-labelledby="mqtt-h">
    <h2 id="mqtt-h">MQTT</h2>
    <p>thsm publishes each network's state to an MQTT broker; with discovery on, Home Assistant shows it as devices and sensors.</p>
    <form class="form" onSubmit={submit}>
      <Switch label="Publish to MQTT" checked={m.enabled} onChange={v => up({enabled: v})}/>
      <fieldset class="plain-fieldset" disabled={!m.enabled}>
        <label>Broker<input value={m.url} placeholder="mqtt://192.168.1.10:1883" spellcheck={false} onInput={e => up({url: e.currentTarget.value})}/>
          <span class="hint">mqtt://host[:port], or mqtts://host[:port] for TLS.</span></label>
        {tls && <fieldset><legend>TLS: files on the thsm host (PEM)</legend>
          <label>Certificate authorities<input value={m.ca_file ?? ''} placeholder="/etc/ssl/certs/ca.pem" spellcheck={false} onInput={e => up({ca_file: e.currentTarget.value})} required/></label>
          <div class="field-row">
            <label>Client certificate<input value={m.cert_file ?? ''} placeholder="optional" spellcheck={false} onInput={e => up({cert_file: e.currentTarget.value})}/></label>
            <label>Client key<input value={m.key_file ?? ''} placeholder="optional" spellcheck={false} onInput={e => up({key_file: e.currentTarget.value})}/></label>
          </div></fieldset>}
        <div class="field-row">
          <label>Username<input value={m.username} autoComplete="off" onInput={e => up({username: e.currentTarget.value})}/></label>
          <label>Password<input type="password" value={m.password} autoComplete="new-password" placeholder={had && !clear ? 'Saved; type to change' : ''} onInput={e => up({password: e.currentTarget.value})}/></label>
        </div>
        {had && <label class="check"><input type="checkbox" checked={clear} onChange={e => setClear(e.currentTarget.checked)}/>Remove the saved password</label>}
        <div class="field-row">
          <label>Client id<input value={m.client_id} spellcheck={false} onInput={e => up({client_id: e.currentTarget.value})}/></label>
          <label>Base topic<input value={m.base_topic} spellcheck={false} onInput={e => up({base_topic: e.currentTarget.value})}/><span class="hint">Topics are &lt;base&gt;/&lt;network id&gt;/…</span></label>
        </div>
        <Switch label="Home Assistant discovery" checked={m.discovery} onChange={v => up({discovery: v})}/>
        <label>Discovery prefix<input value={m.discovery_prefix} disabled={!m.discovery} spellcheck={false} onInput={e => up({discovery_prefix: e.currentTarget.value})}/></label>
        <Switch label="Allow requests that can strand devices" checked={!!m.destructive_requests} onChange={v => up({destructive_requests: v})} hint="A channel change or forming a new network over an existing one, asked for on the request topics. Anything that may publish there could then cut devices off."/>
      </fieldset>
      <Saved {...s}/>
      <div class="actions"><button class="primary" disabled={s.busy}>{s.busy ? 'Saving…' : 'Save MQTT'}</button></div>
    </form>
  </section>;
}

function HomeNetwork({initial}: {initial: S}) {
  const [iface, setIface] = useState(initial.infrastructure.interface), [mdns, setMdns] = useState(initial.infrastructure.mdns);
  const [writes, setWrites] = useState(initial.auth.otbr_writes), [level, setLevel] = useState(initial.log.level);
  const s = useSave();
  const [ifaces, setIfaces] = useState<{name: string; default_route: boolean; addresses: string[]}[]>([]);
  useEffect(() => { api<typeof ifaces>('interfaces').then(setIfaces).catch(() => setIfaces([])); }, []);
  async function submit(e: Event) {
    e.preventDefault();
    if (iface && iface !== 'auto' && !/^[A-Za-z0-9_.@-]{1,15}$/.test(iface)) { s.setError('An interface name is up to 15 letters and digits, such as eth0 or end0.'); return; }
    await s.save({infrastructure: {interface: iface.trim(), mdns}, otbr_writes: writes, log: {level}});
  }
  return <section class="panel" aria-labelledby="home-h">
    <h2 id="home-h">Home network</h2>
    <form class="form" onSubmit={submit}>
      <label>Interface to the home network<input value={iface} placeholder="auto" spellcheck={false} list="ifaces" onInput={e => setIface(e.currentTarget.value)}/>
        <datalist id="ifaces"><option value="auto">the default route's</option>{ifaces.map(i => <option key={i.name} value={i.name}>{[i.default_route ? 'default route' : '', ...i.addresses.slice(0, 2)].filter(Boolean).join(' · ')}</option>)}</datalist>
        <span class="hint">Where thsm sends router advertisements and mDNS, so devices at home reach Thread devices and find their services. <code>auto</code> takes the default route's interface{ifaces.find(i => i.default_route) ? ` (here ${ifaces.find(i => i.default_route)?.name})` : ''}; empty keeps the Thread networks on their own.</span></label>
      <Switch label="Advertise on the home network (mDNS)" checked={mdns} onChange={setMdns} hint="Publishes the border agents (_meshcop._udp) and the services Thread devices registered."/>
      <Switch label="Allow changes through the OTBR REST API" checked={writes} onChange={setWrites} hint="Home Assistant's OTBR integration needs this to create or change a network; reading the credentials is always allowed."/>
      <p class="hint">Web UI and API: <code>{initial.server.listen}</code>{initial.server.otbr_listen && <> · OTBR REST API also on <code>{initial.server.otbr_listen}</code></>}</p>
      <label>Log level<select value={level} onChange={e => setLevel(e.currentTarget.value)}>
        {['error', 'warn', 'info', 'debug', 'trace'].map(l => <option key={l} value={l}>{l}</option>)}</select></label>
      <Saved {...s}/>
      <div class="actions"><button class="primary" disabled={s.busy}>{s.busy ? 'Saving…' : 'Save'}</button></div>
    </form>
  </section>;
}

function Password({set}: {set: boolean}) {
  const [next, setNext] = useState(''), [confirm, setConfirm] = useState(''), [removing, setRemoving] = useState(false);
  const s = useSave(), [isSet, setIsSet] = useState(set);
  async function submit(e: Event) {
    e.preventDefault();
    if (next.length < 8) { s.setError('The password is at least 8 characters.'); return; }
    if (next !== confirm) { s.setError('The two passwords differ.'); return; }
    if (await s.save({password: next}, 'The password is set and applies now.', true)) { setNext(''); setConfirm(''); setIsSet(true); void checkSession().catch(() => {}); }
  }
  async function remove() {
    if (await s.save({password: ''}, 'The password is removed: open access.', true)) { setRemoving(false); setIsSet(false); void checkSession().catch(() => {}); }
  }
  return <section class="panel" aria-labelledby="pw-h">
    <h2 id="pw-h">Password</h2>
    {isSet ? <p>The web UI and thsm's API ask for this password. The OTBR REST API does not (as with OpenThread's border router); turn its changes off above if that matters.</p>
      : <p class="warning">There is no password: anyone who can reach this address controls thsm, including the network keys.</p>}
    <form class="form" onSubmit={submit}>
      <input type="text" name="username" value="admin" autoComplete="username" hidden readOnly/>
      <div class="field-row">
        <label>New password<input type="password" value={next} minLength={8} maxLength={256} autoComplete="new-password" onInput={e => setNext(e.currentTarget.value)} required/></label>
        <label>Again<input type="password" value={confirm} minLength={8} maxLength={256} autoComplete="new-password" onInput={e => setConfirm(e.currentTarget.value)} required/></label>
      </div>
      <p class="hint">At least 8 characters.{!isSet && ' This browser then asks for it.'}</p>
      <Saved {...s}/>
      <div class="actions"><button class="primary" disabled={s.busy}>{isSet ? 'Change password' : 'Set password'}</button>
        {isSet && <button type="button" class="danger-outline" onClick={() => setRemoving(true)}>Remove password</button>}</div>
    </form>
    {removing && <ConfirmDialog title="Remove the password?" confirmLabel="Remove password" busy={s.busy} error={s.error} onCancel={() => setRemoving(false)} onConfirm={remove}
      description="Anyone who can reach this address then controls thsm without signing in, including the network keys. Use this only on a network you trust."/>}
  </section>;
}

export default function Settings() {
  const [settings, setSettings] = useState<S | null>(null), [error, setError] = useState('');
  useEffect(() => { api<S>('settings').then(setSettings).catch(e => setError(message(e))); }, []);
  return <>
    <header class="page-head"><div><p class="eyebrow">thsm</p><h1 tabIndex={-1}>Settings</h1></div></header>
    {error && <p class="error" role="alert">{error}</p>}
    {!settings ? !error && <p class="muted" role="status">Loading…</p> : <div class="grid-2">
      <HomeNetwork initial={settings}/>
      <MqttPanel initial={settings.mqtt}/>
      <Password set={settings.auth.password_set}/>
      <section class="panel" aria-labelledby="files-h"><h2 id="files-h">Files</h2>
        <p>Settings are kept in <code>thsm.toml</code>; each network's state in <code>{settings.data_dir}/networks/&lt;id&gt;/state.json</code>.</p></section>
    </div>}
  </>;
}
