// Services Thread devices registered (SRP), and border routing between Thread and the home network.
import {useEffect, useState} from 'preact/hooks';
import {api, message} from './api';
import {useEvents} from './store';
import type {Details, HeardBorderRouter, Settings, Snapshot, SrpHost} from './types';
import {Badge, duration, hex4, plural} from './ui';

/** Reads a list on demand: when the view opens, on Refresh, and after a reconnection. */
function useList<T>(path: string, events: (kind: string) => boolean) {
  const [items, setItems] = useState<T[] | null>(null), [error, setError] = useState(''), [loading, setLoading] = useState(false);
  async function load() {
    setLoading(true);
    try { setItems(await api<T[]>(path)); setError(''); } catch (e) { setError(message(e)); } finally { setLoading(false); }
  }
  useEffect(() => { void load(); }, [path]);
  useEvents(e => { if (e.kind === 'hello' || events(e.kind)) void load(); }, [path]);
  return {items, error, loading, load};
}

const short = (name: string) => name.replace(/\.default\.service\.arpa\.?$/, '').replace(/\.$/, '');
const KNOWN_TYPES: Record<string, string> = {'_matter._tcp': 'Matter (operational)', '_matterc._udp': 'Matter (commissionable)', '_hap._udp': 'HomeKit', '_meshcop._udp': 'Thread border agent', '_trel._udp': 'Thread TREL'};
const typeName = (t: string) => { const k = t.replace(/\.default\.service\.arpa\.?$|\.local\.?$/, '').replace(/\.$/, ''); return KNOWN_TYPES[k] ? `${KNOWN_TYPES[k]} · ${k}` : k; };

export function Services({s}: {s: Snapshot}) {
  // A future `srp` event (registrations changed) refreshes the list at once.
  const {items, error, loading, load} = useList<SrpHost>(`networks/${s.id}/services`, k => k === 'srp');
  return <section class="panel" aria-labelledby="srp-h">
    <div class="panel-head"><h2 id="srp-h">Registered services</h2><button type="button" onClick={load} disabled={loading}>{loading ? 'Reading…' : 'Refresh'}</button></div>
    <p>Thread devices register their services with thsm's SRP server; thsm publishes them on the home network with mDNS, where controllers find them.</p>
    {error && <p class="error" role="alert">{error}</p>}
    {items && items.length === 0 && <p class="muted">No device has registered a service yet.</p>}
    {items && items.map(h => <article class="srp-host" key={h.name}>
      <h3>{short(h.name)}</h3>
      <p class="muted">{h.addresses.join(' · ') || 'no address'} · lease {duration(h.lease_s)}, {duration(h.remaining_s)} left</p>
      {h.services.length > 0 && <div class="table-scroll" tabIndex={0} role="region" aria-label={`Services of ${short(h.name)}`}><table>
        <thead><tr><th>Instance</th><th>Type</th><th>Port</th><th>Details</th></tr></thead>
        <tbody>{h.services.map(v => <tr key={v.instance}><td>{short(v.instance).split('.')[0]}</td><td>{typeName(v.type)}{v.subtypes.length > 0 && <span class="muted"> · {plural(v.subtypes.length, 'subtype', 'subtypes')}</span>}</td><td class="num">{v.port}</td>
          <td><ul class="chip-list">{Object.entries(v.txt).map(([k, x]) => <li key={k}><code>{k}={x}</code></li>)}</ul></td></tr>)}</tbody></table></div>}
    </article>)}
  </section>;
}

export function BorderRouting({s, details}: {s: Snapshot; details: (Details & {at: number}) | null}) {
  const [settings, setSettings] = useState<Settings | null>(null);
  useEffect(() => { api<Settings>('settings').then(setSettings).catch(() => {}); }, []);
  const heard = useList<HeardBorderRouter>('border-routers', () => false);
  if (!details) return <p class="muted" role="status">Loading…</p>;
  const br = details.border_routing, prefixes = details.network_data.prefixes ?? [];
  return <>
    <div class="grid-2">
      <section class="panel" aria-labelledby="br-h">
        <h2 id="br-h">This border router</h2>
        <dl>
          <dt>Border routing</dt><dd>{br.running ? <Badge tone="success">running</Badge> : <Badge>off</Badge>}</dd>
          <dt>Home network interface</dt><dd>{settings ? settings.infrastructure.interface || 'none: the Thread network stays on its own' : '…'}</dd>
          <dt>OMR prefix</dt><dd>{br.omr_prefixes.length ? br.omr_prefixes.map(p => <code key={p}>{p} </code>) : 'none yet'}</dd>
          <dt>On-link prefix</dt><dd>{br.advertising_on_link_prefix ? <><span class="mono">{br.on_link_prefix ?? ''}</span> advertised by thsm on the home network</> : br.running ? 'not advertised: a router on the home network offers one' : '—'}</dd>
          <dt>Routes on this host</dt><dd>{br.host_routes.length ? br.host_routes.map(p => <code key={p}>{p} </code>) : 'none'}</dd>
        </dl>
        <p class="hint">Thread devices take an address from the off-mesh-routable (OMR) prefix and reach the home network through a border router; devices at home reach them through the route each border router advertises.</p>
      </section>
      <section class="panel" aria-labelledby="nd-h">
        <h2 id="nd-h">Prefixes in the Thread network</h2>
        {prefixes.length === 0 ? <p class="muted">None.</p> : <ul class="plain spaced">{prefixes.map(p => <li key={p.prefix}><code>{p.prefix}</code>
          {p.border_routers.map((b, i) => <div key={i} class="muted">from {hex4(b.rloc16)}{b.rloc16 === s.rloc16 ? ' (thsm)' : ''}: {[b.on_mesh && 'on mesh', b.slaac && 'addresses', b.default_route && 'default route', b.preferred && 'preferred'].filter(Boolean).join(', ')}</div>)}
          {p.routes.map((r, i) => <div key={`r${i}`} class="muted">route from {hex4(r.rloc16)}{r.rloc16 === s.rloc16 ? ' (thsm)' : ''}{r.nat64 ? ', NAT64' : ''}</div>)}</li>)}</ul>}
      </section>
    </div>
    <section class="panel" aria-labelledby="ir-h">
      <h2 id="ir-h">Routers on the home network</h2>
      {br.infra_routers.length === 0 ? <p class="muted">No router advertisements heard on the home network interface.</p> : <div class="table-scroll" tabIndex={0} role="region" aria-labelledby="ir-h"><table>
        <thead><tr><th>Address</th><th>Kind</th><th>On-link prefixes</th><th>Routes</th><th>Heard</th></tr></thead>
        <tbody>{br.infra_routers.map(r => <tr key={r.address}><td class="mono">{r.address}</td>
          <td>{[r.stub_router ? 'Thread border router' : 'router', r.default_route && 'default route'].filter(Boolean).join(', ')}</td>
          <td class="mono">{r.on_link_prefixes.join(' ') || '—'}</td><td class="mono">{r.routes.join(' ') || '—'}</td><td>{duration(r.age_s)} ago</td></tr>)}</tbody></table></div>}
    </section>
    <section class="panel" aria-labelledby="heard-h">
      <div class="panel-head"><h2 id="heard-h">Thread border routers on the home network</h2><button type="button" onClick={heard.load} disabled={heard.loading}>{heard.loading ? 'Reading…' : 'Refresh'}</button></div>
      <p>Border routers that announce themselves with mDNS (<code>_meshcop._udp</code>), thsm's own networks included. Others on the same Thread network share its work.</p>
      {heard.error && <p class="error" role="alert">{heard.error}</p>}
      {heard.items && heard.items.length === 0 && <p class="muted">None heard.</p>}
      {heard.items && heard.items.length > 0 && <div class="table-scroll" tabIndex={0} role="region" aria-labelledby="heard-h"><table>
        <thead><tr><th>Name</th><th>Thread network</th><th>Vendor</th><th>Host</th></tr></thead>
        <tbody>{heard.items.map(b => {
          const same = !!b.txt.xp && !!s.ext_pan_id && b.txt.xp.toLowerCase() === s.ext_pan_id.toLowerCase();
          return <tr key={b.instance}><td>{b.instance.split('._meshcop')[0]}</td><td>{b.txt.nn || '—'} {same && <Badge tone="tip">this network</Badge>}</td>
            <td>{[b.txt.vn, b.txt.mn].filter(Boolean).join(' ') || '—'}</td><td class="mono">{b.host ? `${b.host.replace(/\.$/, '')}${b.port ? `:${b.port}` : ''}` : '—'}</td></tr>;
        })}</tbody></table></div>}
    </section>
  </>;
}
