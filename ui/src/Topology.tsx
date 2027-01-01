// Routers and children as this border router sees them, and the whole network from the
// routers' own diagnostic answers.
import {useEffect, useState} from 'preact/hooks';
import {api} from './api';
import {modeText} from './status';
import {useEvents} from './store';
import type {DiagAnswer, Details, Snapshot} from './types';
import {Badge, clock, duration, hex4, lqText, lqTone, pairs, plural, useAction} from './ui';

/** Answers kept on the page (the daemon keeps 64 too). */
const MAX_ANSWERS = 64;
export const threadVersion = (v: number | null | undefined) => v === null || v === undefined ? '' : ({1: '1.0', 2: '1.1', 3: '1.2', 4: '1.3', 5: '1.4'} as Record<number, string>)[v] ?? `v${v}`;

export type Answer = DiagAnswer & {at: number};

/** Diagnostic answers: the ones the daemon kept, then each new one as it arrives. */
export function useDiagAnswers(id: string, details: Details | null): Answer[] {
  const [answers, setAnswers] = useState<Answer[]>([]);
  useEffect(() => {
    if (!details) return;
    setAnswers(a => {
      const have = new Set(a.map(x => x.from));
      return [...details.diagnostics.filter(d => !have.has(d.from)).map(d => ({...d, at: 0})), ...a].slice(-MAX_ANSWERS);
    });
  }, [details]);
  useEvents(e => {
    if (e.network !== id || e.kind !== 'diagnostics' || !e.data?.from) return;
    setAnswers(a => [...a.filter(x => x.from !== e.data.from), {...e.data, at: Date.now()}].slice(-MAX_ANSWERS));
  }, [id]);
  return answers;
}

export function DiagAnswers({answers, s}: {answers: Answer[]; s: Snapshot}) {
  const known = new Set(['from', 'at', 'extAddress', 'rloc16', 'eui64', 'version', 'vendorName', 'vendorModel', 'vendorSwVersion', 'threadStackVersion', 'mode', 'route', 'leaderData', 'ip6AddressList', 'childTable']);
  return <div class="answers">{answers.slice().sort((a, b) => (a.rloc16 ?? 0) - (b.rloc16 ?? 0)).map(a => {
    const self = a.rloc16 !== undefined && a.rloc16 === s.rloc16;
    const links = a.route?.routes.filter(r => r.rloc16 !== a.rloc16 && (r.lq_in > 0 || r.lq_out > 0)) ?? [];
    const rest = Object.entries(a).filter(([k]) => !known.has(k));
    return <article class="answer" key={a.from}>
      <h3>{a.rloc16 !== undefined ? hex4(a.rloc16) : a.from}{self ? ' · this border router' : ''}{a.vendorName || a.vendorModel ? ` · ${[a.vendorName, a.vendorModel].filter(Boolean).join(' ')}` : ''}</h3>
      <p class="muted">{[a.extAddress && pairs(a.extAddress), a.version !== undefined && `Thread ${threadVersion(a.version)}`, a.vendorSwVersion, a.at ? `answered ${clock(a.at)}` : 'earlier answer'].filter(Boolean).join(' · ')}</p>
      {links.length > 0 && <p class="links">Links: {links.map(r => <span key={r.router_id} class="link-q"><span>router {r.router_id}</span><Badge tone={lqTone(Math.min(r.lq_in, r.lq_out))}>in {lqText(r.lq_in)} · out {lqText(r.lq_out)}</Badge></span>)}</p>}
      {a.childTable && <p>{a.childTable.length ? `Children: ${a.childTable.map(c => `${hex4(((a.rloc16 ?? 0) & 0xfc00) | c.child_id)} (${lqText(c.link_quality)})`).join(', ')}` : 'No children.'}</p>}
      {a.ip6AddressList && <details><summary>{plural(a.ip6AddressList.length, 'address', 'addresses')}</summary><ul class="plain mono">{a.ip6AddressList.map(x => <li key={x}>{x}</li>)}</ul></details>}
      {rest.length > 0 && <details><summary>Other values</summary><pre>{JSON.stringify(Object.fromEntries(rest), null, 1)}</pre></details>}
    </article>;
  })}</div>;
}

export default function Topology({s, details, reload}: {s: Snapshot; details: (Details & {at: number}) | null; reload: () => void}) {
  const {busy, error, run} = useAction(), [askedAt, setAskedAt] = useState<number | null>(null);
  const answers = useDiagAnswers(s.id, details);
  async function ask() {
    const at = Date.now();
    const n = await run(() => api<number>(`networks/${s.id}/topology`, 'POST'));
    if (n !== undefined) setAskedAt(at);
  }
  if (!details) return <p class="muted" role="status">Loading…</p>;
  const routers = details.routers, children = details.children;
  const fresh = askedAt === null ? answers.filter(a => a.at === 0) : answers.filter(a => a.at >= askedAt);
  return <>
    <section class="panel" aria-labelledby="routers-h">
      <div class="panel-head"><h2 id="routers-h">Routers</h2><button type="button" onClick={reload}>Refresh</button></div>
      {routers.length === 0 ? <p class="muted">No routers known yet.</p> : <div class="table-scroll" tabIndex={0} role="region" aria-labelledby="routers-h"><table>
        <thead><tr><th>Router</th><th>RLOC16</th><th>Extended address</th><th>Link</th><th>Link quality</th><th>RSSI</th><th>Cost</th><th>Seen</th><th>Thread</th></tr></thead>
        <tbody>{routers.map(r => <tr key={r.router_id} class={r.is_self ? 'self' : ''}>
          <td>{r.router_id}{r.is_self && <span class="muted"> (this)</span>}</td><td class="mono">{hex4(r.rloc16)}</td><td class="mono">{r.ext_address ? pairs(r.ext_address) : '—'}</td>
          <td>{r.is_self ? '—' : r.link ? 'direct' : r.next_hop !== null ? `via ${hex4(r.next_hop)}` : 'none'}</td>
          <td>{r.lq_in !== null || r.lq_out !== null ? <Badge tone={lqTone(Math.min(r.lq_in ?? 0, r.lq_out ?? 0))}>in {lqText(r.lq_in)} · out {lqText(r.lq_out)}</Badge> : '—'}</td>
          <td class="num">{r.rssi !== null ? `${r.rssi} dBm` : '—'}</td><td class="num">{r.path_cost ?? '—'}</td>
          <td>{r.age_s !== null ? `${duration(r.age_s)} ago` : '—'}</td><td>{threadVersion(r.version) || '—'}</td></tr>)}</tbody></table></div>}
    </section>
    <section class="panel" aria-labelledby="children-h">
      <h2 id="children-h">Children of this border router</h2>
      {children.length === 0 ? <p class="muted">No children. End devices attach to the router nearest to them, so they may be children of another router.</p> : <div class="table-scroll" tabIndex={0} role="region" aria-labelledby="children-h"><table>
        <thead><tr><th>Extended address</th><th>RLOC16</th><th>Type</th><th>Link quality</th><th>RSSI</th><th>Timeout</th><th>Seen</th><th>Thread</th><th>Addresses</th></tr></thead>
        <tbody>{children.map(c => <tr key={c.ext_address}>
          <td class="mono">{pairs(c.ext_address)}</td><td class="mono">{hex4(c.rloc16)}</td><td>{modeText(c.mode, c.sleepy)}</td>
          <td><Badge tone={lqTone(c.lq)}>{lqText(c.lq)}</Badge> <span class="muted">margin {c.link_margin} dB</span></td>
          <td class="num">{c.rssi !== null ? `${c.rssi} dBm` : '—'}</td><td>{duration(c.timeout_s)}</td><td>{duration(c.age_s)} ago</td><td>{threadVersion(c.version)}</td>
          <td>{c.addresses.length ? <details><summary>{c.addresses.length}</summary><ul class="plain mono">{c.addresses.map(a => <li key={a}>{a}</li>)}</ul></details> : '—'}{c.queued > 0 && <span class="muted"> · {c.queued} queued</span>}</td></tr>)}</tbody></table></div>}
    </section>
    <section class="panel" aria-labelledby="whole-h">
      <div class="panel-head"><h2 id="whole-h">The whole network</h2><button type="button" class="primary" onClick={ask} disabled={busy}>{busy ? 'Asking…' : 'Ask every router'}</button></div>
      <p>Every router answers with its links to the other routers and its own children, as it sees them.</p>
      {error && <p class="error" role="alert">{error}</p>}
      {askedAt !== null && <p class="muted" role="status">{fresh.length ? `${fresh.length} of ${routers.length} router${routers.length === 1 ? '' : 's'} answered.` : 'Waiting for answers…'}</p>}
      {fresh.length > 0 && <DiagAnswers answers={fresh} s={s}/>}
    </section>
  </>;
}
