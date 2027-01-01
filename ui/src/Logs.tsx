// The daemon's last log lines (thsm keeps 2,000 in a ring). Read on open and on Refresh.
import {useEffect, useLayoutEffect, useRef, useState} from 'preact/hooks';
import {api, message} from './api';
import {useStore} from './store';
import {clock, download} from './ui';

const LEVEL = /\b(ERROR|WARN|INFO|DEBUG|TRACE)\b/;

export default function Logs() {
  const [lines, setLines] = useState<string[] | null>(null), [error, setError] = useState(''), [at, setAt] = useState(0);
  const [filter, setFilter] = useState(''), [problems, setProblems] = useState(false), [network, setNetwork] = useState('');
  const [loading, setLoading] = useState(false), box = useRef<HTMLDivElement>(null), store = useStore();
  async function load() {
    setLoading(true);
    try { setLines(await api<string[]>('logs')); setAt(Date.now()); setError(''); } catch (e) { setError(message(e)); } finally { setLoading(false); }
  }
  useEffect(() => { void load(); }, []);
  const f = filter.trim().toLowerCase();
  const shown = (lines ?? []).filter(l => (!problems || /\b(ERROR|WARN)\b/.test(l)) && (!network || l.includes(`network ${network}:`)) && (!f || l.toLowerCase().includes(f)));
  // The newest lines are at the bottom, in view.
  useLayoutEffect(() => { const b = box.current; if (b) b.scrollTop = b.scrollHeight; }, [lines, filter, problems, network]);
  return <>
    <header class="page-head"><div><p class="eyebrow">thsm</p><h1 tabIndex={-1}>Logs</h1></div>
      <div class="actions"><button type="button" onClick={load} disabled={loading}>{loading ? 'Reading…' : 'Refresh'}</button>
        <button type="button" onClick={() => download('thsm.log', (lines ?? []).join('\n') + '\n')} disabled={!lines?.length}>Download</button></div></header>
    <div class="toolbar">
      <label>Find<input type="search" value={filter} onInput={e => setFilter(e.currentTarget.value)} placeholder="Text in the line"/></label>
      {store.networks.length > 1 && <label>Network<select value={network} onChange={e => setNetwork(e.currentTarget.value)}><option value="">All</option>{store.networks.map(n => <option key={n.id} value={n.id}>{n.name || n.id}</option>)}</select></label>}
      <label class="check"><input type="checkbox" checked={problems} onChange={e => setProblems(e.currentTarget.checked)}/>Warnings and errors only</label>
      <span class="muted" role="status">{lines ? `${shown.length} of ${lines.length} lines${at ? `, read at ${clock(at)}` : ''}` : ''}</span>
    </div>
    {error && <p class="error" role="alert">{error}</p>}
    <div class="log" ref={box} tabIndex={0} role="region" aria-label="Log lines">
      {lines && shown.length === 0 && <p class="muted">No lines.</p>}
      {shown.map((l, i) => <div key={i} class={`line ${(l.match(LEVEL)?.[1] ?? '').toLowerCase()}`}>{l}</div>)}
    </div>
  </>;
}
