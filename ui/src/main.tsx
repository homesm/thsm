import {render} from 'preact';
import {useEffect, useRef, useState} from 'preact/hooks';
import './tokens.css';
import './style.css';
import {api, message, whenSignedOut} from './api';
import Logs from './Logs';
import Network from './Network';
import Networks from './Networks';
import Settings from './Settings';
import SignIn from './SignIn';
import {networkState, radioState} from './status';
import {startEvents, stopEvents, useStore} from './store';
import {href, useRoute} from './route';
import type {Info} from './types';

// ---- Appearance: follows the device unless this browser chose light or dark ----
type Theme = 'system' | 'light' | 'dark';
const media = window.matchMedia('(prefers-color-scheme: light)');
function readTheme(): Theme { try { const v = localStorage.getItem('thsm-theme'); return v === 'light' || v === 'dark' ? v : 'system'; } catch { return 'system'; } }
function applyTheme(t: Theme) {
  const light = t === 'system' ? media.matches : t === 'light';
  document.documentElement.dataset.theme = light ? 'light' : 'dark';
  document.querySelector('meta[name=theme-color]')?.setAttribute('content', light ? '#f3f5f9' : '#0b1220');
}
applyTheme(readTheme());
media.addEventListener('change', () => applyTheme(readTheme()));

function ThemePicker() {
  const [theme, setTheme] = useState(readTheme);
  function change(t: Theme) { setTheme(t); try { localStorage.setItem('thsm-theme', t); } catch { /* applies to this page only */ } applyTheme(t); }
  return <label class="theme-picker">Appearance<select value={theme} onChange={e => change(e.currentTarget.value as Theme)}>
    <option value="system">Match this device</option><option value="light">Light</option><option value="dark">Dark</option>
  </select></label>;
}

function Shell({info, onSignOut}: {info: Info; onSignOut: () => void}) {
  const route = useRoute(), store = useStore();
  const first = useRef(true);
  // A new page takes the focus on its heading, so a screen reader announces it.
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    document.querySelector<HTMLElement>('main h1')?.focus();
  }, [route.page, route.id]);
  const current = (page: string, id = '') => route.page === page && route.id === id ? 'page' : undefined;
  const live = store.connection === 'live';
  let page;
  if (!store.loaded) page = <p role="status" class="muted">Loading the networks…</p>;
  else if (route.page === 'network') page = <Network key={route.id} id={route.id} view={route.view}/>;
  else if (route.page === 'settings') page = <Settings/>;
  else if (route.page === 'logs') page = <Logs/>;
  else page = <Networks info={info}/>;
  return <div class="shell">
    <a class="skip-link" href="#content" onClick={e => { e.preventDefault(); document.getElementById('content')?.focus(); }}>Skip to content</a>
    <aside>
      <a class="brand" href="#/" aria-label="thsm: all networks">th<span>sm</span></a>
      <p class="eyebrow tagline">Thread border router</p>
      <nav aria-label="Main">
        <a href={href('networks')} aria-current={current('networks')}>Networks</a>
        {store.networks.map(n => {
          const [label] = n.radio.state === 'ready' ? networkState(n) : radioState(n);
          return <a key={n.id} class="sub" href={href('network', n.id)} aria-current={current('network', n.id)}>
            <span aria-hidden="true" class={`state-dot ${n.radio.state !== 'ready' ? 'danger' : ['leader', 'router', 'child'].includes(n.role) ? 'success' : n.has_dataset ? 'warning' : ''}`}/>
            <span class="sub-name">{n.name || n.id}</span><span class="visually-hidden">, {label}</span></a>;
        })}
        <a href={href('settings')} aria-current={current('settings')}>Settings</a>
        <a href={href('logs')} aria-current={current('logs')}>Logs</a>
      </nav>
      <div class="sidebar-bottom">
        <span aria-hidden="true" class={`dot ${live ? 'green' : ''}`}/>
        <span role="status" title="Whether this page receives live updates from thsm">{live ? 'Live updates' : store.connection === 'connecting' ? 'Connecting…' : 'Reconnecting…'}</span>
        <span class="version">thsm {info.version}</span>
        <ThemePicker/>
        {info.auth.required && <button type="button" onClick={onSignOut}>Sign out</button>}
      </div>
    </aside>
    <main class="workspace" id="content" tabIndex={-1}>{page}</main>
  </div>;
}

function App() {
  const [info, setInfo] = useState<Info | null>(null), [mode, setMode] = useState<'checking' | 'signin' | 'in'>('checking');
  const [error, setError] = useState('');
  async function check() {
    setError('');
    try {
      const i = await api<Info>('info');
      setInfo(i);
      setMode(i.auth.required && !i.auth.signed_in ? 'signin' : 'in');
    } catch (e) { setError(message(e)); }
  }
  const signedOut = () => { stopEvents(); setMode('signin'); };
  useEffect(() => {
    whenSignedOut(signedOut); void check();
    // A password set or removed under Settings changes whether this page signs in.
    const f = () => void check();
    window.addEventListener('thsm-auth', f);
    return () => window.removeEventListener('thsm-auth', f);
  }, []);
  useEffect(() => { if (mode === 'in') startEvents(signedOut); }, [mode]);
  async function signOut() {
    try { await api('auth/logout', 'POST'); } catch { /* the session ends here either way */ }
    signedOut();
  }
  if (error) return <main class="login"><section class="login-card"><h1>thsm cannot be reached</h1><p class="error" role="alert">{error}</p><button class="primary" onClick={check}>Try again</button></section></main>;
  if (mode === 'checking' || !info) return <main class="login"><p role="status">Connecting to thsm…</p></main>;
  if (mode === 'signin') return <SignIn onSignedIn={check}/>;
  return <Shell info={info} onSignOut={signOut}/>;
}

render(<App/>, document.getElementById('app')!);
