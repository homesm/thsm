// The networks as the daemon last told them, kept current by `GET /api/v1/events`: `hello`
// carries every network's snapshot, each later event the snapshot of its network. Nothing polls;
// a lost connection reconnects with a growing pause (1 s to 30 s) and a gap refetches the list.
import {useEffect, useState} from 'preact/hooks';
import {api} from './api';
import type {ApiEvent, Snapshot} from './types';

export type Connection = 'connecting' | 'live' | 'reconnecting';
type EventListener = (e: ApiEvent) => void;

/** Events kept for the page that shows them (joiner progress and the like). */
const MAX_LISTENERS = 64;
/** A message longer than this is not from thsm. */
const MAX_MESSAGE = 256 * 1024;

const state = {networks: [] as Snapshot[], loaded: false, connection: 'connecting' as Connection};
const changed = new Set<() => void>();
const listeners = new Set<EventListener>();
let socket: WebSocket | undefined, retry: number | undefined, pause = 1000, stopped = true;
let onUnauthorized = () => {};

function publish() { for (const f of changed) f(); }

function upsert(s: Snapshot) {
  const at = Date.now(), i = state.networks.findIndex(n => n.id === s.id);
  const next = state.networks.slice();
  if (i < 0) next.push({...s, at}); else next[i] = {...s, at};
  state.networks = next;
}

/** Reads the list again (after a gap, a reconnection or a change of networks). */
export async function refreshNetworks() {
  try {
    const list = await api<Snapshot[]>('networks');
    const at = Date.now();
    state.networks = list.map(s => ({...s, at}));
    state.loaded = true;
    publish();
  } catch { /* the event stream or the next action shows the problem */ }
}

/** Puts a snapshot an answer carried into the list. */
export function setSnapshot(s: Snapshot) { upsert(s); publish(); }

function receive(m: ApiEvent) {
  if (m.kind === 'hello') {
    const at = Date.now();
    state.networks = (m.networks || []).map(s => ({...s, at}));
    state.loaded = true;
  } else if (m.kind === 'gap' || (m.network === null && m.kind === 'networks')) {
    void refreshNetworks();
  } else if (m.snapshot) {
    upsert(m.snapshot);
  }
  publish();
  for (const f of listeners) { try { f(m); } catch { /* a page's handler never stops the stream */ } }
}

function connect() {
  if (stopped || (socket && socket.readyState < WebSocket.CLOSING)) return;
  clearTimeout(retry);
  const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/v1/events`);
  socket = ws;
  let opened = false, liveSince = 0;
  ws.onopen = () => { opened = true; };
  ws.onmessage = ({data}) => {
    if (socket !== ws) return;
    if (typeof data !== 'string' || data.length > MAX_MESSAGE) return;
    let m: ApiEvent;
    try { m = JSON.parse(data); } catch { return; }
    // Pages read their tables again on `hello` (a reconnection) and `gap` (missed events).
    if (m.kind === 'hello') { state.connection = 'live'; liveSince = Date.now(); }
    receive(m);
  };
  ws.onclose = () => {
    if (socket !== ws) return;
    socket = undefined;
    // A connection that lasted starts the pauses over; one that keeps dropping waits longer each time.
    if (liveSince && Date.now() - liveSince > 10000) pause = 1000;
    state.connection = 'reconnecting';
    publish();
    // A refused upgrade may be an ended session: ask before trying again.
    if (!opened) void api('info').then(i => { if (i.auth.required && !i.auth.signed_in) onUnauthorized(); }).catch(() => {});
    if (stopped) return;
    retry = window.setTimeout(connect, pause);
    pause = Math.min(pause * 2, 30000);
  };
}

function visible() {
  // Back in view after the browser dropped the connection: try now instead of after the pause.
  if (!document.hidden && !socket && !stopped) { pause = 1000; connect(); }
}

export function startEvents(unauthorized: () => void) {
  onUnauthorized = unauthorized;
  if (!stopped) return;
  stopped = false; state.connection = 'connecting';
  document.addEventListener('visibilitychange', visible);
  connect();
}

export function stopEvents() {
  stopped = true; clearTimeout(retry);
  document.removeEventListener('visibilitychange', visible);
  const ws = socket; socket = undefined; ws?.close();
  state.networks = []; state.loaded = false; state.connection = 'connecting';
  publish();
}

/** The networks and the connection; the component renders again when they change. */
export function useStore() {
  const [, set] = useState(0);
  useEffect(() => {
    const f = () => set(n => n + 1);
    changed.add(f);
    return () => { changed.delete(f); };
  }, []);
  return state;
}

/** Calls `f` with every event while the component is shown. */
export function useEvents(f: EventListener, deps: unknown[]) {
  useEffect(() => {
    if (listeners.size >= MAX_LISTENERS) return;
    listeners.add(f);
    return () => { listeners.delete(f); };
  }, deps);
}
