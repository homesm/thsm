// A network's tables (`GET …/details`), read when its page opens and again after the events that
// change them. A burst of events gives one read; a read while one runs gives one more after it.
import {useEffect, useRef, useState} from 'preact/hooks';
import {api, message} from './api';
import {setSnapshot, useEvents} from './store';
import type {Details} from './types';

const CHANGES = new Set(['role', 'network_data', 'dataset', 'device_joined', 'device_left', 'router_added', 'router_removed', 'partition', 'radio', 'commissioner', 'joiner', 'ping', 'srp']);

export function useDetails(id: string, wanted: boolean) {
  const [details, setDetails] = useState<(Details & {at: number}) | null>(null), [error, setError] = useState('');
  const running = useRef(false), again = useRef(false), timer = useRef<number>(), alive = useRef(true);
  async function load() {
    if (running.current) { again.current = true; return; }
    running.current = true;
    try {
      const d = await api<Details>(`networks/${id}/details`);
      if (!alive.current) return;
      setDetails({...d, at: Date.now()}); setSnapshot(d.snapshot); setError('');
    } catch (e) { if (alive.current) setError(message(e)); }
    finally { running.current = false; if (again.current && alive.current) { again.current = false; void load(); } }
  }
  useEffect(() => { alive.current = true; return () => { alive.current = false; clearTimeout(timer.current); }; }, []);
  useEffect(() => { if (wanted) void load(); }, [id, wanted]);
  useEvents(e => {
    if (!wanted) return;
    if (e.kind === 'hello' || e.kind === 'gap' || (e.network === id && CHANGES.has(e.kind))) {
      clearTimeout(timer.current);
      timer.current = window.setTimeout(load, 300);
    }
  }, [id, wanted]);
  return {details, error, reload: load};
}

/** The first 64 bits of an IPv6 prefix such as `fdde:ad00:beef::/64`, as four groups. */
export function prefix64(p: string | null | undefined): string[] | null {
  if (!p) return null;
  const a = p.split('/')[0], [head, tail = ''] = a.split('::');
  const h = head ? head.split(':') : [], t = a.includes('::') && tail ? tail.split(':') : [];
  const groups = a.includes('::') ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h;
  return groups.length >= 4 ? groups.slice(0, 4).map(g => g.replace(/^0+(?=.)/, '')) : null;
}

/** A device's routing locator address: the mesh-local prefix and `0:ff:fe00:<RLOC16>`. */
export function rlocAddress(meshLocalPrefix: string | null | undefined, rloc16: number) {
  const p = prefix64(meshLocalPrefix);
  return p ? `${p.join(':')}:0:ff:fe00:${rloc16.toString(16)}` : '';
}
