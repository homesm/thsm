// The page in the address after `#`, so reload, back and bookmarks work:
// `#/`, `#/network/<id>[/<view>]`, `#/settings`, `#/logs`.
import {useEffect, useState} from 'preact/hooks';

export const VIEWS = ['overview', 'credentials', 'add-device', 'topology', 'services', 'border-routing', 'tools'] as const;
export type View = typeof VIEWS[number];
export type Route = {page: 'networks' | 'network' | 'settings' | 'logs'; id: string; view: View};

export function readRoute(): Route {
  const parts = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean).map(decodeURIComponent);
  if (parts[0] === 'network' && parts[1] && /^[a-z0-9-]{1,32}$/.test(parts[1]))
    return {page: 'network', id: parts[1], view: VIEWS.find(v => v === parts[2]) ?? 'overview'};
  if (parts[0] === 'settings' || parts[0] === 'logs') return {page: parts[0], id: '', view: 'overview'};
  return {page: 'networks', id: '', view: 'overview'};
}

export const href = (page: Route['page'], id = '', view: View = 'overview') =>
  page === 'network' ? `#/network/${id}${view === 'overview' ? '' : `/${view}`}` : page === 'networks' ? '#/' : `#/${page}`;

export function go(to: string) { if (location.hash !== to) location.hash = to; }

export function useRoute() {
  const [route, setRoute] = useState(readRoute);
  useEffect(() => {
    const f = () => setRoute(readRoute());
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  return route;
}
