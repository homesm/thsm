// A network's state in plain words, from its snapshot.
import type {Snapshot} from './types';
import {Badge, type Tone} from './ui';

const RADIO: Record<string, [string, Tone]> = {
  ready: ['Radio ready', 'success'], starting: ['Radio starting', 'warning'], reopening: ['Radio reconnecting', 'warning'],
  unreachable: ['Radio unreachable', 'danger'], failed: ['Radio failed', 'danger'], 'not set': ['No radio set', 'danger'], closed: ['Radio closed', ''],
};
const ROLE: Record<string, [string, Tone]> = {
  leader: ['Running · leader', 'success'], router: ['Running · router', 'success'], child: ['Running · child', 'tip'],
  detached: ['Joining its network', 'warning'], disabled: ['Stopped', ''],
};

export const radioState = (s: Snapshot): [string, Tone] => RADIO[s.radio.state] ?? [`Radio ${s.radio.state}`, ''];
export function networkState(s: Snapshot): [string, Tone] {
  if (!s.has_dataset) return ['Not set up', 'tip'];
  return ROLE[s.role] ?? [s.role, ''];
}
export const running = (s: Snapshot) => ['leader', 'router', 'child'].includes(s.role);

export const StateBadges = ({s}: {s: Snapshot}) => {
  const [r, rt] = radioState(s), [n, nt] = networkState(s);
  return <span class="badges">{s.radio.state !== 'ready' && <Badge tone={rt}>{r}</Badge>}<Badge tone={nt}>{n}</Badge></span>;
};

/** The words for a child's mode flags (`r` receiver always on, `d` full device, `n` full data). */
export const modeText = (mode: string, sleepy: boolean) => sleepy || !mode.includes('r') ? 'Sleepy end device' : mode.includes('d') ? 'Full end device' : 'Minimal end device';
