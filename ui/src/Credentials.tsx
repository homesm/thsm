// The network's credentials: the active dataset (and a pending one, while a change waits).
import {useEffect, useState} from 'preact/hooks';
import {api, message} from './api';
import {useEvents} from './store';
import type {DatasetFields, DatasetView, Snapshot} from './types';
import {CopyButton, Rows, Secret, download, hex4, when} from './ui';

export function useDataset(id: string) {
  const [data, setData] = useState<{active: DatasetView | null; pending: DatasetView | null} | null>(null), [error, setError] = useState('');
  const load = () => api<{active: DatasetView | null; pending: DatasetView | null}>(`networks/${id}/dataset`).then(d => { setData(d); setError(''); }).catch(e => setError(message(e)));
  useEffect(() => { void load(); }, [id]);
  useEvents(e => { if ((e.network === id && e.kind === 'dataset') || e.kind === 'hello' || e.kind === 'gap') void load(); }, [id]);
  return {data, error};
}

const channels = (mask?: number) => mask === undefined ? '' : Array.from({length: 16}, (_, i) => i + 11).filter(c => mask & (1 << c)).join(', ');
const POLICY: Record<string, string> = {obtainNetworkKey: 'obtain the network key', nativeCommissioning: 'native commissioning', routers: 'routers', externalCommissioning: 'external commissioning', autonomousEnrollment: 'autonomous enrollment', networkKeyProvisioning: 'network key provisioning', tobleLink: 'ToBLE link', nonCcmRouters: 'non-CCM routers'};

function Fields({f}: {f: DatasetFields}) {
  const p = f.securityPolicy;
  return <Rows rows={[
    ['Network name', f.networkName], ['Channel', f.channel !== undefined ? String(f.channel) : ''], ['PAN ID', hex4(f.panId)],
    ['Extended PAN ID', f.extPanId && <code>{f.extPanId}</code>], ['Mesh-local prefix', f.meshLocalPrefix && <code>{f.meshLocalPrefix}</code>],
    ['Network key', f.networkKey && <Secret value={f.networkKey} label="network key"/>], ['PSKc', f.pskc && <Secret value={f.pskc} label="PSKc"/>],
    ['Channels allowed', channels(f.channelMask)],
    ['Active timestamp', f.activeTimestamp && `${f.activeTimestamp.seconds}${f.activeTimestamp.seconds > 1e9 ? ` (${when(f.activeTimestamp.seconds * 1000)})` : ''}`],
    ['Key rotation', p && `every ${p.rotationTime} h`],
    ['Allowed', p && Object.entries(POLICY).filter(([k]) => p[k] === true).map(([, v]) => v).join(', ')],
  ]}/>;
}

export function DatasetActions({s, tlvs}: {s: Snapshot; tlvs: string}) {
  return <div class="actions"><CopyButton text={tlvs} label="Copy dataset (hex)"/>
    <button type="button" onClick={() => download(`thread-dataset-${s.id}.txt`, tlvs + '\n')}>Download</button></div>;
}

export default function Credentials({s}: {s: Snapshot}) {
  const {data, error} = useDataset(s.id), [showTlvs, setShowTlvs] = useState(false);
  if (error) return <p class="error" role="alert">{error}</p>;
  if (!data) return <p class="muted" role="status">Loading…</p>;
  const a = data.active, p = data.pending;
  return <div class="grid-2">
    <section class="panel" aria-labelledby="active-h">
      <h2 id="active-h">Active dataset</h2>
      <p>Everything a device or controller needs to join this Thread network. Anyone with it can join; share it only with your own controllers.</p>
      {a ? <>
        <Fields f={a.fields}/>
        <h3>As hex TLVs</h3>
        <p class="hint">The form Home Assistant, phones and <code>ot-ctl dataset set active</code> take.</p>
        {showTlvs ? <textarea class="tlvs" readOnly rows={4} value={a.tlvs} aria-label="Active dataset TLVs" onFocus={e => e.currentTarget.select()}/> : <p><button type="button" class="link" onClick={() => setShowTlvs(true)}>Show the TLVs</button></p>}
        <DatasetActions s={s} tlvs={a.tlvs}/>
      </> : <p class="muted">No active dataset.</p>}
    </section>
    <div class="stack">
      {p && <section class="panel" aria-labelledby="pending-h">
        <h2 id="pending-h">Pending dataset</h2>
        <p>A change waiting for its delay, such as a new channel. When the delay ends it becomes the active dataset on every device{p.delay_ms != null ? `: in about ${Math.max(1, Math.round(p.delay_ms / 1000))} s (when this page read it)` : ''}.</p>
        <Fields f={p.fields}/>
      </section>}
      <section class="panel" aria-labelledby="who-h">
        <h2 id="who-h">Who uses these credentials</h2>
        <ul class="plain spaced">
          <li><strong>Home Assistant</strong> reads them through the OTBR REST API (Add device → Matter devices shows the address).</li>
          <li><strong>Phones</strong> get them from Home Assistant's companion app (<em>Sync Thread credentials</em>), or from a controller that already knows the network.</li>
          <li><strong>Another border router</strong> joins the same network with <em>Restore</em> and these TLVs, so devices keep working when one is offline.</li>
        </ul>
      </section>
    </div>
  </div>;
}
