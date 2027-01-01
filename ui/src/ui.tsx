// Small pieces every page uses: dialogs, badges, switches, copy and download, formatting.
import {Fragment, type ComponentChildren} from 'preact';
import {useId, useLayoutEffect, useRef, useState} from 'preact/hooks';
import {message} from './api';

/** Keeps Tab and Shift+Tab inside a dialog. */
function keepFocus(event: KeyboardEvent, box: HTMLElement | null) {
  if (event.key !== 'Tab' || !box) return;
  const controls = Array.from(box.querySelectorAll<HTMLElement>('button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),a[href]'));
  const first = controls[0], last = controls[controls.length - 1];
  if (!first) return;
  if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
  else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
}

/** A modal dialog: the page behind is inert, Escape closes it, focus returns to the opener. A modal
 * <dialog> shows in the browser's top layer wherever it sits in the page, so it needs no portal. */
function useModal(initial: () => HTMLElement | null | undefined) {
  const dialog = useRef<HTMLDialogElement>(null), removed = useRef(false);
  useLayoutEffect(() => {
    const element = dialog.current!, opener = document.activeElement;
    element.showModal();
    initial()?.focus();
    return () => {
      removed.current = true;
      if (element.open) element.close();
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
    };
  }, []);
  return {dialog, removed};
}

/** The one question before a dangerous action. Cancel takes the first focus. */
export function ConfirmDialog({title, description, confirmLabel, busy, error, children, onConfirm, onCancel}: {
  title: string; description: string; confirmLabel: string; busy?: boolean; error?: string;
  children?: ComponentChildren; onConfirm: () => void; onCancel: () => void;
}) {
  const cancel = useRef<HTMLButtonElement>(null), id = useId();
  const {dialog, removed} = useModal(() => cancel.current);
  return <dialog ref={dialog} class="dialog" role="alertdialog" aria-modal="true" aria-labelledby={`${id}-t`} aria-describedby={`${id}-d`}
    onKeyDown={e => keepFocus(e, dialog.current)} onCancel={e => { if (busy) e.preventDefault(); }} onClose={() => { if (!removed.current) onCancel(); }}>
    <h2 id={`${id}-t`}>{title}</h2>
    <p id={`${id}-d`}>{description}</p>
    {children}
    {error && <p class="error" role="alert">{error}</p>}
    <div class="actions end"><button ref={cancel} type="button" onClick={onCancel} disabled={busy}>Cancel</button>
      <button type="button" class="primary danger" onClick={onConfirm} disabled={busy}>{busy ? 'Working…' : confirmLabel}</button></div>
  </dialog>;
}

/** A dialog holding a form; the first field takes the focus. */
export function Modal({title, onClose, children, wide}: {title: string; onClose: () => void; children: ComponentChildren; wide?: boolean}) {
  const id = useId();
  const {dialog, removed} = useModal(() => dialog.current?.querySelector<HTMLElement>('input:not([type=hidden]):not([disabled]),select,textarea,button:not(.close)'));
  return <dialog ref={dialog} class={`dialog${wide ? ' wide' : ''}`} aria-modal="true" aria-labelledby={`${id}-t`}
    onKeyDown={e => keepFocus(e, dialog.current)} onClose={() => { if (!removed.current) onClose(); }}>
    <div class="dialog-head"><h2 id={`${id}-t`}>{title}</h2><button type="button" class="close" aria-label="Close" onClick={onClose}>×</button></div>
    {children}
  </dialog>;
}

export type Tone = '' | 'success' | 'warning' | 'danger' | 'tip';
export const Badge = ({tone = '', children, title}: {tone?: Tone; children: ComponentChildren; title?: string}) =>
  <span class={`badge status ${tone}`} title={title}>{children}</span>;

export function Switch({label, checked, onChange, disabled, hint}: {label: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; hint?: string}) {
  const id = useId();
  return <div class="switch-row">
    <label class="switch"><input type="checkbox" role="switch" checked={checked} disabled={disabled} aria-describedby={hint ? id : undefined} onChange={e => onChange(e.currentTarget.checked)}/><span aria-hidden="true"/>{label}</label>
    {hint && <p class="hint" id={id}>{hint}</p>}
  </div>;
}

/** A value with its name: the rows of a description list. */
export const Rows = ({rows}: {rows: [string, ComponentChildren][]}) =>
  <dl>{rows.filter(([, v]) => v !== null && v !== undefined && v !== '' && v !== false).map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>)}</dl>;

/** Clipboard writing needs a secure page (https or localhost); a device's plain http page falls
 * back to the selection, which every browser still copies. */
export async function copyText(text: string) {
  if (window.isSecureContext && navigator.clipboard) { await navigator.clipboard.writeText(text); return; }
  const area = document.createElement('textarea');
  area.value = text; area.setAttribute('readonly', ''); area.style.position = 'fixed'; area.style.opacity = '0';
  document.body.appendChild(area); area.select();
  const ok = document.execCommand('copy');
  area.remove();
  if (!ok) throw Error('The browser did not copy. Select the text and copy it.');
}

export function CopyButton({text, label = 'Copy'}: {text: string; label?: string}) {
  const [done, setDone] = useState(''), timer = useRef<number>();
  async function copy() {
    try { await copyText(text); setDone('Copied'); } catch (e) { setDone(message(e)); }
    clearTimeout(timer.current); timer.current = window.setTimeout(() => setDone(''), 2500);
  }
  return <><button type="button" onClick={copy}>{label}</button><span class="muted" role="status">{done}</span></>;
}

export function download(name: string, text: string, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([text], {type}));
  const a = document.createElement('a');
  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** A secret shown as dots until revealed. */
export function Secret({value, label}: {value: string; label: string}) {
  const [shown, setShown] = useState(false);
  return <span class="secret"><code>{shown ? value : '•'.repeat(16)}</code>
    <button type="button" class="small" aria-pressed={shown} aria-label={`${shown ? 'Hide' : 'Show'} ${label}`} onClick={() => setShown(!shown)}>{shown ? 'Hide' : 'Show'}</button>
    {shown && <CopyButton text={value}/>}</span>;
}

// ---- Formatting ----
export const hex4 = (n: number | null | undefined) => n === null || n === undefined ? '' : `0x${n.toString(16).padStart(4, '0')}`;
export const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
export function duration(s: number) {
  if (s < 90) return `${Math.round(s)} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  if (s < 172800) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86400)} days`;
}
export const clock = (ms: number) => new Date(ms).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit', second: '2-digit'});
export const when = (ms: number) => new Date(ms).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'});
/** Splits an EUI-64 or extended address into byte pairs for reading. */
export const pairs = (hex: string) => hex.match(/.{1,2}/g)?.join(':') ?? hex;
/** Thread link quality 0 to 3 in words. */
export const lqText = (lq: number | null | undefined) => lq === null || lq === undefined ? '' : ['none', 'poor', 'fair', 'good'][lq] ?? String(lq);
export const lqTone = (lq: number | null | undefined): Tone => lq === 3 ? 'success' : lq === 2 ? 'tip' : lq === 1 ? 'warning' : lq === 0 ? 'danger' : '';

/** Busy and error state of one action; `run` ignores a second press while the first runs. */
export function useAction() {
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  const running = useRef(false);
  async function run<T>(f: () => Promise<T>): Promise<T | undefined> {
    if (running.current) return undefined;
    running.current = true; setBusy(true); setError('');
    try { return await f(); } catch (e) { setError(message(e)); return undefined; }
    finally { running.current = false; setBusy(false); }
  }
  return {busy, error, setError, run};
}
