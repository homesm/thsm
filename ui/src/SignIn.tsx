import {useEffect, useRef, useState} from 'preact/hooks';
import {api, ApiError} from './api';
import {useAction} from './ui';

/** The administrator's password, when thsm has one (Settings → Password). */
export default function SignIn({onSignedIn}: {onSignedIn: () => void}) {
  const [password, setPassword] = useState('');
  const {busy, error, run} = useAction(), field = useRef<HTMLInputElement>(null);
  useEffect(() => field.current?.focus(), []);
  async function submit(e: Event) {
    e.preventDefault();
    await run(async () => {
      try { await api('auth/login', 'POST', {password}); }
      catch (x) { throw x instanceof ApiError && x.status === 401 ? Error('The password is not right.') : x; }
      setPassword(''); onSignedIn();
    });
  }
  return <main class="login">
    <div class="brand">th<span>sm</span></div>
    <p class="eyebrow">Thread border router</p>
    <section class="login-card">
      <h1>Sign in</h1>
      <p>Enter the administrator password of this thsm.</p>
      <form onSubmit={submit}>
        <input type="text" name="username" value="admin" autoComplete="username" hidden readOnly/>
        <label for="password">Password</label>
        <input id="password" type="password" value={password} onInput={e => setPassword(e.currentTarget.value)} autoComplete="current-password" maxLength={256} required ref={field}/>
        <button class="primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
      </form>
      {error && <p class="error" role="alert">{error}</p>}
      <p class="muted">Forgot it? Remove <code>password_hash</code> from the <code>[auth]</code> section of <code>thsm.toml</code> and restart thsm, then set a new one under Settings.</p>
    </section>
    <small>Local control · No account · No cloud</small>
  </main>;
}
