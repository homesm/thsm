// thsm's JSON API under /api/v1. Errors come back as {"error": "..."}; a 401 means the session
// ended, and the app shows the sign-in page.

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

let onSignedOut = () => {};
export function whenSignedOut(f: () => void) { onSignedOut = f; }

export async function api<T = any>(path: string, method = 'GET', body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/v1/${path}`, {
      method, credentials: 'same-origin',
      headers: body === undefined ? undefined : {'Content-Type': 'application/json'},
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(20000),
    });
  } catch (e) {
    throw new ApiError(0, (e as Error).name === 'TimeoutError' ? 'thsm did not answer in time.' : 'thsm cannot be reached.');
  }
  if (!response.ok) {
    const value = await response.json().catch(() => ({}));
    if (response.status === 401 && !path.startsWith('auth/')) onSignedOut();
    throw new ApiError(response.status, value.error || value.message || `${response.status} ${response.statusText}`);
  }
  const text = await response.text();
  return (text ? JSON.parse(text) : null) as T;
}

/** The message of an error for the page. */
export const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** After a password change: this browser may need to sign in now. */
export async function checkSession() {
  const i = await api<{auth: {required: boolean; signed_in: boolean}}>('info');
  if (i.auth.required && !i.auth.signed_in) onSignedOut();
  window.dispatchEvent(new Event('thsm-auth'));
}
