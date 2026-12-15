import { api } from './api';
import { getPasskey } from './passkey';
import type { User } from './types';

export const session = $state<{ user: User | null; ready: boolean }>({ user: null, ready: false });

/** Finds out whether the browser holds a valid session. */
export async function loadSession(): Promise<void> {
  try {
    // always 200: a visitor with no session gets `user: null`, not an error in the console
    const res = await api.request<{ user: User | null }>('GET', '/web/session');
    session.user = res?.user ?? null;
  } catch (e) {
    console.error(e);
    session.user = null;
  } finally {
    session.ready = true;
  }
}

/** Signs in with a password (and a code if the account has two-factor on). */
export async function signIn(login: string, password: string, otp?: string): Promise<void> {
  const body: Record<string, string> = { login, password };
  if (otp) body.otp = otp;
  const res = await api.request<{ user: User }>('POST', '/web/login', body);
  session.user = res.user;
}

export async function signOut(): Promise<void> {
  try {
    await api.request('POST', '/web/logout');
  } finally {
    session.user = null;
  }
}

/** Signs in with a passkey (no username or password; the passkey is multi-factor by itself). */
export async function signInWithPasskey(): Promise<void> {
  const start = await api.request<{ authentication_id: string; options: unknown }>('POST', '/auth/passkey/start');
  const credential = await getPasskey(start.options);
  const res = await api.request<{ user: User }>('POST', '/web/passkey/finish', {
    authentication_id: start.authentication_id,
    credential,
  });
  session.user = res.user;
}

export interface SignUpData {
  username: string;
  email: string;
  password: string;
  display_name?: string;
}

/** Makes an account and signs the browser in (the server sets the session cookies). */
export async function signUp(data: SignUpData): Promise<void> {
  const res = await api.request<{ user: User }>('POST', '/web/register', data);
  session.user = res.user;
}
