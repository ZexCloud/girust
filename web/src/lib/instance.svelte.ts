import { api } from './api';

/** What the server says about itself before anyone signs in. */
export const instance = $state<{ ready: boolean; signupOpen: boolean }>({ ready: false, signupOpen: false });

export async function loadInstance(): Promise<void> {
  try {
    const d = await api.request<{ signup_open: boolean }>('GET', '/instance');
    instance.signupOpen = Boolean(d?.signup_open);
  } catch {
    instance.signupOpen = false; // an older server, or no answer: do not offer sign-up
  } finally {
    instance.ready = true;
  }
}
