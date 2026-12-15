import { api } from './api';

export type EmailVerification = 'off' | 'optional' | 'required';

/** What the server says about itself before anyone signs in. */
export const instance = $state<{ ready: boolean; signupOpen: boolean; emailVerification: EmailVerification; mail: boolean }>({
  ready: false,
  signupOpen: false,
  emailVerification: 'off',
  mail: false,
});

export async function loadInstance(): Promise<void> {
  try {
    const d = await api.request<{ signup_open: boolean; email_verification?: EmailVerification; mail?: boolean }>('GET', '/instance');
    instance.signupOpen = Boolean(d?.signup_open);
    instance.emailVerification = d?.email_verification ?? 'off';
    instance.mail = Boolean(d?.mail);
  } catch {
    instance.signupOpen = false; // an older server, or no answer: do not offer anything
  } finally {
    instance.ready = true;
  }
}
