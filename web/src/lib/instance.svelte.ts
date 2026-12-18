import { api } from './api';

export type EmailVerification = 'off' | 'optional' | 'required';

/** What the server says about itself before anyone signs in. */
export const instance = $state<{ ready: boolean; signupOpen: boolean; emailVerification: EmailVerification; mail: boolean; setupNeeded: boolean; justSetUp: boolean; publicUrl: boolean; https: boolean }>({
  ready: false,
  setupNeeded: false,
  justSetUp: false,
  publicUrl: false,
  https: false,
  signupOpen: false,
  emailVerification: 'off',
  mail: false,
});

export async function loadInstance(): Promise<void> {
  try {
    const d = await api.request<{ signup_open: boolean; email_verification?: EmailVerification; mail?: boolean; setup_needed?: boolean; public_url?: boolean; https?: boolean }>('GET', '/instance');
    instance.signupOpen = Boolean(d?.signup_open);
    instance.emailVerification = d?.email_verification ?? 'off';
    instance.mail = Boolean(d?.mail);
    instance.setupNeeded = Boolean(d?.setup_needed);
    instance.publicUrl = Boolean(d?.public_url);
    instance.https = Boolean(d?.https);
  } catch {
    instance.signupOpen = false; // an older server, or no answer: do not offer anything
  } finally {
    instance.ready = true;
  }
}
