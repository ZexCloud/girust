// The unread count shown on the bell: asked for when the page changes and now and then while visible.
import { api } from './api';
import { session } from './session.svelte';

export const unread = $state({ count: 0 });

let timer: ReturnType<typeof setInterval> | undefined;

export async function refreshUnread(): Promise<void> {
  if (!session.user) {
    unread.count = 0;
    return;
  }
  try {
    const r = await api.request<{ unread: number }>('GET', '/notifications/count');
    unread.count = r?.unread ?? 0;
  } catch {
    // keep what is shown; the next tick tries again
  }
}

/** Starts the slow poll (once a minute, only while the tab is visible). Returns a stop function. */
export function watchUnread(): () => void {
  void refreshUnread();
  timer = setInterval(() => {
    if (document.visibilityState === 'visible') void refreshUnread();
  }, 60_000);
  return () => {
    clearInterval(timer);
    timer = undefined;
  };
}
