// Matching an address to a page. Pure, so it is tested without a browser.

export interface Route {
  name: string;
  params: Record<string, string>;
}

// Order matters: fixed names first. They are reserved account names, so `/:owner` cannot clash.
const TABLE: { name: string; pattern: RegExp; keys: string[] }[] = [
  { name: 'home', pattern: /^\/$/, keys: [] },
  { name: 'login', pattern: /^\/login\/?$/, keys: [] },
  { name: 'setup', pattern: /^\/setup\/?$/, keys: [] },
  { name: 'signup', pattern: /^\/signup\/?$/, keys: [] },
  { name: 'verify-email', pattern: /^\/verify-email\/?$/, keys: [] },
  { name: 'forgot-password', pattern: /^\/forgot-password\/?$/, keys: [] },
  { name: 'reset-password', pattern: /^\/reset-password\/?$/, keys: [] },
  { name: 'explore', pattern: /^\/explore\/?$/, keys: [] },
  { name: 'new', pattern: /^\/new\/?$/, keys: [] },
  { name: 'admin', pattern: /^\/admin\/?$/, keys: [] },
  { name: 'notifications', pattern: /^\/notifications\/?$/, keys: [] },
  { name: 'settings', pattern: /^\/settings(?:\/(profile|security|keys|tokens|sessions|notifications))?\/?$/, keys: ['tab'] },
  // reserved account names can never be owners: anything else under them is simply not a page
  { name: 'not-found', pattern: /^\/(?:settings|setup|admin|login|signup|verify-email|forgot-password|reset-password|new|explore)\/.*$/, keys: [] },
  { name: 'commit', pattern: /^\/([^/]+)\/([^/]+)\/commit\/([0-9a-fA-F]{4,64})\/?$/, keys: ['owner', 'repo', 'sha'] },
  { name: 'commits', pattern: /^\/([^/]+)\/([^/]+)\/commits\/?$/, keys: ['owner', 'repo'] },
  { name: 'branches', pattern: /^\/([^/]+)\/([^/]+)\/branches\/?$/, keys: ['owner', 'repo'] },
  { name: 'issue-new', pattern: /^\/([^/]+)\/([^/]+)\/issues\/new\/?$/, keys: ['owner', 'repo'] },
  { name: 'issue', pattern: /^\/([^/]+)\/([^/]+)\/issues\/(\d+)\/?$/, keys: ['owner', 'repo', 'number'] },
  { name: 'issues', pattern: /^\/([^/]+)\/([^/]+)\/issues\/?$/, keys: ['owner', 'repo'] },
  { name: 'pull-new', pattern: /^\/([^/]+)\/([^/]+)\/pulls\/new\/?$/, keys: ['owner', 'repo'] },
  { name: 'pull', pattern: /^\/([^/]+)\/([^/]+)\/pulls\/(\d+)(?:\/(commits|files))?\/?$/, keys: ['owner', 'repo', 'number', 'tab'] },
  { name: 'pulls', pattern: /^\/([^/]+)\/([^/]+)\/pulls\/?$/, keys: ['owner', 'repo'] },
  { name: 'fork', pattern: /^\/([^/]+)\/([^/]+)\/fork\/?$/, keys: ['owner', 'repo'] },
  { name: 'forks', pattern: /^\/([^/]+)\/([^/]+)\/forks\/?$/, keys: ['owner', 'repo'] },
  { name: 'labels', pattern: /^\/([^/]+)\/([^/]+)\/labels\/?$/, keys: ['owner', 'repo'] },
  { name: 'repo-settings', pattern: /^\/([^/]+)\/([^/]+)\/settings\/?$/, keys: ['owner', 'repo'] },
  { name: 'repo', pattern: /^\/([^/]+)\/([^/]+)\/?$/, keys: ['owner', 'repo'] },
  { name: 'profile', pattern: /^\/([^/]+)\/?$/, keys: ['owner'] },
];

/** Pages that need a signed-in user; everything else can be seen without one. */
export const NEEDS_LOGIN = new Set(['new', 'admin', 'settings', 'issue-new', 'pull-new', 'fork', 'notifications']);

export function matchRoute(path: string): Route {
  for (const r of TABLE) {
    const m = r.pattern.exec(path);
    if (m) {
      const params: Record<string, string> = {};
      r.keys.forEach((k, i) => {
        if (m[i + 1] !== undefined) params[k] = decodeURIComponent(m[i + 1]!);
      });
      return { name: r.name, params };
    }
  }
  return { name: 'not-found', params: {} };
}

/** Where to go after signing in: only a path inside the app, never another site. */
export function safeNext(next: string | null | undefined): string {
  if (!next || !next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\')) return '/';
  if (/^\/login\/?(\?|$)/.test(next)) return '/';
  return next;
}
