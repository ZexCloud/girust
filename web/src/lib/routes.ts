// Matching an address to a page. Pure, so it is tested without a browser.

export interface Route {
  name: string;
  params: Record<string, string>;
}

const TABLE: { name: string; pattern: RegExp; keys: string[] }[] = [
  { name: 'home', pattern: /^\/$/, keys: [] },
  { name: 'settings', pattern: /^\/settings\/?$/, keys: [] },
  { name: 'login', pattern: /^\/login\/?$/, keys: [] },
];

export function matchRoute(path: string): Route {
  for (const r of TABLE) {
    const m = r.pattern.exec(path);
    if (m) {
      const params: Record<string, string> = {};
      r.keys.forEach((k, i) => (params[k] = decodeURIComponent(m[i + 1] ?? '')));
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
