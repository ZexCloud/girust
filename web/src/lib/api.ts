// The API client. Requests go to the same origin with the session cookie (which script cannot
// read); a request that changes something also carries the CSRF token from its readable cookie.

import type { Page } from './types';

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    /** A stable reason for the few errors the app acts on, e.g. `two_factor_required`. */
    public code?: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

/** The CSRF token in a `Cookie` header string, if there is one (either cookie name). */
export function csrfFromCookie(cookies: string): string | null {
  for (const part of cookies.split(';')) {
    const [name, ...rest] = part.trim().split('=');
    if (name === 'girust_csrf' || name === '__Host-girust_csrf') {
      const value = rest.join('=');
      return value || null;
    }
  }
  return null;
}

type Fetch = typeof fetch;

export interface Client {
  request<T>(method: string, path: string, body?: unknown): Promise<T>;
  page<T>(path: string): Promise<Page<T>>;
}

/** `cookies` and `fetchImpl` are injected so the client can be tested without a browser. */
export function createClient(
  cookies: () => string = () => document.cookie,
  fetchImpl: Fetch = (...a) => fetch(...a),
): Client {
  async function raw(method: string, path: string, body: unknown, csrf: string | null) {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (!SAFE.has(method) && csrf) headers['X-CSRF-Token'] = csrf;
    return fetchImpl(`/api/v1${path}`, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }

  async function parse(res: Response): Promise<any> {
    const text = await res.text();
    let json: any = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      /* not JSON */
    }
    if (!res.ok) {
      throw new ApiError(res.status, json?.error ?? res.statusText ?? 'Request failed', json?.code);
    }
    return json;
  }

  async function send(method: string, path: string, body?: unknown): Promise<any> {
    let res = await raw(method, path, body, csrfFromCookie(cookies()));
    // a lost CSRF cookie while the session lives: ask for a new one once and try again
    if (res.status === 403 && !SAFE.has(method)) {
      const peek = await res.clone().json().catch(() => null);
      if (peek?.code === 'csrf_failed') {
        const fresh = await raw('GET', '/web/csrf', undefined, null);
        if (fresh.ok) res = await raw(method, path, body, csrfFromCookie(cookies()));
      }
    }
    return parse(res);
  }

  return {
    async request<T>(method: string, path: string, body?: unknown): Promise<T> {
      const json = await send(method, path, body);
      return (json?.data ?? null) as T;
    },
    async page<T>(path: string): Promise<Page<T>> {
      const json = await send('GET', path);
      return {
        items: (json?.data ?? []) as T[],
        nextCursor: json?.next_cursor,
        hasMore: Boolean(json?.has_more),
      };
    },
  };
}

export const api = createClient();
