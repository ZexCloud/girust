import { describe, expect, it } from 'vitest';
import { ApiError, createClient, csrfFromCookie } from './api';

describe('csrfFromCookie', () => {
  it('finds the token under either cookie name', () => {
    expect(csrfFromCookie('a=1; girust_csrf=tok123; b=2')).toBe('tok123');
    expect(csrfFromCookie('__Host-girust_csrf=secure-tok')).toBe('secure-tok');
  });
  it('keeps a value that contains "="', () => {
    expect(csrfFromCookie('girust_csrf=abc==')).toBe('abc==');
  });
  it('is null when there is none, and never mistakes a look-alike', () => {
    expect(csrfFromCookie('')).toBeNull();
    expect(csrfFromCookie('a=1')).toBeNull();
    expect(csrfFromCookie('xgirust_csrf=no; girust_csrf2=no')).toBeNull();
    expect(csrfFromCookie('girust_csrf=')).toBeNull();
  });
});

type Call = { url: string; init: RequestInit };

function fakeFetch(responses: Array<{ status: number; body?: unknown }>) {
  const calls: Call[] = [];
  const impl = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const r = responses.shift() ?? { status: 500 };
    return new Response(r.body === undefined ? '' : JSON.stringify(r.body), {
      status: r.status,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as unknown as typeof fetch;
  return { impl, calls };
}

const header = (c: Call, name: string) => (c.init.headers as Record<string, string>)[name];

describe('the API client', () => {
  it('sends the session cookie and the CSRF header only on changes', async () => {
    const f = fakeFetch([{ status: 200, body: { data: 1 } }, { status: 200, body: { data: 2 } }]);
    const api = createClient(() => 'girust_csrf=TOKEN', f.impl);
    await api.request('GET', '/user');
    await api.request('POST', '/repos', { name: 'x' });
    const [get, post] = f.calls as [Call, Call];
    expect(get.url).toBe('/api/v1/user');
    expect(get.init.credentials).toBe('same-origin');
    expect(header(get, 'X-CSRF-Token')).toBeUndefined();
    expect(header(post, 'X-CSRF-Token')).toBe('TOKEN');
    expect(header(post, 'Content-Type')).toBe('application/json');
    expect(post.init.body).toBe('{"name":"x"}');
  });

  it('returns the data, and the paging fields for lists', async () => {
    const f = fakeFetch([
      { status: 200, body: { data: { id: 'a' } } },
      { status: 200, body: { data: [1, 2], next_cursor: 'c', has_more: true } },
    ]);
    const api = createClient(() => '', f.impl);
    expect(await api.request('GET', '/x')).toEqual({ id: 'a' });
    expect(await api.page('/y')).toEqual({ items: [1, 2], nextCursor: 'c', hasMore: true });
  });

  it('turns an error response into an ApiError with the status, message and code', async () => {
    const f = fakeFetch([{ status: 401, body: { data: null, error: 'Two-factor code required', code: 'two_factor_required' } }]);
    const api = createClient(() => '', f.impl);
    const err = await api.request('POST', '/web/login', {}).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 401, message: 'Two-factor code required', code: 'two_factor_required' });
  });

  it('survives an error response that is not JSON', async () => {
    const impl = (async () => new Response('<html>bad gateway</html>', { status: 502, statusText: 'Bad Gateway' })) as unknown as typeof fetch;
    const err = await createClient(() => '', impl).request('GET', '/x').catch((e) => e);
    expect(err).toMatchObject({ status: 502, message: 'Bad Gateway' });
  });

  it('asks for a new CSRF token once when the cookie was lost, then retries the change once', async () => {
    let cookie = '';
    const f = fakeFetch([
      { status: 403, body: { error: 'CSRF', code: 'csrf_failed' } }, // the change, refused
      { status: 200, body: { data: { csrf_token: 'new' } } }, // GET /web/csrf
      { status: 200, body: { data: 'done' } }, // the change again
    ]);
    const impl = (async (url: string, init: RequestInit) => {
      if (url === '/api/v1/web/csrf') cookie = 'girust_csrf=NEWTOKEN'; // the response sets the cookie
      return f.impl(url, init);
    }) as unknown as typeof fetch;
    const api = createClient(() => cookie, impl);
    expect(await api.request('PATCH', '/user', { display_name: 'A' })).toBe('done');
    expect(f.calls.map((c) => c.url)).toEqual(['/api/v1/user', '/api/v1/web/csrf', '/api/v1/user']);
    expect(header(f.calls[2]!, 'X-CSRF-Token')).toBe('NEWTOKEN');
  });

  it('does not loop: a second refusal is an error, and other 403s are not retried', async () => {
    const f = fakeFetch([
      { status: 403, body: { error: 'CSRF', code: 'csrf_failed' } },
      { status: 200, body: { data: {} } },
      { status: 403, body: { error: 'CSRF', code: 'csrf_failed' } },
    ]);
    const api = createClient(() => 'girust_csrf=T', f.impl);
    await expect(api.request('POST', '/x', {})).rejects.toMatchObject({ status: 403, code: 'csrf_failed' });
    expect(f.calls).toHaveLength(3);

    const g = fakeFetch([{ status: 403, body: { error: 'Permission denied' } }]);
    await expect(createClient(() => 'girust_csrf=T', g.impl).request('POST', '/x', {})).rejects.toMatchObject({ status: 403 });
    expect(g.calls).toHaveLength(1);

    // a refused read is never retried through the CSRF path
    const h = fakeFetch([{ status: 403, body: { error: 'x', code: 'csrf_failed' } }]);
    await expect(createClient(() => '', h.impl).request('GET', '/x')).rejects.toBeInstanceOf(ApiError);
    expect(h.calls).toHaveLength(1);
  });
});
