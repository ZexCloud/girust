import { describe, expect, it } from 'vitest';
import { matchRoute, safeNext } from './routes';

describe('matchRoute', () => {
  it('knows the pages and falls back to not-found', () => {
    expect(matchRoute('/').name).toBe('home');
    expect(matchRoute('/login').name).toBe('login');
    expect(matchRoute('/admin').name).toBe('admin');
    expect(matchRoute('/login/').name).toBe('login');
    expect(matchRoute('/nowhere').name).toBe('not-found');
    expect(matchRoute('/alice/r/tree/main').name).toBe('not-found');
    expect(matchRoute('/alice/r').params).toEqual({ owner: 'alice', repo: 'r' });
    expect(matchRoute('/alice/r/commits').name).toBe('commits');
    expect(matchRoute('/alice/r/commit/ABCDEF1').params.sha).toBe('ABCDEF1');
    expect(matchRoute('/alice/r/commit/not-a-sha').name).toBe('not-found');
    expect(matchRoute('/alice/r%2Fx').params.repo).toBe('r/x');
    expect(matchRoute('').name).toBe('not-found');
  });
});

describe('safeNext (where to go after signing in)', () => {
  it('keeps paths inside the app', () => {
    expect(safeNext('/alice/r')).toBe('/alice/r');
    expect(safeNext('/settings?tab=security')).toBe('/settings?tab=security');
  });
  it('never leaves the site or loops back to the sign-in page', () => {
    for (const bad of [
      null,
      undefined,
      '',
      'https://evil.example',
      '//evil.example',
      '/\\evil.example',
      'javascript:alert(1)',
      'evil',
      '/login',
      '/login?next=/x',
    ]) {
      expect(safeNext(bad as string | null | undefined), String(bad)).toBe('/');
    }
  });
});
