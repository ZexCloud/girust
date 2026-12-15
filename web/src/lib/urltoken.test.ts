import { describe, expect, it } from 'vitest';
import { takeToken } from './urltoken';

describe('takeToken', () => {
  it('returns the token and rewrites the address without it', () => {
    let seen = '';
    expect(takeToken('?token=abc_DEF-123', (u) => (seen = u), '/verify-email')).toBe('abc_DEF-123');
    expect(seen).toBe('/verify-email');
  });
  it('keeps other parameters', () => {
    let seen = '';
    expect(takeToken('?a=1&token=x&b=2', (u) => (seen = u), '/reset-password')).toBe('x');
    expect(seen).toBe('/reset-password?a=1&b=2');
  });
  it('does nothing when there is no token', () => {
    let called = false;
    expect(takeToken('?a=1', () => (called = true), '/x')).toBe('');
    expect(takeToken('', () => (called = true), '/x')).toBe('');
    expect(called).toBe(false);
  });
});
