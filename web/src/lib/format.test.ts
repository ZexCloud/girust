import { describe, expect, it } from 'vitest';
import { bytes, colourFor, dayKey, firstLine, plural, shortSha, timeAgo } from './format';

const NOW = Date.parse('2026-12-14T12:00:00Z');
const ago = (s: number) => new Date(NOW - s * 1000).toISOString();

describe('timeAgo', () => {
  it('speaks in the largest sensible unit', () => {
    expect(timeAgo(ago(3), NOW)).toBe('just now');
    expect(timeAgo(ago(130), NOW)).toBe('2 minutes ago');
    expect(timeAgo(ago(3 * 3600), NOW)).toBe('3 hours ago');
    expect(timeAgo(ago(86400), NOW)).toBe('yesterday');
    expect(timeAgo(ago(5 * 86400), NOW)).toBe('5 days ago');
    expect(timeAgo(ago(40 * 86400), NOW)).toBe('last month');
    expect(timeAgo(ago(800 * 86400), NOW)).toBe('2 years ago');
  });
  it('copes with a missing or broken date', () => {
    expect(timeAgo(undefined, NOW)).toBe('never');
    expect(timeAgo('nonsense', NOW)).toBe('');
  });
});

describe('small helpers', () => {
  it('formats sizes', () => {
    expect(bytes(0)).toBe('0 B');
    expect(bytes(1023)).toBe('1023 B');
    expect(bytes(1536)).toBe('1.5 KiB');
    expect(bytes(5 * 1024 * 1024)).toBe('5.0 MiB');
    expect(bytes(undefined)).toBe('');
  });
  it('shortens and splits', () => {
    expect(shortSha('0123456789abcdef')).toBe('0123456');
    expect(firstLine('subject\n\nbody')).toBe('subject');
    expect(plural(1, 'branch', 'branches')).toBe('1 branch');
    expect(plural(2, 'commit')).toBe('2 commits');
  });
  it('gives a person one colour everywhere, and groups by calendar day', () => {
    expect(colourFor('alice')).toBe(colourFor('alice'));
    expect(colourFor('alice')).toMatch(/^#[0-9a-f]{6}$/);
    expect(dayKey('2026-03-05T10:00:00')).toBe('2026-03-05');
  });
});
