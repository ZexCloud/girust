import { describe, expect, it } from 'vitest';
import { nextTheme } from './theme';

describe('nextTheme', () => {
  it('switches away from what is showing', () => {
    expect(nextTheme('light', true)).toBe('dark');
    expect(nextTheme('dark', false)).toBe('light');
  });
  it('treats "system" as whatever the system currently shows', () => {
    expect(nextTheme('system', true)).toBe('light');
    expect(nextTheme('system', false)).toBe('dark');
  });
});
