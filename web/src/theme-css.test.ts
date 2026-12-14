import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const css = readFileSync(new URL('./app.css', import.meta.url), 'utf8');

// The dark palette is written twice in app.css: once for "the system is dark" (a media query) and
// once for "the user chose dark" (data-theme). They must stay identical, and every colour the light
// theme defines must have a dark counterpart.

function vars(block: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of block.matchAll(/(--[a-z0-9-]+):\s*([^;]+);/g)) out[m[1]!] = m[2]!.trim();
  return out;
}

/** The text between the braces that open at `start` (nested braces counted). */
function braces(from: number): string {
  const open = css.indexOf('{', from);
  let depth = 0;
  for (let i = open; i < css.length; i++) {
    if (css[i] === '{') depth++;
    else if (css[i] === '}' && --depth === 0) return css.slice(open + 1, i);
  }
  throw new Error('unbalanced braces');
}

const light = vars(braces(css.indexOf(':root {')));
const media = vars(braces(css.indexOf(":root:not([data-theme='light'])")));
const explicit = vars(braces(css.indexOf(":root[data-theme='dark']")));

describe('themes', () => {
  it('the two dark palettes are identical', () => {
    expect(Object.keys(media).length).toBeGreaterThan(20);
    expect(media).toEqual(explicit);
  });
  it('every dark colour exists in the light theme and vice versa (apart from layout-only tokens)', () => {
    const layoutOnly = new Set(['--radius', '--font', '--mono']);
    const lightColours = Object.keys(light).filter((k) => !layoutOnly.has(k)).sort();
    expect(Object.keys(explicit).sort()).toEqual(lightColours);
  });
});
