// Small display helpers. Pure, so they are unit tested.

const UNITS: [number, Intl.RelativeTimeFormatUnit][] = [
  [60, 'second'],
  [60, 'minute'],
  [24, 'hour'],
  [7, 'day'],
  [4.345, 'week'],
  [12, 'month'],
  [Number.POSITIVE_INFINITY, 'year'],
];

/** "3 hours ago", "in 2 days", "just now". `now` is injectable for tests. */
export function timeAgo(iso: string | undefined | null, now: number = Date.now()): string {
  if (!iso) return 'never';
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return '';
  let diff = (then - now) / 1000;
  if (Math.abs(diff) < 10) return 'just now';
  const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
  for (const [step, unit] of UNITS) {
    if (Math.abs(diff) < step) return rtf.format(Math.round(diff), unit);
    diff /= step;
  }
  return '';
}

/** `12 Mar 2026` in the viewer's locale. */
export function dateOnly(iso: string | undefined | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function dateTime(iso: string | undefined | null): string {
  if (!iso) return '';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleString();
}

export function bytes(n: number | undefined | null): string {
  if (n === undefined || n === null) return '';
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

export const shortSha = (sha: string) => sha.slice(0, 7);
export const firstLine = (s: string) => s.split('\n')[0] ?? '';

/** Day heading used to group commits: the local calendar date. */
export function dayKey(iso: string): string {
  const d = new Date(iso);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

const PALETTE = ['#6f42c1', '#0969da', '#1a7f37', '#bf3989', '#9a6700', '#cf222e', '#0a7c8c', '#8250df', '#bc4c00', '#4d6b3d'];
/** A steady colour for a name, so a person looks the same everywhere. */
export function colourFor(name: string): string {
  let h = 0;
  for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return PALETTE[h % PALETTE.length]!;
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}
