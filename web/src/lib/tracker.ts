// Addresses and wording for issues and pull requests.

import type { ThreadState } from './types';

export type Kind = 'issue' | 'pull';

/** `/owner/repo/issues` or `/owner/repo/pulls`, optionally one number and a tab. */
export function threadUrl(owner: string, repo: string, kind: Kind, number?: number, tab?: 'commits' | 'files'): string {
  const base = `/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${kind === 'issue' ? 'issues' : 'pulls'}`;
  if (number === undefined) return base;
  return `${base}/${number}${tab ? `/${tab}` : ''}`;
}

export function newThreadUrl(owner: string, repo: string, kind: Kind): string {
  return `${threadUrl(owner, repo, kind)}/new`;
}

export function stateLabel(s: ThreadState): string {
  return s === 'open' ? 'Open' : s === 'merged' ? 'Merged' : 'Closed';
}

/** The icon and colour class of a state: open is green, merged purple, closed red. */
export function stateLook(kind: Kind, s: ThreadState): { icon: 'issue' | 'pull' | 'merge' | 'x'; cls: string } {
  if (s === 'merged') return { icon: 'merge', cls: 'st-merged' };
  if (s === 'closed') return { icon: kind === 'pull' ? 'pull' : 'x', cls: 'st-closed' };
  return { icon: kind === 'pull' ? 'pull' : 'issue', cls: 'st-open' };
}
