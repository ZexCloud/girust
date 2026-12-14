// Addresses of the repository pages, and finding a repository from `owner/name`.

import { ApiError, api } from './api';
import type { Lookup } from './types';

/** The repository the viewer may see at `owner/name`, or null (missing and private look the same). */
export async function lookupRepo(owner: string, name: string): Promise<Lookup | null> {
  try {
    return await api.request<Lookup>('GET', `/lookup/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return null;
    throw e;
  }
}

/** `/api/v1/repos/ID/blob/REF/PATH?raw=true` with every segment escaped. */
export function rawUrl(id: string, ref: string, path: string): string {
  const enc = path.split('/').map(encodeURIComponent).join('/');
  return `/api/v1/repos/${encodeURIComponent(id)}/blob/${encodeURIComponent(ref)}/${enc}?raw=true`;
}

export function treeApi(id: string, ref: string, path: string, lastCommit = true): string {
  const enc = path ? '/' + path.split('/').map(encodeURIComponent).join('/') : '';
  return `/repos/${encodeURIComponent(id)}/tree/${encodeURIComponent(ref)}${enc}${lastCommit ? '?last_commit=true' : ''}`;
}

export function archiveUrl(id: string, ref: string, format: 'zip' | 'tar.gz'): string {
  return `/api/v1/repos/${encodeURIComponent(id)}/archive/${encodeURIComponent(ref)}?format=${format}`;
}

/** The address people clone from. */
export function cloneUrl(origin: string, owner: string, name: string): string {
  return `${origin}/git/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
}

export function blobApi(id: string, ref: string, path: string): string {
  const enc = path.split('/').map(encodeURIComponent).join('/');
  return `/repos/${encodeURIComponent(id)}/blob/${encodeURIComponent(ref)}/${enc}?render=html`;
}

/** Splits a path into clickable breadcrumb parts. */
export function crumbs(path: string): { name: string; path: string }[] {
  const parts = path.split('/').filter(Boolean);
  return parts.map((name, i) => ({ name, path: parts.slice(0, i + 1).join('/') }));
}

/** The address of a repository page; the ref and path ride in the query so refs may contain `/`. */
export function repoUrl(owner: string, repo: string, ref?: string, path?: string): string {
  const q = new URLSearchParams();
  if (ref) q.set('ref', ref);
  if (path) q.set('path', path);
  const qs = q.toString();
  return `/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}${qs ? '?' + qs : ''}`;
}
