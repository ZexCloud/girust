// Finding a repository from the address (`/owner/name`). The API addresses repositories by id,
// so the list the user may see is searched (bounded, so a huge list cannot loop forever).

import { api } from './api';
import type { Namespace, Repo } from './types';

export interface Found {
  repo: Repo;
  owner: string;
}

export async function findRepo(owner: string, name: string): Promise<Found | null> {
  const namespaces = await api.page<Namespace>('/namespaces');
  const ns = namespaces.items.find((n) => n.name === owner);
  if (!ns) return null;
  let path = '/repos';
  for (let i = 0; i < 20; i++) {
    const page = await api.page<Repo>(path);
    const repo = page.items.find((r) => r.namespace_id === ns.id && r.name === name);
    if (repo) return { repo, owner };
    if (!page.hasMore || !page.nextCursor) return null;
    path = `/repos?cursor=${encodeURIComponent(page.nextCursor)}`;
  }
  return null;
}

/** `/api/v1/repos/ID/blob/REF/PATH?raw=true` with every segment escaped. */
export function rawUrl(id: string, ref: string, path: string): string {
  const enc = path.split('/').map(encodeURIComponent).join('/');
  return `/api/v1/repos/${encodeURIComponent(id)}/blob/${encodeURIComponent(ref)}/${enc}?raw=true`;
}

export function treeApi(id: string, ref: string, path: string): string {
  const enc = path ? '/' + path.split('/').map(encodeURIComponent).join('/') : '';
  return `/repos/${encodeURIComponent(id)}/tree/${encodeURIComponent(ref)}${enc}`;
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
