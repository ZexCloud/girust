import { describe, expect, it } from 'vitest';
import { blobApi, crumbs, rawUrl, repoUrl, treeApi } from './repo';

describe('repository addresses', () => {
  it('escapes every segment', () => {
    expect(rawUrl('i d', 'feature/x', 'a b/c?.md')).toBe('/api/v1/repos/i%20d/blob/feature%2Fx/a%20b/c%3F.md?raw=true');
    expect(treeApi('1', 'main', '')).toBe('/repos/1/tree/main?last_commit=true');
    expect(treeApi('1', 'main', 'src/lib')).toBe('/repos/1/tree/main/src/lib?last_commit=true');
    expect(blobApi('1', 'v1', 'a#b')).toBe('/repos/1/blob/v1/a%23b?render=html');
  });
  it('keeps the ref and path in the query', () => {
    expect(repoUrl('al', 'demo')).toBe('/al/demo');
    expect(repoUrl('al', 'demo', 'feature/x', 'src/a b')).toBe('/al/demo?ref=feature%2Fx&path=src%2Fa+b');
  });
  it('builds breadcrumbs', () => {
    expect(crumbs('a/b/c')).toEqual([
      { name: 'a', path: 'a' },
      { name: 'b', path: 'a/b' },
      { name: 'c', path: 'a/b/c' },
    ]);
    expect(crumbs('')).toEqual([]);
  });
});
