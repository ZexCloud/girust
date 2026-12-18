import { describe, expect, it } from 'vitest';
import { matchRoute } from './routes';
import { newThreadUrl, stateLook, threadUrl } from './tracker';
import { labelText } from './labels';

describe('tracker addresses', () => {
  it('builds and matches the pages', () => {
    expect(threadUrl('al', 'proj', 'issue')).toBe('/al/proj/issues');
    expect(threadUrl('al', 'proj', 'pull', 7, 'files')).toBe('/al/proj/pulls/7/files');
    expect(newThreadUrl('a b', 'p', 'issue')).toBe('/a%20b/p/issues/new');
    expect(matchRoute('/al/proj/issues')).toEqual({ name: 'issues', params: { owner: 'al', repo: 'proj' } });
    expect(matchRoute('/al/proj/issues/new').name).toBe('issue-new');
    expect(matchRoute('/al/proj/issues/12').params).toEqual({ owner: 'al', repo: 'proj', number: '12' });
    expect(matchRoute('/al/proj/pulls/3/commits').params.tab).toBe('commits');
    expect(matchRoute('/al/proj/pulls/3/files').name).toBe('pull');
    expect(matchRoute('/al/proj/pulls/new').name).toBe('pull-new');
    // not numbers, not pages
    expect(matchRoute('/al/proj/issues/abc').name).toBe('not-found');
    expect(matchRoute('/al/proj/pulls/3/nonsense').name).toBe('not-found');
  });

  it('colours states', () => {
    expect(stateLook('issue', 'open').cls).toBe('st-open');
    expect(stateLook('pull', 'merged')).toEqual({ icon: 'merge', cls: 'st-merged' });
    expect(stateLook('pull', 'closed').cls).toBe('st-closed');
  });

  it('picks a readable text colour for a label', () => {
    expect(labelText('#ffffff')).toBe('#1f2328');
    expect(labelText('#000000')).toBe('#ffffff');
    expect(labelText('#d73a4a')).toBe('#ffffff');
    expect(labelText('#a2eeef')).toBe('#1f2328');
    expect(labelText('not a colour')).toBe('#1f2328');
  });
  it('knows the labels page', () => {
    expect(matchRoute('/al/proj/labels').name).toBe('labels');
  });
});
