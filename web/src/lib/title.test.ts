import { describe, expect, it } from 'vitest';
import { setTitle } from './title';

describe('setTitle', () => {
  it('joins the parts and adds the site name, skipping empty ones', () => {
    // vitest runs in node here: give it a document to write to
    const doc = { title: '' };
    (globalThis as { document?: unknown }).document = doc;
    setTitle('alice/demo', undefined, 'Commits');
    expect(doc.title).toBe('alice/demo · Commits · girust');
    setTitle();
    expect(doc.title).toBe('girust');
    setTitle(false, '');
    expect(doc.title).toBe('girust');
  });
});
