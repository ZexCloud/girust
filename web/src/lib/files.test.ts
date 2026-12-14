import { describe, expect, it } from 'vitest';
import { isImage, isSvg } from './files';

describe('file kinds', () => {
  it('knows pictures by extension, case-insensitively, and SVG apart', () => {
    expect(isImage('a/b/Logo.PNG')).toBe(true);
    expect(isImage('photo.jpeg')).toBe(true);
    expect(isImage('notes.txt')).toBe(false);
    expect(isImage('png')).toBe(false);
    expect(isImage('.png')).toBe(false);
    expect(isSvg('x/logo.svg')).toBe(true);
    expect(isImage('logo.svg')).toBe(false);
  });
});
