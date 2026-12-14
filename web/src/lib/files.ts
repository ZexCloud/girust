// What kind of file is this, for the viewer.
const IMAGES = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'bmp', 'ico']);

const ext = (name: string) => {
  const base = name.split('/').pop() ?? '';
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(dot + 1).toLowerCase() : '';
};

/** A picture the browser can show as an image (SVG is handled separately: it is also text). */
export const isImage = (name: string) => IMAGES.has(ext(name));
export const isSvg = (name: string) => ext(name) === 'svg';
