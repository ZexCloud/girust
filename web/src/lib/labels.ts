// Label colours: text that stays readable on any background colour.

/** `#ffffff` (white) or `#1f2328` (near black), whichever contrasts better with `hex`. */
export function labelText(hex: string): string {
  const m = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!m) return '#1f2328';
  const n = parseInt(m[1]!, 16);
  const lin = (c: number) => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  const lum = 0.2126 * lin((n >> 16) & 255) + 0.7152 * lin((n >> 8) & 255) + 0.0722 * lin(n & 255);
  // contrast against white is (1.05)/(lum+0.05); against near black about (lum+0.05)/0.05
  return 1.05 / (lum + 0.05) > (lum + 0.05) / 0.0675 ? '#ffffff' : '#1f2328';
}
