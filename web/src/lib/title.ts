// The browser tab's title: "page · girust".
export const SITE = 'girust';

export function setTitle(...parts: (string | undefined | null | false)[]): void {
  const t = parts.filter(Boolean).join(' · ');
  document.title = t ? `${t} · ${SITE}` : SITE;
}
