// Light or dark: follows the system until the user picks one, then remembers the choice.

export type Theme = 'system' | 'light' | 'dark';
const KEY = 'girust-theme';

export function storedTheme(): Theme {
  try {
    const v = localStorage.getItem(KEY);
    return v === 'light' || v === 'dark' ? v : 'system';
  } catch {
    return 'system'; // storage can be blocked; the app still works
  }
}

export function applyTheme(theme: Theme): void {
  const root = document.documentElement;
  if (theme === 'system') root.removeAttribute('data-theme');
  else root.setAttribute('data-theme', theme);
}

export function setTheme(theme: Theme): void {
  try {
    if (theme === 'system') localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, theme);
  } catch {
    /* not remembered, still applied */
  }
  applyTheme(theme);
}

/** What the toggle should switch to from the current state. */
export function nextTheme(current: Theme, systemDark: boolean): Theme {
  const effective = current === 'system' ? (systemDark ? 'dark' : 'light') : current;
  return effective === 'dark' ? 'light' : 'dark';
}
