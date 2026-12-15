/**
 * Takes a one-time token out of the address bar: returns it and removes it from the URL (and so
 * from the browser history and anything that later reads the address), keeping the rest.
 */
export function takeToken(search: string, replace: (url: string) => void, path: string): string {
  const params = new URLSearchParams(search);
  const token = params.get('token')?.trim() ?? '';
  if (params.has('token')) {
    params.delete('token');
    const rest = params.toString();
    replace(rest ? `${path}?${rest}` : path);
  }
  return token;
}
