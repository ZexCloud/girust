// A small router on the History API. The server answers every unknown address with the app
// (`index.html`), so deep links and reloads work.

export const router = $state({ path: location.pathname, search: location.search });

function sync() {
  router.path = location.pathname;
  router.search = location.search;
}

window.addEventListener('popstate', sync);

export function navigate(to: string, replace = false) {
  if (to === location.pathname + location.search) return;
  if (replace) history.replaceState(null, '', to);
  else history.pushState(null, '', to);
  sync();
  window.scrollTo(0, 0);
}

/** Svelte action for links inside the app: ordinary clicks navigate without a page load. */
export function link(node: HTMLAnchorElement) {
  const onClick = (e: MouseEvent) => {
    const url = new URL(node.href, location.href);
    const plain = e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey;
    if (!plain || url.origin !== location.origin || node.target || node.hasAttribute('download')) return;
    e.preventDefault();
    navigate(url.pathname + url.search);
  };
  node.addEventListener('click', onClick);
  return { destroy: () => node.removeEventListener('click', onClick) };
}
