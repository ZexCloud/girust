<script lang="ts">
  import type { Snippet } from 'svelte';
  import { link, navigate, router } from '../lib/router.svelte';
  import { session, signOut } from '../lib/session.svelte';
  import { applyTheme, nextTheme, setTheme, storedTheme } from '../lib/theme';

  let { children }: { children: Snippet } = $props();

  let theme = $state(storedTheme());
  const systemDark = () => window.matchMedia('(prefers-color-scheme: dark)').matches;

  function toggleTheme() {
    theme = nextTheme(theme, systemDark());
    setTheme(theme);
    applyTheme(theme);
  }

  async function logout() {
    await signOut();
    navigate('/login', true);
  }
</script>

<a class="skip-link" href="#content">Skip to content</a>
<header class="bar">
  <div class="container">
    <a class="brand" href="/" use:link><img src="/favicon.svg" alt="" />girust</a>
    <nav class="main" aria-label="Main">
      <a href="/" use:link aria-current={router.path === '/' ? 'page' : undefined}>Repositories</a>
      {#if session.user?.is_admin}
        <a href="/admin" use:link aria-current={router.path === '/admin' ? 'page' : undefined}>Admin</a>
      {/if}
    </nav>
    <div class="row">
      <button class="link" type="button" onclick={toggleTheme} aria-label="Switch between light and dark theme">
        Theme
      </button>
      {#if session.user}
        <a href="/settings" use:link data-testid="whoami">{session.user.username}</a>
        <button type="button" onclick={logout}>Sign out</button>
      {/if}
    </div>
  </div>
</header>
<main id="content">
  <div class="container">{@render children()}</div>
</main>
