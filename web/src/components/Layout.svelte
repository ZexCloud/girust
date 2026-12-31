<script lang="ts">
  import type { Snippet } from 'svelte';
  import Avatar from './Avatar.svelte';
  import Dropdown from './Dropdown.svelte';
  import Icon from './Icon.svelte';
  import { ApiError, api } from '../lib/api';
  import { link, navigate, router } from '../lib/router.svelte';
  import { instance } from '../lib/instance.svelte';
  import { session, signOut } from '../lib/session.svelte';
  import { refreshUnread, unread, watchUnread } from '../lib/notifications.svelte';
  import { applyTheme, nextTheme, setTheme, storedTheme } from '../lib/theme';

  let { children }: { children: Snippet } = $props();

  let theme = $state(storedTheme());
  const systemDark = () => window.matchMedia('(prefers-color-scheme: dark)').matches;
  const dark = $derived(theme === 'dark' || (theme === 'system' && systemDark()));

  function toggleTheme() {
    theme = nextTheme(theme, systemDark());
    setTheme(theme);
    applyTheme(theme);
  }

  let q = $state('');
  function search(e: SubmitEvent) {
    e.preventDefault();
    const t = q.trim();
    navigate(t ? `/explore?q=${encodeURIComponent(t)}` : '/explore');
  }

  async function logout() {
    await signOut();
    navigate('/', true);
  }

  const here = $derived(router.path);

  // "your email address is not confirmed" (only when this server asks for confirmation)
  const unconfirmed = $derived(!!session.user && !session.user.email_verified && instance.emailVerification !== 'off');
  let bannerMsg = $state('');
  async function sendConfirmation() {
    bannerMsg = '';
    try {
      await api.request('POST', '/auth/verify-email/request');
      bannerMsg = "We sent you a link. Check your inbox; if you don't see anything, check your spam folder.";
    } catch (err) {
      bannerMsg = err instanceof ApiError && err.status === 429 ? 'Too many mails for now. Try again later.' : err instanceof ApiError && err.status === 501 ? 'This server cannot send email.' : 'The link could not be sent.';
    }
  }

  // the bell: count now, after every page change, and once a minute
  $effect(() => {
    if (!session.user) return;
    return watchUnread();
  });
  $effect(() => {
    void router.path;
    void refreshUnread();
  });

  let searchInput: HTMLInputElement | undefined = $state();
  /** `/` jumps to the search box from anywhere that is not a text field. */
  function onKey(e: KeyboardEvent) {
    if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return;
    const el = e.target as HTMLElement | null;
    if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable)) return;
    e.preventDefault();
    searchInput?.focus();
  }
</script>

<svelte:window onkeydown={onKey} />
<a class="skip-link" href="#content">Skip to content</a>
<header class="bar">
  <div class="container">
    <a class="brand" href="/" use:link><img src="/favicon.svg" alt="" />girust</a>
    <form class="hdr-search" role="search" onsubmit={search}>
      <Icon name="search" size={14} />
      <input type="search" bind:this={searchInput} bind:value={q} placeholder="Search repositories" aria-label="Search repositories" />
      <kbd aria-hidden="true">/</kbd>
    </form>
    <nav class="main" aria-label="Main">
      <a href="/explore" use:link aria-current={here === '/explore' ? 'page' : undefined}>Explore</a>
      {#if session.user?.is_admin}
        <a href="/admin" use:link aria-current={here === '/admin' ? 'page' : undefined}>Admin</a>
      {/if}
    </nav>
    <div class="hdr-actions">
      {#if session.user}
        <a class="hdr-btn" href="/notifications" use:link aria-label={unread.count ? `Notifications, ${unread.count} unread` : 'Notifications'} data-testid="bell">
          <Icon name="bell" />{#if unread.count}<span class="bell-count" data-testid="bell-count">{unread.count > 99 ? '99+' : unread.count}</span>{/if}
        </a>
        <Dropdown align="right">
          {#snippet trigger(open, toggle)}
            <button class="hdr-btn" type="button" aria-haspopup="menu" aria-expanded={open} aria-label="Create new" onclick={toggle}>
              <Icon name="plus" /><Icon name="down" size={12} />
            </button>
          {/snippet}
          {#snippet children(close)}
            <a class="menu-item" href="/new" use:link onclick={close} role="menuitem"><Icon name="repo" /> New repository</a>
          {/snippet}
        </Dropdown>
        <Dropdown align="right">
          {#snippet trigger(open, toggle)}
            <button class="hdr-btn" type="button" aria-haspopup="menu" aria-expanded={open} aria-label="Your account" data-testid="user-menu" onclick={toggle}>
              <Avatar name={session.user!.username} size={24} /><Icon name="down" size={12} />
            </button>
          {/snippet}
          {#snippet children(close)}
            <div class="menu-head">Signed in as <strong data-testid="whoami">{session.user!.username}</strong></div>
            <a class="menu-item" href={`/${encodeURIComponent(session.user!.username)}`} use:link onclick={close} role="menuitem"><Icon name="user" /> Your profile</a>
            <a class="menu-item" href="/" use:link onclick={close} role="menuitem"><Icon name="repo" /> Your repositories</a>
            <div class="menu-sep"></div>
            <a class="menu-item" href="/settings" use:link onclick={close} role="menuitem"><Icon name="sliders" /> Settings</a>
            {#if session.user!.is_admin}
              <a class="menu-item" href="/admin" use:link onclick={close} role="menuitem"><Icon name="shield" /> Administration</a>
            {/if}
            <button class="menu-item" type="button" role="menuitem" onclick={() => { toggleTheme(); close(); }}>
              <Icon name={dark ? 'sun' : 'moon'} /> {dark ? 'Light theme' : 'Dark theme'}
            </button>
            <div class="menu-sep"></div>
            <button class="menu-item" type="button" role="menuitem" onclick={() => { close(); logout(); }}><Icon name="signout" /> Sign out</button>
          {/snippet}
        </Dropdown>
      {:else}
        <button class="hdr-btn" type="button" onclick={toggleTheme} aria-label="Switch between light and dark theme"><Icon name={dark ? 'sun' : 'moon'} /></button>
        <a class="hdr-btn" href="/login" use:link>Sign in</a>
        {#if instance.signupOpen}<a class="hdr-btn outline" href="/signup" use:link>Sign up</a>{/if}
      {/if}
    </div>
  </div>
</header>
{#if unconfirmed}
  <div class="banner" role="status" data-testid="unconfirmed-banner">
    <div class="container row">
      <Icon name="mail" />
      <span>Your email address <strong>{session.user?.email}</strong> is not confirmed.</span>
      <button class="btn small" type="button" onclick={sendConfirmation}>Send the confirmation link</button>
      {#if bannerMsg}<span>{bannerMsg}</span>{/if}
    </div>
  </div>
{/if}
<main id="content">
  {@render children()}
</main>
<footer class="site">
  <div class="container">
    <span>girust · self-hosted Git</span>
    <a href="/explore" use:link>Explore</a>
    <a href="https://github.com/ZexCloud/girust" rel="noopener noreferrer">Source</a>
  </div>
</footer>
