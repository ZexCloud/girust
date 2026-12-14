<script lang="ts">
  import Dropdown from './Dropdown.svelte';
  import Icon from './Icon.svelte';
  import { api } from '../lib/api';
  import { link } from '../lib/router.svelte';
  import { repoUrl } from '../lib/repo';

  let { id, owner, name, current }: { id: string; owner: string; name: string; current: string } = $props();

  let q = $state('');
  let matches = $state<string[]>([]);
  let busy = $state(false);
  let input: HTMLInputElement | undefined = $state();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let seq = 0;

  function search() {
    clearTimeout(timer);
    const text = q.trim();
    if (!text) {
      matches = [];
      return;
    }
    timer = setTimeout(async () => {
      const mine = ++seq;
      busy = true;
      try {
        const r = await api.request<{ matches: string[] }>(
          'GET',
          `/repos/${encodeURIComponent(id)}/search?q=${encodeURIComponent(text)}&ref=${encodeURIComponent(current)}&mode=files&limit=30`,
        );
        if (mine === seq) matches = r?.matches ?? [];
      } catch {
        if (mine === seq) matches = [];
      } finally {
        if (mine === seq) busy = false;
      }
    }, 150);
  }

  function opened() {
    q = '';
    matches = [];
    queueMicrotask(() => setTimeout(() => input?.focus(), 0));
  }

  const dir = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/') + 1) : '');
  const base = (p: string) => p.slice(p.lastIndexOf('/') + 1);

  /** The `t` key opens the finder from anywhere on the page that is not a text field. */
  let root: HTMLElement | undefined = $state();
  function onKey(e: KeyboardEvent) {
    if (e.key !== 't' || e.ctrlKey || e.metaKey || e.altKey) return;
    const el = e.target as HTMLElement | null;
    if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT' || el.isContentEditable)) return;
    e.preventDefault();
    root?.querySelector<HTMLElement>('[aria-haspopup]')?.click();
  }
</script>

<svelte:window onkeydown={onKey} />

<span bind:this={root}>
  <Dropdown align="left" onopen={opened}>
    {#snippet trigger(open, toggle)}
      <button class="btn" type="button" aria-haspopup="menu" aria-expanded={open} onclick={toggle} title="Go to file (t)">
        <Icon name="search" /> Go to file
      </button>
    {/snippet}
    {#snippet children(close)}
      <div class="menu-filter">
        <input
          type="search"
          bind:this={input}
          bind:value={q}
          oninput={search}
          placeholder="Find a file by name"
          aria-label="Find a file by name"
          autocomplete="off"
          spellcheck="false"
        />
      </div>
      <div class="menu-list" role="none" data-testid="finder-results">
        {#if !q.trim()}
          <p class="empty">Type part of a file name or path.</p>
        {:else if busy && matches.length === 0}
          <p class="loading finder-note">Searching…</p>
        {:else}
          {#each matches as m (m)}
            <a class="menu-item" href={repoUrl(owner, name, current, m)} use:link onclick={close} role="menuitem">
              <Icon name="file" />
              <span class="finder-path"><span class="muted">{dir(m)}</span><strong>{base(m)}</strong></span>
            </a>
          {:else}
            <p class="empty">No file matches “{q.trim()}”.</p>
          {/each}
        {/if}
      </div>
    {/snippet}
  </Dropdown>
</span>
