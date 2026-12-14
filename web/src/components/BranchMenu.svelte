<script lang="ts">
  import Dropdown from './Dropdown.svelte';
  import Icon from './Icon.svelte';
  import { api } from '../lib/api';
  import { link } from '../lib/router.svelte';
  import type { Ref } from '../lib/types';

  let { id, current, hrefFor }: { id: string; current: string; hrefFor: (ref: string) => string } = $props();

  let refs = $state<Ref[] | null>(null);
  let kind = $state<'branch' | 'tag'>('branch');
  let filter = $state('');
  let failed = $state(false);

  async function load() {
    if (refs) return;
    try {
      refs = (await api.request<Ref[]>('GET', `/repos/${encodeURIComponent(id)}/refs`)) ?? [];
    } catch {
      failed = true;
    }
  }

  const shown = $derived((refs ?? []).filter((r) => r.type === kind && r.name.toLowerCase().includes(filter.trim().toLowerCase())));
  const isCommit = $derived(/^[0-9a-f]{7,40}$/i.test(current));
</script>

<Dropdown align="left" onopen={load}>
  {#snippet trigger(open, toggle)}
    <button class="btn" type="button" aria-haspopup="menu" aria-expanded={open} onclick={toggle} data-testid="ref-button">
      <Icon name={isCommit ? 'commit' : 'branch'} /> <span class="u-max-width-12rem_overflow-hidden_text-overflow-ellipsis">{isCommit ? current.slice(0, 7) : current}</span> <Icon name="down" size={12} />
    </button>
  {/snippet}
  {#snippet children(close)}
    <div class="menu-head">Switch branch or tag</div>
    <div class="menu-filter"><input type="search" bind:value={filter} placeholder="Find a branch or tag" aria-label="Find a branch or tag" /></div>
    <div class="menu u-position-static_border-0_box-shadow-none_padding-0_min-width-0">
      <div class="seg u-margin-0-0p6rem-0p35rem">
        <button class="seg-btn" type="button" aria-pressed={kind === 'branch'} onclick={() => (kind = 'branch')}>Branches</button>
        <button class="seg-btn" type="button" aria-pressed={kind === 'tag'} onclick={() => (kind = 'tag')}>Tags</button>
      </div>
    </div>
    <div class="menu-list" role="none">
      {#if failed}
        <p class="empty">Could not load the list.</p>
      {:else if !refs}
        <p class="loading u-padding-1rem">Loading…</p>
      {:else}
        {#each shown as r (r.type + r.name)}
          <a class="menu-item" class:active={r.name === current} href={hrefFor(r.name)} use:link onclick={close} role="menuitem">
            <span class="u-width-1rem">{#if r.name === current}<Icon name="check" />{/if}</span>
            <span class="u-overflow-wrap-anywhere">{r.name}</span>
            {#if r.is_default}<span class="badge">default</span>{/if}
          </a>
        {:else}
          <p class="empty">Nothing matches.</p>
        {/each}
      {/if}
    </div>
  {/snippet}
</Dropdown>
