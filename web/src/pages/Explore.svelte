<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoRow from '../components/RepoRow.svelte';
  import { api } from '../lib/api';
  import { navigate, router } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  import type { ExploreItem } from '../lib/types';

  const urlQuery = $derived(new URLSearchParams(router.search).get('q') ?? '');
  let q = $state(new URLSearchParams(router.search).get('q') ?? '');
  let items = $state<ExploreItem[]>([]);
  let cursor = $state<string | undefined>();
  let more = $state(false);
  let loading = $state(true);
  let error = $state('');
  let seq = 0;

  $effect(() => setTitle('Explore', urlQuery && `“${urlQuery}”`));
  async function load(append: boolean, query: string) {
    const mine = ++seq;
    const params = new URLSearchParams();
    if (query) params.set('q', query);
    if (append && cursor) params.set('cursor', cursor);
    try {
      const page = await api.page<ExploreItem>(`/explore/repos${params.size ? `?${params}` : ''}`);
      if (mine !== seq) return; // a newer search is already running
      items = append ? [...items, ...page.items] : page.items;
      cursor = page.nextCursor;
      more = page.hasMore;
      error = '';
    } catch {
      if (mine === seq) error = 'The repositories could not be loaded.';
    } finally {
      if (mine === seq) loading = false;
    }
  }

  // reload whenever the address's query changes (the header search box navigates here too)
  $effect(() => {
    const query = urlQuery;
    q = query;
    loading = true;
    load(false, query);
  });

  function submit(e: SubmitEvent) {
    e.preventDefault();
    const t = q.trim();
    navigate(t ? `/explore?q=${encodeURIComponent(t)}` : '/explore');
  }
</script>

<Page width="narrow">
  <div class="page-head"><Icon name="compass" size={22} /><h1>Explore</h1></div>
  <form class="search-row" role="search" onsubmit={submit}>
    <input type="search" bind:value={q} placeholder="Search public repositories by name, description or owner" aria-label="Search public repositories" />
    <button class="btn primary" type="submit">Search</button>
  </form>
  {#if error}<Alert message={error} />{/if}
  <div class="box">
    <div class="box-header"><h2>{urlQuery ? `Results for “${urlQuery}”` : 'Public repositories'}</h2></div>
    {#if loading}
      <p class="loading">Loading…</p>
    {:else if items.length === 0}
      <p class="empty" data-testid="no-results">{urlQuery ? 'No public repository matches your search.' : 'No public repositories yet.'}</p>
    {:else}
      <ul class="repo-list" data-testid="explore-list">
        {#each items as r (r.id)}
          <li><RepoRow owner={r.owner} name={r.name} description={r.description} isPublic={true} activity={r.last_push_at ?? r.created_at} size={r.size_bytes} /></li>
        {/each}
      </ul>
    {/if}
  </div>
  {#if more}<button class="btn" type="button" onclick={() => load(true, urlQuery)}>Load more</button>{/if}
</Page>
