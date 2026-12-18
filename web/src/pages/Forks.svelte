<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { api } from '../lib/api';
  import { timeAgo } from '../lib/format';
  import { lookupRepo, repoUrl } from '../lib/repo';
  import { link } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  import type { Fork, Lookup } from '../lib/types';

  let { owner, name }: { owner: string; name: string } = $props();

  let info = $state<Lookup | null>(null);
  let forks = $state<Fork[]>([]);
  let loading = $state(true);
  let error = $state('');
  $effect(() => setTitle('Forks', `${owner}/${name}`));

  $effect(() => {
    const [o, n] = [owner, name];
    (async () => {
      try {
        info = await lookupRepo(o, n);
        if (info) forks = (await api.request<Fork[]>('GET', `/repos/${encodeURIComponent(info.repo.id)}/forks`)) ?? [];
      } catch {
        error = 'The forks could not be loaded.';
      } finally {
        loading = false;
      }
    })();
  });
</script>

<Page>
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if !info}
    <div class="empty"><h1>Repository not found</h1><p>This repository does not exist, or you cannot see it.</p></div>
  {:else}
    <RepoHeader {info} active="code" />
    {#if error}<Alert message={error} />{/if}
    <div class="page-head"><Icon name="branch" size={22} /><h1>Forks</h1></div>
    <div class="box" data-testid="fork-list">
      {#each forks as f (f.id)}
        <div class="label-row">
          <a href={repoUrl(f.owner, f.name)} use:link><strong>{f.owner}/{f.name}</strong></a>
          <span class="badge">{f.public ? 'Public' : 'Private'}</span>
          <span class="muted grow">forked {timeAgo(f.created_at)}</span>
        </div>
      {:else}
        <p class="empty">Nobody has forked this repository yet.</p>
      {/each}
    </div>
  {/if}
</Page>
