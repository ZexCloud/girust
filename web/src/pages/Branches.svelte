<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { api } from '../lib/api';
  import { shortSha } from '../lib/format';
  import { lookupRepo, repoUrl } from '../lib/repo';
  import { link, navigate, router } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  import type { Lookup, Ref } from '../lib/types';

  let { owner, name }: { owner: string; name: string } = $props();

  let info = $state<Lookup | null>(null);
  let refs = $state<Ref[]>([]);
  let loading = $state(true);
  let error = $state('');

  $effect(() => setTitle('Branches', `${owner}/${name}`));
  const tab = $derived<'branch' | 'tag'>(new URLSearchParams(router.search).get('tab') === 'tags' ? 'tag' : 'branch');
  const base = $derived(`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`);
  const shown = $derived(refs.filter((r) => r.type === tab).sort((a, b) => Number(b.is_default) - Number(a.is_default) || a.name.localeCompare(b.name)));
  const count = (t: 'branch' | 'tag') => refs.filter((r) => r.type === t).length;

  $effect(() => {
    const [o, n] = [owner, name];
    (async () => {
      try {
        info = await lookupRepo(o, n);
        if (info && !info.empty) refs = (await api.request<Ref[]>('GET', `/repos/${encodeURIComponent(info.repo.id)}/refs`)) ?? [];
      } catch {
        error = 'The branches could not be loaded.';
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
    <RepoHeader {info} active="branches" />
    {#if error}<Alert message={error} />{/if}
    <div class="seg u-margin-bottom-1rem" role="group" aria-label="Show">
      <button class="seg-btn" type="button" aria-pressed={tab === 'branch'} onclick={() => navigate(`${base}/branches`)}><Icon name="branch" /> Branches <span class="counter">{count('branch')}</span></button>
      <button class="seg-btn" type="button" aria-pressed={tab === 'tag'} onclick={() => navigate(`${base}/branches?tab=tags`)}><Icon name="tag" /> Tags <span class="counter">{count('tag')}</span></button>
    </div>
    <div class="box" data-testid="ref-list">
      {#each shown as r (r.type + r.name)}
        <div class="box-row">
          <Icon name={r.type === 'branch' ? 'branch' : 'tag'} />
          <a class="u-font-weight-600_overflow-wrap-anywhere" href={repoUrl(owner, name, r.name)} use:link>{r.name}</a>
          {#if r.is_default}<span class="badge ok">default</span>{/if}
          <span class="spacer"></span>
          <a class="sha-chip" href={`${base}/commit/${r.commit_sha}`} use:link>{shortSha(r.commit_sha)}</a>
          <a class="btn small" href={`${base}/commits?ref=${encodeURIComponent(r.name)}`} use:link><Icon name="history" /> History</a>
        </div>
      {:else}
        <p class="empty">{info.empty ? 'This repository is empty.' : tab === 'tag' ? 'No tags.' : 'No branches.'}</p>
      {/each}
    </div>
  {/if}
</Page>
