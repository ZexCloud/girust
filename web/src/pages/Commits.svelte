<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { api } from '../lib/api';
  import { findRepo } from '../lib/repo';
  import { link, router } from '../lib/router.svelte';
  import type { Commit, Repo } from '../lib/types';

  let { owner, name }: { owner: string; name: string } = $props();

  let repo = $state<Repo | null>(null);
  let commits = $state<Commit[]>([]);
  let cursor = $state<string | undefined>();
  let more = $state(false);
  let loading = $state(true);
  let error = $state('');

  const ref = $derived(new URLSearchParams(router.search).get('ref') ?? '');

  async function load(append: boolean) {
    if (!repo) return;
    const q = new URLSearchParams({ limit: '30' });
    if (ref) q.set('ref', ref);
    if (append && cursor) q.set('cursor', cursor);
    try {
      const page = await api.page<Commit>(`/repos/${encodeURIComponent(repo.id)}/commits?${q}`);
      commits = append ? [...commits, ...page.items] : page.items;
      cursor = page.nextCursor;
      more = page.hasMore;
    } catch {
      error = 'The commits could not be loaded.';
    }
  }

  $effect(() => {
    const o = owner;
    const n = name;
    (async () => {
      try {
        const found = await findRepo(o, n);
        if (!found) error = 'This repository does not exist, or you cannot see it.';
        else {
          repo = found.repo;
          await load(false);
        }
      } catch {
        error = 'The repository could not be loaded.';
      } finally {
        loading = false;
      }
    })();
  });

  const subject = (m: string) => m.split('\n')[0];
  const base = $derived(`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`);
</script>

{#if loading}
  <p class="loading">Loading…</p>
{:else if !repo}
  <Alert message={error} />
{:else}
  <RepoHeader {owner} {name} active="commits" description={repo.description ?? ''} />
  {#if error}<Alert message={error} />{/if}
  <section class="card" aria-label="Commits">
    <ul class="files" data-testid="commit-list">
      {#each commits as c (c.sha)}
        <li>
          <a href={`${base}/commit/${c.sha}`} use:link>{subject(c.message)}</a>
          <span class="hint">{c.author.name} · {new Date(c.author.date).toLocaleDateString()} · <code>{c.sha.slice(0, 7)}</code></span>
        </li>
      {:else}
        <li class="empty">No commits.</li>
      {/each}
    </ul>
    {#if more}<button type="button" onclick={() => load(true)}>Load more</button>{/if}
  </section>
{/if}
