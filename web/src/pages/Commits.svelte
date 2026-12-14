<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Avatar from '../components/Avatar.svelte';
  import BranchMenu from '../components/BranchMenu.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { api } from '../lib/api';
  import { dayKey, firstLine, shortSha, timeAgo } from '../lib/format';
  import { lookupRepo, repoUrl } from '../lib/repo';
  import { link, router } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  import type { Commit, Lookup } from '../lib/types';

  let { owner, name }: { owner: string; name: string } = $props();

  let info = $state<Lookup | null>(null);
  let commits = $state<Commit[]>([]);
  let cursor = $state<string | undefined>();
  let more = $state(false);
  let loading = $state(true);
  let error = $state('');

  const query = $derived(new URLSearchParams(router.search));
  const path = $derived(query.get('path') ?? '');
  const ref = $derived(query.get('ref') || info?.default_branch || '');
  const base = $derived(`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`);

  $effect(() => setTitle('Commits', `${owner}/${name}`));
  async function load(append: boolean) {
    if (!info || info.empty) return;
    const q = new URLSearchParams({ limit: '30' });
    if (ref) q.set('ref', ref);
    if (path) q.set('path', path);
    if (append && cursor) q.set('cursor', cursor);
    try {
      const page = await api.page<Commit>(`/repos/${encodeURIComponent(info.repo.id)}/commits?${q}`);
      commits = append ? [...commits, ...page.items] : page.items;
      cursor = page.nextCursor;
      more = page.hasMore;
      error = '';
    } catch {
      error = 'The commits could not be loaded.';
    }
  }

  $effect(() => {
    const [o, n] = [owner, name];
    lookupRepo(o, n)
      .then((l) => (info = l))
      .catch(() => (error = 'The repository could not be loaded.'))
      .finally(() => (loading = false));
  });

  // reload when the ref or the path changes
  $effect(() => {
    void ref;
    void path;
    if (info) load(false);
  });

  const groups = $derived.by(() => {
    const out: { day: string; label: string; items: Commit[] }[] = [];
    for (const c of commits) {
      const day = dayKey(c.author.date);
      let g = out[out.length - 1];
      if (!g || g.day !== day) {
        g = { day, label: new Date(c.author.date).toLocaleDateString(undefined, { year: 'numeric', month: 'long', day: 'numeric' }), items: [] };
        out.push(g);
      }
      g.items.push(c);
    }
    return out;
  });
</script>

<Page>
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if !info}
    <div class="empty"><h1>Repository not found</h1><p>This repository does not exist, or you cannot see it.</p></div>
  {:else}
    <RepoHeader {info} active="commits" />
    {#if error}<Alert message={error} />{/if}
    {#if info.empty}
      <div class="box"><p class="empty">This repository has no commits yet.</p></div>
    {:else}
      <div class="repo-toolbar">
        <BranchMenu id={info.repo.id} current={ref} hrefFor={(r) => `${base}/commits?ref=${encodeURIComponent(r)}${path ? `&path=${encodeURIComponent(path)}` : ''}`} />
        {#if path}
          <span class="muted">History for <code>{path}</code></span>
          <a class="btn small ghost" href={`${base}/commits?ref=${encodeURIComponent(ref)}`} use:link><Icon name="x" size={14} /> Clear</a>
        {/if}
      </div>
      <div class="box" data-testid="commit-list">
        {#each groups as g (g.day)}
          <div class="day-head"><Icon name="commit" size={14} /> Commits on {g.label}</div>
          {#each g.items as c (c.sha)}
            <div class="commit-row">
              <Avatar name={c.author.name} size={28} />
              <div class="main">
                <div class="subject"><a href={`${base}/commit/${c.sha}`} use:link>{firstLine(c.message)}</a></div>
                <div class="sub"><strong>{c.author.name}</strong> committed <span title={c.author.date}>{timeAgo(c.author.date)}</span></div>
              </div>
              <a class="sha-chip" href={`${base}/commit/${c.sha}`} use:link>{shortSha(c.sha)}</a>
              <CopyButton text={c.sha} label={`Copy full commit hash ${shortSha(c.sha)}`} small />
              <a class="btn small" href={repoUrl(owner, name, c.sha)} use:link aria-label={`Browse the files at ${shortSha(c.sha)}`} title="Browse files at this commit"><Icon name="code" /></a>
            </div>
          {/each}
        {:else}
          <p class="empty">No commits{path ? ' touch this path' : ''}.</p>
        {/each}
      </div>
      {#if more}<button class="btn" type="button" onclick={() => load(true)}>Load more</button>{/if}
    {/if}
  {/if}
</Page>
