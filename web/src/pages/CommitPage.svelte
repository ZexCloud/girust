<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Avatar from '../components/Avatar.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import DiffView from '../components/DiffView.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { api } from '../lib/api';
  import { dateTime, shortSha, timeAgo } from '../lib/format';
  import { lookupRepo, repoUrl } from '../lib/repo';
  import { link } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  import type { Commit, Diff, Lookup } from '../lib/types';

  let { owner, name, sha }: { owner: string; name: string; sha: string } = $props();

  let info = $state<Lookup | null>(null);
  let commit = $state<Commit | null>(null);
  let diff = $state<Diff | null>(null);
  let loading = $state(true);
  let error = $state('');

  $effect(() => {
    const [o, n, s] = [owner, name, sha];
    (async () => {
      try {
        const l = await lookupRepo(o, n);
        info = l;
        if (!l) return;
        const id = encodeURIComponent(l.repo.id);
        [commit, diff] = await Promise.all([
          api.request<Commit>('GET', `/repos/${id}/commits/${encodeURIComponent(s)}`),
          api.request<Diff>('GET', `/repos/${id}/commits/${encodeURIComponent(s)}/diff`),
        ]);
      } catch {
        error = 'That commit could not be loaded.';
      } finally {
        loading = false;
      }
    })();
  });

  $effect(() => setTitle(commit ? subject : sha.slice(0, 7), `${owner}/${name}`));
  const base = $derived(`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`);
  const subject = $derived((commit?.message ?? '').split('\n')[0] ?? '');
  const body = $derived((commit?.message ?? '').split('\n').slice(1).join('\n').trim());
</script>

<Page>
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if !info}
    <div class="empty"><h1>Repository not found</h1><p>This repository does not exist, or you cannot see it.</p></div>
  {:else if !commit}
    <RepoHeader {info} active="commits" />
    <Alert message={error || 'That commit could not be loaded.'} />
  {:else}
    <RepoHeader {info} active="commits" />
    <div class="box" aria-label="Commit">
      <div class="box-header u-align-items-flex-start">
        <h2 class="u-font-size-1p15rem_overflow-wrap-anywhere" data-testid="commit-subject">{subject}</h2>
        <span class="spacer"></span>
        <a class="btn small" href={repoUrl(owner, name, commit.sha)} use:link><Icon name="code" /> Browse files</a>
      </div>
      {#if body}<div class="box-body"><pre class="readme" data-testid="commit-message">{body}</pre></div>{/if}
      <div class="commit-bar u-border-top-1px-solid-var-border-muted_border-bottom-0">
        <Avatar name={commit.author.name} size={24} />
        <span><strong>{commit.author.name}</strong> committed <span title={dateTime(commit.author.date)}>{timeAgo(commit.author.date)}</span></span>
        <span class="spacer"></span>
        {#if commit.parent_shas.length}
          <span class="muted">{commit.parent_shas.length === 1 ? 'parent' : 'parents'}
            {#each commit.parent_shas as p (p)}<a class="sha-chip" href={`${base}/commit/${p}`} use:link>{shortSha(p)}</a> {/each}
          </span>
        {:else}
          <span class="muted">root commit</span>
        {/if}
        <span class="sha-chip u-color-var-fg" data-testid="commit-sha">{commit.sha}</span>
        <CopyButton text={commit.sha} label="Copy full commit hash" small />
      </div>
    </div>

    <DiffView patch={diff?.patch ?? ''} stats={diff?.stats} />
  {/if}
</Page>
