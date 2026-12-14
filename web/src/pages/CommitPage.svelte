<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Avatar from '../components/Avatar.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { api } from '../lib/api';
  import { parseDiff } from '../lib/diff';
  import { dateTime, plural, shortSha, timeAgo } from '../lib/format';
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
  let collapsed = $state<Record<string, boolean>>({});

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
  const files = $derived(parseDiff(diff?.patch ?? ''));
  const base = $derived(`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`);
  const subject = $derived((commit?.message ?? '').split('\n')[0] ?? '');
  const body = $derived((commit?.message ?? '').split('\n').slice(1).join('\n').trim());
  const sign = { add: '+', del: '−', ctx: '', hunk: '', note: '' } as const;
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

    <p class="muted">
      Showing {plural(diff?.stats?.files_changed ?? files.length, 'changed file')} with
      <strong class="u-color-var-accent">{diff?.stats?.additions ?? 0} additions</strong> and
      <strong class="u-color-var-danger">{diff?.stats?.deletions ?? 0} deletions</strong>.
    </p>

    {#each files as f (f.path)}
      <div class="box diff-file" aria-label={f.path}>
        <button class="box-header u-width-100_border-0_text-align-left_border-bottom-1px-solid-var-border" type="button" onclick={() => (collapsed[f.path] = !collapsed[f.path])} aria-expanded={!collapsed[f.path]}>
          <Icon name={collapsed[f.path] ? 'right' : 'down'} size={14} />
          <span class="u-overflow-wrap-anywhere">{f.oldPath ? `${f.oldPath} → ` : ''}{f.path}</span>
          {#if f.status !== 'modified'}<span class="badge">{f.status}</span>{/if}
          <span class="diff-stat"><span class="plus">+{f.additions}</span> <span class="minus">−{f.deletions}</span></span>
        </button>
        {#if !collapsed[f.path]}
          <div class="diff-wrap">
            <table class="diff-table" data-testid="diff">
              <tbody>
                {#each f.rows as r, i (i)}
                  {#if r.kind === 'hunk'}
                    <tr class="hunk"><td colspan="4">{r.text}</td></tr>
                  {:else if r.kind === 'note'}
                    <tr class="hunk"><td colspan="4">{r.text}</td></tr>
                  {:else}
                    <tr class={r.kind}>
                      <td class="num">{r.oldNo ?? ''}</td>
                      <td class="num">{r.newNo ?? ''}</td>
                      <td class="sign">{sign[r.kind]}</td>
                      <td class="code">{r.text}</td>
                    </tr>
                  {/if}
                {/each}
              </tbody>
            </table>
          </div>
          {#if f.truncated}<p class="binary-note">This file's diff is very long: only the first lines are shown.</p>{/if}
        {/if}
      </div>
    {:else}
      <p class="empty">No file changes.</p>
    {/each}
  {/if}
</Page>
