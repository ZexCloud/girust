<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { api } from '../lib/api';
  import { findRepo } from '../lib/repo';
  import { link } from '../lib/router.svelte';
  import type { Commit, Diff, Repo } from '../lib/types';

  let { owner, name, sha }: { owner: string; name: string; sha: string } = $props();

  let repo = $state<Repo | null>(null);
  let commit = $state<Commit | null>(null);
  let diff = $state<Diff | null>(null);
  let loading = $state(true);
  let error = $state('');

  $effect(() => {
    const [o, n, s] = [owner, name, sha];
    (async () => {
      try {
        const found = await findRepo(o, n);
        if (!found) {
          error = 'This repository does not exist, or you cannot see it.';
          return;
        }
        repo = found.repo;
        const id = encodeURIComponent(found.repo.id);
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

  /** Splits a unified diff into per-file blocks and tags each line for colouring. */
  const files = $derived.by(() => {
    const out: { title: string; lines: { kind: string; text: string }[] }[] = [];
    for (const raw of (diff?.patch ?? '').split('\n')) {
      if (raw.startsWith('diff --git ')) {
        out.push({ title: raw.replace(/^diff --git a\/(.*) b\/.*$/, '$1'), lines: [] });
        continue;
      }
      const f = out[out.length - 1];
      if (!f) continue;
      const kind = raw.startsWith('@@') ? 'hunk' : raw.startsWith('+') && !raw.startsWith('+++') ? 'add' : raw.startsWith('-') && !raw.startsWith('---') ? 'del' : 'ctx';
      if (raw.startsWith('index ') || raw.startsWith('--- ') || raw.startsWith('+++ ')) continue;
      f.lines.push({ kind, text: raw });
    }
    return out;
  });
  const base = $derived(`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`);
</script>

{#if loading}
  <p class="loading">Loading…</p>
{:else if !repo || !commit}
  <Alert message={error || 'That commit could not be loaded.'} />
{:else}
  <RepoHeader {owner} {name} active="commits" description={repo.description ?? ''} />
  <section class="card" aria-label="Commit">
    <pre class="readme" data-testid="commit-message">{commit.message.trim()}</pre>
    <p class="hint">
      {commit.author.name} · {new Date(commit.author.date).toLocaleString()} · <code>{commit.sha}</code>
      {#if diff?.stats} · {diff.stats.files_changed} files, +{diff.stats.additions} −{diff.stats.deletions}{/if}
    </p>
    <p><a href={`${base}/commits`} use:link>← All commits</a></p>
  </section>
  {#each files as f (f.title)}
    <section class="card" aria-label={f.title}>
      <h2 class="file-title">{f.title}</h2>
      <pre class="diff" data-testid="diff"><code>{#each f.lines as l, i (i)}<span class={l.kind}>{l.text}
</span>{/each}</code></pre>
    </section>
  {:else}
    <p class="empty">No file changes.</p>
  {/each}
{/if}
