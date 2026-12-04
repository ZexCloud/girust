<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { ApiError, api } from '../lib/api';
  import { blobApi, crumbs, findRepo, rawUrl, repoUrl, treeApi } from '../lib/repo';
  import { link, navigate, router } from '../lib/router.svelte';
  import type { Blob, Readme, Ref, Repo, TreeEntry } from '../lib/types';

  let { owner, name }: { owner: string; name: string } = $props();

  const query = $derived(new URLSearchParams(router.search));
  const path = $derived((query.get('path') ?? '').replace(/^\/+|\/+$/g, ''));

  let repo = $state<Repo | null>(null);
  let refs = $state<Ref[]>([]);
  let ref = $state('');
  let loading = $state(true);
  let error = $state('');
  let empty = $state(false);

  let entries = $state<TreeEntry[]>([]);
  let blob = $state<Blob | null>(null);
  let readme = $state<Readme | null>(null);
  let showSource = $state(false);

  // load the repository once per address
  $effect(() => {
    const o = owner;
    const n = name;
    repo = null;
    error = '';
    loading = true;
    (async () => {
      try {
        const found = await findRepo(o, n);
        if (!found) {
          error = 'This repository does not exist, or you cannot see it.';
          return;
        }
        repo = found.repo;
        try {
          refs = await api.request<Ref[]>('GET', `/repos/${encodeURIComponent(found.repo.id)}/refs`);
        } catch (e) {
          if (e instanceof ApiError && e.message === 'Repository not initialized') empty = true;
          else throw e;
        }
      } catch {
        error = 'The repository could not be loaded.';
      } finally {
        loading = false;
      }
    })();
  });

  const current = $derived(query.get('ref') || refs.find((r) => r.is_default)?.name || refs[0]?.name || '');

  // load what is being looked at whenever the ref or path changes
  $effect(() => {
    if (!repo || empty || !current) return;
    const id = repo.id;
    const r = current;
    const p = path;
    blob = null;
    readme = null;
    showSource = false;
    entries = [];
    error = '';
    (async () => {
      try {
        const sort = (l: TreeEntry[]) =>
          [...l].sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1));
        let isFile = false;
        if (p) {
          // ask the parent directory what this is, so nothing is requested that is bound to fail
          const parent = p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '';
          const siblings = (await api.request<TreeEntry[]>('GET', treeApi(id, r, parent))) ?? [];
          const here = siblings.find((e) => e.path === p);
          if (!here) {
            error = 'That path does not exist at this ref.';
            return;
          }
          isFile = here.type !== 'dir';
        }
        if (isFile) {
          blob = await api.request<Blob>('GET', blobApi(id, r, p));
        } else {
          entries = sort((await api.request<TreeEntry[]>('GET', treeApi(id, r, p))) ?? []);
          if (!p) {
            readme = await api
              .request<Readme>('GET', `/repos/${encodeURIComponent(id)}/readme?render=html&ref=${encodeURIComponent(r)}`)
              .catch(() => null);
          }
        }
      } catch (e) {
        error = e instanceof ApiError && e.status === 404 ? 'That path does not exist at this ref.' : 'It could not be loaded.';
      }
    })();
  });

  function pick(e: Event) {
    const v = (e.currentTarget as HTMLSelectElement).value;
    navigate(repoUrl(owner, name, v));
  }

  const lines = $derived(blob && !blob.is_binary ? blob.content.split('\n') : []);
  const size = (n?: number) => (n === undefined ? '' : n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KiB`);
</script>

{#if loading}
  <p class="loading">Loading…</p>
{:else if !repo}
  <Alert message={error || 'This repository does not exist, or you cannot see it.'} />
{:else}
  <RepoHeader {owner} {name} active="code" description={repo.description ?? ''} />
  {#if empty}
    <section class="card" data-testid="empty-repo">
      <h2>This repository is empty</h2>
      <p>Push to it with:</p>
      <pre>git remote add origin {location.origin}/git/{owner}/{name}
git push -u origin main</pre>
      <p class="hint">
        Git asks for credentials: user name <code>x-token</code> and an access token as the password.
        <a href="/settings#tokens" use:link>Create an access token</a> (you need a commit on a branch called <code>main</code> first:
        <code>git add . && git commit -m first && git branch -M main</code>).
      </p>
    </section>
  {:else}
    {#if error}<Alert message={error} />{/if}
    <div class="row">
      <label for="ref" class="hint">Branch or tag</label>
      <select id="ref" value={current} onchange={pick}>
        {#each refs as r (r.type + r.name)}<option value={r.name}>{r.name}{r.type === 'tag' ? ' (tag)' : ''}</option>{/each}
      </select>
      <nav class="crumbs" aria-label="Path">
        <a href={repoUrl(owner, name, current)} use:link>{name}</a>
        {#each crumbs(path) as c (c.path)}
          / <a href={repoUrl(owner, name, current, c.path)} use:link>{c.name}</a>
        {/each}
      </nav>
    </div>

    {#if blob}
      <section class="card" aria-label="File">
        <div class="row">
          <strong>{path.split('/').pop()}</strong>
          <span class="hint">{size(blob.size)}</span>
          {#if blob.html}
            <button type="button" onclick={() => (showSource = !showSource)}>{showSource ? 'Show rendered' : 'Show source'}</button>
          {/if}
          <a class="button" href={rawUrl(repo.id, current, path)} target="_blank" rel="noopener">Raw</a>
        </div>
        {#if blob.is_binary}
          <p class="empty" data-testid="binary">This is a binary file. Use Raw to download it.</p>
        {:else if blob.html && !showSource}
          <!-- the server's sanitised rendering (see src/markdown.rs); nothing else is ever put in as HTML -->
          <div class="markdown" data-testid="rendered">{@html blob.html}</div>
        {:else}
          {#if blob.is_truncated}<Alert kind="info" message="The file is large: only the start is shown." />{/if}
          <pre class="code" data-testid="blob"><code>{#each lines as l, i (i)}<span class="ln">{i + 1}</span>{l}
{/each}</code></pre>
        {/if}
      </section>
    {:else if entries.length || !error}
      <section class="card" aria-label="Files">
        <ul class="files" data-testid="tree">
          {#each entries as en (en.path)}
            <li>
              <a href={repoUrl(owner, name, current, en.path)} use:link>
                <span aria-hidden="true">{en.type === 'dir' ? '📁' : '📄'}</span> {en.name}{en.type === 'dir' ? '/' : ''}
              </a>
              <span class="hint">{en.type === 'file' ? size(en.size) : ''}</span>
            </li>
          {:else}
            <li class="empty">Nothing here.</li>
          {/each}
        </ul>
      </section>
      {#if readme && !readme.is_binary}
        <section class="card" aria-label="README">
          <h2>{readme.filename}</h2>
          {#if readme.html}
            <!-- the server's sanitised rendering (see src/markdown.rs); nothing else is ever put in as HTML -->
            <div class="markdown" data-testid="readme">{@html readme.html}</div>
          {:else}
            <pre class="readme" data-testid="readme">{readme.content}</pre>
          {/if}
        </section>
      {/if}
    {/if}
  {/if}
{/if}
