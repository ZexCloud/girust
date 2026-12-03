<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import { ApiError, api } from '../lib/api';
  import { repoUrl } from '../lib/repo';
  import { link } from '../lib/router.svelte';
  import type { Namespace, Repo } from '../lib/types';

  let repos = $state<Repo[]>([]);
  let namespaces = $state<Namespace[]>([]);
  let loading = $state(true);
  let loadError = $state('');

  let name = $state('');
  let description = $state('');
  let isPublic = $state(false);
  let namespace = $state('');
  let createError = $state('');
  let creating = $state(false);

  const nsName = (id: string) => namespaces.find((n) => n.id === id)?.name ?? '?';

  async function load() {
    try {
      const [r, n] = await Promise.all([api.page<Repo>('/repos'), api.page<Namespace>('/namespaces')]);
      repos = r.items;
      namespaces = n.items;
      if (!namespace && namespaces[0]) namespace = namespaces[0].name;
    } catch {
      loadError = 'The repositories could not be loaded.';
    } finally {
      loading = false;
    }
  }
  load();

  async function create(e: SubmitEvent) {
    e.preventDefault();
    createError = '';
    creating = true;
    try {
      const body: Record<string, unknown> = { name: name.trim(), public: isPublic };
      if (description.trim()) body.description = description.trim();
      if (namespace) body.namespace = namespace;
      const repo = await api.request<Repo>('POST', '/repos', body);
      repos = [repo, ...repos];
      name = '';
      description = '';
    } catch (err) {
      createError =
        err instanceof ApiError && (err.status === 400 || err.status === 403 || err.status === 409)
          ? err.message
          : 'The repository could not be created.';
    } finally {
      creating = false;
    }
  }
</script>

<h1>Repositories</h1>

{#if loadError}<Alert message={loadError} />{/if}

<section class="card" aria-labelledby="your-repos">
  <h2 id="your-repos">Your repositories</h2>
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if repos.length === 0}
    <p class="empty" data-testid="no-repos">No repositories yet. Create the first one below.</p>
  {:else}
    <ul class="repo-list" data-testid="repo-list">
      {#each repos as repo (repo.id)}
        <li>
          <div class="row">
            <a class="repo-name" href={repoUrl(nsName(repo.namespace_id), repo.name)} use:link>{nsName(repo.namespace_id)}/{repo.name}</a>
            <span class="badge">{repo.public ? 'Public' : 'Private'}</span>
          </div>
          {#if repo.description}<p class="repo-desc">{repo.description}</p>{/if}
        </li>
      {/each}
    </ul>
  {/if}
</section>

<section class="card" aria-labelledby="new-repo">
  <h2 id="new-repo">New repository</h2>
  {#if createError}<Alert message={createError} />{/if}
  <form onsubmit={create}>
    {#if namespaces.length > 1}
      <div class="field">
        <label for="ns">Owner</label>
        <select id="ns" bind:value={namespace}>
          {#each namespaces as n (n.id)}<option value={n.name}>{n.name}</option>{/each}
        </select>
      </div>
    {/if}
    <div class="field">
      <label for="repo-name">Name</label>
      <input id="repo-name" type="text" bind:value={name} required autocapitalize="none" spellcheck="false" />
    </div>
    <div class="field">
      <label for="repo-desc">Description <span class="hint">(optional)</span></label>
      <input id="repo-desc" type="text" bind:value={description} />
    </div>
    <div class="field">
      <label class="check"><input type="checkbox" bind:checked={isPublic} /> Public (anyone can read it)</label>
    </div>
    <button class="primary" type="submit" disabled={creating}>{creating ? 'Creating…' : 'Create repository'}</button>
  </form>
</section>
