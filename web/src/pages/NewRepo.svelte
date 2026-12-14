<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import { ApiError, api } from '../lib/api';
  import { navigate } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import { repoUrl } from '../lib/repo';
  import type { Namespace, Repo } from '../lib/types';
  import { setTitle } from '../lib/title';

  setTitle('New repository');
  let namespaces = $state<Namespace[]>([]);
  let owner = $state(session.user?.username ?? '');
  let name = $state('');
  let description = $state('');
  let isPublic = $state(true);
  let error = $state('');
  let busy = $state(false);

  api.page<Namespace>('/namespaces').then((p) => {
    namespaces = p.items;
    if (!namespaces.some((n) => n.name === owner) && namespaces[0]) owner = namespaces[0].name;
  });

  const valid = $derived(/^[a-z0-9][a-z0-9._-]*$/.test(name.trim()));

  async function create(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    busy = true;
    try {
      const body: Record<string, unknown> = { name: name.trim(), public: isPublic, namespace: owner };
      if (description.trim()) body.description = description.trim();
      const repo = await api.request<Repo>('POST', '/repos', body);
      navigate(repoUrl(owner, repo.name));
    } catch (err) {
      error = err instanceof ApiError && err.status >= 400 && err.status < 500 && err.status !== 401 ? err.message : 'The repository could not be created.';
    } finally {
      busy = false;
    }
  }
</script>

<Page width="tight">
  <div class="page-head"><Icon name="repo" size={22} /><h1>Create a new repository</h1></div>
  <p class="muted">A repository holds a project's files and history. Names use lowercase letters, digits, <code>-</code>, <code>_</code> and <code>.</code>.</p>
  {#if error}<Alert message={error} />{/if}
  <form onsubmit={create}>
    <div class="row u-align-items-flex-end_margin-bottom-1rem">
      <div class="u-flex-0-1-14rem">
        <label for="owner">Owner</label>
        <select id="owner" bind:value={owner}>
          {#each namespaces as n (n.id)}<option value={n.name}>{n.name}</option>{/each}
        </select>
      </div>
      <span class="u-padding-bottom-0p4rem">/</span>
      <div class="u-flex-1-1-12rem">
        <label for="repo-name">Repository name</label>
        <input id="repo-name" type="text" bind:value={name} required autocapitalize="none" spellcheck="false" autocomplete="off" />
      </div>
    </div>
    <div class="field">
      <label for="repo-desc">Description <span class="hint">(optional)</span></label>
      <input id="repo-desc" type="text" bind:value={description} maxlength="500" />
    </div>
    <hr />
    <fieldset class="u-border-0_padding-0_margin-0-0-1rem">
      <legend class="sr-only">Visibility</legend>
      <label class="check u-align-items-flex-start">
        <input type="radio" name="vis" checked={isPublic} onchange={() => (isPublic = true)} />
        <span><Icon name="globe" /> <strong>Public</strong><br /><span class="hint">Anyone can see this repository, signed in or not. Only you decide who can push.</span></span>
      </label>
      <label class="check u-align-items-flex-start_margin-top-0p5rem">
        <input type="radio" name="vis" checked={!isPublic} onchange={() => (isPublic = false)} />
        <span><Icon name="lock" /> <strong>Private</strong><br /><span class="hint">Only you, and people you give access to, can see it.</span></span>
      </label>
    </fieldset>
    <hr />
    <button class="btn primary" type="submit" disabled={busy || !valid}>{busy ? 'Creating…' : 'Create repository'}</button>
  </form>
</Page>
