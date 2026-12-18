<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { ApiError, api } from '../lib/api';
  import { lookupRepo, repoUrl } from '../lib/repo';
  import { navigate } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import { setTitle } from '../lib/title';
  import type { Fork, Lookup } from '../lib/types';

  let { owner, name }: { owner: string; name: string } = $props();

  let info = $state<Lookup | null>(null);
  let loading = $state(true);
  let error = $state('');
  let busy = $state(false);
  let forkName = $state('');
  $effect(() => setTitle('Fork', `${owner}/${name}`));

  $effect(() => {
    const [o, n] = [owner, name];
    lookupRepo(o, n)
      .then((l) => {
        info = l;
        forkName = l?.repo.name ?? '';
      })
      .catch(() => (error = 'The repository could not be loaded.'))
      .finally(() => (loading = false));
  });

  async function fork(e: SubmitEvent) {
    e.preventDefault();
    if (!info) return;
    error = '';
    busy = true;
    try {
      const made = await api.request<Fork>('POST', `/repos/${encodeURIComponent(info.repo.id)}/forks`, { name: forkName.trim() });
      navigate(repoUrl(made.owner, made.name));
    } catch (err) {
      error = err instanceof ApiError && err.status !== 401 && err.status < 500 ? err.message : 'The repository could not be forked.';
    } finally {
      busy = false;
    }
  }
</script>

<Page width="tight">
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if !info}
    <div class="empty"><h1>Repository not found</h1><p>This repository does not exist, or you cannot see it.</p></div>
  {:else}
    <RepoHeader {info} active="code" />
    <div class="page-head"><Icon name="branch" size={22} /><h1>Fork this repository</h1></div>
    <p class="muted">
      You get a copy in your own account, {info.repo.public ? 'public like the original' : 'private like the original'}. You can push to it freely, and open a pull request from it to propose changes back.
    </p>
    {#if error}<Alert message={error} />{/if}
    <form class="box form" onsubmit={fork} data-testid="fork-form">
      <label>Owner <input type="text" value={session.user?.username ?? ''} disabled /></label>
      <label>Repository name <input type="text" bind:value={forkName} required maxlength="100" autocomplete="off" /></label>
      <button class="btn primary" type="submit" disabled={busy || !forkName.trim()}>Create fork</button>
    </form>
  {/if}
</Page>
