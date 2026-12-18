<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import LabelChip from '../components/LabelChip.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { ApiError, api } from '../lib/api';
  import { lookupRepo } from '../lib/repo';
  import { link } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  import { threadUrl } from '../lib/tracker';
  import type { Label, Lookup } from '../lib/types';

  let { owner, name }: { owner: string; name: string } = $props();

  let info = $state<Lookup | null>(null);
  let labels = $state<Label[]>([]);
  let loading = $state(true);
  let error = $state('');
  let busy = $state(false);
  let editing = $state('');
  let draft = $state({ name: '', color: '#1f9fb5', description: '' });
  let fresh = $state({ name: '', color: '#1f9fb5', description: '' });
  let confirmDelete = $state('');

  const canManage = $derived(!!info?.viewer.can_write);
  const repoId = $derived(info ? encodeURIComponent(info.repo.id) : '');
  $effect(() => setTitle('Labels', `${owner}/${name}`));

  async function refresh() {
    labels = (await api.request<Label[]>('GET', `/repos/${repoId}/labels`)) ?? [];
  }

  $effect(() => {
    const [o, n] = [owner, name];
    (async () => {
      try {
        info = await lookupRepo(o, n);
        if (info) await refresh();
      } catch {
        error = 'The labels could not be loaded.';
      } finally {
        loading = false;
      }
    })();
  });

  async function act(work: () => Promise<void>, what: string) {
    error = '';
    busy = true;
    try {
      await work();
      await refresh();
    } catch (e) {
      error = e instanceof ApiError && e.status !== 401 && e.status < 500 ? e.message : what;
    } finally {
      busy = false;
    }
  }

  const create = () =>
    act(async () => {
      await api.request('POST', `/repos/${repoId}/labels`, fresh);
      fresh = { name: '', color: '#1f9fb5', description: '' };
    }, 'The label could not be created.');
  const save = (id: string) =>
    act(async () => {
      await api.request('PATCH', `/repos/${repoId}/labels/${encodeURIComponent(id)}`, draft);
      editing = '';
    }, 'The label could not be saved.');
  const remove = (id: string) =>
    act(async () => {
      await api.request('DELETE', `/repos/${repoId}/labels/${encodeURIComponent(id)}`);
      confirmDelete = '';
    }, 'The label could not be deleted.');
  const defaults = () => act(async () => void (await api.request('POST', `/repos/${repoId}/labels/defaults`)), 'The labels could not be added.');
</script>

<Page>
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if !info}
    <div class="empty"><h1>Repository not found</h1><p>This repository does not exist, or you cannot see it.</p></div>
  {:else}
    <RepoHeader {info} active="issues" />
    {#if error}<Alert message={error} />{/if}
    <div class="page-head"><Icon name="tag" size={22} /><h1>Labels</h1></div>

    {#if canManage}
      <form class="box label-form" onsubmit={(e) => { e.preventDefault(); create(); }} data-testid="new-label">
        <div class="row u-align-items-flex-end">
          <label>Name <input type="text" bind:value={fresh.name} maxlength="50" required autocomplete="off" /></label>
          <label>Colour <input type="color" bind:value={fresh.color} /></label>
          <label class="grow">Description <input type="text" bind:value={fresh.description} maxlength="100" autocomplete="off" /></label>
          <button class="btn primary" type="submit" disabled={busy || !fresh.name.trim()}>Create label</button>
        </div>
        <p class="muted">Preview: {#if fresh.name.trim()}<LabelChip label={{ name: fresh.name.trim(), color: fresh.color, description: fresh.description }} />{:else}…{/if}</p>
      </form>
    {/if}

    <div class="box" data-testid="label-list">
      <div class="box-header">{labels.length} {labels.length === 1 ? 'label' : 'labels'}
        {#if canManage && labels.length === 0}<button class="btn small push" type="button" onclick={defaults} disabled={busy}>Add the usual labels</button>{/if}
      </div>
      {#each labels as l (l.id)}
        <div class="label-row">
          {#if editing === l.id}
            <form class="row u-align-items-flex-end grow" onsubmit={(e) => { e.preventDefault(); save(l.id); }}>
              <label>Name <input type="text" bind:value={draft.name} maxlength="50" required /></label>
              <label>Colour <input type="color" bind:value={draft.color} /></label>
              <label class="grow">Description <input type="text" bind:value={draft.description} maxlength="100" /></label>
              <button class="btn primary" type="submit" disabled={busy}>Save</button>
              <button class="btn" type="button" onclick={() => (editing = '')}>Cancel</button>
            </form>
          {:else}
            <span class="label-name"><LabelChip label={l} /></span>
            <span class="muted grow">{l.description}</span>
            <a class="muted" href={`${threadUrl(owner, name, 'issue')}?label=${encodeURIComponent(l.name)}`} use:link>{l.open} open</a>
            {#if canManage}
              <button class="btn small ghost" type="button" onclick={() => { draft = { name: l.name, color: l.color, description: l.description }; editing = l.id; }}>Edit</button>
              {#if confirmDelete === l.id}
                <button class="btn small danger" type="button" onclick={() => remove(l.id)} disabled={busy}>Confirm delete</button>
              {:else}
                <button class="btn small ghost" type="button" onclick={() => (confirmDelete = l.id)} aria-label={`Delete label ${l.name}`}><Icon name="trash" size={14} /></button>
              {/if}
            {/if}
          {/if}
        </div>
      {:else}
        <p class="empty">No labels yet.</p>
      {/each}
    </div>
  {/if}
</Page>
