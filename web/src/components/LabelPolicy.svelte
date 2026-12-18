<script lang="ts">
  import Alert from './Alert.svelte';
  import { ApiError, api } from '../lib/api';

  let { repoId }: { repoId: string } = $props();

  const url = $derived(`/repos/${encodeURIComponent(repoId)}/label-policy`);
  let policy = $state('author');
  let loaded = $state(false);
  let error = $state('');
  let saved = $state(false);

  $effect(() => {
    const u = url;
    api
      .request<{ policy: string }>('GET', u)
      .then((p) => {
        policy = p?.policy ?? 'author';
        loaded = true;
      })
      .catch(() => (error = 'The labelling rule could not be loaded.'));
  });

  async function save() {
    error = '';
    saved = false;
    try {
      await api.request('PUT', url, { policy });
      saved = true;
    } catch (e) {
      error = e instanceof ApiError && e.status < 500 ? e.message : 'The rule could not be saved.';
    }
  }
</script>

<h2>Labels</h2>
<div class="field" data-testid="label-policy">
  <label for="label-policy">Who can label issues and pull requests</label>
  {#if error}<Alert message={error} />{/if}
  <select id="label-policy" bind:value={policy} disabled={!loaded} onchange={save}>
    <option value="author">People with write access, and the author of a thread on their own thread</option>
    <option value="writers">Only people with write access</option>
  </select>
  {#if saved}<span class="hint" role="status">Saved.</span>{/if}
</div>
