<script lang="ts">
  import Alert from './Alert.svelte';
  import Icon from './Icon.svelte';
  import { ApiError, api } from '../lib/api';
  import type { Lookup } from '../lib/types';

  let { info }: { info: Lookup } = $props();
  let open = $state(false);
  let reason = $state('');
  let busy = $state(false);
  let error = $state('');

  async function run(fn: () => Promise<unknown>) {
    error = '';
    busy = true;
    try {
      await fn();
      location.reload();
    } catch (err) {
      error = err instanceof ApiError && err.status < 500 ? err.message : 'That did not work. Try again.';
      busy = false;
    }
  }
  const takeDown = (e: SubmitEvent) => {
    e.preventDefault();
    void run(() => api.request('POST', `/admin/repos/${encodeURIComponent(info.repo.id)}/takedown`, { reason: reason.trim() }));
  };
  const restore = () => run(() => api.request('DELETE', `/admin/repos/${encodeURIComponent(info.repo.id)}/takedown`));
</script>

{#if info.takedown}
  <button class="btn small" type="button" disabled={busy} onclick={restore} data-testid="restore-repo"><Icon name="check" size={14} /> Restore repository</button>
{:else}
  <span class="report-wrap">
    <button class="btn small" type="button" aria-expanded={open} onclick={() => (open = !open)} data-testid="takedown-open"><Icon name="shield" size={14} /> Take down</button>
    {#if open}
      <form class="report-pop box" onsubmit={takeDown} data-testid="takedown-form">
        <div class="box-body">
          <p class="u-margin-0"><strong>Switch off {info.owner.name}/{info.repo.name}</strong></p>
          <p class="muted">Nobody can read it or push to it, the owner included. The data is kept and you can restore it.</p>
          {#if error}<Alert message={error} />{/if}
          <div class="field">
            <label for="td-reason">Reason (the owner is shown this)</label>
            <input id="td-reason" type="text" maxlength="500" bind:value={reason} required />
          </div>
          <div class="row">
            <button class="btn danger small" type="submit" disabled={busy}>Take it down</button>
            <button class="btn small" type="button" onclick={() => (open = false)}>Cancel</button>
          </div>
        </div>
      </form>
    {/if}
  </span>
{/if}
