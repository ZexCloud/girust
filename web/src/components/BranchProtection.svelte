<script lang="ts">
  import Alert from './Alert.svelte';
  import Icon from './Icon.svelte';
  import { ApiError, api } from '../lib/api';
  import type { BranchRule } from '../lib/types';

  let { repoId }: { repoId: string } = $props();

  const base = $derived(`/repos/${encodeURIComponent(repoId)}/branch-protection`);
  let rules = $state<BranchRule[]>([]);
  let loaded = $state(false);
  let error = $state('');
  let busy = $state(false);
  let confirmDelete = $state('');

  const blank = () => ({
    pattern: '',
    restrict_pushes: false,
    block_force_push: true,
    block_deletion: true,
    required_approvals: 0,
    dismiss_stale: true,
    block_changes_requested: true,
    enforce_admins: false,
  });
  let form = $state(blank());

  async function load() {
    try {
      rules = (await api.request<BranchRule[]>('GET', base)) ?? [];
    } catch {
      error = 'The rules could not be loaded.';
    } finally {
      loaded = true;
    }
  }
  $effect(() => {
    void base;
    void load();
  });

  async function act(work: () => Promise<void>, what: string) {
    error = '';
    busy = true;
    try {
      await work();
    } catch (e) {
      error = e instanceof ApiError && e.status < 500 ? e.message : what;
    } finally {
      busy = false;
    }
  }

  const save = (e: SubmitEvent) => {
    e.preventDefault();
    return act(async () => {
      await api.request('PUT', base, { ...form, pattern: form.pattern.trim(), required_approvals: Number(form.required_approvals) || 0 });
      form = blank();
      await load();
    }, 'The rule could not be saved.');
  };
  const edit = (r: BranchRule) => {
    const { pattern, restrict_pushes, block_force_push, block_deletion, required_approvals, dismiss_stale, block_changes_requested, enforce_admins } = r;
    form = { pattern, restrict_pushes, block_force_push, block_deletion, required_approvals, dismiss_stale, block_changes_requested, enforce_admins };
  };
  const remove = (r: BranchRule) =>
    act(async () => {
      await api.request('DELETE', `${base}/${encodeURIComponent(r.id)}`);
      confirmDelete = '';
      await load();
    }, 'The rule could not be removed.');

  const summary = (r: BranchRule) =>
    [
      r.restrict_pushes ? 'pull requests only' : '',
      r.block_force_push ? 'no force pushes' : '',
      r.block_deletion ? 'no deleting' : '',
      r.required_approvals ? `${r.required_approvals} approval${r.required_approvals === 1 ? '' : 's'}` : '',
      r.enforce_admins ? 'applies to administrators' : '',
    ]
      .filter(Boolean)
      .join(' · ') || 'no restrictions';
</script>

<h2>Branch protection</h2>
<p class="muted">Rules for branches whose name matches a pattern: <code>main</code>, <code>release/*</code> (one level) or <code>**</code> (everything). Repository administrators are exempt unless a rule says otherwise. Merging a pull request is never a direct push.</p>
{#if error}<Alert message={error} />{/if}
<div class="box u-margin-bottom-2rem" data-testid="branch-rules">
  {#each rules as r (r.id)}
    <div class="box-row hook-row" data-testid="branch-rule">
      <div class="grow">
        <div class="hook-url"><code>{r.pattern}</code></div>
        <div class="muted">{summary(r)}</div>
      </div>
      <div class="row">
        <button class="btn small" type="button" onclick={() => edit(r)}>Edit</button>
        {#if confirmDelete === r.id}
          <button class="btn small danger" type="button" onclick={() => remove(r)} disabled={busy}>Confirm remove</button>
        {:else}
          <button class="btn small ghost" type="button" onclick={() => (confirmDelete = r.id)} aria-label={`Remove the rule for ${r.pattern}`}><Icon name="trash" size={14} /></button>
        {/if}
      </div>
    </div>
  {:else}
    {#if loaded}<div class="box-row muted">No rules yet: every branch can be pushed to, rewritten and deleted by anyone with write access.</div>{/if}
  {/each}
</div>
<form class="u-margin-bottom-2rem" onsubmit={save} aria-label="Branch protection rule">
  <div class="field">
    <label for="bp-pattern">Branch name pattern <span class="hint">(saving the same pattern again replaces its rule)</span></label>
    <input id="bp-pattern" bind:value={form.pattern} required maxlength="200" placeholder="main" spellcheck="false" />
  </div>
  <label class="check"><input type="checkbox" bind:checked={form.restrict_pushes} /> Changes only through pull requests (no direct pushes or web edits)</label>
  <label class="check"><input type="checkbox" bind:checked={form.block_force_push} /> Block force pushes</label>
  <label class="check"><input type="checkbox" bind:checked={form.block_deletion} /> Block deleting the branch</label>
  <div class="field">
    <label for="bp-approvals">Approvals needed to merge a pull request</label>
    <input id="bp-approvals" type="number" min="0" max="10" bind:value={form.required_approvals} />
    <span class="hint">Only approvals from people with write access count.</span>
  </div>
  <label class="check"><input type="checkbox" bind:checked={form.dismiss_stale} /> An approval stops counting when new commits are added</label>
  <label class="check"><input type="checkbox" bind:checked={form.block_changes_requested} /> “Changes requested” blocks the merge</label>
  <label class="check"><input type="checkbox" bind:checked={form.enforce_admins} /> Apply these rules to repository administrators too</label>
  <div class="u-margin-top-0p6rem">
    <button class="btn primary" type="submit" disabled={busy || !form.pattern.trim()}>Save rule</button>
  </div>
</form>
