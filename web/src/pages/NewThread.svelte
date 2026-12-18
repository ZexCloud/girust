<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import LabelChip from '../components/LabelChip.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { ApiError, api } from '../lib/api';
  import { plural } from '../lib/format';
  import { lookupRepo } from '../lib/repo';
  import { link, navigate } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  import { type Kind, threadUrl } from '../lib/tracker';
  import type { Fork, Label, Lookup, Ref } from '../lib/types';

  let { owner, name, kind }: { owner: string; name: string; kind: Kind } = $props();

  let info = $state<Lookup | null>(null);
  let loading = $state(true);
  let title = $state('');
  let body = $state('');
  let error = $state('');
  let busy = $state(false);

  // pull requests: the two branches, and what the pair looks like
  let branches = $state<string[]>([]);
  let base = $state('');
  let head = $state('');
  let ahead = $state<number | null>(null);
  // forks of this repository the viewer can push to; '' means a branch of this repository
  let myForks = $state<Fork[]>([]);
  let headRepo = $state('');
  let headBranches = $state<string[]>([]);
  // labels the opener may start the thread with (writers always; others unless the repository says no)
  let labels = $state<Label[]>([]);
  let chosen = $state<string[]>([]);
  const canLabel = $derived(labels.length > 0);
  const canWrite = $derived(!!info?.viewer.can_write);
  const forkChosen = $derived(myForks.find((f) => f.id === headRepo));

  const noun = $derived(kind === 'issue' ? 'issue' : 'pull request');
  $effect(() => setTitle(`New ${noun}`, `${owner}/${name}`));

  $effect(() => {
    const [o, n] = [owner, name];
    lookupRepo(o, n)
      .then(async (l) => {
        info = l;
        if (l) loadLabels(l);
        if (l && kind === 'pull') {
          const refs = (await api.request<Ref[]>('GET', `/repos/${encodeURIComponent(l.repo.id)}/refs`)) ?? [];
          branches = refs.filter((r) => r.type === 'branch').map((r) => r.name);
          base = l.default_branch ?? branches[0] ?? '';
          head = branches.find((b) => b !== base) ?? '';
          myForks = ((await api.request<Fork[]>('GET', `/repos/${encodeURIComponent(l.repo.id)}/forks`).catch(() => [])) ?? []).filter((f) => f.can_write);
          // someone who cannot push here proposes from their fork
          if (!l.viewer.can_write && myForks.length) headRepo = myForks[0]!.id;
        }
      })
      .catch(() => (error = 'The repository could not be loaded.'))
      .finally(() => (loading = false));
  });

  async function loadLabels(l: Lookup) {
    const id = encodeURIComponent(l.repo.id);
    const policy = l.viewer.can_write ? 'writers-ok' : ((await api.request<{ policy: string }>('GET', `/repos/${id}/label-policy`).catch(() => null))?.policy ?? '');
    if (policy === 'author' || policy === 'writers-ok') labels = (await api.request<Label[]>('GET', `/repos/${id}/labels`).catch(() => [])) ?? [];
  }

  function toggle(name: string) {
    chosen = chosen.includes(name) ? chosen.filter((n) => n !== name) : [...chosen, name];
  }

  // the head repository's branches
  $effect(() => {
    const id = headRepo;
    if (!id) {
      headBranches = branches;
      return;
    }
    api
      .request<Ref[]>('GET', `/repos/${encodeURIComponent(id)}/refs`)
      .then((refs) => {
        if (headRepo !== id) return;
        headBranches = (refs ?? []).filter((r) => r.type === 'branch').map((r) => r.name);
        head = headBranches[0] ?? '';
      })
      .catch(() => (headBranches = []));
  });

  // how far the head is ahead of the base, so a pointless request is visible before it is sent
  $effect(() => {
    const [i, b, h] = [info, base, head];
    ahead = null;
    if (kind !== 'pull' || !i || !b || !h || headRepo || b === h) return;
    api
      .request<{ ahead_by: number }>('GET', `/repos/${encodeURIComponent(i.repo.id)}/compare/${encodeURIComponent(b)}...${encodeURIComponent(h)}?limit=1`)
      .then((c) => {
        if (base === b && head === h) ahead = c?.ahead_by ?? null;
      })
      .catch(() => {});
  });

  async function create(e: SubmitEvent) {
    e.preventDefault();
    if (!info) return;
    error = '';
    busy = true;
    try {
      const payload: Record<string, unknown> = { title: title.trim(), body, labels: chosen };
      if (kind === 'pull') Object.assign(payload, { base, head }, headRepo ? { head_repo: headRepo } : {});
      const made = await api.request<{ number: number }>('POST', `/repos/${encodeURIComponent(info.repo.id)}/${kind === 'issue' ? 'issues' : 'pulls'}`, payload);
      navigate(threadUrl(owner, name, kind, made.number));
    } catch (err) {
      error = err instanceof ApiError && err.status !== 401 && err.status < 500 ? err.message : `The ${noun} could not be created.`;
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
    <RepoHeader {info} active={kind === 'issue' ? 'issues' : 'pulls'} />
    <div class="page-head"><Icon name={kind === 'issue' ? 'issue' : 'pull'} size={22} /><h1>New {noun}</h1></div>
    {#if kind === 'pull' && !canWrite && !myForks.length}
      <p class="muted" data-testid="needs-fork">You cannot push to this repository. <a href={`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/fork`} use:link>Fork it</a> to propose changes, then open the pull request from your fork.</p>
    {:else if kind === 'pull' && canWrite && !myForks.length && branches.length < 2}
      <p class="muted">A pull request needs two branches. Push a branch with your changes first.</p>
    {:else}
      {#if error}<Alert message={error} />{/if}
      <form onsubmit={create}>
        {#if kind === 'pull'}
          <div class="row u-align-items-flex-end_margin-bottom-1rem" data-testid="branch-pair">
            <label>Merge into (base)
              <select bind:value={base}>{#each branches as b (b)}<option value={b}>{b}</option>{/each}</select>
            </label>
            {#if myForks.length}
              <label>from repository
                <select bind:value={headRepo} data-testid="head-repo">
                  {#if canWrite}<option value="">{info.owner.name}/{info.repo.name}</option>{/if}
                  {#each myForks as f (f.id)}<option value={f.id}>{f.owner}/{f.name}</option>{/each}
                </select>
              </label>
            {/if}
            <label>from (head)
              <select bind:value={head}>{#each headBranches as b (b)}<option value={b}>{b}</option>{/each}</select>
            </label>
          </div>
          {#if base === head && !headRepo}
            <p class="muted">Choose two different branches.</p>
          {:else if ahead === 0}
            <p class="muted" data-testid="nothing-to-merge"><code>{head}</code> has nothing that <code>{base}</code> lacks, so there is nothing to merge.</p>
          {:else if ahead}
            <p class="muted"><code>{head}</code> is {plural(ahead, 'commit')} ahead of <code>{base}</code>.</p>
          {/if}
        {/if}
        <label>Title
          <input type="text" bind:value={title} maxlength="200" required autocomplete="off" />
        </label>
        <label>Description <span class="muted">(Markdown)</span>
          <textarea bind:value={body} rows="10" maxlength="65536"></textarea>
        </label>
        {#if canLabel}
          <fieldset class="new-labels" data-testid="new-labels">
            <legend>Labels</legend>
            {#each labels as l (l.id)}
              <label class="pick-row"><input type="checkbox" checked={chosen.includes(l.name)} onchange={() => toggle(l.name)} /> <LabelChip label={l} /></label>
            {/each}
          </fieldset>
        {/if}
        <div class="row">
          <button class="btn primary" type="submit" disabled={busy || !title.trim() || (kind === 'pull' && ((base === head && !headRepo) || ahead === 0 || (!canWrite && !myForks.length)))}>Create {noun}</button>
          <a class="btn" href={threadUrl(owner, name, kind)} use:link>Cancel</a>
        </div>
      </form>
    {/if}
  {/if}
</Page>
