<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import LabelChip from '../components/LabelChip.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { api } from '../lib/api';
  import { plural, timeAgo } from '../lib/format';
  import { lookupRepo } from '../lib/repo';
  import { link, navigate, router } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import { setTitle } from '../lib/title';
  import { type Kind, newThreadUrl, stateLook, threadUrl } from '../lib/tracker';
  import type { IssueList, Lookup } from '../lib/types';

  let { owner, name, kind }: { owner: string; name: string; kind: Kind } = $props();

  const query = $derived(new URLSearchParams(router.search));
  const filter = $derived(query.get('state') === 'closed' ? 'closed' : 'open');
  const q = $derived(query.get('q') ?? '');
  const labelFilter = $derived(query.get('label') ?? '');
  const assigneeFilter = $derived(query.get('assignee') ?? '');
  const page = $derived(Math.max(1, Number(query.get('page')) || 1));
  const noun = $derived(kind === 'issue' ? 'issue' : 'pull request');
  const nouns = $derived(kind === 'issue' ? 'Issues' : 'Pull requests');

  let info = $state<Lookup | null>(null);
  let list = $state<IssueList | null>(null);
  let loading = $state(true);
  let error = $state('');
  let search = $state('');

  $effect(() => setTitle(nouns, `${owner}/${name}`));
  $effect(() => {
    const [o, n] = [owner, name];
    lookupRepo(o, n)
      .then((l) => (info = l))
      .catch(() => (error = 'The repository could not be loaded.'))
      .finally(() => (loading = false));
  });
  $effect(() => {
    search = q;
  });

  $effect(() => {
    const [i, k, s, text, pg, lab, who] = [info, kind, filter, q, page, labelFilter, assigneeFilter];
    if (!i) return;
    const params = new URLSearchParams({ state: s, page: String(pg) });
    if (text) params.set('q', text);
    if (lab) params.set('label', lab);
    if (who) params.set('assignee', who);
    api
      .request<IssueList>('GET', `/repos/${encodeURIComponent(i.repo.id)}/${k === 'issue' ? 'issues' : 'pulls'}?${params}`)
      .then((l) => {
        list = l;
        error = '';
      })
      .catch(() => (error = `The ${noun}s could not be loaded.`));
  });

  function href(over: { state?: string; q?: string; page?: number; label?: string; assignee?: string }): string {
    const params = new URLSearchParams();
    const s = over.state ?? filter;
    const text = over.q ?? q;
    const pg = over.page ?? 1;
    if (s !== 'open') params.set('state', s);
    if (text) params.set('q', text);
    const lab = over.label ?? labelFilter;
    const who = over.assignee ?? assigneeFilter;
    if (lab) params.set('label', lab);
    if (who) params.set('assignee', who);
    if (pg > 1) params.set('page', String(pg));
    const qs = params.toString();
    return `${threadUrl(owner, name, kind)}${qs ? '?' + qs : ''}`;
  }

  function submitSearch(e: SubmitEvent) {
    e.preventDefault();
    navigate(href({ q: search.trim(), page: 1 }));
  }

  const canOpen = $derived(kind === 'issue' || !!info?.viewer.can_write);
</script>

<Page>
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if !info}
    <div class="empty"><h1>Repository not found</h1><p>This repository does not exist, or you cannot see it.</p></div>
  {:else}
    <RepoHeader {info} active={kind === 'issue' ? 'issues' : 'pulls'} />
    {#if error}<Alert message={error} />{/if}
    <div class="repo-toolbar">
      <form class="grow" onsubmit={submitSearch} role="search">
        <input type="search" bind:value={search} placeholder={`Search ${nouns.toLowerCase()}`} aria-label={`Search ${nouns.toLowerCase()}`} />
      </form>
      <a class="btn" href={`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/labels`} use:link><Icon name="tag" /> Labels</a>
      {#if session.user && canOpen}
        <a class="btn primary" href={newThreadUrl(owner, name, kind)} use:link data-testid="new-thread"><Icon name="plus" /> New {noun}</a>
      {:else if !session.user}
        <a class="btn" href={`/login?next=${encodeURIComponent(newThreadUrl(owner, name, kind))}`} use:link>Sign in to open {kind === 'issue' ? 'an' : 'a'} {noun}</a>
      {/if}
    </div>

    {#if labelFilter || assigneeFilter}
      <div class="filter-row" data-testid="active-filters">
        <span class="muted">Filtered by</span>
        {#if labelFilter}<a class="btn small" href={href({ label: '', page: 1 })} use:link>label: {labelFilter} <Icon name="x" size={12} /></a>{/if}
        {#if assigneeFilter}<a class="btn small" href={href({ assignee: '', page: 1 })} use:link>assignee: {assigneeFilter} <Icon name="x" size={12} /></a>{/if}
      </div>
    {/if}
    <div class="box" data-testid="thread-list">
      <div class="box-header list-tabs">
        <a href={href({ state: 'open', page: 1 })} use:link aria-current={filter === 'open' ? 'true' : undefined}><Icon name={kind === 'issue' ? 'issue' : 'pull'} size={14} /> <strong>{list?.counts.open ?? 0}</strong> Open</a>
        <a href={href({ state: 'closed', page: 1 })} use:link aria-current={filter === 'closed' ? 'true' : undefined}><Icon name="check" size={14} /> <strong>{list?.counts.closed ?? 0}</strong> Closed</a>
      </div>
      {#if list}
        {#each list.items as it (it.number)}
          {@const look = stateLook(kind, it.state)}
          <div class="thread-row">
            <span class={`st ${look.cls}`} title={it.state}><Icon name={look.icon} size={16} /></span>
            <div class="main">
              <div class="subject"><a href={threadUrl(owner, name, kind, it.number)} use:link>{it.title}</a>
                {#if it.labels.length}<span class="labels">{#each it.labels as l (l.name)}<a href={href({ label: l.name, page: 1 })} use:link><LabelChip label={l} /></a>{/each}</span>{/if}
              </div>
              <div class="sub">
                #{it.number}
                {it.state === 'merged' ? 'merged' : it.state === 'closed' ? 'closed' : 'opened'}
                <span title={it.state === 'open' ? it.created_at : (it.closed_at ?? it.updated_at)}>{timeAgo(it.state === 'open' ? it.created_at : (it.closed_at ?? it.updated_at))}</span>
                by <a href={`/${encodeURIComponent(it.author)}`} use:link>{it.author}</a>
                {#if kind === 'pull' && it.head_ref}· <code>{it.head_ref}</code> → <code>{it.base_ref}</code>{/if}
                {#if it.assignees.length}· assigned to {it.assignees.join(', ')}{/if}
              </div>
            </div>
            {#if it.comments}<a class="comment-count" href={threadUrl(owner, name, kind, it.number)} use:link aria-label={plural(it.comments, 'comment')}><Icon name="comment" size={14} /> {it.comments}</a>{/if}
          </div>
        {:else}
          <p class="empty">
            {#if q}Nothing matches “{q}”.{:else if filter === 'open'}No open {noun}s.{:else}No closed {noun}s.{/if}
          </p>
        {/each}
      {:else}
        <p class="loading">Loading…</p>
      {/if}
    </div>
    {#if list && (page > 1 || list.has_more)}
      <nav class="pager" aria-label="Pages">
        {#if page > 1}<a class="btn" href={href({ page: page - 1 })} use:link>Newer</a>{/if}
        {#if list.has_more}<a class="btn" href={href({ page: page + 1 })} use:link>Older</a>{/if}
      </nav>
    {/if}
  {/if}
</Page>
