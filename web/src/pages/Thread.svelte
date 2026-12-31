<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Avatar from '../components/Avatar.svelte';
  import DiffView from '../components/DiffView.svelte';
  import Dropdown from '../components/Dropdown.svelte';
  import LabelChip from '../components/LabelChip.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { ApiError, api } from '../lib/api';
  import { firstLine, plural, shortSha, timeAgo } from '../lib/format';
  import { lookupRepo } from '../lib/repo';
  import { refreshUnread } from '../lib/notifications.svelte';
  import { link, navigate } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import ReportButton from '../components/ReportButton.svelte';
  import { setTitle } from '../lib/title';
  import { type Kind, stateLabel, stateLook, threadUrl } from '../lib/tracker';
  import type { Diff, DraftLineComment, Label, Lookup, PullCommits, Thread, TimelineEntry } from '../lib/types';

  let { owner, name, kind, number, tab = '' }: { owner: string; name: string; kind: Kind; number: number; tab?: string } = $props();

  let info = $state<Lookup | null>(null);
  let thread = $state<Thread | null>(null);
  let loading = $state(true);
  let error = $state('');
  let notice = $state('');
  let busy = $state(false);

  let draft = $state('');
  let editingTitle = $state(false);
  let titleDraft = $state('');
  let editingBody = $state(false);
  let bodyDraft = $state('');
  let editingComment = $state('');
  let commentDraft = $state('');
  let confirmDelete = $state('');

  // pull request extras, fetched when their tab is opened
  let diff = $state<Diff | null>(null);
  let commits = $state<PullCommits | null>(null);
  let tabError = $state('');
  let method = $state<'merge' | 'squash'>('merge');
  let deleteBranch = $state(false);

  // the review being written: a verdict, words, and line comments from the Files tab
  let drafts = $state<DraftLineComment[]>([]);
  let reviewState = $state<'commented' | 'approved' | 'changes_requested'>('commented');
  let reviewBody = $state('');
  const isAuthor = $derived(!!thread && !!session.user && thread.author === session.user.username);
  const reviewable = $derived(kind === 'pull' && !!thread?.rights.can_comment);
  const canVerdict = $derived(reviewable && thread?.state === 'open' && !isAuthor);
  const reviewReady = $derived(reviewState === 'approved' || !!reviewBody.trim() || drafts.length > 0);
  const submitReview = () =>
    act(async () => {
      await api.request('POST', `${apiBase}/reviews`, { state: reviewState, body: reviewBody, comments: drafts });
      drafts = [];
      reviewBody = '';
      reviewState = 'commented';
      await reload();
    }, 'The review could not be sent.');

  // the sidebar's pickers, loaded when first opened
  let allLabels = $state<Label[] | null>(null);
  let people = $state<string[] | null>(null);

  const noun = $derived(kind === 'issue' ? 'issue' : 'pull request');
  const repoId = $derived(info ? encodeURIComponent(info.repo.id) : '');
  const apiBase = $derived(`/repos/${repoId}/${kind === 'issue' ? 'issues' : 'pulls'}/${number}`);
  const base = $derived(`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`);

  function fail(e: unknown, what: string): string {
    return e instanceof ApiError && e.status !== 401 && e.status < 500 ? e.message : what;
  }

  async function reload() {
    if (!info) return;
    thread = await api.request<Thread>('GET', apiBase);
  }

  $effect(() => {
    const [o, n] = [owner, name];
    (async () => {
      try {
        info = await lookupRepo(o, n);
        if (info) {
          await reload();
          // opening it read its notification
          void refreshUnread();
        }
      } catch (e) {
        if (e instanceof ApiError && e.status === 404) {
          // "#12" always links to /issues/12: if that number is a pull request, go there (and back)
          const other = kind === 'issue' ? 'pull' : 'issue';
          const there = await api.request('GET', `/repos/${encodeURIComponent(info!.repo.id)}/${other === 'issue' ? 'issues' : 'pulls'}/${number}`).catch(() => null);
          if (there) {
            navigate(threadUrl(o, n, other, number), true);
            return;
          }
        } else error = `This ${noun} could not be loaded.`;
      } finally {
        loading = false;
      }
    })();
  });
  $effect(() => {
    if (thread) setTitle(`${thread.title} · #${thread.number}`, `${owner}/${name}`);
  });

  // the commits and files tabs
  $effect(() => {
    const [t, which] = [thread, tab];
    tabError = '';
    if (!t || kind !== 'pull') return;
    if (which === 'files' && !diff) {
      api
        .request<Diff>('GET', `${apiBase}/diff`)
        .then((d) => (diff = d))
        .catch((e) => (tabError = fail(e, 'The changes could not be loaded.')));
    } else if (which === 'commits' && !commits) {
      api
        .request<PullCommits>('GET', `${apiBase}/commits`)
        .then((c) => (commits = c))
        .catch((e) => (tabError = fail(e, 'The commits could not be loaded.')));
    }
  });

  async function act(work: () => Promise<void>, what: string) {
    error = '';
    notice = '';
    busy = true;
    try {
      await work();
    } catch (e) {
      error = fail(e, what);
    } finally {
      busy = false;
    }
  }

  const saveTitle = () =>
    act(async () => {
      await api.request('PATCH', apiBase, { title: titleDraft });
      editingTitle = false;
      await reload();
    }, 'The title could not be saved.');

  const saveBody = () =>
    act(async () => {
      await api.request('PATCH', apiBase, { body: bodyDraft });
      editingBody = false;
      await reload();
    }, 'The description could not be saved.');

  const postComment = (alsoClose: boolean | null) =>
    act(async () => {
      if (draft.trim()) {
        await api.request('POST', `${apiBase}/comments`, { body: draft });
        draft = '';
      }
      if (alsoClose !== null) await api.request('PATCH', apiBase, { state: alsoClose ? 'closed' : 'open' });
      await reload();
      // a close or reopen changes the counts in the header
      if (alsoClose !== null && info) info = await lookupRepo(owner, name);
    }, 'That could not be saved.');

  const saveComment = (id: string) =>
    act(async () => {
      await api.request('PATCH', `/repos/${repoId}/comments/${encodeURIComponent(id)}`, { body: commentDraft });
      editingComment = '';
      await reload();
    }, 'The comment could not be saved.');

  const removeComment = (id: string) =>
    act(async () => {
      await api.request('DELETE', `/repos/${repoId}/comments/${encodeURIComponent(id)}`);
      confirmDelete = '';
      await reload();
    }, 'The comment could not be deleted.');

  const merge = () =>
    act(async () => {
      await api.request('POST', `${apiBase}/merge`, { method, delete_branch: deleteBranch });
      await reload();
      info = await lookupRepo(owner, name);
      diff = null;
      commits = null;
      notice = 'Merged.';
    }, 'It could not be merged.');

  async function loadLabels() {
    if (!allLabels) allLabels = (await api.request<Label[]>('GET', `/repos/${repoId}/labels`).catch(() => [])) ?? [];
  }
  async function loadPeople() {
    if (!people) people = (await api.request<string[]>('GET', `/repos/${repoId}/assignable`).catch(() => [])) ?? [];
  }
  const toggleLabel = (n: string) =>
    act(async () => {
      const have = thread!.labels.map((l) => l.name);
      const next = have.some((h) => h.toLowerCase() === n.toLowerCase()) ? have.filter((h) => h.toLowerCase() !== n.toLowerCase()) : [...have, n];
      await api.request('PUT', `${apiBase}/labels`, { labels: next });
      await reload();
    }, 'The labels could not be saved.');
  const toggleAssignee = (n: string) =>
    act(async () => {
      const have = thread!.assignees;
      const next = have.includes(n) ? have.filter((h) => h !== n) : [...have, n];
      await api.request('PUT', `${apiBase}/assignees`, { users: next });
      await reload();
    }, 'The assignees could not be saved.');

  const edited = (c: TimelineEntry) => new Date(c.updated_at).getTime() - new Date(c.created_at).getTime() > 2000;
  const look = $derived(thread ? stateLook(kind, thread.state) : null);
  const mergeNote = $derived.by(() => {
    const p = thread?.pull;
    if (!p) return null;
    if (!p.head_exists) return { ok: false, text: `The branch ${thread?.head_ref} no longer exists.` };
    if (!p.base_exists) return { ok: false, text: `The branch ${thread?.base_ref} no longer exists.` };
    if (p.ahead === 0) return { ok: false, text: 'There is nothing to merge: the base branch already has every commit of this branch.' };
    if (p.mergeable === false) return { ok: false, text: 'This branch has conflicts with the base branch that must be resolved first.' };
    return { ok: true, text: 'This branch has no conflicts with the base branch.' };
  });
</script>

<Page>
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if !info}
    <div class="empty"><h1>Repository not found</h1><p>This repository does not exist, or you cannot see it.</p></div>
  {:else if !thread}
    <RepoHeader {info} active={kind === 'issue' ? 'issues' : 'pulls'} />
    <div class="empty" data-testid="not-found"><h1>{kind === 'issue' ? 'Issue' : 'Pull request'} not found</h1><p>There is no {noun} #{number} here.</p></div>
  {:else}
    <RepoHeader {info} active={kind === 'issue' ? 'issues' : 'pulls'} />
    {#if error}<Alert message={error} />{/if}
    {#if notice}<p class="notice" role="status">{notice}</p>{/if}

    <div class="thread-head">
      {#if editingTitle}
        <form class="title-edit" onsubmit={(e) => { e.preventDefault(); saveTitle(); }}>
          <input type="text" bind:value={titleDraft} maxlength="200" aria-label="Title" required />
          <button class="btn primary" type="submit" disabled={busy || !titleDraft.trim()}>Save</button>
          <button class="btn" type="button" onclick={() => (editingTitle = false)}>Cancel</button>
        </form>
      {:else}
        <h1 data-testid="thread-title">{thread.title} <span class="muted">#{thread.number}</span></h1>
        {#if thread.rights.can_edit}
          <button class="btn small" type="button" onclick={() => { titleDraft = thread!.title; editingTitle = true; }}>Edit</button>
        {/if}
        {#if session.user && !isAuthor && info}
          <ReportButton kind="issue" repoId={info.repo.id} number={thread.number} what={`${info.owner.name}/${info.repo.name}#${thread.number}`} />
        {/if}
      {/if}
    </div>
    <div class="thread-meta">
      {#if look}<span class={`state-pill ${look.cls}`} data-testid="thread-state"><Icon name={look.icon} size={14} /> {stateLabel(thread.state)}</span>{/if}
      <span>
        <a href={`/${encodeURIComponent(thread.author)}`} use:link><strong>{thread.author}</strong></a>
        {#if kind === 'pull'}
          {thread.state === 'merged' ? 'merged' : 'wants to merge'}
          <code>{thread.pull?.head_repo ? `${thread.pull.head_repo.split('/')[0]}:` : ''}{thread.head_ref}</code> into <code>{thread.base_ref}</code>
        {:else}
          opened this issue <span title={thread.created_at}>{timeAgo(thread.created_at)}</span>
        {/if}
        · {plural(thread.comments, 'comment')}
      </span>
    </div>

    {#if kind === 'pull'}
      <nav class="tabnav u-margin-bottom-1rem" aria-label="Pull request">
        <a href={threadUrl(owner, name, 'pull', number)} use:link aria-current={!tab ? 'page' : undefined}><Icon name="comment" /> Conversation</a>
        <a href={threadUrl(owner, name, 'pull', number, 'commits')} use:link aria-current={tab === 'commits' ? 'page' : undefined}><Icon name="commit" /> Commits {#if thread.pull}<span class="counter">{thread.pull.ahead}</span>{/if}</a>
        <a href={threadUrl(owner, name, 'pull', number, 'files')} use:link aria-current={tab === 'files' ? 'page' : undefined}><Icon name="file" /> Files changed</a>
      </nav>
    {/if}

    {#if kind === 'pull' && tab === 'files'}
      {#if tabError}<Alert message={tabError} />{:else if diff}<DiffView patch={diff.patch} stats={diff.stats} review={{ comments: thread.line_comments ?? [], drafts, canComment: reviewable && thread.state === 'open', onadd: (d) => (drafts = [...drafts, d]), onremove: (i) => (drafts = drafts.filter((_, k) => k !== i)) }} />{:else}<p class="loading">Loading…</p>{/if}
    {:else if kind === 'pull' && tab === 'commits'}
      {#if tabError}<Alert message={tabError} />{:else if commits}
        <div class="box" data-testid="pull-commits">
          {#each commits.commits as c (c.sha)}
            <div class="commit-row">
              <Avatar name={c.author.name} size={28} />
              <div class="main">
                <div class="subject"><a href={`${base}/commit/${c.sha}`} use:link>{firstLine(c.message)}</a></div>
                <div class="sub"><strong>{c.author.name}</strong> committed <span title={c.author.date}>{timeAgo(c.author.date)}</span></div>
              </div>
              <a class="sha-chip" href={`${base}/commit/${c.sha}`} use:link>{shortSha(c.sha)}</a>
            </div>
          {:else}
            <p class="empty">No commits: the base branch already has everything.</p>
          {/each}
        </div>
        {#if commits.truncated}<p class="muted">Only the first commits are listed.</p>{/if}
      {:else}<p class="loading">Loading…</p>{/if}
    {:else}
      <div class="thread-layout">
      <div class="thread">
        <!-- the description is the first entry; its HTML is the server's sanitised rendering (src/markdown.rs) -->
        <div class="comment-card" data-testid="thread-body">
          <div class="comment-head">
            <Avatar name={thread.author} size={22} />
            <span><strong>{thread.author}</strong> opened this {noun} <span title={thread.created_at}>{timeAgo(thread.created_at)}</span></span>
            {#if thread.rights.can_edit && !editingBody}
              <button class="btn small ghost push" type="button" onclick={() => { bodyDraft = thread!.body; editingBody = true; }}>Edit</button>
            {/if}
          </div>
          <div class="comment-body">
            {#if editingBody}
              <form onsubmit={(e) => { e.preventDefault(); saveBody(); }}>
                <textarea bind:value={bodyDraft} rows="8" maxlength="65536" aria-label="Description"></textarea>
                <div class="row">
                  <button class="btn primary" type="submit" disabled={busy}>Save</button>
                  <button class="btn" type="button" onclick={() => (editingBody = false)}>Cancel</button>
                </div>
              </form>
            {:else if thread.body_html}
              <div class="markdown">{@html thread.body_html}</div>
            {:else if thread.body}
              <pre class="readme">{thread.body}</pre>
            {:else}
              <p class="muted">No description provided.</p>
            {/if}
          </div>
        </div>

        {#each thread.timeline as c (c.id)}
          {#if c.event === 'comment'}
            <div class="comment-card" data-testid="comment" id={`c-${c.id}`}>
              <div class="comment-head">
                <Avatar name={c.author} size={22} />
                <span><strong>{c.author}</strong> commented <span title={c.created_at}>{timeAgo(c.created_at)}</span>{#if edited(c)} <span class="muted">· edited</span>{/if}</span>
                {#if c.can_edit && editingComment !== c.id}
                  <span class="push row">
                    <button class="btn small ghost" type="button" onclick={() => { commentDraft = c.body; editingComment = c.id; }}>Edit</button>
                    {#if confirmDelete === c.id}
                      <button class="btn small danger" type="button" onclick={() => removeComment(c.id)} disabled={busy}>Confirm delete</button>
                    {:else}
                      <button class="btn small ghost" type="button" onclick={() => (confirmDelete = c.id)} aria-label="Delete comment"><Icon name="trash" size={14} /></button>
                    {/if}
                  </span>
                {/if}
              </div>
              <div class="comment-body">
                {#if editingComment === c.id}
                  <form onsubmit={(e) => { e.preventDefault(); saveComment(c.id); }}>
                    <textarea bind:value={commentDraft} rows="6" maxlength="65536" aria-label="Edit comment"></textarea>
                    <div class="row">
                      <button class="btn primary" type="submit" disabled={busy || !commentDraft.trim()}>Update comment</button>
                      <button class="btn" type="button" onclick={() => (editingComment = '')}>Cancel</button>
                    </div>
                  </form>
                {:else if c.body_html}
                  <div class="markdown">{@html c.body_html}</div>
                {:else}
                  <pre class="readme">{c.body}</pre>
                {/if}
              </div>
            </div>
          {:else if c.event === 'review'}
            <div class="comment-card review" data-testid="review" id={`c-${c.id}`}>
              <div class="comment-head">
                <Avatar name={c.author} size={22} />
                <span>
                  <strong>{c.author}</strong>
                  {c.review_state === 'approved' ? 'approved these changes' : c.review_state === 'changes_requested' ? 'asked for changes' : 'reviewed'}
                  <span title={c.created_at}>{timeAgo(c.created_at)}</span>
                  {#if c.outdated}<span class="badge" title="The branch has new commits since this review">outdated</span>{/if}
                </span>
                <span class={`badge review-${c.review_state}`}>{c.review_state === 'approved' ? 'Approved' : c.review_state === 'changes_requested' ? 'Changes requested' : 'Commented'}</span>
              </div>
              {#if c.body_html || c.line_comments?.length}
                <div class="comment-body">
                  {#if c.body_html}<div class="markdown">{@html c.body_html}</div>{/if}
                  {#each c.line_comments ?? [] as lc (lc.id)}
                    <div class="review-line">
                      <a href={threadUrl(owner, name, 'pull', number, 'files')} use:link><code>{lc.path}:{lc.line}{lc.side === 'old' ? ' (removed line)' : ''}</code></a>
                      <div class="markdown">{@html lc.body_html}</div>
                    </div>
                  {/each}
                </div>
              {/if}
            </div>
          {:else}
            <div class="event" data-testid="event">
              <Icon name={c.event === 'merged' ? 'merge' : c.event === 'closed' ? 'x' : 'issue'} size={14} />
              <span><strong>{c.author}</strong> {c.event} this <span title={c.created_at}>{timeAgo(c.created_at)}</span></span>
            </div>
          {/if}
        {/each}

        {#if kind === 'pull' && thread.pull}
          {#if thread.state === 'merged'}
            <div class="merge-box merged" data-testid="merge-box">
              <Icon name="merge" size={18} />
              <div>
                <strong>Merged{thread.merged_by ? ` by ${thread.merged_by}` : ''}</strong>
                {#if thread.merge_sha}<div class="muted">as <a class="sha-chip" href={`${base}/commit/${thread.merge_sha}`} use:link>{shortSha(thread.merge_sha)}</a> on <code>{thread.base_ref}</code></div>{/if}
              </div>
            </div>
          {:else if thread.state === 'open' && mergeNote}
            <div class={`merge-box ${mergeNote.ok ? 'ok' : 'blocked'}`} data-testid="merge-box">
              <Icon name={mergeNote.ok ? 'check' : 'alert'} size={18} />
              <div>
                <strong data-testid="merge-status">{mergeNote.text}</strong>
                {#if thread.reviews?.approved_by.length}<div class="muted" data-testid="approved-by"><Icon name="check" size={14} /> Approved by {thread.reviews.approved_by.join(', ')}</div>{/if}
                {#if thread.reviews?.changes_requested_by.length}<div class="muted review-warn" data-testid="changes-requested-by"><Icon name="alert" size={14} /> Changes requested by {thread.reviews.changes_requested_by.join(', ')}.{thread.merge_gate?.blocked ? '' : ' You can still merge.'}</div>{/if}
                {#if thread.merge_gate?.blocked}
                  <div class="review-warn" data-testid="gate-blocked"><Icon name="alert" size={14} /> Branch protection: {thread.merge_gate.blocked}.{thread.merge_gate.can_bypass ? ' As an administrator you can merge anyway.' : ''}</div>
                {:else if thread.merge_gate && thread.merge_gate.required_approvals > 0}
                  <div class="muted" data-testid="gate-ok"><Icon name="check" size={14} /> {thread.merge_gate.approvals} of {thread.merge_gate.required_approvals} required approvals.</div>
                {/if}
                {#if thread.pull.behind}<div class="muted">The base branch has {plural(thread.pull.behind, 'newer commit')}.</div>{/if}
                {#if thread.rights.can_merge && mergeNote.ok && (!thread.merge_gate?.blocked || thread.merge_gate.can_bypass)}
                  <div class="row u-margin-top-0p6rem">
                    <select bind:value={method} aria-label="Merge method">
                      <option value="merge">Create a merge commit</option>
                      <option value="squash">Squash and merge</option>
                    </select>
                    {#if !thread.pull.head_repo}<label class="check"><input type="checkbox" bind:checked={deleteBranch} /> Delete the branch afterwards</label>{/if}
                    <button class="btn primary" type="button" onclick={merge} disabled={busy} data-testid="merge-button"><Icon name="merge" /> {thread.merge_gate?.blocked ? 'Merge anyway' : 'Merge pull request'}</button>
                  </div>
                {/if}
              </div>
            </div>
          {/if}
        {/if}

        {#if reviewable && session.user}
          <form class="comment-card new" onsubmit={(e) => { e.preventDefault(); submitReview(); }} data-testid="review-form">
            <div class="comment-head"><Avatar name={session.user.username} size={22} /><strong>Review</strong></div>
            <div class="comment-body">
              <textarea bind:value={reviewBody} rows="3" maxlength="65536" placeholder="Summary of your review (Markdown)" aria-label="Review summary"></textarea>
              {#if drafts.length}
                <p class="muted" data-testid="draft-count">{plural(drafts.length, 'line comment')} will be sent with this review (see Files changed).</p>
              {/if}
              <div class="row">
                <label class="check"><input type="radio" bind:group={reviewState} value="commented" /> Comment</label>
                {#if canVerdict}
                  <label class="check"><input type="radio" bind:group={reviewState} value="approved" /> Approve</label>
                  <label class="check"><input type="radio" bind:group={reviewState} value="changes_requested" /> Request changes</label>
                {/if}
                <button class="btn primary push" type="submit" disabled={busy || !reviewReady}>Submit review</button>
              </div>
            </div>
          </form>
        {/if}

        {#if thread.rights.can_comment && session.user}
          <form class="comment-card new" onsubmit={(e) => { e.preventDefault(); postComment(null); }}>
            <div class="comment-head"><Avatar name={session.user.username} size={22} /><strong>Add a comment</strong></div>
            <div class="comment-body">
              <textarea bind:value={draft} rows="5" maxlength="65536" placeholder="Leave a comment (Markdown)" aria-label="Comment"></textarea>
              <div class="row">
                {#if thread.rights.can_close && thread.state !== 'merged'}
                  {#if thread.state === 'open'}
                    <button class="btn" type="button" onclick={() => postComment(true)} disabled={busy} data-testid="close-button">{draft.trim() ? 'Close with comment' : kind === 'pull' ? 'Close pull request' : 'Close issue'}</button>
                  {:else}
                    <button class="btn" type="button" onclick={() => postComment(false)} disabled={busy} data-testid="reopen-button">{draft.trim() ? 'Reopen with comment' : 'Reopen'}</button>
                  {/if}
                {/if}
                <button class="btn primary" type="submit" disabled={busy || !draft.trim()}>Comment</button>
              </div>
            </div>
          </form>
        {:else if !session.user}
          <p class="muted"><a href={`/login?next=${encodeURIComponent(threadUrl(owner, name, kind, number))}`} use:link>Sign in</a> to join the conversation.</p>
        {/if}
      </div>
      <aside class="thread-side" aria-label="Details">
        <div data-testid="side-labels">
          <h3>
            Labels
            {#if thread.rights.can_label}
              <Dropdown align="right" onopen={loadLabels}>
                {#snippet trigger(open, toggle)}<button class="btn small ghost" type="button" aria-expanded={open} onclick={toggle} aria-label="Edit labels"><Icon name="sliders" size={14} /></button>{/snippet}
                {#snippet children()}
                  <div class="menu-head">Apply labels</div>
                  {#each allLabels ?? [] as l (l.id)}
                    <label class="pick-row"><input type="checkbox" checked={thread!.labels.some((x) => x.name.toLowerCase() === l.name.toLowerCase())} onchange={() => toggleLabel(l.name)} /> <LabelChip label={l} /></label>
                  {:else}
                    <p class="muted u-padding-0p6rem">No labels yet. <a href={`${base}/labels`} use:link>Create some</a>.</p>
                  {/each}
                {/snippet}
              </Dropdown>
            {/if}
          </h3>
          <div class="chips">
            {#each thread.labels as l (l.name)}<LabelChip label={l} />{:else}<span class="muted">None yet</span>{/each}
          </div>
        </div>
        <div data-testid="side-assignees">
          <h3>
            Assignees
            {#if thread.rights.can_triage}
              <Dropdown align="right" onopen={loadPeople}>
                {#snippet trigger(open, toggle)}<button class="btn small ghost" type="button" aria-expanded={open} onclick={toggle} aria-label="Edit assignees"><Icon name="sliders" size={14} /></button>{/snippet}
                {#snippet children()}
                  <div class="menu-head">Assign people</div>
                  {#each people ?? [] as n (n)}
                    <label class="pick-row"><input type="checkbox" checked={thread!.assignees.includes(n)} onchange={() => toggleAssignee(n)} /> {n}</label>
                  {/each}
                {/snippet}
              </Dropdown>
            {/if}
          </h3>
          <div class="chips">
            {#each thread.assignees as a (a)}<a href={`/${encodeURIComponent(a)}`} use:link>{a}</a>{:else}<span class="muted">Nobody</span>{/each}
          </div>
        </div>
      </aside>
      </div>
    {/if}
  {/if}
</Page>