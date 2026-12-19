<script lang="ts">
  import Alert from './Alert.svelte';
  import Icon from './Icon.svelte';
  import { ApiError, api } from '../lib/api';
  import { dateTime, timeAgo } from '../lib/format';
  import { link } from '../lib/router.svelte';
  import type { Report, Takedown } from '../lib/types';

  type Mode = 'takedown' | 'suspend' | 'dismiss' | 'handled' | 'delete';
  const STATUSES = ['open', 'actioned', 'dismissed'] as const;
  const REASONS: Record<string, string> = {
    spam: 'Spam',
    abuse: 'Abuse',
    illegal: 'Illegal content',
    malware: 'Malware or scam',
    copyright: 'Copyright',
    other: 'Other',
  };

  let status = $state<(typeof STATUSES)[number]>('open');
  let reports = $state<Report[]>([]);
  let openCount = $state(0);
  let takedowns = $state<Takedown[]>([]);
  let loading = $state(true);
  let err = $state('');
  let msg = $state('');
  // the report being acted on, what is being done, and the words that go with it
  let acting = $state<{ id: string; mode: Mode } | null>(null);
  let text = $state('');
  let busy = $state(false);

  const fail = (e: unknown, fallback: string) =>
    e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 401 ? e.message : fallback;

  async function load() {
    try {
      const d = await api.request<{ reports: Report[]; open: number }>('GET', `/admin/reports?status=${status}`);
      reports = d.reports;
      openCount = d.open;
      takedowns = await api.request<Takedown[]>('GET', '/admin/takedowns');
    } catch (e) {
      err = fail(e, 'The reports could not be loaded.');
    } finally {
      loading = false;
    }
  }
  load();

  function start(r: Report, mode: Mode) {
    acting = { id: r.id, mode };
    text = mode === 'takedown' ? REASONS[r.reason] ?? '' : '';
    err = msg = '';
  }

  async function close(r: Report, how: 'actioned' | 'dismissed', note: string) {
    await api.request('POST', `/admin/reports/${encodeURIComponent(r.id)}/resolve`, { status: how, note });
  }

  async function run(r: Report) {
    if (!acting) return;
    err = msg = '';
    busy = true;
    const note = text.trim();
    try {
      if (acting.mode === 'takedown' && r.repo_id) {
        await api.request('POST', `/admin/repos/${encodeURIComponent(r.repo_id)}/takedown`, { reason: note });
        await close(r, 'actioned', `Repository taken down: ${note}`);
        msg = `${r.label} was taken down.`;
      } else if (acting.mode === 'suspend' && r.user_id) {
        await api.request('PATCH', `/admin/users/${encodeURIComponent(r.user_id)}`, { is_active: false, suspend_reason: note });
        await close(r, 'actioned', `Account suspended: ${note}`);
        msg = `${r.label} was suspended.`;
      } else if (acting.mode === 'dismiss') {
        await close(r, 'dismissed', note);
        msg = 'Report dismissed.';
      } else if (acting.mode === 'handled') {
        await close(r, 'actioned', note);
        msg = 'Report closed.';
      }
      acting = null;
      await load();
    } catch (e) {
      err = fail(e, 'That did not work.');
    } finally {
      busy = false;
    }
  }

  async function restore(t: Takedown) {
    err = msg = '';
    try {
      await api.request('DELETE', `/admin/repos/${encodeURIComponent(t.repo_id)}/takedown`);
      msg = `${t.repo} is back.`;
      await load();
    } catch (e) {
      err = fail(e, 'It could not be restored.');
    }
  }

  let deleting = $state('');
  async function destroy(t: Takedown) {
    err = msg = '';
    try {
      await api.request('DELETE', `/admin/repos/${encodeURIComponent(t.repo_id)}`);
      msg = `${t.repo} was deleted.`;
      deleting = '';
      await load();
    } catch (e) {
      err = fail(e, 'It could not be deleted.');
    }
  }

  const canTakeDown = (r: Report) => !!r.repo_id && r.kind !== 'user';
</script>

<div class="box" aria-labelledby="reports" data-testid="moderation">
  <div class="box-header">
    <Icon name="alert" /><h2 id="reports">Reports</h2>
    {#if openCount}<span class="counter" data-testid="open-reports">{openCount}</span>{/if}
    <span class="push seg">
      {#each STATUSES as s (s)}
        <button class="seg-btn" type="button" aria-pressed={status === s} onclick={() => { status = s; load(); }}>{s === 'open' ? 'Open' : s === 'actioned' ? 'Handled' : 'Dismissed'}</button>
      {/each}
    </span>
  </div>
  {#if err}<div class="box-body"><Alert message={err} /></div>{/if}
  {#if msg}<div class="box-body"><Alert kind="info" message={msg} /></div>{/if}
  <ul class="mod-list" data-testid="report-list">
    {#each reports as r (r.id)}
      <li class="mod-item" data-testid="report">
        <div class="row">
          <span class="badge bad">{REASONS[r.reason] ?? r.reason}</span>
          <a href={r.path} use:link><strong>{r.label}</strong></a>
          <span class="hint u-margin-0">reported by {r.reporter || 'someone who left'} · <span title={dateTime(r.created_at)}>{timeAgo(r.created_at)}</span></span>
        </div>
        {#if r.details}<p class="mod-details">{r.details}</p>{/if}
        {#if r.status !== 'open'}
          <p class="hint u-margin-0">{r.status === 'actioned' ? 'Handled' : 'Dismissed'}{r.resolved_by ? ` by ${r.resolved_by}` : ''}{r.note ? `: ${r.note}` : ''}</p>
        {:else if acting?.id === r.id}
          <form class="mod-act" onsubmit={(e) => { e.preventDefault(); run(r); }}>
            <input
              type="text"
              maxlength="500"
              bind:value={text}
              required={acting.mode === 'takedown' || acting.mode === 'suspend'}
              aria-label={acting.mode === 'takedown' ? 'Reason shown to the owner' : acting.mode === 'suspend' ? 'Reason shown to them' : 'Note (optional)'}
              placeholder={acting.mode === 'takedown' || acting.mode === 'suspend' ? 'Reason (they are shown it)' : 'Note (optional)'}
            />
            <button class="btn small" class:danger={acting.mode === 'takedown' || acting.mode === 'suspend'} type="submit" disabled={busy}>
              {acting.mode === 'takedown' ? 'Take it down' : acting.mode === 'suspend' ? 'Suspend' : acting.mode === 'dismiss' ? 'Dismiss' : 'Close'}
            </button>
            <button class="btn small" type="button" onclick={() => (acting = null)}>Cancel</button>
          </form>
        {:else}
          <div class="mod-act">
            {#if canTakeDown(r)}<button class="btn small" type="button" onclick={() => start(r, 'takedown')}>Take down the repository</button>{/if}
            {#if r.kind === 'user'}<button class="btn small" type="button" onclick={() => start(r, 'suspend')}>Suspend the account</button>{/if}
            <button class="btn small" type="button" onclick={() => start(r, 'handled')}>Mark as handled</button>
            <button class="btn small" type="button" onclick={() => start(r, 'dismiss')}>Dismiss</button>
          </div>
        {/if}
      </li>
    {:else}
      <li class="empty u-display-block">{loading ? 'Loading…' : status === 'open' ? 'Nothing to look at.' : 'Nothing here.'}</li>
    {/each}
  </ul>
  {#if takedowns.length}
    <div class="box-header"><Icon name="lock" /><h2>Disabled repositories</h2><span class="counter">{takedowns.length}</span></div>
    <ul class="mod-list" data-testid="takedown-list">
      {#each takedowns as t (t.repo_id)}
        <li class="mod-item">
          <div class="row">
            <a href={`/${t.repo}`} use:link><strong>{t.repo}</strong></a>
            <span class="hint u-margin-0">{t.taken_by ? `by ${t.taken_by} · ` : ''}{timeAgo(t.taken_at)}</span>
          </div>
          <p class="mod-details">{t.reason}</p>
          <div class="mod-act">
            <button class="btn small" type="button" onclick={() => restore(t)}>Restore {t.repo}</button>
            {#if deleting === t.repo_id}
              <span>Delete {t.repo} and all its data?</span>
              <button class="btn small danger" type="button" onclick={() => destroy(t)}>Delete forever</button>
              <button class="btn small" type="button" onclick={() => (deleting = '')}>Cancel</button>
            {:else}
              <button class="btn small" type="button" onclick={() => (deleting = t.repo_id)}>Delete…</button>
            {/if}
          </div>
        </li>
      {/each}
    </ul>
  {/if}
</div>
