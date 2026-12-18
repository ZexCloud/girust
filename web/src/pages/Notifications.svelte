<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import { api } from '../lib/api';
  import { timeAgo } from '../lib/format';
  import { refreshUnread } from '../lib/notifications.svelte';
  import { link } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  import { stateLook, threadUrl } from '../lib/tracker';
  import type { NotificationItem, NotificationList } from '../lib/types';

  let items = $state<NotificationItem[]>([]);
  let unread = $state(0);
  let hasMore = $state(false);
  let page = $state(0);
  let onlyUnread = $state(false);
  let loading = $state(true);
  let error = $state('');
  $effect(() => setTitle('Notifications'));

  const reasons: Record<string, string> = {
    mention: 'mentioned you',
    assigned: 'assigned to you',
    author: 'you opened it',
    participating: 'you took part',
    owner: 'your repository',
  };

  async function load(reset = true) {
    if (reset) page = 0;
    loading = true;
    error = '';
    try {
      const r = await api.request<NotificationList>('GET', `/notifications?page=${page}${onlyUnread ? '&unread=true' : ''}`);
      items = reset ? r.items : [...items, ...r.items];
      unread = r.unread;
      hasMore = r.has_more;
    } catch {
      error = 'Your notifications could not be loaded.';
    } finally {
      loading = false;
    }
  }
  $effect(() => {
    void onlyUnread;
    void load();
  });

  async function readAll() {
    try {
      await api.request('POST', '/notifications/read-all');
      await load();
      void refreshUnread();
    } catch {
      error = 'They could not be marked as read.';
    }
  }
  async function more() {
    page += 1;
    await load(false);
  }
  // opening one marks it read on the server; keep the bell honest meanwhile
  function opened(n: NotificationItem) {
    n.read = true;
    unread = Math.max(0, unread - 1);
  }
</script>

<Page width="tight">
  <div class="page-head">
    <Icon name="bell" size={22} /><h1>Notifications</h1>
    <span class="push row">
      <label class="check"><input type="checkbox" bind:checked={onlyUnread} /> Unread only</label>
      <button class="btn small" type="button" onclick={readAll} disabled={!unread} data-testid="read-all">Mark all as read</button>
    </span>
  </div>
  {#if error}<Alert message={error} />{/if}
  <div class="box" data-testid="notification-list">
    {#each items as n (n.id)}
      {@const look = stateLook(n.kind, n.state)}
      <div class={`notify-row ${n.read ? '' : 'unread'}`} data-testid="notification">
        <span class="dot" aria-label={n.read ? 'read' : 'unread'}></span>
        <span class={`state-pill ${look.cls}`}><Icon name={look.icon} size={14} /></span>
        <div class="what">
          <a class="title" href={threadUrl(n.owner, n.repo, n.kind, n.number)} use:link onclick={() => opened(n)}>{n.title}</a>
          <div class="muted">{n.owner}/{n.repo}#{n.number} · {n.actor} {n.summary} · {reasons[n.reason] ?? n.reason} · {timeAgo(n.updated_at)}</div>
        </div>
      </div>
    {:else}
      {#if !loading}<p class="empty">{onlyUnread ? 'Nothing unread.' : 'Nothing yet.'}</p>{/if}
    {/each}
  </div>
  {#if hasMore}<button class="btn" type="button" onclick={more} disabled={loading}>Show more</button>{/if}
</Page>
