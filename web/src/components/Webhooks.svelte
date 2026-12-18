<script lang="ts">
  import Alert from './Alert.svelte';
  import Icon from './Icon.svelte';
  import { ApiError, api } from '../lib/api';
  import { timeAgo } from '../lib/format';

  let { repoId }: { repoId: string } = $props();

  interface Hook {
    id: string;
    url: string;
    events: string[];
    active: boolean;
    has_secret: boolean;
    created_at: string;
  }
  interface Delivery {
    id: string;
    event: string;
    status: number | null;
    error: string;
    duration_ms: number;
    created_at: string;
  }

  const EVENTS: { value: string; label: string }[] = [
    { value: 'push', label: 'Pushes' },
    { value: 'issues', label: 'Issues' },
    { value: 'pull_request', label: 'Pull requests' },
    { value: 'issue_comment', label: 'Comments' },
    { value: 'pull_request_review', label: 'Reviews' },
  ];
  const label = (e: string) => EVENTS.find((x) => x.value === e)?.label ?? e;

  const base = $derived(`/repos/${encodeURIComponent(repoId)}/hooks`);
  let hooks = $state<Hook[]>([]);
  let loaded = $state(false);
  let error = $state('');
  let busy = $state(false);

  let url = $state('');
  let secret = $state('');
  let chosen = $state<Record<string, boolean>>({ push: true, issues: true, pull_request: true });

  let open = $state('');
  let log = $state<Delivery[]>([]);
  let confirmDelete = $state('');
  let testNote = $state<Record<string, string>>({});

  function fail(e: unknown, what: string): string {
    return e instanceof ApiError && e.status !== 401 && e.status < 500 ? e.message : what;
  }

  async function load() {
    try {
      hooks = (await api.request<Hook[]>('GET', base)) ?? [];
    } catch (e) {
      error = fail(e, 'The webhooks could not be loaded.');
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
      error = fail(e, what);
    } finally {
      busy = false;
    }
  }

  const add = (e: SubmitEvent) => {
    e.preventDefault();
    return act(async () => {
      const events = Object.keys(chosen).filter((k) => chosen[k]);
      await api.request('POST', base, { url: url.trim(), secret, events });
      url = '';
      secret = '';
      await load();
    }, 'The webhook could not be added.');
  };
  const toggle = (h: Hook) =>
    act(async () => {
      await api.request('PATCH', `${base}/${encodeURIComponent(h.id)}`, { active: !h.active });
      await load();
    }, 'The webhook could not be changed.');
  const remove = (h: Hook) =>
    act(async () => {
      await api.request('DELETE', `${base}/${encodeURIComponent(h.id)}`);
      confirmDelete = '';
      await load();
    }, 'The webhook could not be removed.');
  const test = (h: Hook) =>
    act(async () => {
      const d = await api.request<Delivery | null>('POST', `${base}/${encodeURIComponent(h.id)}/ping`);
      testNote[h.id] = d ? (d.status ? `Answered ${d.status}${d.error ? `: ${d.error}` : ''}` : d.error || 'No answer') : 'No answer';
      if (open === h.id) await showLog(h.id);
    }, 'The test could not be sent.');
  async function showLog(id: string) {
    log = (await api.request<Delivery[]>('GET', `${base}/${encodeURIComponent(id)}/deliveries`).catch(() => [])) ?? [];
  }
  async function toggleLog(id: string) {
    open = open === id ? '' : id;
    if (open) await showLog(id);
  }
</script>

<h2>Webhooks</h2>
<p class="muted">This server calls a web address when something happens here. Each request is signed with your secret (<code>X-Girust-Signature-256</code>, HMAC-SHA256 of the body). It tries once, with no retries, and it will not call addresses on private networks.</p>
{#if error}<Alert message={error} />{/if}
<div class="box u-margin-bottom-2rem" data-testid="webhooks">
  {#each hooks as h (h.id)}
    <div class="box-row hook-row" data-testid="webhook">
      <div class="grow">
        <div class="hook-url"><code>{h.url}</code> {#if !h.active}<span class="badge">off</span>{/if} {#if h.has_secret}<span class="badge">signed</span>{/if}</div>
        <div class="muted">{h.events.map(label).join(', ')}</div>
        {#if testNote[h.id]}<div class="muted" data-testid="hook-test">{testNote[h.id]}</div>{/if}
      </div>
      <div class="row">
        <button class="btn small" type="button" onclick={() => test(h)} disabled={busy}>Send test</button>
        <button class="btn small" type="button" onclick={() => toggle(h)} disabled={busy}>{h.active ? 'Turn off' : 'Turn on'}</button>
        <button class="btn small ghost" type="button" onclick={() => toggleLog(h.id)} aria-expanded={open === h.id}>Deliveries</button>
        {#if confirmDelete === h.id}
          <button class="btn small danger" type="button" onclick={() => remove(h)} disabled={busy}>Confirm remove</button>
        {:else}
          <button class="btn small ghost" type="button" onclick={() => (confirmDelete = h.id)} aria-label={`Remove webhook ${h.url}`}><Icon name="trash" size={14} /></button>
        {/if}
      </div>
    </div>
    {#if open === h.id}
      <div class="hook-log" data-testid="deliveries">
        {#each log as d (d.id)}
          <div class="muted"><code>{d.event}</code> · {d.status ?? 'no answer'}{d.error ? ` · ${d.error}` : ''} · {d.duration_ms} ms · {timeAgo(d.created_at)}</div>
        {:else}
          <div class="muted">Nothing sent yet.</div>
        {/each}
      </div>
    {/if}
  {:else}
    {#if loaded}<div class="box-row muted">No webhooks yet.</div>{/if}
  {/each}
</div>
<form class="u-margin-bottom-2rem" onsubmit={add} aria-label="Add webhook">
  <div class="field">
    <label for="hook-url">Payload URL</label>
    <input id="hook-url" type="url" bind:value={url} required maxlength="2000" placeholder="https://example.org/hooks/girust" />
  </div>
  <div class="field">
    <label for="hook-secret">Secret <span class="hint">(optional; it cannot be read back)</span></label>
    <input id="hook-secret" type="password" bind:value={secret} maxlength="256" autocomplete="new-password" />
  </div>
  <fieldset class="field">
    <legend>Events</legend>
    {#each EVENTS as ev (ev.value)}
      <label class="check"><input type="checkbox" bind:checked={chosen[ev.value]} /> {ev.label}</label>
    {/each}
  </fieldset>
  <button class="btn primary" type="submit" disabled={busy || !url.trim() || !Object.values(chosen).some(Boolean)}>Add webhook</button>
</form>
