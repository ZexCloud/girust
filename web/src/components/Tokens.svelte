<script lang="ts">
  import Alert from './Alert.svelte';
  import { ApiError, api } from '../lib/api';
  import { session } from '../lib/session.svelte';

  interface Tok {
    id: string;
    name: string;
    created_at: string;
    expires_at?: string;
    last_used_at?: string;
    expired: boolean;
  }

  let tokens = $state<Tok[]>([]);
  let name = $state('');
  let days = $state('90');
  let err = $state('');
  let msg = $state('');
  let fresh = $state<{ name: string; secret: string } | null>(null);
  let copied = $state(false);

  const when = (t?: string) => (t ? new Date(t).toLocaleDateString() : 'never');
  // the clipboard API only exists on https and localhost; otherwise the user selects the text
  const canCopy = typeof navigator !== 'undefined' && !!navigator.clipboard && window.isSecureContext;

  async function load() {
    try {
      tokens = (await api.request<Tok[]>('GET', '/user/tokens')) ?? [];
    } catch {
      err = 'The access tokens could not be loaded.';
    }
  }
  load();

  async function create(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    copied = false;
    try {
      const body: Record<string, unknown> = { name: name.trim() };
      if (days !== 'never') body.expires_in_days = Number(days);
      const r = await api.request<Tok & { secret: string }>('POST', '/user/tokens', body);
      fresh = { name: r.name, secret: r.secret };
      name = '';
      await load();
    } catch (x) {
      err =
        x instanceof ApiError && x.status >= 400 && x.status < 500 && x.status !== 401
          ? x.message
          : 'The token could not be created.';
    }
  }

  async function revoke(t: Tok) {
    err = msg = '';
    try {
      await api.request('DELETE', `/user/tokens/${encodeURIComponent(t.id)}`);
      msg = `Token "${t.name}" revoked.`;
      await load();
    } catch {
      err = 'The token could not be revoked.';
    }
  }

  async function copy() {
    if (!fresh) return;
    try {
      await navigator.clipboard.writeText(fresh.secret);
      copied = true;
    } catch {
      copied = false;
    }
  }

  const user = $derived(session.user?.username ?? 'USER');
</script>

<section class="card" aria-labelledby="tokens">
  <h2 id="tokens">Access tokens</h2>
  <p class="hint">
    A token lets <code>git</code> and scripts act as you. Git over http uses the user name <code>x-token</code> and the
    token as the password. Treat it like a password: it is shown only once.
  </p>
  {#if err}<Alert message={err} />{/if}
  {#if msg}<Alert kind="info" message={msg} />{/if}

  {#if fresh}
    <div class="alert info" role="status">
      <strong>Your new token "{fresh.name}"</strong> (copy it now, it will not be shown again):
      <input
        class="secret"
        type="text"
        readonly
        value={fresh.secret}
        aria-label="New token"
        data-testid="new-token"
        onfocus={(e) => (e.currentTarget as HTMLInputElement).select()}
      />
      <div class="row">
        {#if canCopy}<button type="button" onclick={copy}>{copied ? 'Copied' : 'Copy'}</button>{/if}
        <button type="button" onclick={() => (fresh = null)}>I have saved it</button>
      </div>
      <p class="hint">
        Use it with git:
        <code>git remote add origin {location.origin}/git/{user}/REPO</code> and, when git asks for credentials, user name
        <code>x-token</code> and this token as the password.
      </p>
    </div>
  {/if}

  {#if tokens.length === 0}
    <p class="empty">No access tokens yet.</p>
  {:else}
    <ul class="repo-list" data-testid="token-list">
      {#each tokens as t (t.id)}
        <li>
          <div class="row">
            <strong>{t.name || 'Unnamed token'}</strong>
            {#if t.expired}<span class="badge">Expired</span>{/if}
            <button type="button" onclick={() => revoke(t)} aria-label={`Revoke token ${t.name || 'unnamed'}`}>Revoke</button>
          </div>
          <p class="repo-desc">
            created {when(t.created_at)} · {t.expires_at ? `expires ${when(t.expires_at)}` : 'never expires'} · last used {when(t.last_used_at)}
          </p>
        </li>
      {/each}
    </ul>
  {/if}

  <form onsubmit={create}>
    <div class="field">
      <label for="tok-name">Name</label>
      <input id="tok-name" type="text" bind:value={name} required maxlength="60" placeholder="laptop" />
    </div>
    <div class="field">
      <label for="tok-days">Expires</label>
      <select id="tok-days" bind:value={days}>
        <option value="30">in 30 days</option>
        <option value="90">in 90 days</option>
        <option value="365">in a year</option>
        <option value="never">never</option>
      </select>
    </div>
    <button class="primary" type="submit">Generate token</button>
  </form>
</section>
