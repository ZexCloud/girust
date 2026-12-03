<script lang="ts">
  import Alert from './Alert.svelte';
  import { ApiError, api } from '../lib/api';

  interface Key {
    id: string;
    title: string;
    key_type: string;
    fingerprint_sha256: string;
    created_at: string;
    last_used_at?: string;
    expires_at?: string;
    expired: boolean;
  }

  let keys = $state<Key[]>([]);
  let title = $state('');
  let pub = $state('');
  let err = $state('');
  let msg = $state('');

  const when = (t?: string) => (t ? new Date(t).toLocaleString() : 'never');

  async function load() {
    try {
      keys = (await api.page<Key>('/user/keys')).items;
    } catch {
      err = 'The SSH keys could not be loaded.';
    }
  }
  load();

  async function add(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    try {
      const body: Record<string, string> = { key: pub.trim() };
      if (title.trim()) body.title = title.trim();
      await api.request('POST', '/user/keys', body);
      title = pub = '';
      msg = 'SSH key added.';
      await load();
    } catch (x) {
      err =
        x instanceof ApiError && x.status >= 400 && x.status < 500 && x.status !== 401
          ? x.message
          : 'The SSH key could not be added.';
    }
  }

  async function remove(k: Key) {
    err = msg = '';
    try {
      await api.request('DELETE', `/user/keys/${encodeURIComponent(k.id)}`);
      msg = 'SSH key removed.';
      await load();
    } catch (x) {
      err = x instanceof ApiError && x.status === 403 ? x.message : 'The SSH key could not be removed.';
    }
  }
</script>

<section class="card" aria-labelledby="sshkeys">
  <h2 id="sshkeys">SSH keys</h2>
  {#if err}<Alert message={err} />{/if}
  {#if msg}<Alert kind="info" message={msg} />{/if}
  {#if keys.length === 0}
    <p class="empty">No SSH keys yet.</p>
  {:else}
    <ul class="repo-list" data-testid="key-list">
      {#each keys as k (k.id)}
        <li>
          <div class="row">
            <span>{k.title}</span>
            <span class="badge">{k.key_type}</span>
            {#if k.expired}<span class="badge">Expired</span>{/if}
            <button type="button" onclick={() => remove(k)} aria-label={`Remove SSH key ${k.title}`}>Remove</button>
          </div>
          <p class="repo-desc">
            <code>{k.fingerprint_sha256}</code><br />
            added {when(k.created_at)} · last used {when(k.last_used_at)}{k.expires_at ? ` · expires ${when(k.expires_at)}` : ''}
          </p>
        </li>
      {/each}
    </ul>
  {/if}
  <form onsubmit={add}>
    <div class="field">
      <label for="key-title">Title <span class="hint">(optional)</span></label>
      <input id="key-title" type="text" bind:value={title} maxlength="100" />
    </div>
    <div class="field">
      <label for="key-pub">Public key</label>
      <textarea id="key-pub" rows="3" bind:value={pub} required spellcheck="false" placeholder="ssh-ed25519 AAAA… comment"></textarea>
    </div>
    <button class="primary" type="submit">Add SSH key</button>
  </form>
</section>
