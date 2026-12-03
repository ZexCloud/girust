<script lang="ts">
  import Alert from './Alert.svelte';
  import { ApiError, api } from '../lib/api';
  import { createPasskey, passkeysSupported } from '../lib/passkey';

  interface Passkey {
    id: string;
    name: string;
    created_at: string;
    last_used_at?: string;
  }

  let list = $state<Passkey[]>([]);
  let name = $state('');
  let password = $state('');
  let err = $state('');
  let msg = $state('');
  const supported = passkeysSupported();

  const when = (t?: string) => (t ? new Date(t).toLocaleString() : 'never');

  async function load() {
    try {
      list = (await api.request<Passkey[]>('GET', '/user/passkeys')) ?? [];
    } catch {
      err = 'The passkeys could not be loaded.';
    }
  }
  load();

  async function add(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    try {
      const start = await api.request<{ registration_id: string; options: unknown }>(
        'POST',
        '/user/passkeys/register/start',
        { password, name: name.trim() || undefined },
      );
      password = '';
      const credential = await createPasskey(start.options);
      await api.request('POST', '/user/passkeys/register/finish', {
        registration_id: start.registration_id,
        credential,
      });
      name = '';
      msg = 'Passkey added.';
      await load();
    } catch (x) {
      err =
        x instanceof ApiError && x.status === 501
          ? 'This server has no passkeys set up (it needs an https public address).'
          : x instanceof ApiError && x.status >= 400 && x.status < 500 && x.status !== 401
            ? x.message
            : 'The passkey could not be added.';
    }
  }

  async function remove(p: Passkey) {
    err = msg = '';
    try {
      await api.request('DELETE', `/user/passkeys/${encodeURIComponent(p.id)}`);
      msg = 'Passkey removed.';
      await load();
    } catch (x) {
      err = x instanceof ApiError && x.status === 403 ? x.message : 'The passkey could not be removed.';
    }
  }
</script>

<section class="card" aria-labelledby="passkeys">
  <h2 id="passkeys">Passkeys</h2>
  {#if err}<Alert message={err} />{/if}
  {#if msg}<Alert kind="info" message={msg} />{/if}
  {#if list.length === 0}
    <p class="empty">No passkeys yet.</p>
  {:else}
    <ul class="repo-list" data-testid="passkey-list">
      {#each list as p (p.id)}
        <li>
          <div class="row">
            <span>{p.name}</span>
            <button type="button" onclick={() => remove(p)} aria-label={`Remove passkey ${p.name}`}>Remove</button>
          </div>
          <p class="repo-desc">added {when(p.created_at)} · last used {when(p.last_used_at)}</p>
        </li>
      {/each}
    </ul>
  {/if}
  {#if supported}
    <form onsubmit={add}>
      <div class="field">
        <label for="pk-name">Name <span class="hint">(optional)</span></label>
        <input id="pk-name" type="text" bind:value={name} maxlength="60" />
      </div>
      <div class="field">
        <label for="pk-pw">Password</label>
        <input id="pk-pw" type="password" bind:value={password} required autocomplete="current-password" />
      </div>
      <button class="primary" type="submit">Add a passkey</button>
    </form>
  {:else}
    <p class="hint">This browser cannot create passkeys.</p>
  {/if}
</section>
