<script lang="ts">
  import Alert from './Alert.svelte';
  import { ApiError, api } from '../lib/api';

  interface Status {
    enabled: boolean;
    setup_pending: boolean;
    token_protection: boolean;
    recovery_codes_remaining: number;
  }

  let status = $state<Status | null>(null);
  let err = $state('');
  let msg = $state('');

  let password = $state('');
  let code = $state('');
  let keep = $state(false);
  let setup = $state<{ secret: string; otpauth_uri: string } | null>(null);
  let codes = $state<string[]>([]);
  let mode = $state<'none' | 'disable' | 'regen' | 'tokens'>('none');

  const fail = (e: unknown, fallback: string) =>
    e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 401 ? e.message : fallback;

  async function load() {
    try {
      status = await api.request<Status>('GET', '/user/2fa');
    } catch {
      err = 'The two-factor status could not be loaded.';
    }
  }
  load();

  function reset() {
    password = code = '';
    mode = 'none';
  }

  async function start(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    try {
      setup = await api.request('POST', '/user/2fa/setup', { password });
      password = '';
    } catch (x) {
      err = fail(x, 'Two-factor setup could not be started.');
    }
  }

  async function enable(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    try {
      const r = await api.request<{ recovery_codes: string[] }>('POST', '/user/2fa/enable', {
        code: code.trim(),
        keep_existing_credentials: keep,
      });
      codes = r.recovery_codes;
      setup = null;
      code = '';
      msg = 'Two-factor is on. Save the recovery codes below: they are shown only once.';
      await load();
    } catch (x) {
      err = fail(x, 'The code was not accepted.');
    }
  }

  async function disable(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    try {
      await api.request('POST', '/user/2fa/disable', { password, code: code.trim() });
      codes = [];
      reset();
      msg = 'Two-factor is off.';
      await load();
    } catch (x) {
      err = fail(x, 'Two-factor could not be switched off.');
    }
  }

  async function tokenPolicy(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    const on = !status?.token_protection;
    try {
      await api.request('PUT', '/user/2fa/token-policy', { password, code: code.trim(), require_otp_for_tokens: on });
      reset();
      msg = on ? 'API tokens now need a code to unlock.' : 'API tokens no longer need a code.';
      await load();
    } catch (x) {
      err = fail(x, 'Token protection could not be changed.');
    }
  }

  async function regen(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    try {
      const r = await api.request<{ recovery_codes: string[] }>('POST', '/user/2fa/recovery-codes', {
        password,
        code: code.trim(),
      });
      codes = r.recovery_codes;
      reset();
      msg = 'New recovery codes: the old ones no longer work.';
      await load();
    } catch (x) {
      err = fail(x, 'The recovery codes could not be replaced.');
    }
  }
</script>

<section class="card" aria-labelledby="twofactor">
  <h2 id="twofactor">Two-factor authentication</h2>
  {#if err}<Alert message={err} />{/if}
  {#if msg}<Alert kind="info" message={msg} />{/if}

  {#if codes.length}
    <p>Recovery codes (each works once):</p>
    <pre data-testid="recovery-codes">{codes.join('\n')}</pre>
    <button type="button" onclick={() => (codes = [])}>I have saved them</button>
  {/if}

  {#if !status}
    <p class="loading">Loading…</p>
  {:else if !status.enabled && !setup}
    <p>Two-factor is off. Turning it on asks for a code from an authenticator app at every sign-in.</p>
    <form onsubmit={start}>
      <div class="field">
        <label for="tf-pw">Password</label>
        <input id="tf-pw" type="password" bind:value={password} required autocomplete="current-password" />
      </div>
      <button class="primary" type="submit">Set up two-factor</button>
    </form>
  {:else if setup}
    <p>Add this key to your authenticator app (type it in, or use the link on a phone), then enter the 6-digit code it shows.</p>
    <p>Key: <code data-testid="tf-secret">{setup.secret}</code></p>
    <p><a href={setup.otpauth_uri}>Open in an authenticator app</a></p>
    <form onsubmit={enable}>
      <div class="field">
        <label for="tf-code">Code from the app</label>
        <input id="tf-code" type="text" inputmode="numeric" autocomplete="one-time-code" bind:value={code} required />
      </div>
      <div class="field">
        <label class="check">
          <input type="checkbox" bind:checked={keep} /> Keep my existing API tokens and SSH keys (otherwise they are revoked)
        </label>
      </div>
      <button class="primary" type="submit">Turn on two-factor</button>
    </form>
  {:else}
    <p>Two-factor is on. {status.recovery_codes_remaining} recovery codes left.</p>
    {#if mode === 'none'}
      <div class="row">
        <button type="button" onclick={() => (mode = 'regen')}>Replace recovery codes</button>
        <button type="button" onclick={() => (mode = 'tokens')}>
          {status.token_protection ? 'Stop protecting API tokens' : 'Protect API tokens'}
        </button>
        <button type="button" onclick={() => (mode = 'disable')}>Turn off</button>
      </div>
      <p class="hint" data-testid="token-protection">
        API token protection is {status.token_protection ? 'on: tokens must be unlocked with a code' : 'off'}.
      </p>
    {:else}
      <form onsubmit={mode === 'disable' ? disable : mode === 'tokens' ? tokenPolicy : regen}>
        <div class="field">
          <label for="tf-pw2">Password</label>
          <input id="tf-pw2" type="password" bind:value={password} required autocomplete="current-password" />
        </div>
        <div class="field">
          <label for="tf-code2">App code or recovery code</label>
          <input id="tf-code2" type="text" bind:value={code} required autocomplete="one-time-code" />
        </div>
        <button class="primary" type="submit">{mode === 'disable' ? 'Turn off two-factor' : mode === 'tokens' ? 'Confirm' : 'Replace recovery codes'}</button>
        <button type="button" onclick={reset}>Cancel</button>
      </form>
    {/if}
  {/if}
</section>
