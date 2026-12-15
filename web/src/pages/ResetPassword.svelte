<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import { ApiError, api } from '../lib/api';
  import { link, router } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  import { takeToken } from '../lib/urltoken';

  setTitle('Choose a new password');

  // the token leaves the address bar at once
  const token = takeToken(router.search, (url) => history.replaceState(null, '', url), '/reset-password');

  let password = $state('');
  let again = $state('');
  let error = $state('');
  let done = $state(false);
  let expired = $state(false);
  let busy = $state(false);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    if (password !== again) {
      error = 'The two passwords are not the same.';
      return;
    }
    busy = true;
    try {
      await api.request('POST', '/auth/password-reset', { token, new_password: password });
      done = true;
    } catch (err) {
      if (err instanceof ApiError && err.status === 400 && /token/i.test(err.message)) expired = true;
      else if (err instanceof ApiError && err.status >= 400 && err.status < 500) error = err.message;
      else error = 'Something went wrong. Try again.';
    } finally {
      busy = false;
    }
  }
</script>

<section class="card narrow">
  <div class="center mb-1"><img src="/favicon.svg" alt="" width="48" height="48" /></div>
  <h1 class="center signin-title">Choose a new password</h1>
  {#if done}
    <Alert kind="info" message="Your password is changed. Every device was signed out." />
    <p class="center"><a class="btn primary" href="/login" use:link>Sign in</a></p>
  {:else if !token || expired}
    <Alert message="This link is not valid any more. It may have been used already, or it expired." />
    <p class="center"><a href="/forgot-password" use:link>Send me a new link</a></p>
  {:else}
    {#if error}<Alert message={error} />{/if}
    <form onsubmit={submit}>
      <div class="field">
        <label for="rp-pw">New password</label>
        <input id="rp-pw" type="password" bind:value={password} required minlength="8" autocomplete="new-password" />
        <div class="hint">At least 8 characters.</div>
      </div>
      <div class="field">
        <label for="rp-pw2">New password again</label>
        <input id="rp-pw2" type="password" bind:value={again} required autocomplete="new-password" />
      </div>
      <button class="btn primary w-full" type="submit" disabled={busy}>{busy ? 'Saving…' : 'Change password'}</button>
    </form>
  {/if}
</section>
