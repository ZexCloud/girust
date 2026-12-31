<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import { ApiError, api } from '../lib/api';
  import { link } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';

  setTitle('Forgot your password');

  let email = $state('');
  let sent = $state(false);
  let error = $state('');
  let busy = $state(false);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    busy = true;
    try {
      await api.request('POST', '/auth/password-reset/request', { email: email.trim() });
      sent = true;
    } catch (err) {
      error =
        err instanceof ApiError && err.status === 501
          ? "This server can't send email, so it can't reset passwords by mail. Ask the administrator."
          : err instanceof ApiError && err.status === 429
            ? 'Too many attempts. Wait a little and try again.'
            : 'Something went wrong. Try again.';
    } finally {
      busy = false;
    }
  }
</script>

<section class="card narrow">
  <div class="center mb-1"><img src="/favicon.svg" alt="" width="48" height="48" /></div>
  <h1 class="center signin-title">Forgot your password?</h1>
  {#if sent}
    <Alert kind="info" message="If an account has that email address, we have sent it a link to choose a new password. It works for an hour. If you don't see anything, check your spam folder." />
    <p class="center"><a href="/login" use:link>Back to sign in</a></p>
  {:else}
    <p class="muted">Enter the email address of your account and we will send you a link to choose a new password.</p>
    {#if error}<Alert message={error} />{/if}
    <form onsubmit={submit}>
      <div class="field">
        <label for="fp-email">Email</label>
        <input id="fp-email" type="email" bind:value={email} required autocomplete="email" />
      </div>
      <button class="btn primary w-full" type="submit" disabled={busy}>{busy ? 'Sending…' : 'Send the link'}</button>
    </form>
    <p class="center signup-foot"><a href="/login" use:link>Back to sign in</a></p>
  {/if}
</section>
