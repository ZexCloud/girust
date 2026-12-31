<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import { ApiError } from '../lib/api';
  import { instance } from '../lib/instance.svelte';
  import { link } from '../lib/router.svelte';
  import { resendConfirmation, signUp } from '../lib/session.svelte';
  import { setTitle } from '../lib/title';

  setTitle('Create an account');

  let username = $state('');
  let email = $state('');
  let displayName = $state('');
  let password = $state('');
  let again = $state('');
  let error = $state('');
  let busy = $state(false);
  // set when the address must be confirmed before the account can be used
  let pendingEmail = $state('');
  let resendMsg = $state('');

  async function resend() {
    resendMsg = '';
    try {
      const r = await resendConfirmation(username.trim().toLowerCase(), password);
      resendMsg = r === 'already' ? 'Your address is already confirmed. You can sign in.' : "We sent the link again. If you don't see anything, check your spam folder.";
    } catch (err) {
      resendMsg = err instanceof ApiError && err.status === 429 ? 'Too many mails for this account. Try again later.' : 'The link could not be sent. Try again later.';
    }
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    if (password !== again) {
      error = 'The two passwords are not the same.';
      return;
    }
    busy = true;
    try {
      // no navigation here: once the session is set, App.svelte sends the new user on
      const r = await signUp({ username: username.trim(), email: email.trim(), password, display_name: displayName.trim() });
      if (r.verificationRequired) pendingEmail = r.email;
    } catch (err) {
      if (err instanceof ApiError && err.code === 'signup_disabled') {
        instance.signupOpen = false;
      } else if (err instanceof ApiError && err.status === 429) {
        error = 'Too many sign-ups from here. Try again later.';
      } else if (err instanceof ApiError && err.status >= 400 && err.status < 500) {
        error = err.message;
      } else {
        error = 'Signing up failed. Try again.';
      }
    } finally {
      busy = false;
    }
  }
</script>

<section class="card narrow">
  <div class="center mb-1"><img src="/favicon.svg" alt="" width="48" height="48" /></div>
  <h1 class="center signin-title">Create your account</h1>

  {#if pendingEmail}
    <Alert kind="info" message={`We sent a confirmation link to ${pendingEmail}. Open it to finish creating your account, then sign in. If you don't see anything, check your spam folder.`} />
    {#if resendMsg}<p class="center" role="status">{resendMsg}</p>{/if}
    <p class="center">
      <button class="btn" type="button" onclick={resend}>Send the link again</button>
    </p>
    <p class="center signup-foot"><a href="/login" use:link>Go to sign in</a></p>
  {:else if instance.ready && !instance.signupOpen}
    <Alert kind="info" message="Sign-up is closed on this server. Ask an administrator for an account." />
    <p class="center"><a href="/login" use:link>Sign in</a> · <a href="/explore" use:link>Browse public repositories</a></p>
  {:else}
    {#if error}<Alert message={error} />{/if}
    <form onsubmit={submit}>
      <div class="field">
        <label for="su-user">Username</label>
        <input id="su-user" type="text" bind:value={username} required autocapitalize="none" spellcheck="false" autocomplete="username" />
        <div class="hint">Lowercase letters, digits, <code>-</code>, <code>_</code> and <code>.</code>. It becomes the address of your repositories.</div>
      </div>
      <div class="field">
        <label for="su-email">Email</label>
        <input id="su-email" type="email" bind:value={email} required autocomplete="email" />
        <div class="hint">You can sign in with it. It is not shown to other people.</div>
      </div>
      <div class="field">
        <label for="su-name">Display name <span class="hint">(optional)</span></label>
        <input id="su-name" type="text" bind:value={displayName} maxlength="100" autocomplete="name" />
      </div>
      <div class="field">
        <label for="su-pw">Password</label>
        <input id="su-pw" type="password" bind:value={password} required minlength="8" autocomplete="new-password" />
        <div class="hint">At least 8 characters.</div>
      </div>
      <div class="field">
        <label for="su-pw2">Password again</label>
        <input id="su-pw2" type="password" bind:value={again} required autocomplete="new-password" />
      </div>
      <button class="btn primary w-full" type="submit" disabled={busy}>{busy ? 'Creating account…' : 'Create account'}</button>
    </form>
    <p class="center signup-foot">Already have an account? <a href="/login" use:link>Sign in</a></p>
  {/if}
</section>
