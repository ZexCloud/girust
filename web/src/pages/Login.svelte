<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import { ApiError } from '../lib/api';
  import { passkeysSupported } from '../lib/passkey';
  import { instance } from '../lib/instance.svelte';
  import { link } from '../lib/router.svelte';
  import { resendConfirmation, signIn, signInWithPasskey } from '../lib/session.svelte';
  import { setTitle } from '../lib/title';

  setTitle('Sign in');
  let login = $state('');
  let password = $state('');
  let otp = $state('');
  let needCode = $state(false);
  let error = $state('');
  let busy = $state(false);
  // right password, but the email address still has to be confirmed
  let unconfirmed = $state(false);
  let resendMsg = $state('');

  async function resend() {
    resendMsg = '';
    try {
      const r = await resendConfirmation(login.trim(), password);
      resendMsg = r === 'already' ? 'Your address is confirmed now. Try signing in again.' : "We sent the link again. Check your inbox; if you don't see anything, check your spam folder.";
    } catch (err) {
      resendMsg = err instanceof ApiError && err.status === 429 ? 'Too many mails for this account. Try again later.' : 'The link could not be sent. Try again later.';
    }
  }

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    unconfirmed = false;
    resendMsg = '';
    busy = true;
    try {
      // no navigation here: once the session is set, App.svelte sends the user on (to `next`)
      await signIn(login.trim(), password, needCode ? otp.trim() : undefined);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'email_not_verified') {
        unconfirmed = true;
      } else if (err instanceof ApiError && err.code === 'account_suspended') {
        error = err.message;
      } else if (err instanceof ApiError && err.code === 'two_factor_required') {
        needCode = true; // right password: the account asks for a code
      } else if (err instanceof ApiError && err.status === 429) {
        error = 'Too many attempts. Wait a little and try again.';
      } else if (err instanceof ApiError && err.status === 401) {
        error = needCode ? 'That code was not accepted.' : 'The username or password is not right.';
      } else {
        error = 'Signing in failed. Try again.';
      }
    } finally {
      busy = false;
    }
  }

  async function usePasskey() {
    error = '';
    busy = true;
    try {
      await signInWithPasskey();
    } catch (err) {
      error =
        err instanceof ApiError && err.status === 501
          ? 'This server has no passkeys set up.'
          : err instanceof ApiError && err.status === 429
            ? 'Too many attempts. Wait a little and try again.'
            : 'Passkey sign-in did not work.';
    } finally {
      busy = false;
    }
  }
</script>

<section class="card narrow">
  <div class="u-text-align-center_margin-bottom-1rem"><img src="/favicon.svg" alt="" width="48" height="48" /></div>
  <h1 class="u-text-align-center_font-size-1p4rem">Sign in</h1>
  {#if error}<Alert message={error} />{/if}
  {#if unconfirmed}
    <Alert message="Your email address is not confirmed yet. Open the link we sent you, then sign in." />
    {#if resendMsg}<p class="center" role="status">{resendMsg}</p>{/if}
    <p class="center"><button class="btn" type="button" onclick={resend}>Send the link again</button></p>
  {/if}
  <form onsubmit={submit}>
    {#if !needCode}
      <div class="field">
        <label for="login">Username or email</label>
        <input id="login" type="text" bind:value={login} autocomplete="username" required autocapitalize="none" spellcheck="false" />
      </div>
      <div class="field">
        <label for="password">Password</label>
        <input id="password" type="password" bind:value={password} autocomplete="current-password" required />
      </div>
    {:else}
      <p>This account uses two-factor authentication.</p>
      <div class="field">
        <label for="otp">Code from your authenticator app</label>
        <input id="otp" type="text" bind:value={otp} autocomplete="one-time-code" inputmode="numeric" required spellcheck="false" />
        <div class="hint">You can also use one of your recovery codes.</div>
      </div>
    {/if}
    <button class="btn primary u-width-100" type="submit" disabled={busy}>{busy ? 'Signing in…' : needCode ? 'Verify' : 'Sign in'}</button>
    {#if needCode}
      <button class="link" type="button" onclick={() => { needCode = false; otp = ''; error = ''; }}>Back</button>
    {/if}
  </form>
  {#if !needCode && passkeysSupported()}
    <hr />
    <button class="btn u-width-100" type="button" onclick={usePasskey} disabled={busy}>Sign in with a passkey</button>
  {/if}
  {#if instance.mail && !needCode}
    <p class="center signup-foot"><a href="/forgot-password" use:link>Forgot your password?</a></p>
  {/if}
  {#if instance.signupOpen && !needCode}
    <p class="center signup-foot">New here? <a href="/signup" use:link>Create an account</a></p>
  {/if}
</section>
