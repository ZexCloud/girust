<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import { ApiError, api } from '../lib/api';
  import { link, router } from '../lib/router.svelte';
  import { session, loadSession } from '../lib/session.svelte';
  import { setTitle } from '../lib/title';
  import { takeToken } from '../lib/urltoken';

  setTitle('Confirm your email');

  type Phase = 'working' | 'done' | 'failed' | 'missing';
  let phase = $state<Phase>('working');
  let message = $state('');

  // the token leaves the address bar at once
  const token = takeToken(router.search, (url) => history.replaceState(null, '', url), '/verify-email');

  async function run() {
    if (!token) {
      phase = 'missing';
      return;
    }
    try {
      await api.request('POST', '/auth/verify-email', { token });
      phase = 'done';
      await loadSession(); // the banner goes away if this is the signed-in person
    } catch (e) {
      phase = 'failed';
      message = e instanceof ApiError && e.status === 429 ? 'Too many attempts. Wait a little and open the link again.' : 'This link is not valid any more. It may have been used already, or it expired.';
    }
  }
  run();
</script>

<section class="card narrow">
  <div class="center mb-1"><img src="/favicon.svg" alt="" width="48" height="48" /></div>
  <h1 class="center signin-title">Confirm your email</h1>
  {#if phase === 'working'}
    <p class="loading">Checking the link…</p>
  {:else if phase === 'done'}
    <Alert kind="info" message="Your email address is confirmed." />
    <p class="center">
      {#if session.user}<a class="btn primary" href="/" use:link>Continue</a>{:else}<a class="btn primary" href="/login" use:link>Sign in</a>{/if}
    </p>
  {:else if phase === 'failed'}
    <Alert message={message} />
    <p class="center">
      {#if session.user}Ask for a new link from the banner at the top of any page.{:else}<a href="/login" use:link>Sign in</a> and ask for a new link.{/if}
    </p>
  {:else}
    <Alert message="This page needs the link from the email we sent you." />
    <p class="center"><a href="/" use:link>Back to the start page</a></p>
  {/if}
</section>
