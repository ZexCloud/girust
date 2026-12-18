<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import { ApiError, api } from '../lib/api';
  import { instance } from '../lib/instance.svelte';
  import { link } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import { setTitle } from '../lib/title';
  import type { User } from '../lib/types';

  setTitle('Set up your server');

  const STEPS = ['Welcome', 'Administrator', 'Sign-up', 'Review'];
  let step = $state(0);
  let token = $state('');
  let username = $state('');
  let email = $state('');
  let displayName = $state('');
  let password = $state('');
  let again = $state('');
  let signup = $state<'closed' | 'open'>('closed');
  let verification = $state<'off' | 'optional' | 'required'>('off');
  let error = $state('');
  let busy = $state(false);
  let done = $state(false);

  const accountOk = $derived(username.trim().length > 0 && email.includes('@') && password.length > 0 && password === again);

  function next() {
    error = '';
    if (step === 1 && password !== again) {
      error = 'The two passwords are not the same.';
      return;
    }
    step += 1;
  }

  async function finish() {
    error = '';
    busy = true;
    try {
      const res = await api.request<{ user?: User }>('POST', '/setup', {
        token: token.trim(),
        username: username.trim(),
        email: email.trim(),
        display_name: displayName.trim(),
        password,
        signup,
        email_verification: instance.mail ? verification : 'off',
      });
      instance.setupNeeded = false;
      instance.justSetUp = true;
      instance.signupOpen = signup === 'open';
      done = true;
      if (res?.user) session.user = res.user;
    } catch (err) {
      if (err instanceof ApiError && err.code === 'bad_setup_token') {
        step = 0;
        error = err.message;
      } else if (err instanceof ApiError && err.code === 'already_set_up') {
        instance.setupNeeded = false;
        error = err.message;
      } else if (err instanceof ApiError && err.status === 429) {
        error = 'Too many attempts. Wait a little and try again.';
      } else if (err instanceof ApiError && err.status >= 400 && err.status < 500) {
        error = err.message;
        if (step === 3) step = 1;
      } else {
        error = 'The setup failed. Try again.';
      }
    } finally {
      busy = false;
    }
  }
</script>

<section class="card setup" data-testid="setup">
  <div class="center mb-1"><img src="/favicon.svg" alt="" width="48" height="48" /></div>
  {#if done}
    <h1 class="center signin-title">Your server is ready</h1>
    <p class="center">You are signed in as <strong>{username.trim().toLowerCase()}</strong>, the administrator.</p>
    <ul class="checklist" data-testid="next-steps">
      <li class:ok={instance.https}>
        <strong>HTTPS</strong>
        {#if instance.https}is on.{:else}is not set up. Fine on your own network. Before you open the server to the internet, set <code>public_base_url</code> and a <code>[tls]</code> section, or put a reverse proxy in front (see docs/DEPLOY.md).{/if}
      </li>
      <li class:ok={instance.mail}>
        <strong>Email</strong>
        {#if instance.mail}can be sent (password resets and address confirmation).{:else}is not set up. Add an <code>[smtp]</code> section to <code>server.toml</code> to enable password resets and address confirmation.{/if}
      </li>
      <li class:ok={signup === 'closed'}>
        <strong>Sign-up</strong> is {signup === 'open' ? 'open: anyone can create an account' : 'closed: you create the accounts'}. Change it on the Admin page.
      </li>
      <li><strong>Backups:</strong> run <code>girust admin backup</code> regularly and keep a copy off this machine.</li>
    </ul>
    <p class="center setup-actions">
      <a class="btn primary" href="/new" use:link>Create your first repository</a>
      <a class="btn" href="/admin" use:link>Open the Admin page</a>
    </p>
  {:else}
    <h1 class="center signin-title">Set up your server</h1>
    <ol class="steps" aria-label="Steps">
      {#each STEPS as s, i (s)}
        <li class:current={i === step} class:past={i < step} aria-current={i === step ? 'step' : undefined}>{s}</li>
      {/each}
    </ol>
    {#if error}<Alert message={error} />{/if}

    {#if step === 0}
      <p>Welcome. This server has no accounts yet. In a few steps you will make the administrator account and decide who may sign up.</p>
      <p>To prove that you are the person who runs this server, paste its <strong>admin token</strong>. It was printed when the server first started, and it is in the file <code>.admin_token</code> in the server's data directory.</p>
      <div class="field">
        <label for="st-token">Admin token</label>
        <input id="st-token" type="password" bind:value={token} autocomplete="off" spellcheck="false" />
      </div>
      <div class="setup-actions"><button class="btn primary" type="button" disabled={!token.trim()} onclick={next}>Continue</button></div>
    {:else if step === 1}
      <div class="field">
        <label for="st-user">Username</label>
        <input id="st-user" type="text" bind:value={username} autocapitalize="none" spellcheck="false" autocomplete="username" />
        <div class="hint">Lowercase letters, digits, <code>-</code>, <code>_</code> and <code>.</code>. It becomes the address of your repositories.</div>
      </div>
      <div class="field">
        <label for="st-email">Email</label>
        <input id="st-email" type="email" bind:value={email} autocomplete="email" />
      </div>
      <div class="field">
        <label for="st-name">Display name <span class="hint">(optional)</span></label>
        <input id="st-name" type="text" bind:value={displayName} autocomplete="name" />
      </div>
      <div class="field">
        <label for="st-pw">Password</label>
        <input id="st-pw" type="password" bind:value={password} autocomplete="new-password" />
      </div>
      <div class="field">
        <label for="st-pw2">Password again</label>
        <input id="st-pw2" type="password" bind:value={again} autocomplete="new-password" />
      </div>
      <div class="setup-actions">
        <button class="btn" type="button" onclick={() => (step = 0)}>Back</button>
        <button class="btn primary" type="button" disabled={!accountOk} onclick={next}>Continue</button>
      </div>
    {:else if step === 2}
      <fieldset class="choices">
        <legend>Who can create an account?</legend>
        <label class="choice"><input type="radio" name="signup" value="closed" bind:group={signup} /> <span><strong>Only me.</strong> Accounts are made by an administrator. Best for a private or personal server.</span></label>
        <label class="choice"><input type="radio" name="signup" value="open" bind:group={signup} /> <span><strong>Anyone.</strong> Visitors can sign up with a username, email and password, like a public forge.</span></label>
      </fieldset>
      {#if signup === 'open'}
        <div class="field">
          <label for="st-verify">Confirm email addresses</label>
          <select id="st-verify" bind:value={verification} disabled={!instance.mail}>
            <option value="off">Never</option>
            <option value="optional">Send a link, but let people in anyway</option>
            <option value="required">Required before the account can be used</option>
          </select>
          {#if !instance.mail}<div class="hint">Needs email delivery, which is not set up on this server. Add an <code>[smtp]</code> section to <code>server.toml</code> and restart, then change this on the Admin page.</div>{/if}
        </div>
      {/if}
      <p class="hint">You can change this later on the Admin page.</p>
      <div class="setup-actions">
        <button class="btn" type="button" onclick={() => (step = 1)}>Back</button>
        <button class="btn primary" type="button" onclick={next}>Continue</button>
      </div>
    {:else}
      <dl class="review">
        <dt>Administrator</dt><dd>{username.trim().toLowerCase()} ({email.trim()})</dd>
        <dt>Sign-up</dt><dd>{signup === 'open' ? 'Open to anyone' : 'Closed (administrators create accounts)'}</dd>
        {#if signup === 'open'}<dt>Email confirmation</dt><dd>{instance.mail ? verification : 'off'}</dd>{/if}
      </dl>
      <div class="setup-actions">
        <button class="btn" type="button" onclick={() => (step = 2)}>Back</button>
        <button class="btn primary" type="button" disabled={busy} onclick={finish}>Create the server</button>
      </div>
    {/if}
  {/if}
</section>
