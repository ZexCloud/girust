<script lang="ts">
  import Alert from './Alert.svelte';
  import Icon from './Icon.svelte';
  import { ApiError, api } from '../lib/api';
  import { type EmailVerification, instance } from '../lib/instance.svelte';

  let signup = $state<'open' | 'closed'>(instance.signupOpen ? 'open' : 'closed');
  let verification = $state<EmailVerification>(instance.emailVerification);
  let error = $state('');
  let saved = $state(false);
  let busy = $state(false);

  async function save(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    saved = false;
    busy = true;
    try {
      await api.request('PUT', '/admin/instance', { signup, email_verification: instance.mail ? verification : 'off' });
      instance.signupOpen = signup === 'open';
      instance.emailVerification = instance.mail ? verification : 'off';
      saved = true;
    } catch (err) {
      error = err instanceof ApiError && err.status < 500 ? err.message : 'The settings could not be saved.';
    } finally {
      busy = false;
    }
  }
</script>

<div class="box" aria-labelledby="instance-policy" data-testid="instance-policy">
  <div class="box-header"><Icon name="shield" /><h2 id="instance-policy">Sign-up</h2></div>
  <div class="box-body">
    {#if error}<Alert message={error} />{/if}
    <form onsubmit={save}>
      <div class="field">
        <label for="ip-signup">Who can create an account</label>
        <select id="ip-signup" bind:value={signup}>
          <option value="closed">Only administrators</option>
          <option value="open">Anyone</option>
        </select>
      </div>
      <div class="field">
        <label for="ip-verify">Confirm email addresses</label>
        <select id="ip-verify" bind:value={verification} disabled={!instance.mail}>
          <option value="off">Never</option>
          <option value="optional">Send a link, but let people in anyway</option>
          <option value="required">Required before an account can be used</option>
        </select>
        {#if !instance.mail}<div class="hint">Needs email delivery: add an <code>[smtp]</code> section to <code>server.toml</code> and restart.</div>{/if}
      </div>
      <button class="btn primary" type="submit" disabled={busy}>Save</button>
      {#if saved}<span class="hint" role="status">Saved.</span>{/if}
    </form>
    <p class="hint">These are stored in the database and win over <code>server.toml</code>, <code>GIRUST_SIGNUP</code> and <code>--signup</code>.</p>
  </div>
</div>
