<script lang="ts">
  import TwoFactor from '../components/TwoFactor.svelte';
  import Passkeys from '../components/Passkeys.svelte';
  import SshKeys from '../components/SshKeys.svelte';
  import Tokens from '../components/Tokens.svelte';
  import Alert from '../components/Alert.svelte';
  import { ApiError, api } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import type { LoginSession, User } from '../lib/types';

  // ---- profile
  let email = $state(session.user?.email ?? '');
  let displayName = $state(session.user?.display_name ?? '');
  let profileMsg = $state('');
  let profileErr = $state('');

  const fail = (e: unknown, fallback: string) =>
    e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 401 ? e.message : fallback;

  async function saveProfile(e: SubmitEvent) {
    e.preventDefault();
    profileMsg = profileErr = '';
    try {
      const u = await api.request<User>('PATCH', '/user', { email: email.trim(), display_name: displayName.trim() });
      session.user = u;
      profileMsg = 'Profile saved.';
    } catch (err) {
      profileErr = fail(err, 'The profile could not be saved.');
    }
  }

  // ---- password
  let current = $state('');
  let next = $state('');
  let again = $state('');
  let pwMsg = $state('');
  let pwErr = $state('');

  async function changePassword(e: SubmitEvent) {
    e.preventDefault();
    pwMsg = pwErr = '';
    if (next !== again) {
      pwErr = 'The two new passwords are not the same.';
      return;
    }
    try {
      await api.request('PUT', '/user/password', { current_password: current, new_password: next });
      current = next = again = '';
      pwMsg = 'Password changed. Your other sessions were signed out.';
      await loadSessions();
    } catch (err) {
      pwErr = fail(err, 'The password could not be changed.');
    }
  }

  // ---- sessions
  let sessions = $state<LoginSession[]>([]);
  let sessErr = $state('');
  let sessMsg = $state('');

  async function loadSessions() {
    try {
      sessions = (await api.page<LoginSession>('/user/sessions')).items;
    } catch {
      sessErr = 'The sessions could not be loaded.';
    }
  }
  loadSessions();

  async function revokeOthers() {
    sessErr = sessMsg = '';
    try {
      await api.request('DELETE', '/user/sessions');
      sessMsg = 'Other sessions signed out.';
      await loadSessions();
    } catch (err) {
      sessErr = fail(err, 'The sessions could not be signed out.');
    }
  }

  const when = (t?: string) => (t ? new Date(t).toLocaleString() : 'never');
</script>

<h1>Account settings</h1>

<section class="card" aria-labelledby="profile">
  <h2 id="profile">Profile</h2>
  {#if profileErr}<Alert message={profileErr} />{/if}
  {#if profileMsg}<Alert kind="info" message={profileMsg} />{/if}
  <form onsubmit={saveProfile}>
    <div class="field">
      <label for="username">Username</label>
      <input id="username" type="text" value={session.user?.username} disabled />
    </div>
    <div class="field">
      <label for="email">Email</label>
      <input id="email" type="email" bind:value={email} required />
    </div>
    <div class="field">
      <label for="display">Display name</label>
      <input id="display" type="text" bind:value={displayName} maxlength="100" />
    </div>
    <button class="primary" type="submit">Save profile</button>
  </form>
</section>

<section class="card" aria-labelledby="password">
  <h2 id="password">Password</h2>
  {#if pwErr}<Alert message={pwErr} />{/if}
  {#if pwMsg}<Alert kind="info" message={pwMsg} />{/if}
  <form onsubmit={changePassword}>
    <div class="field">
      <label for="cur">Current password</label>
      <input id="cur" type="password" bind:value={current} required autocomplete="current-password" />
    </div>
    <div class="field">
      <label for="new">New password</label>
      <input id="new" type="password" bind:value={next} required minlength="8" autocomplete="new-password" />
    </div>
    <div class="field">
      <label for="again">New password again</label>
      <input id="again" type="password" bind:value={again} required autocomplete="new-password" />
    </div>
    <button class="primary" type="submit">Change password</button>
  </form>
</section>

<TwoFactor />

<Passkeys />

<SshKeys />

<Tokens />

<section class="card" aria-labelledby="sessions">
  <h2 id="sessions">Sessions</h2>
  {#if sessErr}<Alert message={sessErr} />{/if}
  {#if sessMsg}<Alert kind="info" message={sessMsg} />{/if}
  <ul class="repo-list" data-testid="session-list">
    {#each sessions as s (s.token_id)}
      <li>
        <div class="row">
          <span>{s.user_agent || 'Unknown device'}</span>
          {#if s.current}<span class="badge">This session</span>{/if}
        </div>
        <p class="repo-desc">
          {s.ip ?? ''} · started {when(s.created_at)} · last used {when(s.last_used_at)}
        </p>
      </li>
    {/each}
  </ul>
  <button type="button" onclick={revokeOthers} disabled={sessions.length < 2}>Sign out all other sessions</button>
</section>
