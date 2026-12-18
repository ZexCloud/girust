<script lang="ts">
  import TwoFactor from '../components/TwoFactor.svelte';
  import Passkeys from '../components/Passkeys.svelte';
  import SshKeys from '../components/SshKeys.svelte';
  import Tokens from '../components/Tokens.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import { instance } from '../lib/instance.svelte';
  import { link } from '../lib/router.svelte';
  import { dateTime } from '../lib/format';
  import Alert from '../components/Alert.svelte';
  import { ApiError, api } from '../lib/api';
  import { session } from '../lib/session.svelte';
  import type { LoginSession, User } from '../lib/types';
  import { setTitle } from '../lib/title';

  let { tab = 'profile' }: { tab?: string } = $props();

  let notify = $state<{ email: boolean; email_available: boolean } | null>(null);
  let notifyErr = $state('');
  $effect(() => {
    if (tab !== 'notifications') return;
    api
      .request<{ email: boolean; email_available: boolean }>('GET', '/notifications/settings')
      .then((r) => (notify = r))
      .catch(() => (notifyErr = 'Your settings could not be loaded.'));
  });
  async function saveNotify(on: boolean) {
    notifyErr = '';
    try {
      notify = await api.request('PUT', '/notifications/settings', { email: on });
    } catch {
      notifyErr = 'The setting could not be saved.';
    }
  }

  const TITLES: Record<string, string> = { profile: 'Profile', security: 'Password & security', sessions: 'Sessions', keys: 'SSH keys', tokens: 'Access tokens' };
  $effect(() => setTitle('Settings', TITLES[tab]));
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

<Page width="narrow">
  <div class="page-head"><h1>Settings</h1></div>
  <div class="layout-settings">
    <nav class="sidenav" aria-label="Settings">
      <h3>Account</h3>
      <a href="/settings" use:link aria-current={tab === 'profile' ? 'page' : undefined}><Icon name="user" /> Profile</a>
      <a href="/settings/security" use:link aria-current={tab === 'security' ? 'page' : undefined}><Icon name="shield" /> Password &amp; security</a>
      <a href="/settings/sessions" use:link aria-current={tab === 'sessions' ? 'page' : undefined}><Icon name="device" /> Sessions</a>
      <a href="/settings/notifications" use:link aria-current={tab === 'notifications' ? 'page' : undefined}><Icon name="bell" /> Notifications</a>
      <h3>Access</h3>
      <a href="/settings/keys" use:link aria-current={tab === 'keys' ? 'page' : undefined}><Icon name="key" /> SSH keys</a>
      <a href="/settings/tokens" use:link aria-current={tab === 'tokens' ? 'page' : undefined}><Icon name="code" /> Access tokens</a>
    </nav>

    <div class="settings-main">
      {#if tab === 'profile'}
        <h2>Public profile</h2>
        {#if profileErr}<Alert message={profileErr} />{/if}
        {#if profileMsg}<Alert kind="info" message={profileMsg} />{/if}
        <form onsubmit={saveProfile} aria-label="Profile">
          <div class="field">
            <label for="username">Username</label>
            <input id="username" type="text" value={session.user?.username} disabled />
            <div class="hint">Your username is part of every repository address and cannot be changed.</div>
          </div>
          <div class="field">
            <label for="email">Email</label>
            <input id="email" type="email" bind:value={email} required />
            {#if instance.emailVerification !== 'off'}
              <div class="hint" data-testid="email-status">
                {#if session.user?.email_verified}<Icon name="check" size={14} /> Confirmed.{:else}Not confirmed yet: use the link we mailed you.{/if}
                Changing the address means confirming the new one.
              </div>
            {/if}
          </div>
          <div class="field">
            <label for="display">Display name</label>
            <input id="display" type="text" bind:value={displayName} maxlength="100" />
          </div>
          <button class="btn primary" type="submit">Save profile</button>
        </form>
      {:else if tab === 'security'}
        <h2>Password</h2>
        {#if pwErr}<Alert message={pwErr} />{/if}
        {#if pwMsg}<Alert kind="info" message={pwMsg} />{/if}
        <form class="u-margin-bottom-2rem" onsubmit={changePassword} aria-label="Password">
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
          <button class="btn primary" type="submit">Change password</button>
        </form>
        <TwoFactor />
        <Passkeys />
      {:else if tab === 'notifications'}
        <h2>Notifications</h2>
        <p class="muted">You are told when someone mentions you, assigns you, or writes in an issue or pull request you opened or took part in. They are listed under the bell.</p>
        {#if notifyErr}<Alert message={notifyErr} />{/if}
        {#if notify}
          <label class="check">
            <input type="checkbox" checked={notify.email} disabled={!notify.email_available && !notify.email} onchange={(e) => saveNotify(e.currentTarget.checked)} data-testid="notify-email" />
            Also send me an email (at most 20 an hour, only for threads I have not read yet)
          </label>
          {#if !notify.email_available}
            <p class="hint" data-testid="notify-email-note">Email needs a mail setup on this server and a confirmed address of yours; until then nothing is sent, even if this is on.</p>
          {/if}
        {:else if !notifyErr}
          <p class="loading">Loading…</p>
        {/if}
      {:else if tab === 'sessions'}
        <h2>Sessions</h2>
        <p class="muted">Browsers and devices that are signed in to your account.</p>
        {#if sessErr}<Alert message={sessErr} />{/if}
        {#if sessMsg}<Alert kind="info" message={sessMsg} />{/if}
        <div class="box">
          <ul class="repo-list" data-testid="session-list">
            {#each sessions as s (s.token_id)}
              <li>
                <div class="row">
                  <Icon name="device" />
                  <span>{s.user_agent || 'Unknown device'}</span>
                  {#if s.current}<span class="badge ok">This session</span>{/if}
                </div>
                <p class="repo-desc">
                  {s.ip ?? ''} · started {dateTime(s.created_at)} · last used {dateTime(s.last_used_at)}
                </p>
              </li>
            {/each}
          </ul>
        </div>
        <button class="btn" type="button" onclick={revokeOthers} disabled={sessions.length < 2}>Sign out all other sessions</button>
      {:else if tab === 'keys'}
        <SshKeys />
      {:else if tab === 'tokens'}
        <Tokens />
      {/if}
    </div>
  </div>
</Page>
