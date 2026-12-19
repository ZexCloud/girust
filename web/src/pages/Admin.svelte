<script lang="ts">
  import Avatar from '../components/Avatar.svelte';
  import Icon from '../components/Icon.svelte';
  import InstancePolicy from '../components/InstancePolicy.svelte';
  import ModerationQueue from '../components/ModerationQueue.svelte';
  import Page from '../components/Page.svelte';
  import { dateTime } from '../lib/format';
  import Alert from '../components/Alert.svelte';
  import { ApiError, api } from '../lib/api';
  import { instance } from '../lib/instance.svelte';
  import { session } from '../lib/session.svelte';
  import type { AdminUser, AuditEntry } from '../lib/types';
  import { setTitle } from '../lib/title';

  setTitle('Administration');
  let users = $state<AdminUser[]>([]);
  let usersMore = $state(false);
  let usersCursor = $state<string | undefined>();
  let audit = $state<AuditEntry[]>([]);
  let auditMore = $state(false);
  let auditCursor = $state<string | undefined>();
  let err = $state('');
  let msg = $state('');

  let username = $state('');
  let email = $state('');
  let password = $state('');
  let makeAdmin = $state(false);
  let confirmed = $state(true); // the administrator vouches for the address by default

  const fail = (e: unknown, fallback: string) =>
    e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 401 ? e.message : fallback;

  async function loadUsers(append = false) {
    try {
      const q = append && usersCursor ? `?cursor=${encodeURIComponent(usersCursor)}` : '';
      const page = await api.page<AdminUser>(`/admin/users${q}`);
      users = append ? [...users, ...page.items] : page.items;
      usersMore = page.hasMore;
      usersCursor = page.nextCursor;
    } catch (e) {
      err = e instanceof ApiError && e.status === 403 ? 'Administrators only.' : 'The users could not be loaded.';
    }
  }

  async function loadAudit(append = false) {
    try {
      const q = new URLSearchParams({ limit: '50' });
      if (append && auditCursor) q.set('cursor', auditCursor);
      const page = await api.page<AuditEntry>(`/admin/audit?${q}`);
      audit = append ? [...audit, ...page.items] : page.items;
      auditMore = page.hasMore;
      auditCursor = page.nextCursor;
    } catch {
      /* the users error already says what is wrong */
    }
  }

  if (session.user?.is_admin) {
    loadUsers();
    loadAudit();
  }

  async function create(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    try {
      await api.request('POST', '/admin/users', { username: username.trim(), email: email.trim(), password, is_admin: makeAdmin, email_verified: confirmed });
      msg = `User ${username.trim()} created.`;
      username = email = password = '';
      makeAdmin = false;
      await Promise.all([loadUsers(), loadAudit()]);
    } catch (x) {
      err = fail(x, 'The user could not be created.');
    }
  }

  async function patch(u: AdminUser, body: Record<string, unknown>, done: string) {
    err = msg = '';
    try {
      await api.request('PATCH', `/admin/users/${encodeURIComponent(u.id)}`, body);
      msg = `${u.username}: ${done}`;
      await Promise.all([loadUsers(), loadAudit()]);
    } catch (x) {
      err = fail(x, 'The change could not be made.');
    }
  }

  let reasons = $state<Record<string, string>>({});
  const locked = (u: AdminUser) => !!u.locked_until && new Date(u.locked_until) > new Date();
</script>

<Page width="narrow">
  <div class="page-head"><Icon name="shield" size={22} /><h1>Administration</h1></div>

  {#if !session.user?.is_admin}
    <Alert message="Administrators only." />
  {:else}
    {#if err}<Alert message={err} />{/if}
    {#if msg}<Alert kind="info" message={msg} />{/if}
    <p class="muted" data-testid="signup-mode">
      <Icon name={instance.signupOpen ? 'globe' : 'lock'} />
      Sign-up is <strong>{instance.signupOpen ? 'open: anyone can create an account' : 'closed: only administrators create accounts'}</strong>.
      <span class="hint">Change it in the Sign-up box.</span>
    </p>
    <p class="muted" data-testid="verification-mode">
      <Icon name="mail" />
      Email confirmation is <strong>{instance.emailVerification === 'off' ? 'off: addresses are not checked' : instance.emailVerification === 'optional' ? 'optional: a link is mailed, accounts work meanwhile' : 'required: new accounts cannot sign in until confirmed (administrators are exempt)'}</strong>.
      <span class="hint">Change it in the Sign-up box.</span>
    </p>

    <ModerationQueue />

    <div class="layout-side">
      <div class="u-min-width-0">
        <div class="box" aria-labelledby="users">
          <div class="box-header"><Icon name="people" /><h2 id="users">Users</h2><span class="counter">{users.length}</span></div>
          <ul class="repo-list" data-testid="user-list">
            {#each users as u (u.id)}
              <li>
                <div class="row">
                  <Avatar name={u.username} size={28} />
                  <strong>{u.username}</strong>
                  <span class="hint u-margin-0">{u.email}</span>
                  {#if u.is_admin}<span class="badge ok">Admin</span>{/if}
                  {#if !u.is_active}<span class="badge warn">Disabled</span>{/if}
                  {#if instance.emailVerification !== 'off' && !u.email_verified}<span class="badge warn">Email unconfirmed</span>{/if}
                  {#if locked(u)}<span class="badge warn">Locked</span>{/if}
                </div>
                <div class="row u-margin-top-0p5rem">
                  {#if u.id !== session.user?.id}
                    {#if u.is_active}
                      <input class="mod-reason" type="text" maxlength="500" placeholder="Reason (they are shown it)" aria-label={`Reason for disabling ${u.username}`} bind:value={reasons[u.id]} />
                    {/if}
                    <button class="btn small" type="button" onclick={() => patch(u, u.is_active ? { is_active: false, suspend_reason: reasons[u.id] ?? '' } : { is_active: true }, u.is_active ? 'disabled, all sessions and tokens revoked.' : 'enabled.')}>
                      {u.is_active ? 'Disable' : 'Enable'} {u.username}
                    </button>
                    <button class="btn small" type="button" onclick={() => patch(u, { is_admin: !u.is_admin }, u.is_admin ? 'no longer an administrator.' : 'is now an administrator.')}>
                      {u.is_admin ? 'Remove admin from' : 'Make admin'} {u.username}
                    </button>
                  {/if}
                  {#if locked(u)}
                    <button class="btn small" type="button" onclick={() => patch(u, { unlock: true }, 'unlocked.')}>Unlock {u.username}</button>
                  {/if}
                  {#if !u.email_verified}
                    <button class="btn small" type="button" onclick={() => patch(u, { email_verified: true }, 'email address marked as confirmed.')}>Confirm email of {u.username}</button>
                  {/if}
                </div>
              </li>
            {/each}
          </ul>
          {#if usersMore}<div class="box-body"><button class="btn" type="button" onclick={() => loadUsers(true)}>Load more users</button></div>{/if}
        </div>

        <div class="box" aria-labelledby="audit">
          <div class="box-header"><Icon name="history" /><h2 id="audit">Audit log</h2></div>
          <ul class="files" data-testid="audit-list">
            {#each audit as a (a.id)}
              <li class="audit-row">
                <span><code>{a.method}</code> {a.path} <span class="hint">→ {a.status}</span></span>
                <span class="hint">{a.actor_name} · {dateTime(a.at)}</span>
              </li>
            {:else}
              <li class="empty u-display-block">Nothing recorded yet.</li>
            {/each}
          </ul>
          {#if auditMore}<div class="box-body"><button class="btn" type="button" onclick={() => loadAudit(true)}>Load more</button></div>{/if}
        </div>
      </div>

      <aside>
        <InstancePolicy />
        <div class="box" aria-labelledby="new-user">
          <div class="box-header"><Icon name="plus" /><h2 id="new-user">New user</h2></div>
          <div class="box-body">
            <form onsubmit={create}>
              <div class="field">
                <label for="nu-name">Username</label>
                <input id="nu-name" type="text" bind:value={username} required autocapitalize="none" spellcheck="false" />
              </div>
              <div class="field">
                <label for="nu-email">Email</label>
                <input id="nu-email" type="email" bind:value={email} required />
              </div>
              <div class="field">
                <label for="nu-pw">Password</label>
                <input id="nu-pw" type="password" bind:value={password} required minlength="8" autocomplete="new-password" />
              </div>
              <label class="check"><input type="checkbox" bind:checked={makeAdmin} /> Administrator</label>
              <label class="check"><input type="checkbox" bind:checked={confirmed} /> Email address already confirmed</label>
              <button class="btn primary" type="submit">Create user</button>
            </form>
          </div>
        </div>
      </aside>
    </div>
  {/if}
</Page>
