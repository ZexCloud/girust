<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { ApiError, api } from '../lib/api';
  import Avatar from '../components/Avatar.svelte';
  import BranchProtection from '../components/BranchProtection.svelte';
  import LabelPolicy from '../components/LabelPolicy.svelte';
  import Webhooks from '../components/Webhooks.svelte';
  import { dateOnly } from '../lib/format';
  import { lookupRepo, repoUrl } from '../lib/repo';
  import { link, navigate } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  import type { Lookup, Repo } from '../lib/types';

  let { owner, name }: { owner: string; name: string } = $props();

  interface DeployKey {
    id: string;
    title: string;
    key_type: string;
    fingerprint_sha256: string;
    created_at: string;
    last_used_at?: string;
    expires_at?: string;
    expired: boolean;
    read_only?: boolean;
  }

  type Role = 'read' | 'write' | 'admin';
  interface Collaborator {
    username: string;
    display_name: string;
    role: Role;
    added_at: string;
  }
  const ROLES: { value: Role; label: string; hint: string }[] = [
    { value: 'read', label: 'Read', hint: 'can see and clone the repository' },
    { value: 'write', label: 'Write', hint: 'can also push' },
    { value: 'admin', label: 'Admin', hint: 'can also change settings and share it' },
  ];

  let info = $state<Lookup | null>(null);
  let collabs = $state<Collaborator[]>([]);
  let collabName = $state('');
  let collabRole = $state<Role>('read');
  let loading = $state(true);
  let err = $state('');
  let msg = $state('');

  let newName = $state('');
  let description = $state('');
  let isPublic = $state(true);
  let keys = $state<DeployKey[]>([]);
  let keyTitle = $state('');
  let keyText = $state('');
  let keyWrite = $state(false);
  let confirmVis = $state(false);
  let confirmText = $state('');

  $effect(() => setTitle('Settings', `${owner}/${name}`));
  const fail = (e: unknown, fallback: string) =>
    e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 401 ? e.message : fallback;
  const id = $derived(encodeURIComponent(info?.repo.id ?? ''));

  async function loadCollabs() {
    try {
      collabs = (await api.request<Collaborator[]>('GET', `/repos/${id}/collaborators`)) ?? [];
    } catch {
      err = 'The collaborators could not be loaded.';
    }
  }

  async function addCollab(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    try {
      await api.request('PUT', `/repos/${id}/collaborators/${encodeURIComponent(collabName.trim())}`, { role: collabRole });
      msg = `${collabName.trim().toLowerCase()} can now use this repository.`;
      collabName = '';
      await loadCollabs();
    } catch (x) {
      err = fail(x, 'The collaborator could not be added.');
    }
  }

  async function changeRole(c: Collaborator, role: Role) {
    err = msg = '';
    try {
      await api.request('PUT', `/repos/${id}/collaborators/${encodeURIComponent(c.username)}`, { role });
      msg = `${c.username} is now ${role === 'admin' ? 'an admin' : `allowed to ${role}`}.`;
    } catch (x) {
      err = fail(x, 'The role could not be changed.');
    }
    await loadCollabs();
  }

  async function removeCollab(c: Collaborator) {
    err = msg = '';
    try {
      await api.request('DELETE', `/repos/${id}/collaborators/${encodeURIComponent(c.username)}`);
      msg = `${c.username} no longer has access.`;
      await loadCollabs();
    } catch (x) {
      err = fail(x, 'The collaborator could not be removed.');
    }
  }

  async function loadKeys() {
    try {
      keys = (await api.request<DeployKey[]>('GET', `/repos/${id}/keys`)) ?? [];
    } catch {
      err = 'The deploy keys could not be loaded.';
    }
  }

  $effect(() => {
    const [o, n] = [owner, name];
    lookupRepo(o, n)
      .then(async (l) => {
        info = l;
        if (l?.viewer.can_admin) {
          newName = l.repo.name;
          description = l.repo.description ?? '';
          isPublic = l.repo.public;
          await Promise.all([loadKeys(), loadCollabs()]);
        }
      })
      .catch(() => (err = 'The repository could not be loaded.'))
      .finally(() => (loading = false));
  });

  async function saveGeneral(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    try {
      const body: Record<string, unknown> = { description: description.trim() };
      if (newName.trim() !== name) body.name = newName.trim();
      const r = await api.request<Repo>('PATCH', `/repos/${id}`, body);
      if (r.name !== name) {
        navigate(`${repoUrl(owner, r.name).replace(/\?.*$/, '')}/settings`, true);
        return;
      }
      msg = 'Repository settings saved.';
    } catch (x) {
      err = fail(x, 'The settings could not be saved.');
    }
  }

  async function changeVisibility() {
    err = msg = '';
    try {
      await api.request('PATCH', `/repos/${id}`, { public: isPublic });
      confirmVis = false;
      info = info ? { ...info, repo: { ...info.repo, public: isPublic } } : info;
      msg = isPublic ? 'This repository is now public.' : 'This repository is now private.';
    } catch (x) {
      err = fail(x, 'The visibility could not be changed.');
    }
  }

  async function addKey(e: SubmitEvent) {
    e.preventDefault();
    err = msg = '';
    try {
      const body: Record<string, unknown> = { key: keyText.trim(), read_only: !keyWrite };
      if (keyTitle.trim()) body.title = keyTitle.trim();
      await api.request('POST', `/repos/${id}/keys`, body);
      keyTitle = keyText = '';
      keyWrite = false;
      msg = 'Deploy key added.';
      await loadKeys();
    } catch (x) {
      err = fail(x, 'The deploy key could not be added.');
    }
  }

  async function removeKey(k: DeployKey) {
    err = msg = '';
    try {
      await api.request('DELETE', `/repos/${id}/keys/${encodeURIComponent(k.id)}`);
      msg = 'Deploy key removed.';
      await loadKeys();
    } catch (x) {
      err = fail(x, 'The deploy key could not be removed.');
    }
  }

  async function deleteRepo() {
    err = msg = '';
    try {
      await api.request('DELETE', `/repos/${id}`);
      navigate('/', true);
    } catch (x) {
      err = fail(x, 'The repository could not be deleted.');
    }
  }
</script>

<Page width="narrow">
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if !info}
    <div class="empty"><h1>Repository not found</h1><p>This repository does not exist, or you cannot see it.</p></div>
  {:else}
    <RepoHeader {info} active="settings" />
    {#if !info.viewer.can_admin}
      <Alert message="You need admin access to this repository to change its settings." />
    {:else}
      {#if err}<Alert message={err} />{/if}
      {#if msg}<Alert kind="info" message={msg} />{/if}

      <div class="settings-main">
        <h2>General</h2>
        <form class="u-margin-bottom-2rem" onsubmit={saveGeneral} aria-label="General">
          <div class="field">
            <label for="rs-name">Repository name</label>
            <input id="rs-name" type="text" bind:value={newName} required autocapitalize="none" spellcheck="false" />
            <div class="hint">Renaming changes the clone address: existing clones need their remote updated.</div>
          </div>
          <div class="field">
            <label for="rs-desc">Description</label>
            <input id="rs-desc" type="text" bind:value={description} maxlength="500" />
          </div>
          <button class="btn primary" type="submit">Save changes</button>
        </form>

        <h2>Visibility</h2>
        <div class="box u-margin-bottom-2rem">
          <div class="box-body">
            <p class="u-margin-bottom-0p5rem">This repository is currently <strong>{info.repo.public ? 'public' : 'private'}</strong>.</p>
            <label class="check"><input type="radio" name="rs-vis" checked={isPublic} onchange={() => { isPublic = true; confirmVis = false; }} /> <Icon name="globe" /> Public: anyone can see it</label>
            <label class="check"><input type="radio" name="rs-vis" checked={!isPublic} onchange={() => { isPublic = false; confirmVis = false; }} /> <Icon name="lock" /> Private: only people with access</label>
            {#if isPublic !== info.repo.public}
              {#if !confirmVis}
                <button class="btn u-margin-top-0p5rem" type="button" onclick={() => (confirmVis = true)}>Change visibility…</button>
              {:else}
                <div class="alert info u-margin-top-0p75rem" role="group" aria-label="Confirm visibility change">
                  {isPublic ? 'Everyone, signed in or not, will be able to read this repository and its history.' : 'The repository will disappear for everyone without access, including from Explore.'}
                  <div class="row u-margin-top-0p5rem">
                    <button class="btn primary" type="button" onclick={changeVisibility}>I understand, make it {isPublic ? 'public' : 'private'}</button>
                    <button class="btn" type="button" onclick={() => (confirmVis = false)}>Cancel</button>
                  </div>
                </div>
              {/if}
            {/if}
          </div>
        </div>

        <h2>Collaborators</h2>
        <p class="muted">People who can use this repository besides you. A private repository is visible only to you and them.</p>
        <div class="box" data-testid="collaborators">
          {#each collabs as c (c.username)}
            <div class="box-row" data-testid="collaborator">
              <Avatar name={c.username} size={28} />
              <div class="collab-name">
                <a href={`/${encodeURIComponent(c.username)}`} use:link>{c.username}</a>
                {#if c.display_name}<span class="hint">{c.display_name}</span>{/if}
              </div>
              <select class="collab-role" aria-label={`Role of ${c.username}`} value={c.role} onchange={(e) => changeRole(c, (e.currentTarget as HTMLSelectElement).value as Role)}>
                {#each ROLES as r (r.value)}<option value={r.value}>{r.label}</option>{/each}
              </select>
              <button class="btn small danger" type="button" onclick={() => removeCollab(c)} aria-label={`Remove ${c.username}`}>Remove</button>
            </div>
          {:else}
            <p class="empty">Nobody else has access yet.</p>
          {/each}
        </div>
        <form onsubmit={addCollab} aria-label="Add collaborator" class="inline-form u-margin-bottom-2rem">
          <div class="field collab-grow">
            <label for="co-name">Username</label>
            <input id="co-name" type="text" bind:value={collabName} required autocapitalize="none" spellcheck="false" autocomplete="off" />
          </div>
          <div class="field">
            <label for="co-role">Role</label>
            <select id="co-role" bind:value={collabRole}>
              {#each ROLES as r (r.value)}<option value={r.value}>{r.label}: {r.hint}</option>{/each}
            </select>
          </div>
          <div class="field"><button class="btn primary" type="submit">Add collaborator</button></div>
        </form>

        <h2>Deploy keys</h2>
        <p class="muted">An SSH key that can reach only this repository, for servers and CI. Read-only unless you allow writing.</p>
        <div class="box">
          {#each keys as k (k.id)}
            <div class="box-row" data-testid="deploy-key">
              <Icon name="key" />
              <div class="u-min-width-0_flex-1">
                <strong>{k.title}</strong>
                <span class="badge">{k.read_only === false ? 'read / write' : 'read-only'}</span>
                {#if k.expired}<span class="badge warn">expired</span>{/if}
                <div class="hint"><code>{k.fingerprint_sha256}</code> · added {dateOnly(k.created_at)}</div>
              </div>
              <button class="btn small danger" type="button" onclick={() => removeKey(k)} aria-label={`Remove deploy key ${k.title}`}>Remove</button>
            </div>
          {:else}
            <p class="empty">No deploy keys.</p>
          {/each}
        </div>
        <form class="u-margin-bottom-2rem" onsubmit={addKey} aria-label="Add deploy key">
          <div class="field">
            <label for="dk-title">Title <span class="hint">(optional)</span></label>
            <input id="dk-title" type="text" bind:value={keyTitle} maxlength="100" />
          </div>
          <div class="field">
            <label for="dk-key">Public key</label>
            <textarea id="dk-key" rows="3" bind:value={keyText} required spellcheck="false" placeholder="ssh-ed25519 AAAA… comment"></textarea>
          </div>
          <label class="check"><input type="checkbox" bind:checked={keyWrite} /> Allow write access</label>
          <button class="btn primary" type="submit">Add deploy key</button>
        </form>

        <BranchProtection repoId={info.repo.id} />

        <LabelPolicy repoId={info.repo.id} />

        <Webhooks repoId={info.repo.id} />

        <h2 class="u-color-var-danger">Danger zone</h2>
        <div class="box danger">
          <div class="box-header">Delete this repository</div>
          <div class="box-body">
            <p>Deleting removes the repository and all of its history from this server. This cannot be undone.</p>
            <div class="field">
              <label for="del-confirm">Type <code>{owner}/{name}</code> to confirm</label>
              <input id="del-confirm" type="text" bind:value={confirmText} autocomplete="off" autocapitalize="none" spellcheck="false" />
            </div>
            <button class="btn danger" type="button" disabled={confirmText !== `${owner}/${name}`} onclick={deleteRepo}><Icon name="trash" /> Delete this repository</button>
          </div>
        </div>
      </div>
    {/if}
  {/if}
</Page>
