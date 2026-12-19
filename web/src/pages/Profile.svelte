<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Avatar from '../components/Avatar.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoRow from '../components/RepoRow.svelte';
  import ReportButton from '../components/ReportButton.svelte';
  import { session } from '../lib/session.svelte';
  import { api, ApiError } from '../lib/api';
  import { dateOnly } from '../lib/format';
  import type { Profile } from '../lib/types';
  import { setTitle } from '../lib/title';

  let { owner }: { owner: string } = $props();

  let profile = $state<Profile | null>(null);
  let repos = $state<Profile['repos']>([]);
  let loading = $state(true);
  let missing = $state(false);
  let error = $state('');
  let filter = $state('');

  $effect(() => setTitle(owner));
  const shown = $derived(repos.filter((r) => r.name.includes(filter.trim().toLowerCase())));

  async function load() {
    try {
      const p = await api.request<Profile>('GET', `/profiles/${encodeURIComponent(owner)}`);
      profile = p;
      repos = p.repos;
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) missing = true;
      else error = 'The profile could not be loaded.';
    } finally {
      loading = false;
    }
  }
  load();
</script>

<Page width="narrow">
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if missing}
    <div class="empty" data-testid="not-found">
      <h1>Nobody here</h1>
      <p>There is no user or organisation called “{owner}”.</p>
    </div>
  {:else if profile}
    <div class="layout-home">
      <aside>
        <Avatar name={profile.name} size={72} square />
        <h1 class="u-margin-top-0p75rem_margin-bottom-0">{profile.display_name || profile.name}</h1>
        {#if profile.display_name}<div class="muted u-font-size-1p1rem">{profile.name}</div>{/if}
        <p class="muted u-margin-top-0p75rem"><Icon name="clock" size={14} /> Joined {dateOnly(profile.created_at)}</p>
        {#if session.user && profile.is_user && session.user.username !== profile.name}
          <ReportButton align="left" kind="user" username={profile.name} what={`@${profile.name}`} />
        {/if}
      </aside>
      <section>
        {#if error}<Alert message={error} />{/if}
        <div class="search-row">
          <input type="search" placeholder="Find a repository…" aria-label="Find a repository" bind:value={filter} />
        </div>
        <div class="box">
          <div class="box-header"><h2>Repositories</h2><span class="counter">{repos.length}</span></div>
          {#if repos.length === 0}
            <p class="empty" data-testid="no-repos">{profile.name} has no public repositories.</p>
          {:else}
            <ul class="repo-list" data-testid="repo-list">
              {#each shown as r (r.id)}
                <li><RepoRow owner={profile.name} name={r.name} description={r.description} isPublic={r.public} activity={r.last_push_at ?? r.created_at} showOwner={false} /></li>
              {:else}
                <li class="empty">No repository matches.</li>
              {/each}
            </ul>
          {/if}
        </div>
      </section>
    </div>
  {/if}
</Page>
