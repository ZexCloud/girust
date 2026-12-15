<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Icon from '../components/Icon.svelte';
  import Page from '../components/Page.svelte';
  import RepoRow from '../components/RepoRow.svelte';
  import { api } from '../lib/api';
  import { instance } from '../lib/instance.svelte';
  import { link } from '../lib/router.svelte';
  import { session } from '../lib/session.svelte';
  import type { ExploreItem, Namespace, Repo } from '../lib/types';
  import { setTitle } from '../lib/title';

  $effect(() => setTitle(session.user ? 'Dashboard' : ''));
  // ---- signed in: your repositories and what is new on the server
  let mine = $state<Repo[]>([]);
  let namespaces = $state<Namespace[]>([]);
  let discover = $state<ExploreItem[]>([]);
  let loading = $state(true);
  let error = $state('');
  let filter = $state('');

  const nsName = (id: string) => namespaces.find((n) => n.id === id)?.name ?? '?';
  const shown = $derived(mine.filter((r) => `${nsName(r.namespace_id)}/${r.name}`.includes(filter.trim().toLowerCase())));

  async function pages<T>(path: string, max = 5): Promise<T[]> {
    const out: T[] = [];
    let p = path;
    for (let i = 0; i < max; i++) {
      const page = await api.page<T>(p);
      out.push(...page.items);
      if (!page.hasMore || !page.nextCursor) break;
      p = `${path}${path.includes('?') ? '&' : '?'}cursor=${encodeURIComponent(page.nextCursor)}`;
    }
    return out;
  }

  async function load() {
    try {
      const [r, n, d] = await Promise.all([
        session.user ? pages<Repo>('/repos') : Promise.resolve([]),
        session.user ? api.page<Namespace>('/namespaces') : Promise.resolve({ items: [] as Namespace[] }),
        api.page<ExploreItem>('/explore/repos'),
      ]);
      mine = r;
      namespaces = n.items;
      discover = d.items.filter((x) => !r.some((m) => m.id === x.id)).slice(0, 8);
    } catch {
      error = 'The repositories could not be loaded.';
    } finally {
      loading = false;
    }
  }
  load();
</script>

{#if !session.user}
  <Page width="narrow">
    <section class="hero">
      <h1>Your code, on your own server.</h1>
      <p>girust is a self-hosted Git forge written in Rust. Browse public repositories below, or sign in to see your own.</p>
      <div class="row u-justify-content-center">
        {#if instance.signupOpen}
          <a class="btn primary" href="/signup" use:link>Create an account</a>
          <a class="btn" href="/login" use:link>Sign in</a>
        {:else}
          <a class="btn primary" href="/login" use:link>Sign in</a>
        {/if}
        <a class="btn" href="/explore" use:link><Icon name="compass" /> Explore repositories</a>
      </div>
      {#if !instance.signupOpen}<p class="hint">Accounts are created by this server's administrator.</p>{/if}
    </section>
    {#if error}<Alert message={error} />{/if}
    <div class="box" data-testid="discover">
      <div class="box-header"><Icon name="globe" /><h2>Public repositories</h2><span class="spacer"></span><a href="/explore" use:link>See all</a></div>
      {#if loading}
        <p class="loading">Loading…</p>
      {:else if discover.length === 0}
        <p class="empty">No public repositories yet.</p>
      {:else}
        <ul class="repo-list">
          {#each discover as r (r.id)}
            <li><RepoRow owner={r.owner} name={r.name} description={r.description} isPublic={true} activity={r.last_push_at ?? r.created_at} size={r.size_bytes} /></li>
          {/each}
        </ul>
      {/if}
    </div>
  </Page>
{:else}
  <Page width="narrow">
    <div class="layout-home">
      <aside aria-label="Your repositories">
        <div class="box" data-testid="your-repos">
          <div class="box-header">
            <h2>Repositories</h2>
            <span class="counter">{mine.length}</span>
            <span class="spacer"></span>
            <a class="btn small primary" href="/new" use:link><Icon name="plus" size={14} /> New</a>
          </div>
          {#if mine.length > 5}
            <div class="box-body u-padding-bottom-0"><input type="search" placeholder="Find a repository…" aria-label="Find a repository" bind:value={filter} /></div>
          {/if}
          {#if loading}
            <p class="loading">Loading…</p>
          {:else if mine.length === 0}
            <div class="empty" data-testid="no-repos">
              <p>You don't have any repositories yet.</p>
              <a class="btn primary" href="/new" use:link>Create your first repository</a>
            </div>
          {:else}
            <ul class="repo-list" data-testid="repo-list">
              {#each shown as r (r.id)}
                <li class="u-padding-0p55rem-1rem">
                  <div class="row u-gap-0p5rem">
                    <Icon name={r.public ? 'repo' : 'lock'} />
                    <a href={`/${encodeURIComponent(nsName(r.namespace_id))}/${encodeURIComponent(r.name)}`} use:link>{nsName(r.namespace_id)}/{r.name}</a>
                  </div>
                </li>
              {:else}
                <li class="empty u-padding-0p75rem-1rem">No repository matches.</li>
              {/each}
            </ul>
          {/if}
        </div>
      </aside>

      <section aria-label="Discover">
        <h1 class="u-font-size-1p3rem">Welcome back, {session.user.display_name || session.user.username}</h1>
        {#if error}<Alert message={error} />{/if}
        <div class="box">
          <div class="box-header"><Icon name="compass" /><h2>Recently active on this server</h2><span class="spacer"></span><a href="/explore" use:link>Explore</a></div>
          {#if loading}
            <p class="loading">Loading…</p>
          {:else if discover.length === 0}
            <p class="empty">Nothing from other people yet. Public repositories will show up here.</p>
          {:else}
            <ul class="repo-list">
              {#each discover as r (r.id)}
                <li><RepoRow owner={r.owner} name={r.name} description={r.description} isPublic={true} activity={r.last_push_at ?? r.created_at} size={r.size_bytes} /></li>
              {/each}
            </ul>
          {/if}
        </div>
      </section>
    </div>
  </Page>
{/if}
