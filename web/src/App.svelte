<script lang="ts">
  import Layout from './components/Layout.svelte';
  import Home from './pages/Home.svelte';
  import Repo from './pages/Repo.svelte';
  import Commits from './pages/Commits.svelte';
  import CommitPage from './pages/CommitPage.svelte';
  import Admin from './pages/Admin.svelte';
  import Settings from './pages/Settings.svelte';
  import Login from './pages/Login.svelte';
  import NotFound from './pages/NotFound.svelte';
  import { navigate, router } from './lib/router.svelte';
  import { matchRoute, safeNext } from './lib/routes';
  import { loadSession, session } from './lib/session.svelte';

  const route = $derived(matchRoute(router.path));

  loadSession();

  // keep signed-out visitors on the sign-in page, and signed-in ones off it
  $effect(() => {
    if (!session.ready) return;
    if (!session.user && route.name !== 'login') {
      const here = router.path + router.search;
      navigate(here === '/' ? '/login' : `/login?next=${encodeURIComponent(here)}`, true);
    } else if (session.user && route.name === 'login') {
      // signed in (just now, or already): go where they were headed, if that is inside the app
      navigate(safeNext(new URLSearchParams(router.search).get('next')), true);
    }
  });
</script>

{#if !session.ready}
  <p class="loading">Loading…</p>
{:else if route.name === 'login'}
  <main><div class="container"><Login /></div></main>
{:else if session.user}
  <Layout>
    {#if route.name === 'home'}
      <Home />
    {:else if route.name === 'repo'}
      {#key (route.params.owner ?? '') + '/' + (route.params.repo ?? '')}<Repo owner={(route.params.owner ?? '')} name={(route.params.repo ?? '')} />{/key}
    {:else if route.name === 'commits'}
      {#key (route.params.owner ?? '') + '/' + (route.params.repo ?? '')}<Commits owner={(route.params.owner ?? '')} name={(route.params.repo ?? '')} />{/key}
    {:else if route.name === 'commit'}
      {#key (route.params.owner ?? '') + '/' + (route.params.repo ?? '') + (route.params.sha ?? '')}<CommitPage owner={(route.params.owner ?? '')} name={(route.params.repo ?? '')} sha={(route.params.sha ?? '')} />{/key}
    {:else if route.name === 'admin'}
      <Admin />
    {:else if route.name === 'settings'}
      <Settings />
    {:else}
      <NotFound />
    {/if}
  </Layout>
{/if}
