<script lang="ts">
  import Admin from './pages/Admin.svelte';
  import Branches from './pages/Branches.svelte';
  import CommitPage from './pages/CommitPage.svelte';
  import Commits from './pages/Commits.svelte';
  import Explore from './pages/Explore.svelte';
  import Home from './pages/Home.svelte';
  import Layout from './components/Layout.svelte';
  import Login from './pages/Login.svelte';
  import NewRepo from './pages/NewRepo.svelte';
  import NotFound from './pages/NotFound.svelte';
  import Profile from './pages/Profile.svelte';
  import Repo from './pages/Repo.svelte';
  import RepoSettings from './pages/RepoSettings.svelte';
  import Settings from './pages/Settings.svelte';
  import Setup from './pages/Setup.svelte';
  import Signup from './pages/Signup.svelte';
  import Fork from './pages/Fork.svelte';
  import Forks from './pages/Forks.svelte';
  import Labels from './pages/Labels.svelte';
  import Notifications from './pages/Notifications.svelte';
  import NewThread from './pages/NewThread.svelte';
  import Thread from './pages/Thread.svelte';
  import Tracker from './pages/Tracker.svelte';
  import VerifyEmail from './pages/VerifyEmail.svelte';
  import ForgotPassword from './pages/ForgotPassword.svelte';
  import ResetPassword from './pages/ResetPassword.svelte';
  import { instance, loadInstance } from './lib/instance.svelte';
  import { navigate, router } from './lib/router.svelte';
  import { NEEDS_LOGIN, matchRoute, safeNext } from './lib/routes';
  import { loadSession, session } from './lib/session.svelte';

  const route = $derived(matchRoute(router.path));
  const p = (k: string) => route.params[k] ?? '';

  loadSession();
  loadInstance();

  // Public pages (home, explore, profiles, repositories) need no account; settings, admin and
  // "new repository" send a signed-out visitor to sign in and bring them back afterwards.
  $effect(() => {
    if (!session.ready || !instance.ready) return;
    if (instance.setupNeeded && route.name !== 'setup') {
      navigate('/setup', true); // a new server: finish the setup first
    } else if (route.name === 'setup' && !instance.setupNeeded && !instance.justSetUp) {
      navigate('/', true); // already set up
    } else if (!session.user && NEEDS_LOGIN.has(route.name)) {
      navigate(`/login?next=${encodeURIComponent(router.path + router.search)}`, true);
    } else if (session.user && (route.name === 'signup' || route.name === 'forgot-password')) {
      navigate('/', true); // already has an account
    } else if (session.user && route.name === 'login') {
      // signed in (just now, or already): go where they were headed, if that is inside the app
      navigate(safeNext(new URLSearchParams(router.search).get('next')), true);
    }
  });
</script>

{#if !session.ready || !instance.ready}
  <p class="loading">Loading…</p>
{:else if route.name === 'setup' && (instance.setupNeeded || instance.justSetUp)}
  <main><div class="container"><Setup /></div></main>
{:else if route.name === 'login'}
  <main><div class="container"><Login /></div></main>
{:else if route.name === 'signup' && !session.user}
  <main><div class="container"><Signup /></div></main>
{:else if route.name === 'verify-email'}
  <main><div class="container"><VerifyEmail /></div></main>
{:else if route.name === 'forgot-password' && !session.user}
  <main><div class="container"><ForgotPassword /></div></main>
{:else if route.name === 'reset-password'}
  <main><div class="container"><ResetPassword /></div></main>
{:else if NEEDS_LOGIN.has(route.name) && !session.user}
  <p class="loading">Loading…</p>
{:else}
  <Layout>
    {#if route.name === 'home'}
      {#key session.user?.id ?? 'anon'}<Home />{/key}
    {:else if route.name === 'explore'}
      <Explore />
    {:else if route.name === 'new'}
      <NewRepo />
    {:else if route.name === 'profile'}
      {#key p('owner')}<Profile owner={p('owner')} />{/key}
    {:else if route.name === 'repo'}
      {#key p('owner') + '/' + p('repo')}<Repo owner={p('owner')} name={p('repo')} />{/key}
    {:else if route.name === 'repo-settings'}
      {#key p('owner') + '/' + p('repo')}<RepoSettings owner={p('owner')} name={p('repo')} />{/key}
    {:else if route.name === 'commits'}
      {#key p('owner') + '/' + p('repo')}<Commits owner={p('owner')} name={p('repo')} />{/key}
    {:else if route.name === 'branches'}
      {#key p('owner') + '/' + p('repo')}<Branches owner={p('owner')} name={p('repo')} />{/key}
    {:else if route.name === 'issues' || route.name === 'pulls'}
      {#key p('owner') + '/' + p('repo') + route.name}<Tracker owner={p('owner')} name={p('repo')} kind={route.name === 'issues' ? 'issue' : 'pull'} />{/key}
    {:else if route.name === 'issue-new' || route.name === 'pull-new'}
      {#key p('owner') + '/' + p('repo') + route.name}<NewThread owner={p('owner')} name={p('repo')} kind={route.name === 'issue-new' ? 'issue' : 'pull'} />{/key}
    {:else if route.name === 'notifications'}
      <Notifications />
    {:else if route.name === 'fork'}
      {#key p('owner') + '/' + p('repo')}<Fork owner={p('owner')} name={p('repo')} />{/key}
    {:else if route.name === 'forks'}
      {#key p('owner') + '/' + p('repo')}<Forks owner={p('owner')} name={p('repo')} />{/key}
    {:else if route.name === 'labels'}
      {#key p('owner') + '/' + p('repo')}<Labels owner={p('owner')} name={p('repo')} />{/key}
    {:else if route.name === 'issue' || route.name === 'pull'}
      {#key p('owner') + '/' + p('repo') + route.name + p('number')}<Thread owner={p('owner')} name={p('repo')} kind={route.name === 'issue' ? 'issue' : 'pull'} number={Number(p('number'))} tab={p('tab')} />{/key}
    {:else if route.name === 'commit'}
      {#key p('owner') + '/' + p('repo') + p('sha')}<CommitPage owner={p('owner')} name={p('repo')} sha={p('sha')} />{/key}
    {:else if route.name === 'admin'}
      <Admin />
    {:else if route.name === 'settings'}
      <Settings tab={p('tab') || 'profile'} />
    {:else}
      <NotFound />
    {/if}
  </Layout>
{/if}
