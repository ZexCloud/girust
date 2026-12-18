<script lang="ts">
  import Icon from './Icon.svelte';
  import { link } from '../lib/router.svelte';
  import { repoUrl } from '../lib/repo';
  import type { Lookup } from '../lib/types';

  let { info, active }: { info: Lookup; active: 'code' | 'commits' | 'branches' | 'issues' | 'pulls' | 'settings' } = $props();
  const base = $derived(`/${encodeURIComponent(info.owner.name)}/${encodeURIComponent(info.repo.name)}`);
</script>

<div class="repo-head">
  <h1 class="repo-title">
    <Icon name="repo" size={18} />
    <a href={`/${encodeURIComponent(info.owner.name)}`} use:link>{info.owner.name}</a>
    <span class="muted">/</span>
    <strong><a href={repoUrl(info.owner.name, info.repo.name)} use:link>{info.repo.name}</a></strong>
    <span class="badge">{info.repo.public ? 'Public' : 'Private'}</span>
    <span class="push repo-actions">
      <a class="btn small" href={`${base}/fork`} use:link data-testid="fork-button"><Icon name="branch" size={14} /> Fork</a>
      <a class="btn small" href={`${base}/forks`} use:link aria-label={`${info.forks} forks`}>{info.forks}</a>
    </span>
  </h1>
  {#if info.forked_from}
    <p class="muted forked-from" data-testid="forked-from">forked from <a href={repoUrl(info.forked_from.owner, info.forked_from.name)} use:link>{info.forked_from.owner}/{info.forked_from.name}</a></p>
  {/if}
</div>
<nav class="tabnav u-margin-bottom-1rem" aria-label="Repository">
  <a href={repoUrl(info.owner.name, info.repo.name)} use:link aria-current={active === 'code' ? 'page' : undefined}><Icon name="code" /> Code</a>
  <a href={`${base}/issues`} use:link aria-current={active === 'issues' ? 'page' : undefined}>
    <Icon name="issue" /> Issues {#if info.open_issues}<span class="counter">{info.open_issues}</span>{/if}
  </a>
  <a href={`${base}/pulls`} use:link aria-current={active === 'pulls' ? 'page' : undefined}>
    <Icon name="pull" /> Pull requests {#if info.open_pulls}<span class="counter">{info.open_pulls}</span>{/if}
  </a>
  <a href={`${base}/commits`} use:link aria-current={active === 'commits' ? 'page' : undefined}><Icon name="history" /> Commits</a>
  <a href={`${base}/branches`} use:link aria-current={active === 'branches' ? 'page' : undefined}>
    <Icon name="branch" /> Branches <span class="counter">{info.branches}</span>
  </a>
  {#if info.viewer.can_admin}
    <a href={`${base}/settings`} use:link aria-current={active === 'settings' ? 'page' : undefined}><Icon name="sliders" /> Settings</a>
  {/if}
</nav>
