<script lang="ts">
  import { link } from '../lib/router.svelte';
  import { repoUrl } from '../lib/repo';

  let { owner, name, active, description = '' }: { owner: string; name: string; active: 'code' | 'commits'; description?: string } = $props();
</script>

<h1 class="repo-title"><span>{owner}</span> / <span>{name}</span></h1>
{#if description}<p class="repo-desc">{description}</p>{/if}
<nav class="tabs" aria-label="Repository">
  <a href={repoUrl(owner, name)} use:link aria-current={active === 'code' ? 'page' : undefined}>Code</a>
  <a href={`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/commits`} use:link aria-current={active === 'commits' ? 'page' : undefined}>Commits</a>
</nav>
