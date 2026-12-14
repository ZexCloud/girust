<script lang="ts">
  import Icon from './Icon.svelte';
  import { link } from '../lib/router.svelte';
  import { bytes, timeAgo } from '../lib/format';
  import { repoUrl } from '../lib/repo';

  let {
    owner,
    name,
    description = '',
    isPublic,
    activity,
    size,
    showOwner = true,
  }: {
    owner: string;
    name: string;
    description?: string;
    isPublic: boolean;
    activity?: string;
    size?: number;
    showOwner?: boolean;
  } = $props();
</script>

<div class="row u-align-items-baseline">
  <Icon name="repo" />
  <a class="repo-name" href={repoUrl(owner, name)} use:link>{showOwner ? `${owner}/${name}` : name}</a>
  <span class="badge">{isPublic ? 'Public' : 'Private'}</span>
</div>
{#if description}<p class="repo-desc">{description}</p>{/if}
<div class="repo-meta">
  {#if activity}<span><Icon name="clock" size={14} /> Updated {timeAgo(activity)}</span>{/if}
  {#if size}<span>{bytes(size)}</span>{/if}
</div>
