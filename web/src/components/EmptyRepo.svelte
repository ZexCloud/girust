<script lang="ts">
  import CopyButton from './CopyButton.svelte';
  import { link } from '../lib/router.svelte';
  import { cloneUrl } from '../lib/repo';
  import type { Lookup } from '../lib/types';

  let { info }: { info: Lookup } = $props();
  const url = $derived(cloneUrl(location.origin, info.owner.name, info.repo.name));
  const fresh = $derived(`echo "# ${info.repo.name}" >> README.md
git init -b main
git add README.md
git commit -m "first commit"
git remote add origin ${url}
git push -u origin main`);
  const existing = $derived(`git remote add origin ${url}
git branch -M main
git push -u origin main`);
</script>

<div class="box empty-repo" data-testid="empty-repo">
  <div class="box-header"><h2>Quick setup</h2></div>
  <div class="box-body">
    {#if info.viewer.can_write}
      <div class="clone-box u-max-width-32rem">
        <input type="text" readonly value={url} aria-label="Repository address" onfocus={(e) => e.currentTarget.select()} />
        <CopyButton text={url} label="Copy repository address" />
      </div>
      <p class="hint">
        Git asks for credentials: user name <code>x-token</code> and an access token as the password.
        <a href="/settings/tokens" use:link>Create an access token</a>.
      </p>
      <h3>…or create a new repository on the command line</h3>
      <div class="cmd"><pre>{fresh}</pre></div>
      <h3>…or push an existing repository</h3>
      <p class="hint u-margin-top-0">Your branch must be called <code>main</code> (rename it with <code>git branch -M main</code>).</p>
      <div class="cmd"><pre>{existing}</pre></div>
    {:else}
      <p class="empty">This repository is empty.</p>
    {/if}
  </div>
</div>
