<script lang="ts">
  import type { Language } from '../lib/types';

  let { languages }: { languages: Language[] } = $props();

  // very small shares would be invisible slivers; they stay in the list but get a minimum width
  const shown = $derived(languages.filter((l) => l.percent > 0));
</script>

{#if shown.length}
  <div class="side-section" data-testid="languages">
    <h3>Languages</h3>
    <div class="lang-bar" role="img" aria-label={shown.map((l) => `${l.name} ${l.percent}%`).join(', ')}>
      {#each shown as l (l.name)}
        <span class="lang-seg" style:flex-grow={l.percent} style:background={l.color} title={`${l.name} ${l.percent}%`}></span>
      {/each}
    </div>
    <ul class="lang-list">
      {#each shown as l (l.name)}
        <li><span class="lang-dot" style:background={l.color}></span><strong>{l.name}</strong> <span class="muted">{l.percent}%</span></li>
      {/each}
    </ul>
  </div>
{/if}
