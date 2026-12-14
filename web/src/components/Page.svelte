<script lang="ts">
  import type { Snippet } from 'svelte';
  let { children, width = 'wide' }: { children: Snippet; width?: 'wide' | 'narrow' | 'tight' } = $props();
</script>

<div class="container {width === 'wide' ? '' : width}">{@render children()}</div>
