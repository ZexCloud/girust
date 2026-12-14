<script lang="ts">
  import { colourFor } from '../lib/format';
  let { name, size = 24, square = false }: { name: string; size?: number; square?: boolean } = $props();
</script>

<span class="avatar" class:sq={square} style:--s="{size}px" style:background={colourFor(name)} aria-hidden="true">{name.slice(0, 1)}</span>
