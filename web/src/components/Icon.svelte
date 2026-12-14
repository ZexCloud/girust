<script lang="ts">
  import { ICONS } from '../lib/icons';
  let { name, size = 16, class: cls = '' }: { name: string; size?: number; class?: string } = $props();
</script>

<!-- the markup comes from the constant table in lib/icons.ts, never from user input -->
<svg class="icon {cls}" width={size} height={size} viewBox="0 0 16 16" aria-hidden="true" focusable="false">{@html ICONS[name] ?? ''}</svg>
