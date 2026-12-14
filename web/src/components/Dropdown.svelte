<script lang="ts">
  import type { Snippet } from 'svelte';

  let {
    trigger,
    children,
    align = 'left',
    onopen,
  }: {
    trigger: Snippet<[boolean, () => void]>;
    children: Snippet<[() => void]>;
    align?: 'left' | 'right';
    onopen?: () => void;
  } = $props();

  let open = $state(false);
  let root: HTMLElement | undefined = $state();

  function toggle() {
    open = !open;
    if (open) onopen?.();
  }
  const close = () => (open = false);

  function onWindowClick(e: MouseEvent) {
    if (open && root && !root.contains(e.target as Node)) open = false;
  }
  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape' && open) {
      open = false;
      root?.querySelector<HTMLElement>('[aria-haspopup]')?.focus();
    }
  }
</script>

<svelte:window onclick={onWindowClick} onkeydown={onKey} />

<div class="dropdown" bind:this={root}>
  {@render trigger(open, toggle)}
  {#if open}
    <div class="menu {align}" role="menu">{@render children(close)}</div>
  {/if}
</div>
