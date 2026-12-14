<script lang="ts">
  import Icon from './Icon.svelte';
  import { copyText } from '../lib/clipboard';

  let { text, label = 'Copy', small = false }: { text: string; label?: string; small?: boolean } = $props();
  let done = $state(false);

  async function copy() {
    if (await copyText(text)) {
      done = true;
      setTimeout(() => (done = false), 1500);
    }
  }
</script>

<button class="btn" class:small type="button" onclick={copy} aria-label={label} title={label}>
  <Icon name={done ? 'check' : 'copy'} />{#if done}<span class="sr-only" role="status">Copied</span>{/if}
</button>
