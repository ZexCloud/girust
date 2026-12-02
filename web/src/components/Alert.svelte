<script lang="ts">
  let { kind = 'error', message }: { kind?: 'error' | 'info'; message: string } = $props();
</script>

<!-- the message is text, never markup: it can contain what a user typed -->
<div class="alert {kind}" role={kind === 'error' ? 'alert' : 'status'}>{message}</div>
