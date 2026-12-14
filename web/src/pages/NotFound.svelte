<script lang="ts">
  import { link } from '../lib/router.svelte';
  import { setTitle } from '../lib/title';
  setTitle('Page not found');
</script>

<section class="card narrow">
  <h1>Page not found</h1>
  <p>There is nothing at this address.</p>
  <a href="/" use:link>Back to the start page</a>
</section>
