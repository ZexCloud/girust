<script lang="ts">
  import { labelText } from '../lib/labels';
  import type { LabelRef } from '../lib/types';

  let { label }: { label: LabelRef } = $props();
</script>

<span class="label-chip" style:background={label.color} style:color={labelText(label.color)} title={label.description || label.name}>{label.name}</span>
