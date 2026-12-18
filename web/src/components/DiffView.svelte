<script lang="ts">
  import Icon from './Icon.svelte';
  import { parseDiff } from '../lib/diff';
  import { plural } from '../lib/format';

  let { patch, stats }: { patch: string; stats?: { files_changed: number; additions: number; deletions: number } } = $props();

  let collapsed = $state<Record<string, boolean>>({});
  const files = $derived(parseDiff(patch));
  const sign = { add: '+', del: '−', ctx: '', hunk: '', note: '' } as const;
</script>

<p class="muted">
  Showing {plural(stats?.files_changed ?? files.length, 'changed file')} with
  <strong class="u-color-var-accent">{stats?.additions ?? 0} additions</strong> and
  <strong class="u-color-var-danger">{stats?.deletions ?? 0} deletions</strong>.
</p>

{#each files as f (f.path)}
  <div class="box diff-file" aria-label={f.path}>
    <button class="box-header u-width-100_border-0_text-align-left_border-bottom-1px-solid-var-border" type="button" onclick={() => (collapsed[f.path] = !collapsed[f.path])} aria-expanded={!collapsed[f.path]}>
      <Icon name={collapsed[f.path] ? 'right' : 'down'} size={14} />
      <span class="u-overflow-wrap-anywhere">{f.oldPath ? `${f.oldPath} → ` : ''}{f.path}</span>
      {#if f.status !== 'modified'}<span class="badge">{f.status}</span>{/if}
      <span class="diff-stat"><span class="plus">+{f.additions}</span> <span class="minus">−{f.deletions}</span></span>
    </button>
    {#if !collapsed[f.path]}
      <div class="diff-wrap">
        <table class="diff-table" data-testid="diff">
          <tbody>
            {#each f.rows as r, i (i)}
              {#if r.kind === 'hunk' || r.kind === 'note'}
                <tr class="hunk"><td colspan="4">{r.text}</td></tr>
              {:else}
                <tr class={r.kind}>
                  <td class="num">{r.oldNo ?? ''}</td>
                  <td class="num">{r.newNo ?? ''}</td>
                  <td class="sign">{sign[r.kind]}</td>
                  <td class="code">{r.text}</td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
      </div>
      {#if f.truncated}<p class="binary-note">This file's diff is very long: only the first lines are shown.</p>{/if}
    {/if}
  </div>
{:else}
  <p class="empty">No file changes.</p>
{/each}
