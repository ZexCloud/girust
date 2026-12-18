<script lang="ts">
  import Icon from './Icon.svelte';
  import { parseDiff } from '../lib/diff';
  import { plural } from '../lib/format';
  import type { DraftLineComment, LineComment } from '../lib/types';

  interface Review {
    comments: LineComment[];
    drafts: DraftLineComment[];
    /** May start a line comment (signed in, pull request open). */
    canComment: boolean;
    onadd: (d: DraftLineComment) => void;
    onremove: (index: number) => void;
  }
  let { patch, stats, review }: { patch: string; stats?: { files_changed: number; additions: number; deletions: number }; review?: Review } = $props();

  // the line being commented on, and what has been typed
  let composing = $state<{ path: string; side: 'old' | 'new'; line: number } | null>(null);
  let text = $state('');
  const at = (kind: string, oldNo?: number, newNo?: number): { side: 'old' | 'new'; line: number } | null =>
    kind === 'del' ? (oldNo ? { side: 'old', line: oldNo } : null) : newNo ? { side: 'new', line: newNo } : null;
  const same = (a: { path: string; side: string; line: number }, b: { path: string; side: string; line: number }) => a.path === b.path && a.side === b.side && a.line === b.line;
  function add() {
    if (!composing || !text.trim() || !review) return;
    review.onadd({ ...composing, body: text.trim() });
    composing = null;
    text = '';
  }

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
                {@const pos = at(r.kind, r.oldNo, r.newNo)}
                <tr class={r.kind}>
                  <td class="num">{r.oldNo ?? ''}</td>
                  <td class="num">{r.newNo ?? ''}</td>
                  <td class="sign">
                    {#if review?.canComment && pos}
                      <button class="line-add" type="button" aria-label={`Comment on line ${pos.line}`} onclick={() => { composing = { path: f.path, ...pos }; text = ''; }}>+</button>
                    {/if}
                    {sign[r.kind]}
                  </td>
                  <td class="code">{r.text}</td>
                </tr>
                {#if review && pos}
                  {@const here = { path: f.path, ...pos }}
                  {#each review.comments.filter((c) => same(c, here)) as c (c.id)}
                    <tr class="line-comment" data-testid="line-comment">
                      <td colspan="4">
                        <strong>{c.author}</strong>{#if c.outdated} <span class="badge">outdated</span>{/if}
                        <div class="markdown">{@html c.body_html}</div>
                      </td>
                    </tr>
                  {/each}
                  {#each review.drafts as d, di (di)}
                    {#if same(d, here)}
                      <tr class="line-comment pending" data-testid="draft-comment">
                        <td colspan="4">
                          <span class="badge">pending</span> {d.body}
                          <button class="btn small ghost" type="button" onclick={() => review.onremove(di)}>Remove</button>
                        </td>
                      </tr>
                    {/if}
                  {/each}
                  {#if composing && same(composing, here)}
                    <tr class="line-comment composing">
                      <td colspan="4">
                        <textarea bind:value={text} rows="3" maxlength="8192" aria-label="Line comment" placeholder="Comment on this line (Markdown)"></textarea>
                        <div class="row">
                          <button class="btn small primary" type="button" onclick={add} disabled={!text.trim()}>Add to review</button>
                          <button class="btn small" type="button" onclick={() => (composing = null)}>Cancel</button>
                        </div>
                      </td>
                    </tr>
                  {/if}
                {/if}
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
