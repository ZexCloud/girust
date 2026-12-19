<script lang="ts">
  import Alert from './Alert.svelte';
  import Icon from './Icon.svelte';
  import { ApiError, api } from '../lib/api';

  type Props = { align?: 'left' | 'right' } & (
    | { kind: 'repo'; repoId: string; what: string }
    | { kind: 'issue'; repoId: string; number: number; what: string }
    | { kind: 'user'; username: string; what: string }
  );
  let props: Props = $props();

  const REASONS: [string, string][] = [
    ['spam', 'Spam or advertising'],
    ['abuse', 'Harassment or abuse'],
    ['illegal', 'Illegal content'],
    ['malware', 'Malware or a scam'],
    ['copyright', 'Copyright'],
    ['other', 'Something else'],
  ];

  let open = $state(false);
  let reason = $state('spam');
  let details = $state('');
  let busy = $state(false);
  let sent = $state(false);
  let error = $state('');

  async function send(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    busy = true;
    try {
      const body: Record<string, unknown> = { kind: props.kind, reason, details: details.trim() };
      if (props.kind === 'user') body.username = props.username;
      else body.repo_id = props.repoId;
      if (props.kind === 'issue') body.number = props.number;
      await api.request('POST', '/reports', body);
      sent = true;
    } catch (err) {
      error =
        err instanceof ApiError && err.status >= 400 && err.status < 500 && err.status !== 401
          ? err.message
          : 'The report could not be sent. Try again later.';
    } finally {
      busy = false;
    }
  }

  function key(e: KeyboardEvent) {
    if (e.key === 'Escape') open = false;
  }
</script>

<span class="report-wrap" onkeydown={key} role="presentation">
  <button class="btn small" type="button" title={`Report ${props.what}`} aria-expanded={open} onclick={() => (open = !open)} data-testid="report-button">
    <Icon name="alert" size={14} /> Report
  </button>
  {#if open}
    <div class="report-pop box" class:left={props.align === 'left'} data-testid="report-form">
      {#if sent}
        <div class="box-body">
          <p data-testid="report-sent"><Icon name="check" size={14} /> Thank you. The moderators will look at it.</p>
          <button class="btn small" type="button" onclick={() => (open = false)}>Close</button>
        </div>
      {:else}
        <form class="box-body" onsubmit={send}>
          <p class="u-margin-0"><strong>Report {props.what}</strong></p>
          {#if error}<Alert message={error} />{/if}
          <div class="field">
            <label for="rp-reason">What is wrong?</label>
            <select id="rp-reason" bind:value={reason}>
              {#each REASONS as [value, label] (value)}<option {value}>{label}</option>{/each}
            </select>
          </div>
          <div class="field">
            <label for="rp-details">Details {reason === 'other' ? '' : '(optional)'}</label>
            <textarea id="rp-details" rows="3" maxlength="2000" bind:value={details} required={reason === 'other'}></textarea>
          </div>
          <div class="row">
            <button class="btn primary small" type="submit" disabled={busy}>Send report</button>
            <button class="btn small" type="button" onclick={() => (open = false)}>Cancel</button>
          </div>
        </form>
      {/if}
    </div>
  {/if}
</span>
