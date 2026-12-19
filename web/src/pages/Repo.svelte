<script lang="ts">
  import Alert from '../components/Alert.svelte';
  import Avatar from '../components/Avatar.svelte';
  import BranchMenu from '../components/BranchMenu.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import Dropdown from '../components/Dropdown.svelte';
  import EmptyRepo from '../components/EmptyRepo.svelte';
  import FileFinder from '../components/FileFinder.svelte';
  import Icon from '../components/Icon.svelte';
  import Languages from '../components/Languages.svelte';
  import Page from '../components/Page.svelte';
  import RepoHeader from '../components/RepoHeader.svelte';
  import { ApiError, api } from '../lib/api';
  import { copyText } from '../lib/clipboard';
  import { isImage, isSvg } from '../lib/files';
  import { highlightLines } from '../lib/highlight';
  import { setTitle } from '../lib/title';
  import { bytes, firstLine, plural, shortSha, timeAgo } from '../lib/format';
  import { archiveUrl, blobApi, cloneUrl, crumbs, lookupRepo, rawUrl, repoUrl, treeApi } from '../lib/repo';
  import { link, router } from '../lib/router.svelte';
  import type { Blob, Commit, Language, Lookup, Readme, TreeEntry } from '../lib/types';

  let { owner, name }: { owner: string; name: string } = $props();

  const query = $derived(new URLSearchParams(router.search));
  const path = $derived((query.get('path') ?? '').replace(/^\/+|\/+$/g, ''));

  let info = $state<Lookup | null>(null);
  let loading = $state(true);
  let fatal = $state('');
  const current = $derived(query.get('ref') || info?.default_branch || '');

  let entries = $state<TreeEntry[]>([]);
  let blob = $state<Blob | null>(null);
  let readme = $state<Readme | null>(null);
  let languages = $state<Language[]>([]);
  let fileCommit = $state<Commit | null>(null);
  let dirCommit = $state<Commit | null>(null);
  let error = $state('');
  let contentLoading = $state(false);
  let preview = $state(true);
  let hl = $state(0);

  $effect(() => {
    const [o, n] = [owner, name];
    info = null;
    loading = true;
    fatal = '';
    lookupRepo(o, n)
      .then((l) => {
        info = l;
      })
      .catch(() => {
        fatal = 'The repository could not be loaded.';
      })
      .finally(() => (loading = false));
  });

  $effect(() => {
    setTitle(path ? `${path.split('/').pop()}` : '', `${owner}/${name}`);
  });

  // what is being looked at: reload when the ref or the path changes
  $effect(() => {
    if (!info || info.empty || !current) return;
    const id = info.repo.id;
    const [r, p] = [current, path];
    blob = null;
    readme = null;
    languages = [];
    fileCommit = null;
    dirCommit = null;
    entries = [];
    error = '';
    preview = true;
    hl = Number(/^#L(\d+)$/.exec(location.hash)?.[1] ?? 0);
    contentLoading = true;
    (async () => {
      try {
        let isFile = false;
        if (p) {
          // ask the parent directory what this is, so nothing is requested that is bound to fail
          const parent = p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '';
          const siblings = (await api.request<TreeEntry[]>('GET', treeApi(id, r, parent, false))) ?? [];
          const here = siblings.find((e) => e.path === p);
          if (!here) {
            error = 'That path does not exist at this ref.';
            return;
          }
          isFile = here.type !== 'dir';
        }
        if (isFile) {
          const [b, c] = await Promise.all([
            api.request<Blob>('GET', blobApi(id, r, p)),
            api
              .request<Commit[]>('GET', `/repos/${encodeURIComponent(id)}/commits?ref=${encodeURIComponent(r)}&path=${encodeURIComponent(p)}&limit=1`)
              .catch(() => null),
          ]);
          blob = b;
          fileCommit = c?.[0] ?? null;
        } else {
          const [list0, newest] = await Promise.all([
            api.request<TreeEntry[]>('GET', treeApi(id, r, p)),
            api
              .request<Commit[]>('GET', `/repos/${encodeURIComponent(id)}/commits?ref=${encodeURIComponent(r)}${p ? `&path=${encodeURIComponent(p)}` : ''}&limit=1`)
              .catch(() => null),
          ]);
          const list = list0 ?? [];
          dirCommit = newest?.[0] ?? null;
          entries = [...list].sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1));
          if (!p) {
            // the language bar is a nicety: it fills in when ready and never blocks the page
            api
              .request<Language[]>('GET', `/repos/${encodeURIComponent(id)}/languages?ref=${encodeURIComponent(r)}`)
              .then((l) => {
                if (current === r) languages = l ?? [];
              })
              .catch(() => {});
            readme = await api
              .request<Readme>('GET', `/repos/${encodeURIComponent(id)}/readme?render=html&ref=${encodeURIComponent(r)}`)
              .catch(() => null);
          }
        }
      } catch (e) {
        error = e instanceof ApiError && e.status === 404 ? 'That path does not exist at this ref.' : 'It could not be loaded.';
      } finally {
        contentLoading = false;
      }
    })();
  });

  const base = $derived(`/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`);
  const lines = $derived(blob && !blob.is_binary ? highlightLines(blob.content, path) : []);
  const picture = $derived(isImage(path) || isSvg(path));
  const hasPreview = $derived(!!blob?.html || isSvg(path));
  const parentPath = $derived(path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '');

  function pickLine(n: number, e: MouseEvent) {
    e.preventDefault();
    hl = n;
    history.replaceState(null, '', `${location.pathname}${location.search}#L${n}`);
  }

  let copiedFile = $state(false);
  async function copyFile() {
    if (blob && (await copyText(blob.content))) {
      copiedFile = true;
      setTimeout(() => (copiedFile = false), 1500);
    }
  }
</script>

<Page>
  {#if loading}
    <p class="loading">Loading…</p>
  {:else if fatal}
    <Alert message={fatal} />
  {:else if !info}
    <div class="empty" data-testid="not-found">
      <h1>Repository not found</h1>
      <p>This repository does not exist, or you cannot see it.</p>
    </div>
  {:else}
    <RepoHeader {info} active="code" />
    {#if info.takedown}
      <!-- the notice is in the header; there is nothing else to show -->
    {:else if info.empty}
      <EmptyRepo {info} />
    {:else}
      {#if error}<Alert message={error} />{/if}
      <div class:layout-side={!path && !blob}>
        <div class="u-min-width-0">
          <div class="repo-toolbar">
            <BranchMenu id={info.repo.id} {current} hrefFor={(r) => repoUrl(owner, name, r, path)} />
            <FileFinder id={info.repo.id} {owner} {name} {current} />
            <nav class="crumbs" aria-label="Path">
              <a href={repoUrl(owner, name, current)} use:link><strong>{name}</strong></a>
              {#each crumbs(path) as c, i (c.path)}
                <span class="sep">/</span>
                {#if i === crumbs(path).length - 1}<strong>{c.name}</strong>{:else}<a href={repoUrl(owner, name, current, c.path)} use:link>{c.name}</a>{/if}
              {/each}
            </nav>
            <span class="spacer"></span>
            <Dropdown align="right">
              {#snippet trigger(open, toggle)}
                <button class="btn primary" type="button" aria-haspopup="menu" aria-expanded={open} onclick={toggle}>
                  <Icon name="download" /> Code <Icon name="down" size={12} />
                </button>
              {/snippet}
              {#snippet children(close)}
                <div class="menu-head">Clone with HTTP</div>
                <div class="u-padding-0-0p75rem-0p5rem">
                  <div class="clone-box">
                    <input type="text" readonly value={cloneUrl(location.origin, owner, name)} aria-label="Clone address" onfocus={(e) => e.currentTarget.select()} />
                    <CopyButton text={cloneUrl(location.origin, owner, name)} label="Copy clone address" />
                  </div>
                </div>
                <div class="menu-sep"></div>
                <a class="menu-item" href={archiveUrl(info!.repo.id, current, 'zip')} download onclick={close} role="menuitem"><Icon name="download" /> Download ZIP</a>
                <a class="menu-item" href={archiveUrl(info!.repo.id, current, 'tar.gz')} download onclick={close} role="menuitem"><Icon name="download" /> Download tar.gz</a>
              {/snippet}
            </Dropdown>
          </div>

          {#if contentLoading && !error}
            <div class="box"><p class="loading">Loading…</p></div>
          {:else if blob}
            <div class="box" aria-label="File">
              {#if fileCommit}
                <div class="commit-bar">
                  <Avatar name={fileCommit.author.name} size={20} />
                  <span class="who">{fileCommit.author.name}</span>
                  <span class="msg"><a href={`${base}/commit/${fileCommit.sha}`} use:link>{firstLine(fileCommit.message)}</a></span>
                  <span class="muted" title={fileCommit.author.date}>{timeAgo(fileCommit.author.date)}</span>
                </div>
              {/if}
              <div class="file-head">
                <Icon name="file" />
                <strong>{path.split('/').pop()}</strong>
                <span class="stat">{plural(lines.length, 'line')} · {bytes(blob.size)}</span>
                <span class="spacer"></span>
                {#if hasPreview}
                  <div class="seg" role="group" aria-label="View">
                    <button class="seg-btn" type="button" aria-pressed={preview} onclick={() => (preview = true)}>Preview</button>
                    <button class="seg-btn" type="button" aria-pressed={!preview} onclick={() => (preview = false)}>Code</button>
                  </div>
                {/if}
                <a class="btn small" href={rawUrl(info.repo.id, current, path)} target="_blank" rel="noopener">Raw</a>
                {#if !blob.is_binary}
                  <button class="btn small" type="button" onclick={copyFile} aria-label="Copy file contents">
                    <Icon name={copiedFile ? 'check' : 'copy'} /> {copiedFile ? 'Copied' : 'Copy'}
                  </button>
                {/if}
                <a class="btn small" href={`${base}/commits?ref=${encodeURIComponent(current)}&path=${encodeURIComponent(path)}`} use:link><Icon name="history" /> History</a>
              </div>
              {#if picture && (isImage(path) || preview)}
                <div class="image-view" data-testid="image-view"><img src={rawUrl(info.repo.id, current, path)} alt={path.split('/').pop()} /></div>
              {:else if blob.is_binary}
                <p class="binary-note" data-testid="binary">This is a binary file. Use Raw to download it.</p>
              {:else if blob.html && preview}
                <!-- the server's sanitised rendering (see src/markdown.rs); nothing else is ever put in as HTML -->
                <div class="box-body"><div class="markdown" data-testid="rendered">{@html blob.html}</div></div>
              {:else}
                {#if blob.is_truncated}<div class="box-body"><Alert kind="info" message="The file is large: only the start is shown." /></div>{/if}
                <pre class="code" data-testid="blob"><code>{#each lines as l, i (i)}<span class="line" class:hl={hl === i + 1} id={`L${i + 1}`}><a class="ln" href={`#L${i + 1}`} onclick={(e) => pickLine(i + 1, e)} aria-label={`Line ${i + 1}`}>{i + 1}</a><span class="tx">{#each l as t, j (j)}{#if t.k}<span class={`tk-${t.k}`}>{t.s}</span>{:else}{t.s}{/if}{/each}</span>
</span>{/each}</code></pre>
              {/if}
            </div>
          {:else if !error}
            <div class="box" aria-label="Files">
              {#if dirCommit}
                <div class="commit-bar">
                  <Avatar name={dirCommit.author.name} size={20} />
                  <span class="who">{dirCommit.author.name}</span>
                  <span class="msg"><a href={`${base}/commit/${dirCommit.sha}`} use:link>{firstLine(dirCommit.message)}</a></span>
                  <span class="sha">{shortSha(dirCommit.sha)}</span>
                  <span class="muted" title={dirCommit.author.date}>{timeAgo(dirCommit.author.date)}</span>
                  <a href={`${base}/commits?ref=${encodeURIComponent(current)}${path ? `&path=${encodeURIComponent(path)}` : ''}`} use:link><Icon name="history" size={14} /> History</a>
                </div>
              {/if}
              <ul class="filelist" data-testid="tree">
                {#if path}
                  <li class="parent"><span class="name"><Icon name="folder" class="folder" /><a href={repoUrl(owner, name, current, parentPath)} use:link>..</a></span><span></span><span></span></li>
                {/if}
                {#each entries as en (en.path)}
                  <li>
                    <span class="name">
                      <Icon name={en.type === 'dir' ? 'folder' : 'file'} class={en.type === 'dir' ? 'folder' : 'file'} />
                      <a href={repoUrl(owner, name, current, en.path)} use:link>{en.name}</a>
                    </span>
                    <span class="cmsg">
                      {#if en.last_commit}<a href={`${base}/commit/${en.last_commit.sha}`} use:link title={en.last_commit.message}>{en.last_commit.message}</a>{/if}
                    </span>
                    <span class="when" title={en.last_commit?.date}>{en.last_commit ? timeAgo(en.last_commit.date) : ''}</span>
                  </li>
                {:else}
                  <li class="empty u-display-block">Nothing here.</li>
                {/each}
              </ul>
            </div>
            {#if readme && !readme.is_binary}
              <div class="box" aria-label="README">
                <div class="box-header"><Icon name="repo" /> {readme.filename}</div>
                <div class="box-body">
                  {#if readme.html}
                    <!-- the server's sanitised rendering (see src/markdown.rs); nothing else is ever put in as HTML -->
                    <div class="markdown" data-testid="readme">{@html readme.html}</div>
                  {:else}
                    <pre class="readme" data-testid="readme">{readme.content}</pre>
                  {/if}
                </div>
              </div>
            {/if}
          {/if}
        </div>

        {#if !path && !blob}
          <aside aria-label="About">
            <div class="side-section">
              <h3>About</h3>
              <p>{info.repo.description || 'No description provided.'}</p>
              <ul class="side-list">
                <li><Icon name={info.repo.public ? 'globe' : 'lock'} /> {info.repo.public ? 'Public repository' : 'Private repository'}</li>
                <li><Icon name="user" /> <a href={`/${encodeURIComponent(owner)}`} use:link>{info.owner.display_name || info.owner.name}</a></li>
                <li><Icon name="clock" /> {info.repo.last_push_at ? `Last push ${timeAgo(info.repo.last_push_at)}` : `Created ${timeAgo(info.repo.created_at)}`}</li>
                {#if info.repo.size_bytes}<li><Icon name="box" /> {bytes(info.repo.size_bytes)}</li>{/if}
              </ul>
            </div>
            <Languages {languages} />
            <div class="side-section">
              <h3>Clone</h3>
              <div class="clone-box">
                <input type="text" readonly value={cloneUrl(location.origin, owner, name)} aria-label="Clone address" onfocus={(e) => e.currentTarget.select()} />
                <CopyButton text={cloneUrl(location.origin, owner, name)} label="Copy clone address" />
              </div>
            </div>
            <div class="side-section">
              <h3>Refs</h3>
              <ul class="side-list">
                <li><Icon name="branch" /> <a href={`${base}/branches`} use:link><strong>{info.branches}</strong> {info.branches === 1 ? 'branch' : 'branches'}</a></li>
                <li><Icon name="tag" /> <a href={`${base}/branches?tab=tags`} use:link><strong>{info.tags}</strong> {info.tags === 1 ? 'tag' : 'tags'}</a></li>
              </ul>
            </div>
          </aside>
        {/if}
      </div>
    {/if}
  {/if}
</Page>
