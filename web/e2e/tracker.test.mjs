import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { PASSWORD, apiLogin, createUser, launchBrowser, newPage, startServer } from './harness.mjs';

let server;
let browser;
let aliceToken;

before(async () => {
  server = await startServer();
  browser = await launchBrowser();
  await createUser(server, 'alice');
  await createUser(server, 'bob');
  aliceToken = await apiLogin(server, 'alice');
});
after(async () => {
  await browser?.close();
  await server?.stop();
});

async function api(method, p, body) {
  const res = await fetch(`${server.base}/api/v1${p}`, {
    method,
    headers: { Authorization: `Bearer ${aliceToken}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

function git(dir, ...args) {
  const r = spawnSync('git', args, {
    cwd: dir,
    encoding: 'utf8',
    env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null', GIT_TERMINAL_PROMPT: '0', GIT_AUTHOR_NAME: 'Alice', GIT_AUTHOR_EMAIL: 'a@example.org', GIT_COMMITTER_NAME: 'Alice', GIT_COMMITTER_EMAIL: 'a@example.org' },
  });
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`);
  return r.stdout;
}

async function signedIn(bp, who) {
  const { page } = bp;
  await page.goto('/login');
  await page.getByLabel('Username or email').fill(who);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByTestId('user-menu').waitFor();
}

describe('issues and pull requests in the browser', () => {
  it('opens, discusses, closes an issue; and opens, reviews and merges a pull request', async () => {
    const made = await api('POST', '/repos', { name: 'proj', public: true });
    assert.equal(made.status, 201);
    const repoId = made.json.data.id;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-tracker-'));
    const remote = `http://x-token:${aliceToken}@${server.base.replace('http://', '')}/git/alice/proj`;
    git(dir, 'init', '-q', '-b', 'main');
    fs.writeFileSync(path.join(dir, 'README.md'), '# proj\n');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'start');
    git(dir, 'checkout', '-q', '-b', 'feature');
    fs.writeFileSync(path.join(dir, 'feature.txt'), 'the new thing\n');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'add the feature');
    git(dir, 'push', '-q', '--all', remote);
    // bob may read, not push: he takes part through issues
    await api('PUT', `/repos/${repoId}/collaborators/bob`, { role: 'read' });

    // ---- bob opens an issue
    const bob = await newPage(browser, server);
    await signedIn(bob, 'bob');
    const bp = bob.page;
    await bp.goto('/alice/proj');
    await bp.getByRole('link', { name: /^Issues/ }).click();
    await bp.getByText('No open issues.').waitFor();
    await bp.getByTestId('new-thread').click();
    await bp.getByLabel('Title').fill('Crash on start');
    await bp.getByLabel(/Description/).fill('It **crashes**.\n\n<img src=x onerror="window.__pwned=1"> <script>window.__pwned=1</script>');
    await bp.getByRole('button', { name: 'Create issue' }).click();
    await bp.getByTestId('thread-title').getByText('Crash on start').waitFor();
    assert.equal(await bp.getByTestId('thread-state').innerText(), 'Open');
    await bp.getByTestId('thread-body').locator('strong', { hasText: 'crashes' }).waitFor();
    assert.equal(await bp.evaluate(() => window.__pwned ?? null), null, 'author HTML never runs');
    assert.match(await bp.getByTestId('thread-body').innerText(), /<script>window\.__pwned=1<\/script>/, 'shown as text');

    // a comment, edited, with the edit marked
    await bp.getByLabel('Comment', { exact: true }).fill('Happens with `--verbose` too');
    await bp.getByRole('button', { name: 'Comment', exact: true }).click();
    const comment = bp.getByTestId('comment');
    await comment.locator('code', { hasText: '--verbose' }).waitFor();
    await comment.getByRole('button', { name: 'Edit' }).click();
    await bp.getByLabel('Edit comment').fill('Happens with `--quiet` too');
    await bp.getByRole('button', { name: 'Update comment' }).click();
    await comment.locator('code', { hasText: '--quiet' }).waitFor();
    // bob cannot close someone else's... it is his own issue, so he can; alice's tab sees it open first

    // ---- alice replies and closes it with a comment
    const alice = await newPage(browser, server);
    await signedIn(alice, 'alice');
    const ap = alice.page;
    await ap.goto('/alice/proj/issues');
    await ap.getByTestId('thread-list').getByText('Crash on start').click();
    await ap.getByLabel('Comment', { exact: true }).fill('Fixed in the feature branch.');
    await ap.getByTestId('close-button').click();
    await ap.getByTestId('thread-state').getByText('Closed').waitFor();
    assert.equal(await ap.getByTestId('event').count(), 1);
    await ap.getByTestId('comment').filter({ hasText: 'Fixed in the feature branch.' }).waitFor();
    await ap.goto('/alice/proj/issues');
    await ap.getByText('No open issues.').waitFor();
    await ap.getByRole('link', { name: /Closed/ }).click();
    await ap.getByTestId('thread-list').getByText('Crash on start').waitFor();
    await ap.getByTestId('thread-list').locator('.comment-count').waitFor();
    // and reopens it again from the page
    await ap.getByTestId('thread-list').getByText('Crash on start').click();
    await ap.getByTestId('reopen-button').click();
    await ap.getByTestId('thread-state').getByText('Open').waitFor();

    // ---- a reader cannot open a pull request
    await bp.goto('/alice/proj/pulls/new');
    await bp.getByText(/cannot push to this repository/).waitFor();

    // ---- alice opens one from the feature branch
    await ap.goto('/alice/proj/pulls');
    await ap.getByTestId('new-thread').click();
    await ap.getByTestId('branch-pair').waitFor();
    await ap.getByLabel('from (head)').selectOption('feature');
    await ap.getByText(/is 1 commit ahead of/).waitFor();
    await ap.getByLabel('Title').fill('Add the feature');
    await ap.getByRole('button', { name: 'Create pull request' }).click();
    await ap.getByTestId('thread-title').getByText('Add the feature').waitFor();
    await ap.getByTestId('merge-status').getByText('no conflicts').waitFor();

    // what it changes, and its commits
    await ap.getByRole('link', { name: /Files changed/ }).click();
    await ap.getByTestId('diff').getByText('the new thing').waitFor();
    await ap.getByRole('link', { name: /^Commits \d/ }).click();
    await ap.getByTestId('pull-commits').getByText('add the feature').waitFor();
    await ap.getByRole('link', { name: 'Conversation' }).click();

    // squash-merge it and delete the branch
    await ap.getByLabel('Merge method').selectOption('squash');
    await ap.getByLabel('Delete the branch afterwards').check();
    await ap.getByTestId('merge-button').click();
    await ap.getByTestId('thread-state').getByText('Merged').waitFor();
    await ap.getByTestId('merge-box').getByText(/Merged by alice/).waitFor();
    // main really has the file now, and the branch is gone, yet the changes still show
    const blob = await api('GET', `/repos/${repoId}/blob/main/feature.txt?raw=true`);
    assert.equal(blob.status, 200);
    const refs = await api('GET', `/repos/${repoId}/refs`);
    assert.deepEqual(refs.json.data.filter((r) => r.type === 'branch').map((r) => r.name), ['main']);
    await ap.getByRole('link', { name: /Files changed/ }).click();
    await ap.getByTestId('diff').getByText('the new thing').waitFor();

    // the counts in the header follow
    await ap.goto('/alice/proj');
    assert.equal(await ap.getByRole('link', { name: /^Pull requests/ }).locator('.counter').count(), 0, 'nothing open');
    assert.equal(await ap.getByRole('link', { name: /^Issues/ }).locator('.counter').innerText(), '1');

    for (const bp2 of [alice, bob]) {
      assert.deepEqual(await bp2.page.evaluate(() => window.__csp ?? []), [], 'no CSP violation');
      assert.deepEqual(bp2.problems, []);
    }
    await alice.context.close();
    await bob.context.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('manages labels, applies them and assignees, and filters the list by them', async () => {
    const made = await api('POST', '/repos', { name: 'tidy', public: true });
    const repoId = made.json.data.id;
    await api('POST', `/repos/${repoId}/issues`, { title: 'Needs triage' });
    await api('POST', `/repos/${repoId}/issues`, { title: 'Something else' });

    const alice = await newPage(browser, server);
    await signedIn(alice, 'alice');
    const ap = alice.page;
    await ap.goto('/alice/tidy/labels');
    // a new repository already has the usual labels
    await ap.getByTestId('label-list').getByText('good first issue').waitFor();
    // a new label with a colour; its chip is readable (white text on a dark colour)
    await ap.getByTestId('new-label').getByLabel('Name').fill('urgent');
    await ap.getByTestId('new-label').getByLabel('Colour').fill('#990000');
    await ap.getByRole('button', { name: 'Create label' }).click();
    const chip = ap.getByTestId('label-list').locator('.label-chip', { hasText: 'urgent' });
    await chip.waitFor();
    assert.equal(await chip.evaluate((el) => getComputedStyle(el).backgroundColor), 'rgb(153, 0, 0)');
    assert.equal(await chip.evaluate((el) => getComputedStyle(el).color), 'rgb(255, 255, 255)');

    // apply two labels and an assignee from the thread page
    await ap.goto('/alice/tidy/issues/1');
    await ap.getByRole('button', { name: 'Edit labels' }).click();
    await ap.getByLabel('urgent').check();
    await ap.getByLabel('bug').check();
    await ap.getByTestId('side-labels').locator('.chips .label-chip', { hasText: 'urgent' }).waitFor();
    await ap.getByTestId('side-labels').locator('.chips .label-chip', { hasText: 'bug' }).waitFor();
    await ap.keyboard.press('Escape');
    await ap.getByRole('button', { name: 'Edit assignees' }).click();
    await ap.getByLabel('alice').check();
    await ap.getByTestId('side-assignees').getByRole('link', { name: 'alice' }).waitFor();

    // the list shows them and a label click filters it
    await ap.goto('/alice/tidy/issues');
    const rows = ap.getByTestId('thread-list').locator('.thread-row');
    await rows.filter({ hasText: 'Something else' }).waitFor();
    assert.equal(await rows.count(), 2);
    await rows.filter({ hasText: 'Needs triage' }).locator('.label-chip', { hasText: 'urgent' }).click();
    await ap.getByTestId('active-filters').getByText('label: urgent').waitFor();
    await ap.getByTestId('thread-list').getByText('Something else').waitFor({ state: 'hidden' });
    assert.equal(await ap.getByTestId('thread-list').locator('.thread-row').count(), 1);
    await ap.getByTestId('thread-list').getByText('assigned to alice').waitFor();
    await ap.getByTestId('active-filters').getByRole('link', { name: /label: urgent/ }).click();
    await ap.getByTestId('thread-list').getByText('Something else').waitFor();

    // a reader sees the labels but has no pickers
    const bob = await newPage(browser, server);
    await signedIn(bob, 'bob');
    await bob.page.goto('/alice/tidy/issues/1');
    await bob.page.getByTestId('side-labels').locator('.chips .label-chip', { hasText: 'urgent' }).waitFor();
    assert.equal(await bob.page.getByRole('button', { name: 'Edit labels' }).count(), 0);

    // by default a reader labels their own new issue, and can edit them afterwards
    await bob.page.goto('/alice/tidy/issues/new');
    await bob.page.getByLabel('Title').fill('Mine to label');
    await bob.page.getByTestId('new-labels').getByText('question').click();
    await bob.page.getByRole('button', { name: 'Create issue' }).click();
    await bob.page.getByTestId('side-labels').locator('.chips .label-chip', { hasText: 'question' }).waitFor();
    await bob.page.getByRole('button', { name: 'Edit labels' }).waitFor();

    // the owner can limit labelling to people with write access
    await ap.goto('/alice/tidy/settings');
    await ap.getByTestId('label-policy').getByLabel('Who can label').selectOption('writers');
    await ap.getByTestId('label-policy').getByText('Saved.').waitFor();
    await bob.page.reload();
    await bob.page.getByTestId('side-labels').locator('.chips .label-chip', { hasText: 'question' }).waitFor();
    assert.equal(await bob.page.getByRole('button', { name: 'Edit labels' }).count(), 0);
    await bob.page.goto('/alice/tidy/issues/new');
    await bob.page.getByLabel('Title').waitFor();
    assert.equal(await bob.page.getByTestId('new-labels').count(), 0);
    for (const bp of [alice, bob]) {
      assert.deepEqual(await bp.page.evaluate(() => window.__csp ?? []), [], 'no CSP violation');
      assert.deepEqual(bp.problems, []);
    }
    await alice.context.close();
    await bob.context.close();
  });

  it('forks a repository and opens a pull request from the fork', async () => {
    const made = await api('POST', '/repos', { name: 'upstream', public: true });
    assert.equal(made.status, 201);
    const host = server.base.replace('http://', '');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-fork-'));
    git(dir, 'init', '-q', '-b', 'main');
    fs.writeFileSync(path.join(dir, 'README.md'), '# upstream\n');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'start');
    git(dir, 'push', '-q', `http://x-token:${aliceToken}@${host}/git/alice/upstream`, 'main');

    const bob = await newPage(browser, server);
    await signedIn(bob, 'bob');
    const p = bob.page;
    // before forking, bob is told to fork when he tries to propose a change
    await p.goto('/alice/upstream/pulls/new');
    await p.getByTestId('needs-fork').getByRole('link', { name: 'Fork it' }).click();
    await p.getByTestId('fork-form').waitFor();
    await p.getByRole('button', { name: 'Create fork' }).click();
    await p.waitForURL('**/bob/upstream');
    await p.getByTestId('forked-from').getByRole('link', { name: 'alice/upstream' }).waitFor();

    // a second fork under the same name is refused with a readable message
    await p.goto('/alice/upstream/fork');
    await p.getByRole('button', { name: 'Create fork' }).click();
    await p.getByText(/already has a repository/).waitFor();
    await p.goto('/alice/upstream/forks');
    await p.getByTestId('fork-list').getByText('bob/upstream').waitFor();

    // bob pushes a branch to his fork and proposes it
    const bobToken = await apiLogin(server, 'bob');
    git(dir, 'checkout', '-q', '-b', 'tidy');
    fs.writeFileSync(path.join(dir, 'tidy.txt'), 'tidier\n');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'tidy up');
    git(dir, 'push', '-q', `http://x-token:${bobToken}@${host}/git/bob/upstream`, 'tidy');
    await p.goto('/alice/upstream/pulls/new');
    await p.getByTestId('head-repo').waitFor();
    await p.getByLabel('from (head)').selectOption('tidy');
    await p.getByLabel('Title').fill('Tidy up');
    await p.getByRole('button', { name: 'Create pull request' }).click();
    await p.getByTestId('thread-title').getByText('Tidy up').waitFor();
    await p.getByText('bob:tidy').first().waitFor();

    // alice merges it; the branch checkbox is not offered (the branch is bob's)
    const alice = await newPage(browser, server);
    await signedIn(alice, 'alice');
    await alice.page.goto('/alice/upstream/pulls/1');
    await alice.page.getByRole('button', { name: /^Merge pull request/ }).first().waitFor();
    assert.equal(await alice.page.getByLabel('Delete the branch afterwards').count(), 0);
    await alice.page.getByRole('button', { name: /^Merge pull request/ }).first().click();
    await alice.page.getByTestId('thread-state').getByText('Merged').waitFor();
    await alice.page.goto('/alice/upstream');
    await alice.page.getByText('tidy.txt').waitFor();
    // (Chromium reports the refused second fork as a console line; that one is expected)
    for (const bp of [alice, bob]) assert.deepEqual(bp.problems.filter((x) => !/409/.test(x)), []);
    await alice.context.close();
    await bob.context.close();
  });

  it('turns #N and @name into links and follows a reference to the other kind of thread', async () => {
    const made = await api('POST', '/repos', { name: 'linked', public: true });
    const repoId = made.json.data.id;
    const first = await api('POST', `/repos/${repoId}/issues`, { title: 'The first' });
    assert.equal(first.json.data.number, 1);
    const second = await api('POST', `/repos/${repoId}/issues`, {
      title: 'The second',
      body: 'Related to #1, ping @bob. Not `#1` and not me@example.org.\n\n```\n#1 @bob\n```',
    });
    assert.equal(second.status, 201);

    const alice = await newPage(browser, server);
    await signedIn(alice, 'alice');
    const p = alice.page;
    await p.goto('/alice/linked/issues/2');
    const body = p.getByTestId('thread-body');
    await body.getByRole('link', { name: '#1', exact: true }).waitFor();
    assert.equal(await body.getByRole('link').count(), 2, 'only the reference and the mention are links');
    assert.equal(await body.getByRole('link', { name: '@bob' }).getAttribute('href'), '/bob');
    await body.getByRole('link', { name: '#1', exact: true }).click();
    await p.getByTestId('thread-title').getByText('The first').waitFor();
    assert.match(p.url(), /\/alice\/linked\/issues\/1$/);

    // a pull request reached through /issues/N lands on the pull request page
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-ref-'));
    const remote = `http://x-token:${aliceToken}@${server.base.replace('http://', '')}/git/alice/linked`;
    git(dir, 'init', '-q', '-b', 'main');
    fs.writeFileSync(path.join(dir, 'a.txt'), 'a\n');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'start');
    git(dir, 'checkout', '-q', '-b', 'side');
    fs.writeFileSync(path.join(dir, 'b.txt'), 'b\n');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'side');
    git(dir, 'push', '-q', '--all', remote);
    const pr = await api('POST', `/repos/${repoId}/pulls`, { title: 'The pull', base: 'main', head: 'side' });
    assert.equal(pr.status, 201, JSON.stringify(pr.json));
    await p.goto(`/alice/linked/issues/${pr.json.data.number}`);
    await p.getByTestId('thread-title').getByText('The pull').waitFor();
    assert.match(p.url(), new RegExp(`/alice/linked/pulls/${pr.json.data.number}$`));
    await p.goBack();
    assert.deepEqual(alice.problems.filter((x) => !/404/.test(x)), []);
    await alice.context.close();
  });

  it('shows notifications on the bell, lists them, and reading a thread clears it', async () => {
    // fresh accounts: the others have collected notifications in the tests above
    await createUser(server, 'erin');
    await createUser(server, 'finn');
    const erinToken = await apiLogin(server, 'erin');
    const made = await fetch(`${server.base}/api/v1/repos`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${erinToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'bellrepo', public: true }),
    });
    assert.equal(made.status, 201);
    const alice = await newPage(browser, server);
    await signedIn(alice, 'erin');
    const a = alice.page;
    await a.goto('/');
    assert.equal(await a.getByTestId('bell-count').count(), 0, 'nothing yet');

    // bob writes an issue that mentions alice; alice is also the owner
    const bob = await newPage(browser, server);
    await signedIn(bob, 'finn');
    await bob.page.goto('/erin/bellrepo/issues/new');
    await bob.page.getByLabel('Title').fill('Please look @erin');
    await bob.page.getByRole('button', { name: 'Create issue' }).click();
    await bob.page.getByTestId('thread-title').waitFor();
    assert.equal(await bob.page.getByTestId('bell-count').count(), 0, 'finn is not told about his own doing');

    // alice's bell shows 1 after a page change, the list explains why, opening it clears it
    await a.goto('/erin/bellrepo');
    await a.getByTestId('bell-count').getByText('1', { exact: true }).waitFor();
    await a.getByTestId('bell').click();
    const row = a.getByTestId('notification').first();
    await row.getByText('Please look @erin').waitFor();
    await row.getByText(/finn opened this issue/).waitFor();
    await row.getByRole('link', { name: 'Please look @erin' }).click();
    await a.getByTestId('thread-title').waitFor();
    await a.getByTestId('bell-count').waitFor({ state: 'detached' });
    await a.goto('/notifications');
    await a.getByTestId('notification').first().waitFor();
    await a.getByLabel('Unread only').check();
    await a.getByText('Nothing unread.').waitFor();

    // the email setting is explained when it cannot work
    await a.goto('/settings/notifications');
    await a.getByTestId('notify-email-note').waitFor();
    for (const bp of [alice, bob]) assert.deepEqual(bp.problems, []);
    await alice.context.close();
    await bob.context.close();
  });

  it('reviews a pull request: line comments, a verdict, and the standing in the merge box', async () => {
    const made = await api('POST', '/repos', { name: 'reviewed', public: true });
    const repoId = made.json.data.id;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-review-'));
    const remote = `http://x-token:${aliceToken}@${server.base.replace('http://', '')}/git/alice/reviewed`;
    git(dir, 'init', '-q', '-b', 'main');
    fs.writeFileSync(path.join(dir, 'a.txt'), 'one\n');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'start');
    git(dir, 'checkout', '-q', '-b', 'topic');
    fs.writeFileSync(path.join(dir, 'a.txt'), 'one\ntwo\nthree\n');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'more lines');
    git(dir, 'push', '-q', '--all', remote);
    const pr = await api('POST', `/repos/${repoId}/pulls`, { title: 'More lines', base: 'main', head: 'topic' });
    assert.equal(pr.status, 201);
    await api('PUT', `/repos/${repoId}/collaborators/bob`, { role: 'write' });

    const bob = await newPage(browser, server);
    await signedIn(bob, 'bob');
    const b = bob.page;
    await b.goto('/alice/reviewed/pulls/1/files');
    // comment on the line "two": the + button is revealed by hovering the row
    const row = b.locator('tr.add', { hasText: 'two' });
    await row.waitFor();
    await row.hover();
    await row.getByRole('button', { name: /Comment on line 2/ }).click();
    await b.getByLabel('Line comment').fill('Why **two**?');
    await b.getByRole('button', { name: 'Add to review' }).click();
    await b.getByTestId('draft-comment').getByText('Why **two**?').waitFor();

    // back in the conversation: the draft is counted; request changes and send
    await b.goto('/alice/reviewed/pulls/1');
    assert.equal(await b.getByTestId('draft-count').count(), 0, 'drafts live in the page: a reload drops them');
    await b.getByRole('link', { name: /Files changed/ }).click();
    await b.locator('tr.add', { hasText: 'two' }).hover();
    await b.locator('tr.add', { hasText: 'two' }).getByRole('button', { name: /Comment on line 2/ }).click();
    await b.getByLabel('Line comment').fill('Why two?');
    await b.getByRole('button', { name: 'Add to review' }).click();
    await b.getByRole('link', { name: /Conversation/ }).click();
    await b.getByTestId('draft-count').getByText(/1 line comment/).waitFor();
    await b.getByLabel('Request changes').check();
    await b.getByLabel('Review summary').fill('Needs a reason');
    await b.getByRole('button', { name: 'Submit review' }).click();
    const review = b.getByTestId('review');
    await review.getByText('Changes requested').waitFor();
    await review.getByText('Needs a reason').waitFor();
    await review.getByText('Why two?').waitFor();
    await b.getByTestId('changes-requested-by').getByText(/bob/).waitFor();

    // alice sees it, with the line comment on the diff, and cannot approve her own pull request
    const alice = await newPage(browser, server);
    await signedIn(alice, 'alice');
    const a = alice.page;
    await a.goto('/alice/reviewed/pulls/1');
    await a.getByTestId('review').getByText('Needs a reason').waitFor();
    assert.equal(await a.getByLabel('Approve').count(), 0);
    await a.getByRole('link', { name: /Files changed/ }).click();
    await a.getByTestId('line-comment').getByText('Why two?').waitFor();

    // bob changes his mind and approves: the merge box says so
    await b.getByLabel('Approve').check();
    await b.getByRole('button', { name: 'Submit review' }).click();
    await b.getByTestId('approved-by').getByText(/bob/).waitFor();
    assert.equal(await b.getByTestId('changes-requested-by').count(), 0);
    for (const bp of [alice, bob]) assert.deepEqual(bp.problems, []);
    await alice.context.close();
    await bob.context.close();
  });

  it('manages webhooks from the repository settings, and shows that private targets are refused', async () => {
    const made = await api('POST', '/repos', { name: 'hooked', public: true });
    assert.equal(made.status, 201);
    const alice = await newPage(browser, server);
    await signedIn(alice, 'alice');
    const p = alice.page;
    await p.goto('/alice/hooked/settings');
    await p.getByRole('heading', { name: 'Webhooks' }).waitFor();
    await p.getByText('No webhooks yet.').waitFor();

    // an address on a private network is refused with a reason
    await p.getByLabel('Payload URL').fill('http://127.0.0.1:8080/x');
    await p.getByRole('button', { name: 'Add webhook' }).click();
    await p.getByText(/That address is on a private network/).waitFor();

    // a name is accepted; calling it is where the guard acts, and the log says so
    await p.getByLabel('Payload URL').fill('http://localhost:9/hook');
    await p.getByLabel(/^Secret/).fill('s3cret');
    await p.getByRole('button', { name: 'Add webhook' }).click();
    const hook = p.getByTestId('webhook');
    await hook.getByText('http://localhost:9/hook').waitFor();
    await hook.getByText('signed').waitFor();
    assert.equal(await p.getByText('s3cret').count(), 0, 'the secret is never shown');
    await hook.getByRole('button', { name: 'Send test' }).click();
    await hook.getByTestId('hook-test').getByText(/private network/).waitFor();
    await hook.getByRole('button', { name: 'Deliveries' }).click();
    await p.getByTestId('deliveries').getByText(/ping/).waitFor();

    await hook.getByRole('button', { name: 'Turn off' }).click();
    await hook.getByText('off', { exact: true }).waitFor();
    await hook.getByRole('button', { name: /^Remove webhook/ }).click();
    await hook.getByRole('button', { name: 'Confirm remove' }).click();
    await p.getByText('No webhooks yet.').waitFor();
    assert.deepEqual(alice.problems.filter((x) => !/400/.test(x)), []);
    await alice.context.close();
  });
});
