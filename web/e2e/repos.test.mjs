import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { PASSWORD, apiLogin, createUser, launchBrowser, newPage, startServer } from './harness.mjs';

let server;
let browser;
let token;

before(async () => {
  server = await startServer();
  browser = await launchBrowser();
  await createUser(server, 'rae');
  await createUser(server, 'zed');
  token = await apiLogin(server, 'rae');
});
after(async () => {
  await browser?.close();
  await server?.stop();
});

async function api(method, p, body) {
  const res = await fetch(`${server.base}/api/v1${p}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

function git(dir, ...args) {
  const r = spawnSync('git', args, {
    cwd: dir,
    encoding: 'utf8',
    env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null', GIT_TERMINAL_PROMPT: '0', GIT_AUTHOR_NAME: 'Rae', GIT_AUTHOR_EMAIL: 'rae@example.org', GIT_COMMITTER_NAME: 'Rae', GIT_COMMITTER_EMAIL: 'rae@example.org' },
  });
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`);
}

/** Creates `rae/<name>` and pushes the given files as one commit per entry of `steps`. */
async function seed(name, steps, extraBranch, isPublic = false, tag = false) {
  const created = await api('POST', '/repos', { name, public: isPublic, description: 'a <b>demo</b>' });
  assert.equal(created.status, 201, JSON.stringify(created.json));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-seed-'));
  git(dir, 'init', '-q', '-b', 'main');
  steps.forEach((files, i) => {
    for (const [f, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
      fs.writeFileSync(path.join(dir, f), content);
    }
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', `step ${i + 1}\n\nbody of step ${i + 1} <script>alert(1)</script>`);
  });
  if (extraBranch) {
    git(dir, 'checkout', '-q', '-b', extraBranch);
    fs.writeFileSync(path.join(dir, 'branch.txt'), 'only on the branch\n');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'on the branch');
    git(dir, 'checkout', '-q', 'main');
  }
  if (tag) git(dir, 'tag', 'v1');
  const host = server.base.replace('http://', '');
  if (tag) git(dir, 'push', '-q', `http://x-token:${token}@${host}/git/rae/${name}`, 'v1');
  git(dir, 'push', '-q', '--all', `http://x-token:${token}@${host}/git/rae/${name}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

async function signedIn(browserPage, who = 'rae') {
  const { page } = browserPage;
  await page.goto('/login');
  await page.getByLabel('Username or email').fill(who);
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByTestId('user-menu').waitFor();
}


const noCsp = async (page) => assert.deepEqual(await page.evaluate(() => window.__csp ?? []), [], 'no CSP violation');

describe('repository pages', () => {
  it('browses files with the last commit of each, renders the README as Markdown, runs no hostile content, and follows branches with slashes', async () => {
    await seed(
      'demo',
      [
        {
          'README.md':
            '# Demo\n<img src=x onerror="window.__pwned=1">\n<script>window.__pwned=1</script>\n\n' +
            'See [the source](src/main.rs) and [the guide](docs/guide.md).\n\n' +
            '[bad](javascript:window.__pwned=1) ![spy](https://tracker.example/p.gif) ![logo](logo.svg)\n\n' +
            '| a | b |\n|---|---|\n| 1 | 2 |\n\n- [x] done\n',
          'logo.svg': '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><script>window.__pwned=1</script><rect width="10" height="10"/></svg>',
          'docs/guide.md': '# Guide\n\nBack to the [readme](../README.md).\n\n<b onmouseover="window.__pwned=1">bold?</b>\n',
          'src/main.rs': 'fn main() {}\n',
        },
        { 'src/main.rs': 'fn main() {\n    println!("hi");\n}\n', 'evil.html': '<script>window.__pwned=1</script>', 'bin.dat': Buffer.from([0, 1, 2, 255, 0]) },
      ],
      'feature/x',
      false,
      true,
    );
    const bp = await newPage(browser, server);
    const { context, page, problems } = bp;
    const tracker = [];
    await context.route(/tracker\.example/, (route) => {
      tracker.push(route.request().url());
      return route.abort();
    });
    await signedIn(bp);

    // from the dashboard into the repository
    await page.getByTestId('your-repos').getByRole('link', { name: 'rae/demo' }).click();
    await page.waitForURL(/\/rae\/demo$/);
    await page.locator('h1.repo-title').getByText('demo').waitFor();
    const tree = page.getByTestId('tree');
    await tree.getByText('README.md').waitFor();
    // every row says which commit last touched it, and the newest one tops the box
    await tree.getByRole('link', { name: 'step 1' }).first().waitFor();
    assert.equal(await tree.getByRole('link', { name: 'step 2' }).count(), 3, 'src, evil.html and bin.dat changed in step 2');
    await page.locator('.commit-bar').getByText('step 2').waitFor();

    // the README is rendered Markdown: structure, working links, and nothing remote loaded
    const rendered = page.getByTestId('readme');
    await rendered.getByRole('heading', { name: 'Demo' }).waitFor();
    await rendered.getByRole('cell', { name: '2' }).waitFor();
    assert.equal(await rendered.locator('script, iframe, style').count(), 0);
    assert.equal(await rendered.locator('[onerror], [onmouseover], [onload]').count(), 0);
    assert.equal(await rendered.getByRole('link', { name: 'bad' }).count(), 0, 'the javascript: link is only text');
    assert.equal(tracker.length, 0, `a remote image was requested: ${tracker}`);
    const spy = rendered.getByRole('link', { name: 'spy' });
    assert.equal(await spy.getAttribute('href'), 'https://tracker.example/p.gif');
    assert.equal(await spy.getAttribute('rel'), 'noopener noreferrer nofollow');
    assert.equal(await rendered.locator('input[type=checkbox][disabled]').count(), 1);
    await page.waitForFunction(() => document.querySelector('[data-testid=readme] img')?.complete);
    assert.equal(await page.evaluate(() => window.__pwned), undefined);

    // the sidebar knows the repository
    const about = page.getByRole('complementary', { name: 'About' });
    await about.getByText('Private repository').waitFor();
    await about.getByRole('link', { name: /2 branches/ }).waitFor();
    await about.getByRole('link', { name: /1 tag/ }).waitFor();
    assert.match(await about.getByRole('textbox', { name: 'Clone address' }).inputValue(), /\/git\/rae\/demo$/);

    // an in-repository link navigates inside the app
    await rendered.getByRole('link', { name: 'the guide' }).click();
    await page.waitForURL(/path=docs%2Fguide\.md/);
    await page.getByTestId('rendered').getByRole('heading', { name: 'Guide' }).waitFor();
    assert.equal(await page.getByTestId('rendered').locator('[onmouseover]').count(), 0);
    await page.getByRole('group', { name: 'View' }).getByRole('button', { name: 'Code' }).click(); // the source view
    await page.getByTestId('blob').getByText('# Guide').waitFor();

    // into a directory (with a way back up) and a file, with line numbers that can be linked to
    await page.goto('/rae/demo');
    await tree.getByRole('link', { name: 'src', exact: true }).click();
    await tree.getByRole('link', { name: '..' }).waitFor();
    await tree.getByRole('link', { name: 'main.rs' }).click();
    const code = await page.getByTestId('blob').innerText();
    assert.match(code, /println!\("hi"\)/);
    await page.getByRole('link', { name: 'Line 2' }).click();
    assert.equal(new URL(page.url()).hash, '#L2');
    await page.locator('.line.hl').waitFor();
    assert.match(await page.getByRole('link', { name: 'Raw' }).getAttribute('href'), /\?raw=true$/);
    await page.getByRole('link', { name: 'History' }).click();
    await page.waitForURL(/\/commits\?ref=main&path=src%2Fmain\.rs/);
    await page.getByTestId('commit-list').getByRole('link', { name: 'step 2' }).waitFor();
    assert.equal(await page.getByTestId('commit-list').getByRole('link', { name: 'step 1' }).count(), 1);

    // a hostile file is shown as source, never run
    await page.goto('/rae/demo?path=evil.html');
    await page.getByTestId('blob').getByText('<script>window.__pwned=1</script>').waitFor();
    assert.equal(await page.evaluate(() => window.__pwned), undefined);
    // a binary file is not dumped on the page
    await page.goto('/rae/demo?path=bin.dat');
    await page.getByTestId('binary').waitFor();
    // a missing path
    await page.goto('/rae/demo?path=nope/none.txt');
    await page.getByRole('alert').getByText('That path does not exist at this ref.').waitFor();

    // another branch (its name has a slash), chosen from the menu
    await page.goto('/rae/demo');
    await page.getByTestId('ref-button').click();
    await page.getByLabel('Find a branch or tag').fill('feat');
    await page.getByRole('menuitem', { name: 'feature/x' }).click();
    await page.waitForURL(/ref=feature%2Fx/);
    await page.getByTestId('tree').getByText('branch.txt').waitFor();
    await page.reload();
    await page.getByTestId('tree').getByText('branch.txt').waitFor();
    // tags are in the same menu
    await page.getByTestId('ref-button').click();
    await page.getByRole('button', { name: 'Tags' }).click();
    await page.getByRole('menuitem', { name: 'v1' }).waitFor();

    await noCsp(page);
    assert.deepEqual(problems.filter((p) => !/404/.test(p)), []);
    await context.close();
  });

  it('lists commits by day and shows a commit with a numbered diff; commit text is text', async () => {
    await seed('log', [{ 'a.txt': 'one\n' }, { 'a.txt': 'one\ntwo\n' }]);
    const bp = await newPage(browser, server);
    const { context, page } = bp;
    await signedIn(bp);
    await page.goto('/rae/log');
    await page.getByRole('link', { name: /Commits/ }).click();
    const list = page.getByTestId('commit-list');
    await list.getByText(/Commits on /).first().waitFor();
    await list.getByRole('link', { name: 'step 2' }).waitFor();
    await list.getByRole('link', { name: 'step 1' }).waitFor();
    await list.getByRole('link', { name: 'step 2' }).click();
    await page.waitForURL(/\/commit\/[0-9a-f]+$/);
    assert.equal(await page.getByTestId('commit-subject').innerText(), 'step 2');
    assert.match(await page.getByTestId('commit-message').innerText(), /<script>alert\(1\)<\/script>/);
    assert.equal(await page.evaluate(() => window.__pwned), undefined);
    assert.match(await page.getByTestId('commit-sha').innerText(), /^[0-9a-f]{40}$/);
    const diff = page.getByTestId('diff');
    const added = diff.locator('tr.add');
    await added.waitFor();
    assert.equal(await added.count(), 1);
    assert.match(await added.innerText(), /2\s+\+\s*two/, 'new line number 2, a plus sign, the text');
    assert.equal(await diff.locator('tr.del').count(), 0);
    // a file's diff folds away
    await page.getByRole('button', { name: /a\.txt/ }).click();
    assert.equal(await diff.count(), 0);
    // browse the files as of this commit
    await page.getByRole('link', { name: 'Browse files' }).click();
    await page.getByTestId('tree').getByText('a.txt').waitFor();
    await noCsp(page);
    await context.close();
  });

  it('lists branches and tags', async () => {
    await seed('refs', [{ 'a.txt': '1' }], 'topic');
    const bp = await newPage(browser, server);
    const { context, page } = bp;
    await signedIn(bp);
    await page.goto('/rae/refs/branches');
    const list = page.getByTestId('ref-list');
    await list.getByRole('link', { name: 'main' }).waitFor();
    await list.getByText('default').waitFor();
    await list.getByRole('link', { name: 'topic' }).waitFor();
    await page.getByRole('button', { name: /Tags/ }).click();
    await page.getByText('No tags.').waitFor();
    await context.close();
  });

  it('shows an empty repository with quick setup, and a missing repository and a private one look the same to strangers', async () => {
    const made = await api('POST', '/repos', { name: 'blank' });
    assert.equal(made.status, 201);
    const bp = await newPage(browser, server);
    const { context, page } = bp;
    await signedIn(bp);
    await page.goto('/rae/blank');
    const box = page.getByTestId('empty-repo');
    await box.getByText('git push -u origin main').first().waitFor();
    await box.getByText('git branch -M main', { exact: true }).waitFor();
    await box.getByRole('link', { name: 'Create an access token' }).waitFor();
    await page.goto('/rae/missing');
    await page.getByTestId('not-found').getByText(/does not exist, or you cannot see it/).waitFor();
    await context.close();

    // another user cannot see rae's private repository; it looks like a missing one
    const other = await newPage(browser, server);
    await signedIn(other, 'zed');
    await other.page.goto('/rae/privy');
    await other.page.getByTestId('not-found').waitFor();
    await api('POST', '/repos', { name: 'privy', public: false });
    await other.page.goto('/rae/privy');
    await other.page.getByTestId('not-found').getByText(/does not exist, or you cannot see it/).waitFor();
    await other.context.close();
  });
});

describe('language bar', () => {
  it('shows what the code is written in, largest first, and counts scripts by their #! line', async () => {
    await seed(
      'polyglot',
      [
        {
          'README.md': '# words, not code\n'.repeat(400),
          'src/main.rs': 'fn main() {}\n'.repeat(80),
          'tools/fmt.py': 'print("x")\n'.repeat(40),
          'bin/deploy': '#!/usr/bin/env bash\necho deploy\n'.repeat(20),
          'node_modules/dep/index.js': 'x'.repeat(5000),
        },
      ],
      undefined,
      true,
    );
    const bp = await newPage(browser, server);
    const { context, page, problems } = bp;
    await page.goto('/rae/polyglot');
    const box = page.getByTestId('languages');
    await box.getByText('Rust').waitFor();
    const names = await box.locator('.lang-list strong').allTextContents();
    assert.deepEqual(names, ['Rust', 'Shell', 'Python']);
    // the bar has one segment per language, coloured by the language, and the labels are readable
    assert.equal(await box.locator('.lang-seg').count(), 3);
    const colour = await box.locator('.lang-seg').first().evaluate((el) => getComputedStyle(el).backgroundColor);
    assert.equal(colour, 'rgb(222, 165, 132)');
    assert.match(await box.getByRole('img').getAttribute('aria-label'), /^Rust \d+(\.\d)?%, Shell/);
    await noCsp(page);
    assert.deepEqual(problems, []);
    await context.close();
  });
});

describe('browsing without an account', () => {
  it('lets a visitor explore, search, open profiles and read public repositories, but never see private ones', async () => {
    await seed('open', [{ 'README.md': '# Open source\n', 'a.txt': 'x' }], undefined, true);
    await api('POST', '/repos', { name: 'hidden', public: false, description: 'secret plans' });
    const { context, page, problems } = await newPage(browser, server);

    await page.goto('/');
    const discover = page.getByTestId('discover');
    await discover.getByRole('link', { name: 'rae/open' }).waitFor();
    assert.equal(await discover.getByText('hidden').count(), 0);
    await page.getByRole('link', { name: 'Sign in' }).first().waitFor();

    // the header search goes to Explore and filters; private repositories are never found
    await page.getByLabel('Search repositories').fill('open');
    await page.keyboard.press('Enter');
    await page.waitForURL(/\/explore\?q=open$/);
    const results = page.getByTestId('explore-list');
    await results.getByRole('link', { name: 'rae/open' }).waitFor();
    await page.getByLabel('Search public repositories').fill('secret plans');
    await page.getByRole('button', { name: 'Search' }).click();
    await page.getByTestId('no-results').waitFor();
    await page.goto('/explore');
    assert.equal(await page.getByTestId('explore-list').getByText('hidden').count(), 0);

    // a profile lists only public repositories
    await page.goto('/rae');
    await page.getByTestId('repo-list').getByRole('link', { name: 'open' }).waitFor();
    assert.equal(await page.getByTestId('repo-list').getByText('hidden').count(), 0);
    await page.goto('/nobody-here');
    await page.getByTestId('not-found').waitFor();

    // reading a public repository needs no account; the private one is "not found"
    await page.goto('/rae/open');
    await page.getByTestId('tree').getByText('a.txt').waitFor();
    await page.getByTestId('readme').getByRole('heading', { name: 'Open source' }).waitFor();
    assert.equal(await page.getByRole('link', { name: 'Settings' }).count(), 0, 'no settings tab for visitors');
    await page.goto('/rae/open?path=a.txt');
    await page.getByTestId('blob').waitFor();
    await page.goto('/rae/hidden');
    await page.getByTestId('not-found').waitFor();
    // the pages that need an account send the visitor to sign in
    await page.goto('/new');
    await page.waitForURL(/\/login\?next=%2Fnew$/);
    await noCsp(page);
    assert.deepEqual(problems.filter((p) => !/40[134]/.test(p)), []);
    await context.close();
  });
});

describe('repository settings', () => {
  it('edits the description, changes visibility after a confirmation, manages deploy keys, renames and deletes', async () => {
    const { spawnSync } = await import('node:child_process');
    await api('POST', '/repos', { name: 'tune', public: true, description: 'old' });
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-dk-'));
    assert.equal(spawnSync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-C', 'ci', '-q', '-f', path.join(dir, 'k')]).status, 0);
    const pub = fs.readFileSync(path.join(dir, 'k.pub'), 'utf8').trim();

    const bp = await newPage(browser, server);
    const { context, page } = bp;
    await signedIn(bp);
    await page.goto('/rae/tune');
    await page.getByRole('link', { name: 'Settings' }).click();
    await page.waitForURL(/\/rae\/tune\/settings$/);

    await page.getByLabel('Description').fill('a new description');
    await page.getByRole('button', { name: 'Save changes' }).click();
    await page.getByText('Repository settings saved.').waitFor();

    // visibility needs an explicit confirmation, and Explore follows it
    await page.getByLabel(/Private: only people with access/).check();
    await page.getByRole('button', { name: 'Change visibility…' }).click();
    await page.getByRole('button', { name: /I understand, make it private/ }).click();
    await page.getByText('This repository is now private.').waitFor();
    const anon = await newPage(browser, server);
    await anon.page.goto('/explore');
    await anon.page.getByTestId('explore-list').getByRole('link', { name: 'rae/open' }).waitFor();
    assert.equal(await anon.page.getByText('rae/tune').count(), 0, 'a private repository leaves Explore');
    await anon.context.close();

    // deploy keys
    await page.getByLabel('Public key').fill('not a key');
    await page.getByRole('button', { name: 'Add deploy key' }).click();
    await page.getByRole('alert').waitFor();
    await page.getByLabel('Public key').fill(pub);
    await page.getByLabel('Title').fill('ci box');
    await page.getByRole('button', { name: 'Add deploy key' }).click();
    await page.getByText('Deploy key added.').waitFor();
    const key = page.getByTestId('deploy-key');
    await key.getByText('ci box').waitFor();
    await key.getByText('read-only').waitFor();
    await page.getByRole('button', { name: 'Remove deploy key ci box' }).click();
    await page.getByText('Deploy key removed.').waitFor();
    assert.equal(await page.getByTestId('deploy-key').count(), 0);

    // rename: the page follows, the old address is gone
    await page.getByLabel('Repository name').fill('tuned');
    await page.getByRole('button', { name: 'Save changes' }).click();
    await page.waitForURL(/\/rae\/tuned\/settings$/);
    await page.goto('/rae/tune');
    await page.getByTestId('not-found').waitFor();
    await page.goto('/rae/tuned/settings');

    // delete needs the full name typed
    const del = page.getByRole('button', { name: 'Delete this repository' });
    assert.equal(await del.isDisabled(), true);
    await page.getByLabel(/Type .* to confirm/).fill('rae/tuned');
    assert.equal(await del.isDisabled(), false);
    await del.click();
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    await page.goto('/rae/tuned');
    await page.getByTestId('not-found').waitFor();
    fs.rmSync(dir, { recursive: true, force: true });
    await noCsp(page);
    await context.close();
  });

  it('is for administrators of the repository only', async () => {
    await api('POST', '/repos', { name: 'locked', public: true });
    const bp = await newPage(browser, server);
    await signedIn(bp, 'zed');
    await bp.page.goto('/rae/locked/settings');
    await bp.page.getByText('You need admin access to this repository to change its settings.').waitFor();
    assert.equal(await bp.page.getByRole('button', { name: 'Delete this repository' }).count(), 0);
    await bp.context.close();
  });
});

describe('the file viewer', () => {
  const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');

  it('highlights code without ever turning it into markup, previews images, finds files by name and sets the tab title', async () => {
    await seed(
      'poly',
      [
        {
          'main.rs': '// note <script>window.__pwned=1</script>\nfn main() {\n    let s = "hi <b>there</b>";\n    println!("{}", 42);\n}\n',
          'logo.png': PNG,
          'logo.svg': '<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><script>window.__pwned=1</script><rect width="8" height="8"/></svg>',
          'docs/deep/notes.txt': 'plain notes\n',
          'package.json': '{"name": "x", "n": 3, "ok": true}\n',
        },
      ],
      undefined,
      true,
    );
    const bp = await newPage(browser, server);
    const { context, page, problems } = bp;
    await signedIn(bp);

    // code is coloured by token kind, and what looks like markup is shown as text
    await page.goto('/rae/poly?path=main.rs');
    const code = page.getByTestId('blob');
    await code.locator('.tk-kw', { hasText: 'fn' }).first().waitFor();
    await code.locator('.tk-cm', { hasText: '<script>window.__pwned=1</script>' }).waitFor();
    await code.locator('.tk-st', { hasText: '"hi <b>there</b>"' }).waitFor();
    await code.locator('.tk-nu', { hasText: '42' }).waitFor();
    await code.locator('.tk-at', { hasText: 'println' }).waitFor();
    assert.equal(await code.locator('script, b').count(), 0, 'no element was made from file text');
    assert.equal(await page.evaluate(() => window.__pwned), undefined);
    assert.equal((await code.innerText()).includes('fn main() {'), true, 'the text itself is unchanged');
    assert.match(await page.title(), /^main\.rs · rae\/poly · girust$/);
    await page.goto('/rae/poly?path=package.json');
    await page.getByTestId('blob').locator('.tk-at', { hasText: '"name"' }).waitFor();

    // pictures are shown as pictures; an SVG is only ever an image (its script cannot run)
    await page.goto('/rae/poly?path=logo.png');
    const img = page.getByTestId('image-view').locator('img');
    await img.waitFor();
    await page.waitForFunction(() => document.querySelector('[data-testid=image-view] img')?.naturalWidth === 1);
    await page.goto('/rae/poly?path=logo.svg');
    await page.getByTestId('image-view').locator('img').waitFor();
    await page.getByRole('group', { name: 'View' }).getByRole('button', { name: 'Code' }).click();
    await page.getByTestId('blob').locator('.tk-tg', { hasText: 'svg' }).first().waitFor();
    assert.equal(await page.getByTestId('blob').locator('script').count(), 0);
    assert.equal(await page.evaluate(() => window.__pwned), undefined);

    // `t` opens the file finder from anywhere that is not a text field
    await page.goto('/rae/poly');
    await page.getByTestId('tree').getByText('main.rs').waitFor();
    assert.match(await page.title(), /^rae\/poly · girust$/);
    await page.keyboard.press('t');
    const find = page.getByLabel('Find a file by name');
    await find.waitFor();
    assert.equal(await find.evaluate((el) => el === document.activeElement), true, 'the box has the focus');
    await find.fill('notes');
    const hit = page.getByTestId('finder-results').getByRole('menuitem', { name: /docs\/deep\/notes\.txt/ });
    await hit.waitFor();
    await find.fill('zzzz-no-such-file');
    await page.getByText(/No file matches/).waitFor();
    await find.fill('notes');
    await hit.click();
    await page.waitForURL(/path=docs%2Fdeep%2Fnotes\.txt/);
    await page.getByTestId('blob').getByText('plain notes').waitFor();
    // typing a `t` into a field does not open it
    await page.goto('/rae/poly');
    await page.getByLabel('Search repositories').fill('t');
    assert.equal(await page.getByLabel('Find a file by name').count(), 0);

    // `/` jumps to the search box, but not while typing elsewhere
    await page.goto('/rae/poly');
    await page.getByTestId('tree').getByText('main.rs').waitFor();
    await page.keyboard.press('/');
    assert.equal(await page.getByLabel('Search repositories').evaluate((el) => el === document.activeElement), true);

    await noCsp(page);
    assert.deepEqual(problems.filter((p) => !/404/.test(p)), []);
    await context.close();
  });
});

describe('sharing a repository', () => {
  it('lets the owner add, change and remove collaborators, who then see (or lose) the repository', async () => {
    const made = await api('POST', '/repos', { name: 'shared', public: false });
    assert.equal(made.status, 201);
    const rae = await newPage(browser, server);
    await signedIn(rae);
    await rae.page.goto('/rae/shared/settings');
    const list = rae.page.getByTestId('collaborators');
    await list.getByText('Nobody else has access yet.').waitFor();

    // mistakes are explained
    await rae.page.locator('#co-name').fill('nobody-here');
    await rae.page.getByRole('button', { name: 'Add collaborator' }).click();
    await rae.page.getByRole('alert').getByText(/No such user/).waitFor();
    await rae.page.locator('#co-name').fill('rae');
    await rae.page.getByRole('button', { name: 'Add collaborator' }).click();
    await rae.page.getByRole('alert').getByText(/owns this repository already/).waitFor();

    // zed is given read access
    await rae.page.locator('#co-name').fill('Zed');
    await rae.page.locator('#co-role').selectOption('read');
    await rae.page.getByRole('button', { name: 'Add collaborator' }).click();
    await rae.page.getByText('zed can now use this repository.').waitFor();
    await list.getByTestId('collaborator').getByRole('link', { name: 'zed' }).waitFor();

    // zed sees it on the dashboard and can open it, but has no settings
    const zed = await newPage(browser, server);
    await signedIn(zed, 'zed');
    await zed.page.getByTestId('your-repos').getByRole('link', { name: 'rae/shared' }).click();
    await zed.page.getByTestId('empty-repo').waitFor();
    assert.equal(await zed.page.getByRole('link', { name: 'Settings' }).count(), 0, 'a reader has no settings tab');
    await zed.page.goto('/rae/shared/settings');
    await zed.page.getByText('You need admin access to this repository to change its settings.').waitFor();

    // promoted to admin, zed gets the settings (and can share further); the role change is remembered
    await rae.page.getByLabel('Role of zed').selectOption('admin');
    await rae.page.getByText('zed is now an admin.').waitFor();
    await rae.page.reload();
    assert.equal(await rae.page.getByLabel('Role of zed').inputValue(), 'admin');
    await zed.page.reload();
    await zed.page.getByTestId('collaborators').waitFor();

    // removed, zed loses it: the repository now looks like any missing one
    await rae.page.getByRole('button', { name: 'Remove zed' }).click();
    await rae.page.getByText('zed no longer has access.').waitFor();
    await rae.page.getByText('Nobody else has access yet.').waitFor();
    await zed.page.goto('/rae/shared');
    await zed.page.getByTestId('not-found').waitFor();
    await noCsp(rae.page);
    await rae.context.close();
    await zed.context.close();
  });
});
