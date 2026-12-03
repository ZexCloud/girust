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
async function seed(name, steps, extraBranch) {
  const created = await api('POST', '/repos', { name, public: false, description: 'a <b>demo</b>' });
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
  const host = server.base.replace('http://', '');
  git(dir, 'push', '-q', '--all', `http://x-token:${token}@${host}/git/rae/${name}`);
  fs.rmSync(dir, { recursive: true, force: true });
}

async function signedIn(browserPage) {
  const { page } = browserPage;
  await page.goto('/login');
  await page.getByLabel('Username or email').fill('rae');
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
  await page.getByTestId('whoami').waitFor();
}

describe('repository pages', () => {
  it('browses files, renders the README as Markdown, runs no hostile content, and follows branches with slashes', async () => {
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
    );
    const bp = await newPage(browser, server);
    const { context, page, problems } = bp;
    const tracker = [];
    await context.route(/tracker\.example/, (route) => {
      tracker.push(route.request().url());
      return route.abort();
    });
    await signedIn(bp);

    // from the list into the repository
    await page.getByRole('link', { name: 'rae/demo' }).click();
    await page.waitForURL(/\/rae\/demo$/);
    await page.getByRole('heading', { name: 'rae / demo' }).waitFor();
    const tree = page.getByTestId('tree');
    await tree.getByText('src/').waitFor();
    await tree.getByText('README.md').waitFor();
    const readme = await page.getByTestId('readme').innerText();
    assert.match(readme, /<img src=x onerror/, 'README shown as text');
    assert.equal(await page.evaluate(() => window.__pwned), undefined, 'nothing from the README ran');
    assert.equal(await page.locator('img[src="x"]').count(), 0);

    // the README is rendered Markdown: structure, working links, and nothing remote loaded
    const rendered = page.getByTestId('readme');
    await rendered.getByRole('heading', { name: 'Demo' }).waitFor();
    await rendered.getByRole('cell', { name: '2' }).waitFor();
    assert.equal(await rendered.locator('script, iframe, style').count(), 0);
    assert.equal(await rendered.locator('[onerror], [onmouseover], [onload]').count(), 0);
    assert.equal(await rendered.getByRole('link', { name: 'bad' }).count(), 0, 'the javascript: link is only text');
    assert.equal(await rendered.getByText('bad').count(), 1);
    assert.equal(tracker.length, 0, `a remote image was requested: ${tracker}`);
    const spy = rendered.getByRole('link', { name: 'spy' });
    assert.equal(await spy.getAttribute('href'), 'https://tracker.example/p.gif');
    assert.equal(await spy.getAttribute('rel'), 'noopener noreferrer nofollow');
    assert.equal(await rendered.locator('input[type=checkbox][disabled]').count(), 1);
    // the repository's own image loads (as an image, so its script cannot run)
    await page.waitForFunction(() => document.querySelector('[data-testid=readme] img')?.complete);
    assert.equal(await page.evaluate(() => window.__pwned), undefined);
    // an in-repository link navigates inside the app
    await rendered.getByRole('link', { name: 'the guide' }).click();
    await page.waitForURL(/path=docs%2Fguide\.md/);
    await page.getByTestId('rendered').getByRole('heading', { name: 'Guide' }).waitFor();
    assert.equal(await page.getByTestId('rendered').locator('[onmouseover]').count(), 0);
    await page.getByTestId('rendered').getByRole('link', { name: 'readme' }).click();
    await page.waitForURL(/path=README\.md/);
    await page.getByRole('button', { name: 'Show source' }).click();
    await page.getByTestId('blob').getByText('# Demo').waitFor();
    await page.goto('/rae/demo');
    await page.getByTestId('tree').getByText('src/').waitFor();

    // into a directory and a file
    await tree.getByRole('link', { name: /src\// }).click();
    await page.getByRole('link', { name: 'main.rs' }).click();
    const code = await page.getByTestId('blob').innerText();
    assert.match(code, /println!\("hi"\)/);
    const raw = page.getByRole('link', { name: 'Raw' });
    const rawHref = await raw.getAttribute('href');
    assert.match(rawHref, /\?raw=true$/);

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

    // another branch (its name has a slash)
    await page.goto('/rae/demo');
    await page.getByLabel('Branch or tag').selectOption('feature/x');
    await page.waitForURL(/ref=feature%2Fx/);
    await page.getByTestId('tree').getByText('branch.txt').waitFor();
    await page.reload();
    await page.getByTestId('tree').getByText('branch.txt').waitFor();

    assert.deepEqual(await page.evaluate(() => window.__csp ?? []), []);
    assert.deepEqual(problems.filter((p) => !/404/.test(p)), []);
    await context.close();
  });

  it('lists commits and shows a commit with its diff; commit text is text', async () => {
    await seed('log', [{ 'a.txt': 'one\n' }, { 'a.txt': 'one\ntwo\n' }]);
    const bp = await newPage(browser, server);
    const { context, page } = bp;
    await signedIn(bp);
    await page.goto('/rae/log');
    await page.getByRole('link', { name: 'Commits' }).click();
    const list = page.getByTestId('commit-list');
    await list.getByText('step 2').waitFor();
    await list.getByText('step 1').waitFor();
    await list.getByRole('link', { name: 'step 2' }).click();
    await page.waitForURL(/\/commit\/[0-9a-f]+$/);
    assert.match(await page.getByTestId('commit-message').innerText(), /<script>alert\(1\)<\/script>/);
    assert.equal(await page.evaluate(() => window.__pwned), undefined);
    const diff = page.getByTestId('diff');
    await diff.locator('span.add', { hasText: '+two' }).waitFor();
    assert.equal(await diff.locator('span.del').count(), 0);
    await context.close();
  });

  it('shows an empty repository, and a repository that does not exist or is private to someone else', async () => {
    const made = await api('POST', '/repos', { name: 'blank' });
    assert.equal(made.status, 201);
    await createUser(server, 'zed');
    const bp = await newPage(browser, server);
    const { context, page } = bp;
    await signedIn(bp);
    await page.goto('/rae/blank');
    await page.getByTestId('empty-repo').getByText('git push -u origin main').waitFor();
    await page.goto('/rae/missing');
    await page.getByRole('alert').getByText(/does not exist, or you cannot see it/).waitFor();
    await context.close();

    // another user cannot see rae's private repository, and it looks the same as a missing one
    const other = await newPage(browser, server);
    await other.page.goto('/login');
    await other.page.getByLabel('Username or email').fill('zed');
    await other.page.getByLabel('Password').fill(PASSWORD);
    await other.page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await other.page.getByTestId('whoami').waitFor();
    await other.page.goto('/rae/demo');
    await other.page.getByRole('alert').getByText(/does not exist, or you cannot see it/).waitFor();
    await other.context.close();
  });
});
