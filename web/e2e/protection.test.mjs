import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { PASSWORD, apiLogin, createUser, launchBrowser, newPage, startServer } from './harness.mjs';

let server;
let browser;

before(async () => {
  server = await startServer();
  browser = await launchBrowser();
});
after(async () => {
  await browser?.close();
  await server?.stop();
});

const call = async (tok, method, p, body) => {
  const res = await fetch(`${server.base}/api/v1${p}`, {
    method,
    headers: { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: res.status, json: await res.json().catch(() => null) };
};

function git(dir, ...args) {
  const r = spawnSync('git', args, {
    cwd: dir,
    encoding: 'utf8',
    env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null', GIT_TERMINAL_PROMPT: '0', GIT_AUTHOR_NAME: 'A', GIT_AUTHOR_EMAIL: 'a@example.org', GIT_COMMITTER_NAME: 'A', GIT_COMMITTER_EMAIL: 'a@example.org' },
  });
  return r;
}

async function as(name, fn) {
  const { context, page } = await newPage(browser, server);
  try {
    await page.goto('/login');
    await page.getByLabel('Username or email').fill(name);
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByTestId('user-menu').waitFor();
    await fn(page);
  } finally {
    await context.close();
  }
}

describe('branch protection in the browser', () => {
  it('sets a rule, blocks an unapproved merge, and lets an approval or an administrator through', async () => {
    await createUser(server, 'alice');
    await createUser(server, 'bob');
    await createUser(server, 'carol');
    const alice = await apiLogin(server, 'alice');
    const bob = await apiLogin(server, 'bob');
    const carol = await apiLogin(server, 'carol');
    const made = await call(alice, 'POST', '/repos', { name: 'proj', public: true });
    const repoId = made.json.data.id;
    for (const who of ['bob', 'carol']) await call(alice, 'PUT', `/repos/${repoId}/collaborators/${who}`, { role: 'write' });

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-protect-'));
    const remote = (tok) => `http://x-token:${tok}@${server.base.replace('http://', '')}/git/alice/proj`;
    git(dir, 'init', '-q', '-b', 'main');
    fs.writeFileSync(path.join(dir, 'README.md'), '# proj\n');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'start');
    assert.equal(git(dir, 'push', '-q', remote(alice), 'main').status, 0);
    for (const b of ['one', 'two']) {
      git(dir, 'checkout', '-q', '-B', b, 'main');
      fs.writeFileSync(path.join(dir, `${b}.txt`), `${b}\n`);
      git(dir, 'add', '.');
      git(dir, 'commit', '-q', '-m', `add ${b}`);
      assert.equal(git(dir, 'push', '-q', remote(alice), b).status, 0);
    }

    // alice sets a rule on the settings page
    await as('alice', async (page) => {
      await page.goto('/alice/proj/settings');
      const rules = page.getByTestId('branch-rules');
      await rules.getByText(/No rules yet/).waitFor();
      await page.getByLabel('Branch name pattern').fill('main');
      await page.getByLabel(/Changes only through pull requests/).check();
      await page.getByLabel('Approvals needed to merge a pull request').fill('1');
      await page.getByRole('button', { name: 'Save rule' }).click();
      const row = rules.getByTestId('branch-rule');
      await row.getByText('main', { exact: true }).waitFor();
      await row.getByText(/pull requests only · no force pushes · no deleting · 1 approval/).waitFor();
    });

    // bob pushes nothing to main any more, even with write access
    fs.writeFileSync(path.join(dir, 'x.txt'), 'x\n');
    git(dir, 'checkout', '-q', 'main');
    git(dir, 'add', '.');
    git(dir, 'commit', '-q', '-m', 'direct');
    const r = git(dir, 'push', '-q', remote(bob), 'main');
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /protected/);

    // bob opens two pull requests
    const pr = async (head) => (await call(bob, 'POST', `/repos/${repoId}/pulls`, { title: `Add ${head}`, base: 'main', head })).json.data.number;
    const one = await pr('one');
    const two = await pr('two');

    await as('carol', async (page) => {
      await page.goto(`/alice/proj/pulls/${one}`);
      const gate = page.getByTestId('gate-blocked');
      await gate.waitFor();
      assert.match(await gate.innerText(), /needs 1 approval/);
      assert.equal(await page.getByTestId('merge-button').count(), 0, 'no merge button while blocked');
      // she approves it through the API; the page then offers the merge
      const ok = await call(carol, 'POST', `/repos/${repoId}/pulls/${one}/reviews`, { state: 'approved', body: 'Looks fine' });
      assert.equal(ok.status, 201);
      await page.reload();
      await page.getByTestId('gate-ok').waitFor();
      await page.getByTestId('merge-button').click();
      await page.getByTestId('thread-state').getByText('Merged').waitFor();
    });

    // the second one has no approval; the administrator can merge it anyway
    await as('alice', async (page) => {
      await page.goto(`/alice/proj/pulls/${two}`);
      const gate = page.getByTestId('gate-blocked');
      await gate.waitFor();
      assert.match(await gate.innerText(), /you can merge anyway/);
      const button = page.getByTestId('merge-button');
      assert.match(await button.innerText(), /Merge anyway/);
      await button.click();
      await page.getByTestId('thread-state').getByText('Merged').waitFor();
    });
  });
});
