import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { PASSWORD, adminApi, apiLogin, createUser, launchBrowser, newPage, startServer } from './harness.mjs';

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

async function signIn(page, name, password = PASSWORD) {
  await page.goto('/login');
  await page.getByLabel('Username or email').fill(name);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
}

async function as(name, fn) {
  const { context, page } = await newPage(browser, server);
  try {
    await signIn(page, name);
    await page.getByTestId('user-menu').waitFor();
    await fn(page);
  } finally {
    await context.close();
  }
}

describe('moderation', () => {
  it('reports, takes down, restores and suspends', async () => {
    const boss = await createUser(server, 'boss');
    await adminApi(server, 'PATCH', `/admin/users/${boss.id}`, { is_admin: true });
    await createUser(server, 'alice');
    const bob = await createUser(server, 'bob');
    const tok = await apiLogin(server, 'alice');
    const made = await fetch(`${server.base}/api/v1/repos`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'proj', public: true }),
    });
    const repoId = (await made.json()).data.id;
    await fetch(`${server.base}/api/v1/repos/${repoId}/issues`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tok}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ title: 'Buy pills' }),
    });

    // bob reports the repository, the issue and alice
    await as('bob', async (page) => {
      await page.goto('/alice/proj');
      await page.getByTestId('report-button').click();
      await page.getByLabel('What is wrong?').selectOption('illegal');
      await page.getByLabel(/Details/).fill('this is not allowed here');
      await page.getByRole('button', { name: 'Send report' }).click();
      await page.getByTestId('report-sent').waitFor();

      await page.goto('/alice/proj/issues/1');
      await page.getByTestId('report-button').last().click(); // the thread's, after the repository's
      await page.getByRole('button', { name: 'Send report' }).click();
      await page.getByTestId('report-sent').waitFor();

      await page.goto('/alice');
      await page.getByTestId('report-button').click();
      await page.getByLabel('What is wrong?').selectOption('other');
      await page.getByRole('button', { name: 'Send report' }).click(); // 'other' needs words: the browser stops it
      assert.equal(await page.getByTestId('report-sent').count(), 0);
      await page.getByLabel(/Details/).fill('harassing me');
      await page.getByRole('button', { name: 'Send report' }).click();
      await page.getByTestId('report-sent').waitFor();
    });
    // the owner of a repository has no report button on it
    await as('alice', async (page) => {
      await page.goto('/alice/proj');
      await page.getByRole('heading', { name: /proj/ }).waitFor();
      assert.equal(await page.getByTestId('report-button').count(), 0);
    });

    await as('boss', async (page) => {
      await page.goto('/admin');
      const queue = page.getByTestId('moderation');
      await queue.getByTestId('report').first().waitFor();
      assert.equal(await queue.getByTestId('report').count(), 3);
      assert.equal((await queue.getByTestId('open-reports').textContent()).trim(), '3');
      await queue.getByText('this is not allowed here').waitFor();

      // take the repository down
      const repoReport = queue.getByTestId('report').filter({ hasText: 'this is not allowed here' });
      await repoReport.getByRole('button', { name: 'Take down the repository' }).click();
      await repoReport.getByLabel('Reason shown to the owner').fill('Not allowed on this server');
      await repoReport.getByRole('button', { name: 'Take it down' }).click();
      await page.getByText('alice/proj was taken down.').waitFor();
      await queue.getByTestId('takedown-list').getByText('Not allowed on this server').waitFor();
      assert.equal(await queue.getByTestId('report').count(), 2, 'the handled one leaves the open list');

      // dismiss the issue report
      const issueReport = queue.getByTestId('report').filter({ hasText: 'alice/proj#1' });
      await issueReport.getByRole('button', { name: 'Dismiss' }).click();
      await issueReport.getByRole('button', { name: 'Dismiss' }).last().click();
      await page.getByText('Report dismissed.').waitFor();
      assert.equal(await queue.getByTestId('report').count(), 1);
    });

    // alice is told why; everyone else gets "not found"
    await as('alice', async (page) => {
      await page.goto('/alice/proj');
      const notice = page.getByTestId('takedown-notice');
      await notice.getByText('Not allowed on this server').waitFor();
      assert.equal(await notice.getByText(/By boss/).count(), 0, 'the owner is not told who');
      assert.equal(await page.getByRole('link', { name: /Issues/ }).count(), 0, 'no tabs on a disabled repository');
    });
    await as('bob', async (page) => {
      await page.goto('/alice/proj');
      await page.getByTestId('not-found').waitFor();
    });

    // restore
    await as('boss', async (page) => {
      await page.goto('/alice/proj');
      await page.getByTestId('takedown-notice').waitFor();
      await page.getByTestId('restore-repo').click();
      await page.getByRole('link', { name: /Issues/ }).waitFor();
      assert.equal(await page.getByTestId('takedown-notice').count(), 0);
      // and switch it off from the repository page itself
      await page.getByTestId('takedown-open').click();
      await page.getByLabel(/Reason/).fill('checking');
      await page.getByRole('button', { name: 'Take it down' }).click();
      await page.getByTestId('takedown-notice').waitFor();
      await page.getByTestId('restore-repo').click();
      await page.getByRole('link', { name: /Issues/ }).waitFor();
    });

    // suspending bob, with a reason he is shown
    await as('boss', async (page) => {
      await page.goto('/admin');
      await page.getByLabel('Reason for disabling bob').fill('Harassing other users');
      await page.getByRole('button', { name: 'Disable bob' }).click();
      await page.getByTestId('user-list').getByText('Disabled').waitFor();
    });
    {
      const { context, page } = await newPage(browser, server);
      await signIn(page, 'bob');
      await page.getByRole('alert').getByText(/suspended: Harassing other users/).waitFor();
      await signIn(page, 'bob', 'the wrong password');
      const text = await page.getByRole('alert').textContent();
      assert.ok(!/suspend/i.test(text), 'a wrong password learns nothing');
      await context.close();
    }
    void bob;
  });

  it('keeps the report form on the screen, on a phone-sized window too', async () => {
    await createUser(server, 'carol');
    await createUser(server, 'dave');
    const { context, page } = await newPage(browser, server);
    await page.setViewportSize({ width: 390, height: 800 });
    await signIn(page, 'carol');
    await page.getByTestId('user-menu').waitFor();
    for (const url of ['/dave', '/alice/proj']) {
      await page.goto(url);
      await page.getByTestId('report-button').first().click();
      const box = await page.getByTestId('report-form').boundingBox();
      assert.ok(box && box.x >= 0 && box.x + box.width <= 390 && box.y >= 0, `${url}: ${JSON.stringify(box)}`);
      await page.getByRole('button', { name: 'Cancel' }).click();
    }
    await context.close();
  });
});
