import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { PASSWORD, launchBrowser, newPage, startServer } from './harness.mjs';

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

describe('first-run setup', () => {
  it('walks a new server through making its administrator, then stays out of the way', async () => {
    const { context, page, problems } = await newPage(browser, server);

    // any address leads to the setup while there are no accounts
    await page.goto('/explore');
    await page.waitForURL(/\/setup$/);
    await page.getByRole('heading', { name: 'Set up your server' }).waitFor();

    // step 1: the admin token proves who is setting this up
    const cont = page.getByRole('button', { name: 'Continue' });
    assert.equal(await cont.isDisabled(), true);
    await page.getByLabel('Admin token').fill('not-the-token');
    await cont.click();
    await page.getByLabel('Username').fill('Boss');
    await page.getByLabel('Email').fill('boss@example.org');
    await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await page.getByLabel('Password again').fill('different');
    assert.equal(await cont.isDisabled(), true, 'the passwords must match');
    await page.getByLabel('Password again').fill(PASSWORD);
    await cont.click();

    // step 3: sign-up. No mail is set up here, so confirmation is explained, not offered
    await page.getByLabel(/Anyone/).check();
    await page.getByText('Needs email delivery').waitFor();
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByText('Open to anyone').waitFor();
    await page.getByRole('button', { name: 'Create the server' }).click();

    // the wrong token sends us back to the first step with the reason
    await page.getByText('That is not this server\'s admin token').waitFor();
    await page.getByLabel('Admin token').fill(server.adminToken);
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByLabel('Username').waitFor();
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByRole('button', { name: 'Create the server' }).click();

    // done: signed in, with what is left to do
    await page.getByRole('heading', { name: 'Your server is ready' }).waitFor();
    const steps = page.getByTestId('next-steps');
    await steps.getByText('is not set up').first().waitFor();
    await steps.getByText('open: anyone can create an account').waitFor();
    await page.getByRole('link', { name: 'Open the Admin page' }).click();
    await page.getByRole('heading', { name: 'Administration' }).waitFor();
    await page.getByTestId('signup-mode').getByText(/open: anyone can create an account/).waitFor();

    // the Admin page changes the choice, and it holds after a reload
    await page.getByTestId('instance-policy').getByLabel('Who can create an account').selectOption('closed');
    await page.getByTestId('instance-policy').getByRole('button', { name: 'Save' }).click();
    await page.getByTestId('instance-policy').getByText('Saved.').waitFor();
    await page.reload();
    await page.getByTestId('signup-mode').getByText(/closed: only administrators create accounts/).waitFor();

    // the setup page is gone for good
    await page.goto('/setup');
    await page.waitForURL((u) => !u.pathname.startsWith('/setup'));
    const again = await newPage(browser, server);
    await again.page.goto('/setup');
    await again.page.waitForURL((u) => !u.pathname.startsWith('/setup'));
    const refused = await fetch(`${server.base}/api/v1/setup`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token: server.adminToken, username: 'evil', email: 'e@example.org', password: PASSWORD }),
    });
    assert.equal(refused.status, 409);

    assert.deepEqual(await page.evaluate(() => window.__csp ?? []), [], 'no CSP violation');
    assert.deepEqual(problems.filter((p) => !/40[19]/.test(p)), []);
    await context.close();
    await again.context.close();
  });
});
