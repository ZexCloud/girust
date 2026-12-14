import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { ENGINE, PASSWORD, createUser, launchBrowser, newPage, startServer } from './harness.mjs';

let server;
let browser;

before(async () => {
  // passkeys need a public address; http is allowed for localhost only
  server = await startServer(['--public-base-url', 'http://localhost:{PORT}']);
  browser = await launchBrowser();
  await createUser(server, 'pat');
});
after(async () => {
  await browser?.close();
  await server?.stop();
});

async function virtualAuthenticator(context, page) {
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
}

// Playwright can only fake an authenticator through Chromium's DevTools protocol; Firefox has no
// equivalent, so this test runs in Chromium only (passkeys in Firefox are not covered by a test).
describe('passkeys in a real browser (virtual authenticator)', { skip: ENGINE !== 'chromium' && 'needs the Chromium virtual authenticator' }, () => {
  it('registers a passkey, signs in with it, and removes it', async () => {
    const { context, page, problems } = await newPage(browser, server, server.localBase);
    await virtualAuthenticator(context, page);
    await page.goto('/login');
    await page.getByLabel('Username or email').fill('pat');
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByTestId('user-menu').waitFor();

    await page.goto('/settings/security');
    await page.locator('#pk-name').fill('Laptop');
    await page.locator('#pk-pw').fill(PASSWORD);
    await page.getByRole('button', { name: 'Add a passkey' }).click();
    await page.getByText('Passkey added.').waitFor();
    await page.getByTestId('passkey-list').getByText('Laptop').waitFor();

    // sign out, then sign in with the passkey alone
    await page.getByTestId('user-menu').click();
    await page.getByRole('menuitem', { name: 'Sign out' }).click();
    await page.getByRole('heading', { name: 'Your code, on your own server.' }).waitFor();
    await page.goto('/login');
    await page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await page.getByTestId('user-menu').waitFor();
    await page.getByTestId('user-menu').click();
    assert.equal(await page.getByTestId('whoami').innerText(), 'pat');
    const cookies = await context.cookies();
    assert.ok(cookies.find((c) => c.name.includes('session') && c.httpOnly));

    await page.goto('/settings/security');
    await page.getByRole('button', { name: 'Remove passkey Laptop' }).click();
    await page.getByText('Passkey removed.').waitFor();
    assert.equal(await page.getByTestId('passkey-list').count(), 0);

    // the removed passkey no longer signs in
    await page.getByTestId('user-menu').click();
    await page.getByRole('menuitem', { name: 'Sign out' }).click();
    await page.getByRole('heading', { name: 'Your code, on your own server.' }).waitFor();
    await page.goto('/login');
    await page.getByRole('button', { name: 'Sign in with a passkey' }).click();
    await page.getByRole('alert').getByText('Passkey sign-in did not work.').waitFor();
    assert.deepEqual(problems.filter((p) => !/401|NotAllowed/.test(p)), []);
    await context.close();
  });
});
