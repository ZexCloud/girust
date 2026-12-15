import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { PASSWORD, createUser, launchBrowser, newPage, startServer } from './harness.mjs';

let server;
let browser;

before(async () => {
  server = await startServer([], { tls: true });
  browser = await launchBrowser();
  await createUser(server, 'tess');
});
after(async () => {
  await browser?.close();
  await server?.stop();
});

describe('the app over https (a throwaway self-signed certificate)', () => {
  it('signs in with Secure __Host- cookies, makes changes through the CSRF check, and mixes nothing insecure', async () => {
    const { context, page, problems } = await newPage(browser, server);
    const res = await page.goto('/');
    assert.match(page.url(), /^https:\/\//);
    assert.ok(res.headers()['strict-transport-security'], 'HSTS is sent');
    await page.getByRole('heading', { name: 'Your code, on your own server.' }).waitFor();

    await page.goto('/login');
    await page.getByLabel('Username or email').fill('tess');
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByTestId('user-menu').waitFor();

    const cookies = await context.cookies();
    const session = cookies.find((c) => c.name === '__Host-girust_session');
    assert.ok(session, 'the session cookie carries the __Host- prefix on https');
    assert.equal(session.secure, true);
    assert.equal(session.httpOnly, true);
    assert.equal(session.path, '/');
    assert.equal(cookies.some((c) => c.name === 'girust_session'), false, 'no unprefixed cookie');
    assert.equal(cookies.find((c) => c.name === '__Host-girust_csrf')?.secure, true);

    // a change made with the cookie must pass the CSRF check over https too
    await page.goto('/new');
    await page.getByLabel('Repository name').fill('securely');
    await page.getByRole('button', { name: 'Create repository' }).click();
    await page.waitForURL(/\/tess\/securely$/);
    await page.getByTestId('empty-repo').getByText(/https:\/\/localhost:\d+\/git\/tess\/securely/).first().waitFor();

    // signing out clears the prefixed cookies
    await page.getByTestId('user-menu').click();
    await page.getByRole('menuitem', { name: 'Sign out' }).click();
    await page.getByRole('heading', { name: 'Your code, on your own server.' }).waitFor();
    assert.equal((await context.cookies()).filter((c) => c.name.includes('girust')).length, 0);

    assert.deepEqual(await page.evaluate(() => window.__csp ?? []), [], 'no CSP violation');
    assert.deepEqual(problems, [], 'no console errors, no mixed content');
    await context.close();
  });
});
