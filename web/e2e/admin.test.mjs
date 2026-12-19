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
  await page.getByTestId('user-menu').waitFor();
}

describe('administration', () => {
  it('shows nothing admin to an ordinary user, who is refused by the server too', async () => {
    await createUser(server, 'plain');
    const { context, page } = await newPage(browser, server);
    await signIn(page, 'plain');
    assert.equal(await page.getByRole('link', { name: 'Admin' }).count(), 0);
    await page.goto('/admin');
    await page.getByRole('alert').getByText('Administrators only.').waitFor();
    const t = await apiLogin(server, 'plain');
    const res = await fetch(`${server.base}/api/v1/admin/users`, { headers: { Authorization: `Bearer ${t}` } });
    assert.equal(res.status, 403);
    await context.close();
  });

  it('lets an administrator create, disable, promote and see the audit of it', async () => {
    const boss = await createUser(server, 'boss');
    assert.equal((await adminApi(server, 'PATCH', `/admin/users/${boss.id}`, { is_admin: true })).status, 200);
    const { context, page } = await newPage(browser, server);
    await signIn(page, 'boss');
    await page.getByRole('link', { name: 'Admin' }).click();
    await page.getByRole('heading', { name: 'Administration' }).waitFor();
    const list = page.getByTestId('user-list');
    await list.getByText('boss', { exact: true }).waitFor();
    assert.equal(await page.getByRole('button', { name: /Disable boss/ }).count(), 0, 'no buttons on your own account');

    // create
    await page.locator('#nu-name').fill('bad name!');
    await page.locator('#nu-email').fill('newbie@example.org');
    await page.locator('#nu-pw').fill(PASSWORD);
    await page.getByRole('button', { name: 'Create user' }).click();
    await page.getByRole('alert').waitFor(); // an invalid name is refused
    await page.locator('#nu-name').fill('newbie');
    await page.getByRole('button', { name: 'Create user' }).click();
    await page.getByText('User newbie created.').waitFor();
    await list.getByText('newbie@example.org').waitFor();

    // disable: the new user's sign-in stops working
    await page.getByRole('button', { name: 'Disable newbie' }).click();
    await page.getByText(/newbie: disabled/).waitFor();
    await list.getByText('Disabled').waitFor();
    const r = await fetch(`${server.base}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ login: 'newbie', password: PASSWORD }),
    });
    assert.equal(r.status, 403, 'the right password is told the account is suspended');
    assert.equal((await r.json()).code, 'account_suspended');
    await page.getByRole('button', { name: 'Enable newbie' }).click();
    await page.getByText(/newbie: enabled/).waitFor();
    assert.ok(await apiLogin(server, 'newbie'));

    // promote
    await page.getByRole('button', { name: 'Make admin newbie' }).click();
    await page.getByText(/newbie: is now an administrator/).waitFor();
    await list.getByText('Admin', { exact: true }).first().waitFor();

    // the audit log records it, with who did it
    const audit = page.getByTestId('audit-list');
    await audit.getByText(/PATCH \/api\/v1\/admin\/users/).first().waitFor();
    await audit.getByText(/boss ·/).first().waitFor();
    await context.close();
  });
});
