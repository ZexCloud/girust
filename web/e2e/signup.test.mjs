import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { PASSWORD, adminApi, createUser, launchBrowser, newPage, startServer } from './harness.mjs';

let open;
let closed;
let browser;

before(async () => {
  // the hourly per-address limit is set high: one test machine, many sign-ups
  open = await startServer(['--signup', 'open'], { env: { GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT: '1000' } });
  closed = await startServer();
  // a server with no accounts offers its setup instead; these tests are about a running one
  await createUser(open, 'founder');
  await createUser(closed, 'founder');
  browser = await launchBrowser();
});
after(async () => {
  await browser?.close();
  await open?.stop();
  await closed?.stop();
});

const noCsp = async (page) => assert.deepEqual(await page.evaluate(() => window.__csp ?? []), [], 'no CSP violation');

describe('sign-up, open', () => {
  it('lets a visitor create an account with an email, signs them in, and they can sign in again with the email', async () => {
    const { context, page, problems } = await newPage(browser, open);
    await page.goto('/');
    // the start page and the header both offer it
    await page.getByRole('link', { name: 'Create an account' }).first().waitFor();
    await page.getByRole('link', { name: 'Sign up' }).click();
    await page.waitForURL(/\/signup$/);
    await page.getByRole('heading', { name: 'Create your account' }).waitFor();
    assert.match(await page.title(), /^Create an account · girust$/);

    // a mistake in the form is explained and nothing is made
    await page.getByLabel('Username').fill('Zoe');
    await page.getByLabel('Email').fill('zoe@example.org');
    await page.getByLabel('Display name').fill('Zoe Quill');
    await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await page.getByLabel('Password again').fill('something else entirely');
    await page.getByRole('button', { name: 'Create account' }).click();
    await page.getByRole('alert').getByText('The two passwords are not the same.').waitFor();
    // the server's own refusals are shown too (a reserved name)
    await page.getByLabel('Username').fill('admin');
    await page.getByLabel('Password again').fill(PASSWORD);
    await page.getByRole('button', { name: 'Create account' }).click();
    await page.getByRole('alert').getByText(/reserved/i).waitFor();

    // a capital letter is forgiven, and the new person is signed in at once
    await page.getByLabel('Username').fill('Zoe');
    await page.getByRole('button', { name: 'Create account' }).click();
    await page.getByRole('heading', { name: 'Welcome back, Zoe Quill' }).waitFor();
    assert.equal(new URL(page.url()).pathname, '/');
    await page.getByTestId('user-menu').click();
    assert.equal(await page.getByTestId('whoami').textContent(), 'zoe');
    const session = (await context.cookies()).find((c) => c.name === 'girust_session');
    assert.ok(session && session.httpOnly && session.sameSite === 'Strict');
    assert.doesNotMatch(await page.evaluate(() => document.cookie), /girust_session/);

    // she can use the account straight away
    await page.goto('/new');
    await page.getByLabel('Repository name').fill('first');
    await page.getByRole('button', { name: 'Create repository' }).click();
    await page.waitForURL(/\/zoe\/first$/);

    // signed in people have no business on the sign-up page
    await page.goto('/signup');
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();

    // sign out, then sign in with the EMAIL address and the password
    await page.getByTestId('user-menu').click();
    await page.getByRole('menuitem', { name: 'Sign out' }).click();
    await page.getByRole('heading', { name: 'Your code, on your own server.' }).waitFor();
    await page.getByRole('link', { name: 'Sign in' }).first().click();
    await page.getByRole('link', { name: 'Create an account' }).waitFor(); // the sign-in page offers it too
    await page.getByLabel('Username or email').fill('zoe@example.org');
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByRole('heading', { name: 'Welcome back, Zoe Quill' }).waitFor();

    await noCsp(page);
    assert.deepEqual(problems.filter((p) => !/40[039]|409/.test(p)), []);
    await context.close();
  });

  it('refuses a second account on the same email or name, and a weak password, with a message', async () => {
    await createUser(open, 'taken');
    const { context, page } = await newPage(browser, open);
    await page.goto('/signup');
    const fill = async (user, email, pw) => {
      await page.getByLabel('Username').fill(user);
      await page.getByLabel('Email').fill(email);
      await page.getByLabel('Password', { exact: true }).fill(pw);
      await page.getByLabel('Password again').fill(pw);
      await page.getByRole('button', { name: 'Create account' }).click();
    };
    await fill('taken', 'new@example.org', PASSWORD);
    await page.getByRole('alert').getByText(/already in use/i).waitFor();
    await fill('fresh', 'taken@example.org', PASSWORD); // createUser made taken@example.org
    await page.getByRole('alert').getByText(/already in use/i).waitFor();
    await fill('fresh', 'fresh@example.org', 'short');
    await page.getByRole('alert').waitFor();
    assert.equal(new URL(page.url()).pathname, '/signup', 'still on the form');
    await context.close();
  });

  it('shows the administrator that sign-up is open', async () => {
    const a = await createUser(open, 'boss');
    await adminApi(open, 'PATCH', `/admin/users/${a.id}`, { is_admin: true });
    const { context, page } = await newPage(browser, open);
    await page.goto('/login');
    await page.getByLabel('Username or email').fill('boss');
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByTestId('user-menu').waitFor();
    await page.goto('/admin');
    await page.getByTestId('signup-mode').getByText(/open: anyone can create an account/).waitFor();
    await context.close();
  });
});

describe('sign-up, closed (the default)', () => {
  it('offers nothing and says so, and the API refuses', async () => {
    const { context, page } = await newPage(browser, closed);
    await page.goto('/');
    await page.getByRole('heading', { name: 'Your code, on your own server.' }).waitFor();
    await page.getByText("Accounts are created by this server's administrator.").waitFor();
    assert.equal(await page.getByRole('link', { name: /Sign up|Create an account/ }).count(), 0);
    await page.goto('/login');
    await page.getByLabel('Username or email').waitFor();
    assert.equal(await page.getByRole('link', { name: 'Create an account' }).count(), 0);
    assert.equal(await page.getByRole('link', { name: 'Forgot your password?' }).count(), 0, 'no reset link on a server that cannot send mail');

    // typing the address anyway gives a clear message and no form
    await page.goto('/signup');
    await page.getByText('Sign-up is closed on this server. Ask an administrator for an account.').waitFor();
    assert.equal(await page.getByLabel('Email').count(), 0);

    const r = await fetch(`${closed.base}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'sneaky', email: 's@example.org', password: PASSWORD }),
    });
    assert.equal(r.status, 403);
    assert.equal((await r.json()).code, 'signup_disabled');

    const a = await createUser(closed, 'boss');
    await adminApi(closed, 'PATCH', `/admin/users/${a.id}`, { is_admin: true });
    await page.goto('/login');
    await page.getByLabel('Username or email').fill('boss');
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByTestId('user-menu').waitFor();
    await page.goto('/admin');
    await page.getByTestId('signup-mode').getByText(/closed: only administrators create accounts/).waitFor();
    await noCsp(page);
    await context.close();
  });
});
