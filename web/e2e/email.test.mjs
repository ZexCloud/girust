import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { PASSWORD, adminApi, createUser, launchBrowser, linkIn, newPage, readMails, startServer, waitForMails } from './harness.mjs';

let required;
let optional;
let browser;
let reqOut;
let optOut;
const dirs = [];

function outbox() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-mail-'));
  dirs.push(d);
  return path.join(d, 'out');
}

before(async () => {
  const args = (mode, out) => ['--signup', 'open', '--email-verification', mode, '--mail-outbox-dir', out, '--public-base-url', 'http://localhost:{PORT}'];
  const env = { GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT: '1000' };
  reqOut = outbox();
  optOut = outbox();
  required = await startServer(args('required', reqOut), { env });
  optional = await startServer(args('optional', optOut), { env });
  // a server with no accounts offers its setup instead; these tests are about a running one
  await createUser(required, 'founder');
  await createUser(optional, 'founder');
  browser = await launchBrowser();
});
after(async () => {
  await browser?.close();
  await required?.stop();
  await optional?.stop();
  for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
});

const page_ = (server) => newPage(browser, server, server.localBase);
const noCsp = async (page) => assert.deepEqual(await page.evaluate(() => window.__csp ?? []), [], 'no CSP violation');

async function signIn(page, who, pw = PASSWORD) {
  await page.getByLabel('Username or email').fill(who);
  await page.getByLabel('Password').fill(pw);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
}

async function makeUser(server, name, extra = {}) {
  const r = await adminApi(server, 'POST', '/admin/users', { username: name, email: `${name}@example.org`, password: PASSWORD, ...extra });
  assert.equal(r.status, 201, JSON.stringify(r.json));
  return r.json.data;
}

describe('email confirmation required', () => {
  it('holds a new account until its address is confirmed, resends the link, and the link works once', async () => {
    const { context, page, problems } = await page_(required);
    await page.goto('/signup');
    await page.getByLabel('Username').fill('nina');
    await page.getByLabel('Email').fill('nina@example.org');
    await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await page.getByLabel('Password again').fill(PASSWORD);
    await page.getByRole('button', { name: 'Create account' }).click();
    // no session: the person is told to look in the mailbox
    await page.getByText(/We sent a confirmation link to nina@example\.org/).waitFor();
    assert.equal(await page.getByTestId('user-menu').count(), 0, 'not signed in');
    assert.equal((await context.cookies()).filter((c) => c.name.includes('session')).length, 0);
    const first = await waitForMails(reqOut, 'nina@example.org', 1);
    assert.match(first[0].text, /http:\/\/localhost:\d+\/verify-email\?token=/);

    // signing in before confirming says why, and can ask for the link again
    await page.getByRole('link', { name: 'Go to sign in' }).click();
    await signIn(page, 'nina@example.org');
    await page.getByRole('alert').getByText(/not confirmed yet/).waitFor();
    await page.getByRole('button', { name: 'Send the link again' }).click();
    await page.getByText('We sent the link again. Check your inbox.').waitFor();
    const mails = await waitForMails(reqOut, 'nina@example.org', 2);

    // the link confirms, and the token is gone from the address bar
    await page.goto(linkIn(mails[1]));
    await page.getByText('Your email address is confirmed.').waitFor();
    assert.doesNotMatch(page.url(), /token=/, 'the token does not stay in the address');
    await page.getByRole('link', { name: 'Sign in' }).click();
    await signIn(page, 'nina');
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();

    // a link works once (the older one is for the same address but already spent by this one)
    await page.goto(linkIn(mails[1]));
    await page.getByRole('alert').getByText(/not valid any more/).waitFor();
    await noCsp(page);
    assert.deepEqual(problems.filter((p) => !/40[0139]/.test(p)), []);
    await context.close();
  });

  it('resets a forgotten password by mail, tells nothing about unknown addresses, and the link works once', async () => {
    await makeUser(required, 'olga', { email_verified: true });
    const { context, page } = await page_(required);
    await page.goto('/login');
    await page.getByRole('link', { name: 'Forgot your password?' }).click();
    await page.waitForURL(/\/forgot-password$/);

    // an address nobody has gets the same answer and no mail
    await page.getByLabel('Email').fill('nobody@example.org');
    await page.getByRole('button', { name: 'Send the link' }).click();
    await page.getByText(/If an account has that email address/).waitFor();
    await new Promise((r) => setTimeout(r, 400));
    assert.equal(readMails(reqOut).filter((m) => m.to === 'nobody@example.org').length, 0);

    await page.goto('/forgot-password');
    await page.getByLabel('Email').fill('olga@example.org');
    await page.getByRole('button', { name: 'Send the link' }).click();
    await page.getByText(/If an account has that email address/).waitFor();
    const [mail] = await waitForMails(reqOut, 'olga@example.org', 1);
    assert.match(mail.text, /\/reset-password\?token=/);

    await page.goto(linkIn(mail));
    await page.getByRole('heading', { name: 'Choose a new password' }).waitFor();
    assert.doesNotMatch(page.url(), /token=/);
    await page.getByLabel('New password', { exact: true }).fill('a brand new passphrase');
    await page.getByLabel('New password again').fill('does not match at all');
    await page.getByRole('button', { name: 'Change password' }).click();
    await page.getByRole('alert').getByText('The two passwords are not the same.').waitFor();
    await page.getByLabel('New password again').fill('a brand new passphrase');
    await page.getByRole('button', { name: 'Change password' }).click();
    await page.getByText(/Your password is changed/).waitFor();

    // the new password works, the old one does not, and the link is spent
    await page.getByRole('link', { name: 'Sign in' }).click();
    await signIn(page, 'olga', PASSWORD);
    await page.getByRole('alert').getByText('The username or password is not right.').waitFor();
    await page.getByLabel('Password').fill('a brand new passphrase');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    await page.goto(linkIn(mail));
    await page.getByLabel('New password', { exact: true }).fill('yet another passphrase');
    await page.getByLabel('New password again').fill('yet another passphrase');
    await page.getByRole('button', { name: 'Change password' }).click();
    await page.getByText(/not valid any more/).waitFor();
    await noCsp(page);
    await context.close();
  });

  it('lets an administrator confirm an address, never locks an administrator out, and shows the mode', async () => {
    const boss = await makeUser(required, 'boss', { is_admin: true }); // unconfirmed, but exempt
    assert.ok(boss.id);
    await makeUser(required, 'pia'); // unconfirmed: cannot sign in
    const { context, page } = await page_(required);
    await page.goto('/login');
    await signIn(page, 'pia');
    await page.getByRole('alert').getByText(/not confirmed yet/).waitFor();

    await page.goto('/login');
    await signIn(page, 'boss');
    await page.getByTestId('user-menu').waitFor();
    // the unconfirmed administrator is nudged, and the Admin page says what the mode is
    await page.getByTestId('unconfirmed-banner').waitFor();
    await page.goto('/admin');
    await page.getByTestId('verification-mode').getByText(/required: new accounts cannot sign in until confirmed/).waitFor();
    const row = page.getByTestId('user-list').locator('li', { hasText: 'pia' });
    await row.getByText('Email unconfirmed').waitFor();
    await page.getByRole('button', { name: 'Confirm email of pia' }).click();
    await page.getByText(/pia: email address marked as confirmed/).waitFor();
    assert.equal(await row.getByText('Email unconfirmed').count(), 0);

    // the form's default is to vouch for the address of an account an administrator makes
    await page.locator('#nu-name').fill('quinn');
    await page.locator('#nu-email').fill('quinn@example.org');
    await page.locator('#nu-pw').fill(PASSWORD);
    assert.equal(await page.getByLabel('Email address already confirmed').isChecked(), true);
    await page.getByRole('button', { name: 'Create user' }).click();
    await page.getByText('User quinn created.').waitFor();
    assert.equal(await page.getByTestId('user-list').locator('li', { hasText: 'quinn' }).getByText('Email unconfirmed').count(), 0);
    await context.close();

    const other = await page_(required);
    await other.page.goto('/login');
    await signIn(other.page, 'pia');
    await other.page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    await other.context.close();
  });
});

describe('email confirmation optional', () => {
  it('lets a new account in at once, nudges it, and a changed address has to be confirmed again', async () => {
    const { context, page } = await page_(optional);
    await page.goto('/signup');
    await page.getByLabel('Username').fill('rosa');
    await page.getByLabel('Email').fill('rosa@example.org');
    await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
    await page.getByLabel('Password again').fill(PASSWORD);
    await page.getByRole('button', { name: 'Create account' }).click();
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    const banner = page.getByTestId('unconfirmed-banner');
    await banner.getByText('rosa@example.org').waitFor();

    // the mail from signing up is already there; follow it in this very session
    const [first] = await waitForMails(optOut, 'rosa@example.org', 1);
    await page.goto(linkIn(first));
    await page.getByText('Your email address is confirmed.').waitFor();
    await page.getByRole('link', { name: 'Continue' }).click();
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    assert.equal(await banner.count(), 0, 'the nudge is gone once confirmed');

    // a new address: unconfirmed again, with a link mailed to it
    await page.goto('/settings');
    await page.getByTestId('email-status').getByText('Confirmed.').waitFor();
    await page.getByLabel('Email').fill('rosa@new.example.org');
    await page.getByRole('button', { name: 'Save profile' }).click();
    await page.getByText('Profile saved.').waitFor();
    await page.getByTestId('email-status').getByText(/Not confirmed yet/).waitFor();
    await banner.waitFor();
    const [mail] = await waitForMails(optOut, 'rosa@new.example.org', 1);
    assert.match(mail.text, /verify-email\?token=/);
    // the banner can ask for the link again
    await banner.getByRole('button', { name: 'Send the confirmation link' }).click();
    await banner.getByText('We sent you a link. Check your inbox.').waitFor();
    await waitForMails(optOut, 'rosa@new.example.org', 2);
    await noCsp(page);
    await context.close();
  });
});
