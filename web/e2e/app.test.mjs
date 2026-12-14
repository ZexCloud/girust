import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { PASSWORD, adminApi, apiLogin, createUser, enableTwoFactor, enableTwoFactorFull, launchBrowser, newPage, startServer, totp } from './harness.mjs';

let server;
let browser;

before(async () => {
  server = await startServer();
  browser = await launchBrowser();
  await createUser(server, 'alice');
});

after(async () => {
  await browser?.close();
  await server?.stop();
});

async function signIn(page, name = 'alice', password = PASSWORD) {
  await page.getByLabel('Username or email').fill(name);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
}

describe('the web app', () => {
  it('shows a signed-out visitor the public start page, sends private pages to sign-in, and both load cleanly under the CSP', async () => {
    const { context, page, problems } = await newPage(browser, server);
    const res = await page.goto('/');
    await page.getByRole('heading', { name: 'Your code, on your own server.' }).waitFor();
    assert.deepEqual(await page.evaluate(() => window.__csp ?? []), [], 'no CSP violation on the start page');
    const csp = res.headers()['content-security-policy'];
    assert.match(csp, /script-src 'self'/);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    assert.equal(res.headers()['x-frame-options'], 'DENY');

    await page.goto('/settings/tokens');
    await page.waitForURL(/\/login\?next=%2Fsettings%2Ftokens$/);
    await page.getByRole('heading', { name: 'Sign in', exact: true }).waitFor();
    assert.deepEqual(await page.evaluate(() => window.__csp ?? []), [], 'no CSP violation on the sign-in page');
    assert.deepEqual(problems, [], 'no console errors');
    await context.close();
  });

  it('refuses a wrong password and sets no session', async () => {
    const { context, page } = await newPage(browser, server);
    await page.goto('/login');
    await signIn(page, 'alice', 'not the password');
    await page.getByRole('alert').getByText('The username or password is not right.').waitFor();
    assert.match(page.url(), /\/login$/);
    assert.equal((await context.cookies()).filter((c) => c.name.includes('session')).length, 0);
    await context.close();
  });

  it('signs in; the session cookie is HttpOnly and invisible to the page, the CSRF cookie is readable', async () => {
    const { context, page, problems } = await newPage(browser, server);
    await page.goto('/login');
    await signIn(page);
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    assert.equal(new URL(page.url()).pathname, '/');
    await page.getByTestId('user-menu').click();
    assert.equal(await page.getByTestId('whoami').textContent(), 'alice');

    const visible = await page.evaluate(() => document.cookie);
    assert.match(visible, /girust_csrf=/);
    assert.doesNotMatch(visible, /girust_session/, 'script must not see the session');
    const session = (await context.cookies()).find((c) => c.name === 'girust_session');
    assert.ok(session, 'a session cookie was set');
    assert.equal(session.httpOnly, true);
    assert.equal(session.sameSite, 'Strict');
    assert.equal(session.path, '/');
    assert.deepEqual(await page.evaluate(() => window.__csp ?? []), []);
    assert.deepEqual(problems, []);
    // nothing in the page's storage holds the token
    const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
    assert.ok(!stored.includes(session.value), 'the token is not in web storage');
    await context.close();
  });

  it('creates a repository, rejects a duplicate, and shows what a user typed as text, never as markup', async () => {
    const { context, page } = await newPage(browser, server);
    await page.goto('/login');
    await signIn(page);
    await page.getByTestId('no-repos').waitFor();
    await page.getByRole('link', { name: 'Create your first repository' }).click();
    await page.waitForURL(/\/new$/);

    const evil = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>';
    await page.getByLabel('Repository name').fill('first');
    await page.getByLabel('Description').fill(evil);
    await page.getByRole('button', { name: 'Create repository' }).click();
    await page.waitForURL(/\/alice\/first$/);
    await page.getByTestId('empty-repo').waitFor();

    // the description is shown wherever repositories are listed, and only ever as text
    await page.goto('/explore');
    const list = page.getByTestId('explore-list');
    await list.getByText('alice/first').waitFor();
    await list.getByText('Public').waitFor();
    await list.getByText(evil).waitFor();
    assert.equal(await page.evaluate(() => window.__pwned), undefined, 'nothing ran');
    assert.equal(await page.locator('img[src="x"]').count(), 0, 'no element was made from it');

    await page.goto('/new');
    await page.getByLabel('Repository name').fill('first');
    await page.getByRole('button', { name: 'Create repository' }).click();
    await page.getByRole('alert').getByText(/already exists/i).waitFor();

    // survives a reload (the session is the cookie), and the dashboard lists it
    await page.goto('/');
    await page.reload();
    await page.getByTestId('repo-list').getByText('alice/first').waitFor();
    await context.close();
  });

  it('keeps the address through sign-in, ignores a next= that points elsewhere, and shows a not-found page', async () => {
    const { context, page } = await newPage(browser, server);
    await page.goto('/settings/sessions');
    await page.waitForURL(/\/login\?next=%2Fsettings%2Fsessions$/);
    await signIn(page);
    await page.getByRole('heading', { name: 'Sessions' }).waitFor();
    assert.equal(new URL(page.url()).pathname, '/settings/sessions');

    await page.goto('/alice/nothing/here');
    await page.getByRole('heading', { name: 'Page not found' }).waitFor();
    await page.getByRole('link', { name: 'Back to the start page' }).click();
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    // a signed-in visitor has no business on the sign-in page
    await page.goto('/login');
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    await context.close();

    const other = await newPage(browser, server);
    await other.page.goto('/login?next=https://evil.example/phish');
    await signIn(other.page);
    await other.page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    assert.equal(new URL(other.page.url()).origin, server.base, 'never sent to another site');
    await other.context.close();
  });

  it('signs out: the cookies go, the server forgets the session, and the old cookie is dead', async () => {
    const { context, page } = await newPage(browser, server);
    await page.goto('/login');
    await signIn(page);
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    const old = (await context.cookies()).find((c) => c.name === 'girust_session').value;

    await page.getByTestId('user-menu').click();
    await page.getByRole('menuitem', { name: 'Sign out' }).click();
    await page.getByRole('heading', { name: 'Your code, on your own server.' }).waitFor();
    assert.equal((await context.cookies()).filter((c) => c.name.includes('girust')).length, 0, 'both cookies cleared');
    await page.goto('/settings');
    await page.waitForURL(/\/login\?next=%2Fsettings$/);
    const replay = await fetch(`${server.base}/api/v1/user`, { headers: { Cookie: `girust_session=${old}` } });
    assert.equal(replay.status, 401, 'the token is revoked server-side');
    await context.close();
  });

  it('asks an account with two-factor for a code, and refuses a wrong one', async () => {
    await createUser(server, 'bob');
    const secret = await enableTwoFactor(server, 'bob');
    const { context, page } = await newPage(browser, server);
    await page.goto('/login');
    await signIn(page, 'bob');
    await page.getByLabel('Code from your authenticator app').waitFor();
    assert.equal(await page.getByLabel('Password').count(), 0, 'the password step is done');
    await page.getByLabel('Code from your authenticator app').fill('000000');
    await page.getByRole('button', { name: 'Verify' }).click();
    await page.getByRole('alert').getByText('That code was not accepted.').waitFor();
    assert.equal((await context.cookies()).filter((c) => c.name.includes('session')).length, 0);

    await page.getByLabel('Code from your authenticator app').fill(totp(secret, 0));
    await page.getByRole('button', { name: 'Verify' }).click();
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    await page.getByTestId('user-menu').click();
    assert.equal(await page.getByTestId('whoami').textContent(), 'bob');
    await context.close();
  });

  it('remembers the chosen theme', async () => {
    const { context, page } = await newPage(browser, server);
    await page.emulateMedia({ colorScheme: 'light' });
    await page.goto('/login');
    await signIn(page);
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), null, 'follows the system');
    await page.getByTestId('user-menu').click();
    await page.getByRole('menuitem', { name: 'Dark theme' }).click();
    assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), 'dark');
    await page.reload();
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    assert.equal(await page.evaluate(() => document.documentElement.getAttribute('data-theme')), 'dark', 'kept after a reload');
    await context.close();
  });

  it('is usable at a phone width without sideways scrolling', async () => {
    const { context, page } = await newPage(browser, server);
    await page.setViewportSize({ width: 360, height: 720 });
    await page.goto('/login');
    await signIn(page);
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    assert.ok(overflow <= 0, `the page is ${overflow}px wider than the screen`);
    await context.close();
  });
});

describe('account settings', () => {
  it('edits the profile, changes the password (other sessions end) and lists sessions', async () => {
    await createUser(server, 'sam');
    const other = await apiLogin(server, 'sam'); // a second login session
    const { context, page } = await newPage(browser, server);
    await page.goto('/login');
    await signIn(page, 'sam');
    await page.getByTestId('user-menu').waitFor();
    await page.goto('/settings');
    await page.getByRole('heading', { name: 'Public profile' }).waitFor();

    await page.getByLabel('Display name').fill('Sam <b>Q</b>');
    await page.getByRole('button', { name: 'Save profile' }).click();
    await page.getByText('Profile saved.').waitFor();
    await page.reload();
    assert.equal(await page.getByLabel('Display name').inputValue(), 'Sam <b>Q</b>');

    await page.goto('/settings/security');
    await page.getByLabel('Current password', { exact: true }).fill('wrong password');
    await page.getByLabel('New password', { exact: true }).fill('another long passphrase');
    await page.getByLabel('New password again').fill('another long passphrase');
    await page.getByRole('button', { name: 'Change password' }).click();
    await page.getByRole('alert').waitFor();

    await page.getByLabel('Current password', { exact: true }).fill(PASSWORD);
    await page.getByRole('button', { name: 'Change password' }).click();
    await page.getByText(/Password changed/).waitFor();
    // the other login's token is dead, this browser's session lives on
    const res = await fetch(`${server.base}/api/v1/user`, { headers: { Authorization: `Bearer ${other}` } });
    assert.equal(res.status, 401);
    await page.goto('/settings/sessions');
    await page.getByText('This session').waitFor();
    await context.close();
  });
});

describe('two-factor settings', () => {
  it('turns two-factor on with a code, shows recovery codes once, and turns it off', async () => {
    await createUser(server, 'tess');
    const { context, page } = await newPage(browser, server);
    await page.goto('/login');
    await signIn(page, 'tess');
    await page.getByTestId('user-menu').waitFor();
    await page.goto('/settings/security');
    await page.locator('#tf-pw').fill(PASSWORD);
    await page.getByRole('button', { name: 'Set up two-factor' }).click();
    const secret = await page.getByTestId('tf-secret').innerText();

    await page.locator('#tf-code').fill('000000');
    await page.getByRole('button', { name: 'Turn on two-factor' }).click();
    await page.getByRole('alert').waitFor(); // wrong code refused

    await page.locator('#tf-code').fill(totp(secret, -1));
    await page.getByRole('button', { name: 'Turn on two-factor' }).click();
    const shown = (await page.getByTestId('recovery-codes').innerText()).trim().split('\n');
    assert.equal(shown.length, 10);
    await page.getByRole('button', { name: 'I have saved them' }).click();
    await page.getByText(/Two-factor is on\. 10 recovery/).waitFor();
    assert.equal(await page.getByTestId('recovery-codes').count(), 0);

    // the password alone no longer gets an API login
    assert.equal(await apiLogin(server, 'tess'), undefined);

    await page.getByRole('button', { name: 'Turn off', exact: true }).click();
    await page.locator('#tf-pw2').fill(PASSWORD);
    await page.locator('#tf-code2').fill(shown[0]);
    await page.getByRole('button', { name: 'Turn off two-factor' }).click();
    await page.getByText('Two-factor is off.', { exact: true }).first().waitFor();
    assert.ok(await apiLogin(server, 'tess'));
    await context.close();
  });
});

describe('ssh keys and token protection', () => {
  it('adds, lists and removes an SSH key; refuses junk and a private key', async () => {
    const { spawnSync } = await import('node:child_process');
    const fs = await import('node:fs');
    const os = await import('node:os');
    const path = await import('node:path');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-key-'));
    const keyFile = path.join(dir, 'k');
    assert.equal(spawnSync('ssh-keygen', ['-t', 'ed25519', '-N', '', '-C', 'me@laptop', '-q', '-f', keyFile]).status, 0);
    const pub = fs.readFileSync(`${keyFile}.pub`, 'utf8').trim();
    const priv = fs.readFileSync(keyFile, 'utf8');

    await createUser(server, 'kim');
    const { context, page } = await newPage(browser, server);
    await page.goto('/login');
    await signIn(page, 'kim');
    await page.getByTestId('user-menu').waitFor();
    await page.goto('/settings/keys');

    await page.locator('#key-pub').fill('not a key');
    await page.getByRole('button', { name: 'Add SSH key' }).click();
    await page.getByRole('alert').waitFor();
    await page.locator('#key-pub').fill(priv);
    await page.getByRole('button', { name: 'Add SSH key' }).click();
    await page.getByRole('alert').waitFor();
    assert.equal(await page.getByTestId('key-list').count(), 0);

    await page.locator('#key-pub').fill(pub);
    await page.getByRole('button', { name: 'Add SSH key' }).click();
    await page.getByText('SSH key added.').waitFor();
    const item = page.getByTestId('key-list');
    await item.getByText('me@laptop').waitFor();
    await item.getByText(/SHA256:/).waitFor();

    await page.getByRole('button', { name: 'Remove SSH key me@laptop' }).click();
    await page.getByText('SSH key removed.').waitFor();
    assert.equal(await page.getByTestId('key-list').count(), 0);
    fs.rmSync(dir, { recursive: true, force: true });
    await context.close();
  });

  it('turns API token protection on and off; a plain API token is locked meanwhile', async () => {
    const tom = await createUser(server, 'tom');
    const { secret, codes } = await enableTwoFactorFull(server, 'tom'); // used step -1
    const minted = await adminApi(server, 'POST', `/admin/principals/${tom.principal_id ?? tom.id}/tokens`, { description: 'ci' });
    assert.equal(minted.status, 201, JSON.stringify(minted.json));
    const apiToken = minted.json.data.token;
    const get = async () =>
      (await fetch(`${server.base}/api/v1/repos`, { headers: { Authorization: `Bearer ${apiToken}` } })).status;
    assert.equal(await get(), 200);

    const { context, page } = await newPage(browser, server);
    await page.goto('/login');
    await page.getByLabel('Username or email').fill('tom');
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByLabel('Code from your authenticator app').fill(totp(secret, 0));
    await page.getByRole('button', { name: 'Verify' }).click();
    await page.getByTestId('user-menu').waitFor();
    await page.goto('/settings/security');
    await page.getByTestId('token-protection').getByText(/is off/).waitFor();

    await page.getByRole('button', { name: 'Protect API tokens' }).click();
    await page.locator('#tf-pw2').fill(PASSWORD);
    await page.locator('#tf-code2').fill('000000');
    await page.getByRole('button', { name: 'Confirm' }).click();
    await page.getByRole('alert').waitFor(); // wrong code: nothing changed
    assert.equal(await get(), 200);

    await page.locator('#tf-code2').fill(totp(secret, 1));
    await page.getByRole('button', { name: 'Confirm' }).click();
    await page.getByTestId('token-protection').getByText(/is on/).waitFor();
    assert.equal(await get(), 403, 'the plain API token is locked');
    await page.getByRole('heading', { name: 'Password' }).first().waitFor(); // the browser session is not

    await page.getByRole('button', { name: 'Stop protecting API tokens' }).click();
    await page.locator('#tf-pw2').fill(PASSWORD);
    await page.locator('#tf-code2').fill(codes[0]);
    await page.getByRole('button', { name: 'Confirm' }).click();
    await page.getByTestId('token-protection').getByText(/is off/).waitFor();
    assert.equal(await get(), 200);
    await context.close();
  });
});

describe('access tokens', () => {
  it('makes a token that works for git, shows it once, and revokes it', async () => {
    const { spawnSync } = await import('node:child_process');
    const fs = await import('node:fs');
    const os = await import('node:os');
    const path = await import('node:path');
    await createUser(server, 'gail');
    const { context, page } = await newPage(browser, server);
    await page.goto('/login');
    await signIn(page, 'gail');
    await page.getByTestId('user-menu').waitFor();
    // an empty repository tells the user how to push, and where to get a token
    await page.goto('/new');
    await page.getByLabel('Repository name').fill('pushme');
    await page.getByRole('button', { name: 'Create repository' }).click();
    await page.waitForURL(/\/gail\/pushme$/);
    await page.getByTestId('empty-repo').getByText(/x-token/).first().waitFor();
    await page.getByRole('link', { name: 'Create an access token' }).click();
    await page.waitForURL(/\/settings\/tokens$/);

    await page.locator('#tok-name').fill('laptop');
    await page.getByRole('button', { name: 'Generate token' }).click();
    const secret = await page.getByTestId('new-token').inputValue();
    assert.ok(secret.length > 20);
    await page.getByTestId('token-list').getByText('laptop').waitFor();

    // the token really pushes
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-push-'));
    const g = (...a) => spawnSync('git', a, { cwd: dir, encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null', GIT_TERMINAL_PROMPT: '0', GIT_AUTHOR_NAME: 'g', GIT_AUTHOR_EMAIL: 'g@x.org', GIT_COMMITTER_NAME: 'g', GIT_COMMITTER_EMAIL: 'g@x.org' } });
    g('init', '-q', '-b', 'main');
    fs.writeFileSync(path.join(dir, 'f.txt'), 'x');
    g('add', '.');
    g('commit', '-q', '-m', 'first');
    const url = `http://x-token:${secret}@${server.base.replace('http://', '')}/git/gail/pushme`;
    assert.equal(g('push', '-q', url, 'main').status, 0);

    // after "I have saved it" the secret is gone from the page, and a reload does not bring it back
    await page.getByRole('button', { name: 'I have saved it' }).click();
    assert.equal(await page.getByTestId('new-token').count(), 0);
    await page.reload();
    assert.equal(await page.getByText(secret).count(), 0);
    assert.equal(await page.getByTestId('new-token').count(), 0);

    await page.getByRole('button', { name: 'Revoke token laptop' }).click();
    await page.getByText('Token "laptop" revoked.').waitFor();
    assert.notEqual(g('push', '-q', url, 'main').status, 0, 'a revoked token cannot push');
    fs.rmSync(dir, { recursive: true, force: true });
    await context.close();
  });

  it('refuses a plain API token making tokens while two-factor is on', async () => {
    const u = await createUser(server, 'hana');
    const secret2fa = await enableTwoFactor(server, 'hana');
    assert.ok(secret2fa);
    const minted = await adminApi(server, 'POST', `/admin/principals/${u.principal_id}/tokens`, { description: 'ci' });
    const res = await fetch(`${server.base}/api/v1/user/tokens`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${minted.json.data.token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'sneaky' }),
    });
    assert.equal(res.status, 403);
    assert.equal((await res.json()).code, 'session_required');
  });
});
