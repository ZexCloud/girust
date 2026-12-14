// The shipped binary carries the app inside it. These tests start the server *without* --web-dir,
// so everything is answered from the embedded copy. They need the binary to have been built after
// `npm run build` (CI does it in that order; locally, rebuild girust after rebuilding the app).

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { DIST, PASSWORD, createUser, launchBrowser, newPage, startServer } from './harness.mjs';

let server;
let browser;

before(async () => {
  server = await startServer([], { embedded: true });
  browser = await launchBrowser();
  await createUser(server, 'alice');
});

after(async () => {
  await browser?.close();
  await server?.stop();
});

describe('the app embedded in the binary', () => {
  it('serves exactly the files that were built, with the right caching', async () => {
    const index = await fetch(`${server.base}/`);
    assert.equal(index.status, 200, 'the binary was built before the app: rebuild girust');
    assert.equal(await index.text(), fs.readFileSync(path.join(DIST, 'index.html'), 'utf8'));
    assert.equal(index.headers.get('cache-control'), 'no-cache');
    for (const f of fs.readdirSync(path.join(DIST, 'assets'))) {
      const res = await fetch(`${server.base}/assets/${f}`);
      assert.equal(res.status, 200, f);
      assert.equal(res.headers.get('cache-control'), 'public, max-age=31536000, immutable', f);
      assert.deepEqual(Buffer.from(await res.arrayBuffer()), fs.readFileSync(path.join(DIST, 'assets', f)), `${f} is byte for byte what was built`);
    }
    assert.equal((await fetch(`${server.base}/assets/nope.js`)).status, 404);
  });

  it('works end to end: sign in and see the dashboard', async () => {
    const { context, page, problems } = await newPage(browser, server);
    await page.goto('/');
    await page.getByRole('heading', { name: 'Your code, on your own server.' }).waitFor();
    await page.getByRole('link', { name: 'Sign in' }).first().click();
    await page.waitForURL(/\/login$/);
    await page.getByLabel('Username or email').fill('alice');
    await page.getByLabel('Password').fill(PASSWORD);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByRole('heading', { name: /Welcome back/ }).waitFor();
    assert.deepEqual(await page.evaluate(() => window.__csp ?? []), []);
    assert.deepEqual(problems, []);
    await context.close();
  });
});
