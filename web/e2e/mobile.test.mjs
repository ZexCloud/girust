// The app on a phone: every page at phone widths must fit the screen (no sideways scrolling of
// the page itself), have a viewport that scales, and give fingers targets they can hit.
//   SHOTS=/some/dir npm run e2e   also saves a screenshot of every page and size.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { devices } from 'playwright-core';
import { ENGINE, PASSWORD, adminApi, apiLogin, createUser, launchBrowser, startServer } from './harness.mjs';

let server;
let browser;
let token;
const SHOTS = process.env.SHOTS;

before(async () => {
  server = await startServer();
  browser = await launchBrowser();
  const boss = await createUser(server, 'mia');
  await adminApi(server, 'PATCH', `/admin/users/${boss.id}`, { is_admin: true });
  token = await apiLogin(server, 'mia');
  // a repository with the things that make a narrow screen hard: long names, wide code, a table
  const made = await fetch(`${server.base}/api/v1/repos`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'a-repository-with-quite-a-long-name-indeed', public: true, description: 'x'.repeat(200) }),
  });
  assert.equal(made.status, 201);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-mob-'));
  const git = (...a) => {
    const r = spawnSync('git', a, { cwd: dir, encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null', GIT_AUTHOR_NAME: 'Mia', GIT_AUTHOR_EMAIL: 'm@x.org', GIT_COMMITTER_NAME: 'Mia', GIT_COMMITTER_EMAIL: 'm@x.org' } });
    assert.equal(r.status, 0, r.stderr);
  };
  git('init', '-q', '-b', 'main');
  fs.writeFileSync(path.join(dir, 'README.md'), '# Title\n\n| one | two | three | four | five | six |\n|---|---|---|---|---|---|\n| aaaaaaaaaaaaaaa | bbbbbbbbbbbbbbbbbb | cccccccccccccccc | dddddddddddddddddd | eeeeeeeeeeeeeeeee | ffffffffffffffffff |\n\n```\n' + 'a_very_long_line_of_code_that_goes_on_'.repeat(8) + '\n```\n\nhttps://example.org/' + 'verylongpath/'.repeat(15) + '\n');
  fs.writeFileSync(path.join(dir, 'a-file-with-a-very-long-name-that-will-not-fit-on-a-small-screen-at-all.txt'), 'x'.repeat(300) + '\nshort\n');
  fs.writeFileSync(path.join(dir, 'wide.rs'), 'fn main() { ' + 'println!("wide");'.repeat(20) + ' }\n');
  git('add', '.');
  git('commit', '-q', '-m', 'A commit subject that is long enough to need wrapping on a narrow phone screen, really\n\nbody');
  git('push', '-q', `http://x-token:${token}@${server.base.replace('http://', '')}/git/mia/a-repository-with-quite-a-long-name-indeed`, 'main');
  fs.rmSync(dir, { recursive: true, force: true });
  const commits = await (await fetch(`${server.base}/api/v1/repos/${(await made.json()).data.id}/commits`, { headers: { Authorization: `Bearer ${token}` } })).json();
  PAGES.find(([n]) => n === 'commit')[1] = `${R}/commit/${commits.data[0].sha}`;
});
after(async () => {
  await browser?.close();
  await server?.stop();
});

const R = '/mia/a-repository-with-quite-a-long-name-indeed';
const PAGES = [
  ['home', '/'],
  ['explore', '/explore'],
  ['profile', '/mia'],
  ['new', '/new'],
  ['settings', '/settings'],
  ['security', '/settings/security'],
  ['tokens', '/settings/tokens'],
  ['repo', R],
  ['repo-settings', `${R}/settings`],
  ['branches', `${R}/branches`],
  ['file', `${R}?path=wide.rs`],
  ['long-file', `${R}?path=a-file-with-a-very-long-name-that-will-not-fit-on-a-small-screen-at-all.txt`],
  ['readme-file', `${R}?path=README.md`],
  ['commits', `${R}/commits`],
  ['admin', '/admin'],
  ['commit', null], // filled in once the repository has been pushed
];
// Firefox cannot emulate a mobile device (`isMobile`), so there the phone is its size, touch and
// a Firefox-for-Android user agent; Chromium also gets its real device descriptors.
const FF_ANDROID = 'Mozilla/5.0 (Android 14; Mobile; rv:157.0) Gecko/157.0 Firefox/157.0';
const phone = (width, height, scale, extra = {}) =>
  ENGINE === 'firefox'
    ? { viewport: { width, height }, deviceScaleFactor: scale, hasTouch: true, userAgent: FF_ANDROID }
    : { viewport: { width, height }, deviceScaleFactor: scale, isMobile: true, hasTouch: true, ...extra };
const PHONES =
  ENGINE === 'firefox'
    ? [
        ['pixel7-size', phone(412, 915, 2.6)],
        ['iphone-se-size', phone(375, 667, 2)],
        ['narrow-320', phone(320, 640, 2)],
      ]
    : [
        ['pixel7', devices['Pixel 7']],
        ['iphone-se', devices['iPhone SE']],
        ['narrow-320', phone(320, 640, 2, { userAgent: devices['Pixel 7'].userAgent })],
      ];

async function signedInPage(opts) {
  const context = await browser.newContext({ ...opts, baseURL: server.base });
  const page = await context.newPage();
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      (window.__csp = window.__csp || []).push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  await page.goto('/login');
  if (SHOTS) await page.screenshot({ path: path.join(SHOTS, `${opts.name}-login.png`) });
  await page.getByLabel('Username or email').fill('mia');
  await page.getByLabel('Password').fill(PASSWORD);
  await page.getByRole('button', { name: 'Sign in', exact: true }).tap();
  await page.getByTestId('user-menu').waitFor();
  return { context, page };
}

describe('on a phone', () => {
  for (const [label, device] of PHONES) {
    it(`${label}: every page fits the screen and has comfortable touch targets`, async () => {
      const { context, page } = await signedInPage({ ...device, name: label });
      const width = (await page.viewportSize()).width;
      const problems = [];
      for (const [name, url] of PAGES) {
        await page.goto(url);
        await page.waitForLoadState('networkidle');
        // let the page's own requests finish
        await page.waitForFunction(() => !document.querySelector('.loading'));
        const m = await page.evaluate(() => {
          const de = document.documentElement;
          const wide = [...document.querySelectorAll('body *')]
            .filter((el) => el.getBoundingClientRect().right > de.clientWidth + 1 && !el.closest('pre, table, .markdown pre, .markdown table'))
            .slice(0, 3)
            .map((el) => `${el.tagName.toLowerCase()}.${el.className}`);
          const small = [...document.querySelectorAll('a:not(.skip-link), button, select, label.check, summary')]
            .filter((el) => {
              const r = el.getBoundingClientRect();
              const inText = el.closest('p, li, .markdown, pre, .crumbs, .repo-desc, .hint, td') && el.tagName === 'A';
              return r.width > 0 && r.height > 0 && !inText && r.height < 40;
            })
            .map((el) => `${el.tagName.toLowerCase()} "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 20)}" ${Math.round(el.getBoundingClientRect().height)}px`);
          return { scroll: de.scrollWidth, client: de.clientWidth, wide, small };
        });
        const csp = await page.evaluate(() => window.__csp ?? []);
        if (csp.length) problems.push(`${name}: CSP violations: ${[...new Set(csp)].join(', ')}`);
        if (m.scroll > m.client) problems.push(`${name}: page scrolls sideways (${m.scroll} > ${m.client}); wide: ${m.wide.join(', ')}`);
        if (m.small.length) problems.push(`${name}: small touch targets: ${[...new Set(m.small)].join('; ')}`);
        if (SHOTS) await page.screenshot({ path: path.join(SHOTS, `${label}-${name}.png`), fullPage: true });
      }
      assert.deepEqual(problems, []);
      assert.ok(width <= 412);
      await context.close();
    });
  }

  it('has a scalable viewport and a theme colour for the browser bar', async () => {
    const context = await browser.newContext({ ...phone(412, 915, 2.6), baseURL: server.base });
    const page = await context.newPage();
    await page.goto('/login');
    const vp = await page.locator('meta[name=viewport]').getAttribute('content');
    assert.match(vp, /width=device-width/);
    assert.doesNotMatch(vp, /user-scalable=no|maximum-scale=1\b/, 'pinch zoom must stay possible');
    assert.ok((await page.locator('meta[name=theme-color]').count()) >= 1, 'theme colour for the browser bar');
    await context.close();
  });
});
