// End-to-end harness: a real girust server serving the built app, and a real browser.
//
//   npm run build && cargo build --release && npm run e2e
//
// GIRUST_BIN overrides the server binary (default ../target/release/girust).

import { spawn, spawnSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium, firefox } from 'playwright-core';

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '..', '..');
export const BIN = process.env.GIRUST_BIN || path.join(ROOT, 'target/release/girust');
export const DIST = path.join(ROOT, 'web/dist');
export const PASSWORD = 'correct horse battery';

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
    s.on('error', reject);
  });
}

export async function startServer(extraArgs = [], { embedded = false, env = {}, tls = false } = {}) {
  if (!fs.existsSync(path.join(DIST, 'index.html'))) throw new Error('web/dist is not built: run `npm run build` first');
  if (!fs.existsSync(BIN)) throw new Error(`${BIN} not found: run \`cargo build --release\` first`);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'girust-e2e-'));
  const init = spawnSync(BIN, ['admin', 'init', '--data-dir', dir, '--non-interactive']);
  if (init.status !== 0) throw new Error(`admin init failed: ${init.stderr}`);
  const adminToken = fs.readFileSync(path.join(dir, '.admin_token'), 'utf8').trim();
  const port = await freePort();
  // `tls`: the server speaks HTTPS with a throwaway self-signed certificate (needs the openssl tool)
  const base = tls ? `https://localhost:${port}` : `http://127.0.0.1:${port}`;
  if (tls) {
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // this process's own requests trust the throwaway certificate
    const cert = path.join(dir, 'tls-cert.pem');
    const key = path.join(dir, 'tls-key.pem');
    const made = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-days', '2', '-keyout', key, '-out', cert]);
    if (made.status !== 0) throw new Error(`openssl failed: ${made.stderr}`);
    extraArgs = [...extraArgs, '--tls-cert', cert, '--tls-key', key, '--public-base-url', base];
  }
  // `embedded`: no --web-dir, so the server answers from the copy compiled into the binary
  const webArgs = embedded ? [] : ['--web-dir', DIST];
  const proc = spawn(BIN, ['serve', '--data-dir', dir, '--host', '127.0.0.1', '--port', String(port), ...webArgs, ...extraArgs.map((a) => a.replaceAll('{PORT}', String(port)))], {
    stdio: 'ignore',
    env: { ...process.env, ...env },
  });
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${base}/health`)).ok) break;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 100));
    if (i === 99) throw new Error('server did not start');
  }
  return {
    base,
    localBase: `http://localhost:${port}`,
    adminToken,
    async stop() {
      proc.kill();
      await new Promise((r) => proc.once('exit', r));
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

export async function adminApi(server, method, p, body) {
  const res = await fetch(`${server.base}/api/v1${p}`, {
    method,
    headers: { Authorization: `Bearer ${server.adminToken}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json = await res.json().catch(() => null);
  return { status: res.status, json };
}

export async function createUser(server, name) {
  const r = await adminApi(server, 'POST', '/admin/users', {
    username: name,
    email: `${name}@example.org`,
    password: PASSWORD,
  });
  if (r.status !== 201) throw new Error(`create user failed: ${r.status} ${JSON.stringify(r.json)}`);
  return r.json.data;
}

/** A bearer token for the user (a normal API login, not the browser's session). */
export async function apiLogin(server, name, otp) {
  const res = await fetch(`${server.base}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ login: name, password: PASSWORD, otp }),
  });
  const json = await res.json();
  return json.data?.token;
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Decode(s) {
  let bits = '';
  for (const c of s.replace(/=+$/, '')) bits += B32.indexOf(c).toString(2).padStart(5, '0');
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

/** RFC 6238 (SHA-1, 6 digits, 30 s) for the step `offset` steps from now. */
export function totp(secretB32, offset = 0) {
  const step = Math.floor(Date.now() / 1000 / 30) + offset;
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac('sha1', base32Decode(secretB32)).update(msg).digest();
  const o = h[h.length - 1] & 0xf;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, '0');
}

/** Turns two-factor on for a user; returns the secret. */
export async function enableTwoFactor(server, name) {
  return (await enableTwoFactorFull(server, name)).secret;
}

/** Same, but also returns the recovery codes. */
export async function enableTwoFactorFull(server, name) {
  const token = await apiLogin(server, name);
  const call = async (p, body) =>
    (await fetch(`${server.base}/api/v1${p}`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    })).json();
  const setup = await call('/user/2fa/setup', { password: PASSWORD });
  const secret = setup.data.secret;
  const done = await call('/user/2fa/enable', { code: totp(secret, -1), keep_existing_credentials: true });
  if (!done.data?.enabled) throw new Error(`2fa enable failed: ${JSON.stringify(done)}`);
  return { secret, codes: done.data.recovery_codes };
}

/** BROWSER=firefox runs the whole suite in Firefox (default: Chromium). */
export const ENGINE = process.env.BROWSER === 'firefox' ? 'firefox' : 'chromium';

export async function launchBrowser() {
  return ENGINE === 'firefox' ? firefox.launch() : chromium.launch();
}

/** A fresh browser context whose CSP violations and console errors are recorded. */
export async function newPage(browser, server, baseURL = server.base) {
  const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const problems = [];
  page.on('console', (m) => m.type() === 'error' && problems.push(`console: ${m.text()}`));
  page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      (window.__csp = window.__csp || []).push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  return { context, page, problems };
}

/** Mails the server wrote to its outbox directory (`--mail-outbox-dir`), oldest first. */
export function readMails(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith('.eml'))
    .sort()
    .map((f) => {
      const text = fs.readFileSync(path.join(dir, f), 'utf8');
      return { to: /^To: (.*)$/m.exec(text)?.[1] ?? '', subject: /^Subject: (.*)$/m.exec(text)?.[1] ?? '', text };
    });
}

/** Waits until at least `n` mails exist for `to`, returns them. */
export async function waitForMails(dir, to, n = 1) {
  for (let i = 0; i < 100; i++) {
    const m = readMails(dir).filter((x) => x.to === to);
    if (m.length >= n) return m;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`no mail #${n} for ${to}; got ${JSON.stringify(readMails(dir).map((m) => m.to))}`);
}

/** The first web address in a mail. */
export function linkIn(mail) {
  const m = /https?:\/\/\S+/.exec(mail.text);
  if (!m) throw new Error(`no link in: ${mail.text}`);
  return m[0];
}
