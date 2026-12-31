# girust

A self-hostable Git forge written in Rust, in the spirit of Gitea and Forgejo.

> **Status: usable, young.** girust is a working forge: git over HTTP and SSH, LFS, accounts with
> two-factor and passkeys, a web interface, collaborators, issues and pull requests with labels,
> forks, reviews, notifications and webhooks, a first-run setup page, moderation tools, backups, and
> HTTPS. It has had no independent security review, and it has **no watching
> or muting of threads and no automatic certificates (ACME) yet**. See
> [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the plan and its progress log, and
> [docs/DEPLOY.md](docs/DEPLOY.md) before putting it on the internet.

## Where it comes from

girust started as a fork of [bantamhq/cutman](https://github.com/bantamhq/cutman) (MIT), a lightweight
git server. Cutman's original README is kept in [docs/cutman-README.md](docs/cutman-README.md).
Third-party code and ideas used in the project are listed in [NOTICE](NOTICE).

## What works now

- Git over HTTP: clone, fetch, push (streamed, with a configurable size limit), protocol v2, push-to-create
- Namespace limits (repository count, storage), graceful shutdown, hourly cleanup of expired tokens
- Git over SSH (opt-in with `--ssh-port`): public-key auth against keys registered through the API, same permissions as HTTP
- Git LFS
- Namespaces (personal and shared), nestable folders, repo tags
- Issues and pull requests in one numbered sequence per repository: Markdown, comments, close and reopen, merge commits and squash merges, conflict detection, commit and diff views; a language breakdown bar on each repository
- User accounts with password login (argon2id), sessions, lockout, email verification and password reset (mail through SMTP with enforced TLS, or an outbox directory), TOTP two-factor login with recovery codes (optionally also for API tokens over HTTP), passkeys (WebAuthn) for passwordless sign-in; API tokens (SHA-256 stored, optionally scoped to one repository) and allow/deny permission bits
  at namespace and repository level
- Branch protection: rules per branch pattern (pull requests only, no force push or deletion, required approvals, stale approvals dropped), enforced for HTTP and SSH pushes, web edits and merges; administrators exempt unless the rule says otherwise
- Moderation: report buttons for repositories, issues and people; an administrators' queue; repository takedowns (nobody can read or push, the owner is told why, restorable); account suspension with a reason
- REST API with an [OpenAPI spec](openapi.yaml): repos, content (commits, trees, blobs, blame, diff,
  compare, archive, README, search, uploads)
- Command line tool and an admin CLI (including `girust admin user` for promoting users, unlocking and resetting two-factor, and `rotate-secret-key`)
- SQLite storage with a versioned migration system

## Build and run

```bash
cargo build --release
./target/release/girust serve --data-dir ./data
```

girust listens on every address, port 3000, by default, so a headless machine can be reached from a browser
on another device at `http://<machine's IP>:3000`. To listen on this machine only, pass `--host 127.0.0.1` (do that
behind a reverse proxy); `--port` changes the port.

The first start creates the database and prints an admin token (also kept in `./data/.admin_token`). Open
`http://localhost:3000` in a browser: a server with no accounts shows a short **setup**. Paste the token, make your
administrator account and choose who may sign up. (`girust admin init` does the first part by hand if you prefer.)

SSH is off unless you pass `--ssh-port` (and optionally `--ssh-host`); clone with
`git clone ssh://git@<host>:<port>/<namespace>/<repo>.git`. The login name is always `git`; add your public key via
`POST /api/v1/user/keys`. The host key is generated on first start in `<data-dir>/ssh/`.

**Deploy keys** (for CI jobs and servers): `POST /api/v1/repos/{id}/keys` with `{"key": "...", "read_only": true}` registers an SSH key
that can reach only that one repository, read-only by default, and never more than the user who created it may do.

Requires a recent stable Rust toolchain and the `git` binary on `PATH` (girust runs `git upload-pack` /
`git receive-pack` for the wire protocol).

Behind a reverse proxy, tell girust which proxies to believe with `--trusted-proxy <ip-or-cidr>` (repeatable, or
`trusted_proxies` in server.toml); otherwise login rate limits use the connecting address and ignore `X-Forwarded-For`.

Limits (push size, LFS object size, session lifetime, login rate limits, account lockout, database pool) are set in the
`[limits]` table of `server.toml` and can be overridden with `GIRUST_*` environment variables; see
[server.toml.example](server.toml.example) for every setting and its default. Invalid values stop the server at start-up
with a message naming the setting. Docker: see the [Dockerfile](Dockerfile).

## Web interface

The web app is a Svelte single-page app in `web/`, built to static files that the server embeds in
its binary (Node is needed to *build* it, never to run girust). It signs in with an HttpOnly cookie
session and talks to the same JSON API as everything else.

```
cd web && npm ci && npm run build    # produces web/dist
cd .. && cargo build --release       # embeds it (rebuild after changing the app)
./target/release/girust serve        # the app is at /, the API at /api/v1
```

- A binary built without `web/dist` still works and says so at `/`; `--web-dir DIR` serves a built copy from a directory instead.
- Development: `cd web && npm run dev` serves the app on :5173 and proxies `/api` to a girust on :3000.
- **Trying it from a phone** (same Wi-Fi): `./target/release/girust serve`, then open
  `http://<this machine's LAN IP>:3000` in the phone's browser (`hostname -I` shows the address). Signing in, repositories,
  files, commits and settings work over plain http. **Passkeys do not**: browsers only allow them on https or
  `localhost`, so use a password there (or put girust behind an https reverse proxy and set `--public-base-url`).
  Nothing is encrypted on plain http, so use a throwaway password on an untrusted network. Every page is tested at
  320 px, iPhone SE and Pixel 7 sizes (`e2e/mobile.test.mjs`; `SHOTS=dir npm run e2e` saves screenshots).
- Checks: `npm run check` (no static inline styles, which the CSP would drop, plus types), `npm test` (unit), `npm run e2e` (a real Chromium against a real server;
  needs `npx playwright-core install chromium` once). `BROWSER=firefox npm run e2e` runs the same suite in Firefox
  (`npx playwright-core install firefox` once); the passkey test is Chromium-only (Playwright has no virtual authenticator for Firefox).

## Who can create an account

The first-run setup asks this question, and the Admin page changes the answer later; what is saved there wins over
`server.toml`. In the file, `signup = "closed"` (the default, in `server.toml`; or `GIRUST_SIGNUP`, or `girust serve --signup closed`): only an
administrator creates accounts (the Admin page, `girust admin`, or the API). `signup = "open"`: anyone can register at
`/signup` with a username, an email and a password, and sign in with either the username or the email, like on a public
forge. The email is not verified yet. Per-address and daily limits apply (`[limits]`, see `server.toml.example`).

## Hosting it on the internet

See [`docs/DEPLOY.md`](docs/DEPLOY.md): HTTPS either from girust itself (`[tls]` with certificate files that are
reloaded when they change, optional port-80 redirect) or behind Caddy/nginx; the systemd unit, the mail and sign-up
settings, connection limits, and a checklist before going public.

## Backups and checks

`girust admin backup --out FILE.tar.gz` (safe while the server runs), `girust admin restore --in FILE --data-dir DIR`
(into a new directory; never overwrites) and `girust admin check [--git]`. See [`docs/DEPLOY.md`](docs/DEPLOY.md) for
a daily timer, what a backup contains, and the limits that keep a public server up (request limits, caps on heavy
work, a disk-space guard).

## Email

Set `[smtp]` in `server.toml` (host, port, `tls = "starttls"`, username, `from`, and the password in
`GIRUST_SMTP_PASSWORD`) and check it with `girust admin test-mail you@example.org`. With mail working:
password resets by email (`/forgot-password`) and `email_verification = "optional"` (a confirmation link is mailed at
sign-up) or `"required"` (new accounts cannot sign in until their address is confirmed; administrators are exempt).
Set `public_base_url` so the mails contain links to the web app. Delivery has been tested against a fake SMTP server
only, not yet a real provider.

## Cargo features

`sqlite` (default) enables the SQLite storage backend; `cli` (default) builds the command-line tool and implies `sqlite`. The library
compiles without any backend (`cargo check --lib --no-default-features`), which is how a different backend would be added.

## Tests

```bash
cargo test --release
```

The REST API tests drive [hurl](https://hurl.dev) and are **skipped silently** if `hurl` is not installed;
install it to run them.

## Licence

MIT for now, and it may change to a more copyleft licence later; read [LICENSE](LICENSE) for the details.
