# girust architecture

A self-hosted Git forge in Rust, Gitea/Forgejo style. Licence: MIT today, possibly more copyleft later (see LICENSE). Base: fork of `bantamhq/cutman` (MIT).
Date of audit: 2026-11-28. Cutman commit audited: `--depth 1` clone of default branch (v0.0.2).

Legend used throughout: **[ran]** = I executed it and saw the result. **[read]** = I read the code only.
**[inferred]** = conclusion from reading, not verified by running.

---

## 0. Audit of cutman (task 1)

### What I ran
- `cargo build --release` with `CARGO_BUILD_JOBS=2`: succeeded, 5 min on this 6-core / 7 GB machine. **[ran]**
- `cargo test --release`: **74 passed, 0 failed** (27 lib unit tests, 1 in `tests/api.rs`, 38 in `tests/cli.rs`, 8 in `tests/cli_user.rs`; the last binary takes ~80 s). **[ran]**
- Manual end-to-end against a live server (script: `scripts/e2e-permissions.sh`, plus ad-hoc curl): init, two principals
  with tokens, repo create, `git push`/`git clone` over HTTP, anonymous / read-only / write / deny / scoped-token
  cases, big pushes, push-to-create. **[ran]**

### Correction (added after the first report) and later runs
The first `cargo test` run **silently skipped** the REST suite: `tests/api.rs::api_hurl_tests` returns early when
`hurl` is not on PATH, so the "74 passed" did not include it. With permission, I installed hurl 8.1.0 (official release
tarball, sha256 verified; it needed a private `libxml2.so.2 -> libxml2.so.16` symlink shim via `LD_LIBRARY_PATH`, test-only)
and re-ran: **24 hurl files / 251 requests, all pass** on unmodified cutman **[ran]** (covers git protocol, LFS,
content mutations, archive, blame, compare, tags, folders, grants, scoped tokens).

### Not run
- The `run_tests.sh` wrapper itself (the cargo test drives the same hurl files), the CLI `new/repo/folder/tag`
  commands against a live server beyond what `tests/cli*.rs` cover, the Docker image, token expiry in a live server,
  concurrent load, Windows/macOS builds.

### What works **[ran]**
| Check | Result |
|---|---|
| Anonymous clone of public repo | works |
| Anonymous clone / push of private repo | refused, git asks for credentials (401) |
| Anonymous push to public repo | refused (401) |
| Read-only repo grant → clone ok, push refused (403 "Permission denied") | correct |
| Upgrade grant to `repo:write` → push ok | correct |
| `allow:[write] deny:[write]` → push refused | deny wins, correct |
| Scoped (single-repo, read-only) token → clone that repo ok, push refused | correct |
| Admin token used on `/git/*` → 403, on `/api/v1/repos` → 403 | admin token is API-admin only (by design) |
| Push-to-create (`git push` to a repo that does not exist) | works, repo is created |
| Bad token header → 401; wrong role on admin route → 403 | correct |
| Granting a permission on another principal's *personal* namespace | 400, by design (see below) |

### What breaks or is questionable **[ran]** unless marked
1. **Pushes larger than 2 MB fail.** A 3 MB POST to `git-receive-pack` returns **413**; a 6 MB-pack `git push` dies
   with "unexpected disconnect". Cause **[inferred]**: axum's default 2 MB `Bytes` body limit; I grepped and found no
   `DefaultBodyLimit` anywhere in `src/`. This alone makes the server unusable for real repos. Fix in M0.
2. **Whole packs are buffered in RAM** in both directions (`run_git_command` takes `&[u8]`, uses
   `wait_with_output`). Even with the limit raised, big pushes/clones cost memory = pack size. **[read]**
3. **`allow write` + `deny read` still permits push.** Bob with `allow:[repo:write] deny:[repo:read]` was refused on
   clone but his push succeeded (and the `info/refs` advertisement leaks refs). `allow` expands write→read, `deny` does not
   expand, so the subtraction leaves write without read. Fix: deny expansion must be downward-closed
   (deny read ⇒ deny write ⇒ deny admin), or require read for any write.
4. **`deny` has no effect on public repos.** `deny:[repo:read]` on a public repo did not stop bob cloning it, because
   `check_read_access` returns early on `repo.public`. **Re-assessed: not a bug to fix.** Anyone can read a public repo
   anonymously (git only sends credentials after a 401, so a denied user can simply drop them), so a deny cannot
   revoke what is public to everyone. Document it: "deny restricts private repos; make a repo private to exclude people."
5. **Existence leak.** For an authenticated user, an existing-but-forbidden repo gives **403** and a missing repo gives
   **404**; anonymous gets 401 for both existing-private and missing repo, but 404 for a missing *namespace*. Gitea
   returns 404 for both to hide private repos; use that.
6. **1 MB of junk to `git-receive-pack` → 500** rather than 400. Minor.
7. **Git protocol v2 is not served.** A request with `Git-Protocol: version=2` got a v0 advertisement
   (`multi_ack thin-pack ...`). Clone still works; it is just slower. Cause **[inferred]**: `GIT_PROTOCOL` env is never
   passed to the child. Easy fix.
8. **Argon2 on every request, on the async runtime.** Token verify uses argon2id on each git/API request and is
   called from `async fn` with no `spawn_blocking` (0 uses in `src/`). Memory parameter is `64 * 1024`
   with a comment saying "64KB"; argon2's `m_cost` is KiB, so it is 64 MiB **[inferred from the crate's API, not measured]**.
   Tokens have 96 bits of randomness, so a fast hash (SHA-256 of the secret, GitHub-style) is sufficient and
   removes a cheap DoS (many unauthenticated requests × 64 MiB). Keep argon2id for human passwords only.
9. **Child process hygiene** **[read]**: no `kill_on_drop` (on the 300 s timeout the future is dropped but the git
   child is not killed), no `env_clear`, so the child inherits the server's environment; repo path is built from DB
   values (good) but there is no explicit `--strict`/`safe.directory` consideration. See risks §9.
10. **Timestamps are mixed formats** (`datetime('now')` defaults vs RFC3339 written by Rust). `parse_datetime`
    tolerates both and no SQL compares them, so it works today, but never `ORDER BY` a mixed column. **[read]**
11. **Personal namespaces cannot be shared** (grant to another principal's primary namespace → 400, enforced in
    `upsert_namespace_grant`). Collaboration on personal repos must use *repo-level* grants; org namespaces use
    namespace grants. That is a coherent model but the UI must explain it. **[ran + read]**
12. Principals have **no name column**; the username *is* the primary namespace name. The admin principals list API
    returns ids only. Good for us (one source of truth) but the data-model gap for users is real (§7).

### Quality of the permission model
Good bones, small bugs. Bitmask with six bits (repo/namespace × read/write/admin), allow/deny per grant, grants at
namespace and repo level, `expand_implied()` for allow, owner of the primary namespace bypasses grants, scoped tokens
can only narrow. It is pure functions over the store, so it is easy to unit-test and to reuse for web sessions and SSH.
Issues are items 3–5 above plus: owner bypass ignores deny (fine), deny is a union across grant levels so a repo-level
allow can never override a namespace-level deny (fine, but document it). Error handling: a typed `Error` with
`thiserror`, mapped to an `ApiError` JSON envelope `{data, error}`; consistent. Git endpoints use a separate
`GitAuthError` with proper `WWW-Authenticate` on 401. **[read + ran]**

### Store boundary (task 1, last part) **[read, counted with grep]**
- `store/mod.rs`: `pub trait Store: Send + Sync` with **69 methods**, one implementation `SqliteStore` in
  `store/sqlite.rs` (1,494 lines). The server holds `Arc<dyn Store>`.
- `rusqlite` appears in **3 places only**: `store/sqlite.rs` (145 matching lines: `params!`, `prepare`, `query_row`,
  `execute`, `Connection`, 76 SQL statements, 4 transactions), **`src/error.rs:6`** (`Database(#[from] rusqlite::Error)`),
  and `Cargo.toml`. Plus one leak at `sqlite.rs:327` matching on `rusqlite::ErrorCode::ConstraintViolation` (inside
  the store, fine).
- **Outside `store/` there are zero rusqlite call sites.** `SqliteStore::connection()` is a public escape hatch
  that returns the raw `MutexGuard<Connection>`; nothing in `src/` calls it (grep), so it can simply be deleted.
- Callers: 99 `.store` uses and 8 `dyn Store` mentions outside `store/`.
- So: **the trait boundary is already clean.** To add a second backend you change: `error.rs` (1 line, make it a
  backend-neutral error), the `Store` impl (a new file), the constructor in `main.rs`/`cli`. If the trait goes async,
  add `.await` at ~99 call sites (mechanical).
- Weaknesses: the SQLite impl holds a single `Mutex<Connection>`, so *every* DB call serializes, and it runs inside
  `async fn` handlers without `spawn_blocking`, blocking tokio workers during queries. Migrations are one
  `pragma_table_info` check in `migrate()`.

---

## 1. Decisions carried over (not re-litigated)
Fork cutman; shell out to `git` for wire protocol and rebase; `git2` (already used) for reads; SQL only behind a
trait, SQLite only for now (no Turso work); server-rendered UI (axum + askama + light JS/htmx); licence MIT today and probably AGPL-3.0 later (undecided; see LICENSE) with
the licence rules in `NOTICE`.

## 2. Name and workspace layout

**Name:** `girust` (chosen by the maintainer; checked: not on crates.io, no GitHub repo with that exact name at the time).
Layout below uses it.

```
girust/                        (workspace; licence per LICENSE, + NOTICE)
├─ crates/
│  ├─ girust-core/     types, Permission bitmask, ids, name validation, Error kinds. No I/O. (cutman: types/*, error.rs)
│  ├─ girust-store/    `Store` traits + StoreError, migration runner, MemoryStore for tests
│  │   └─ girust-store-sqlite/   rusqlite impl + SQL migrations (embedded with include_str!)
│  ├─ girust-git/      subprocess runner (upload/receive-pack, merge-tree, rebase), git2 read API, merge logic
│  ├─ girust-auth/     AuthContext, token hashing, password hashing, sessions, CSRF, ssh-key parsing, access checks
│  ├─ girust-web/      axum router for HTML: askama templates, static assets, htmx glue
│  ├─ girust-api/      REST + OpenAPI (cutman: server/*, openapi.yaml)
│  ├─ girust-ssh/      russh server (M4)
│  └─ girust-server/   binary: config, wiring, `serve`, `admin` CLI (cutman: main.rs, cli/*)
└─ docs/
```
Start with fewer crates (core, store(+sqlite as a module), git, server) and split when a boundary hurts; premature
crate-splitting costs compile time on this machine (a release build is ~5 min at 2 jobs). `girust-store-sqlite` stays a
separate crate only if a second backend is real.

## 3. Request flow

```
browser ──HTTP──▶ axum Router
                    ├─ /            (HTML)   ─▶ SessionLayer ─▶ AuthContext{principal, via=Session}
                    ├─ /api/v1/*   (JSON)    ─▶ BearerLayer  ─▶ AuthContext{principal, via=Token, scope}
                    ├─ /git/*.git  (smart HTTP) ─▶ BasicLayer ─▶ AuthContext (token as password) or anonymous
                    └─ ssh (russh) ──────────────────────────▶ AuthContext{principal, via=SshKey, scope}
                                     │
                           authorize(ctx, resource, Permission)   ← ONE function (girust-auth), unchanged from cutman
                                     │
          ┌──────────────────────────┴───────────────────────────┐
     reads (log/tree/blob/diff/refs)                      wire protocol / writes
     git2 in spawn_blocking (bounded pool)                `git upload-pack|receive-pack --stateless-rpc` child,
     → askama templates / JSON                            streamed stdin/stdout, timeout + kill_on_drop,
                                                          env_clear + allowlist, GIT_PROTOCOL passthrough
          └──────────────▶ Store (async trait) ◀──────────────┘
```
Rules: HTML routes accept cookies only; `/api` and `/git` never accept cookies (so the API needs no CSRF defence and
a stolen page cannot push). Every handler gets an `AuthContext`, never raw tokens. 404 for both "missing" and
"forbidden" on repos the caller cannot read.

## 4. One auth model for sessions, tokens and SSH keys

Everything resolves to a **principal** (cutman's permission holder). A human account is a `users` row 1:1 with a
principal; the username is the principal's primary namespace name.

```rust
pub struct AuthContext { principal: Principal, via: Credential, scope: Option<Scope> }
pub enum Credential { Session(SessionId), Token(TokenId), SshKey(KeyId), Anonymous }
pub struct Scope { repo_id: RepoId, bits: Permission }   // tokens and deploy keys: can only narrow
```
- Web session → `sessions.user_id` → `users.principal_id` → principal. Full principal rights.
- API token / git-over-HTTP password → `tokens` (existing) → principal; optional repo scope.
- SSH key → `ssh_keys.fingerprint_sha256` → user → principal; `scope_repo_id` set means deploy key (narrowed).
- `authorize()` = cutman's `check_repo_permission` / `check_namespace_permission` with the fixes from §0 items 3–5;
  `Scope` is applied after, exactly like cutman's scoped-token check. Admin = `users.is_admin` for web;
  cutman's separate admin *token* stays for bootstrap/CLI only.

## 5. Storage trait

**Recommendation: make it async now, split by domain, keep SQL out of everything else.**
- Why async now: a native-async backend (Turso) would force it later, and the retrofit is ~99 `.await`s today but
  grows with every new feature. Also `Mutex<Connection>` inside `async fn` is a latent stall.
- How: `#[async_trait] pub trait Store: NamespaceStore + PrincipalStore + TokenStore + RepoStore + FolderStore
  + TagStore + UserStore + SessionStore + SshKeyStore + Send + Sync`. Handlers take small bounds
  (`impl UserStore`) in tests, `Arc<dyn Store>` in the server. The SQLite impl uses a small pool of rusqlite
  connections (WAL: many readers, one writer) behind `spawn_blocking`.
- Transactions: don't leak a `Tx` through an async dyn trait. Keep multi-statement operations as single trait methods
  (cutman already does this: `set_repo_tags`, `ensure_folder_path`) and add them for new flows
  (`merge_pull_request`, `next_issue_number`).
- Errors: realised in section 19 (neutral variants on the existing `Error`, not a separate `StoreError` type).
- Migrations: forward-only, numbered `NNNN_name.sql` embedded in the backend; runner table
  `schema_migrations(version, name, checksum, applied_at)`; each migration in one transaction; checksum mismatch
  aborts startup; `VACUUM INTO backup-<version>.db` before applying. **Existing cutman databases** (have `tokens`,
  no `schema_migrations`): ensure `tokens.scope_repo_id` exists (cutman's lazy ALTER), then stamp `0001`
  without running it. Validated by hand in Python's sqlite3 against a copy of the DB from my e2e run (§7). **[ran]**
- Alternative if you want less churn: keep the trait **sync** and wrap calls in one `spawn_blocking` helper in the
  server. Cheaper now (zero handler changes beyond the wrapper) but blocks native-async backends. Not recommended
  unless Turso is dropped.
- Portability discipline: dates as RFC3339 text written by the app; no `datetime('now')` in app queries;
  `pragma_table_info` only inside the migration runner; avoid triggers.

## 6. Error handling and config
- `girust-core::Error` (kinds: BadRequest, Unauthorized, Forbidden, NotFound, Conflict, Internal) with a single
  `IntoResponse` per surface: JSON for `/api`, HTML error page for web (askama), `WWW-Authenticate` for git.
- Never put internal error text in responses; log with a request id (`tower-http` trace layer). Cutman's
  `ApiError` envelope is kept for the API.
- Config: one TOML (`girust.toml`) via serde + env overrides (`GIRUST_*`); cutman's `server.toml` fields carry over.
  Settings needed early: `public_base_url`, `data_dir`, `cookie_secure`, `session_ttl`, `max_push_bytes`,
  `git_binary`, `registration = disabled|open|admin-only` (default **disabled**: first user becomes admin via CLI).

## 7. Phase 1 data model, migrations, login flow

Files: `docs/phase1-migrations/0001_cutman_baseline.sql` (cutman's SCHEMA, extracted verbatim) and
`0002_users_sessions_ssh_keys.sql`. **Validated [ran]** with Python 3 stdlib `sqlite3` (SQLite 3.53.4): applied cleanly
on an empty DB and on an online-backup copy of the real DB from my e2e run (2 principals); `PRAGMA foreign_key_check`
empty; FK cascade principal→users→sessions/ssh_keys verified; rejected: second user per principal, bad FK,
case-insensitive duplicate email, duplicate fingerprint. Not tested: rusqlite itself (same engine), Turso.

Design choices worth reviewing:
- **No `username` column.** `users.principal_id` → principal → primary namespace → `name`. The view `user_accounts`
  exposes `username`. One source of truth, rename-safe, and uniqueness comes from `namespaces.name UNIQUE`. If you
  prefer the plain column you asked for, add `username TEXT UNIQUE` plus an application invariant; I advise against it.
- `users.email COLLATE NOCASE` unique; `password_hash` nullable (future SSO / disabled-password accounts).
- Lockout fields (`failed_login_count`, `locked_until`), `must_change_password`, `is_active` for admin disable.
- `sessions.token_hash` = hex SHA-256 of the cookie value; the cookie value itself is never stored.
- `ssh_keys.fingerprint_sha256` is **globally unique** (a key maps to exactly one account, as in Gitea);
  `scope_repo_id`/`scope_bits` mirror `tokens` so deploy keys reuse the same narrowing code.

### Login flow
1. **Register/bootstrap**: CLI `girust admin user add` (creates namespace + principal + user in one transaction).
   Open registration is a later, off-by-default setting.
2. **Password hashing**: argon2id, reuse cutman's `argon2` crate and PHC-string handling, but **separate parameters**:
   start at m=19 MiB, t=2, p=1 (OWASP minimum) or m=46 MiB, t=1; calibrate to ~100 ms on target hardware. Run in
   `spawn_blocking` behind a `Semaphore` (e.g. 2 permits) so logins cannot exhaust RAM/CPU. Store as PHC string
   (params embedded), rehash on login if params are outdated.
3. **GET /login**: set a short-lived pre-auth CSRF cookie (random, `HttpOnly`, `SameSite=Lax`) and render the form
   with a matching hidden token (login CSRF defence).
4. **POST /login**: verify CSRF + `Origin`/`Referer` host; look up by username or email; if no such user, verify
   against a dummy hash anyway (constant-ish time, no user enumeration); check `is_active`, `locked_until`; verify
   password; on failure increment counter, lock after N (e.g. 10) for an increasing time, and apply a per-IP limiter;
   on success reset counter, set `last_login_at`.
5. **Session**: generate 256 random bits (`OsRng`), base64url → cookie value; store SHA-256 in `sessions`; generate
   a fresh `csrf_token`; **always create a new session at login** (no fixation). Cookie: `__Host-session` when
   `cookie_secure` (Secure, Path=/, no Domain), `HttpOnly`, `SameSite=Lax`. Idle timeout 14 d sliding (update
   `last_seen_at` at most once a minute), absolute 30 d (`expires_at`). Purge expired rows hourly.
6. **CSRF for state changes**: synchronizer token from the session in a hidden field / `hx-headers`, checked on every
   non-GET HTML route; plus `Origin` check; GET never changes state. API/git ignore cookies entirely.
7. **Logout**: POST with CSRF, delete the session row, expire the cookie. "Log out everywhere" deletes all rows for the
   user. Changing the password or email deletes all *other* sessions.
8. **Settings pages**: profile, password change (re-enter current), SSH keys (add/remove, fingerprint shown),
   sessions list, API tokens (reuse cutman's token create/revoke; shown once).
9. Response headers: `Content-Security-Policy` without inline script, `X-Content-Type-Options`, `Referrer-Policy`,
   `Cache-Control: no-store` on authenticated pages.

## 8. Where each borrowed piece lands (details and statuses in `NOTICE`)

| Piece | Licence | Lands in | Notes |
|---|---|---|---|
| cutman base | MIT | everything | keep `LICENSE-cutman-MIT` and copyright header |
| rgit `unified_diff_builder.rs` | WTFPL | `girust-git` / web diff view | depends on `gix::diff::blob`; with git2 we can use `Diff::print` instead — decide in M3 |
| rgit syntax highlighting | WTFPL | `girust-web` | rgit uses `tree-sitter-highlight` + a local grammar crate (heavy build); bile uses `syntect` (onig). Pick one in M3 by build-time and binary size |
| bile git views, feeds, markdown | AGPL-3.0-or-later | `girust-git` reads, `girust-web` handlers/templates | same engine as cutman (git2) and same AGPL, so closest port. comrak with default options (raw HTML escaped) — still add ammonia-style sanitising for issue/PR markdown |
| gitenator SSH exec handling | MIT | `girust-ssh` | **idea only**: it splits the command with `shell_words` and maps the path by string cleaning; we must instead parse `git-upload-pack '<ns>/<repo>'`, then resolve namespace+repo **through the DB** and never build paths from user input |
| furrow `Base` name validation, keychain | GPL-3.0 | `girust-core`, `girust-auth` | reimplement; trivial. Names `[a-z0-9-_.]`, no leading/trailing dot, no `.git` suffix, ≤255 |
| josh `josh-gix-ext/src/merge.rs` | MIT | `girust-git::merge` (optional) | 284 lines wrapping `gix_merge::{tree, commit}`; josh pins `gix 0.86`. See risk R4: I recommend starting with `git merge-tree --write-tree` and keeping this as an alternative |
| rivetr | MIT | CI phase | read-only reference until M7 |

## 9. Milestones (sizes = focused engineering days, rough)

| # | Milestone | Size |
|---|---|---|
| M0 | Fork hygiene: rename, licence files + NOTICE, `cargo deny` (licences + advisories), CI; **fix 2 MB push limit**, stream git stdin/stdout, `kill_on_drop`, `env_clear`, `GIT_PROTOCOL`, `spawn_blocking` for argon2; fix permission bugs §0.3–5 with tests | 3–5 |
| M1 | Migration runner + baseline stamping; async `Store` split by domain; pooled SQLite; backend-neutral errors | 4–6 |
| M2 | users/sessions/ssh_keys tables, login/logout/CSRF/settings pages, `admin user add` | 5–7 |
| M3 | Browsing UI: repo list/folders, tree, blob + highlight, log, commit diff, refs, README | 10–15 |
| M4 | SSH server on russh, key auth from `ssh_keys`, push-to-create, deploy keys | 5–8 |
| M5 | Issues, comments, labels, PRs (merge/squash/rebase), reviews, notifications; shared number sequence | 25–40 |
| M6 | Webhooks (HMAC), delivery log + redelivery, protected branches (enforced in a `pre-receive` path) | 8–12 |
| M7 | CI: runners, jobs, logs, secrets | 30+ |

M0–M2 is "a working foundation" (~2–3 weeks). M5 is by far the largest and should itself be split.

## 10. Biggest risks

- **R1. Data-model gaps in cutman.** No human users, usernames only via namespaces, no email, no sessions, no repo
  numbering sequence for issues/PRs, no audit log, no soft delete, flat permission bits with no teams/org membership
  model (orgs are namespaces + individual grants; there is no "team"). Phases 4–6 need teams or role bundles sooner than planned. Mitigation: design
  `repo_counters(repo_id, next_number)` and a `teams` table before M5.
- **R2. Git subprocess security.** Untrusted refs/paths/args reach `git`. Rules: argv only (never a shell), repo path
  from DB id, never from request text; reject names starting with `-`; `env_clear` + explicit `PATH/HOME/GIT_PROTOCOL`;
  set `GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL=/dev/null`; per-repo `core.hooksPath` pointing at our hooks only;
  timeouts + `kill_on_drop` + memory/CPU limits (cgroup or `prlimit`); cap concurrent children; cap request sizes;
  never run `git` with a worktree of untrusted content for server-side rebase without a disposable clone (rebase
  can run hooks/filters/attributes — disable with `-c core.hooksPath=/dev/null -c core.fsmonitor=false` and
  `--no-verify`, and check `.gitattributes` filter drivers are not honoured). Git itself has a CVE history here.
- **R3. Auth surface grows from 1 to 3 credential types**; session fixation, CSRF, login rate limit, SSH key mapping to the
  wrong user, and the `403`/`404` existence leak are the likely bugs. Keep the single `authorize()` and test it
  with a table-driven matrix (credential × repo visibility × grants × deny).
- **R4. PR merge correctness.** Three strategies × conflict detection × atomic ref update. `gix-merge` is young and
  its blob-merge options (which josh sets explicitly) are easy to get subtly different from `git`. `git merge-tree
  --write-tree` (git ≥ 2.38) is the reference implementation, gives conflict info, and needs no worktree.
  Rebase/squash must run in a throwaway worktree/clone with hooks disabled; the final `update-ref` must be a
  compare-and-swap on the old target SHA so concurrent pushes cannot be lost. Build a differential test comparing
  our merge results with plain `git` on generated histories before shipping M5.
- **R5. Single-writer SQLite under load.** WAL + a writer queue is fine for a small forge; CI logs and webhook
  deliveries are write-heavy and should be split into a separate table/file or batched.
- **R6. Large pushes/LFS and repo size.** Streaming and disk quotas (`repo_limit`, `storage_limit_bytes` columns
  exist but are only ever set to `None` in `src/`; grep found no enforcement **[read]**).
- **R7. Licence hygiene.** Mixed MIT/WTFPL/GPL/AGPL inputs; keep NOTICE current and run `cargo deny`. rgit and bile pull heavy
  optional deps (tree-sitter grammar bundle, onig); check their licences before adopting.
- **R8. Scope.** A Gitea-class forge is years of work; M5–M7 should be gated on M0–M4 being used daily.

## 11. Progress log

| Commit | What | Verified [ran] |
|---|---|---|
| `ed4abd0` | M0: stream push/fetch bodies (no more 2 MB limit or full-pack buffering), `GIRUST_MAX_PUSH_BYTES` (default 1 GiB, 0 = off, applied after gzip decode) and `GIRUST_GIT_TIMEOUT_SECS`, `kill_on_drop`, `env_clear` + allowlist, `GIT_CONFIG_NOSYSTEM`/`GLOBAL=/dev/null`, `GIT_PROTOCOL` passthrough, v2 advertisement without service preamble | new `tests/git_http.rs`: 12 MB push+clone byte-identical, limit rejection, v2 clone negotiates v2 |
| `ad39098` | Permissions: deny is downward-closed (`Permission::expand_denied`), private repos the caller cannot read return 404 on git routes | 6 new unit tests (permission matrix on a real SQLite store), 2 new HTTP tests; hurl expectations updated in 3 places (403 -> 404 on the unreadable-private-repo cases) |

| `0a2e9ba` | Tokens hashed with SHA-256 (`sha256$<hex>`, constant-time compare); legacy argon2id rows still verify. Removes the per-request 64 MiB argon2 | 5 new token unit tests incl. legacy verify. **Measured:** the hurl suite (251 requests, mostly token-authenticated) went from ~8.5 req/s to ~820-850 req/s on this machine (about 100x) |
| `b5fd7b5` | Names: lowercase-only; reserved account names (admin, api, login, settings, git, ...); repo names reject `.`, `..`, trailing `.`, `.git` suffix; git/LFS namespace URL segment case-insensitive. Fixes API-created upper-case repos being unreachable over git (they were stored as typed but git lowercases the URL) | 4 validation unit tests + 1 HTTP test (mixed-case URL clone, uppercase/reserved names rejected) |
| (this) | Migration runner (`store/migrations.rs`): `schema_migrations` with checksums, transactional, FK check, `VACUUM INTO` backup, refuses edited/newer migrations, adopts pre-runner databases | 4 unit tests (fresh, legacy+data, rollback, tamper); **also ran** the new binary on a copy of the real upstream DB from my first e2e run: adopted as v1, backup written, data intact, an old argon2 token still authenticated |

Full suite after the earlier changes: 47 lib tests, hurl 24 files / 251 requests, 38 + 8 CLI tests, 6 git_http tests, all pass.

Still open from §0: (argon2 item 8 is resolved above) 1 MB junk -> 500 (item 6; **[inferred, not re-tested]** with streaming the
status line is sent before git finishes, so junk input probably now yields 200 plus a failed pack; revisit), content-API 403 vs 404 (UUID-addressed, low value), M1 onwards.

| (async store) | Async `Store` for the server. Implemented as: the old synchronous trait is kept as `BlockingStore` (SQLite implements it; the CLI and tests use it), and `store/async_store.rs` defines the async object-safe `Store` (via `async_trait`) plus a blanket `impl<T: BlockingStore> Store for T` that runs each call through `blocking()` (`block_in_place` on a multi-thread runtime, inline otherwise). The server (`Arc<dyn Store>`) now `.await`s every store call, so DB work no longer stalls the async workers. A natively async backend implements `Store` directly. About 146 call sites and ~25 helper functions were converted; four handlers needed their commit-author lookup moved before the `git2` repo is opened (a `git2::Repository` must not be held across an `.await` in a `Send` future) | whole suite unchanged and green: 48 lib, hurl 251/251, 38 + 8 CLI, 6 git_http |

Caveat (resolved in 16): SQLite was still a single `Mutex<Connection>`, so queries serialized with each other.

## 12. Scope decisions
- 2026-11-28: **no web UI for now** (no HTML pages, templates, CSRF forms). Everything is API-first. M3 (browse UI) is parked.
- **Login stays in scope**, as API features: user accounts, password login (argon2id), session/API tokens, SSH keys. Cookie sessions and CSRF only matter for a UI and are parked with it.

## 13. Accounts and login (API only) - design as built
Differs from the plan in §7 because there is no web UI: **no cookie sessions, CSRF tokens or `sessions` table.**
- `users` (principal-backed; username = primary namespace name via view `user_accounts`; email unique case-insensitively;
  `is_admin` added in migration 0004, see section 20.7), `login_sessions` (links a token to a user so password-login
  tokens can be listed/revoked without touching API tokens), `ssh_keys` (fingerprint globally unique). Migration 0002.
- **Login = mint an ordinary expiring API token** (`POST /api/v1/auth/login`, lifetime `GIRUST_SESSION_DAYS`, default 30). It works for
  the REST API and as the password for git over HTTP, so no auth layer changed. Logout deletes that token.
- Passwords: argon2id (19 MiB, t=2, p=1, PHC string), run on the blocking pool behind a 2-permit semaphore, rehashed on login if
  parameters are outdated; length policy only (8-256 chars). Unknown/disabled/locked/wrong-password all return the same 401 and spend
  one verification of time (dummy hash). 10 consecutive failures lock the account for 15 minutes; an admin can unlock.
- Password change needs the current password, revokes the user's other login sessions, leaves API tokens alone. Admin password reset
  revokes login sessions. **Disabling an account deletes all of its tokens** (login and API).
- Per-IP rate limiting: see section 17. Not done: email verification/password reset by email,
  2FA, OAuth, SSH key endpoints and the SSH server (next).

| (this) | Accounts and login API: argon2id passwords, login/logout, `/user`, password change, sessions list/revoke, admin user create/list/get/update, lockout, disable; OpenAPI entries | 11 integration tests (`tests/accounts.rs`, real server), 6 password unit tests, 6 store tests, openapi parse/`$ref` test; full suite green: 62 lib, 11 accounts, hurl 251/251, 38 + 8 CLI, 6 git_http, 2 openapi |
| (ssh keys) | SSH key management: `GET/POST /user/keys`, `GET/DELETE /user/keys/{id}`. Parser (`auth/ssh.rs`, `ssh-key` crate) accepts one OpenSSH public key line; refuses private keys, option prefixes, multi-line input, DSA, RSA < 2048 bits; stores `<type> <base64>` without the comment; 50 keys max per user; other users' keys answer 404 | parser fingerprints equal `ssh-keygen -lf -E sha256` for ed25519, ECDSA and RSA (fixtures in `tests/fixtures/ssh`, public keys only); 6 parser unit tests, 3 integration tests (lifecycle, rejections/isolation, 50-key cap using real `ssh-keygen` keys) |

## 14. SSH server - design as built
`src/ssh/` (russh 0.65). Opt-in: `serve --ssh-port N [--ssh-host H]` (or `ssh_port`/`ssh_host` in server.toml). If SSH is enabled and fails
(e.g. port taken) the whole server stops with an error rather than running without it.
- **Auth:** public key only, login name must be `git`; the key is found by SHA-256 fingerprint in `ssh_keys`, which gives user and principal;
  inactive users and expired keys are refused; unknown keys are turned away at the *offer* step (before the signature round trip).
- **Authorization:** identical to HTTP: the same `check_git_access` (deny is downward-closed, a private repo you cannot read is "Repository not found"),
  push-to-create for writers of the namespace. Repo-scoped deploy keys: see section 18.
- **Command handling:** only `git-upload-pack` / `git-receive-pack` with one path argument, parsed strictly (`ssh/command.rs`); anything with quotes,
  backslashes, `$`, backticks, whitespace, extra arguments or `..` is refused. **No shell is ever spawned**; `git <service> <path>` is run directly with
  the scrubbed environment from M0, and the path comes from the database row (namespace id + repo name), never from client text. Shell requests get a
  greeting and are closed; pty and subsystem requests are refused.
- **Limits:** per-address connection, authentication and timeout limits: see section 20.6. Same push size cap and timeout as HTTP (`GIRUST_MAX_PUSH_BYTES`, `GIRUST_GIT_TIMEOUT_SECS`), 64 concurrent git sessions, one session channel
  per connection, 6 auth attempts, 10-minute inactivity timeout, 30 s keepalive.
- **Host key:** ed25519, generated on first start at `<data-dir>/ssh/ssh_host_ed25519_key` (mode 0600), reused afterwards; a corrupt key file is an error,
  never silently replaced. Its fingerprint is logged at start-up.

| (ssh server) | SSH git server (see this section) plus `--ssh-port/--ssh-host` | 12 unit tests (strict command parser incl. shell-injection cases, host key persistence/permissions); 6 integration tests with the **real OpenSSH client**: push-to-create + clone + 12 MB push, same repo visible over HTTP, protocol v2 negotiated, unknown key and wrong login name refused, access control incl. read/write/deny grants and private-repo hiding, key deletion and account disable revoke access, arbitrary/injected commands refused and nothing executed, no shell. Whole suite green: 74 lib, 14 accounts, hurl 251/251, 38 + 8 CLI, 6 git_http, 2 openapi, 6 ssh |

Not verified / not done for SSH: key *expiry* (no API sets `expires_at`, the check in `identify` is untested), the 64-session cap, the timeout path, a push over the size
limit via SSH, OpenSSH certificates (refused by default), Windows (the server code has no unix-only parts except the host-key file mode, which is set only on unix, but I
only ran it on Linux), and rate limiting beyond russh's own auth-attempt limit.

## 15. Under-the-hood hardening (2026-11-29)
| Change | Detail | Verified [ran] |
|---|---|---|
| Clippy clean | 3 warnings fixed (large `Err` variant, `from_str` naming -> `GitService::parse`, redundant closure); CI enforces `-D warnings` | `cargo clippy --release --all-targets` has no warnings |
| Error logging | `api_err()` used to swallow the store error (`\|_\|`); it now logs it before returning the generic message | covered indirectly; no behaviour change for clients |
| Token purge | `server::maintenance` runs `purge_expired_tokens` at start and hourly (the function existed but nothing called it) | unit test: removes only expired tokens, second pass finds none |
| Graceful shutdown | SIGTERM / Ctrl-C stops accepting, lets in-flight HTTP requests finish (30 s grace, then exits); SSH keeps serving during the drain and is dropped at exit | real server process: idle exit status 0 and port released; an upload in flight when SIGTERM arrives still gets its HTTP response, then the process exits 0. **No negative control run** (I did not confirm that the in-flight test fails without graceful shutdown) |
| Namespace limits | `repo_limit` is enforced inside the `create_repo` transaction (API, HTTP push-to-create, SSH push-to-create); `storage_limit_bytes` blocks pushes (HTTP and SSH) once recorded usage reaches it. Usage is recorded after a push, so one push can overshoot; the next is refused (concurrent requests are kept honest by 20.9). Reads are never blocked. LFS objects count too (section 20.4) | 4 store unit tests, 3 HTTP integration tests, 1 SSH integration test (both limits, each message seen by the client) |
| CI | **active** (`.github/workflows/ci.yml`, ubuntu-24.04): fmt + clippy `-D warnings`, full tests with hurl installed explicitly (the REST suite skips silently without it), `cargo deny` | green on `bd0281f` [ran on GitHub]. The first runs failed for three real reasons that local runs had hidden: a newer clippy (`result_large_err`), a `curve25519-dalek` advisory published after my last local `cargo deny`, and a fixture that relied on this machine's `init.defaultBranch=main` (CI's was `master`). All fixed; the full suite also passes locally with no global git config |
| Supply chain | `deny.toml`: only MIT/Apache/BSD/ISC/Zlib/0BSD/CC0/MPL-2.0/Unicode/BSL-1.0/CDLA-Permissive-2.0 licences, yanked crates denied, crates.io only | `cargo deny check`: advisories, bans, licences, sources all ok (cargo-deny 0.21.0) |

### 15.1 What `cargo deny` found on the inherited dependency set, and what was done
First run on upstream's lockfile: **20+ advisories** (stale lockfile: TLS stack, `bytes`, `crossbeam-epoch`, `rand`, plus the items below).
- `cargo update` (174 packages) cleared most of them.
- **git2 0.19 -> 0.21** (3 unsoundness advisories around null pointers; the new API returns `Option`/`Result` where it used to hand out null-derived values, which needed 4 small code changes, e.g. commits without author data now yield an empty placeholder signature).
- **rusqlite 0.33 -> 0.43** (bundled SQLite 3.53 -> 3.54+): fixes RUSTSEC-2026-0459, where a crafted database + sibling `-wal` file with a different page size could make queries return uninitialised memory. Local-attack only, but it is the storage engine.
- **Removed my own `ssh-key 0.6` dependency** and used the copy russh re-exports: this dropped the vulnerable `rsa 0.9` (Marvin timing attack, RUSTSEC-2023-0071, no upstream fix) and several duplicate crypto crates. Fingerprints still match `ssh-keygen` output.
- **serde_yaml (unmaintained, libyaml port) -> serde-saphyr** for README front matter, which is parsed from untrusted repository content. New unit tests cover normal documents, malformed YAML, and a "billion laughs" document (rejected/bounded within seconds).
- **inquire 0.7 -> 0.9** (dropped the unmaintained `fxhash`).
- **`chrono` exception: removed** (see 20.22). `cargo deny` no longer needs an `ignore` entry; it is told which platforms the project builds for instead.

## 16. SQLite connection pool (2026-11-29)
`store/pool.rs` + `SqliteStore::with_pool_size` (default: one per core, clamped to 2..=8; `GIRUST_DB_POOL_SIZE` overrides, 1..=64).
- All connections: WAL, `foreign_keys=ON`, 5 s busy timeout. In WAL mode readers run in parallel; SQLite serializes writers.
- **Every write transaction is `IMMEDIATE`** (`begin_write`). With several connections a deferred read-then-write transaction can fail with `SQLITE_BUSY` when another writer commits in between. Negative control run: with deferred transactions `concurrent_writers_never_hit_busy_errors` FAILS (8 threads x 60 writes); with `IMMEDIATE` it passes. The repo-limit race test passed in both modes, so it does not discriminate; it still guards the exactness of the limit.
- The public `SqliteStore::connection()` escape hatch (raw connection) was removed; nothing used it.
- Measured with `bench_read_throughput` (8 threads, list + get, 6-core machine): pool 1 = 2.2k reads/s (the old single-connection behaviour), pool 2 = 8.4k, pool 4 = 18.3k, pool 8 = 23.8k.
- Tests: 3 pool unit tests (size limits, blocking until a connection returns, panic does not leak a connection) and 6 store tests (pragmas on every connection, readers not blocked by a busy connection, cross-connection visibility, concurrent writers, exact limit under a race, size configuration).
- Not covered: behaviour under a database on a network filesystem (SQLite WAL does not support those), very long write transactions starving others beyond the 5 s timeout, and Turso (this pool is SQLite-specific by design).

## 17. Login rate limiting per client (2026-11-29)
`server/ratelimit.rs`. Two sliding-window limits per client, checked **before** any password work: 30 attempts per minute (all attempts, bounds the CPU spent on hashing) and 20
failures per 15 minutes (every 401 counts: unknown user, wrong password, locked or disabled account). A blocked client gets `429` + `Retry-After`, even with the right
password, until the window passes; refused requests do not extend the block. Other endpoints, existing tokens, git and SSH are unaffected. This sits on top of the per-account
lockout (10 failures, 15 minutes), which protects one account from a distributed attack while this protects the server from one client.
- **Client address:** the socket peer, unless the peer is a configured trusted proxy (`--trusted-proxy`, `trusted_proxies`; default none). Only then is `X-Forwarded-For` read,
  right to left, skipping trusted proxies, so forged leading entries do nothing. Garbage or missing headers fall back to the peer. IPv6 clients are limited per /64; IPv4-mapped
  IPv6 addresses count as IPv4. Invalid proxy settings stop the server at start-up with a clear error.
- **Memory:** state is in-process (lost on restart, not shared between instances), purged hourly by the maintenance task, and capped at 100k tracked clients (reset beyond that).
- The client address is now stored on login sessions (`login_sessions.ip`, shown by `GET /user/sessions`).
- **Verified [ran]:** 15 unit tests (window sliding, retry-after maths, independent keys, bounded table, /64 grouping, every spoofing case for `client_ip`); 6 integration tests on a real server
  (failure limit + Retry-After + blocked even with the right password + other endpoints unaffected; attempt-rate limit with successful logins; forged header ignored by default; two
  clients behind a trusted proxy limited independently incl. a forged leading entry; recorded session address; invalid proxy setting rejected).
- **Not done / caveats:** SSH connections are not rate limited per address (only russh's 6 auth attempts per connection); the limits are constants, not configurable; the per-account
  lockout can still be used to lock a known username out (the usual trade-off; the per-address limit makes it more expensive, and admins can unlock).

## 18. Deploy keys (2026-11-29)
Migration 0003 adds `ssh_keys.scope_repo_id` (FK to repos, `ON DELETE CASCADE`) and `scope_bits`, mirroring scoped API tokens. `NULL` = ordinary account key.
- **Semantics:** a deploy key is limited to ONE repository, read-only or read/write, and is only usable for git over SSH. It is owned by the user who created it, so it **never exceeds
  that user's permissions** (the principal check still runs after the scope check): if the owner loses access or is disabled, the key stops working. Deleting the repository deletes its keys.
- **Fence, not hint:** the scope applies to public repositories too (a read-only key for repo A cannot read public repo B), exactly like scoped tokens. A scoped credential can never create
  repositories. A private repo outside the scope is reported as "Repository not found".
- **One code path:** `GitAuth` carries the SSH key and `check_git_access` applies token scope and key scope through the same two helpers, so HTTP tokens and SSH keys cannot drift apart.
- **API:** `GET/POST /repos/{id}/keys`, `DELETE /repos/{id}/keys/{key_id}`; all need admin permission on the repository (a repo you cannot read answers 404, one you can read but do not administer answers 403).
  Key listings (`/user/keys`) now include `scope_repo_id` and `read_only` for deploy keys. Account keys: 50 per user (deploy keys are not counted); deploy keys: 50 per repository.
- **Verified [ran]:** 4 unit tests of the scope rules (incl. fail-closed when bits are missing); 4 store tests (roundtrip, listing, cascade on repo delete, FK enforcement, migration of an existing v2 database);
  4 integration tests with the real OpenSSH client (confinement and read-only, public-repo fence, who may manage keys incl. 404/403 rules and a key dying when its owner's grant is revoked,
  revocation/duplicates/owner disable/repo deletion). **Negative control:** with the key-scope check disabled the two confinement tests fail.
- **Not done:** deploy keys over HTTP (they are SSH keys), per-key last-used display beyond the existing field, admin-level listing of all deploy keys.

## 19. Backend-neutral errors and the `sqlite` feature (2026-11-29)
- `Error::Database` no longer wraps `rusqlite::Error`; it boxes any `Error + Send + Sync`. The SQLite module owns `impl From<rusqlite::Error> for Error`, which classifies failures:
  UNIQUE/PRIMARY KEY -> `AlreadyExists`, FOREIGN KEY -> `ForeignKey` (new), lock contention past the busy timeout -> `Busy` (new), everything else (incl. NOT NULL/CHECK, which are bugs) -> `Database`.
  Side fix: `create_token` used to report ANY constraint failure as a "lookup collision"; only a UNIQUE clash is one now.
- One mapping to HTTP, `ApiError::from_store`: `AlreadyExists`/`ForeignKey` -> 409, `NotFound` -> 404, `LimitExceeded` -> 403, `Busy` -> 503 + `Retry-After`, anything unexpected -> logged server-side and a
  generic 500 (details never reach the client). `api_err()` and the handlers' `store_err()` helpers use it, so a lost race on a unique constraint is a 409 instead of a 500.
- SQLite is an optional Cargo feature (`sqlite`, on by default; `cli` implies it). **Proof of the boundary:** `cargo check --lib --no-default-features` compiles with zero warnings, `cargo clippy` is clean in both
  configurations, and `cargo tree --no-default-features` contains no `rusqlite`/`libsqlite3-sys` (the default tree has them). Everything outside `store::{sqlite, pool, migrations, schema}` is backend-neutral.
  A second backend adds its own feature and implements `BlockingStore` (or `Store` directly); nothing else needs to change. The binary still needs a backend, so it requires `cli` (and thus `sqlite`).
- **Verified [ran]:** 3 error-classification unit tests (including real constraint violations from SQLite), 3 HTTP-mapping unit tests, 3 race tests against a real server (16 concurrent user creations -> exactly 1
  created + 15 x 409; 16 concurrent repo creations -> 1 + 15 x 409; 12 racing creations for a limit of 3 -> exactly 3). **Negative control:** with every database error made opaque the user-creation race
  test FAILS (the losers no longer get 409). The repository race test passed in that control too (the handler's own pre-check catches most duplicates), so it did not discriminate then; it does now, see 20.13.
- **Not done:** no second backend exists (Turso was explicitly out of scope), so the "pluggable" claim is demonstrated by compilation and error design, not by a running second implementation; `Busy` -> 503 is
  covered by a mapping unit test only (a real 5-second lock wait was not provoked in a test).

## 20. Smaller pieces (2026-11-29, one at a time)
### 20.1 SSH key expiry
- Account keys and deploy keys accept `expires_at` (RFC 3339; must be in the future, at most 10 years away). `PATCH /user/keys/{id}` with `{"expires_at": <date>|null}` sets, extends or clears it.
  One definition, `SshKey::is_expired_at` (inclusive: a key expires AT its instant), is used by the SSH server's authentication (both the key offer and the signed attempt) and by the API's new `expired` field.
  Expired keys stay listed so the owner can extend or delete them; they are not purged (and block re-adding the same key until deleted, because fingerprints are unique).
- Note: API token expiry compares strictly (`expires_at < now`), keys inclusively; the one-instant difference is deliberate for keys and not worth changing for tokens.
- **Verified [ran]:** unit test of the expiry rule; store test (set/extend/clear/unknown id); API test (past, >10y, unparsable, valid, patch set/clear, invalid patches, other users get 404);
  real OpenSSH test: an account key and a deploy key created with a 4-second lifetime work, are refused after it ("Permission denied"), show `expired: true`, and the account key works again after its expiry is extended
  while the deploy key stays expired. This also covers the previously untested expiry branch of the SSH authentication.
### 20.2 LFS: streaming uploads (a bug found on the way to the storage limit)
**Bug:** the LFS upload handler took the object as `Bytes`, so axum's default 2 MB body limit applied (and the whole object was buffered in RAM). Any LFS object over 2 MB was refused, which defeats the purpose of LFS;
the inherited hurl suite only uploads tiny objects. Reproduced first with a 5 MB object (failed), then fixed.
- `LfsStorage::put_stream` writes to a temp file while hashing (never holding the object in memory), accepts it only if it is exactly the declared `Content-Length` and its SHA-256 equals the oid, then renames it into place.
  Reading stops as soon as more bytes than declared arrive (an endless stream cannot fill the disk or hang the server). The temp file is removed on every failure path (a drop guard).
- `GIRUST_MAX_LFS_OBJECT_BYTES` (default 4 GiB, 0 = unlimited): the batch API reports an over-cap object as a per-object 413 error up front, and the upload itself answers 413.
- The maintenance task removes partial uploads older than 24 h (left behind by a crash).
- **Verified [ran]:** 5 storage unit tests (3 MB roundtrip, wrong hash, too few/too many bytes, endless stream, stale temp purge) and 5 real-server tests (5 MB and 64 MB objects upload and download byte-identically; corrupt upload -> 400 with nothing stored and no temp file left;
  unauthenticated and bad-oid uploads refused; the size cap in batch and upload). **Not verified:** a real `git-lfs` client (not installed here): only the LFS HTTP protocol was exercised directly.
### 20.3 Repository files follow the repository record (found while verifying the LFS storage limit)
**Bugs, all reproduced or confirmed by reading before fixing:**
1. **Deleting a repository left its files behind.** Only the database row was removed (nothing in the code ever called `remove_dir_all`): the git directory and the LFS objects leaked, and a repository
   later created with the same name inherited the old one's contents (reproduced: a push to the recreated repo was rejected because the old history was still there). It also made any storage accounting dishonest.
2. **Rename broke the repository.** `PATCH /repos/{id}` changed the name in the database but not the directory, which is named after the repository, so git and the content API could no longer find it.
3. **The new name was not validated.** The content API builds paths from the stored name, so a name like `../../x` was a path-traversal risk (reading another `.git` directory under the data directory).
4. **Privilege escalation:** a user with only *write* permission could rename a repository or flip it from private to public.
**Fixes** (`server/repo_files.rs`): delete removes the git directory and `lfs/<repo id>` after the record (a file error is logged, never returned, so a repository cannot come back to life); rename validates the name with the creation
rules, moves the directory (refusing with 409 if the target exists, never overwriting) and undoes the move if the database update fails; renaming and changing visibility now need ADMIN, the description still needs only write.
Every path component is re-checked in the file helpers as defence in depth. Namespace directories are tidied once empty.
- **Verified [ran]:** 7 unit tests for the file helpers (including that unsafe names never touch anything outside the data directory); 7 real-server tests: delete removes git+LFS files, a recreated repo starts empty (**both failed before the fix**),
  siblings are untouched, rename moves files and everything keeps working (clone/push under the new name, old name gone, content API, LFS download), invalid and clashing names refused with nothing changed, never-pushed repos can be renamed and deleted,
  and the writer/admin permission rules. Items 3 and 4 were found by reading the handler; their tests were written together with the fix (no before/after run).
- **Not done:** a rename or delete racing with an in-flight push is not coordinated; deleting a whole namespace with repos is still refused (as before), so there is no bulk file cleanup path to worry about.
### 20.4 LFS counts toward the namespace storage limit
- A namespace's usage is now the recorded git size of its repositories **plus the sizes of all their LFS objects** (one query; the same object stored in two repositories counts twice, because it is stored twice).
  Because the existing push check uses this number, a namespace whose LFS data fills the limit also refuses git pushes, and vice versa.
- **LFS batch (upload):** each new object is charged against the remaining budget in request order, so one batch cannot promise more than the limit allows; reaching the limit exactly is allowed; an object the repository
  already has costs nothing; the same oid twice in one batch is charged once; over-budget objects get a per-object `507` error (`Storage limit reached for this namespace`) and no upload action.
  **Upload (PUT):** refused with `507` before the body is read if the object is new and would exceed the limit.
- Reads are never blocked. Deleting a repository frees its LFS space (records cascade, files are now removed, see 20.3).
- **Caveats:** (the concurrent overshoot this line used to describe is fixed, see 20.9) A client that sends the body anyway may see the connection
  close instead of the `507` (the server answers and closes without reading the body); real `git-lfs` learns about the limit from the batch response first. Not tested with a real `git-lfs` client (not installed).
- **Verified [ran]:** store test (git + LFS per namespace, cascade on repo delete); 4 real-server tests: walking a namespace to its exact limit (cumulative batch charging, 507 in batch and upload, exact-limit allowed, existing objects free,
  re-upload fine, git push refused, reads allowed), space freed by deleting a repository, duplicate oid charged once, unlimited namespaces unaffected. The LFS suite was run repeatedly (3x) after making the tests tolerate the closed-connection case.
### 20.5 Configurable limits
One `[limits]` table in `server.toml` (`config::Limits`), overridable by `GIRUST_*` environment variables, validated at start-up. Resolution: defaults < file < environment; command-line flags exist only for non-limit settings.
Settings: `max_push_bytes`, `git_timeout_secs`, `lfs_max_object_bytes`, `session_days`, `login_attempts_per_minute`, `login_failures_per_window`, `login_failure_window_minutes`, `account_lockout_failures`, `account_lockout_minutes`, `db_pool_size`.
- **Behaviour change:** the previously scattered `GIRUST_*` variables used to be read in four places and an unparsable value was silently replaced by the default. They are now read once, and an invalid value (or a misspelt key in `[limits]`,
  or one that would disable a safeguard such as `0` login attempts) stops the server with a message naming the setting.
- The previously hard-coded login rate limits and account lockout are now settings. `AppState::new` uses the built-in defaults (it no longer reads the environment); the server binary applies the resolved limits with `AppState::with_limits`.
- `server.toml.example` documents every setting and default, and a unit test keeps it honest (it must parse and equal the defaults, and mention every variable).
- **Verified [ran]:** 9 unit tests (defaults, partial TOML, typo rejected, env over file, every variable wired to its field, garbage values name the variable, validation bounds, zero = unlimited only for size limits, example file);
  6 real-server tests: failed-login limit, attempt rate, account lockout threshold and session lifetime each follow the environment; file values apply and the environment overrides them; invalid values (env, TOML typo, out of range)
  make `girust serve` exit with a message naming the setting. **Not covered:** `max_push_bytes`/`git_timeout_secs`/`lfs_max_object_bytes`/`db_pool_size` via the *file* (the same code path as the tested ones; the first two
  and the LFS cap are exercised through the environment in earlier tests). The CLI's direct `SqliteStore::new` still reads `GIRUST_DB_POOL_SIZE` on its own (leniently).
### 20.6 SSH per-address limits
The SSH server now runs its own accept loop (russh's `run_stream`), so a client over its limits is disconnected **before any key exchange**. All limits are per client address (the TCP peer; SSH has no `X-Forwarded-For`, so a server
behind a TCP proxy sees the proxy's address) and configurable in `[limits]`:
- `ssh_connections_per_minute` (120): new connections; excess ones are closed immediately.
- `ssh_max_connections_per_client` (32): simultaneous connections; slots are released when a connection ends (a drop guard, also on panic); idle clients do not stay in the table.
- `ssh_auth_failures_per_window` (60 per `login_failure_window_minutes`): every rejected public-key offer or authentication counts; once over the limit the address is refused WITHOUT any key lookup, which also stops probing
  for which public keys are registered. A successful login does not reset the count. (A client whose agent offers several keys burns one failure per unknown key, hence the generous default.)
- `ssh_auth_timeout_secs` (60): one deadline for banner exchange, key exchange and authentication. A connection that has not authenticated by then is cut off by shutting its socket.
- **Found while testing:** the first version only started the timer after russh's `run_stream` returned, but `run_stream` itself waits for the client's version banner, so a client that connected and said nothing was never timed out.
  The deadline now covers `run_stream` too. A second finding: dropping russh's `RunningSession` does not stop the connection (it wraps a spawned task) and a polite SSH disconnect is not delivered while the key exchange is still pending,
  so the cut-off is a `shutdown(Both)` on a duplicate handle of the socket.
- **Verified [ran]:** 4 unit tests for the connection tracker; 4 real-server tests: connection rate (excess connections get no banner and a real client fails at connection level, not with an auth error), the concurrent cap and
  slot release, an address that keeps failing authentication loses even its valid key, and silent / banner-only unauthenticated connections are closed after ~2 s while an authenticated session held open for 4 s is left alone.
- **Not done / caveats:** limits are per address, so many users behind one NAT share them (raise the settings for such sites); no per-user limits; SSH logins are not covered by the account lockout (keys, not passwords).
### 20.7 Admin users
Migration 0004 adds `users.is_admin` (default 0; nobody becomes an admin by upgrading). The admin API (`/api/v1/admin/*`) now accepts **either** the bootstrap admin token (printed by `admin init`, unchanged) **or** an
ordinary token of an active user whose flag is set. `RequireAdmin` looks the flag up on every request, so promotion, demotion and disabling take effect immediately for tokens that already exist.
- Scoped tokens never carry admin rights; an admin user's ordinary token remains a normal token for git (unlike the bootstrap token, which git refuses). Principals without a user account are never admin.
- Set with `POST /admin/users {"is_admin": true}` or `PATCH /admin/users/{id} {"is_admin": ...}`; the self-service `PATCH /user` has no such field (sending one changes nothing).
- **Lock-out guard:** an admin acting through their own account cannot remove their own admin flag or disable their own account (409); another admin or the bootstrap token can. Disabling an admin revokes all their tokens as before.
- **Verified [ran]:** 2 store tests (roundtrip, default false, change, view exposure, migration 4 on a database that already has users), 6 real-server tests (admin vs normal user on three admin endpoints, the profile shows the flag,
  nobody can self-promote incl. a user-less principal, immediate effect of promotion and demotion on an existing token, a disabled admin is out, the self-lock-out guard and its exceptions, a scoped token of an admin is refused
  while git with the admin user's ordinary token works).
- **Not done:** no separate "super admin" tier. (Promoting from the command line: 20.20.) (The audit log is 20.8.)

### 20.8 Admin audit log
Migration 0005 adds `audit_log`. A middleware on `/api/v1/admin` records every non-GET/HEAD/OPTIONS request made by an authenticated admin (user or bootstrap token): time, actor name (`bootstrap-token` or the username), actor user id, token id, method, **original** path (the middleware sees the nest-stripped path, so `OriginalUri` is used), final status and client address (`client_ip`, so X-Forwarded-For counts only from `--trusted-proxy`). Read with `GET /admin/audit` (admin only; `actor`, `cursor`, `limit` 1-200; newest first).
- Actor columns are not foreign keys, so entries outlive the user or token they name. Bodies and query strings are **never** stored (they can hold passwords) [ran: test checks the password and email of a create-user call are absent].
- Failed requests are recorded with their status (404 etc.). Attempts without valid admin credentials are **not** recorded; they are request-log noise.
- **Caveat:** the row is written after the handler ran, so a crash in between loses it, and a failed insert is logged but does not fail the request. It is a record of what happened, not a gate. Read-only admin requests are not logged.
- **Retention:** see 20.19. **Not done:** no per-action names (method + path only); only the admin API is covered, not other privileged operations such as the CLI.
- **Verified [ran]:** 3 real-server tests (attribution to user vs bootstrap, original path, statuses, reads and rejected attempts absent, no secrets stored; admin-only access, filter, paging in pages of 2 with strictly decreasing ids, bad cursor 400; entries survive deactivating the actor).

### 20.9 Concurrent writes and storage limits
The limit check and the write used to be separate steps, so N requests that started together each saw the same free space. `server::storage_ledger::StorageLedger` (in `AppState`) closes that for namespaces **that have a limit**; others are untouched.
- **LFS uploads:** size is known up front (Content-Length, verified while streaming), so the bytes are *reserved* under one lock before the body is read and released only after the object record is written. The batch API also counts reserved bytes. Reservations are read *before* usage, so an upload in the middle of finishing is counted once or twice, never zero times (a brief double count is harmless).
- **Git pushes (HTTP and SSH):** size is unknown until the push ends, so pushes to the same limited namespace take turns; the lock spans "check limit" to "size recorded". Pushes to other namespaces, and to unlimited ones, never wait.
- **Verified [ran, with negative control]:** 8 simultaneous 400 KB LFS uploads against a 1 MB limit: exactly 2 succeed; 6 simultaneous pushes of ~400 KB against 300 KiB: exactly 1 succeeds. With both mechanisms switched off the same tests fail: 8 of 8 uploads and 6 of 6 pushes got in. Plus 2 unit tests (turn-taking and independence of other namespaces; reservations add up and release on drop).
- **Caveats:** in-process only (one server process; several processes on one database would need this in the database). A single push can still overshoot by its own size (checked before it starts). A push and an LFS upload running at the same moment only see each other once one is recorded. The cost of serialising: concurrent pushes to different repos of one *limited* namespace queue behind each other.

### 20.10 Email verification (and the mail layer)
Migration 0006 adds `user_email_verified` and `one_time_tokens`, and `email_verified` on the user view. `src/mail.rs` defines `Mailer` (a trait) and `FileMailer`, which writes each message to `mail_outbox_dir` (`--mail-outbox-dir`), 0600, filenames ordered by send order. With no mailer, features that need mail answer **501** rather than pretending. Bodies are never logged, because they carry tokens.
- **Flow:** `POST /auth/verify-email/request` (signed in) mails a token; `POST /auth/verify-email {token}` (public, the link is opened from the mailbox) confirms it.
- **Tokens:** 256 random bits, only the SHA-256 stored; single use (one `UPDATE ... RETURNING`, so two concurrent consumers cannot both win); 48 h; a newer request supersedes older ones; at most 5 per account and purpose per hour (429 after); unknown, used, expired and mismatched tokens all give the same 400. The public endpoint shares the per-address login attempt budget.
- **Bound to the address:** the verification row stores the address, and the view compares it with the current one, so changing the email makes the account unverified again with nothing to clear; a token for an old address does not verify the new one.
- **SMTP:** added in 20.15. FileMailer rejects CR/LF in headers.
- **Nothing requires a verified address yet** (login, reset and git work either way); `email_verified` is state for later features. There is no self-signup, so no mail is sent automatically; accounts created by an admin start unverified.
- **Verified [ran]:** 3 store tests (single use, purpose binding, expiry, supersede, hourly cap per purpose; 8 threads racing one token give exactly 1 winner; verification follows the address), 1 FileMailer test (0600, no header injection), 4 real-server tests (501 without mail; full flow incl. single use and a wrong token; address binding across two changes; supersede and the 5/hour cap with 429). A test that failed on the first run exposed that mail filenames did not sort in send order within one millisecond; fixed with a sequence number.

### 20.11 Password reset
`POST /auth/password-reset/request {email}` (public) and `POST /auth/password-reset {token, new_password}` (public), on the same one-time-token layer as 20.10 (1 h lifetime).
- **No account enumeration:** the request answers 202 with an identical body for known, unknown and malformed addresses, and does the lookup and the mail in a background task so the response time does not differ either. Only "no mail setup" (501) is reported, since that is about the server. Disabled accounts and accounts without a password get no mail. Per-account cap (5 mails/hour) applies silently.
- **On success:** the password policy is checked *before* the token is spent (a weak password does not burn it); then the hash is replaced, the failed-login counter and any lockout are cleared, **all login sessions are revoked**, the address is marked verified (the mailbox was proven), and the owner is mailed "your password was changed". A token for an address that has since changed is refused.
- **Deliberate choices:** API tokens survive a reset, as with a normal password change. A reset does not touch two-factor settings (20.12), so it cannot be used to get round them.
- **Verified [ran, with negative control]:** 5 real-server tests (501 without mail; full roundtrip incl. weak password not burning the token, wrong token, old password dead, old session dead, single use, notice mail, verified flag; identical responses for known/unknown/garbage with mail only for the real account; a reset ends a lockout and a stale-address token is refused; disabled accounts get nothing and the 5/hour cap holds while callers still see 202). With the session revocation and lockout clearing removed, the session and lockout tests fail.
- **Not done / caveats:** timing parity is by design (background work), not measured. The per-IP limit is the login attempt budget, shared with logins. No "was this you" link in the notice; no admin-triggered reset mail.

### 20.12 Two-factor authentication (TOTP) - partial
`src/auth/totp.rs` implements RFC 6238 (HMAC-SHA1, 6 digits, 30 s, window +-1 step) and 10 recovery codes (80 bits, stored as SHA-256). Migration 0007 adds `totp_credentials` and `recovery_codes`. Endpoints (signed in): `GET /user/2fa`, `POST /user/2fa/setup` (password; returns secret + `otpauth://` URI), `/enable` (a code; returns the recovery codes once), `/disable` and `/recovery-codes` (password + a code).
- **Login:** an account with two-factor on needs `otp` (app code or recovery code) in `POST /auth/login`. Right password without `otp` -> 401 with `"code": "two_factor_required"`; that is not counted as a failed attempt. A wrong code counts like a wrong password (account lockout and the per-address failure budget). A wrong password never reveals that two-factor exists.
- **Replay:** the time step of the last accepted code is stored and only a newer step is accepted; recovery codes are single use. Both are one atomic `UPDATE`, so two concurrent logins with the same value cannot both win.
- **Setup/disable are guarded:** password required, and for disable/regenerate a code too; wrong values count against the per-address failure budget.
- **A password reset does not switch it off** (tested), so reset is not a way round the second factor. Lost device and codes: an admin `PATCH /admin/users/{id} {"reset_two_factor": true}` (shows in the audit log by path; the body is not recorded).
- **Verified [ran]:** RFC 4226 and RFC 6238 test vectors (SHA-1, 6 vectors) pass; 2 store tests (enrolment states, replay guard, recovery codes, disable; 8 threads on one step give 1 winner); 6 real-server tests computing real codes (enrolment steps and refusals; login: code required, wrong password gives no hint, wrong code, replay, older step; lockout by wrong codes; recovery codes once / formatting-insensitive / regeneration kills the old set; disable guards and reset-does-not-bypass; admin reset, audit entry, and a user cannot reset themselves through `PATCH /user`). **Negative control:** without the replay guard a used code is accepted again and the test fails.
- **Partial - not done, on purpose or for lack of means:**
  - **Password login is where the code is asked for; what grants access is protected separately** (20.16). A bare API token or an SSH key is not asked for a code each time it is used.
  - **The TOTP secret is now sealed at rest** (20.14); it was stored in the clear when this section was first written.
  - No WebAuthn/passkeys; no "trusted device" memory; no policy to require two-factor for all or for admins; no notification mail when it is switched on or off; the issuer in the QR URI is fixed to `girust`.
  - I did not scan the QR/URI with a real authenticator app (none here); correctness rests on the RFC vectors and the `otpauth://` format.

### 20.13 Lost races on create returned 500 (found by CI, fixed)
The first CI runs that included the new account tests failed once in `racing_repository_creation_gives_one_winner_and_clean_conflicts` (14 conflicts instead of 15). It never failed locally, so I reproduced it by running the test repeatedly with every core busy: some of the 16 racing requests got **500**.
- **Cause:** `POST /repos` checks "does it exist?" and then inserts. A request that passed the check but lost at the unique index got `AlreadyExists` from the store, and the handler turned *every* store error into a generic 500. Many handlers inherited from the original project did the same (`.map_err(|_| ApiError::internal(..))`), which also threw the error away unlogged and hid `Busy` as a 500.
- **Fix:** repo creation, and all 48 such sites in the admin handlers (namespaces, principals, grants, tokens), now go through `ApiError::from_store`: same messages, but conflicts are 409, lock contention 503 with Retry-After, and a real failure is logged before the generic 500.
- **Test made discriminating [ran, A/B]:** the race test now runs 6 rounds of 16 racers. With the old handler it failed in 19 of 30 runs under CPU load (and once with no load); with the fix, 0 of 30 under the same load. This is probabilistic evidence, not a proof.
- **Left:** a few remaining `ApiError::internal` calls are not store errors (session retry exhaustion, `git archive` timeout, a rename filesystem error); they are logged where they are generated. The admin create endpoints still use check-then-insert, but a lost race is now a clean 409.
- **Also found by CI:** the SSH per-address rate-limit test asserted on the ssh client's error text, which differs between OpenSSH versions and between runs (CI's 9.x sometimes printed only git's generic "Could not read from remote repository"). It passed once and failed once on the same code, so it was timing-dependent, not a server change. The test now runs the client at debug level, where the reason is always printed. The limit itself was never in doubt: the other half of that test counts connections that get no SSH banner. Green on two consecutive CI runs afterwards [ran on GitHub]; two runs is not proof that it can never flake.

### 20.14 Stored secrets are encrypted
`src/auth/secretbox.rs`: AES-256-GCM, `v1:` + base64(nonce || ciphertext), fresh random nonce per seal. The **context** (`totp:<user id>`) is authenticated but not stored, so a sealed secret cannot be copied into another user's row. The TOTP secret is sealed when two-factor setup starts and opened only to check a code.
- **Key:** `GIRUST_SECRET_KEY` (64 hex characters) if set, else `<data dir>/secret.key`, created owner-only (0600) on first start and logged once. A key file that exists but is malformed, or a malformed env value, **stops start-up**; it is never replaced with a new key, because that would make everything already sealed unreadable.
- **What it protects:** a leaked database (dump, database-only backup, SQL read bug). **What it does not:** an attacker who also has the key; by default the key sits in the same data directory, so a copy of the whole directory has both (use the env var to keep it elsewhere). Nothing protects a running, compromised server.
- **Lost key:** sealed secrets cannot be recovered; the affected users' logins that need a code are refused (fail closed, logged) until an admin does `reset_two_factor`. Rotation: 20.21.
- **Upgrade:** a secret still in the clear (written before this change) is accepted and sealed on first use.
- **Verified [ran]:** 4 unit tests (roundtrip with fresh nonces; wrong key, wrong context, bit flip, truncation, junk and plaintext all refused; key file created 0600, reused, damaged file not overwritten; env key wins and is validated) and 5 real-server tests reading the SQLite file directly (the base32 secret is not in the database and the value is `v1:`; 0600 key file; plaintext row upgraded in place; a damaged row and a row copied from another user are refused with no token, and an admin reset recovers the account; env key means no key file; malformed env key stops the server with a message naming the variable). **Negative control:** with the context made constant, a sealed secret copied to another user's row opens and that user logs in with the other user's code, and the test fails.
- **Found by CI right after:** `FileMailer` created the `.eml` file and then wrote into it, so a reader could see an empty or half-written message (the password-reset test read one; so could a delivery agent watching the directory). It now writes to a hidden `.<name>.part` and renames when complete. [ran, with negative control] a test polls the directory while a 96 MB message is written; with the old behaviour it sees a 0-byte `.eml`, with the fix it never does.

### 20.15 SMTP delivery
`[smtp]` in server.toml (`host`, `port`, `tls`, `username`, `password`, `from`, `ca_file`, `timeout_secs`; `GIRUST_SMTP_PASSWORD` overrides the file) selects `SmtpMailer` (lettre 0.11, rustls with ring; no OpenSSL; no new crypto beyond what russh already linked). `[smtp]` and `mail_outbox_dir` together are refused. `girust admin test-mail --to ADDR` sends a test message with the configured delivery.
- **TLS modes:** `starttls` (default, port 587) uses lettre's `Tls::Required`: if the server does not offer STARTTLS or the handshake fails, the send **fails**; it never continues in the clear. `tls` is implicit TLS (465). `none` is refused with a username unless the host is loopback, so a password cannot be configured to cross a network unencrypted. Certificates are verified against the built-in roots plus the optional `ca_file`, which must contain a PEM certificate (checked at start-up; the parser alone accepts any bytes).
- **Hygiene:** the password is redacted in the config's `Debug`, never appears in error text, and a start-up validation names the setting at fault (`smtp.username`, `smtp.from`, ...). Recipient addresses are parsed as mailboxes, so CR/LF header injection and address lists are refused before anything is sent.
- **Verified [ran] against a fake SMTP server that speaks the protocol (EHLO, STARTTLS, AUTH PLAIN/LOGIN, DATA) in four modes:** plain delivery with correct From/To/Subject/body and dot-stuffing; credentials used, wrong ones deliver nothing and are not echoed; STARTTLS and implicit TLS with a trusted private CA deliver over TLS; an untrusted certificate is refused and the server saw **no AUTH/MAIL/RCPT/DATA** before encryption; a server that does not offer STARTTLS never receives the password; bad addresses refused; unreachable server gives a clean error; the CLI command works with the password only in the environment; conflicting or unsafe settings stop start-up; real verification and password-reset flows deliver over STARTTLS+AUTH; a down mail server gives 502 with no password or host in the body. **Negative control:** with `Tls::Opportunistic` instead of `Required`, the "never gets the password" test fails (mail is sent in the clear). A junk `ca_file` was accepted at start-up until a test caught it.
- **Tried once against a real mail server [ran, 2026-12-01]:** a direct, unauthenticated delivery attempt to Disroot's incoming server (MX `disroot.org`, port 25). The connection, the STARTTLS upgrade with the server's real certificate verified against the public roots, and the SMTP dialogue up to `MAIL FROM` all worked, and the client reported the server's refusals verbatim: `550 5.7.27 ... Domain example.org does not accept mail (nullMX)` for a sender on `example.org`, and `553 5.7.1 ... Sender address rejected: not logged in` for a sender on `disroot.org`. **No message was delivered**: that needs a sender the receiving server trusts (an authenticated mailbox, or a domain with matching SPF), which I did not have; I did not try other people's domains. So delivery to a real inbox is still unverified.
- **Not verified:** a successful delivery to a real mailbox; provider quirks (auth mechanisms, rate limits, SPF/DKIM, deliverability) are untested; SMTP is sent per message, with no connection pooling, queue or retry (a failure is reported to the caller, and for password reset only logged); no HTML mail; no bounce handling.

### 20.16 Two-factor and API tokens / SSH keys
Asking for a code at every `git push` is not workable, so the model is the usual one (GitHub's): a token or key is a credential in its own right, and two-factor protects **how credentials come to exist and what they can change**.
- **Credential management needs a signed-in session while two-factor is on.** A session comes from a password login, which has necessarily passed the code. A plain API token gets `403` with `"code": "session_required"` on: add / update / delete SSH key, add / delete deploy key, change password, and change email (`PATCH /user` with `email`; the display name stays open). Without this, a stolen API token could register its own SSH key and keep access for good. Reading, normal repository work and everything else stay open to the token. Users without two-factor, and principals without a user account, are unaffected.
- **Switching two-factor on cleans up what was issued without it:** other login sessions always end; unless `keep_existing_credentials: true` is sent, the user's API tokens and all SSH keys (account and deploy keys) are also revoked. The call that turns it on stays signed in. The response reports the counts. Rationale for the default: those credentials never passed the second factor, and a stolen old token or key would otherwise bypass it indefinitely; the opt-out exists for people whose automation must keep running.
- **Admin-created tokens** for a user with two-factor are allowed (an administrator is acting), but are subject to the same management restriction.
- **Verified [ran]:** 4 API tests (the restriction on all seven operations, the open operations, the session working, a user without two-factor unaffected; revocation counts and effects; the keep option; a kept token is still restricted) and 2 tests with a **real OpenSSH client** (a key registered before two-factor stops working with "Permission denied"; the session can register it again; an API token cannot register a key of its own; with the keep option the key survives). **Negative controls:** without the gate on `add_key` a plain token registers a key (201) and the test fails; without the revocation, 0 keys are revoked and the SSH test fails.
- **Not done:** no per-use second factor for SSH keys (by design); for API tokens it is available as an opt-in, see 20.18; no "sudo mode" that asks for a fresh code before a sensitive change (a session stays trusted for its lifetime, default 30 days); no per-token "created with two-factor" marker, so a token an admin mints later is not distinguishable; deleting a deploy key by an API token is blocked, but the repository's other write routes are not credential management and are untouched.

### 20.17 Passkeys (WebAuthn)
Migration 0008 adds `passkeys`. Passwordless **sign-in with a discoverable passkey**, built on `webauthn-rs` 0.6 (RustCrypto, no OpenSSL; its `conditional-ui` feature is marked "preview", so the version is pinned by `Cargo.lock`). **All WebAuthn parsing and verification is done by that crate**: origin, relying-party id hash, challenge, signature, flags, user verification and signature counter. This module does not implement any of it.
- **Endpoints:** `GET /user/passkeys`; `POST /user/passkeys/register/start` (password; options request a resident key and user verification) and `/finish`; `DELETE /user/passkeys/{id}`; public `POST /auth/passkey/start` and `/finish`. A passkey sign-in returns the same body as a password login.
- **Relying party:** derived from `public_base_url` (+ optional `webauthn_rp_id` for a parent domain). It must be `https` (plain `http` only for `localhost`) and a domain name, not an IP; otherwise passkeys are disabled at start-up with a log line and the endpoints answer 501. The builder alone does not check the scheme; `build_webauthn` does.
- **Sign-in = multi-factor on its own** (user verification is required), so it does **not** ask for a TOTP code, and the session it gives may manage credentials (20.16). Password login is unchanged and still needs the code. Passkeys are a passwordless login, **not** a second factor after a password.
- **No enumeration:** the discoverable flow takes no username. Every failure (reused or unknown challenge, unknown credential, wrong origin, bad signature, a user handle that is not the credential's owner, a disabled account) is the same 401 and counts against the per-address failure budget.
- **Registration is guarded:** password re-entry, and while two-factor is on a signed-in session rather than an API token (the same rule as SSH keys, since a passkey grants access); challenges belong to the user who started them and work once; at most 20 passkeys per user; the authenticator is told to exclude credentials already registered. A credential id is unique across all users.
- **Pending challenges** are in memory, 5-minute lifetime, single use, capped at 5,000 (the start endpoint is public); a restart discards them. Stored passkeys hold no secret (public key, counter, flags), so they are not sealed.
- **Verified [ran]** with `SoftPasskey` (real cryptography) against the real server: 7 integration tests (501 without a public https address; register and sign in with the options asking for a resident key and user verification; the response carries no credential material; last-used and counter advance; eight different failures give an identical 401 and no token, incl. replay, unknown ceremony, a challenge from another ceremony, wrong origin, tampered signature, someone else's user handle, a credential never registered, a disabled account; registration challenges are per-user and single use; passkey sign-in skips TOTP while password login still needs it; a plain API token cannot add or remove a passkey while two-factor is on; deletion and cross-user deletion; the cap of 20), 2 unit tests (relying-party validation incl. IPs and http; challenge store single use, expiry and cap) and 1 store test. **Negative controls:** without the `is_active` check a disabled account signs in; without the handle/owner check alice's credential signs in with bob's handle (the library does not catch it). Both tests fail.
- **Test limitation:** `SoftPasskey` is not a discoverable-credential authenticator. It refuses a resident-key request and returns no user handle, so the tests relax the resident-key flag for it and add the user handle to its assertions (the signature does not cover it). The server's resident-key request is asserted separately. **No real authenticator or browser was used** (none here); behaviour with Windows Hello, Touch ID, iCloud Keychain, Google Password Manager, 1Password or a YubiKey is untested, as is the browser side (`navigator.credentials` glue belongs to the web GUI).
- **Not done:** no passkey as a second factor after a password; no attestation checks (attestation "none": any authenticator is accepted, which is the privacy-friendly choice for passkeys); no admin command to remove a user's passkeys; no rename; no notification mail when a passkey is added; locked accounts (password lockout) can still sign in with a passkey, since a passkey cannot be guessed; multi-process deployments would need the pending-challenge store shared; `rust-version` is now 1.89 (the crate needs it).

### 20.18 Two-factor protection of API tokens over HTTP (opt-in)
A user with two-factor on may switch on **token protection** (`PUT /user/2fa/token-policy`: session + password + a code). From then on every API token of theirs that is not a login session is refused until it has been unlocked with a code, and stays unlocked for `token_unlock_minutes` (`GIRUST_TOKEN_UNLOCK_MINUTES`, default 720, 1 to 10080). Off by default, so nothing changes unless someone asks.
- **Where it is enforced:** in `validate_token`, the one place REST, git over HTTP (and so LFS) and the content API validate tokens. A locked token gets **403** (not 401, which makes git forget the credential and ask again in a loop) with `"code": "token_locked"` in JSON, or a plain message in git, and the message names the unlock endpoint. SSH keys are not involved (an SSH key is its own credential and never passes through here).
- **Unlocking:** `POST /auth/token/unlock {code}` sent with the token itself (an app code or a recovery code). It uses the token check *without* the policy, since a locked token has to be able to present itself. Unlocking is per token. Login sessions are exempt (they passed the code at login) and unlocking one says so (409). The bootstrap admin token has no second factor and is refused. Scoped (repository) tokens are gated like any other token of the user.
- **Brute force:** a wrong code counts like a wrong code at login: against the account lockout (a locked account cannot unlock either) and the per-address failure budget; codes are single use (replay guard shared with login).
- **Lifetime:** the unlock is a row that goes with the token; it expires after the window; switching the policy off, disabling two-factor or an admin `reset_two_factor` lifts the gate (the policy lives in the two-factor record).
- **Cost:** one extra indexed query per request made with a principal's API token (none for users without two-factor, the query returns nothing).
- **Side effect worth knowing:** a locked token is refused even for *public* repositories on the content API (a presented credential has to be good), though anonymous access works. For git, a public repository is read anonymously by git itself without ever sending the token, so the gate shows only on private repositories and on pushes.
- **Verified [ran]:** 4 real-server tests incl. a real `git` client over HTTP (works before; refused with 403 after, on a private repo; works once unlocked), LFS, REST, the content API, a session unaffected, unlocking per token, a recovery code spent once, session and admin-token unlock refused, a wrong code leaves it locked, the window expiring (stored time moved into the past) and re-unlocking, the policy off, two-factor disabled, a user without two-factor never gated (and unable to switch it on), and ten wrong unlock codes locking the account out. **Negative controls:** with the gate disabled the locked token is accepted; with the code check disabled any code unlocks; both tests fail. Two of my own test mistakes were caught on the way (git reads public repos anonymously; the admin token gets 401, not 400).
- **Not done:** no "lock again now" call (revoke the token instead); no per-request code (the window is the design: git cannot send one); the unlock needs the API, there is no credential-helper integration yet, so with git you unlock first and then push within the window.

### 20.19 Audit log retention
`audit_retention_days` (`GIRUST_AUDIT_RETENTION_DAYS`, 0 to 36,500) deletes admin audit entries older than that many days in the hourly maintenance pass, and logs how many it removed. **The default is 0, which keeps everything**: deleting an audit trail should be a decision, not a surprise. The cutoff compares the stored RFC 3339 UTC text, which orders correctly as text.
- **Verified [ran]:** a maintenance test (three entries at 400, 40 and 1 days: the default keeps all three; with 30 days the older two go and only the recent one stays; a second pass changes nothing) and the config tests (default, environment override, range checks, mentioned in `server.toml.example`).
- **Not done:** the purge is itself only a log line, not an audit entry; there is no export before deletion.

### 20.20 `girust admin user ...` (operator tools)
Direct-to-database commands for the operator who is locked out of the API: `list [--json]`, `promote NAME`, `demote NAME`, `unlock NAME` (clears a lockout from failed logins) and `reset-two-factor NAME` (lost device and recovery codes; the token policy and recovery codes go with it). Names are case-insensitive; an unknown name is an error. They work while the server is running (SQLite WAL), and take effect on existing tokens at once because the admin flag is read on every request. Listing shows flags (`admin`, `disabled`, `locked`, `2fa`) and never a password hash.
- **Audited:** each change that actually changed something is written to the admin audit log with actor `cli`, method `CLI` and path like `promote alice`; no-ops and failures are not. An unreachable audit table prints a warning instead of undoing the change.
- **Verified [ran]:** 4 tests with a real server and the real CLI on the same data directory: promote and demote take effect on an existing token immediately, "already" and unknown names, the audit entries (newest first, only the real changes); `list` flags and JSON without hashes; unlock after ten wrong logins; reset-two-factor lets a user in who needed a code, and says so when there is nothing to reset.
- **Not done:** no create-user, set-password or delete-user from the command line (use the API); the CLI cannot be run against a data directory that another user's file permissions protect without the right access (it needs to read and write the database).

### 20.21 Rotating the secret key
The server accepts a **previous key** next to the current one (`secret.key.previous`, or `GIRUST_SECRET_KEY_PREVIOUS`). It seals only with the current key and opens with either; a secret that needed the previous key is sealed again with the current one on the spot, so a rotation finishes by itself as users log in.
- **`girust admin rotate-secret-key`** (key from the file): writes the old key as `secret.key.previous` *first*, then replaces `secret.key` with a new key (temporary file + rename, owner-only, so at every moment a key that opens the existing secrets is on disk), then seals every stored secret with the new key. It refuses if a previous key is already there (an unfinished rotation) or there is no key file, and never removes the previous key itself.
- **`girust admin reseal-secrets`:** brings every stored secret under the current key (also seals any left in the clear), and, only when every one opens, removes `secret.key.previous` (or tells you to unset `GIRUST_SECRET_KEY_PREVIOUS`). This is how a key kept in the environment rotates: set the previous and the new value, then run it. A secret that opens with neither key is **reported by user id (never the secret), the command fails, and the previous key is kept**; those users need `girust admin user reset-two-factor`.
- **Run it with the server stopped, or restart it afterwards:** a running server holds the old key in memory and would go on sealing new secrets with it. Running `reseal-secrets` once more after the restart catches anything written in between, and is what removes the previous key.
- **Verified [ran]:** 3 unit tests (a previous key opens old values, reports it, is never used to seal, does not weaken the context check; previous key from the environment or the file, the environment wins, a malformed one is an error; the key-file rotation keeps a readable key on disk, 0600, no temporary files, refuses a second rotation and a missing key) and 4 tests with a real server stopped and started again (the full cycle: rotate, restart, log in with a code, reseal, previous key gone, restart, log in again, and the old key can no longer open the stored value; an interrupted rotation where the server reads through the previous key and seals again; a damaged secret is reported by user id, exit non-zero, previous key kept, secret untouched; environment keys rotate by resealing). **Negative controls:** without the server's re-seal the secret stays under the old key; with a command that counts but does not re-seal the stored value is unchanged; both tests fail.
- **Not done:** no automatic rotation schedule; the TOTP secrets are the only sealed values (a future sealed value must use the same path); an interrupted rotation between the two key-file renames leaves the old key as `secret.key.previous` *and* as `secret.key`, which is harmless (nothing was sealed with a new key yet) but means `rotate-secret-key` then reports an unfinished rotation: remove `secret.key.previous` once you have confirmed that `secret.key` is the key you want.

### 20.22 `chrono` replaced by `jiff`
`chrono` was flagged unmaintained (RUSTSEC-2026-0543) and was the one advisory exception in `deny.toml`. All 39 files that used it now use `jiff::Timestamp` (an instant, always UTC) and `jiff::SignedDuration`, with a small `crate::time` module (`days/hours/minutes/seconds`, and `to_db`/`from_db`, the one place a timestamp becomes database text and back). `jiff` is used without default features (`std`, `serde` only): everything is UTC, so no time-zone database is pulled in.
- **Stored format:** new values are written as RFC 3339 UTC with a `Z` and **always nine fractional digits** (`2026-12-01T17:17:38.289009692Z`), which is fixed width, so the few queries that compare stored text (`expires_at < ?`, the audit purge) are exact. Values written by earlier versions (`+00:00`, 0 to 9 fraction digits) and SQLite's own `YYYY-MM-DD HH:MM:SS` are still read; a bare date or junk is an error, not midnight. **No data migration was needed.** Old and new rows compare correctly except for differences *inside one second* between an old and a new row.
- **Round trip is now exact:** a stored timestamp reads back to the same nanosecond (a store test that used a 5 ms tolerance now asserts equality).
- **JSON:** timestamps are still RFC 3339 strings with a `Z`; the number of fractional digits can differ from before (jiff prints only the digits needed), which any RFC 3339 parser accepts.
- **Verified [ran]:** 3 unit tests (every format earlier versions wrote parses to the same instant, incl. other offsets and fewer digits, and junk and bare dates are refused; fixed width, exact round trip and text order equals time order; the duration helpers) and the full suite unchanged. **Upgrade test with the real previous binary [ran, 15/15]:** `scripts/upgrade_check.py` builds data with the last `chrono` binary (accounts, a login session, an API token and an SSH key with expiries, two-factor, a lockout, audit entries, a repository: timestamps stored as `...+00:00`), then opens the same data directory with the `jiff` binary. The old session and API token are still valid, expiries and `created_at` read correctly, a TOTP login works, a lockout recorded by the old binary is still honoured, the old audit entries list newest first, new rows sort correctly next to old ones, and rows the new binary writes use the fixed-width `Z` format. The script is kept for any later change to what is stored (`OLD_GIRUST=/path/to/old/girust python3 scripts/upgrade_check.py`). **A first version accepted `2026-12-01` as midnight; the unit test caught it and the parser now requires a time.**
- **`cargo deny`:** passes with `ignore = []`. `chrono` is still in the lockfile only for `wasm32` through `russh-util`; the project builds for Linux (x86_64 and arm64), Windows and macOS, so `deny.toml` now lists those platforms in `[graph] targets` (with the reason beside it). The unmaintained notice still applies to that wasm-only dependency of a library we use; it is not part of anything we build or ship.

## 21. Web GUI

**Decision (2026-12-02, the user's):** a **client-side single-page app in Svelte**, built to static files and **embedded in the server binary** (Node is needed to *build* it, never to run girust), with hand-written CSS (light and dark themes). It talks to the existing JSON API. Issues and pull requests come after it.

**Why not reuse an existing GUI:** none can sit on top of this API. Gitea and Forgejo's UIs are Go templates welded to their own backend (and Forgejo is GPL-3, which would dictate the licence); the Rust forges (rgit, bile) are read-only viewers with their own backends. Borrowed ideas and any third-party asset go in `NOTICE`.

**Security design (decided before any UI code, because the app and the API share one origin):**
1. **Raw repository files are sandboxed** (21.1), because a served `evil.html` is otherwise script running beside the user's session. This is done first, on its own.
2. **Session by HttpOnly cookie, not a token in JavaScript.** Login (password + code, or passkey) sets `girust_session` (`HttpOnly; SameSite=Strict; Secure` when the public URL is https) and a `girust_csrf` double-submit cookie; unsafe methods must echo it in a header and, when the browser sends one, an `Origin` that matches. The cookie is accepted on the REST API only, **never on git/LFS**, and the existing bearer tokens keep working unchanged.
3. **Strict CSP and security headers** on everything (`default-src 'self'`, no inline script, `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy`).
4. **User-controlled content is never injected as HTML.** README and file views render text; Markdown goes through a sanitiser or is shown as text until one is chosen and tested (XSS here would act as the user).
5. The app is **not** a second API: it uses the public one, so everything it can do is covered by the existing permission checks and tests.

**Phases (each a separate, tested commit):**
- **0 Groundwork (server):** raw-file sandboxing; security headers; embedded static serving with SPA fallback; cookie session + CSRF (web login, logout, passkey); tests including negative controls.
- **1 App shell:** Vite + Svelte + TypeScript scaffold in `web/`, router, API client, themes, login (password, code, passkey), account pages (profile, password, sessions, two-factor, passkeys, SSH keys, token protection).
- **2 Repositories:** list, create, settings; file tree and viewer, README, commits, diff, blame, branches and tags, archive download, deploy keys, grants.
- **3 Admin:** users, namespaces, grants, audit log, limits overview.
- **4 Polish:** accessibility, responsive layout, error pages, empty states, keyboard use.
- Later: issues, then pull requests.

**Build and release:** `web/dist` is built by `npm ci && npm run build` in CI and the Dockerfile before `cargo build`; a binary built without it still compiles and serves a small page saying the interface was not built in. The built assets are not committed.

### 21.1 Raw files are sandboxed (stored XSS closed)
Found while designing the cookie session: `GET /repos/{id}/blob/{ref}/{path}?raw=true` served files with a type guessed from the extension, so a repository could contain `evil.html` (also `.js`, `.xml`, `.css`) that was returned as `text/html` from the same origin as the API, without `nosniff` or any sandbox. With bearer tokens that was a smaller problem (browsers do not attach them on their own); with a cookie session it would have been account takeover for anyone who opened the link.
- **Now:** anything a browser would execute or render as a page (html, htm, xhtml, js, mjs, css, xml, typescript, and every unknown text type) is served as `text/plain; charset=utf-8` (the source is shown); images stay images (png, jpeg, gif, webp, svg); json, markdown and yaml keep their types (a browser neither runs nor renders them); binaries are `application/octet-stream` with `Content-Disposition: attachment`. **Every** raw response carries `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox; default-src 'none'`: if anything is ever displayed as a document it has an opaque origin, with no scripts and no access to cookies or the API (this is what makes an SVG with script harmless).
- **Verified [ran]:** 3 real-server tests with hostile files in a pushed repository (html, htm, xhtml, js, mjs, css, xml, an extensionless file and `EVIL.HTML`): all served as plain text with the content unchanged, `nosniff` and the sandbox on every raw response incl. images, sensible types for images, json, markdown, yaml and binaries. **Run against the old handler all three tests fail** (so they guard the hole); the existing hurl blob test still passes.
- **Not covered here, by design:** the JSON blob and README responses carry the text as data; what the app does with that text is up to the app (point 4 above).

### 21.2 Serving the app and the security headers
`src/server/web.rs`. The app's files come from `web/dist/` **embedded in the binary** (`rust-embed`; read from disk in debug builds, so UI work needs no Rust rebuild) or, with `--web-dir DIR` / `web_dir`, from a directory. `web/dist/` is not committed (only a `.gitkeep`); CI and the Dockerfile will build it before `cargo build`.
- **Routing:** `/api/*`, `/git/*` and `/health` are never the app (an unknown one is a JSON 404). For GET/HEAD anything else is a file if there is one, else `index.html` so the app's router can handle the address (`/alice/r/tree/main`); a missing *file* (an address with an extension) is a real 404; other methods are 405. A binary or directory without an app answers `501` with a short "not built" text rather than pretending.
- **Caching:** build output under `assets/` (hashed names) is `public, max-age=31536000, immutable`; everything else, `index.html` included, is `no-cache`; strong `ETag` (SHA-256) with `If-None-Match` giving 304.
- **Headers on every response** (only filled in when the response has not set its own): `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, and a CSP. The **app's pages** get `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'` (no inline script, no `unsafe-inline`, no `unsafe-eval`); **everything else** (JSON, git, raw files, which keep their own sandbox) gets `default-src 'none'; frame-ancestors 'none'`. `Strict-Transport-Security` is added only when `public_base_url` is https (this server itself speaks plain http behind a proxy).
- **What can be read:** only plain relative paths of normal components below the app root. `..` and `.` segments, backslashes, colons (Windows drive prefixes and alternate data streams), NUL and empty paths are refused (checked segment by segment by hand, not through `std::path`, whose normalisation differs by platform), percent-escapes are not decoded (so `%2e%2e` is just a name that does not exist), and the resolved path of a directory-served file must stay inside the root after symlinks are followed.
- **Verified [ran]:** 7 real-server tests (app page with the right type, no-cache and a CSP without unsafe-inline/eval; hashed assets immutable; client-side addresses get the app, missing files and API/git paths are 404, JSON for the latter; ETag and 304, HEAD, 405 for POST/DELETE; 13 traversal attempts sent byte-for-byte over a raw socket, including encoded dots, encoded and backslash separators, a double slash and a symlink, against a secret file placed just outside the root: none leaks and only the app page ever answers 200; a directory without an app answers 501 and leaves the API alone; security headers on API, health, asset and app responses, the API's `default-src 'none'`, HSTS only for an https site) and 3 unit tests. **Negative controls:** without the "stays inside the root" check the symlink leaks the secret; without it *and* the clean-path check `/../secret.txt` leaks too; the test fails in both cases (the two layers are independent).
- **Not done:** no precompressed (gzip/brotli) assets yet; no `Content-Security-Policy-Report-Only` reporting; `Permissions-Policy` is not set (the app needs none, and WebAuthn is allowed for the page itself by default).

### 21.3 Cookie sessions and CSRF
`src/auth/web_session.rs` and `src/server/web_login.rs`. `POST /web/login` takes exactly what `/auth/login` takes (incl. `otp`) and `POST /web/passkey/finish` what `/auth/passkey/finish` takes; both call the **same core functions** (`login_core`, `passkey_login_core`), so rate limits, lockout, two-factor and passkey verification are not duplicated. The difference is delivery only: the response sets `girust_session` (`HttpOnly; SameSite=Strict; Path=/; Max-Age` = the session lifetime) and `girust_csrf` (same, readable) and returns `{user, expires_at, csrf_token}`; **the session token is not in the body**, so script in the page never sees it. On an https public URL the names become `__Host-girust_session` / `__Host-girust_csrf` with `Secure` (the prefix forbids a `Domain` and stops a sibling subdomain from planting a cookie). `POST /web/logout` deletes the token server-side and clears both cookies; `GET /web/csrf` replaces a lost CSRF cookie. Responses under `/api/` default to `Cache-Control: no-store`.
- **Where the cookie counts:** the REST extractors (`RequirePrincipal`, `RequireAuth`, `RequireAdmin`) and the content API's `OptionalAuth`, only when there is **no** `Authorization` header (a header always wins). **Never** for git or LFS (they have their own extraction, untouched), **never** for the bootstrap admin token. The login token, the two-factor token policy and everything else about the token are unchanged: a web session is an ordinary login session.
- **CSRF proof for changes made by cookie** (anything but GET/HEAD/OPTIONS): (1) `Sec-Fetch-Site`, if sent, must be `same-origin` or `none`; (2) `Origin`, if sent, must be this server (the `Host` header or the public URL's authority; `null`, a different host, a look-alike or a userinfo trick are refused); (3) the `X-CSRF-Token` header must equal the CSRF cookie (constant-time; at least 32 characters). Failure is `403` with `"code": "csrf_failed"`. Requests with an `Authorization` header need none of it, since a browser never adds that by itself. Layers (1) and (2) are independent of (3) on purpose: a request with the right token but a foreign origin is still refused.
- **Verified [ran]:** 9 real-server tests (cookie attributes and `Max-Age`, readable CSRF cookie, token absent from the body; cookie authenticates REST reads and the content API for a private repository, and every API response is `no-store`; the whole CSRF matrix: no, wrong, empty and right header; cross-site and same-site fetch metadata; foreign and `null` origins, none of which change anything, while same-origin requests do; bearer needs no CSRF and wins over a cookie, a junk cookie alone is 401; the cookie is refused by git and LFS for a private repository and the bootstrap admin token is not a session; logout needs the proof, clears both cookies and the token is dead server-side even as a bearer; two-factor and failures behave as for token logins and never set a cookie; CSRF refresh; https gives `__Host-`, `Secure`, no `Domain`, and the unprefixed cookie is not a session there), plus 1 passkey test (cookies, no token in the body, no cookie on a failed assertion) and 5 unit tests (parsing, attributes, token matching, origin and fetch metadata, safe methods). **Negative controls:** without the CSRF requirement the unproven change goes through; without the admin guard the admin token works as a cookie; without the `Origin` check, and separately without the fetch-metadata check, a request with a valid token from a foreign origin goes through; each fails its test.
- **Not done:** no idle timeout for sessions (they last `session_days`); no "sign out everywhere" button yet beyond the existing `DELETE /user/sessions`; the CSRF token is per login, not per request; `Origin` is not required when a browser omits it (older browsers on same-origin POST), which the token still covers.

### 21.4 The app, first slice (phase 1a)
`web/`: Svelte 5 + Vite + TypeScript, hand-written CSS (`src/app.css`, light and dark following the system unless chosen, visible focus rings, reduced-motion respected, usable at 360 px). Built to `web/dist` (hashed assets, **no inline script or style**, so it runs under the strict CSP); `build.rs` makes Cargo re-embed whenever `web/dist` changes. Production dependencies: only the Svelte runtime; everything else is a build or test tool (`NOTICE`).
- **Code:** `lib/api.ts` (same-origin `fetch` with the cookie; the CSRF header on changes; if the CSRF cookie was lost it fetches a new one **once** and retries once, never loops), `lib/router.svelte.ts` (History API; the server answers every unknown address with the app), `lib/routes.ts` (pure route table and `safeNext`, which only ever returns a path inside the app), `lib/session.svelte.ts`, `lib/theme.ts`. Pages: sign-in (password; then a code if the account has two-factor, with the recovery-code hint), the repositories list with create form, not-found. Everything a user typed is shown as text; there is no `{@html}` anywhere.
- **Found by the browser tests and fixed:** after signing in from `/login?next=/some/page` the user landed on `/` (two places navigated; the second re-read `next` from the already-changed URL), so the sign-in page no longer navigates and the one rule in `App.svelte` owns it. And a signed-out page load showed a "401" in the console; `GET /web/session` now always answers 200 (`{user: null}`) and clears a dead cookie.
- **Verified [ran]:** 14 unit tests (CSRF cookie parsing for both names and look-alikes; the client's header rules, error mapping, a non-JSON error, the one-retry rule, no loops, no retry for other 403s or for reads; the route table; `safeNext` against off-site, protocol-relative, backslash, `javascript:` and sign-in-loop targets; theme switching) and 11 tests in a **real Chromium** against a real server (signed-out visitors go to sign-in and the page loads with no CSP violation and no console error, with the app's CSP and `X-Frame-Options`; a wrong password sets no session; the session cookie is `HttpOnly`, `SameSite=Strict`, invisible to `document.cookie`, absent from web storage, and the CSRF cookie is readable; creating a repository, a duplicate being refused, and a description full of `<img onerror>` and `<script>` shown as text with nothing run; reload keeps the session; `next` survives sign-in and an off-site `next` goes to `/`; sign-out clears both cookies and the old cookie is dead server-side; two-factor asks for a code, refuses a wrong one and accepts the right one; the theme is remembered; no sideways scroll at 360 px; and the same sign-in against the **embedded** copy with no `--web-dir`, byte for byte the built files), plus 1 Rust test for `/web/session`. `svelte-check`: 0 errors, 0 warnings. A clean build from only the lockfile (`npm ci`) reproduces the bundle exactly. **Negative control:** rendering the description with `{@html}` makes the XSS test fail.
- **Not verified:** the Docker image build (no Docker daemon here; the steps it runs were done by hand: `npm ci`, `npm run build`, `cargo build --release --locked`, embedded serving); Firefox and Safari (only Chromium is tested); screen readers (labels, roles and focus order are tested only through Playwright's accessibility-based locators).
- **Not in this slice:** the passkey button (it comes with the passkey management page, so that it is tested end to end with a browser virtual authenticator), account settings (profile, password, sessions, two-factor, SSH keys, token protection), repository pages, admin screens. See the phases above.


### 21.5 Account settings (phase 1b)
`/settings` in the app, one page with sections: profile (email, display name), password (current + new twice; other login sessions end), two-factor (set up with the key shown as text and an `otpauth://` link, enable with a code, recovery codes shown once, replace, turn off, and the API-token protection switch), passkeys (add with the password, remove; the sign-in page gets a "Sign in with a passkey" button), SSH keys (add, list with fingerprint, remove) and login sessions (sign out all others). All of it uses the public API through the cookie session; errors from 4xx answers are shown as text.
- **Passkeys** use the browser's own JSON conversion (`PublicKeyCredential.parseCreationOptionsFromJSON` / `toJSON`), so there is no hand-written byte encoding; the button and form only appear when the browser has those functions. The server needs an https `public_base_url` (http only for `localhost`), otherwise it answers 501 and the app says so.
- **Verified [ran]:** browser tests against a real server: profile edit (HTML in the display name stays text), wrong then right password change with the other login's token dying, two-factor on with a wrong then right code, ten recovery codes shown once, a password-only API login refused while on and accepted after turning it off with a recovery code, SSH key add (junk and a private key refused, a real ed25519 key accepted with its SHA256 fingerprint) and remove, API token protection on/off (a plain API token gets 200, 403 while protected, 200 again; a wrong code changes nothing), and passkeys with a **Chromium virtual authenticator** on `localhost` (register, sign out, sign in with the passkey only, HttpOnly cookie, remove it, then it no longer signs in).
- **Not done:** no QR code for the authenticator key (text and link only; a QR library would be a new dependency); no rename or expiry editing for SSH keys in the UI; token (PAT) management has no UI because the API has no user-facing token endpoint besides login sessions; deploy keys come with the repository pages.

### 21.6 Repository pages, first slice (phase 2a)
Routes: `/:owner/:repo` (code), `/:owner/:repo/commits`, `/:owner/:repo/commit/:sha`. The branch/tag and the path ride in the query (`?ref=feature%2Fx&path=src/a.rs`) so a ref may contain `/` without confusing the router. The API addresses repositories by id, so `lib/repo.ts` finds the id by searching the namespaces and repository list the user can see (bounded to 20 pages); a repository that is missing and one that is private to someone else look the same (same message, as in the API).
- **Code page:** branch/tag picker, breadcrumbs, directory listing (folders first), file view with line numbers and a Raw link (the sandboxed `?raw=true` URL), "binary file" and "truncated" notices, README under the root listing, empty-repository page with the push commands. What a path is (file or directory) is read from its parent directory's listing, so the app never makes a request that is bound to fail.
- **Commits:** list with "Load more" (cursor), commit page with message, author, stats and the diff split per file with added/removed lines coloured.
- **Everything repository-controlled is text:** file contents, README, commit messages, descriptions. The README is shown as plain text for now (no Markdown rendering until a sanitiser is chosen and tested).
- **Verified [ran]:** 3 browser tests against a real server and a pushed repository (hostile README with `<img onerror>` and `<script>`, `evil.html`, a binary file, a branch named `feature/x`): listing and navigation, README and HTML files shown as source with nothing run (`window.__pwned` stays unset, no `img`), binary not dumped, a missing path message, switching to the slash branch and surviving a reload, no CSP violations; commit list, commit page with a `<script>` in the message shown as text and the diff's added line marked; empty repository, a missing repository and another user's private repository all give the same message. 3 unit tests for the address helpers and route table. **Negative control:** rendering the README with `{@html}` fails the hostile-content test.
- **Not done:** no Markdown rendering, syntax highlighting, blame, compare view, archive download, file history, search, repository settings, deploy keys or grants in the UI; the repository list is searched client-side (fine for personal use, a by-name API lookup would be better for big installs); other people's public repositories are only found if they are in the user's list.

### 21.7 Administration (phase 3, first slice)
`/admin`, with an **Admin** link in the header only for administrators (the server is what enforces it: an ordinary user's token gets 403 on every admin route, and the page just says so). Users: list with Admin / Disabled / Locked badges, create (username, email, password, administrator), disable and enable (disabling revokes every session and token), make or remove admin, unlock a locked account; no buttons on your own account (the API refuses removing your own admin rights anyway). Audit log: the newest 50 entries (method, path, status, actor, time) with "Load more".
- **Verified [ran]:** browser tests against a real server: an ordinary user sees no Admin link, gets "Administrators only." and a 403 from the API; an administrator creates a user (an invalid name is refused), disables them (their password login then gives 401), enables them again, makes them an administrator, and sees those `PATCH /api/v1/admin/users/...` calls in the audit log attributed to the administrator.
- **Not done:** namespaces, grants, repository administration, limits overview, reset-two-factor button (the CLI and API have it), per-actor audit filter.

### 21.8 Markdown rendering (decision 2026-12-03)
**Chosen: render and sanitise on the server in Rust** (`src/markdown.rs`: `pulldown-cmark` 0.13 to parse, `ammonia` 4 to sanitise), not in the browser. Reasons: the app keeps only the Svelte runtime as a production dependency and its strict CSP; the security boundary lives in one place that `cargo test` covers; issues and pull-request comments will reuse it. Rejected: `marked` + DOMPurify (well audited, but two production JS dependencies and the boundary in the browser) and rendering to Svelte nodes (no sanitiser needed, but a parser dependency plus a lot of hand-written code).
- **Two independent layers:** (1) the parser turns every piece of raw HTML in the Markdown into escaped text, rewrites links and images, and drops links with a scheme other than http, https, mailto (or a relative path or `#anchor`); (2) `ammonia` filters the generated HTML with an allowlist (adds `rel="noopener noreferrer nofollow"`, only inert disabled checkboxes, no scripts, handlers, styles or iframes).
- **Policy:** remote images are never loaded (a README must not track its viewers): they become a link to the image. Relative links go to the app (`/owner/repo?ref=…&path=…`, resolved from the document's own directory, a path that climbs out of the repository is dropped); relative images use the sandboxed `?raw=true` URL. Input over 512 KiB, truncated or binary files, and non-Markdown names (`.md .markdown .mdown .mkd`) are not rendered (the app shows the text). Footnotes and heading anchors are off, tables, strikethrough and task lists on. No syntax highlighting.
- **API:** `GET …/readme?render=html` and `GET …/blob/{ref}/{path}?render=html` add an `html` field (the original `content` stays). Access rules are unchanged (the render option cannot widen them). The app puts only this field in with `{@html}`, never anything else; the file view has a Show source / Show rendered toggle.
- **Verified [ran]:** 12 unit tests (author HTML as text for script, img onerror, iframe, style, svg and anchor tags; nine dangerous link forms incl. `javascript:` in mixed case, with a newline or leading spaces, `data:`, `vbscript:`, `file:`, `//host`, backslashes, autolink and reference-style; external link attributes; relative links; links and images that climb out of the repository; an odd ref name escaped; remote images never loaded; images from the raw URL; inert task checkboxes and a hand-written input that stays text; code blocks escaped; 2000 nested quotes, 500 nested lists, 5000 emphasis marks and 20000 brackets on a 2 MiB stack), 4 real-server tests (hostile README rendered safely with working in-repository links, a file in a subdirectory resolves from its own directory, nothing rendered unless asked or for `.txt`, anonymous and stranger access unchanged for private repositories, public ones render anonymously) and a Chromium test (rendered heading and table, the `javascript:` link is only text, no request ever goes to the remote image host, the repository's own SVG loads as an image and its script does not run, in-repository links navigate, `onmouseover` stripped from a guide, Show source). **Negative controls:** with the parser's HTML-to-text step off, 2 unit tests fail while `ammonia` alone still strips the markup; with `ammonia` off, only the `rel` check fails (the parser layer alone already stops every XSS case in the tests), so the layers really are independent; with **both** off the Chromium test fails.
- **Not done:** syntax highlighting, heading anchors and a table of contents, footnotes, math, Mermaid, emoji shortcodes, autolinking of bare URLs and `#123` references (issues do not exist yet).

### 21.9 Phones
Target: the app is usable on a phone, and the user tests it from theirs (`serve --host 0.0.0.0`, then `http://LAN-IP:PORT`; see the README). The server needed no change: pages, the cookie session and the CSRF check (which compares `Origin` with the `Host` header) all work on a LAN IP over plain http, and the cookies are only `Secure` when `public_base_url` is https. **Passkeys do not work on a plain-http LAN address** (a browser rule, not ours).
- **Layout fixes found by looking at screenshots in an emulated phone:** the header wrapped into a row of 24 px links (now two tidy rows, every target at least 44 px, also on desktop); README tables collapsed to one letter per line at 320 px (cells no longer shrink, the table scrolls inside its box); audit-log rows pushed the page wider than the screen (rows wrap); checkboxes and file-list rows were small tap targets; empty-state boxes were too tall inside cards. On touch screens (`pointer: coarse`) buttons and inputs are at least 44 px tall and inputs use 16 px text, which stops iOS from zooming in when a field is focused. Added `theme-color` for the browser bar (light and dark).
- **Verified [ran]:** `e2e/mobile.test.mjs` in Chromium with a Pixel 7, an iPhone SE and a 320 px wide phone: for home, settings, a repository with long names and wide code, a file, a long-named file, a README with a wide table, commits and admin, the page never scrolls sideways (code blocks and tables scroll inside themselves), and every button, select, checkbox label and standalone link is at least 40 px tall; the viewport allows pinch zoom. Plus a manual check that sign-in works against the real server by its LAN address.
- **Firefox (the user only uses Firefox-based browsers):** the whole browser suite also runs in Firefox 157 (`BROWSER=firefox npm run e2e`, 24 of 25 tests; Firefox cannot emulate a mobile device, so the phone tests use phone-sized windows with touch and a Firefox-for-Android user agent). Only the passkey test is Chromium-only, because Playwright's fake authenticator is a Chromium DevTools feature: **passkeys in Firefox have no automated test** (the code uses the standard JSON helpers, which Firefox has had since 119).
- **Not verified:** a real phone (Firefox for Android on hardware), the on-screen keyboard covering fields, landscape layouts, very old browsers. The file-list folder and file icons are emoji, which depend on the phone's font (they showed as empty boxes in the headless test browser).

### 21.10 Personal access tokens (found missing on 2026-12-04)
**Why:** git over http only accepts the user name `x-token` plus an API token (an account password does not work), and only an admin could mint tokens, through the API. A user with a fresh account could not push at all. Now `GET/POST /user/tokens` and `DELETE /user/tokens/{id}` (`src/server/user_tokens.rs`, migration 10 `token_names`): a named token that acts with its owner's permissions, expiry 1 to 3650 days or none, at most 50 per user, **the secret is returned once** (only a hash is stored), the list never shows secrets, login sessions are not listed and cannot be revoked here, other users' tokens answer 404, and creating one while two-factor is on needs a signed-in session (a plain API token gets `session_required`, like SSH keys). The settings page has an Access tokens section; an empty repository's page explains the user name, the token and the `master` vs `main` branch pitfall.
- **Verified [ran]:** 3 real-server tests (make a token and use it as a bearer token and to `git push` with `x-token`; the list names it, records use, never shows the secret; a login session cannot be revoked as a token; revoking ends REST and git access at once; tokens are invisible and undeletable for other users; names and expiry validated, nothing made on a refusal; the 50-token cap) and 2 browser tests (generate, copy-once display, the token really pushes from `git`, the secret is gone after "I have saved it" and a reload, revoke stops pushes; a plain API token is refused with 403 `session_required` when two-factor is on).
- **Not done:** repository-scoped or read-only personal tokens (deploy keys cover the single-repository case), renaming a token, an admin view of other users' tokens. The clipboard button only appears on https or localhost (browsers hide the clipboard API on plain-http LAN addresses; the token sits in a select-on-focus box there).

### 21.11 The interface rework (2026-12-14): a code-forge feel, with a public face
**Direction (the user's):** GitHub/Gitea in feel, own details, "not so absent". Done as a design system plus new pages; nothing is copied from either project (own tokens, own icons, own layout code).
- **Design system** (`web/src/app.css`): tokens for light and dark (system by default, switchable from the user menu), a dark header, bordered boxes with header bars, buttons (default / primary / danger / small), badges and counters, tab navigation with icons, dropdown menus, avatars (a steady colour per name, no external images), a hand-drawn icon set (`lib/icons.ts`, no emoji, no third-party icons), rendered-Markdown styles, a numbered two-column diff, 44 px touch targets and 16 px inputs on touch screens **and** on windows narrower than 40 rem.
- **Shell:** header with a global search (goes to Explore), a "+" menu, a user menu (profile, repositories, settings, administration, theme, sign out), a footer. **The public face:** a signed-out visitor gets a start page and can use Explore, profiles and public repositories; only settings, administration and "new repository" ask for a sign-in (and bring the visitor back afterwards). This is what a public instance needs; there is still no self-service sign-up (accounts are made by an administrator).
- **Pages:** dashboard (your repositories with a filter, what is new on the server), Explore (search, paging), New repository (owner, visibility with explanations), profile (`/:name`), repository (header with tabs; branch/tag menu with filter; breadcrumbs; the newest commit of the directory; a file list with each entry's last commit message and age; README in a titled box; an About sidebar with description, visibility, owner, last push, size, clone address with copy, and branch and tag counts; a Code menu with the clone address and ZIP / tar.gz downloads; empty-repository quick setup that explains `git branch -M main` and where to get a token), file view (line numbers you can link to with `#L12`, Raw, Copy, History, Preview/Code toggle for Markdown), commits (grouped by day, copy hash, browse files at a commit), commit page (parents, full hash, per-file collapsible diff with old and new line numbers, `lib/diff.ts`), branches and tags, repository settings (rename, description, visibility with a confirmation step, deploy keys, delete by typing the name), account settings with a side navigation (profile, password and security, sessions, SSH keys, access tokens), administration (users, audit log).
- **Server additions for it** (`src/server/discovery.rs`, all visible exactly as the content API would show them; a private repository is a plain 404 like a missing one): `GET /lookup/{owner}/{name}` (the repository, its owner, what the viewer may do, whether it is empty, the default branch, branch and tag counts), `GET /profiles/{name}`, `GET /explore/repos?q=&cursor=` (public repositories by recent activity, searchable by name, description or owner, LIKE wildcards escaped) and `?last_commit=true` on tree listings (one history walk, topological order so commits in the same second are still ordered correctly, bounded to 3000 commits).
- **CSP lesson:** the app's CSP forbids inline styles, so a static `style="…"` attribute in a template is silently dropped. The first version of the new pages had 54 of them; they became utility classes, and `npm run check` now runs `scripts/check-no-inline-style.mjs`, which fails on any new one (Svelte's `style:` directive is fine: it uses the CSSOM). The mobile browser test also fails on any CSP violation on any page.
- **Verified [ran]:** 5 real-server tests for the new endpoints (visibility rules, a private repository identical to a missing one, case-insensitive names, no email leaked, profiles, explore ordering, search, wildcard and injection text as plain text, paging of 35 repositories without repeats or gaps, last commit per file including a directory and a subdirectory), unit tests for the diff parser, time and size formatting and the route table, and 31 browser tests in Chromium / 30 in Firefox (everything above, signed-out browsing, private repositories hidden from Explore and profiles, the settings flows, and every page at phone sizes with no sideways scrolling, 40 px touch targets and no CSP violation).
- **Not done:** syntax highlighting; a per-repository grants/collaborators screen (the API for it is admin-only for now); admin namespaces and grants; issues and pull requests; self-service sign-up; avatars from uploaded pictures; keyboard shortcuts; real-device checks.

### 21.12 Viewer polish (2026-12-14, later)
- **Syntax highlighting** (`web/src/lib/highlight.ts`, no dependency): a lexer for Rust, JS/TS, Python, C/C++, Go, Java/Kotlin, shell, SQL, CSS, TOML/INI, YAML, JSON, HTML/XML/SVG/Svelte, Lua, Ruby and PHP (by extension or well-known file name). It produces tokens that the page renders as Svelte text nodes, never as HTML, so file text cannot become markup. Files over 300 000 characters stay plain. The rule that matters is tested for every language, on fixed hostile samples and on random text: **the tokens joined are exactly the input**.
- **Pictures:** PNG, JPEG, GIF, WebP, AVIF, BMP and ICO are shown as images; SVG is shown as an image with a Preview / Code toggle (so its script can never run). Images load from the sandboxed `?raw=true` URL.
- **Go to file:** a button and the `t` key open a finder; `GET /repos/{id}/search?q=&ref=&mode=files` is a case-insensitive substring match over file paths (wildcards are plain characters), best first: a match at the start of the file name, then anywhere in the name, then in a directory name, then shorter paths (bounded at 200 000 entries visited). The old glob behaviour of the endpoint is unchanged without `mode`.
- **Small things:** `/` focuses the search box (not while typing in a field; the key hint shows on desktop only), every page sets the browser tab's title, the tab titles of repository pages are short (`owner/name`, `file · owner/name`).
- **Verified [ran]:** 58 unit tests (the tokenizer by language, the invariant, titles, file kinds), 1 more real-server test (ranking, case, wildcards as text, limit, glob unchanged, private repositories), 1 more browser test (token classes in a Rust file, markup-looking text in comments and strings stays text, a JSON key differs from its value, PNG shown as an image, SVG as an image with its script not run and a Code view, `t` opens the finder with the focus in its box, no-match message, picking a result, `t` typed into a field does nothing, `/` focuses the search, tab titles). 32 browser tests pass in Chromium and 31 in Firefox.
- **Not done:** highlighting in diffs and in Markdown code blocks (those come from the server), per-language fine points (a lexer, not a parser), a dark/light check on a real screen.

### 21.13 Sign-up (2026-12-14)
**Two modes, one setting:** `signup = "closed"` (default: only administrators create accounts) or `"open"` (like a public forge: anyone registers with a username, an email and a password). Set it in `server.toml`, with `GIRUST_SIGNUP`, or with `girust serve --signup open` (flag beats environment beats file; a bad value stops the server). The mode is shown to administrators on the Admin page and to clients by `GET /api/v1/instance` (`{signup_open}`), which is how the app decides whether to show "Sign up" in the header, on the start page and on the sign-in page.
- **Endpoints** (`src/server/signup.rs`): `POST /auth/register` makes the account and answers with it (sign in separately); `POST /web/register` makes it and signs the browser in with the same HttpOnly cookies as `/web/login` (no token in the body). Closed: 403 with `code: signup_disabled`. Both go through the same `create_user_core` as an administrator-made account (name rules, reserved names, password policy, unique username and email, case-insensitively); a typed capital letter in the username is lowercased rather than refused. There is no `is_admin` field, so nobody can make themselves an administrator by registering. The user can sign in with the username **or the email**.
- **Email is not verified yet** (by decision): the account is created with `email_verified = false`. The mail machinery (verification and reset tokens, SMTP) exists, so requiring verification later is a policy switch, not new plumbing.
- **Abuse limits** (`[limits]`): every attempt, valid or not, counts against `signups_per_hour_per_client` (default 5; so invalid requests cannot be used to burn CPU on password hashing) and the whole server has a daily cap `signups_per_day` (default 500, 0 = none). Over the limit: 429 with `Retry-After`. Per-client means the real client address (`--trusted-proxy` for a reverse proxy).
- **Verified [ran]:** unit tests for the mode parser and the new limits (env, toml, validation, the documented variables); 7 real-server tests (closed by default and nothing is created; open: an ordinary non-admin account, `is_admin` in the request ignored, nothing secret in the response, sign-in by username and by email, wrong password refused; every refusal of the shared rules including duplicates in capitals, reserved and malformed names, bad email, short password, long display name, missing fields; the web form's cookies; the hourly limit counting invalid attempts; the daily cap; mode from the environment and the flag beating it) and 4 browser tests in Chromium and Firefox (the whole sign-up flow including a mismatch and a reserved name, signed in at once, creating a repository, signing out and back in with the email, duplicates and a weak password explained, nothing offered when closed, the admin page showing the mode, no CSP violations).
- **Not done:** email verification, a "sign-up requires an invitation or admin approval" mode, CAPTCHA or other bot checks beyond the rate limits, deleting your own account, username changes.

### 21.14 Email confirmation and password reset in the app (2026-12-15)
**Policy** (`email_verification = "off" | "optional" | "required"`, or `GIRUST_EMAIL_VERIFICATION`, or `--email-verification`): `off` (default) never mails anyone; `optional` mails a confirmation link at sign-up and whenever the address changes, the account works meanwhile and the app shows a banner; `required` keeps a **new** account from signing in (password **and** passkey) until the address is confirmed. Anything but `off` makes the server **refuse to start** unless `[smtp]` (or `mail_outbox_dir`, for testing) is configured. **Administrators are exempt** from `required`, so switching it on cannot lock you out; an administrator can also vouch for an address (`email_verified` when creating a user, or `PATCH /admin/users/{id}` with `email_verified: true`; the Admin page has the checkbox, defaulting to on, and a "Confirm email of …" button).
- **What the mails contain:** a link to the web app (`/verify-email?token=…`, `/reset-password?token=…`) when `public_base_url` is set, else the API instructions; the `Token:` line stays for scripts. Tokens are 256 random bits, single use, bound to the address they were sent to (a link for the old address stops working when the address changes), stored only as a hash, and limited to 5 mails per account and purpose per hour. The pages remove the token from the address bar as soon as they read it.
- **Not signed in yet?** With `required`, the right password gets 403 `email_not_verified` (a wrong password or unknown name still gets the usual uniform 401, so this says nothing to someone who does not know the password) and the sign-in page offers "Send the link again" (`POST /auth/verify-email/resend` with login and password, same rate budget and uniform failure as a login). Signing up under `required` makes the account and mails the link but creates no session ("check your inbox" panel).
- **Pages:** `/verify-email`, `/forgot-password` (always the same answer, whether or not the address exists), `/reset-password`, the "Forgot your password?" link (shown only when the server can send mail, which `GET /instance` reports), the unconfirmed-address banner, an email status line on the profile page. `verify-email`, `forgot-password` and `reset-password` are reserved account names.
- **Verified [ran]:** unit tests (mode parser, token extraction from the address bar); 8 real-server tests (off: no mail; optional: link in the mail, account works, a changed address is unconfirmed and the OLD link stops working, single use; required: 403 coded refusal vs uniform 401, no cookies from the web form, resend needs the password and tells strangers nothing, hourly mail cap, administrators exempt and vouching, reset mail has the link; the server refuses to start without mail; `noindex`); 1 passkey test (a passkey does not get around `required`); 4 browser tests (sign-up under `required` with the mailbox read from the real outbox, resend, confirm, spent link; forgot-password end to end with an unknown address getting the same answer and no mail; admin vouching and the unconfirmed administrator; optional mode with banner, confirmation in the same session, changed address). 40 browser tests pass in Chromium, 39 in Firefox.
- **Not verified:** delivery through a real SMTP provider (only a fake server and the file outbox have been used; run `girust admin test-mail` against yours, and set up SPF/DKIM at the provider so mail is not filtered as spam).
- **Also added:** `noindex = true` (or `--noindex`) sends `X-Robots-Tag: noindex, nofollow` and serves `Disallow: /` at `/robots.txt` (by default crawlers are only kept out of `/api/` and `/git/`).

### 21.15 HTTPS and a hardened accept loop (2026-12-15)
`axum::serve` was replaced by `src/server/listener.rs`: a hyper accept loop used for plain HTTP and HTTPS alike, with a **header read timeout** (slow-loris; also the TLS handshake limit; bodies are not timed so long pushes are fine), a **global connection cap** (accepting pauses when it is full), HTTP/1.1 + HTTP/2 (ALPN), and a graceful stop (stop accepting, let requests in flight finish; the existing shutdown tests pass unchanged). **TLS** (`[tls]` or `--tls-cert/--tls-key`, rustls with the ring provider, TLS 1.2 and 1.3): the PEM files are loaded at start (a bad file or a key that does not match stops the server with the reason), then re-read when their size or modification time changes (`reload_check_secs`, default 300, or `GIRUST_TLS_RELOAD_SECS`) and on SIGHUP; a replacement that fails to load is logged and the old certificate keeps serving. TLS needs an https `public_base_url` (checked at start): that is what makes cookies `Secure` and `__Host-`, HSTS, links in mail and passkeys right. An optional `http_redirect_port` answers every request on a plain port with a 308 to the same path on `public_base_url` (taken from the configuration, never from the `Host` header). New limits: `header_read_timeout_secs` (30), `max_connections` (10000). `docs/DEPLOY.md` is the operator's guide (TLS by girust or by Caddy/nginx, the systemd unit, certbot hook, checklist).
- **Verified [ran]:** 9 real-server tests (HTTPS with a self-signed certificate: the app, the API, HSTS, `Secure`/`__Host-`/HttpOnly cookies, plain http refused on the https port, an untrusted certificate refused; HTTP/2 and HTTP/1.1 negotiated by ALPN, and an HTTP/2 request with curl; a renewed certificate served without a restart, a garbage file and a mismatched key both refused with the working certificate kept; the redirect incl. a forged Host header, POST kept as POST, query preserved; nine misconfigurations each stop the server with a reason; a 12 MB git push and clone over https byte-identical; an unfinished request header cut off after the limit while other requests are served; a stalled TLS handshake dropped; the connection cap holds a third client until a slot frees) and a browser test in Chromium and Firefox over https (sign-in with the prefixed Secure cookies, a CSRF-checked change, sign-out, no CSP violation, no mixed content). All earlier suites that use the server (git over http, content, config, shutdown, accounts, signup, passkeys) pass through the new loop.
- **Not done / untested:** automatic certificate issuance (ACME) by girust itself; client certificates; OCSP stapling; per-address connection limits for the web listener (only the global cap); HTTP/3; behaviour under a real internet-facing load or a real certificate authority; a real mail provider.

### 21.16 Backups, load protection, sharing (2026-12-15, "stable enough to host")
**Backup, restore, check** (`src/cli/backup.rs`): `girust admin backup --out FILE.tar.gz` writes one archive (mode 0600, written to a temporary name and renamed when complete, never overwriting) holding a `VACUUM INTO` snapshot of the database (consistent while the server writes), every repository **refs before objects** (objects are only ever added, so each ref in the copy points at objects that are in the copy), LFS objects (`--no-lfs` leaves them out; unfinished uploads and `*.lock` files never go in), `secret.key`, the SSH host key, the bootstrap token, and a manifest with the database checksum. `restore --in FILE --data-dir DIR` refuses to touch an existing data directory, extracts into a staging directory, allows only the known names (no absolute paths, `..`, links or special files), checks the manifest format, the database checksum, SQLite's integrity check and that the backup is not from a newer schema, sets 0600 on the secrets and only then moves it into place (a failure leaves nothing behind). `check [--git]` runs SQLite's integrity and foreign-key checks, compares repository records with the files on disk (damaged repository = error; missing or orphaned = warning), warns about key files readable by others, and with `--git` runs `git fsck --connectivity-only` on each repository.
**Load protection** (`src/server/loadguard.rs`, `src/server/guards.rs`; all limits in `[limits]`): per-client request limits on `/api` and `/git` (anonymous 600/min and total 3000/min by default; LFS object transfers count only against the total; behind a proxy `trusted_proxies` is needed and the server warns when it looks missing); concurrency caps with a bounded wait then `503 Retry-After` for git fetch/push (also over SSH), archives and heavy history work (diffs, blame, file history, `last_commit` listings, searches), the heavy work running in `block_in_place` so it cannot stall the other requests on its worker thread; an API call time limit (default 120 s, body included, `408`) so a client sending a body a byte at a time cannot hold a connection; and a free-disk check (default 512 MiB, `507`, reads and sign-in unaffected) in front of pushes, LFS uploads, content writes and repository creation. **A real flaw fixed on the way:** the archive endpoint built the whole archive in memory (`git archive … .output()` and then gzip in Rust), so one anonymous request for a big repository could exhaust RAM; it now streams `git archive` (native `tar.gz`) with a slot, a deadline and `kill_on_drop`.
**Sharing** (`src/server/collaborators.rs`): `GET /repos/{id}/collaborators`, `PUT/DELETE …/{username}` with roles `read`, `write`, `admin` (the existing permission bits; stored as the single bit, which implies the lower ones). Only a repository administrator can list, add, change or remove; anyone can remove themselves; the owner cannot be added; unknown or disabled users and bad roles are refused; at most 100 per repository; a repository the caller cannot read is a plain 404; changes need a session while two-factor is on; no email addresses in any answer. The repository settings page has the Collaborators section, and a shared repository appears on the collaborator's dashboard.
- **Verified [ran]:** unit tests (the archive-member path check, the new limits' environment variables and validation); backup tests with a real server (a 3 MiB file and history, two-factor enabled, LFS objects, **12 pushes landing during the backup**, then the restored server: the same password and two-factor secret sign in, the clone is byte-identical and `git fsck --full` is clean, the archive is mode 0600 and no temporary files remain, never overwrites, refuses a non-empty target); damaged, cut, junk, path-traversal, absolute-path, unknown-name, wrong-checksum and newer-schema archives all refused with nothing left behind; `check` finds a damaged database, warns about leftovers and open key files and exits non-zero only for real errors; 7 load tests (anonymous vs total limits per client, forged `X-Forwarded-For` ignored unless the proxy is trusted, 40 MiB archives complete and valid as ZIP and tar.gz, **a second archive is turned away while the first, unread, download holds the only slot (which only holds if the archive is streamed)**, slots are given back after clones, pushes and 12 simultaneous heavy listings, writes refused with a clear 507 when the disk is "full" while reads continue, a body sent one byte at a time is cut off with 408); 2 sharing tests with real git (read cannot push, write can, admin can share further, strangers see nothing, leaving works, removal really ends access, validation) and a browser test of the whole flow.
- **Not done / untested:** a scheduled in-process backup (use the timer in `docs/DEPLOY.md`); backups to remote storage; a per-user (not per-address) request limit; "leave this repository" in the web UI (the API has it); sharing by namespace/organisation in the UI; real internet load.

### 21.17 Language bars, issues and pull requests (2026-12-17)
**Language bar** (`src/server/content/languages.rs`, `GET /repos/{id}/languages?ref=`): every file of the tree at a ref is classified by file name or extension (about 50 languages; extension-less scripts by their `#!` line, read only for files under 256 KiB) and summed by **blob size taken from the object header** (content is never loaded for counted files). Prose and data (Markdown, JSON, TOML, YAML, text), lockfiles, minified files, files over 1 MiB and vendored or build directories (`node_modules`, `vendor`, `target`, `dist`, ...) are ignored. A tree id is content-addressed, so the result is cached by it (512 entries). It runs behind the heavy-work slot like the other history walks, and the repository page fills the bar in without blocking.
**Issues and pull requests** (migration 11; `src/server/tracker.rs`, `tracker_git.rs`, `src/store` `issues`/`issue_comments`): one number sequence per repository (`#7` is an issue or a pull request, never both); the number is `MAX+1` inside an immediate transaction with a `UNIQUE(repo_id, number)` backstop. The timeline is one table: comments plus the events `closed`, `reopened`, `merged`. Authors are stored as a user id **without a foreign key** so that deleting an account never deletes a discussion (it shows as `ghost`).
- **Who may do what.** Read: anyone who can read the repository. Open an issue or comment: any signed-in user who can read it. Edit or close: the author or someone with write access. Edit or delete a comment: its author or a repository administrator. Open, reopen or merge a pull request: write access. There are **no forks**, so a pull request is always between two branches of the same repository, and only people who can push have branches. Repo-scoped tokens are honoured (read for taking part, write for pull request actions).
- **Text.** Stored as written (title up to 200 characters on one line, text up to 64 KiB, no NUL), rendered on the way out by the same `markdown` module as READMEs: author HTML becomes text and remote images are never loaded. A user may write 60 issues, pull requests and comments per hour (a count in the database, so it survives restarts and needs no memory).
- **Merging** (`tracker_git.rs`): exact `refs/heads/NAME` lookups only; the merge is computed in memory with libgit2 (`merge_commits`), conflicts are reported (409 `merge_conflict`) and change nothing, the commit is written, and the base branch is moved with a **compare-and-swap on its old value** (`reference_matching`), so a push that lands in between is never overwritten (409, nothing merged). Methods: merge commit (two parents) and squash (one parent, the pull request title and description as the message). The commit identity is `username <username@users.noreply.girust>`: an account's real email is never written into history. Optional deletion of the head branch afterwards (never the base or the default branch). The base and head commits are recorded when a request is closed or merged, so its diff and commit list still work after the branch is gone.
- **Web**: list pages with search and open/closed counts, new issue and new pull request forms (the latter shows how far ahead the head is), a thread page (description, comments with edit and two-step delete, events, comment-and-close), and for pull requests the Conversation, Commits and Files changed tabs plus a merge box that says why a merge is blocked. The repository tabs show the open counts (`open_issues`, `open_pulls` in `/lookup`).
- **Verified [ran]:** unit tests for the git side (clean merge has two parents, squash has one, conflicts reported and nothing moved, nothing-to-merge, missing branches, hostile branch names); 4 HTTP tests with real `git` (permissions for anonymous, stranger, reader, writer, author and administrator, hostile text, validation, the hourly limit, private repositories, merge and squash really landing in a fresh clone with the no-reply identity, the branch deleted and the merged diff still available, conflicts blocking a merge and leaving `main` untouched, close and reopen); a Firefox and Chromium end-to-end test of the whole flow; the full browser suites in both browsers.
- **Not done:** milestones, reviews and review comments on lines, rebase merging, `#123` links and mentions, notifications and email, webhooks, locking, reactions, issue templates, closing issues from commit messages, protected branches, a "Markdown preview" tab in the editors, moderation tools. Repository access errors still differ slightly by caller (401 for anonymous on a private repository id, 403 for a signed-in stranger) as in the rest of the content API; the by-name `/lookup` endpoint is the one that hides existence.

### 21.18 Labels and assignees (2026-12-18)

- **Tables** (migration 12): `labels` (per repository, case-insensitive unique name, `#rrggbb` colour, description), `issue_labels`, `issue_assignees` (user ids, no foreign key, like authors). Deleting a label removes it from every thread.
- **Rules.** Anyone who can read may see them; creating, editing, deleting labels and applying labels or assignees needs write access. Caps: 200 labels per repository, 20 labels and 10 assignees per thread. Assignees must exist, be active and be able to read the repository. `POST /repos/{id}/labels/defaults` adds the usual eight (existing names are kept). Every new repository (API, first push, fork) starts with those eight, and migration 17 gave them to existing repositories that had no labels. **Who may label a thread** is a per-repository rule (`repo_tracker_settings.label_policy`, migration 18, `GET/PUT /repos/{id}/label-policy`, admin to change): `author` (default) lets the opener label their own thread, at creation (`labels` in the create body) and afterwards, besides people with write access; `writers` limits it to write access. Creating or deleting labels, and assignees, always need write access. `rights.can_label` tells the page.
- **API:** `GET/POST /repos/{id}/labels`, `PATCH/DELETE /repos/{id}/labels/{label_id}`, `GET /repos/{id}/assignable`, `PUT /repos/{id}/{issues|pulls}/{n}/labels` (`{labels:[names]}`) and `.../assignees` (`{users:[names]}`); lists take `?label=` and `?assignee=`; `rights.can_triage` tells the page whether to show the pickers.
- **Web:** coloured chips (text colour chosen by contrast, `lib/labels.ts`), a labels page, label and assignee pickers in a thread sidebar, filter chips on the lists.
- **Not done:** label changes do not appear in the timeline (its `event` CHECK would need a table rebuild).

### 21.19 Forks (2026-12-18)

- **A fork** (`POST /repos/{id}/forks`, `server/forks.rs`) is `git clone --bare --no-local` of the reachable history into the caller's namespace (optionally another they can write), with the `origin` remote removed. It is public if the original is, private otherwise. Needs read access to the original (a private one looks missing, 404), namespace write, a free name, the disk guard, the storage limit and the repository limit. `repo_forks(repo_id, parent_id)` records the parent (NULL if the parent is deleted; the fork keeps working).
- **Pull requests from a fork.** `head_repo` names the fork; it must descend from the base repository and the caller must be able to push to it. The head branch is fetched into the base repository as `refs/pull/N/head` (never as a branch), re-fetched whenever the request is viewed, reopened or merged, and compared and merged from there. A fork or branch that has been deleted leaves the last fetched state readable but not mergeable. Merging never deletes a branch in someone's fork.
- **Web:** Fork button and count in the repository header, "forked from" line, a fork page (name) and a forks list, and the new pull request form offers the viewer's forks as the head (readers without a fork are pointed to forking).
- **Not done:** syncing a fork with its original; moving a fork between owners; forks of forks are allowed but only the direct parent chain (8 deep) is checked.

### 21.20 `#123` references and `@mentions` (2026-12-18)

- In issue, pull request and comment text (not READMEs: `Links.threads`) `#123` becomes a link to that number in the same repository and `@name` a link to `/name`. Only where the character before is not part of a word (`me@example.org`, `a#1` stay text), never inside code, inside an existing link, or after a backslash (`\#12` is how an author says "not a reference"); numbers are 1 to 9 digits. The link is built from digits or an encoded account name only, then goes through the same ammonia pass as everything else.
- `#N` always points at `/issues/N`; the thread page follows it to `/pulls/N` when N is a pull request (and the other way round).
- A mention links without checking that the account exists; the profile page says so if not. Notifications for mentions come with the notifications step.

### 21.21 Notifications (2026-12-18)

- **Table** (migration 14): one row per person and thread (`UNIQUE(user_id, issue_id)`); a new event updates it and makes it unread again, keeping the strongest reason (mention > assigned > author > owner > participating). A person keeps their newest 1000. `user_settings.notify_email` (off by default).
- **Who is told** (`server/notifications.rs`): people `@mentioned` in the text of the event (same rules as the links: not in code, links or after a backslash), the assignees, the author, earlier commenters and, for a new thread, the owner of the repository's namespace. Events: a thread is opened, a comment, closed/reopened, merged; being newly assigned tells only the newly assigned. Never the person who did it, never anyone who cannot read the repository (checked when it is recorded and again when listing, so withdrawn access hides queued items), at most 50 people per event. Collaborators who were not otherwise involved are not told about new threads (a deliberate choice against noise; "watching" is not built).
- **Reading:** opening a thread marks its notification read; `GET /notifications[?unread=true&page=n]`, `GET /notifications/count`, `POST /notifications/read-all`, `POST /notifications/{id}/read`, `GET/PUT /notifications/settings`.
- **Email:** only when the account turned it on, the address is verified, the server has a mailer and a public base URL, the thread just turned unread, and the person has had fewer than 20 notifications in the last hour. The body is a sentence and a link, never the text others wrote.
- **Web:** a bell with the unread count (refreshed on every page change and once a minute while the tab is visible), a notifications page (unread filter, mark all read, load more), and a Notifications tab in Settings.
- **Not done:** watching/unwatching a repository or thread, muting, grouping by repository, push or browser notifications.

### 21.22 Reviews (2026-12-18)

- **Tables** (migration 15): `pull_reviews` (verdict `approved` / `changes_requested` / `commented`, body, the head commit the reviewer was looking at) and `review_comments` (path, side `old`/`new`, line, body). A review and its line comments are sent together and never edited or deleted.
- **Rules.** Any signed-in reader may review (`POST /repos/{id}/pulls/{n}/reviews`). The author may only comment, not approve or ask for changes; a verdict needs the pull request to be open; changes-requested and comment-only reviews need text or line comments; at most 50 line comments of 8 KiB each. Reviews count toward the 60 posts per hour. Text goes through the same renderer as comments (`@mentions` notify).
- **Standing.** The merge box lists who approved and who asked for changes, from each person's latest verdict and only for people who can write to the repository (a reader's verdict shows in the discussion but does not count). A review is marked outdated when the branch has moved since. Whether anything blocks a merge is up to the branch protection rules (21.26); without a rule the box only warns.
- **Web:** a Review form on the conversation tab, a `+` on every line of the Files tab (always visible on touch screens) collecting pending line comments that go out with the review, line comments shown under their line, and review entries in the timeline.
- **Not done:** editing or deleting reviews and line comments, replies to line comments, multi-line ranges, dismissing a review, dismissing a review, suggested changes. Line comments are not checked against the diff (one for a line that is not there is kept and shown in the review, but not under a line).

### 21.23 Webhooks (2026-12-18)

- **Tables** (migration 16): `webhooks` (URL, secret sealed with the server key under the context `webhook:<id>` and included in `admin reseal-secrets`, events, active) and `webhook_deliveries` (status or error, duration; the newest 50 per webhook; request bodies are not kept). At most 20 webhooks per repository.
- **Managing** (`/repos/{id}/hooks[/{hook}[/deliveries|/ping]]`) needs repository admin. The secret is write-only (`has_secret` only). Events: `push`, `issues`, `pull_request`, `issue_comment`, `pull_request_review` (plus a manual `ping`).
- **Requests:** `POST` of JSON with `X-Girust-Event`, `X-Girust-Delivery` and, if a secret is set, `X-Girust-Signature-256: sha256=<hex HMAC-SHA256 of the body>` (checked against the RFC 4231 vector). One attempt, 10 s, no retries, no redirects followed, at most 16 in flight server-wide, sent in the background so a slow receiver never slows a request.
- **Not a way into the private network.** Only `http`/`https`, no credentials in the URL. The server resolves the host itself and every address must be public (loopback, private, link-local incl. cloud metadata, CGNAT, documentation, multicast, reserved, and IPv4 hidden in IPv6-mapped/NAT64/6to4 forms are all refused), then connects to *that* address (pinned), so a DNS answer that changes between check and use cannot redirect it. Literal private addresses are refused when the hook is saved; names are checked at every delivery. `webhooks_allow_private = 1` (`GIRUST_WEBHOOKS_ALLOW_PRIVATE`) lifts this for an operator who wants to call LAN services.
- **Payloads:** the thread (number, title, body, state, author, labels, assignees, URL, branches for pull requests), the actor as `sender`, the repository (`full_name`, `private`, URL from `public_base_url`), and per event a `comment` / `review` / `merge_commit`. A push compares branch and tag tips before and after (HTTP and SSH; skipped entirely when no hook wants pushes) and lists each created, updated or deleted ref with up to 20 new commits.
- **Web:** a Webhooks section in the repository settings (add, send test, turn off, deliveries, remove).
- **Verified [ran]:** unit tests for the address rules, URL rules and the signature; HTTP tests with a real receiver (signature, event selection, push with real git, redirects not followed, failures logged, private targets refused, limits and permissions); a Firefox and Chromium flow.
- **Not done:** retries and redelivery, per-hook secrets rotation UI beyond replacing it, payload formats of other forges (no GitHub-compatible mode), organisation-wide or system-wide hooks, hooks for labels, forks and releases.

### 21.24 First-run setup (2026-12-18)

- **Start.** `girust serve` on a data directory with no `.admin_token` runs the same steps as `girust admin init --non-interactive` (database, bootstrap admin token) instead of refusing. At start-up, when no account exists (`has_any_user`, the `user_accounts` view), the log says to open the address in a browser and where the token is, and `AppState.account_exists` is false.
- **Setup.** `GET /api/v1/instance` carries `setup_needed` (plus `public_url`, `https`, `mail`). While it is true the web app sends every address to `/setup`, a four-step page (token, administrator, sign-up policy, review) that ends with a checklist of what is still open (HTTPS, mail, sign-up, backups). `POST /api/v1/setup {token, username, email, password, display_name, signup, email_verification}` checks that the token is the **admin** bootstrap token (rate limited with the login limiters; a wrong token counts as a failed login), then under `setup_lock` re-checks that no account exists, validates the policy, makes the administrator (email counted as confirmed), saves the policy, and signs the browser in with the same cookies as `/web/login`. It answers 409 `already_set_up` afterwards, even to the token holder, so it cannot add a second administrator. `setup` is a reserved account name.
- **Stored settings.** Migration 19, `instance_settings(key, value)`, holds `signup` and `email_verification`. They are applied at start-up after the configuration and **win over** `server.toml`, `GIRUST_SIGNUP` and `--signup`. `AppState.signup_open` and `email_verification` are atomics read through methods, so a change applies at once. `GET/PUT /api/v1/admin/instance` (admin, audited like other admin writes) changes them later; the Admin page has a Sign-up box. Email confirmation can only be chosen when a mailer is configured.
- **Tests.** `tests/setup.rs` (token proof, mistakes leave the server set-up-able, one administrator only, persistence across a restart, `serve` preparing an empty directory) and `web/e2e/setup.test.mjs`.

### 21.25 Moderation (2026-12-19)

- **Reports.** `POST /api/v1/reports {kind, repo_id | username, number?, reason, details}` files a report about a repository (`repo`), an issue or pull request (`issue`) or a person (`user`). Reasons: spam, abuse, illegal, malware, copyright, other (`other` needs details; details are at most 2000 characters). Only a signed-in, active person can report; only what they can read (anything else is a 404, so a private repository stays invisible); never themselves or their own repository. The same person reporting the same thing again gets the existing report back, and at most 20 reports can be open per person (`LimitExceeded` → 403). `label` (`owner/name#3`, `@name`) and `path` are fixed at filing time. A report is deleted with the repository, issue or person it is about (foreign keys, migration 20).
- **Queue.** `GET /admin/reports?status=open|actioned|dismissed|all` (with the open count), `POST /admin/reports/{id}/resolve {status: actioned|dismissed, note}` (409 when already closed). Admin routes are audited by the existing middleware.
- **Takedown.** `POST /admin/repos/{id}/takedown {reason}` inserts a `repo_takedowns` row; `DELETE` removes it. `Repo.taken_down` is read in every repository query (an `EXISTS` column). `check_repo_permission` returns false for a taken-down repository **even for its owner**, and every place that treats a public repository as readable without a grant uses `Repo::publicly_readable()` (`public && !taken_down`): the content API, smart HTTP and SSH git, issues and pull requests, forks, collaborators, discovery. So reads, clones, pushes, the tracker, forks and LFS are all refused, and a refused git request looks like a missing repository. Explore and search leave it out in SQL; the profile page drops it through the read check. `GET /lookup/{owner}/{name}` answers 404 to everyone except the owner and administrators, who get the record with `takedown {reason, taken_at}` (`taken_by` only for administrators) and no rights, which the web app shows as a notice. The owner cannot lift it. The data is kept; restoring is `DELETE`. `DELETE /admin/repos/{id}` deletes a repository and its files outright (the owner's own delete needs repository admin, which a takedown removes).
- **Suspension.** An account is suspended with `PATCH /admin/users/{id} {is_active: false, suspend_reason}` (the existing disable: sessions and tokens are revoked). The reason is kept in `user_suspensions` and shown on sign-in **only** to someone who gives the right password (`403 account_suspended`); a wrong password still gets the plain "wrong login", so nothing leaks about whether the account exists. Enabling the account removes the reason.
- **Web.** A Report button (repository header, issue/pull header, profile) opens a small form; the Admin page has the queue (take the repository down, suspend, mark handled, dismiss, each with a note) and a list of disabled repositories (restore, delete); administrators also get Take down / Restore on the repository page; the owner sees why on a disabled repository.
- **Not done.** No email to administrators about new reports, no appeal flow, no hiding of a single comment, no reporting of individual comments, no automatic action after N reports, and suspending a person does not hide their public repositories (take them down one by one).
- **Tests.** `tests/moderation.rs` (the whole flow, over HTTP and real `git clone` and `git push`) and `web/e2e/moderation.test.mjs`.

### 21.26 Branch protection (2026-12-31)

- **Rules.** Table `branch_protections` (migration 21): per repository a `pattern` (`main`, `release/*` = one path level, `**` = anything, `?`), `restrict_pushes` (changes only by pull request), `block_force_push`, `block_deletion` (both default on), `required_approvals` (0-10), `dismiss_stale` (an approval of an older head stops counting), `block_changes_requested`, `enforce_admins`. Several rules can match a branch; the strictest of each wins (`protection::effective`). `GET /repos/{id}/branch-protection` (write access), `PUT` (admin; the same pattern replaces its rule) and `DELETE /repos/{id}/branch-protection/{rule}`; at most 50 rules a repository.
- **Who is exempt.** A repository administrator (the owner, or an admin collaborator) unless the rule says `enforce_admins`. Merging a pull request is never a direct push.
- **Pushes (HTTP and SSH).** The server builds the list of rules that apply to *this pusher* (none for an exempt administrator) and starts `git receive-pack` with `core.hooksPath` pointing at `<data_dir>/hooks` (written on demand) and the rules in `GIRUST_PROTECT`. The hook there is a two-line `sh` script that runs `girust hook pre-receive` (`src/hook.rs`, a hidden subcommand that does no logging set-up), which reads git's `old new ref` lines, refuses direct updates on `restrict_pushes`, deletion on `block_deletion` and non-fast-forwards on `block_force_push` (`git merge-base --is-ancestor`, which can see the quarantined new objects), and prints why (the pusher sees it as `remote: girust: ...`). Only `refs/heads/*` is looked at; tags are free. The binary path is taken from `current_exe()` (a trailing ` (deleted)` is stripped) so the hook needs the girust binary to exist at that path, and git needs `sh` (on Windows it comes with Git for Windows; **untested there**).
- **Commits through the API** (file put/delete, upload, multi-file commit, creating, moving or deleting a branch) go through `protection::guard` (`403`, code `branch_protected`).
- **Merging.** `merge_gate` in `tracker.rs`: approvals count when they come from people with write access (not the author), and, with `dismiss_stale`, only when given on the current head; an open "changes requested" blocks when `block_changes_requested`. `POST .../merge` answers `409` code `merge_blocked` with the reason; an administrator (unless `enforce_admins`) may merge anyway, the notification then says so. The pull request page has `merge_gate` (`required_approvals`, `approvals`, `outdated_approvals`, `changes_requested_by`, `blocked`, `can_bypass`). A head branch under a rule that forbids deletion is not deleted after the merge.
- **Web.** Repository settings has the rule list and form; the pull request page shows why a merge is blocked, hides the merge button, and offers "Merge anyway" to an administrator.
- **Not done.** Required status checks (there is no CI integration), restricting who may merge, a list of people allowed to push, dismissing a single review, marking the bypass in the timeline, and protection on forks' branches (a fork has its own rules). Web file edits on a protected branch are refused rather than turned into a pull request.
- **Tests.** `tests/protection.rs` (real `git push` over HTTP: restricted, force, delete, tag, administrator, `enforce_admins`; the API; approvals, stale approvals, changes requested, bypass), `tests/ssh.rs::branch_protection_applies_to_pushes_over_ssh`, unit tests in `protection.rs` and `hook.rs`, and `web/e2e/protection.test.mjs`.
