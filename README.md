# girust

A self-hostable Git forge written in Rust, in the spirit of Gitea and Forgejo.

> **Status: early development.** It is a working git server today (smart HTTP, LFS, REST API,
> namespaces, tokens, permissions). It is **not** yet a full forge: there is no web UI, no
> human accounts or SSH, and no issues or pull requests. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
> for the plan and [the progress log](docs/ARCHITECTURE.md#11-progress-log-code-in-forge-work-forge-a-local-fork-repo-with-no-remote).

## Where it comes from

girust started as a fork of [bantamhq/cutman](https://github.com/bantamhq/cutman) (MIT), a lightweight
git server. Cutman's original README is kept in [docs/cutman-README.md](docs/cutman-README.md).
Third-party code and ideas used in the project are listed in [NOTICE](NOTICE).

## What works now

- Git over HTTP: clone, fetch, push (streamed, with a configurable size limit), protocol v2, push-to-create
- Git LFS
- Namespaces (personal and shared), nestable folders, repo tags
- API tokens (SHA-256 stored, optionally scoped to one repository) and allow/deny permission bits
  at namespace and repository level
- REST API with an [OpenAPI spec](openapi.yaml): repos, content (commits, trees, blobs, blame, diff,
  compare, archive, README, search, uploads)
- Command line tool and an admin CLI
- SQLite storage with a versioned migration system

## Build and run

```bash
cargo build --release
./target/release/girust admin init --data-dir ./data --non-interactive   # prints an admin token once
./target/release/girust serve --data-dir ./data --port 8080
```

Requires a recent stable Rust toolchain and the `git` binary on `PATH` (girust runs `git upload-pack` /
`git receive-pack` for the wire protocol).

Environment settings: `GIRUST_MAX_PUSH_BYTES` (default 1 GiB, `0` = unlimited) and
`GIRUST_GIT_TIMEOUT_SECS` (default 3600) for git requests. Docker: see the [Dockerfile](Dockerfile).

## Tests

```bash
cargo test --release
```

The REST API tests drive [hurl](https://hurl.dev) and are **skipped silently** if `hurl` is not installed;
install it to run them.

## Licence

MIT for now, and it may change to a more copyleft licence later; read [LICENSE](LICENSE) for the details.
