# Hosting girust on a subdomain

This is the checklist for running girust on the internet, for example at `https://git.example.org`.
Everything below is something the server does or checks; what could not be tested here (a real mail
provider, a real certificate authority, a real internet-facing machine) is marked **untested**.

## 1. Pick how HTTPS is done

girust speaks plain HTTP by default. For the internet you need HTTPS, one of two ways.

### A. girust does TLS itself (fewest moving parts)

```toml
# /etc/girust/server.toml
host = "0.0.0.0"
port = 443
public_base_url = "https://git.example.org"      # must be https when [tls] is set

[tls]
cert_file = "/etc/girust/tls/fullchain.pem"
key_file  = "/etc/girust/tls/privkey.pem"
http_redirect_port = 80                           # optional: port 80 only redirects to https
```

* HTTP/2 and HTTP/1.1 (TLS 1.2 and 1.3). The certificate and key are re-read **when the files change**
  (checked every `reload_check_secs`, default 300) and on `SIGHUP`, so a renewal needs no restart. A
  replacement that does not load (garbage, or a key that does not match) is refused and logged; the old
  certificate keeps being served.
* The redirect on port 80 sends every request to the same path on `public_base_url`. It never trusts the
  request's `Host` header, so it cannot be made to redirect elsewhere.
* Binding ports 80 and 443 needs privileges: give the service `AmbientCapabilities=CAP_NET_BIND_SERVICE`
  (see the unit below) or run on high ports and forward them.
* Getting a certificate: girust does **not** talk to Let's Encrypt itself yet. Use `certbot` or `acme.sh`
  and copy the result where girust can read it (the files under `/etc/letsencrypt/live` are root-only):

  ```sh
  # /etc/letsencrypt/renewal-hooks/deploy/girust.sh   (chmod +x)
  install -m 0640 -o root -g girust "$RENEWED_LINEAGE/fullchain.pem" /etc/girust/tls/fullchain.pem
  install -m 0640 -o root -g girust "$RENEWED_LINEAGE/privkey.pem"   /etc/girust/tls/privkey.pem
  # girust notices the change itself; this just makes it immediate:
  systemctl kill -s HUP girust.service
  ```

  First certificate, with port 80 free: `certbot certonly --standalone -d git.example.org` (stop girust's
  port-80 redirect while you do it, or use `--webroot`/DNS validation instead).

### B. A reverse proxy does TLS (Caddy, nginx, Traefik)

Keep girust on plain HTTP on localhost (it listens on all addresses by default, so set `host` below), set the public address, and tell it which proxy to believe:

```toml
host = "127.0.0.1"
port = 8080
public_base_url = "https://git.example.org"
trusted_proxies = ["127.0.0.1"]       # or --trusted-proxy 127.0.0.1
```

Caddy (certificates are automatic):

```
git.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

nginx (needs these for git pushes and LFS to work and to rate-limit the real client):

```nginx
server {
    listen 443 ssl http2;
    server_name git.example.org;
    # ssl_certificate / ssl_certificate_key ...
    client_max_body_size 0;                 # pushes can be large (girust has its own limit)
    proxy_request_buffering off;            # stream pushes instead of spooling them to disk
    proxy_buffering off;
    proxy_read_timeout 3600s;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;   # replaces any value the client sent
    }
}
```

Without `trusted_proxies`, every client looks like the proxy and the per-address rate limits (logins,
sign-ups) would apply to everyone at once. With it set, only an `X-Forwarded-For` from the proxy is
believed.

Either way, `public_base_url` being `https://…` is what makes cookies `Secure` and `__Host-` prefixed,
turns on HSTS, builds https links in emails and enables passkeys.

## 2. The server file

```toml
public_base_url = "https://git.example.org"
signup = "closed"                 # "open" lets anyone register (see below)
email_verification = "optional"   # off | optional | required (needs [smtp])
noindex = false                   # true: ask search engines to stay away (robots.txt + X-Robots-Tag)

[smtp]
host = "smtp.provider.example"
port = 587
tls = "starttls"                  # starttls (587) | tls (465) | none
username = "girust@example.org"
from = "girust <noreply@example.org>"
# the password: GIRUST_SMTP_PASSWORD in the environment, not in this file
```

* **Mail** is needed for password resets and email confirmation. Test it with
  `girust admin test-mail you@example.org`. **Untested against a real provider** (only a fake SMTP
  server); set up SPF and DKIM at the provider, or the mail will land in spam.
* **Sign-up:** `closed` (administrators create accounts) or `open`. With `open`, also choose
  `email_verification = "required"` unless you want unconfirmed addresses; per-address and per-day limits
  apply (`signups_per_hour_per_client`, `signups_per_day`). Administrators are exempt from
  `required`, and an administrator can confirm an address by hand on the Admin page.
* **Webhooks** call URLs that repository admins choose, so by default the server refuses any address
  on a private network (loopback, LAN, link-local, cloud metadata). To let webhooks reach a service on
  your LAN or this machine, set `webhooks_allow_private = 1` (`GIRUST_WEBHOOKS_ALLOW_PRIVATE=1`); do that
  only if every repository admin on the instance is trusted. Webhook secrets are sealed with the same key
  as two-factor secrets and follow `rotate-secret-key` / `reseal-secrets`.
* **Connection limits:** `header_read_timeout_secs` (default 30) disconnects clients that are too slow
  to send a request (slow-loris) or finish a TLS handshake; `max_connections` (default 10000) is a
  cap on open connections. Request bodies are not timed, so long pushes are fine.
* All settings and their environment variables are listed in `server.toml.example`.

## 3. A service that survives reboots

```ini
# /etc/systemd/system/girust.service
[Unit]
Description=girust git forge
After=network-online.target
Wants=network-online.target

[Service]
User=girust
Group=girust
ExecStart=/usr/local/bin/girust serve --config /etc/girust/server.toml
Restart=on-failure
RestartSec=2
# port 80/443 without root:
AmbientCapabilities=CAP_NET_BIND_SERVICE
# the secrets stay out of the file:
EnvironmentFile=-/etc/girust/secrets.env     # GIRUST_SMTP_PASSWORD=...  (chmod 600)
# hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/girust
StateDirectory=girust

[Install]
WantedBy=multi-user.target
```

First run: start the service and open the server's address in a browser. A server with no accounts shows a
**setup** (also at `/setup`): you paste the bootstrap admin token (printed in the start-up log, and kept in
`<data_dir>/.admin_token`; `girust serve` creates the database and the token itself on the first start), make
your administrator account, and choose whether sign-up is closed or open and whether email addresses are
confirmed. The setup page disappears once an account exists, and it cannot be used to make a second
administrator. Keep the bootstrap token somewhere safe: it is the one credential that works without any
account. (`girust admin init` still works if you prefer to prepare the data directory yourself.)

The sign-up and email-confirmation choices are stored in the database and **win over** `server.toml`,
`GIRUST_SIGNUP` and `--signup` once they have been saved; change them later on the Admin page. Everything else
(HTTPS, mail, ports, limits) stays in `server.toml`, and the setup's last page shows which of those are still
open.

## 4. Before you open it to the world

- [ ] DNS: an `A` (and `AAAA`) record for the subdomain; ports 80 and 443 forwarded to the machine.
- [ ] `https://git.example.org` loads with a valid certificate; `http://…` redirects to it.
- [ ] Sign in; check the cookie names start with `__Host-` and are `Secure` (browser developer tools).
- [ ] `signup` is what you want. `closed` is the safe default.
- [ ] Mail works (`girust admin test-mail`), if you use confirmation or resets.
- [ ] A **backup** exists (`girust admin backup`), a copy is **off this machine**, and you have tried a restore.
- [ ] `girust admin check --data-dir …` is clean; `trusted_proxies` is set if you use a reverse proxy.
- [ ] Only the ports you mean to expose are open (SSH git is off unless you set `ssh_port`).
- [ ] You know how to read the log: `journalctl -u girust`.
- [ ] If you host content that may be unlawful or unwelcome where you live or where your host is: that is
      your responsibility. girust has no moderation tooling yet (repository-level "report" or takedown
      features do not exist; you can disable an account or delete a repository from the Admin page / API).

## 5. Backups, checks and upgrades

```sh
# a consistent backup, safe while the server is running (one .tar.gz, readable by its owner only)
girust admin backup --data-dir /var/lib/girust --out /backups/girust-$(date +%F).tar.gz

# restore into a NEW (or empty) directory; it never overwrites an existing data directory
girust admin restore --in /backups/girust-2026-12-15.tar.gz --data-dir /var/lib/girust-restored

# look for trouble: database integrity, missing or damaged repository files, key file permissions
girust admin check --data-dir /var/lib/girust          # add --git to run `git fsck` on every repository
```

* **What a backup contains:** a snapshot of the SQLite database (taken with `VACUUM INTO`, which is
  consistent while the server writes), every repository, LFS objects (leave them out with `--no-lfs`), the key
  that seals two-factor secrets (`secret.key`), the SSH host key and the bootstrap admin token. **The file contains
  secrets** (password hashes, the sealing key, the admin token): keep it as private as the data directory.
  A key that comes from `GIRUST_SECRET_KEY` instead of the file is not in the backup; keep it yourself.
* **Consistency:** each repository is copied with its refs before its objects, so every ref in the backup
  points at objects that are also in it. A push that lands during the backup may be missing from it. The
  database snapshot and the repositories are taken a moment apart, so back up when it is quiet if you can.
* **Restore is checked:** the archive's database must match its checksum and pass SQLite's integrity check, the
  archive may only contain the expected names (no `..`, no absolute paths, no links), and a backup from a newer
  girust is refused. Nothing is placed in the target until all of that passed.
* **Try a restore before you need one:** restore into a scratch directory, start a second server on it
  (`girust serve --data-dir … --port 8081`), sign in and clone something.
* **Schedule it** (systemd timer, daily, keep the last 14):

  ```ini
  # /etc/systemd/system/girust-backup.service
  [Service]
  Type=oneshot
  User=girust
  ExecStart=/bin/sh -c 'girust admin backup --data-dir /var/lib/girust --out /var/backups/girust/girust-$(date +%%F).tar.gz && find /var/backups/girust -name "girust-*.tar.gz" -mtime +14 -delete'
  # /etc/systemd/system/girust-backup.timer
  [Timer]
  OnCalendar=daily
  Persistent=true
  [Install]
  WantedBy=timers.target
  ```

  Copy the backups **off the machine** too (another disk, another host); a backup next to the data does not
  survive the disk.
* **Upgrading:** build or download the new binary, restart. The database is migrated forward automatically and
  a copy (`girust.db.pre-migration-N.bak`) is taken first. Migrations only go forward: keep a backup if you may
  want to go back.
* Repositories are ordinary bare git repositories: if girust is ever gone, `git clone` from the files works.

## 5b. Staying up under load

The server protects itself so that visitors and scrapers cannot take it down (all in `[limits]`, see
`server.toml.example`):

* **Per-client request limits** on `/api` and `/git`: `anonymous_requests_per_minute` (default 600, requests
  without credentials) and `requests_per_minute` (default 3000, everything). Over the limit: `429` with
  `Retry-After`. Git LFS object transfers only count against the total. **Behind a reverse proxy you must set
  `trusted_proxies`**, or every visitor looks like the proxy and shares one allowance (the server warns at
  start-up when it looks like this).
* **Caps on expensive work:** `max_concurrent_git` (fetches and pushes), `max_concurrent_archives` (ZIP/tar.gz),
  `max_concurrent_heavy` (history, diff, blame and search). A request that cannot get a place within 10 seconds
  gets `503` with `Retry-After`. Archives are streamed, never built in memory, and stop when the client leaves.
* **Slow clients:** `header_read_timeout_secs` (a request header or a TLS handshake that takes longer is
  dropped), `api_call_timeout_secs` (an ordinary API call, body included, that takes longer gets `408`), and
  `max_connections`.
* **A nearly full disk:** below `min_free_disk_mb` (default 512) pushes, uploads and new repositories are refused
  with `507` and a clear message, so the database is never left half-written; reading and signing in go on. The
  hourly maintenance logs a warning when less than 2 GiB are free.

## 5c. Sharing repositories

On a repository's Settings page the owner (or any admin of that repository) can add collaborators by username
with a role: **read** (see and clone), **write** (also push) or **admin** (also change settings and share it).
Collaborators see the repository on their dashboard; a private repository stays invisible to everyone else (it
looks exactly like a missing one). Anyone can leave a repository they were given through the API
(`DELETE /api/v1/repos/{id}/collaborators/{their username}`).

## 5d. Moderation

Signed-in people can report a repository, an issue or pull request, or a person (the Report button).
Administrators see the queue on the Admin page, and can switch a repository off (a *takedown*: nobody can read
or push to it, the owner included, and the owner is shown the reason), restore it, delete it, or suspend an
account with a reason. There is **no email** when a report arrives, so look at the Admin page now and then.
If you open sign-up on a public instance, read this section of `docs/ARCHITECTURE.md` (21.25) first: there is no
appeal flow, no hiding of a single comment, and suspending someone does not hide their public repositories.

## 5e. Branch protection

Repository administrators set rules on the repository's settings page. Pushes are checked by a git hook that is
the girust binary itself (`girust hook pre-receive`, called by git; the script is written to `<data_dir>/hooks`),
so **keep the binary at the same path while the server runs** (the update script replaces it and restarts). The
hook needs `sh`, which Git for Windows brings. Administrators of the repository are exempt unless a rule says
`enforce_admins`.

## 6. What this does not protect against (yet)

No web application firewall, no intrusion detection, no account-takeover alerts beyond the "password
changed" email, no audit of non-admin actions, no automatic certificate issuance, no per-user (as opposed to
per-address) limits and no abuse reporting. The server has been
tested hard (see `docs/ARCHITECTURE.md` for what was run) but has had **no independent security review**; treat
a public instance accordingly: keep it updated, keep signup closed or confirmed, watch the log.
