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

Keep girust on plain HTTP on localhost, set the public address, and tell it which proxy to believe:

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

First run: `girust admin init --data-dir /var/lib/girust` (prints the bootstrap admin token once), create your own
account on the Admin page or with `girust admin`, and keep the bootstrap token somewhere safe.

## 4. Before you open it to the world

- [ ] DNS: an `A` (and `AAAA`) record for the subdomain; ports 80 and 443 forwarded to the machine.
- [ ] `https://git.example.org` loads with a valid certificate; `http://…` redirects to it.
- [ ] Sign in; check the cookie names start with `__Host-` and are `Secure` (browser developer tools).
- [ ] `signup` is what you want. `closed` is the safe default.
- [ ] Mail works (`girust admin test-mail`), if you use confirmation or resets.
- [ ] A **backup** of the data directory exists and you have tried restoring it (see below).
- [ ] Only the ports you mean to expose are open (SSH git is off unless you set `ssh_port`).
- [ ] You know how to read the log: `journalctl -u girust`.
- [ ] If you host content that may be unlawful or unwelcome where you live or where your host is: that is
      your responsibility. girust has no moderation tooling yet (repository-level "report" or takedown
      features do not exist; you can disable an account or delete a repository from the Admin page / API).

## 5. Backups and upgrades

* **Everything is in the data directory** (`--data-dir`): the SQLite database (`girust.db`, WAL files),
  the bare git repositories under `repos/`, LFS objects, and the keys (`secret.key`, the SSH host key,
  `.admin_token`). Stop the service (or use SQLite's online backup for the database) and copy the directory.
  Keep `secret.key` with the database: it seals the two-factor secrets.
* **Upgrading:** build or download the new binary, restart. The database is migrated forward
  automatically and a copy (`girust.db.pre-migration-N.bak`) is taken first. Migrations only go forward:
  keep the backup if you may want to go back.
* Repositories are ordinary bare git repositories: if girust is ever gone, `git clone` from the files works.

## 6. What this does not protect against (yet)

No web application firewall, no intrusion detection, no account-takeover alerts beyond the "password
changed" email, no audit of non-admin actions, no automatic certificate issuance. The server has been
tested hard (see `docs/ARCHITECTURE.md` for what was run) but has had **no independent security review**; treat
a public instance accordingly: keep it updated, keep signup closed or confirmed, watch the log.
