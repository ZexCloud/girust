#!/usr/bin/env python3
"""Upgrade check: data written by an OLD girust binary must be read (and extended) by a NEW one.

    OLD_GIRUST=/path/to/old/girust python3 scripts/upgrade_check.py [NEW_GIRUST]

It creates realistic data with the old binary (accounts, a login session, an API token and an SSH
key with expiries, two-factor, a lockout, audit entries, a repository), then starts the new binary
on the same data directory and checks that all of it still works and that new rows sit correctly
next to old ones. Built for the chrono -> jiff change (timestamps are stored as text), and meant
to be reused for any later change to what is stored. Needs Python 3 only; uses a temporary
directory and ports 18081-18083.
"""
import tempfile
import base64, hashlib, hmac, json, os, shutil, struct, subprocess, sys, time, urllib.request, urllib.error, sqlite3

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD = os.environ.get("OLD_GIRUST") or sys.exit("set OLD_GIRUST to the old binary")
NEW = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "target/release/girust")
DATA = os.path.join(tempfile.mkdtemp(prefix="girust-upgrade-"), "data")
PW = "correct horse battery"
checks = []

def check(name, ok, detail=""):
    checks.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""))

def call(base, method, path, token=None, body=None):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Content-Type", "application/json")
    if token: req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read(); return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw.decode()

def totp(secret_b32, step_offset=0):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    step = int(time.time()) // 30 + step_offset
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 0xF
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7FFFFFFF) % 10**6)

def start(binary, port):
    p = subprocess.Popen([binary, "serve", "--data-dir", DATA, "--host", "127.0.0.1", "--port", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(base + "/health", timeout=1); return p, base
        except Exception: time.sleep(0.2)
    raise SystemExit("server did not start")

subprocess.run([OLD, "admin", "init", "--data-dir", DATA, "--non-interactive"], check=True, capture_output=True)
admin = open(f"{DATA}/.admin_token").read().strip()

# ---------------------------------------------------------------- created by the OLD (chrono) binary
p, base = start(OLD, 18081)
for name in ("alice", "bob"):
    st, _ = call(base, "POST", "/api/v1/admin/users", admin, {"username": name, "email": f"{name}@example.org", "password": PW})
    assert st == 201, st
_, r = call(base, "POST", "/api/v1/auth/login", None, {"login": "alice", "password": PW})
alice = r["data"]["token"]; alice_principal = r["data"]["user"]["principal_id"]
st, r = call(base, "POST", f"/api/v1/admin/principals/{alice_principal}/tokens", admin, {"description": "ci", "expires_in_seconds": 7 * 86400})
pat = r["data"]["token"]
pub = open(os.path.join(ROOT, "tests/fixtures/ssh/ed.pub")).read()
st, r = call(base, "POST", "/api/v1/user/keys", alice, {"key": pub, "expires_at": "2030-01-01T00:00:00Z"})
assert st == 201, (st, r)
st, r = call(base, "POST", "/api/v1/repos", alice, {"name": "kept"}); assert st == 201
repo_id = r["data"]["id"]
st, r = call(base, "POST", "/api/v1/user/2fa/setup", alice, {"password": PW}); secret = r["data"]["secret"]
st, r = call(base, "POST", "/api/v1/user/2fa/enable", alice, {"code": totp(secret, -1), "keep_existing_credentials": True}); assert st == 200, (st, r)
for _ in range(10):
    call(base, "POST", "/api/v1/auth/login", None, {"login": "bob", "password": "wrong wrong wrong"})
st, _ = call(base, "POST", "/api/v1/auth/login", None, {"login": "bob", "password": PW})
assert st == 401, "bob should be locked under the old binary"
# a mail-less one-time token row and a passkey-free state is enough; audit rows came from the admin calls above
p.terminate(); p.wait()

db = sqlite3.connect(f"{DATA}/girust.db")
samples = {
 "tokens.created_at": db.execute("select created_at from tokens limit 1").fetchone()[0],
 "tokens.expires_at": db.execute("select expires_at from tokens where expires_at is not null limit 1").fetchone()[0],
 "users.locked_until": db.execute("select locked_until from users where locked_until is not null").fetchone()[0],
 "audit_log.at": db.execute("select at from audit_log order by id limit 1").fetchone()[0],
 "ssh_keys.expires_at": db.execute("select expires_at from ssh_keys").fetchone()[0],
}
db.close()
print("old-format samples written by the chrono binary:")
for k, v in samples.items(): print(f"   {k:22} {v}")
check("the old binary wrote the old format (+00:00)", all(v.endswith("+00:00") or v.endswith("Z") for v in samples.values()))
check("...and at least some rows are '+00:00' (so this test exercises the legacy path)", any(v.endswith("+00:00") for v in samples.values()))

# ---------------------------------------------------------------- read and extended by the NEW (jiff) binary
p, base = start(NEW, 18082)
st, r = call(base, "GET", "/api/v1/user", alice); check("old login session still valid", st == 200, st)
st, r = call(base, "GET", "/api/v1/user", pat); check("old API token (with expiry) still valid", st == 200, (st, r))
st, r = call(base, "GET", "/api/v1/user/sessions", alice)
check("sessions list shows created_at/expires_at from old rows", st == 200 and r["data"][0]["created_at"] and r["data"][0]["expires_at"], r)
st, r = call(base, "GET", "/api/v1/user/keys", alice)
k = r["data"][0] if st == 200 else {}
check("SSH key expiry read from an old row, not expired", k.get("expires_at", "").startswith("2030-01-01") and k.get("expired") is False, k)
st, r = call(base, "POST", "/api/v1/auth/login", None, {"login": "alice", "password": PW, "otp": totp(secret, 0)})
check("password + TOTP login works on old rows", st == 200, (st, r))
st, r = call(base, "POST", "/api/v1/auth/login", None, {"login": "bob", "password": PW})
check("lockout recorded by the old binary (locked_until) is still honoured", st == 401, st)
st, r = call(base, "GET", "/api/v1/admin/audit?limit=100", admin)
rows = r["data"] if st == 200 else []
ats = [e["at"] for e in rows]
check("audit entries written by the old binary are listed, newest first", st == 200 and len(rows) == 3 and ats == sorted(ats, reverse=True), ats[:3])
st, r = call(base, "GET", "/api/v1/user", alice); 
check("created_at of an old user is returned as RFC 3339", st == 200 and r["data"]["created_at"].endswith("Z"), r["data"].get("created_at") if st == 200 else r)

# new rows next to old ones
st, r = call(base, "POST", "/api/v1/admin/users", admin, {"username": "carol", "email": "carol@example.org", "password": PW}); check("new account created", st == 201, (st, r))
st, r = call(base, "POST", "/api/v1/auth/login", None, {"login": "carol", "password": PW}); carol = r["data"]["token"]
st, r = call(base, "GET", "/api/v1/user/sessions", carol); check("new session lists", st == 200 and r["data"][0]["created_at"], r)
st, r = call(base, "GET", "/api/v1/admin/audit?limit=100", admin)
ats2 = [e["at"] for e in r["data"]]
check("audit order still newest first with old and new rows mixed", ats2 == sorted(ats2, reverse=True), ats2[:4])
p.terminate(); p.wait()

# unlock bob with the new CLI (writes timestamps), then log in
subprocess.run([NEW, "admin", "user", "unlock", "bob", "--data-dir", DATA], check=True, capture_output=True)
p, base = start(NEW, 18083)
st, r = call(base, "POST", "/api/v1/auth/login", None, {"login": "bob", "password": PW}); check("CLI unlock then login works", st == 200, (st, r))
db = sqlite3.connect(f"{DATA}/girust.db")
new_at = db.execute("select at from audit_log order by id desc limit 1").fetchone()[0]
db.close()
check("rows written by the new binary use the fixed-width Z format", new_at.endswith("Z") and len(new_at) == 30, new_at)
p.terminate(); p.wait()

bad = [n for n, ok in checks if not ok]
print(f"\n{len(checks) - len(bad)}/{len(checks)} checks passed")
sys.exit(1 if bad else 0)
