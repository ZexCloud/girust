#!/usr/bin/env bash
# E2E permission probe against a local cutman. Usage: e2e.sh <admin_tok> <alice_tok> <bob_tok>
AD=$1; AL=$2; BO=$3; U=http://localhost:18080; W=$(mktemp -d); cd $W
j() { curl -s -w ' [%{http_code}]' -H "Content-Type: application/json" "$@"; echo; }
echo "== principals"; j -H "Authorization: Bearer $AD" $U/api/v1/admin/principals
PA=$(curl -s -H "Authorization: Bearer $AD" $U/api/v1/admin/principals | python3 -I -c 'import sys,json;[print(p["id"],p["username"] if "username" in p else p.get("name")) for p in json.load(sys.stdin)["data"]]')
echo "$PA"
echo "== create repos as alice"
j -H "Authorization: Bearer $AL" -d '{"name":"pub","public":true}' $U/api/v1/repos
j -H "Authorization: Bearer $AL" -d '{"name":"priv"}' $U/api/v1/repos
git init -q -b main src && cd src && git config user.email a@a && git config user.name a && echo hi>f && git add f && git commit -qm init && cd ..
t() { echo "-- $1"; shift; "$@" 2>&1 | tail -2; echo "   exit=${PIPESTATUS[0]}"; }
for r in pub priv; do t "alice push $r" git -C src push http://x-token:$AL@localhost:18080/git/alice/$r main; done
rm -rf c; t "anon clone pub" git clone http://localhost:18080/git/alice/pub c1
t "anon clone priv" git clone http://localhost:18080/git/alice/priv c2
t "anon push pub" git -C src push http://localhost:18080/git/alice/pub main:anon
t "bob clone pub" git clone http://x-token:$BO@localhost:18080/git/alice/pub c3
t "bob clone priv (no grant)" git clone http://x-token:$BO@localhost:18080/git/alice/priv c4
t "bob push pub (no grant)" git -C src push http://x-token:$BO@localhost:18080/git/alice/pub main:bob
t "clone nonexistent repo (anon)" git clone http://localhost:18080/git/alice/nope c5
t "clone nonexistent repo (bob)" git clone http://x-token:$BO@localhost:18080/git/alice/nope c5
t "admin token for git" git clone http://x-token:$AD@localhost:18080/git/alice/pub c6
t "garbage token" git clone http://x-token:cutman_zzzzzzzz_bad@localhost:18080/git/alice/pub c7
