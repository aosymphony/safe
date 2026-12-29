#!/usr/bin/env bash
# openbao-ha-e2e.sh — A LEADER CHANGE DURING A JOB against a REAL OpenBao
# cluster of three members (integrated Raft, containers on the loopback).
#
#   the cluster      three members, TLS, Raft; initialised at the first,
#                    the other two join (retry_join) and are unsealed; three
#                    voters
#   AO               a backend `bao` with the leader as `address` and the
#                    other two as `fallback_addresses`; an AppRole login;
#                    OpenBao's database engine on PostgreSQL
#   the job          a step's dynamic credential held by a running process
#                    (job run-ha): the account is in PostgreSQL
#   the change       the LEADER is stopped: the other two elect a new one;
#                    the pass renews the job's lease and its login across
#                    the change (through a fallback member — the login and
#                    the lease live in the replicated storage); the job
#                    ends and `revoke lease --job-id` drops its account
#   the return       the old leader restarted and unsealed rejoins as a
#                    follower: three voters again
#
#   HA_E2E_DIR    the run directory (default: a new one under $TMPDIR)
#   AO_SAFE_BIN   the binary (default: from the PATH)
#   BAO_IMAGE · PG_IMAGE   default quay.io/openbao/openbao:latest · docker.io/library/postgres:16-alpine
set -u
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=openbao-scratch.sh
. "$SELF/openbao-scratch.sh"
PG_IMAGE="${PG_IMAGE:-docker.io/library/postgres:16-alpine}"
SAFE="${AO_SAFE_BIN:-$(command -v aoex-safe 2>/dev/null || true)}"
[ -x "$SAFE" ] || skip "no aoex-safe binary (AO_SAFE_BIN)"
command -v podman >/dev/null 2>&1 || skip "no podman"
command -v openssl >/dev/null 2>&1 || skip "no openssl"
for img in "$BAO_IMAGE" "$PG_IMAGE"; do
  podman image exists "$img" 2>/dev/null || podman pull -q "$img" >/dev/null 2>&1 || skip "the image $img is not here and cannot be pulled"
done
D="${HA_E2E_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ao-safe-ha.XXXXXX")}"; mkdir -p "$D" && D="$(cd "$D" && pwd)"
TAG="ao-safe-ha-$$"; PG_C="$TAG-pg"; HOLDERS=""
umask 077
mkdir -p "$D"/{pki,keys,out,estate}
cleanup() { rc=$?; for p in $HOLDERS; do kill "$p" 2>/dev/null; done; podman rm -f "$TAG-n1" "$TAG-n2" "$TAG-n3" "$PG_C" >/dev/null 2>&1; rm -rf "$D/keys"; podman unshare rm -rf "$D" 2>/dev/null || rm -rf "$D"; echo "the containers are gone: $(podman ps -a --format '{{.Names}}' | grep -c "^$TAG-") container(s) left"; exit $rc; }
trap cleanup EXIT

# ── the throwaway PKI: one server certificate for 127.0.0.1 ──────────
(
  cd "$D/pki" || exit 1
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=ao ha e2e CA" -keyout ca.key -out ca.pem
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=127.0.0.1" -keyout bao.key -out bao.csr
  printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth,clientAuth\n' > ext.cnf
  openssl x509 -req -in bao.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out bao.pem
  chmod 644 ca.pem bao.pem; chmod 640 bao.key
) >/dev/null 2>&1 || fail "the throwaway PKI"
BAO_CA="$D/pki/ca.pem"; export BAO_CA
cat > "$D/api.py" <<'PY'
import argparse, os, ssl, sys, urllib.error, urllib.request
p = argparse.ArgumentParser()
p.add_argument("method"); p.add_argument("path")
p.add_argument("--token-file"); p.add_argument("--data"); p.add_argument("--data-file"); p.add_argument("--out")
a = p.parse_args()
body = open(a.data_file, "rb").read() if a.data_file else a.data.encode() if a.data else None
req = urllib.request.Request(os.environ["BAO_ADDR"] + "/v1/" + a.path, data=body, method=a.method)
if a.token_file: req.add_header("X-Vault-Token", open(a.token_file).read().strip())
if body is not None: req.add_header("Content-Type", "application/json")
try:
    raw = urllib.request.urlopen(req, context=ssl.create_default_context(cafile=os.environ["BAO_CA"]), timeout=float(os.environ.get("BAO_READ_TIMEOUT", "10"))).read()
except urllib.error.HTTPError as e:
    sys.exit("%s %s: HTTP %s %s" % (a.method, a.path, e.code, e.read()[:200].decode(errors="replace")))
except OSError as e:
    # a timeout too (URLError and TimeoutError are OSErrors): one line, no traceback
    sys.exit("%s %s: no answer: %s" % (a.method, a.path, e))
if a.out:
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, raw); os.close(fd)
else:
    sys.stdout.write(raw.decode())
PY
at() { local n=$1; shift; BAO_ADDR="https://127.0.0.1:${PORT[$n]}" python3 -I "$D/api.py" "$@"; }
declare -A PORT CPORT
for n in 1 2 3; do PORT[$n]="$(free_port)"; CPORT[$n]="$(free_port)"; done
for n in 1 2 3; do
  mkdir -p "$D/n$n/conf" "$D/n$n/file"
  {
    printf 'storage "raft" {\n  path    = "/bao/file"\n  node_id = "n%s"\n' "$n"
    for m in 1 2 3; do [ "$m" = "$n" ] || printf '  retry_join {\n    leader_api_addr     = "https://127.0.0.1:%s"\n    leader_ca_cert_file = "/bao/pki/ca.pem"\n  }\n' "${PORT[$m]}"; done
    printf '}\nlistener "tcp" {\n  address         = "127.0.0.1:%s"\n  cluster_address = "127.0.0.1:%s"\n  tls_cert_file   = "/bao/pki/bao.pem"\n  tls_key_file    = "/bao/pki/bao.key"\n}\n' "${PORT[$n]}" "${CPORT[$n]}"
    printf 'api_addr     = "https://127.0.0.1:%s"\ncluster_addr = "https://127.0.0.1:%s"\nui           = false\n' "${PORT[$n]}" "${CPORT[$n]}"
  } > "$D/n$n/conf/bao.hcl"
done
start_member() {
  podman run -d --name "$TAG-n$1" --memory 512m --network host --user 0 --entrypoint bao \
    -v "$D/n$1/conf:/bao/conf:ro,Z" -v "$D/pki:/bao/pki:ro,z" -v "$D/n$1/file:/bao/file:Z" \
    "$BAO_IMAGE" server -config=/bao/conf/bao.hcl >/dev/null 2>"$D/out/n$1-run.err" || fail "member n$1: $(cat "$D/out/n$1-run.err")"
  for i in $(seq 100); do at "$1" GET sys/seal-status > "$D/out/seal-n$1.json" 2>/dev/null && break; sleep 0.3; done
  [ -s "$D/out/seal-n$1.json" ] || fail "member n$1 does not answer"
}
# init and unseal write to the member's disk: on a busy host they take longer than a read
slow() { BAO_READ_TIMEOUT=60 at "$@"; }
unseal() { slow "$1" PUT sys/unseal --data-file "$D/keys/unseal-0.json" >/dev/null && slow "$1" PUT sys/unseal --data-file "$D/keys/unseal-2.json" >/dev/null; }
sealed() { at "$1" GET sys/seal-status 2>/dev/null | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["sealed"])'; }
leader_of() { at "$1" GET sys/leader 2>/dev/null | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d["leader_address"].rsplit(":",1)[1] if d.get("leader_address") else "")'; }
voters() { at "$1" GET sys/storage/raft/configuration --token-file "$D/keys/root-token" 2>/dev/null | python3 -I -c 'import json,sys; print(sum(1 for s in json.load(sys.stdin)["data"]["config"]["servers"] if s["voter"]))'; }

for n in 1 2 3; do start_member "$n"; done
inited() { at 1 GET sys/init 2>/dev/null | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["initialized"])' 2>/dev/null; }
for i in $(seq 100); do [ "$(inited)" = False ] && break; sleep 0.3; done
[ "$(inited)" = False ] || fail "member n1 does not answer that it is not initialised (sys/init: '$(inited)')"
# ONCE: a second init after a lost answer would lose the keys of the first
if ! slow 1 PUT sys/init --data '{"secret_shares":3,"secret_threshold":2}' --out "$D/keys/init.json" 2> "$D/out/init.err"; then
  for i in $(seq 100); do x="$(inited)"; [ -n "$x" ] && break; sleep 0.3; done
  case "$x" in
    True) fail "init: OpenBao is initialised, but its answer with the keys was lost ($(cat "$D/out/init.err")); not repeated: run the test again on a quieter host" ;;
    False) fail "init: OpenBao did not take it and is not initialised ($(cat "$D/out/init.err"))" ;;
    *) fail "init: $(cat "$D/out/init.err"); the member does not answer any more" ;;
  esac
fi
python3 -I - "$D/keys" <<'PY'
import json, os, sys
d = sys.argv[1]; v = json.load(open(d + "/init.json"))
def w(name, text):
    fd = os.open(d + "/" + name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, text.encode()); os.close(fd)
w("root-token", v["root_token"])
for i, k in enumerate(v["keys_base64"]): w("unseal-%d.json" % i, json.dumps({"key": k}))
PY
ROOT="$D/keys/root-token"; R="--token-file $ROOT"
unseal 1 || fail "unseal n1"
for i in $(seq 100); do at 1 GET sys/mounts $R >/dev/null 2>&1 && break; sleep 0.3; done
for n in 2 3; do
  for i in $(seq 60); do unseal "$n" 2>"$D/out/unseal-n$n.err"; [ "$(sealed "$n")" = False ] && break; sleep 1; done
  if [ "$(sealed "$n")" != False ]; then
    # what the member itself says (its log names no key)
    echo "member n$n: seal-status $(at "$n" GET sys/seal-status 2>&1 | tr -d '\n' | cut -c1-400); last unseal: $(tail -n 1 "$D/out/unseal-n$n.err" | cut -c1-300)" >&2
    podman logs --tail 12 "$TAG-n$n" 2>&1 | cut -c1-300 >&2
    fail "member n$n did not join and unseal"
  fi
done
for i in $(seq 60); do [ "$(voters 1)" = 3 ] && break; sleep 1; done
[ "$(voters 1)" = 3 ] || fail "the cluster should have three voters, has $(voters 1)"
L0="$(leader_of 1)"
ok "a cluster of three OpenBao members (Raft, TLS): initialised at n1, n2 and n3 joined and unsealed, three voters; the leader on port $L0"

# ── the owner's setup: PostgreSQL behind the database engine, an AppRole ──
PG_PORT="$(free_port)"
openssl rand -hex 16 > "$D/keys/pg-password"
podman run -d --name "$PG_C" --memory 512m --network host -e PGPORT="$PG_PORT" -e POSTGRES_PASSWORD_FILE=/run/pgpw \
  -v "$D/keys/pg-password:/run/pgpw:ro,Z" "$PG_IMAGE" -c listen_addresses=127.0.0.1 >/dev/null 2>"$D/out/pg-run.err" || fail "the PostgreSQL container: $(cat "$D/out/pg-run.err")"
for i in $(seq 100); do podman exec "$PG_C" pg_isready -q -h 127.0.0.1 -p "$PG_PORT" 2>/dev/null && break; sleep 0.3; done
sleep 1
accounts() { podman exec "$PG_C" psql -U postgres -p "$PG_PORT" -Atc "select count(*) from pg_roles where rolname like 'v-%'"; }
at 1 POST sys/mounts/database $R --data '{"type":"database"}' >/dev/null || fail "mount database"
python3 -I - "$D" "$PG_PORT" <<'PY'
import json, os, sys
d, port = sys.argv[1], sys.argv[2]
cfg = {"plugin_name": "postgresql-database-plugin", "allowed_roles": "ao-ro",
       "connection_url": "postgresql://{{username}}:{{password}}@127.0.0.1:%s/postgres?sslmode=disable" % port,
       "username": "postgres", "password": open(d + "/keys/pg-password").read().strip()}
fd = os.open(d + "/keys/db-config.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, json.dumps(cfg).encode()); os.close(fd)
role = {"db_name": "pg", "default_ttl": "120s", "max_ttl": "10m",
        "creation_statements": ["CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'"],
        "revocation_statements": ["DROP ROLE IF EXISTS \"{{name}}\""]}
open(d + "/out/db-role.json", "w").write(json.dumps(role))
PY
at 1 POST database/config/pg $R --data-file "$D/keys/db-config.json" >/dev/null || fail "the database connection"
at 1 POST database/roles/ao-ro $R --data-file "$D/out/db-role.json" >/dev/null || fail "the database role"
at 1 PUT sys/policies/acl/ao-safe $R --data '{"policy":"path \"database/creds/ao-ro\" { capabilities = [\"read\"] }\npath \"sys/leases/renew\" { capabilities = [\"update\"] }\npath \"sys/leases/revoke\" { capabilities = [\"update\"] }\npath \"auth/token/renew-accessor\" { capabilities = [\"update\"] }\npath \"auth/token/revoke-accessor\" { capabilities = [\"update\"] }\n"}' >/dev/null || fail "the policy"
at 1 POST sys/auth/approle $R --data '{"type":"approle"}' >/dev/null || fail "enable approle"
at 1 POST auth/approle/role/ao-safe $R --data '{"token_policies":["ao-safe"],"token_ttl":"120s","token_max_ttl":"30m"}' >/dev/null || fail "the AppRole"
at 1 GET auth/approle/role/ao-safe/role-id $R --out "$D/keys/rid.json" && secret_out "$D/keys/rid.json" data.role_id "$D/keys/role-id" || fail "role id"
at 1 POST auth/approle/role/ao-safe/secret-id $R --data '{}' --out "$D/keys/sid.json" && secret_out "$D/keys/sid.json" data.secret_id "$D/keys/secret-id" || fail "secret id"

# ── AO: the leader as address, the other two as fallbacks ─────────────
export AO_HOME="$D/estate/appl" AO_DATA="$D/estate/data"
SAFE_BIN="$SAFE"; SAFE="$D/estate/aoex-safe"
printf '#!/bin/sh\nHOME="%s" exec "%s" "$@"\n' "$D/estate/home" "$SAFE_BIN" > "$SAFE"; chmod 700 "$SAFE"
unset AO_SAFE_CONFIG_DIR AO_RUN_ID AO_DRY_RUN AO_TENANT AO_CONNECTIONS_DIR
mkdir -p "$AO_HOME/config/safe" "$AO_DATA" "$D/estate/home"
LN=""; for n in 1 2 3; do [ "${PORT[$n]}" = "$L0" ] && LN=$n; done
[ -n "$LN" ] || fail "the leader $L0 is no member"
FB=""; for n in 1 2 3; do [ "$n" = "$LN" ] || FB="$FB\"https://127.0.0.1:${PORT[$n]}\", "; done
printf 'backends:\n  bao:\n    kind: bao\n    address: https://127.0.0.1:%s\n    fallback_addresses: [%s]\n    ca_file: %s\n    role_id_file: %s\n    secret_id_file: %s\n' "$L0" "${FB%, }" "$BAO_CA" "$D/keys/role-id" "$D/keys/secret-id" > "$AO_HOME/config/safe/backends.yaml"
cat > "$AO_HOME/config/safe/policy.yaml" <<'YAML'
policy:
  - refs: "safe://bao/database/creds/ao-ro"
    operations: [probe, lease, renew, revoke]
  - refs: "safe://bao/auth/*"
    operations: [revoke]
YAML
run() { name="$1"; want="$2"; shift 2; "$@" > "$D/out/$name.txt" 2>&1; rc=$?; [ "$rc" = "$want" ] || { cat "$D/out/$name.txt" >&2; fail "$name: exit $rc, expected $want"; }; }
has() { grep -q -- "$2" "$D/out/$1.txt" || { cat "$D/out/$1.txt" >&2; fail "$1: no \`$2\`"; }; }
sleep 900 & H=$!; HOLDERS="$HOLDERS $H"
run hold 0 "$SAFE" test ref --reference 'safe://bao/database/creds/ao-ro' --hold-pid "$H" --job-id run-ha --job-kind prot.backup
has hold "held by pid $H"
[ "$(accounts)" = 1 ] || fail "one dynamic account expected in PostgreSQL, found $(accounts)"
ok "the job run-ha holds a dynamic credential taken through the leader (n$LN): the account is in PostgreSQL"

# ── the leader stops ──────────────────────────────────────────────────
podman stop -t 2 "$TAG-n$LN" >/dev/null || fail "stop the leader"
OTHER=""; for n in 1 2 3; do [ "$n" = "$LN" ] || { OTHER=$n; break; }; done
L1=""; for i in $(seq 60); do L1="$(leader_of "$OTHER")"; [ -n "$L1" ] && [ "$L1" != "$L0" ] && break; sleep 1; done
[ -n "$L1" ] && [ "$L1" != "$L0" ] || fail "no new leader after the leader stopped (still: '$L1')"
ok "the leader n$LN stopped: the other two elected a new leader on port $L1"
sleep 2
run renew 0 "$SAFE" renew leases --before-seconds 100000
has renew 'renewed 2, revoked 0'
"$SAFE" list leases --output json > "$D/out/leases.json"
python3 -I -c 'import json,sys; ls=json.load(open(sys.argv[1]))["leases"]; d=[l for l in ls if l["kind"]=="dynamic"][0]; assert d["renewals"]>=1 and d["seconds_left"]>=100, d' "$D/out/leases.json" || fail "the lease was not renewed across the change: $(cat "$D/out/leases.json")"
[ "$(accounts)" = 1 ] || fail "the job's account should still be in PostgreSQL"
ok "across the leader change the pass renewed the job's lease and its login (through a fallback member): the account still there"
kill "$H"; wait "$H" 2>/dev/null
run revoke 0 "$SAFE" revoke lease --job-id run-ha
[ "$(accounts)" = 0 ] || fail "revoke lease --job-id left the account in PostgreSQL"
ok "the job ended: revoke lease --job-id dropped its account at PostgreSQL through the new leader"

# ── the old leader returns as a follower ──────────────────────────────
podman start "$TAG-n$LN" >/dev/null || fail "restart n$LN"
for i in $(seq 100); do at "$LN" GET sys/seal-status >/dev/null 2>&1 && break; sleep 0.3; done
unseal "$LN" || fail "unseal n$LN"
for i in $(seq 60); do [ "$(sealed "$LN")" = False ] && [ "$(leader_of "$LN")" = "$L1" ] && break; sleep 1; done
[ "$(leader_of "$LN")" = "$L1" ] || fail "n$LN does not follow the new leader $L1"
for i in $(seq 30); do [ "$(voters "$OTHER")" = 3 ] && break; sleep 1; done
[ "$(voters "$OTHER")" = 3 ] || fail "three voters expected after the return"
ok "the old leader n$LN restarted and unsealed follows the new leader: three voters again"
"$SAFE" list events --output json > "$D/out/events.json" 2>&1 || fail "list events (a broken chain?)"
for f in pg-password secret-id root-token; do if grep -rqF -f "$D/keys/$f" "$D/out" "$AO_DATA" "$AO_HOME"; then fail "$f lies in AO's files or the output"; fi; done
ok "the audit chain is whole; no password, secret id or token in AO's files or the output"
echo "PASS: $N checks"
