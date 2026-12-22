#!/usr/bin/env bash
# openbao-e2e.sh — safe's OpenBao driver and lease tracker against a REAL
# OpenBao, end to end through the command line.
#
# A throwaway OpenBao in a container on the loopback: storage ON DISK (the
# integrated Raft storage, one node — OpenBao 2.7 has no `file` storage any
# more; not the dev server), TLS with a throwaway CA, initialised (3 key shares, 2 to
# unseal) and unsealed here; a PostgreSQL beside it for the database secrets
# engine. Then, through `aoex safe` only:
#   KV v2      set secret (three writes: versions), test ref (the value never
#              shown), list secrets, show secret
#   logins     AppRole (the command's token revoked at its end), a token,
#              a namespace, a wrong CA, a wrong secret id
#   refusals   AO's policy (exit 3), OpenBao's policy (exit 1)
#   dynamic    a database account leased and revoked at once; a lease HELD by
#              a process: renewed while it lives; the process ends → the
#              alert `unrevoked` → revoked (by an operator, and by the pass)
#   engine     (with AO_WFEN_BIN) a workflow step takes a dynamic credential
#              through the engine: it logs in to PostgreSQL with the account,
#              the pass renews the lease while the step runs, and when the
#              step ended the account and the login are gone
#   sealed     a sealed OpenBao is a clean backend error; unsealed, it reads
#
# The unseal keys and the root token exist only in <dir>/keys (0600), are
# never printed and are removed with the whole directory at the end; both
# containers are removed. Nothing outside <dir> is written.
#
#   BAO_E2E_DIR   the run directory (default: a new directory under $TMPDIR)
#   AO_SAFE_BIN   the aoex-safe binary (default: the one on PATH)
#   AO_WFEN_BIN   the aoex-wfen binary (default: the one on PATH; none = the
#                 engine part is left out and said so)
#   BAO_IMAGE     default quay.io/openbao/openbao:latest
#   PG_IMAGE      default docker.io/library/postgres:16-alpine
#   BAO_E2E_KEEP  1 = leave the directory (without <dir>/keys) for a look
#
# Where it cannot run it says `skip: <why>` and exits 0.

set -u
BAO_IMAGE="${BAO_IMAGE:-quay.io/openbao/openbao:latest}"
PG_IMAGE="${PG_IMAGE:-docker.io/library/postgres:16-alpine}"
SAFE="${AO_SAFE_BIN:-$(command -v aoex-safe 2>/dev/null || true)}"
WFEN="${AO_WFEN_BIN:-$(command -v aoex-wfen 2>/dev/null || true)}"

skip() { echo "skip: $*"; exit 0; }
command -v podman >/dev/null 2>&1 || skip "no podman"
command -v openssl >/dev/null 2>&1 || skip "no openssl"
command -v python3 >/dev/null 2>&1 || skip "no python3"
[ -n "$SAFE" ] && [ -x "$SAFE" ] || skip "no aoex-safe binary (AO_SAFE_BIN)"
for img in "$BAO_IMAGE" "$PG_IMAGE"; do
  podman image exists "$img" 2>/dev/null || podman pull -q "$img" >/dev/null 2>&1 || skip "the image $img is not here and cannot be pulled"
done

D="${BAO_E2E_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ao-safe-bao.XXXXXX")}"
mkdir -p "$D" && D="$(cd "$D" && pwd)"
TAG="ao-safe-e2e-$$"
BAO_C="$TAG-bao"; PG_C="$TAG-pg"
HOLDERS=""
umask 077
mkdir -p "$D"/{pki,keys,conf,file,pgdata,out,estate/appl/config/safe,estate/data,estate/home}

cleanup() {
  rc=$?
  for p in $HOLDERS; do kill "$p" 2>/dev/null; done
  podman rm -f "$BAO_C" "$PG_C" >/dev/null 2>&1
  left="$(podman ps -a --format '{{.Names}}' 2>/dev/null | grep -c "^$TAG-")"
  echo "the containers are gone: ${left} container(s) left"
  rm -rf "$D/keys"
  if [ "${BAO_E2E_KEEP:-0}" = 1 ]; then echo "kept (without its keys): $D"; else podman unshare rm -rf "$D" 2>/dev/null || rm -rf "$D"; fi
  [ -e "$D/keys" ] && echo "WARNING: $D/keys is still there"
  exit $rc
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
N=0
ok() { N=$((N + 1)); printf 'ok %2d  %s\n' "$N" "$*"; }

# ── three free loopback ports ─────────────────────────────────────────
read -r BAO_PORT PG_PORT CLUSTER_PORT <<<"$(python3 -c '
import socket
s=[socket.socket() for _ in range(3)]
[x.bind(("127.0.0.1",0)) for x in s]
print(*[x.getsockname()[1] for x in s])')"
ADDR="https://127.0.0.1:$BAO_PORT"

# ── a throwaway CA and the server's certificate ─────────────────────
(
  cd "$D/pki" || exit 1
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=ao safe e2e throwaway CA" -keyout ca.key -out ca.pem >/dev/null 2>&1
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=127.0.0.1" -keyout bao.key -out bao.csr >/dev/null 2>&1
  printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n' > ext.cnf
  openssl x509 -req -in bao.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out bao.pem >/dev/null 2>&1
  # another CA, which did NOT sign the server: the wrong trust anchor
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=ao safe e2e another CA" -keyout other.key -out other-ca.pem >/dev/null 2>&1
  chmod 644 ca.pem bao.pem other-ca.pem; chmod 640 bao.key
) || fail "the throwaway PKI"

# ── the API helper: token and bodies from files, never on a command line ──
cat > "$D/api.py" <<'PY'
import json, ssl, sys, urllib.request, urllib.error, argparse, os
p = argparse.ArgumentParser()
p.add_argument("method"); p.add_argument("path")
p.add_argument("--token-file"); p.add_argument("--ns"); p.add_argument("--data"); p.add_argument("--data-file"); p.add_argument("--out")
a = p.parse_args()
body = None
if a.data_file: body = open(a.data_file, "rb").read()
elif a.data: body = a.data.encode()
req = urllib.request.Request(os.environ["BAO_ADDR"] + "/v1/" + a.path, data=body, method=a.method)
if a.token_file: req.add_header("X-Vault-Token", open(a.token_file).read().strip())
if a.ns: req.add_header("X-Vault-Namespace", a.ns)
if body is not None: req.add_header("Content-Type", "application/json")
ctx = ssl.create_default_context(cafile=os.environ["BAO_CA"])
try:
    raw = urllib.request.urlopen(req, context=ctx, timeout=20).read()
except urllib.error.HTTPError as e:
    sys.stderr.write("%s %s: HTTP %s %s\n" % (a.method, a.path, e.code, e.read()[:200].decode(errors="replace")))
    sys.exit(1)
if a.out:
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, raw); os.close(fd)
else:
    sys.stdout.write(raw.decode())
PY
export BAO_ADDR="$ADDR" BAO_CA="$D/pki/ca.pem"
api() { python3 "$D/api.py" "$@"; }
jget() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v=v[int(k)] if isinstance(v,list) else v[k]
print(v)' "$@"; }
ROOT="$D/keys/root-token"

# ── OpenBao: storage on disk (integrated Raft, one node), TLS — not the dev server ──
cat > "$D/conf/bao.hcl" <<HCL
storage "raft" {
  path    = "/bao/file"
  node_id = "e2e"
}
listener "tcp" {
  address       = "127.0.0.1:$BAO_PORT"
  tls_cert_file = "/bao/pki/bao.pem"
  tls_key_file  = "/bao/pki/bao.key"
}
api_addr     = "$ADDR"
cluster_addr = "https://127.0.0.1:$CLUSTER_PORT"
ui           = false
HCL
podman run -d --name "$BAO_C" --memory 512m --network host --user 0 --entrypoint bao \
  -v "$D/conf:/bao/conf:ro,Z" -v "$D/pki:/bao/pki:ro,z" -v "$D/file:/bao/file:Z" \
  "$BAO_IMAGE" server -config=/bao/conf/bao.hcl >/dev/null 2>"$D/out/bao-run.err" || fail "the OpenBao container: $(cat "$D/out/bao-run.err")"
openssl rand -hex 16 > "$D/keys/pg-password"
podman run -d --name "$PG_C" --memory 512m --network host -e PGPORT="$PG_PORT" -e POSTGRES_PASSWORD_FILE=/run/pgpw \
  -v "$D/keys/pg-password:/run/pgpw:ro,Z" "$PG_IMAGE" -c listen_addresses=127.0.0.1 >/dev/null 2>"$D/out/pg-run.err" || fail "the PostgreSQL container: $(cat "$D/out/pg-run.err")"

for i in $(seq 100); do api GET sys/seal-status > "$D/out/seal.json" 2>/dev/null && break; sleep 0.3; done
[ -s "$D/out/seal.json" ] || fail "OpenBao does not answer on $ADDR: $(podman logs "$BAO_C" 2>&1 | tail -5)"
[ "$(jget "$D/out/seal.json" initialized)" = False ] || fail "a fresh OpenBao should not be initialised"
ok "OpenBao $(jget "$D/out/seal.json" version) answers over TLS on the loopback, storage on disk (raft), not initialised"

# ── init and unseal: the keys stay in <dir>/keys ────────────────────
api PUT sys/init --data '{"secret_shares":3,"secret_threshold":2}' --out "$D/keys/init.json" || fail "init"
python3 - "$D/keys" <<'PY'
import json, os, sys
d = sys.argv[1]; v = json.load(open(d + "/init.json"))
def w(name, text):
    fd = os.open(d + "/" + name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, text.encode()); os.close(fd)
w("root-token", v["root_token"])
for i, k in enumerate(v["keys_base64"]): w("unseal-%d.json" % i, json.dumps({"key": k}))
PY
unseal() { api PUT sys/unseal --data-file "$D/keys/unseal-0.json" >/dev/null && api PUT sys/unseal --data-file "$D/keys/unseal-2.json" > "$D/out/seal.json"; }
unseal || fail "unseal"
[ "$(jget "$D/out/seal.json" sealed)" = False ] || fail "still sealed after two of three keys"
ok "initialised with 3 key shares, unsealed with 2 (the keys only in the run directory, never shown)"

# ── what an OpenBao owner sets up: mounts, a policy, an AppRole, a database role ──
R="--token-file $ROOT"
api POST sys/auth/approle $R --data '{"type":"approle"}' >/dev/null || fail "enable approle"
api POST sys/mounts/kv $R --data '{"type":"kv","options":{"version":"2"}}' >/dev/null || fail "mount kv v2"
api POST sys/mounts/database $R --data '{"type":"database"}' >/dev/null || fail "mount database"
# OpenBao's policy is the one `aoex safe render manifest` writes from AO's
# policy (the rules the owner grants: AO's policy below without the rule that
# AO allows and OpenBao is meant to refuse) — applied as the owner would
mkdir -p "$D/owner/appl/config/safe" "$D/owner/data" "$D/owner/home"
printf 'backends:\n  bao:\n    kind: bao\n    address: %s\n    token_file: %s/keys/token\n' "$ADDR" "$D" > "$D/owner/appl/config/safe/backends.yaml"
cat > "$D/owner/appl/config/safe/policy.yaml" <<'YAML'
policy:
  - refs: "safe://*/kv/ao/*"
    operations: [probe, store, list]
  - refs: "safe://bao/kv/ao"
    operations: [list]
  - refs: "safe://bao/database/creds/ao-ro"
    operations: [probe, lease, renew, revoke]
YAML
env -u AO_SAFE_CONFIG_DIR -u AO_CONNECTIONS_DIR HOME="$D/owner/home" AO_HOME="$D/owner/appl" AO_DATA="$D/owner/data" "$SAFE" render manifest --backend bao --output json > "$D/out/manifest.json" 2> "$D/out/manifest.err" || fail "render manifest: $(cat "$D/out/manifest.err")"
python3 -I - "$D/out/manifest.json" "$D/out/policy.json" <<'PY' || fail "the manifest's OpenBao policy"
import json, sys
pols = json.load(open(sys.argv[1]))["manifest"]["backends"]["bao"]["openbao_policies"]
assert list(pols) == ["ao-any"], pols
text = "".join('path "%s" { capabilities = %s }\n' % (p["path"], json.dumps(p["capabilities"])) for p in pols["ao-any"]["paths"])
for need in ('path "kv/data/ao/*"', 'path "kv/metadata/ao/*"', 'path "kv/metadata/ao"', 'path "database/creds/ao-ro"', 'path "sys/leases/revoke"', 'path "auth/token/revoke-accessor"'):
    assert need in text, (need, text)
json.dump({"policy": text}, open(sys.argv[2], "w"))
PY
api PUT sys/policies/acl/ao-safe $R --data-file "$D/out/policy.json" >/dev/null || fail "the policy"
api POST auth/approle/role/ao-safe $R --data '{"token_policies":["ao-safe"],"token_ttl":"10m","token_max_ttl":"30m"}' >/dev/null || fail "the AppRole"
api GET auth/approle/role/ao-safe/role-id $R --out "$D/keys/role-id.json" || fail "role id"
api POST auth/approle/role/ao-safe/secret-id $R --data '{}' --out "$D/keys/secret-id.json" || fail "secret id"
api POST auth/token/create $R --data '{"policies":["ao-safe"],"ttl":"30m"}' --out "$D/keys/token.json" || fail "a token"
python3 - "$D/keys" <<'PY'
import json, os, sys
d = sys.argv[1]
def w(name, text):
    fd = os.open(d + "/" + name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, text.encode()); os.close(fd)
w("role-id", json.load(open(d + "/role-id.json"))["data"]["role_id"])
w("secret-id", json.load(open(d + "/secret-id.json"))["data"]["secret_id"])
w("token", json.load(open(d + "/token.json"))["auth"]["client_token"])
w("wrong-secret-id", "00000000-0000-0000-0000-000000000000")
PY
# a namespace with its own KV mount, policy and token
api POST sys/namespaces/team1 $R --data '{}' >/dev/null || fail "the namespace"
api POST sys/mounts/kv $R --ns team1 --data '{"type":"kv","options":{"version":"2"}}' >/dev/null || fail "kv in the namespace"
api PUT sys/policies/acl/ao-safe $R --ns team1 --data-file "$D/out/policy.json" >/dev/null || fail "the policy in the namespace"
api POST auth/token/create $R --ns team1 --data '{"policies":["ao-safe"],"ttl":"30m"}' --out "$D/keys/ns-token.json" || fail "a token in the namespace"
python3 -c 'import json,os,sys
fd=os.open(sys.argv[2],os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600); os.write(fd,json.load(open(sys.argv[1]))["auth"]["client_token"].encode())' "$D/keys/ns-token.json" "$D/keys/ns-token"
# the database engine: PostgreSQL, a role whose accounts live 60 s (renewable to 10 min)
for i in $(seq 100); do podman exec "$PG_C" pg_isready -q -h 127.0.0.1 -p "$PG_PORT" 2>/dev/null && break; sleep 0.3; done
python3 - "$D" "$PG_PORT" <<'PY'
import json, os, sys
d, port = sys.argv[1], sys.argv[2]
cfg = {"plugin_name": "postgresql-database-plugin", "allowed_roles": "ao-ro",
       "connection_url": "postgresql://{{username}}:{{password}}@127.0.0.1:%s/postgres?sslmode=disable" % port,
       "username": "postgres", "password": open(d + "/keys/pg-password").read().strip()}
fd = os.open(d + "/keys/db-config.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, json.dumps(cfg).encode()); os.close(fd)
role = {"db_name": "pg", "default_ttl": "60s", "max_ttl": "10m",
        "creation_statements": ["CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'", "GRANT pg_read_all_data TO \"{{name}}\""],
        "revocation_statements": ["DROP ROLE IF EXISTS \"{{name}}\""]}
open(d + "/out/db-role.json", "w").write(json.dumps(role))
PY
api POST database/config/pg $R --data-file "$D/keys/db-config.json" >/dev/null || fail "the database connection"
api POST database/roles/ao-ro $R --data-file "$D/out/db-role.json" >/dev/null || fail "the database role"
accounts() { podman exec "$PG_C" psql -U postgres -p "$PG_PORT" -Atc "select count(*) from pg_roles where rolname like 'v-%'"; }
[ "$(accounts)" = 0 ] || fail "PostgreSQL has dynamic accounts before any lease"
ok "the owner's setup: KV v2, an AppRole, a token, a namespace, the database engine on PostgreSQL (accounts of 60 s)"

# ── AO's estate: the backends and AO's own policy ───────────────────
# (HOME is the estate's for aoex only: podman keeps its containers under the real one)
export AO_HOME="$D/estate/appl" AO_DATA="$D/estate/data"
unset AO_SAFE_CONFIG_DIR AO_RUN_ID AO_DRY_RUN AO_TENANT AO_CONNECTIONS_DIR
cat > "$AO_HOME/config/safe/backends.yaml" <<YAML
backends:
  bao:
    kind: bao
    address: $ADDR
    ca_file: $D/pki/ca.pem
    role_id_file: $D/keys/role-id
    secret_id_file: $D/keys/secret-id
  baotok:
    kind: bao
    address: $ADDR
    ca_file: $D/pki/ca.pem
    token_file: $D/keys/token
  baons:
    kind: bao
    address: $ADDR
    ca_file: $D/pki/ca.pem
    namespace: team1
    token_file: $D/keys/ns-token
  baoca:
    kind: bao
    address: $ADDR
    ca_file: $D/pki/other-ca.pem
    token_file: $D/keys/token
  baobad:
    kind: bao
    address: $ADDR
    ca_file: $D/pki/ca.pem
    role_id_file: $D/keys/role-id
    secret_id_file: $D/keys/wrong-secret-id
YAML
cat > "$AO_HOME/config/safe/policy.yaml" <<'YAML'
policy:
  - refs: "safe://*/kv/ao/*"
    operations: [probe, store, list]
  - refs: "safe://bao/kv/ao"
    operations: [list]
  - refs: "safe://bao/kv/closed/*"
    operations: [probe]
    note: "AO allows it, OpenBao's policy does not"
  - refs: "safe://bao/database/creds/ao-ro"
    operations: [probe, lease, renew, revoke]
  - refs: "safe://bao/auth/*"
    operations: [revoke]
    note: "an operator may end a login AO holds"
YAML
safe() { HOME="$D/estate/home" "$SAFE" "$@"; }
# run: NAME WANTED-EXIT command… — output to out/NAME.txt
run() { name="$1"; want="$2"; shift 2; "$@" > "$D/out/$name.txt" 2>&1; rc=$?; [ "$rc" = "$want" ] || { cat "$D/out/$name.txt" >&2; fail "$name: exit $rc, expected $want"; }; }
has() { grep -q -- "$2" "$D/out/$1.txt" || { cat "$D/out/$1.txt" >&2; fail "$1: no \`$2\`"; }; }
gauge() { safe list leases --emit gauges | python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1],"-"))' "$1"; }
tokens() { api GET 'auth/token/accessors?list=true' $R | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["data"]["keys"]))'; }

run caps 0 safe show capabilities --backend bao
has caps 'driver   built'; has caps 'secrets  get, lease, store, list, versions'
ok "show capabilities: the bao driver is built — get, lease, store, list, versions"
T0="$(tokens)"

# ── KV v2: write (versions), test, list, versions ───────────────────
V1="$(openssl rand -hex 12)"; V2="$(openssl rand -hex 12)"; U1="$(openssl rand -hex 6)"
printf '%s\n' "$V1" | safe set secret --secret 'safe://bao/kv/ao/app/db#password' > "$D/out/set1.txt" 2>&1 || fail "set secret: $(cat "$D/out/set1.txt")"
printf '%s\n' "$U1" | safe set secret --secret 'safe://bao/kv/ao/app/db#username' > "$D/out/set2.txt" 2>&1 || fail "set secret (a second field)"
printf '%s\n' "$V2" | safe set secret --secret 'safe://bao/kv/ao/app/db#password' > "$D/out/set3.txt" 2>&1 || fail "set secret (a new version)"
has set3 'stored safe://bao/kv/ao/app/db#password in bao (bao)'
api GET kv/data/ao/app/db $R --out "$D/keys/read.json"
[ "$(jget "$D/keys/read.json" data.data.password)" = "$V2" ] && [ "$(jget "$D/keys/read.json" data.data.username)" = "$U1" ] && [ "$(jget "$D/keys/read.json" data.metadata.version)" = 3 ] \
  || fail "OpenBao does not hold what set secret wrote (both fields, version 3)"
ok "set secret through AppRole: three writes are three versions, the other field kept (read back from OpenBao itself)"
run test-kv 0 safe test ref --reference 'safe://bao/kv/ao/app/db#password'
has test-kv '^result  *readable'; has test-kv '^backend  *bao (bao, configured)'
run test-nofield 1 safe test ref --reference 'safe://bao/kv/ao/app/db#serial'
has test-nofield 'not-found'
run test-nopath 1 safe test ref --reference 'safe://bao/kv/ao/app/none#password'
ok "test ref: readable (exit 0); a field and a path that are not there (exit 1)"
run list-secrets 0 safe list secrets --reference 'safe://bao/kv/ao'
has list-secrets '^app/$'
run list-secrets2 0 safe list secrets --reference 'safe://bao/kv/ao/app'
has list-secrets2 '^db$'
run show-secret 0 safe show secret --secret 'safe://bao/kv/ao/app/db'
[ "$(grep -c '^ *[123]  ' "$D/out/show-secret.txt")" = 3 ] || fail "show secret: three versions expected: $(cat "$D/out/show-secret.txt")"
has show-secret '^ *3 .*current'
ok "list secrets (names), show secret (3 versions, the third current) — metadata only"

# ── the logins ──────────────────────────────────────────────────────
run test-token 0 safe test ref --reference 'safe://baotok/kv/ao/app/db#password'
NV="$(openssl rand -hex 12)"
printf '%s\n' "$NV" | safe set secret --secret 'safe://baons/kv/ao/team/x#password' > "$D/out/set-ns.txt" 2>&1 || fail "set secret in the namespace: $(cat "$D/out/set-ns.txt")"
run test-ns 0 safe test ref --reference 'safe://baons/kv/ao/team/x#password'
run test-ns-root 1 safe test ref --reference 'safe://baotok/kv/ao/team/x#password'
has test-ns-root 'not-found'
ok "a token login; a namespace (its secret is there, and not in the root namespace)"
run test-ca 1 safe test ref --reference 'safe://baoca/kv/ao/app/db#password'
has test-ca '^result  *failed'
grep -qi 'certificate\|UnknownIssuer\|tls' "$D/out/test-ca.txt" || fail "the wrong CA should be a certificate error: $(cat "$D/out/test-ca.txt")"
ok "TLS: a CA that did not sign the server is refused (exit 1, a certificate error)"
run test-badlogin 1 safe test ref --reference 'safe://baobad/kv/ao/app/db#password'
has test-badlogin 'AppRole login'
ok "a wrong secret id: the AppRole login is refused in OpenBao's words (exit 1)"
[ "$(tokens)" = "$T0" ] || fail "tokens left behind: $(tokens) accessors, $T0 before the commands — every AppRole command revokes its own login"
ok "no token outlives its command: OpenBao holds as many tokens as before ($T0)"

# ── the two policies ────────────────────────────────────────────────
run refused-ao 3 safe test ref --reference 'safe://bao/kv/other/x#password'
has refused-ao 'denied'
run refused-bao 1 safe test ref --reference 'safe://bao/kv/closed/x#password'
has refused-bao 'permission denied'
ok "refused by AO's policy (exit 3); allowed by AO but refused by OpenBao's policy (exit 1, permission denied)"

# ── a dynamic credential: leased and revoked at once ────────────────
run test-dyn 0 safe test ref --reference 'safe://bao/database/creds/ao-ro'
has test-dyn '^lease '; has test-dyn 'leased, its value dropped'
[ "$(accounts)" = 0 ] || fail "the tested dynamic account is still in PostgreSQL"
run leases-all 0 safe list leases --state all
has leases-all 'revoked  *dynamic'
[ "$(gauge safe.leases.held)" = 0 ] || fail "a lease is still held after the test"
ok "test ref of a database role: an account made, leased, revoked at once — PostgreSQL has none left"

# ── a lease held by a consumer: renewed while it lives ──────────────
sleep 600 & H1=$!; HOLDERS="$HOLDERS $H1"
run hold1 0 safe test ref --reference 'safe://bao/database/creds/ao-ro' --hold-pid "$H1" --job-id run-1 --job-kind prot.backup
has hold1 "held by pid $H1"
[ "$(accounts)" = 1 ] || fail "one dynamic account expected in PostgreSQL, found $(accounts)"
run leases-held 0 safe list leases
has leases-held 'near-expiry  *dynamic'; has leases-held "pid $H1, job run-1"; has leases-held 'held  *token .*safe://bao/auth/approle'
[ "$(tokens)" = "$((T0 + 1))" ] || fail "the held lease's login should be the one token more"
[ "$(gauge safe.leases.held)" = 2 ] && [ "$(gauge safe.leases.near_expiry)" = 1 ] && [ "$(gauge safe.leases.unrevoked)" = 0 ] || fail "gauges of a held lease and its login: $(safe list leases --emit gauges)"
safe list leases --emit lines > "$D/out/lines.txt"; has lines '^safe_lease_seconds_left,lease='
run renew-notdue 0 safe renew leases
has renew-notdue 'renewed 0, revoked 0'
run renew-dry 0 safe renew leases --before-seconds 100000 --dry-run true
has renew-dry 'would be renewed'; has renew-dry 'DRY RUN: nothing changed'
sleep 3
run renew1 0 safe renew leases --before-seconds 100000
has renew1 'renewed 2, revoked 0'
safe list leases --output json > "$D/out/leases.json"
dyn() { python3 -c 'import json,sys; print([l for l in json.load(open(sys.argv[1]))["leases"] if l["kind"]=="dynamic"][0][sys.argv[2]])' "$D/out/leases.json" "$1"; }
[ "$(dyn renewals)" = 1 ] || fail "the lease should have one renewal"
LEFT="$(dyn seconds_left)"; [ "$LEFT" -ge 58 ] || fail "after the renewal the lease should have its 60 s again, has $LEFT"
ok "a lease held by a running process (pid $H1, job run-1) and the login that took it: listed, in the gauges, both renewed by the pass (60 s again)"

# ── the consumer ends without revoking: the alert, then the operator ──
kill "$H1"; wait "$H1" 2>/dev/null
run leases-unrevoked 1 safe list leases
has leases-unrevoked 'unrevoked  *dynamic'; has leases-unrevoked 'left unrevoked by an ended consumer'
[ "$(gauge safe.leases.unrevoked)" = 2 ] || fail "the gauge safe.leases.unrevoked should be 2 (the credential and its login)"
run pass-alert 1 safe renew leases --revoke-ended false
has pass-alert 'left unrevoked: the consumer'
safe list events --pattern > "$D/out/events.txt" 2>&1 || fail "the audit chain"
run pass-alert2 1 safe renew leases --revoke-ended false
safe list events --pattern > "$D/out/events.txt" 2>&1 || fail "the audit chain"
[ "$(grep -c ' unrevoked ' "$D/out/events.txt")" = 2 ] || fail "one alert event \`unrevoked\` per lease expected in the audit (2, not one per pass)"
[ "$(accounts)" = 1 ] || fail "the account should still exist: nothing revoked it yet"
run revoke-dry 0 safe revoke lease --ended true --dry-run true
has revoke-dry 'DRY RUN: nothing changed — would revoke'
[ "$(accounts)" = 1 ] || fail "a dry run revoked"
run revoke-ended 0 safe revoke lease --ended true --reason "e2e: the consumer died"
has revoke-ended '^revoked '; has revoke-ended '2 of 2 lease(s) revoked'
[ "$(accounts)" = 0 ] || fail "revoke lease did not drop the account in PostgreSQL"
[ "$(tokens)" = "$T0" ] || fail "revoke lease did not end the login"
run leases-clear 0 safe list leases
[ "$(gauge safe.leases.unrevoked)" = 0 ] && [ "$(gauge safe.leases.held)" = 0 ] || fail "the alert should be cleared"
ok "the consumer ended without revoking: list leases exits 1, the gauge counts both, the pass writes ONE alert event per lease; revoke lease --ended drops the account, ends the login and clears it"

# ── the pass revokes what an ended consumer left (the default) ──────
sleep 600 & H2=$!; HOLDERS="$HOLDERS $H2"
run hold2 0 safe test ref --reference 'safe://bao/database/creds/ao-ro' --hold-pid "$H2" --job-id run-2
kill "$H2"; wait "$H2" 2>/dev/null
[ "$(accounts)" = 1 ] || fail "one account expected before the pass"
run pass-revoke 0 safe renew leases
has pass-revoke 'renewed 0, revoked 2, unrevoked found 2'
[ "$(accounts)" = 0 ] || fail "the pass did not revoke the lease its consumer left"
[ "$(tokens)" = "$T0" ] || fail "the pass did not end the login its consumer left"
ok "the pass alone: alert, then revoked at OpenBao — PostgreSQL has no account left, OpenBao no token"

# ── an operator revokes: one lease by name, a job's leases ──────────
sleep 600 & H3=$!; HOLDERS="$HOLDERS $H3"
run hold3 0 safe test ref --reference 'safe://bao/database/creds/ao-ro' --hold-pid "$H3" --job-id run-3
run hold4 0 safe test ref --reference 'safe://bao/database/creds/ao-ro' --hold-pid "$H3" --job-id run-4
[ "$(accounts)" = 2 ] || fail "two accounts expected"
SHORT="$(sed -n 's/^lease  *\([0-9a-f]\{16\}\) .*/\1/p' "$D/out/hold3.txt")"
run revoke-one 0 safe revoke lease --lease "${SHORT:0:8}" --reason "e2e: by name"
has revoke-one "^revoked  *$SHORT"
run revoke-job 0 safe revoke lease --job-id run-4
[ "$(accounts)" = 0 ] || fail "accounts left after revoking by name and by job"
run revoke-none 1 safe revoke lease --lease 0000dead
[ "$(tokens)" = "$((T0 + 1))" ] || fail "run-3's login should still be held (its consumer runs): $(tokens) tokens"
kill "$H3"; wait "$H3" 2>/dev/null
run pass-sweep 0 safe renew leases
ok "revoke lease: by its short name, by --job-id (the credential and its login; the consumer still running); an unknown lease exits 1"
[ "$(tokens)" = "$T0" ] || fail "tokens left behind after the lease commands: $(tokens) vs $T0"
run leases-none 0 safe list leases
has leases-none '^no open lease'
ok "at the end no lease is open and OpenBao holds as many tokens as at the start"

# ── the workflow engine as the consumer: a step's dynamic credential ──
if [ -n "$WFEN" ] && [ -x "$WFEN" ]; then
  mkdir -p "$D/engine/out" "$D/engine/tmp" "$AO_HOME/config"
  echo 'AO_WFEN_ENGINE_MODE=tiny' > "$AO_HOME/config/wfen.env"
  # the workload engine is not part of this test: a stand-in that runs the step
  printf '%s\n' '#!/bin/sh' '[ "$1 $2" = "run --check" ] && exit 0' 'while [ $# -gt 0 ] && [ "$1" != -- ]; do shift; done; shift' 'WLEN_JOB_ID=${WLEN_JOB_ID:-e2e$$}; export WLEN_JOB_ID' 'exec "$@"' > "$D/engine/aoex-wlen"
  chmod 755 "$D/engine/aoex-wlen"
  cat > "$D/engine/card.yaml" <<YAML
name: e2e-load
tasks:
- name: load
  command: >-
    u="\$(printf '%s' "\$DB_ACCOUNT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["username"])')";
    PGPASSWORD="\$(printf '%s' "\$DB_ACCOUNT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["password"])')"
    podman exec -e PGPASSWORD "$PG_C" psql -h 127.0.0.1 -p "$PG_PORT" -U "\$u" -d postgres -Atc 'select current_user' > "$D/engine/out/whoami.txt"
    && podman exec "$PG_C" psql -U postgres -p "$PG_PORT" -Atc "select count(*) from pg_roles where rolname like 'v-%'" > "$D/engine/out/during.txt"
    && sleep 6
  env:
    DB_ACCOUNT: safe://bao/database/creds/ao-ro
YAML
  ( cd "$D/engine" && env -u AO_RUN_ID -u AO_DRY_RUN -u AO_WFEN_ENGINE_MODE -u AO_WF_DEPTH -u WLEN_JOB_ID TMPDIR="$D/engine/tmp" AO_WLEN_BIN="$D/engine/aoex-wlen" AO_MSG_FILE="$D/engine/msgs.jsonl" \
      "$WFEN" --file "$D/engine/card.yaml" > "$D/out/engine.txt" 2>&1 ) & ENGINE=$!
  for i in $(seq 100); do [ -s "$D/engine/out/during.txt" ] && break; kill -0 "$ENGINE" 2>/dev/null || break; sleep 0.2; done
  [ -s "$D/engine/out/during.txt" ] || { wait "$ENGINE"; cat "$D/out/engine.txt" >&2; fail "the engine's step did not get its account"; }
  grep -q '^v-' "$D/engine/out/whoami.txt" || fail "the step did not log in to PostgreSQL as the dynamic account: $(cat "$D/engine/out/whoami.txt")"
  [ "$(cat "$D/engine/out/during.txt")" = 1 ] || fail "one dynamic account expected while the step runs"
  run engine-leases 0 safe list leases
  has engine-leases 'dynamic .*safe://bao/database/creds/ao-ro'; has engine-leases 'token .*safe://bao/auth/approle'
  run engine-renew 0 safe renew leases --before-seconds 100000
  has engine-renew 'renewed 2, revoked 0'
  wait "$ENGINE" || { cat "$D/out/engine.txt" >&2; fail "the engine's run failed"; }
  [ "$(accounts)" = 0 ] || fail "the step ended and its account is still in PostgreSQL"
  [ "$(tokens)" = "$T0" ] || fail "the step ended and its login is still at OpenBao"
  safe list leases --state all --output json > "$D/out/engine-ledger.json"
  [ "$(python3 -c 'import json,sys; print(len([l for l in json.load(open(sys.argv[1]))["leases"] if l["closed_why"] == "the step ended" and l["status"] == "revoked" and l["renewals"] == 1]))' "$D/out/engine-ledger.json")" = 2 ] \
    || fail "the ledger should hold the step's credential and login: renewed once, revoked because the step ended"
  ok "the workflow engine as the consumer: its step logged in to PostgreSQL as $(cat "$D/engine/out/whoami.txt" | cut -c1-12)…, the pass renewed its lease and login while it ran, and both were revoked when the step ended"
else
  echo "left out: no aoex-wfen (AO_WFEN_BIN) — the workflow engine as the consumer is not part of this run"
fi

# ── sealed: a clean backend error; unsealed: it reads again ─────────
api PUT sys/seal $R >/dev/null || fail "seal"
run sealed 1 safe test ref --reference 'safe://bao/kv/ao/app/db#password'
has sealed 'OpenBao is sealed'; has sealed '^result  *failed'
run sealed-tok 1 safe test ref --reference 'safe://baotok/kv/ao/app/db#password'
has sealed-tok 'OpenBao is sealed'
unseal || fail "unseal again"
run unsealed 0 safe test ref --reference 'safe://bao/kv/ao/app/db#password'
ok "a sealed OpenBao: test ref exits 1 with \"OpenBao is sealed\", no value; after the unseal it reads again"

# ── the audit: chained, every lease event there, no value anywhere ──
run events 0 safe list events
safe list events --pattern > "$D/out/events.txt"
for w in 'ok  *lease ' 'ok  *renew ' 'ok  *revoke ' 'ok  *store ' 'ok  *probe ' 'ok  *list ' 'unrevoked  *lease '; do grep -q -- "$w" "$D/out/events.txt" || fail "the audit has no \`$w\` event"; done
for v in "$V1" "$V2" "$U1" "$NV" "$(cat "$D/keys/token")" "$(cat "$D/keys/secret-id")" "$(cat "$ROOT")" "$(cat "$D/keys/pg-password")"; do
  if grep -rqF -- "$v" "$D/out" "$D/estate"; then fail "a secret value is in a command's output or in the estate's files"; fi
done
ok "the audit chain is whole and holds lease, renew, revoke, store, probe, list and the alert; no value in any output, the audit or the ledger"

echo "openbao e2e: ok ($N checks)"
