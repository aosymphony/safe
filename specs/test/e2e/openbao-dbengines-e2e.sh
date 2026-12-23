#!/usr/bin/env bash
# openbao-dbengines-e2e.sh — DYNAMIC DATABASE CREDENTIALS BEYOND POSTGRESQL
# against a REAL OpenBao and REAL databases, through the command line:
# MySQL 8.4 and MariaDB 11 (OpenBao's built-in mysql-database-plugin;
# PostgreSQL is openbao-e2e.sh's). MongoDB 7 runs where the OpenBao image
# has the mongodb-database-plugin (DBE_ENGINES="mysql mariadb mongodb");
# OpenBao 2.7.3's image has not.
#
# Per engine:
#   the owner's setup   the database in a container, OpenBao's database
#                       engine on it with a role whose accounts live 60 s
#   test ref            an account made, leased, revoked at once — the
#                       database has none left
#   held                a lease held by a running process (a job): the
#                       database has the account; the pass renews it;
#                       `revoke lease --job-id` drops it there
#   left                the consumer ended without revoking: the pass raises
#                       the alert and revokes it — the database has none left
# At the end: the audit chain whole, no password in AO's files or the output.
#
#   DBE_E2E_DIR     the run directory (default: a new one under $TMPDIR)
#   AO_SAFE_BIN     the binary (default: from the PATH)
#   DBE_ENGINES     the engines to run (default: "mysql mariadb"; mongodb as well where the plugin is)
#   MYSQL_IMAGE · MARIADB_IMAGE · MONGO_IMAGE   default docker.io/library/mysql:8.4,
#                   docker.io/library/mariadb:11, docker.io/library/mongo:7
set -u
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=openbao-scratch.sh
. "$SELF/openbao-scratch.sh"
MYSQL_IMAGE="${MYSQL_IMAGE:-docker.io/library/mysql:8.4}"
MARIADB_IMAGE="${MARIADB_IMAGE:-docker.io/library/mariadb:11}"
MONGO_IMAGE="${MONGO_IMAGE:-docker.io/library/mongo:7}"
ENGINES="${DBE_ENGINES:-mysql mariadb}"
SAFE="${AO_SAFE_BIN:-$(command -v aoex-safe 2>/dev/null || true)}"
[ -x "$SAFE" ] || skip "no aoex-safe binary (AO_SAFE_BIN)"
command -v podman >/dev/null 2>&1 || skip "no podman"
for e in $ENGINES; do
  case $e in mysql) img=$MYSQL_IMAGE ;; mariadb) img=$MARIADB_IMAGE ;; mongodb) img=$MONGO_IMAGE ;; *) fail "unknown engine $e" ;; esac
  podman image exists "$img" 2>/dev/null || podman pull -q "$img" >/dev/null 2>&1 || skip "the image $img is not here and cannot be pulled"
done
D="${DBE_E2E_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ao-safe-dbe.XXXXXX")}"; mkdir -p "$D" && D="$(cd "$D" && pwd)"
TAG="ao-safe-dbe-$$"; HOLDERS=""
cleanup() { rc=$?; for p in $HOLDERS; do kill "$p" 2>/dev/null; done; for e in mysql mariadb mongodb; do podman rm -f "$TAG-$e" >/dev/null 2>&1; done; bao_scratch_stop; podman unshare rm -rf "$D" 2>/dev/null || rm -rf "$D"; echo "the containers are gone: $(podman ps -a --format '{{.Names}}' | grep -c "^$TAG-") container(s) left"; exit $rc; }
trap cleanup EXIT
bao_scratch_start
R="--token-file $ROOT"
api POST sys/mounts/database $R --data '{"type":"database"}' >/dev/null || fail "mount database"

export AO_HOME="$D/estate/appl" AO_DATA="$D/estate/data"
# HOME is the estate's for aoex only: podman keeps its containers under the real one
SAFE_BIN="$SAFE"; SAFE="$D/estate/aoex-safe"; mkdir -p "$D/estate"
printf '#!/bin/sh\nHOME="%s" exec "%s" "$@"\n' "$D/estate/home" "$SAFE_BIN" > "$SAFE"; chmod 700 "$SAFE"
unset AO_SAFE_CONFIG_DIR AO_RUN_ID AO_DRY_RUN AO_TENANT AO_CONNECTIONS_DIR
mkdir -p "$AO_HOME/config/safe" "$AO_DATA" "$D/estate/home"
printf 'backends:\n  bao:\n    kind: bao\n    address: %s\n    ca_file: %s\n    token_file: %s\n' "$ADDR" "$BAO_CA" "$ROOT" > "$AO_HOME/config/safe/backends.yaml"
cat > "$AO_HOME/config/safe/policy.yaml" <<'YAML'
policy:
  - refs: "safe://bao/database/creds/*"
    operations: [probe, lease, renew, revoke]
  - refs: "safe://bao/auth/*"
    operations: [revoke]
YAML
run() { name="$1"; want="$2"; shift 2; "$@" > "$D/out/$name.txt" 2>&1; rc=$?; [ "$rc" = "$want" ] || { cat "$D/out/$name.txt" >&2; fail "$name: exit $rc, expected $want"; }; }

# ── per engine: start, configure, count the dynamic accounts ────────
start_engine() { # ENGINE PORT
  local e=$1 port=$2 i
  openssl rand -hex 16 > "$D/keys/$e-root"
  case $e in
    mysql|mariadb)
      local img=$MYSQL_IMAGE env=MYSQL_ROOT_PASSWORD_FILE
      [ "$e" = mariadb ] && img=$MARIADB_IMAGE env=MARIADB_ROOT_PASSWORD_FILE
      podman run -d --name "$TAG-$e" --memory 1g --network host -e "$env=/run/rootpw" -v "$D/keys/$e-root:/run/rootpw:ro,Z" "$img" \
        --port="$port" --bind-address=127.0.0.1 >/dev/null 2>"$D/out/$e-run.err" || fail "the $e container: $(cat "$D/out/$e-run.err")"
      local cli=mysql; [ "$e" = mariadb ] && cli=mariadb
      for i in $(seq 200); do podman exec "$TAG-$e" $cli -h 127.0.0.1 -P "$port" -uroot -p"$(cat "$D/keys/$e-root")" -e 'select 1' >/dev/null 2>&1 && break; sleep 0.5; done
      podman exec "$TAG-$e" $cli -h 127.0.0.1 -P "$port" -uroot -p"$(cat "$D/keys/$e-root")" -e 'select 1' >/dev/null 2>&1 || fail "$e does not answer on $port"
      ;;
    mongodb)
      podman run -d --name "$TAG-$e" --memory 1g --network host -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD_FILE=/run/rootpw -v "$D/keys/$e-root:/run/rootpw:ro,Z" "$MONGO_IMAGE" \
        --port "$port" --bind_ip 127.0.0.1 >/dev/null 2>"$D/out/$e-run.err" || fail "the $e container: $(cat "$D/out/$e-run.err")"
      for i in $(seq 200); do podman exec "$TAG-$e" mongosh --quiet --port "$port" -u root -p "$(cat "$D/keys/$e-root")" --authenticationDatabase admin --eval 'db.runCommand({ping:1}).ok' 2>/dev/null | grep -q 1 && break; sleep 0.5; done
      ;;
  esac
}
accounts() { # ENGINE PORT → the number of OpenBao's accounts there
  local e=$1 port=$2 cli=mysql
  case $e in
    mysql|mariadb) [ "$e" = mariadb ] && cli=mariadb
      podman exec "$TAG-$e" $cli -h 127.0.0.1 -P "$port" -uroot -p"$(cat "$D/keys/$e-root")" -N -e "select count(*) from mysql.user where user like 'v-%'" 2>/dev/null ;;
    mongodb)
      podman exec "$TAG-$e" mongosh --quiet --port "$port" -u root -p "$(cat "$D/keys/$e-root")" --authenticationDatabase admin --eval 'db.getSiblingDB("admin").system.users.countDocuments({user: /^v-/})' 2>/dev/null ;;
  esac
}
configure() { # ENGINE PORT
  python3 -I - "$D" "$1" "$2" <<'PY'
import json, os, sys
d, e, port = sys.argv[1], sys.argv[2], sys.argv[3]
root = open("%s/keys/%s-root" % (d, e)).read().strip()
if e in ("mysql", "mariadb"):
    cfg = {"plugin_name": "mysql-database-plugin", "allowed_roles": "ao-%s" % e,
           "connection_url": "{{username}}:{{password}}@tcp(127.0.0.1:%s)/" % port, "username": "root", "password": root}
    role = {"db_name": e, "default_ttl": "60s", "max_ttl": "10m",
            "creation_statements": ["CREATE USER '{{name}}'@'%' IDENTIFIED BY '{{password}}'", "GRANT SELECT ON *.* TO '{{name}}'@'%'"],
            "revocation_statements": ["DROP USER IF EXISTS '{{name}}'@'%'"]}
else:
    cfg = {"plugin_name": "mongodb-database-plugin", "allowed_roles": "ao-%s" % e,
           "connection_url": "mongodb://{{username}}:{{password}}@127.0.0.1:%s/admin" % port, "username": "root", "password": root}
    role = {"db_name": e, "default_ttl": "60s", "max_ttl": "10m",
            "creation_statements": [json.dumps({"db": "admin", "roles": [{"role": "read", "db": "admin"}]})]}
fd = os.open("%s/keys/%s-config.json" % (d, e), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, json.dumps(cfg).encode()); os.close(fd)
open("%s/out/%s-role.json" % (d, e), "w").write(json.dumps(role))
PY
  api POST "database/config/$1" $R --data-file "$D/keys/$1-config.json" >/dev/null || fail "the $1 connection"
  api POST "database/roles/ao-$1" $R --data-file "$D/out/$1-role.json" >/dev/null || fail "the $1 role"
}

for e in $ENGINES; do
  P="$(free_port)"
  start_engine "$e" "$P"
  configure "$e" "$P"
  [ "$(accounts "$e" "$P")" = 0 ] || fail "$e has dynamic accounts before any lease"
  ok "$e: the database in a container, OpenBao's database engine on it (accounts of 60 s)"
  REF="safe://bao/database/creds/ao-$e"
  run "$e-test" 0 "$SAFE" test ref --reference "$REF"
  grep -q 'leased, its value dropped' "$D/out/$e-test.txt" || fail "$e test ref: $(cat "$D/out/$e-test.txt")"
  [ "$(accounts "$e" "$P")" = 0 ] || fail "$e: the tested account is still there"
  ok "$e: test ref — an account made, leased and revoked at once; $e has none left"
  sleep 600 & H=$!; HOLDERS="$HOLDERS $H"
  run "$e-hold" 0 "$SAFE" test ref --reference "$REF" --hold-pid "$H" --job-id "run-$e" --job-kind prot.backup
  [ "$(accounts "$e" "$P")" = 1 ] || fail "$e: one dynamic account expected, found $(accounts "$e" "$P")"
  run "$e-renew" 0 "$SAFE" renew leases --before-seconds 3600
  grep -q 'renewed [1-9]' "$D/out/$e-renew.txt" || fail "$e renew: $(cat "$D/out/$e-renew.txt")"
  run "$e-revoke" 0 "$SAFE" revoke lease --job-id "run-$e"
  [ "$(accounts "$e" "$P")" = 0 ] || fail "$e: revoke lease --job-id left the account"
  kill "$H"; wait "$H" 2>/dev/null
  ok "$e: a lease held by a job — the account there, renewed by the pass, dropped by revoke lease --job-id"
  sleep 600 & H=$!; HOLDERS="$HOLDERS $H"
  run "$e-hold2" 0 "$SAFE" test ref --reference "$REF" --hold-pid "$H" --job-id "run-$e-2"
  kill "$H"; wait "$H" 2>/dev/null
  run "$e-left" 0 "$SAFE" renew leases
  [ "$(accounts "$e" "$P")" = 0 ] || fail "$e: the pass left the account of an ended consumer"
  ok "$e: the consumer ended without revoking — the pass raised the alert and revoked it; $e has none left"
  podman rm -f "$TAG-$e" >/dev/null 2>&1
done

"$SAFE" list events --output json > "$D/out/events.json" 2>&1 || fail "list events (a broken chain?)"
for e in $ENGINES; do grep -q "database/creds/ao-$e" "$D/out/events.json" || fail "no event of $e"; done
for e in $ENGINES; do if grep -rqF -f "$D/keys/$e-root" "$D/out" "$AO_DATA" "$AO_HOME"; then fail "the $e root password lies in AO's files or the output"; fi; done
ok "the audit chain is whole and holds every engine's leases; no password in AO's files or the output"
echo "PASS: $N checks"
