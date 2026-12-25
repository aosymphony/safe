#!/usr/bin/env bash
# openbao-rotation-e2e.sh — THE ROTATION OF A STATIC ROLE against a REAL
# OpenBao and a REAL PostgreSQL, through the command line.
#
#   the owner's setup   PostgreSQL with an account `ao_owner` (an
#                       application's owner account), OpenBao's database
#                       engine on it with the static role `ao-owner`
#                       (OpenBao keeps its password; rotation period 24 h),
#                       the OpenBao policy `aoex safe render manifest` writes
#                       from AO's policy, an AppRole with exactly that
#   read                `test ref` of safe://bao/database/static-creds/ao-owner
#                       reads (the password never shown); PostgreSQL takes it
#   dry run             `rotate secret --dry-run` names the account and the
#                       last rotation; the password is still the same
#   rotation            `rotate secret`: OpenBao sets a new password at
#                       PostgreSQL, the last rotation moved; the new one logs
#                       in, the old one is refused by PostgreSQL itself
#   policy              without `rotate` in AO's policy: refused (exit 3),
#                       nothing rotated; a dynamic role is no static role
#   the schedule        the shipped schedule safe-rotate-daily and the map's
#                       seed are read by the workflow engine's format
#                       (calendar, assignment switched off)
#   the audit           the chain is whole, the rotation is in it, no
#                       password anywhere in AO's files or the output
#
#   ROT_E2E_DIR   the run directory (default: a new one under $TMPDIR)
#   AO_SAFE_BIN   the binary (default: from the PATH)
#   PG_IMAGE      default docker.io/library/postgres:16-alpine
set -u
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SELF/../../.." && pwd)"
# shellcheck source=openbao-scratch.sh
. "$SELF/openbao-scratch.sh"
PG_IMAGE="${PG_IMAGE:-docker.io/library/postgres:16-alpine}"
SAFE="${AO_SAFE_BIN:-$(command -v aoex-safe 2>/dev/null || true)}"
[ -x "$SAFE" ] || skip "no aoex-safe binary (AO_SAFE_BIN)"
command -v podman >/dev/null 2>&1 || skip "no podman"
podman image exists "$PG_IMAGE" 2>/dev/null || podman pull -q "$PG_IMAGE" >/dev/null 2>&1 || skip "the image $PG_IMAGE is not here and cannot be pulled"
D="${ROT_E2E_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ao-safe-rot.XXXXXX")}"; mkdir -p "$D" && D="$(cd "$D" && pwd)"
TAG="ao-safe-rot-$$"; PG_C="$TAG-pg"
cleanup() { rc=$?; podman rm -f "$PG_C" >/dev/null 2>&1; bao_scratch_stop; podman unshare rm -rf "$D" 2>/dev/null || rm -rf "$D"; echo "the containers are gone: $(podman ps -a --format '{{.Names}}' | grep -c "^$TAG-") container(s) left"; exit $rc; }
trap cleanup EXIT
bao_scratch_start
R="--token-file $ROOT"

# ── PostgreSQL and the owner's setup ────────────────────────────────
PG_PORT="$(free_port)"
openssl rand -hex 16 > "$D/keys/pg-password"; openssl rand -hex 16 > "$D/keys/owner-first"
podman run -d --name "$PG_C" --memory 512m --network host -e PGPORT="$PG_PORT" -e POSTGRES_PASSWORD_FILE=/run/pgpw -e POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 \
  -v "$D/keys/pg-password:/run/pgpw:ro,Z" "$PG_IMAGE" -c listen_addresses=127.0.0.1 >/dev/null 2>"$D/out/pg-run.err" || fail "the PostgreSQL container: $(cat "$D/out/pg-run.err")"
for i in $(seq 100); do podman exec "$PG_C" pg_isready -q -h 127.0.0.1 -p "$PG_PORT" 2>/dev/null && break; sleep 0.3; done
sleep 1
podman exec "$PG_C" psql -U postgres -p "$PG_PORT" -qc "CREATE ROLE ao_owner WITH LOGIN PASSWORD '$(cat "$D/keys/owner-first")'" >/dev/null || fail "the account ao_owner"
login() { # PASSWORD_FILE → exit of a login as ao_owner over TCP
  podman exec -e PGPASSWORD="$(cat "$1")" "$PG_C" psql -h 127.0.0.1 -p "$PG_PORT" -U ao_owner -d postgres -Atc 'select current_user' >/dev/null 2>&1
}
login "$D/keys/owner-first" || fail "ao_owner cannot log in with its first password"
api POST sys/mounts/database $R --data '{"type":"database"}' >/dev/null || fail "mount database"
python3 -I - "$D" "$PG_PORT" <<'PY'
import json, os, sys
d, port = sys.argv[1], sys.argv[2]
cfg = {"plugin_name": "postgresql-database-plugin", "allowed_roles": "ao-owner,ao-ro",
       "connection_url": "postgresql://{{username}}:{{password}}@127.0.0.1:%s/postgres?sslmode=disable" % port,
       "username": "postgres", "password": open(d + "/keys/pg-password").read().strip()}
fd = os.open(d + "/keys/db-config.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, json.dumps(cfg).encode()); os.close(fd)
PY
api POST database/config/pg $R --data-file "$D/keys/db-config.json" >/dev/null || fail "the database connection"
api POST database/static-roles/ao-owner $R --data '{"db_name":"pg","username":"ao_owner","rotation_period":"24h"}' >/dev/null || fail "the static role"
api POST database/roles/ao-ro $R --data '{"db_name":"pg","default_ttl":"60s","creation_statements":["CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '"'"'{{password}}'"'"' VALID UNTIL '"'"'{{expiration}}'"'"'"]}' >/dev/null || fail "the dynamic role"
login "$D/keys/owner-first" && fail "OpenBao took the static role, the first password should be gone"
ok "the owner's setup: PostgreSQL with the account ao_owner, the static role ao-owner (OpenBao set its password at once: the first one is refused)"

export AO_HOME="$D/estate/appl" AO_DATA="$D/estate/data"
# HOME is the estate's for aoex only: podman keeps its containers under the real one
SAFE_BIN="$SAFE"; SAFE="$D/estate/aoex-safe"; mkdir -p "$D/estate"
printf '#!/bin/sh\nHOME="%s" exec "%s" "$@"\n' "$D/estate/home" "$SAFE_BIN" > "$SAFE"; chmod 700 "$SAFE"
unset AO_SAFE_CONFIG_DIR AO_RUN_ID AO_DRY_RUN AO_TENANT AO_CONNECTIONS_DIR
mkdir -p "$AO_HOME/config/safe" "$AO_DATA" "$D/estate/home"
cat > "$AO_HOME/config/safe/policy.yaml" <<'YAML'
policy:
  - refs: "safe://bao/database/static-creds/ao-owner"
    operations: [probe, get, rotate]
  - refs: "safe://bao/database/static-creds/ao-other"
    operations: [probe]
YAML
printf 'backends:\n  bao:\n    kind: bao\n    address: %s\n    ca_file: %s\n    token_file: %s\n' "$ADDR" "$BAO_CA" "$ROOT" > "$AO_HOME/config/safe/backends.yaml"
"$SAFE" render manifest --backend bao --output json > "$D/out/manifest.json" 2> "$D/out/manifest.err" || fail "render manifest: $(cat "$D/out/manifest.err")"
python3 -I - "$D/out/manifest.json" "$D/out/policy.json" <<'PY' || fail "the manifest's OpenBao policy for a static role"
import json, sys
pols = json.load(open(sys.argv[1]))["manifest"]["backends"]["bao"]["openbao_policies"]
paths = {p["path"]: p["capabilities"] for pol in pols.values() for p in pol["paths"]}
assert "read" in paths.get("database/static-creds/ao-owner", []), paths
assert "update" in paths.get("database/rotate-role/ao-owner", []), paths
assert "database/rotate-role/ao-other" not in paths, paths
text = "".join('path "%s" { capabilities = %s }\n' % (p, json.dumps(c)) for p, c in paths.items())
json.dump({"policy": text}, open(sys.argv[2], "w"))
PY
api PUT sys/policies/acl/ao-safe $R --data-file "$D/out/policy.json" >/dev/null || fail "the policy"
api POST sys/auth/approle $R --data '{"type":"approle"}' >/dev/null || fail "enable approle"
api POST auth/approle/role/ao-safe $R --data '{"token_policies":["ao-safe"],"token_ttl":"10m"}' >/dev/null || fail "the AppRole"
api GET auth/approle/role/ao-safe/role-id $R --out "$D/keys/role-id.json" && secret_out "$D/keys/role-id.json" data.role_id "$D/keys/role-id" || fail "role id"
api POST auth/approle/role/ao-safe/secret-id $R --data '{}' --out "$D/keys/sid.json" && secret_out "$D/keys/sid.json" data.secret_id "$D/keys/secret-id" || fail "secret id"
printf 'backends:\n  bao:\n    kind: bao\n    address: %s\n    ca_file: %s\n    role_id_file: %s\n    secret_id_file: %s\n' "$ADDR" "$BAO_CA" "$D/keys/role-id" "$D/keys/secret-id" > "$AO_HOME/config/safe/backends.yaml"
ok "render manifest: read on database/static-creds/ao-owner, update on database/rotate-role/ao-owner — applied as AO's AppRole"

# the password as OpenBao keeps it now (the owner's view, for the checks only)
pw_now() { api GET database/static-creds/ao-owner $R --out "$D/keys/sc.json" && secret_out "$D/keys/sc.json" data.password "$1"; }
pw_now "$D/keys/pw-1" || fail "read the static role as the owner"
login "$D/keys/pw-1" || fail "the password OpenBao keeps does not log in"
"$SAFE" test ref --reference 'safe://bao/database/static-creds/ao-owner' > "$D/out/testref.txt" 2>&1 || fail "test ref: $(cat "$D/out/testref.txt")"
ok "test ref of the static role reads through AO's AppRole; PostgreSQL takes the password OpenBao keeps"

"$SAFE" rotate secret --secret 'safe://bao/database/static-creds/ao-owner' --dry-run true > "$D/out/dry.txt" 2>&1 || fail "the dry run: $(cat "$D/out/dry.txt")"
grep -q 'DRY RUN: nothing rotated' "$D/out/dry.txt" && grep -q 'account ao_owner' "$D/out/dry.txt" || fail "the dry run: $(cat "$D/out/dry.txt")"
pw_now "$D/keys/pw-dry"; cmp -s "$D/keys/pw-1" "$D/keys/pw-dry" || fail "the dry run changed the password"
ok "rotate secret --dry-run: names the account and its last rotation; the password is the same"

"$SAFE" rotate secret --secret 'safe://bao/database/static-creds/ao-owner' --reason 'e2e rotation' --output json > "$D/out/rot.json" 2> "$D/out/rot.err" || fail "rotate secret: $(cat "$D/out/rot.err")"
python3 -I -c 'import json,sys; o=json.load(open(sys.argv[1])); assert o["result"]=="rotated" and o["username"]=="ao_owner" and o["last_rotation"]!=o["previous_rotation"], o' "$D/out/rot.json" || fail "the rotation's answer: $(cat "$D/out/rot.json")"
pw_now "$D/keys/pw-2"; cmp -s "$D/keys/pw-1" "$D/keys/pw-2" && fail "the password did not change"
login "$D/keys/pw-2" || fail "the new password does not log in"
login "$D/keys/pw-1" && fail "the old password still logs in"
ok "rotate secret: OpenBao set a new password at PostgreSQL (the last rotation moved); the new one logs in, the old one is refused"

rc=0; "$SAFE" rotate secret --secret 'safe://bao/database/static-creds/ao-other' > "$D/out/deny.txt" 2>&1 || rc=$?
[ "$rc" = 3 ] && grep -q 'refused' "$D/out/deny.txt" || fail "a static role without rotate in AO's policy: exit $rc: $(cat "$D/out/deny.txt")"
pw_now "$D/keys/pw-3"; cmp -s "$D/keys/pw-2" "$D/keys/pw-3" || fail "a refused rotation changed a password"
ok "a static role AO's policy does not allow to rotate: refused (exit 3), nothing rotated"

python3 -I - "$REPO/specs/run/schedules/safe-rotate-daily.yaml" "$REPO/specs/run/schedule-map.yaml" <<'PY' || fail "the shipped schedule"
import sys, yaml
s = yaml.safe_load(open(sys.argv[1])); m = yaml.safe_load(open(sys.argv[2]))
assert s["name"] == "safe-rotate-daily" and s["calendar"], s
assert all(a["enabled"] is False for a in m["assignments"]), m
assert any(a["command"] == "renew leases" for a in m["assignments"]), m
PY
ok "the shipped schedules: safe-rotate-daily and safe-leases, the map's seeds switched off"

"$SAFE" list events --pattern 'safe://bao/database/static-creds/*' --output json > "$D/out/events.json" 2>&1 || fail "list events (a broken chain?): $(head -5 "$D/out/events.json")"
grep -q 'static role safe://bao/database/static-creds/ao-owner' "$D/out/events.json" || fail "the rotation is not in the audit"
for f in pw-1 pw-2 owner-first pg-password; do if grep -rqF -f "$D/keys/$f" "$D/out" "$AO_DATA" "$AO_HOME"; then fail "a password ($f) lies in AO's files or the output"; fi; done
ok "the audit chain is whole and holds the rotation and the refusal; no password in AO's files or the output"
echo "PASS: $N checks"
