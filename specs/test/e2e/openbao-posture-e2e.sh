#!/usr/bin/env bash
# openbao-posture-e2e.sh — `aoex safe check store` against a REAL OpenBao,
# through the command line: the posture of the store and its key service as
# findings, read only, metadata only.
#
#   the owner's setup   a KV v2 mount with a secret, a transit mount with a
#                       key rotated once and an exportable key, a policy that
#                       grants every path, and two AppRoles: `bao` with the
#                       reader's policy of docs/md/posture.md §4, `narrow`
#                       with the metadata of the KV mount and nothing else
#   the findings        no audit device, the root token of the initialisation
#                       alive, the too broad policy, the exportable key; with
#                       the ages set to a second: the secret and the key not
#                       rotated, the old key version never ended; the seal
#                       reported (Shamir), TLS in order
#   unknown             the login `narrow`: what OpenBao refuses is `unknown`
#                       with the reason, never fine; exit 0
#   fixed               the owner enables an audit device (where OpenBao takes
#                       one over its API) and revokes the root token: the
#                       findings are gone at the next reading
#
# Everything lives in the run directory; the container, the unseal keys and
# the root token are gone at its end. No token and no secret value is in an
# output or in the audit.
#
#   POSTURE_E2E_DIR   the run directory (default: a new one under $TMPDIR)
#   AO_SAFE_BIN       the aoex-safe binary (default: from the PATH)
set -u
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=openbao-scratch.sh
. "$SELF/openbao-scratch.sh"
SAFE="${AO_SAFE_BIN:-$(command -v aoex-safe 2>/dev/null || true)}"
[ -x "$SAFE" ] || skip "no aoex-safe binary (AO_SAFE_BIN)"
D="${POSTURE_E2E_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ao-safe-posture.XXXXXX")}"; mkdir -p "$D" && D="$(cd "$D" && pwd)"
TAG="ao-safe-posture-$$"
cleanup() { rc=$?; bao_scratch_stop; podman unshare rm -rf "$D" 2>/dev/null || rm -rf "$D"; echo "the containers are gone: $(podman ps -a --format '{{.Names}}' | grep -c "^$TAG-") container(s) left"; exit $rc; }
trap cleanup EXIT
bao_scratch_start
R="--token-file $ROOT"

# ── AO's estate: two logins of one OpenBao, AO's policy ─────────────
export AO_HOME="$D/estate/appl" AO_DATA="$D/estate/data"
unset AO_SAFE_CONFIG_DIR AO_RUN_ID AO_DRY_RUN AO_TENANT AO_CONNECTIONS_DIR AO_SESSION
unset AO_SAFE_POSTURE_SECRET_MAX_AGE AO_SAFE_POSTURE_KEY_MAX_AGE AO_SAFE_POSTURE_KEY_OVERLAP_MAX AO_SAFE_POSTURE_SEAL AO_SAFE_POSTURE_MAX_SECRETS
mkdir -p "$AO_HOME/config/safe" "$AO_DATA"
cat > "$AO_HOME/config/safe/backends.yaml" <<YAML
backends:
  bao:
    kind: bao
    address: $ADDR
    ca_file: $BAO_CA
    role_id_file: $D/keys/reader-role-id
    secret_id_file: $D/keys/reader-secret-id
    kv_mounts: [kv]
    key_mounts: [kek]
  narrow:
    kind: bao
    address: $ADDR
    ca_file: $BAO_CA
    role_id_file: $D/keys/narrow-role-id
    secret_id_file: $D/keys/narrow-secret-id
    kv_mounts: [kv]
    key_mounts: [kek]
YAML
cat > "$AO_HOME/config/safe/policy.yaml" <<'YAML'
policy:
  - refs: "safe://*/sys/posture"
    operations: [list]
  - refs: "safe://*/kv/ao/*"
    operations: [list]
  - refs: "safe://*/kek/*"
    operations: [list]
YAML
safe() { "$SAFE" "$@"; }
run() { safe "$@" > "$D/out/last" 2>&1; rc=$?; cat "$D/out/last" >> "$D/out/all"; return $rc; }
want() { local code=$1; shift; run "$@"; local rc=$?; [ $rc = "$code" ] || fail "$* → $rc, not $code: $(cat "$D/out/last")"; }
has() { grep -qE -- "$1" "$D/out/last" || fail "no '$1' in: $(cat "$D/out/last")"; }
hasnot() { grep -qE -- "$1" "$D/out/last" && fail "'$1' in: $(cat "$D/out/last")"; return 0; }

# ── what an OpenBao owner sets up ───────────────────────────────────
cat > "$D/out/reader.json" <<'JSON'
{"policy": "path \"sys/audit\" { capabilities = [\"read\", \"sudo\"] }\npath \"sys/config/state/sanitized\" { capabilities = [\"read\", \"sudo\"] }\npath \"auth/token/accessors\" { capabilities = [\"list\", \"sudo\"] }\npath \"auth/token/lookup-accessor\" { capabilities = [\"update\"] }\npath \"sys/policies/acl\" { capabilities = [\"list\"] }\npath \"sys/policies/acl/*\" { capabilities = [\"read\"] }\npath \"kv/metadata/*\" { capabilities = [\"read\", \"list\"] }\npath \"kek/keys\" { capabilities = [\"list\"] }\npath \"kek/keys/*\" { capabilities = [\"read\"] }\n"}
JSON
printf '%s\n' '{"policy": "path \"kv/metadata/*\" { capabilities = [\"read\", \"list\"] }\n"}' > "$D/out/narrow.json"
printf '%s\n' '{"policy": "path \"*\" { capabilities = [\"create\", \"read\", \"update\", \"delete\", \"list\", \"sudo\"] }\n"}' > "$D/out/wide.json"
python3 -I -c 'import json,secrets,sys; json.dump({"data": {"username": "svc-ao", "password": secrets.token_hex(16)}}, open(sys.argv[1], "w"))' "$D/keys/kv.json"
api POST sys/auth/approle $R --data '{"type":"approle"}' >/dev/null \
  && api POST sys/mounts/kv $R --data '{"type":"kv","options":{"version":"2"}}' >/dev/null \
  && api POST sys/mounts/kek $R --data '{"type":"transit"}' >/dev/null \
  && api PUT sys/policies/acl/ao-posture $R --data-file "$D/out/reader.json" >/dev/null \
  && api PUT sys/policies/acl/ao-narrow $R --data-file "$D/out/narrow.json" >/dev/null \
  && api PUT sys/policies/acl/wide $R --data-file "$D/out/wide.json" >/dev/null \
  && api POST auth/approle/role/reader $R --data '{"token_policies":["ao-posture"],"token_ttl":"10m"}' >/dev/null \
  && api POST auth/approle/role/narrow $R --data '{"token_policies":["ao-narrow"],"token_ttl":"10m"}' >/dev/null || fail "the owner's setup"
for r in reader narrow; do
  api GET "auth/approle/role/$r/role-id" $R --out "$D/keys/$r-role-id.json" && api POST "auth/approle/role/$r/secret-id" $R --data '{}' --out "$D/keys/$r-secret-id.json" || fail "the AppRole $r"
  secret_out "$D/keys/$r-role-id.json" data.role_id "$D/keys/$r-role-id"; secret_out "$D/keys/$r-secret-id.json" data.secret_id "$D/keys/$r-secret-id"
done
for i in $(seq 30); do api POST kv/data/ao/app/db $R --data-file "$D/keys/kv.json" >/dev/null 2>&1 && break; sleep 0.3; done
api GET kv/metadata/ao/app/db $R >/dev/null || fail "the KV v2 secret"
api POST kek/keys/files $R --data '{"type":"aes256-gcm96"}' >/dev/null && api POST kek/keys/files/rotate $R --data '{}' >/dev/null \
  && api POST kek/keys/loose $R --data '{"type":"aes256-gcm96","exportable":true}' >/dev/null || fail "the transit keys"
ok "the owner's setup: a KV v2 secret, a key rotated once, an exportable key, a policy granting every path, two AppRoles"

# ── the findings of a store as it is after its initialisation ───────
want 1 check store --backend bao
has '^bao \(bao\) https://127\.0\.0\.1:[0-9]+ — OpenBao [0-9.]+, seal shamir'
has 'ok +store-seal +seal shamir'
has 'ok +store-tls-off'
has 'FINDING +high +store-audit-off'
has 'FINDING +high +store-root-token .*1 root token\(s\) alive'
has 'ok +store-login-root .*ao-posture'
has 'FINDING +critical +policy-too-broad +policy/wide: .*every path'
has 'FINDING +high +key-exportable +kek/loose'
hasnot 'secret-not-rotated|key-not-rotated|key-old-versions-open'
has '1 secret\(s\) within the age'
cp "$D/out/last" "$D/out/first"
LISTENER="$(grep -E 'store-listener-tls-off' "$D/out/last" | sed 's/  */ /g')"
ok "check store: no audit device, the root token alive, the policy granting every path, the exportable key; seal and TLS reported —$LISTENER"

sleep 3
AO_SAFE_POSTURE_SECRET_MAX_AGE=1s AO_SAFE_POSTURE_KEY_MAX_AGE=1s AO_SAFE_POSTURE_KEY_OVERLAP_MAX=1s want 1 check store --backend bao --scope secrets
has 'FINDING +medium +secret-not-rotated +kv/ao/app/db: version 1, the current one'
has 'fix: aoex safe rotate secret --secret safe://bao/kv/ao/app/db'
AO_SAFE_POSTURE_SECRET_MAX_AGE=1s AO_SAFE_POSTURE_KEY_MAX_AGE=1s AO_SAFE_POSTURE_KEY_OVERLAP_MAX=1s want 1 check store --backend bao --scope keys
has 'FINDING +medium +key-not-rotated +kek/files: version 2, the newest'
has 'FINDING +medium +key-old-versions-open +kek/files: version\(s\) 1 still unwrap'
has 'fix: aoex safe end key --key safe://bao/kek/files'
ok "with the ages set to a second: the secret and the key not rotated, the old key version never ended — from metadata only"

want 1 check store --backend bao --output findings
python3 -I - "$D/out/last" <<'PY' || fail "the readers' document"
import json, sys
d = json.load(open(sys.argv[1]))
assert d["schema"] == "safe-store-posture/1" and d["state"] == "read", d
ids = {f["id"]: f for f in d["value"]}
for want in ("store-audit-off.bao", "store-root-token.bao", "policy-too-broad.bao.policy-wide", "key-exportable.bao.kek-loose"):
    assert want in ids, (want, sorted(ids))
assert all(set(f) == {"id", "kind", "severity", "node", "what", "place", "source", "fix"} for f in d["value"]), d["value"]
assert "store@bao/keys" in d["read"] and "store@bao/secrets" in d["read"], d["read"]
PY
ok "--output findings: the readers' document names the same findings in secm's fields"

# ── a least-privilege login: unknown with the reason, never fine ────
want 0 check store --backend narrow
has 'UNKNOWN +store-audit-off +not read: permission denied on sys/audit'
has 'UNKNOWN +store-root-token +not read: permission denied on auth/token/accessors'
has 'UNKNOWN +policy-too-broad +not read: permission denied on sys/policies/acl'
has 'UNKNOWN +key-not-rotated +kek: not read: permission denied on kek/keys'
hasnot '^ +ok +store-audit-off|^ +ok +store-root-token'
has '1 secret\(s\) within the age'
ok "the login without the reader's policy: every refused check is unknown with its reason, the secrets it may read are judged; exit 0"

# ── the owner fixes: an audit device, the root token revoked ────────
if api PUT sys/audit/file $R --data '{"type":"file","options":{"file_path":"/bao/file/audit.log"}}' > "$D/out/audit.err" 2>&1; then
  want 1 check store --backend bao --scope backend
  has 'ok +store-audit-off +1 audit device\(s\): file/ \(file\)'
  ok "an audit device enabled by the owner: store-audit-off is ok"
else
  ok "this OpenBao takes no audit device over its API ($(head -c 120 "$D/out/audit.err" | tr '\n' ' ')) — declared in its configuration instead; not proven here"
fi
api POST auth/token/revoke-self $R >/dev/null || fail "revoke the root token"
run check store --backend bao --scope access
has 'ok +store-root-token .*none a root token'
ok "the root token revoked: store-root-token is ok at the next reading"

# ── no token and no value anywhere but in <dir>/keys ────────────────
python3 -I - "$D" <<'PY' || fail "a token or a value left its place"
import json, os, sys
d = sys.argv[1]; secrets = [open(f"{d}/keys/root-token").read().strip(), json.load(open(f"{d}/keys/kv.json"))["data"]["password"]]
for n in ("reader-secret-id", "narrow-secret-id"): secrets.append(open(f"{d}/keys/{n}").read().strip())
for base in ("out", "estate"):
    for r, _, fs in os.walk(f"{d}/{base}"):
        for f in fs:
            b = open(os.path.join(r, f), "rb").read()
            assert not any(s.encode() in b for s in secrets), os.path.join(r, f)
PY
safe list events --pattern "safe://*/sys/posture" > "$D/out/last" 2>&1 || fail "the audit chain: $(cat "$D/out/last")"
has 'check store'
ok "no token and no secret value in any output or the audit; every reading is a line of the audit, its chain holds"
echo "openbao posture e2e: ok ($N checks)"
