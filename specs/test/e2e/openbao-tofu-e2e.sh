#!/usr/bin/env bash
# openbao-tofu-e2e.sh — AO'S OPENBAO POLICIES APPLIED BY OPENTOFU against a
# REAL OpenBao.
#
#   render              `aoex safe render manifest --format tofu` from AO's
#                       policy: the vault provider of the OpenTofu registry,
#                       one vault_policy per principal
#   apply               `tofu init`, `tofu plan`, `tofu apply` with the
#                       owner's (root) token: the policies are in OpenBao,
#                       their text the manifest's
#   used                an AppRole with the applied policy: `aoex safe set
#                       secret` and `test ref` work under it; a path outside
#                       AO's policy is refused by OpenBao itself
#   idempotent          a second `tofu plan` changes nothing; after a change
#                       of AO's policy the plan updates the policy in place
#
#   TOFU_E2E_DIR   the run directory (default: a new one under $TMPDIR)
#   AO_SAFE_BIN    the binary (default: from the PATH)
#   TOFU_BIN       OpenTofu (default: from the PATH); the vault provider is
#                  fetched from the OpenTofu registry (SKIP without it)
set -u
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=openbao-scratch.sh
. "$SELF/openbao-scratch.sh"
SAFE="${AO_SAFE_BIN:-$(command -v aoex-safe 2>/dev/null || true)}"
TOFU="${TOFU_BIN:-$(command -v tofu 2>/dev/null || true)}"
[ -x "$SAFE" ] || skip "no aoex-safe binary (AO_SAFE_BIN)"
[ -n "$TOFU" ] && [ -x "$TOFU" ] || skip "no OpenTofu binary (TOFU_BIN)"
D="${TOFU_E2E_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ao-safe-tofu.XXXXXX")}"; mkdir -p "$D" && D="$(cd "$D" && pwd)"
TAG="ao-safe-tofu-$$"
cleanup() { rc=$?; bao_scratch_stop; podman unshare rm -rf "$D" 2>/dev/null || rm -rf "$D"; echo "the containers are gone: $(podman ps -a --format '{{.Names}}' | grep -c "^$TAG-") container(s) left"; exit $rc; }
trap cleanup EXIT
bao_scratch_start
R="--token-file $ROOT"
api POST sys/mounts/kv $R --data '{"type":"kv","options":{"version":"2"}}' >/dev/null || fail "mount kv v2"
api POST sys/auth/approle $R --data '{"type":"approle"}' >/dev/null || fail "enable approle"

export AO_HOME="$D/estate/appl" AO_DATA="$D/estate/data"
SAFE_BIN="$SAFE"; SAFE="$D/estate/aoex-safe"; mkdir -p "$D/estate"
printf '#!/bin/sh\nHOME="%s" exec "%s" "$@"\n' "$D/estate/home" "$SAFE_BIN" > "$SAFE"; chmod 700 "$SAFE"
unset AO_SAFE_CONFIG_DIR AO_RUN_ID AO_DRY_RUN AO_TENANT AO_CONNECTIONS_DIR
mkdir -p "$AO_HOME/config/safe" "$AO_DATA" "$D/estate/home" "$D/tofu"
printf 'backends:\n  bao:\n    kind: bao\n    address: %s\n    ca_file: %s\n    token_file: %s\n' "$ADDR" "$BAO_CA" "$ROOT" > "$AO_HOME/config/safe/backends.yaml"
policy() { cat > "$AO_HOME/config/safe/policy.yaml" <<YAML
policy:
  - refs: "safe://bao/kv/ao/*"
    principals: ["svc:ao-wfen-worker"]
    operations: [probe, store$1]
YAML
}
policy ""
"$SAFE" render manifest --backend bao --format tofu > "$D/tofu/main.tf" 2> "$D/out/render.err" || fail "render manifest --format tofu: $(cat "$D/out/render.err")"
grep -q 'resource "vault_policy" "bao__ao_wfen_worker"' "$D/tofu/main.tf" || fail "no vault_policy in: $(cat "$D/tofu/main.tf")"
ok "render manifest --format tofu: the vault provider for the backend bao, one vault_policy for svc:ao-wfen-worker"

export VAULT_TOKEN="$(cat "$ROOT")" TF_IN_AUTOMATION=1 TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$HOME/.cache/ao-tofu-plugins}"
mkdir -p "$TF_PLUGIN_CACHE_DIR"
( cd "$D/tofu" && "$TOFU" init -input=false -no-color ) > "$D/out/init.txt" 2>&1 || skip "tofu init cannot fetch the vault provider: $(tail -3 "$D/out/init.txt")"
( cd "$D/tofu" && "$TOFU" validate -no-color ) > "$D/out/validate.txt" 2>&1 || fail "tofu validate: $(cat "$D/out/validate.txt")"
( cd "$D/tofu" && "$TOFU" apply -input=false -auto-approve -no-color ) > "$D/out/apply.txt" 2>&1 || fail "tofu apply: $(tail -20 "$D/out/apply.txt")"
grep -q 'Apply complete! Resources: 1 added' "$D/out/apply.txt" || fail "tofu apply: $(tail -5 "$D/out/apply.txt")"
api GET sys/policies/acl/ao-wfen-worker $R --out "$D/out/pol.json" || fail "the policy is not in OpenBao"
"$SAFE" render manifest --backend bao --output json > "$D/out/manifest.json"
python3 -I - "$D/out/pol.json" "$D/out/manifest.json" <<'PY' || fail "the applied policy is not the manifest's"
import json, sys
applied = json.load(open(sys.argv[1]))["data"]["policy"]
paths = json.load(open(sys.argv[2]))["manifest"]["backends"]["bao"]["openbao_policies"]["ao-wfen-worker"]["paths"]
want = "".join('path "%s" { capabilities = %s }\n' % (p["path"], json.dumps(p["capabilities"], separators=(",", ":"))) for p in paths)
norm = lambda s: s.replace(" ", "").replace("\n", "")
assert norm(applied) == norm(want), (applied, want)
PY
ok "tofu init, validate, apply: the policy ao-wfen-worker is in OpenBao, its text the manifest's"

api POST auth/approle/role/ao-wfen-worker $R --data '{"token_policies":["ao-wfen-worker"],"token_ttl":"5m"}' >/dev/null || fail "the AppRole"
api GET auth/approle/role/ao-wfen-worker/role-id $R --out "$D/keys/rid.json" && secret_out "$D/keys/rid.json" data.role_id "$D/keys/role-id" || fail "role id"
api POST auth/approle/role/ao-wfen-worker/secret-id $R --data '{}' --out "$D/keys/sid.json" && secret_out "$D/keys/sid.json" data.secret_id "$D/keys/secret-id" || fail "secret id"
printf 'backends:\n  bao:\n    kind: bao\n    address: %s\n    ca_file: %s\n    role_id_file: %s\n    secret_id_file: %s\n' "$ADDR" "$BAO_CA" "$D/keys/role-id" "$D/keys/secret-id" > "$AO_HOME/config/safe/backends.yaml"
cat > "$AO_HOME/config/safe/policy.yaml" <<'YAML'
policy:
  - refs: "safe://bao/kv/*"
    operations: [probe, store]
YAML
openssl rand -hex 12 | "$SAFE" set secret --secret 'safe://bao/kv/ao/db#password' > "$D/out/set.txt" 2>&1 || fail "set secret under the applied policy: $(cat "$D/out/set.txt")"
"$SAFE" test ref --reference 'safe://bao/kv/ao/db#password' > "$D/out/ref.txt" 2>&1 || fail "test ref: $(cat "$D/out/ref.txt")"
rc=0; openssl rand -hex 12 | "$SAFE" set secret --secret 'safe://bao/kv/other/db#password' > "$D/out/deny.txt" 2>&1 || rc=$?
[ "$rc" = 1 ] && grep -q 'permission denied' "$D/out/deny.txt" || fail "a path outside AO's policy: exit $rc: $(cat "$D/out/deny.txt")"
ok "under the applied policy: set secret and test ref on kv/ao/*; a path outside it refused by OpenBao (permission denied)"

printf 'backends:\n  bao:\n    kind: bao\n    address: %s\n    ca_file: %s\n    token_file: %s\n' "$ADDR" "$BAO_CA" "$ROOT" > "$AO_HOME/config/safe/backends.yaml"
policy ""
"$SAFE" render manifest --backend bao --format tofu > "$D/tofu/main.tf"
( cd "$D/tofu" && "$TOFU" plan -input=false -detailed-exitcode -no-color ) > "$D/out/plan0.txt" 2>&1; rc=$?
[ "$rc" = 0 ] || fail "a second plan should change nothing (exit $rc): $(tail -20 "$D/out/plan0.txt")"
policy ", list"
"$SAFE" render manifest --backend bao --format tofu > "$D/tofu/main.tf"
( cd "$D/tofu" && "$TOFU" plan -input=false -detailed-exitcode -no-color ) > "$D/out/plan1.txt" 2>&1; rc=$?
[ "$rc" = 2 ] && grep -q '1 to change' "$D/out/plan1.txt" || fail "a changed AO policy should update the policy in place (exit $rc): $(tail -20 "$D/out/plan1.txt")"
ok "idempotent: a second plan changes nothing; a changed AO policy is one policy updated in place"
if grep -rqF -f "$ROOT" "$D/tofu"/*.tf "$D/out" "$AO_DATA" "$AO_HOME"; then fail "the root token lies in the rendered files or AO's"; fi
ok "no token in the rendered OpenTofu files (the owner's token from VAULT_TOKEN only)"
echo "PASS: $N checks"
