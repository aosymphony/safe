#!/usr/bin/env bash
# move-secrets-e2e.sh stand-in|openbao — `aoex safe move secrets` END TO END
# with the families that read what moves: every kind AO keeps in a file goes
# into the store and is read back BY ITS OWN CONSUMER through safe's resolver
# (`aoex-safe resolve ref`):
#
#   wfen-credential    a credential's ref:          (a stand-in `aoex wfen test credential`)
#   connection-secret  a connection's <field>_ref:   aoex prvd [--family F] check connection
#   idp-client-secret  identity.yaml client_secret_ref: (no identity provider here: --confirm-by store)
#   service-key        service/<name>.key.ref        aoex usrm check service-account
#   session-key        session.key.ref, access.key.ref  aoex usrm check keys (the fingerprints)
#   ctpl-jwt-secret    ctpl/jwt.secret.ref           aoex ctpl check jwt-secret (where ctpl is installed)
#   ai-key             keys.env <VAR>_ref=           safe's resolver for guip (the daemon reads it so, per use) and
#                                                    for the docs translator (the host's Anthropic key: it moves too)
#   docu-secret        confluence.env, api-key.txt.ref  safe's resolver for docu (the wiki sync reads it so)
#
# and the kinds that stay or are held on purpose: the store's own login files
# (config/secrets/openbao/*-id), the snapshots' key, a TLS key;
# then: a store that cannot answer is a refusal at the consumer (no other
# key, none created; the file only as the named fallback), --remove-old
# removes the old files, --back puts every file back byte for byte; the
# session key moved again is ROTATED (`aoex safe rotate secret`: a new key at
# a new path, the old one under previous:, the consumer loads the new one) and
# a service key's rotation is refused with op/usrm's way; no value is in any
# output, journal or audit line.
#
# The store: `stand-in` — specs/example/fixtures/openbao-stand-in.py on the
# loopback (python3); `openbao` — a real OpenBao dev server in a rootless
# podman container on the loopback (BAO_IMAGE, default
# quay.io/openbao/openbao:latest), removed by its exact name at the end.
# Where it cannot run it says `skip: <why>` and exits 0.
#
# Environment: WORK (a scratch directory, made empty), REPO (this checkout;
# default: the script's), `aoex` on PATH (the dispatcher and the families
# usrm, prvd, safe; ctpl optional).
set -euo pipefail

STORE="${1:-stand-in}"
REPO="${REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
WORK="${WORK:?WORK: a scratch directory}"
BAO_IMAGE="${BAO_IMAGE:-quay.io/openbao/openbao:latest}"

skip() { echo "skip: $*"; exit 0; }
fail() { echo "move secrets e2e: FAILED: $*" >&2; exit 1; }
say() { echo "move secrets e2e: $*"; }

command -v aoex >/dev/null || skip "no aoex on PATH"
for f in usrm prvd safe; do
  out=$(aoex "$f" --help 2>&1) || skip "aoex $f is not installed here: ${out:0:120}"
done
HAVE_CTPL=0
if out=$(aoex ctpl check --help 2>&1); then HAVE_CTPL=1; fi

rm -rf "$WORK"; mkdir -p "$WORK"
export AO_HOME="$WORK/appl" AO_DATA="$WORK/data"
unset AO_SAFE_CONFIG_DIR AO_RUN_ID AO_STEP_ID AO_ACCESS_TOKEN AO_DRY_RUN CTPL_JWT_SECRET CTPL_JWT_SECRET_FILE
B="$WORK/store"; mkdir -p "$B" "$WORK/out" "$WORK/bin"
CONTAINER=""
cleanup() {
  if [ -n "$CONTAINER" ]; then podman rm --force "$CONTAINER" >/dev/null 2>&1 || true; fi
  if [ -s "$B/pid" ]; then kill "$(cat "$B/pid")" 2>/dev/null || true; fi
}
trap cleanup EXIT

# ── the store ───────────────────────────────────────────────────────────
case "$STORE" in
  stand-in)
    command -v python3 >/dev/null || skip "no python3 — the stand-in OpenBao cannot run"
    ( umask 077; echo role-mv-e2e > "$B/role-id"; echo sid-mv-e2e-value > "$B/secret-id"; echo '{}' > "$B/kv.json" )
    { setsid python3 "$REPO/specs/example/fixtures/openbao-stand-in.py" serve "$B" --ttl 600 >/dev/null 2>&1 < /dev/null & }
    for _ in $(seq 50); do test -s "$B/url" && break; sleep 0.2; done
    test -s "$B/url" || fail "the stand-in did not start"
    ADDR=$(cat "$B/url")
    LOGIN=$(printf '%s\n' "    role_id_file: $B/role-id" "    secret_id_file: $B/secret-id")
    down() { touch "$B/sealed"; }
    up() { rm -f "$B/sealed"; }
    ;;
  openbao)
    command -v podman >/dev/null || skip "no podman"
    command -v curl >/dev/null || skip "no curl"
    img=$(podman images -q "$BAO_IMAGE" 2>/dev/null || true)
    if [ -z "$img" ]; then podman pull -q "$BAO_IMAGE" >/dev/null 2>&1 || skip "the image $BAO_IMAGE cannot be had"; fi
    TOKEN=$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
    ( umask 077; printf '%s\n' "$TOKEN" > "$B/token" )
    CONTAINER="ao-mvsec-e2e-$$"
    # the host port is podman's choice (-p 127.0.0.1::8200), read back — never one chosen here and let go
    podman run -d --name "$CONTAINER" -p "127.0.0.1::8200" --cap-add IPC_LOCK -e BAO_DEV_ROOT_TOKEN_ID="$TOKEN" \
      "$BAO_IMAGE" server -dev -dev-listen-address=0.0.0.0:8200 >/dev/null 2>"$WORK/out/podman.err" || fail "podman run: $(cat "$WORK/out/podman.err")"
    published=$(podman port "$CONTAINER" 8200/tcp) || fail "podman port $CONTAINER"
    PORT=$(sed -n '1s/.*://p' <<<"$published")
    ADDR="http://127.0.0.1:$PORT"
    for _ in $(seq 60); do curl -sf "$ADDR/v1/sys/health" >/dev/null 2>&1 && break; sleep 0.5; done
    curl -sf "$ADDR/v1/sys/health" >/dev/null || fail "OpenBao does not answer on $ADDR"
    curl -sf -H "X-Vault-Token: $TOKEN" -X POST -d '{"type":"kv","options":{"version":"2"}}' "$ADDR/v1/sys/mounts/kv" >/dev/null || fail "enable kv v2 at kv/"
    LOGIN="    token_file: $B/token"
    down() { podman pause "$CONTAINER" >/dev/null; }
    up() { podman unpause "$CONTAINER" >/dev/null; }
    ;;
  *) fail "the store is stand-in or openbao, not $STORE" ;;
esac
say "the store: $STORE at $ADDR"

# ── a scratch estate ────────────────────────────────────────────────────
mkdir -p "$AO_HOME/config/safe" "$AO_HOME/config/secrets/keycloak" "$AO_HOME/config/wfen/credentials" \
  "$AO_HOME/config/connections/ssh" "$AO_HOME/config/prot/connections/ssh" "$AO_HOME/config/vvft/credentials" \
  "$AO_DATA/ao/service" "$AO_DATA/ao/tls" "$AO_DATA/ctpl" "$AO_HOME/config/ai/users/ann" "$AO_HOME/config/docu/wikijs" \
  "$AO_HOME/config/secrets/openbao"
chmod 0700 "$AO_DATA/ao/service"
{
  echo 'backends:'
  for b in bao bao-migrate; do printf '%s\n' "  $b:" '    kind: bao' "    address: $ADDR" "$LOGIN" '    timeout: 3'; done
} > "$AO_HOME/config/safe/backends.yaml"
printf '%s\n' 'policy:' \
  '  - refs: "safe://bao/kv/ao/*"' '    operations: [get, probe, list]' \
  '  - refs: "safe://bao-migrate/kv/ao/*"' '    operations: [store, probe]' > "$AO_HOME/config/safe/policy.yaml"
SVC_KEY=0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a6978
SVC_HASH=$(printf '%s' "$SVC_KEY" | sha256sum | cut -c1-64)
(
  umask 077
  echo mv-e2e-loader-value > "$AO_HOME/config/secrets/db-loader"
  echo mv-e2e-h1-value > "$AO_HOME/config/secrets/h1"
  echo mv-e2e-prot-h2-value > "$AO_HOME/config/secrets/h2"
  echo mv-e2e-idp-value > "$AO_HOME/config/secrets/keycloak/ao-fleet"
  printf '%s' "$SVC_KEY" > "$AO_DATA/ao/service/wfen.key"
  head -c 32 /dev/urandom > "$AO_DATA/ao/session.key"
  head -c 32 /dev/urandom > "$AO_DATA/ao/access.key"
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$AO_DATA/ctpl/jwt.secret"
  echo k > "$AO_DATA/ao/tls/client-ca.key"
  printf '%s\n' 'TOKEN_ID=ao@pve!vvft' 'TOKEN=mv-e2e-pve-value' > "$AO_HOME/config/vvft/credentials/pve1_8006.env"
  printf '%s\n' '# the host keys' 'ANTHROPIC_API_KEY=mv-e2e-anthropic-host' 'OPENAI_API_KEY=mv-e2e-openai-host' > "$AO_HOME/config/ai/keys.env"
  printf '%s\n' 'ANTHROPIC_API_KEY=mv-e2e-anthropic-ann' > "$AO_HOME/config/ai/users/ann/keys.env"
  printf '%s\n' 'CONFLUENCE_USER=bot@example.net' 'CONFLUENCE_TOKEN=mv-e2e-confluence-token' > "$AO_HOME/config/docu/confluence.env"
  printf '%s\n' 'AO_DOCU_FLEET=/opt/ao/docu' > "$AO_HOME/config/docu/docu.env"
  echo mv-e2e-wikijs-key > "$AO_HOME/config/docu/wikijs/api-key.txt"
  echo role-of-this-node > "$AO_HOME/config/secrets/openbao/role-id"
  echo mv-e2e-openbao-secret-id > "$AO_HOME/config/secrets/openbao/secret-id"
  head -c 32 /dev/urandom > "$AO_HOME/config/secrets/openbao-backup.key"
)
printf '%s\n' 'name: db-loader' 'description: the loader password' "ref: file:$AO_HOME/config/secrets/db-loader" > "$AO_HOME/config/wfen/credentials/db-loader.yaml"
printf '%s\n' 'host: h1.example.net' 'user: u' "password_file: $AO_HOME/config/secrets/h1" > "$AO_HOME/config/connections/ssh/h1.yaml"
printf '%s\n' 'host: h2.example.net' 'user: u' "password_file: $AO_HOME/config/secrets/h2" > "$AO_HOME/config/prot/connections/ssh/h2.yaml"
printf '%s\n' 'providers:' '  - name: kc' '    kind: keycloak' '    base_url: https://sso.example.net' '    realm: ao' '    client_id: ao-fleet' \
  "    client_secret_file: $AO_HOME/config/secrets/keycloak/ao-fleet" > "$AO_DATA/ao/identity.yaml"
printf '%s\n' '[[services]]' 'name = "wfen"' 'roles = ["operator"]' "key = \"$SVC_HASH\"" 'issued = 1' > "$AO_DATA/ao/users.toml"
chmod 0600 "$AO_DATA/ao/users.toml"
# the values a check looks for anywhere (never to be found)
VALUES=(mv-e2e-openai-host mv-e2e-anthropic-host mv-e2e-anthropic-ann mv-e2e-confluence-token mv-e2e-wikijs-key mv-e2e-openbao-secret-id mv-e2e-pve-value mv-e2e-loader-value mv-e2e-h1-value mv-e2e-prot-h2-value mv-e2e-idp-value "$SVC_KEY" "$(cat "$AO_DATA/ctpl/jwt.secret")" "$(base64 -w0 < "$AO_DATA/ao/session.key")" "$(base64 -w0 < "$AO_DATA/ao/access.key")")
# the tree as it was, byte for byte
# (data/ao/access.jsonl: the access log — each resolver call a consumer makes is one line there, micro commands)
snapshot() { ( cd "$WORK" && find appl data -path data/state -prune -o -path appl/config/safe -prune -o -path data/ao/access.jsonl -prune -o -type f -print0 | sort -z | xargs -0 sha256sum ); }
snapshot > "$WORK/out/before.sum"

# the consumer of a wfen credential is a stand-in (the engine's own check
# needs the engine); every other consumer is the family itself
printf '%s\n' '#!/bin/sh' \
  'if [ "$1" = wfen ]; then [ "$1 $2 $3 $4" = "wfen test credential db-loader" ] || exit 2' \
  "  exec grep -q '^ref: safe://bao/kv/ao/wfen/credentials/db-loader#value\$' \"\$AO_HOME/config/wfen/credentials/db-loader.yaml\"; fi" \
  'exec aoex "$@"' > "$WORK/bin/consumers"
printf '%s\n' '#!/bin/sh' 'echo "aoex: this consumer reads no safe:// reference" >&2' 'exit 2' > "$WORK/bin/old-consumers"
chmod 0755 "$WORK/bin/consumers" "$WORK/bin/old-consumers"
KINDS=(--kind wfen-credential --kind connection-secret --kind service-key --kind session-key --kind access-key --kind ai-key --kind docu-secret)
N=11   # wfen 1, connections 2, service 1, session 1, access 1 (named: it moves only when asked for), ai 3 (the host's two, ann's one), docs 2
if [ "$HAVE_CTPL" = 1 ]; then KINDS+=(--kind ctpl-jwt-secret); N=12; else say "ctpl is not installed here: its secret is not moved"; fi
mv_() { AO_AOEX_BIN="$WORK/bin/consumers" aoex safe move secrets --via bao-migrate "$@"; }

# the consumers before: the keys' fingerprints from the files
out=$(aoex usrm check keys --output json) || fail "check keys before: $out"
printf '%s\n' "$out" > "$WORK/out/keys.before.json"

# ── 1. the plan ─────────────────────────────────────────────────────────
mv_ --dry-run true > "$WORK/out/plan.txt" 2>&1 || fail "the dry run: $(tail -5 "$WORK/out/plan.txt")"
plan=$(cat "$WORK/out/plan.txt")
want_plan="DRY RUN: nothing changed — 13 to move, 1 held, 4 stay outside"   # held: the access key, moved only when named
grep -qF "$want_plan" <<<"$plan" || fail "the plan does not say '$want_plan': $(head -3 <<<"$plan")"
for l in "+ password_ref: safe://bao/kv/ao/connections/ssh/h1#password" "+ password_ref: safe://bao/kv/ao/connections/ssh/h2#password" \
  "+ client_secret_ref: safe://bao/kv/ao/idp/ao-fleet#client_secret" "service/wfen.key.ref (new, 0600)" "+ ref: safe://bao/kv/ao/user/session#key" \
  "+ encoding: base64" "+ ref: safe://bao/kv/ao/ctpl#jwt" "+ TOKEN_ref=safe://bao/kv/ao/vvft/credentials/pve1_8006#TOKEN" "- TOKEN=<the value>" "moved only with --kind access-key" \
  "+ OPENAI_API_KEY_ref=safe://bao/kv/ao/ai/host#OPENAI_API_KEY" "+ ANTHROPIC_API_KEY_ref=safe://bao/kv/ao/ai/users/ann#ANTHROPIC_API_KEY" \
  "+ ANTHROPIC_API_KEY_ref=safe://bao/kv/ao/ai/host#ANTHROPIC_API_KEY" "+ CONFLUENCE_TOKEN_ref=safe://bao/kv/ao/docu/confluence#CONFLUENCE_TOKEN" \
  "api-key.txt.ref (new, 0600)" "+ ref: safe://bao/kv/ao/docu/wikijs#api-key" "openbao-login" "the store's own login" "backup-key"; do
  grep -qF -- "$l" <<<"$plan" || fail "the plan lacks: $l"
done
snapshot | cmp -s - "$WORK/out/before.sum" || fail "the dry run changed a file"
test ! -e "$AO_DATA/state/safe/moves" || fail "a dry run kept a journal"
say "the plan: every line that changes (vvft's credentials line by line), nothing written"

# ── 2. a consumer that cannot read the reference: everything put back ────
# (the AI keys and the wiki's secrets are read back through safe's resolver itself: not these consumers) — 3 + 2 items
OLDKINDS=(); for k in "${KINDS[@]}"; do case "$k" in ai-key|docu-secret) unset 'OLDKINDS[-1]' ;; *) OLDKINDS+=("$k") ;; esac; done
rc=0; AO_AOEX_BIN="$WORK/bin/old-consumers" aoex safe move secrets --via bao-migrate "${OLDKINDS[@]}" > "$WORK/out/old.txt" 2>&1 || rc=$?
test "$rc" = 1 || fail "a consumer that cannot read: exit $rc, not 1"
grep -q "0 moved, $((N - 5)) failed" "$WORK/out/old.txt" || fail "not every item failed: $(tail -2 "$WORK/out/old.txt")"
snapshot | cmp -s - "$WORK/out/before.sum" || fail "a refused move left a change behind"
say "a consumer that cannot read: $((N - 5)) items, every line and reference file put back"

# ── 3. the move, each item read by its consumer ─────────────────────────
mv_ "${KINDS[@]}" > "$WORK/out/move.txt" 2>&1 || fail "the move: $(grep -E 'failed|refused' "$WORK/out/move.txt" | head -5)"
grep -q "$N moved, 0 failed" "$WORK/out/move.txt" || fail "the move: $(tail -2 "$WORK/out/move.txt")"
grep -q 'WARNING: the access key moves' "$WORK/out/move.txt" || fail "the access key moved without its warning"
mv_ --kind idp-client-secret --confirm-by store > "$WORK/out/move-idp.txt" 2>&1 || fail "the identity provider's secret: $(tail -3 "$WORK/out/move-idp.txt")"
grep -q '1 moved, 0 failed' "$WORK/out/move-idp.txt" || fail "the identity provider's secret did not move"
grep -q '^password_ref: safe://bao/kv/ao/connections/ssh/h1#password$' "$AO_HOME/config/connections/ssh/h1.yaml" || fail "h1 is not rewritten"
grep -q '^    client_secret_ref: safe://bao/kv/ao/idp/ao-fleet#client_secret$' "$AO_DATA/ao/identity.yaml" || fail "identity.yaml is not rewritten"
grep -qx 'OPENAI_API_KEY_ref=safe://bao/kv/ao/ai/host#OPENAI_API_KEY' "$AO_HOME/config/ai/keys.env" && grep -qx 'ANTHROPIC_API_KEY_ref=safe://bao/kv/ao/ai/host#ANTHROPIC_API_KEY' "$AO_HOME/config/ai/keys.env" && ! grep -q '^ANTHROPIC_API_KEY=' "$AO_HOME/config/ai/keys.env" \
  || fail "keys.env: the host's OpenAI or Anthropic line is not rewritten as its reference"
grep -qx 'CONFLUENCE_TOKEN_ref=safe://bao/kv/ao/docu/confluence#CONFLUENCE_TOKEN' "$AO_HOME/config/docu/confluence.env" && grep -qx 'CONFLUENCE_USER=bot@example.net' "$AO_HOME/config/docu/confluence.env" \
  || fail "confluence.env is not rewritten as planned"
test -e "$AO_HOME/config/secrets/openbao/secret-id" && ! test -e "$AO_HOME/config/secrets/openbao/secret-id.ref" || fail "the store's own login moved"
for r in ao/service/wfen.key.ref ao/session.key.ref ao/access.key.ref; do
  test "$(stat -c %a "$AO_DATA/$r")" = 600 || fail "$r is not 0600"
done
again=$(mv_ --dry-run true 2>&1)
grep -qF "$((2 - HAVE_CTPL)) to move, 0 held, 4 stay outside, $((N + 1)) moved already" <<<"$again" || fail "a second plan: $(head -1 <<<"$again")"
say "moved: $((N + 1)) items, each read back by its consumer through safe's resolver"

# ── 4. the consumers on their own, from the store ───────────────────────
keys=$(aoex usrm check keys --output json) || fail "check keys: $keys"
python3 - "$WORK/out/keys.before.json" "$keys" <<'PY' || fail "check keys: another key than the file's"
import json, sys
before = {k["key"]: k for k in json.load(open(sys.argv[1]))["keys"]}
now = {k["key"]: k for k in json.loads(sys.argv[2])["keys"]}
for k in ("session", "access"):
    assert now[k]["fingerprint"] == before[k]["fingerprint"], (k, now[k], before[k])
    assert now[k]["from"].startswith("safe://bao/kv/ao/user/"), now[k]
PY
out=$(aoex usrm check service-account --service-account wfen) || fail "check service-account: $out"
grep -qF 'safe://bao/kv/ao/service/wfen#key' <<<"$out" || fail "the service key is not the store's: $out"
out=$(aoex prvd check connection --connection ssh/h1 --output json) || fail "check connection ssh/h1: $out"
grep -q '"ok": *true' <<<"$out" || fail "ssh/h1: $out"
out=$(aoex prvd --family prot check connection --connection ssh/h2 --output json) || fail "check connection prot ssh/h2: $out"
if [ "$HAVE_CTPL" = 1 ]; then
  out=$(aoex ctpl check jwt-secret) || fail "check jwt-secret: $out"
  grep -qF 'safe://bao/kv/ao/ctpl#jwt' <<<"$out" || fail "ctpl's secret is not the store's: $out"
fi
say "the consumers on their own: the keys by their fingerprints, the service key, both connections$( [ "$HAVE_CTPL" = 1 ] && echo ", ctpl's secret")"

# ── 5. a store that cannot answer: a refusal, no other key ──────────────
down
rc=0; out=$(aoex usrm check keys 2>&1) || rc=$?
test "$rc" = 1 || fail "check keys with the store down: exit $rc"
grep -q 'REFUSED' <<<"$out" || fail "check keys with the store down says no refusal: $out"
grep -qF "$(python3 -c 'import json,sys; print([k["fingerprint"] for k in json.load(open(sys.argv[1]))["keys"] if k["key"]=="session"][0])' "$WORK/out/keys.before.json")" <<<"$out" && fail "a key was had with the store down"
rc=0; out=$(aoex usrm check service-account --service-account wfen 2>&1) || rc=$?
test "$rc" != 0 && grep -q 'no other key' <<<"$out" || fail "the service key with the store down: exit $rc: $out"
# the file as the named fallback
cp "$AO_DATA/ao/session.key.ref" "$WORK/out/session.ref"
echo 'fallback: file' >> "$AO_DATA/ao/session.key.ref"
out=$(aoex usrm check keys --output json 2>"$WORK/out/fallback.err") || true
grep -q '"key": *"session"' <<<"$out" && python3 - "$WORK/out/keys.before.json" "$out" <<'PY' || fail "the fallback file: $out $(cat "$WORK/out/fallback.err")"
import json, sys
before = {k["key"]: k for k in json.load(open(sys.argv[1]))["keys"]}
now = {k["key"]: k for k in json.loads(sys.argv[2])["keys"]}
assert now["session"].get("fingerprint") == before["session"]["fingerprint"], now["session"]
PY
grep -q 'fallback' "$WORK/out/fallback.err" || fail "the fallback is not said"
cp "$WORK/out/session.ref" "$AO_DATA/ao/session.key.ref"
up
say "the store down: the consumers refuse (no other key, none created); the file only as the named fallback"

# ── 6. the second pass and the way back ─────────────────────────────────
mv_ --remove-old true --kind service-key > "$WORK/out/remove1.txt" 2>&1 || fail "remove-old service-key: $(tail -3 "$WORK/out/remove1.txt")"
test ! -e "$AO_DATA/ao/service/wfen.key" && test -e "$AO_DATA/ao/session.key" || fail "--remove-old --kind service-key removed another kind"
out=$(aoex usrm check service-account --service-account wfen) || fail "the service key from the store alone: $out"
mv_ --remove-old true > "$WORK/out/remove.txt" 2>&1 || fail "remove-old: $(tail -3 "$WORK/out/remove.txt")"
for f in appl/config/secrets/db-loader appl/config/secrets/h1 appl/config/secrets/h2 appl/config/secrets/keycloak/ao-fleet data/ao/session.key data/ao/access.key appl/config/docu/wikijs/api-key.txt; do
  test ! -e "$WORK/$f" || fail "$f is not removed"
done
keys=$(aoex usrm check keys --output json) || fail "check keys from the store alone: $keys"
say "--remove-old: the old files gone (one kind first), the consumers read the store alone"
mv_ --back true > "$WORK/out/back.txt" 2>&1 || fail "back: $(tail -5 "$WORK/out/back.txt")"
snapshot | cmp -s - "$WORK/out/before.sum" || { snapshot | diff "$WORK/out/before.sum" - >&2 || true; fail "back: not every file as it was"; }
test "$(stat -c %a "$AO_DATA/ao/session.key")" = 600 || fail "the session key is not 0600 again"
out=$(aoex usrm check keys --output json) || fail "check keys after back: $out"
grep -qF "\"from\": \"$AO_DATA/ao/session.key\"" <<<"$out" || fail "after back the session key is not the file's: $out"
say "--back: every line and file as it was, byte for byte; the consumers read the files again"

# ── 7. a rotation: the session key moved again, its old file removed, rotated ──
mv_ --kind session-key > "$WORK/out/move-session.txt" 2>&1 || fail "the session key again: $(tail -3 "$WORK/out/move-session.txt")"
rc=0; AO_AOEX_BIN="$WORK/bin/consumers" aoex safe rotate secret --secret 'safe://bao/kv/ao/user/session#key' --via bao-migrate > "$WORK/out/rotate-early.txt" 2>&1 || rc=$?
test "$rc" = 2 && grep -q 'remove-old' "$WORK/out/rotate-early.txt" || fail "a rotation beside the old key file: exit $rc: $(cat "$WORK/out/rotate-early.txt")"
mv_ --remove-old true --kind session-key > "$WORK/out/remove-session.txt" 2>&1 || fail "remove-old session-key: $(tail -3 "$WORK/out/remove-session.txt")"
fp_before=$(aoex usrm check keys --output json | python3 -c 'import json,sys; print([k["fingerprint"] for k in json.load(sys.stdin)["keys"] if k["key"]=="session"][0])')
cp "$AO_DATA/ao/session.key.ref" "$WORK/out/session.ref.before"
AO_AOEX_BIN="$WORK/bin/consumers" aoex safe rotate secret --secret 'safe://bao/kv/ao/user/session#key' --via bao-migrate --dry-run true > "$WORK/out/rotate-dry.txt" 2>&1 || fail "rotate --dry-run: $(cat "$WORK/out/rotate-dry.txt")"
grep -q 'would rotate' "$WORK/out/rotate-dry.txt" && cmp -s "$AO_DATA/ao/session.key.ref" "$WORK/out/session.ref.before" || fail "the rotation's dry run: $(cat "$WORK/out/rotate-dry.txt")"
AO_AOEX_BIN="$WORK/bin/consumers" aoex safe rotate secret --secret 'safe://bao/kv/ao/user/session#key' --via bao-migrate --grace-seconds 3600 > "$WORK/out/rotate.txt" 2>&1 || fail "rotate: $(cat "$WORK/out/rotate.txt")"
grep -q 'the consumer loads the new key' "$WORK/out/rotate.txt" || fail "rotate: $(cat "$WORK/out/rotate.txt")"
grep -qE '^ref: safe://bao/kv/ao/user/session-[0-9]{8}T[0-9]{6}Z#key$' "$AO_DATA/ao/session.key.ref" && grep -qx '  - ref: safe://bao/kv/ao/user/session#key' "$AO_DATA/ao/session.key.ref" \
  && grep -qx 'encoding: base64' "$AO_DATA/ao/session.key.ref" || fail "the rotated reference file: $(cat "$AO_DATA/ao/session.key.ref")"
test "$(stat -c %a "$AO_DATA/ao/session.key.ref")" = 600 || fail "the rotated reference file is not 0600"
keys=$(aoex usrm check keys --output json) || fail "check keys after the rotation: $keys"
fp_after=$(python3 -c 'import json,sys; print([k["fingerprint"] for k in json.loads(sys.argv[1])["keys"] if k["key"]=="session"][0])' "$keys")
test -n "$fp_after" && test "$fp_after" != "$fp_before" || fail "the consumer loads the old key after the rotation"
rc=0; aoex safe rotate secret --secret 'safe://bao/kv/ao/service/wfen#key' --via bao-migrate > "$WORK/out/rotate-svc.txt" 2>&1 || rc=$?
test "$rc" = 1 || fail "a reference nothing names (the service key moved back): exit $rc: $(cat "$WORK/out/rotate-svc.txt")"
mv_ --kind service-key > "$WORK/out/move-svc2.txt" 2>&1 || fail "the service key again: $(tail -3 "$WORK/out/move-svc2.txt")"
rc=0; aoex safe rotate secret --secret 'safe://bao/kv/ao/service/wfen#key' --via bao-migrate > "$WORK/out/rotate-svc.txt" 2>&1 || rc=$?
test "$rc" = 2 && grep -q 'aoex usrm rotate service-account wfen' "$WORK/out/rotate-svc.txt" || fail "a service key's rotation: exit $rc: $(cat "$WORK/out/rotate-svc.txt")"
say "rotate: the session key at a new path, the old one under previous:, the consumer loads the new one; a service key is op/usrm's"

# ── 8. no value anywhere ────────────────────────────────────────────────
for v in "${VALUES[@]}"; do
  if grep -rqF -- "$v" "$AO_DATA/state" "$AO_DATA/ao/access.jsonl" "$WORK/out"; then fail "a value is in an output, the journal or the audit"; fi
done
audit=$(cat "$AO_DATA/state/safe/audit.jsonl")
grep -q 'resolved for user' <<<"$audit" && grep -q 'resolved for prvd' <<<"$audit" && grep -q 'resolved for guip' <<<"$audit" && grep -q 'resolved for docu' <<<"$audit" \
  || fail "the consumers' reads are not in safe's audit"
grep -q 'rotate secret: session-key' <<<"$audit" || fail "the rotation is not in safe's audit"
say "no value in any output, journal or audit line; every consumer read is audited"
echo "move secrets e2e: ok ($STORE)"
