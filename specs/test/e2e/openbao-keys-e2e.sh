#!/usr/bin/env bash
# openbao-keys-e2e.sh — THE KEYS PLANE against a REAL OpenBao, through the
# command line: create key, show key, rotate key, end key; what the policies
# and the missing second person refuse.
#
#   the owner's setup   a transit engine, the OpenBao policy `aoex safe
#                       render manifest` writes from AO's policy, an AppRole
#                       with exactly that
#   four eyes           with REAL accounts (aoex-usrm): no approval, the
#                       approval of another change, one's own approval —
#                       refused; the approval of another account — used once
#   the overlap         old and new version unwrap; `end key` before its end
#                       ends nothing; after it the old version unwraps nothing
#   a file              `encrypt file` and `decrypt file`: the same file opens
#                       before, in and after the overlap — its key file is
#                       wrapped anew, the encrypted data never changes
#   the data            (AO_SAFE_LIVE_TEST = the test binary transit_live) a
#                       stream stays readable through all of it
#
# Everything lives in the run directory; the container, the unseal keys and
# the root token are gone at its end. No key is printed: the output is
# searched for every token and every wrapped or plain data key of the run.
#
#   KEYS_E2E_DIR    the run directory (default: a new one under $TMPDIR)
#   AO_SAFE_BIN · AO_USRM_BIN   the binaries (default: from the PATH)
set -u
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=openbao-scratch.sh
. "$SELF/openbao-scratch.sh"
SAFE="${AO_SAFE_BIN:-$(command -v aoex-safe 2>/dev/null || true)}"
USRM="${AO_USRM_BIN:-$(command -v aoex-usrm 2>/dev/null || true)}"
[ -x "$SAFE" ] || skip "no aoex-safe binary (AO_SAFE_BIN)"
[ -x "$USRM" ] || skip "no aoex-usrm binary (AO_USRM_BIN)"
D="${KEYS_E2E_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ao-safe-keys.XXXXXX")}"; mkdir -p "$D" && D="$(cd "$D" && pwd)"
TAG="ao-safe-keys-$$"
cleanup() { rc=$?; bao_scratch_stop; podman unshare rm -rf "$D" 2>/dev/null || rm -rf "$D"; echo "the containers are gone: $(podman ps -a --format '{{.Names}}' | grep -c "^$TAG-") container(s) left"; exit $rc; }
trap cleanup EXIT
bao_scratch_start
R="--token-file $ROOT"

# ── AO's estate: the backend, AO's policy, three accounts ───────────
export AO_HOME="$D/estate/appl" AO_DATA="$D/estate/data" AO_PLUGIN_DIR="$D/estate/plugins"
export AO_USERS_FILE="$D/estate/users.toml" AO_ROLES_FILE="$D/estate/roles.yaml" AO_SESSION_FILE="$D/estate/none" AO_IDENTITY_FILE="$D/estate/identity.yaml"
unset AO_SAFE_CONFIG_DIR AO_RUN_ID AO_DRY_RUN AO_TENANT AO_CONNECTIONS_DIR AO_SESSION
mkdir -p "$AO_HOME/config/safe" "$AO_DATA" "$AO_PLUGIN_DIR"
ln -s "$(realpath "$USRM")" "$AO_PLUGIN_DIR/aoex-usrm"
backends() { cat > "$AO_HOME/config/safe/backends.yaml" <<YAML
backends:
  bao:
    kind: bao
    address: $ADDR
    ca_file: $BAO_CA
    role_id_file: $D/keys/role-id
    secret_id_file: $D/keys/secret-id
  lab:
    kind: bao
    production: false
    address: $ADDR
    ca_file: $BAO_CA
    role_id_file: $D/keys/role-id
    secret_id_file: $D/keys/secret-id
YAML
}
backends
cat > "$AO_HOME/config/safe/policy.yaml" <<'YAML'
policy:
  - refs: "safe://bao/kek/estate/*"
    operations: [create-key, rotate]
    require: { ticket: true }
  - refs: "safe://bao/kek/estate/*"
    operations: [list, generate-dek]
  - refs: "safe://bao/kek/estate/retention-10y"
    operations: [unwrap]
  - refs: "safe://bao/kek/estate/sign-*"
    operations: [sign]
  - refs: "safe://lab/kek/estate/*"
    operations: [rotate, list, generate-dek]
YAML
safe() { "$SAFE" "$@"; }
usrm() { "$USRM" "$@"; }

# ── what an OpenBao owner sets up: from AO's own manifest ───────────
safe render manifest --backend bao --output json > "$D/out/manifest.json" || fail "render manifest"
python3 -I - "$D/out/manifest.json" "$D/out/policy.json" <<'PY' || fail "the manifest's OpenBao policy"
import json, sys
pols = json.load(open(sys.argv[1]))["manifest"]["backends"]["bao"]["openbao_policies"]
assert len(pols) == 1, pols
text = "".join('path "%s" { capabilities = %s }\n' % (p["path"], json.dumps(p["capabilities"])) for p in list(pols.values())[0]["paths"])
assert "export" not in text and "kek/estate/keys/+/rotate" in text, text
json.dump({"policy": text}, open(sys.argv[2], "w"))
PY
api POST sys/auth/approle $R --data '{"type":"approle"}' >/dev/null && api POST sys/mounts/kek/estate $R --data '{"type":"transit"}' >/dev/null \
  && api PUT sys/policies/acl/ao-keys $R --data-file "$D/out/policy.json" >/dev/null \
  && api POST auth/approle/role/ao-keys $R --data '{"token_policies":["ao-keys"],"token_ttl":"10m"}' >/dev/null \
  && api GET auth/approle/role/ao-keys/role-id $R --out "$D/keys/role-id.json" && api POST auth/approle/role/ao-keys/secret-id $R --data '{}' --out "$D/keys/secret-id.json" || fail "the owner's setup"
secret_out "$D/keys/role-id.json" data.role_id "$D/keys/role-id"; secret_out "$D/keys/secret-id.json" data.secret_id "$D/keys/secret-id"
ok "the owner's setup: a transit engine at kek/estate and the policy AO's own manifest names — nothing more"

usrm define login-policy --factors 1 >/dev/null || fail "login policy"
account() { printf '%s\n' "$2" | AO_SESSION="${ADMIN:-}" usrm add local-account --user "$1" ${3:+--account-role "$3"} --password-stdin true >/dev/null; }
login() { printf '%s\n' "$2" | env -u AO_SESSION AO_SESSION_FILE="$D/estate/s-$1" "$USRM" login --user "$1" --password-stdin true --print-token true 2>/dev/null | sed -n 's/^export AO_SESSION=//p'; }
account root Root-pass-1 && ADMIN="$(login root Root-pass-1)" && account bob Bobs-pass-1 operator && account ann Anns-pass-1 approver || fail "the accounts"
BOB="$(login bob Bobs-pass-1)"; ANN="$(login ann Anns-pass-1)"
[ -n "$BOB" ] && [ -n "$ANN" ] || fail "the sessions"
ok "an estate with accounts: bob (operator), ann (approver)"

K=safe://bao/kek/estate/retention-10y
run() { AO_SESSION="$BOB" safe "$@" > "$D/out/last" 2>&1; rc=$?; cat "$D/out/last" >> "$D/out/all"; return $rc; }
want_it() { local code=$1 text=$2; shift 2; run "$@"; local rc=$?; [ $rc = "$code" ] || fail "$* → $rc, not $code: $(cat "$D/out/last")"; grep -qF -- "$text" "$D/out/last" || fail "$*: no '$text' in: $(cat "$D/out/last")"; }
want() { want_it "$@"; }
bao_min() { api GET "kek/estate/keys/retention-10y" $R > "$D/out/k.json" && jget "$D/out/k.json" data.min_decryption_version; }
latest() { api GET "kek/estate/keys/retention-10y" $R > "$D/out/k.json" && jget "$D/out/k.json" data.latest_version; }

want 1 "not found" show key --key $K
want 3 "a ticket reference" create key --key $K
want 0 "DRY RUN: nothing changed" create key --key $K --ticket CHG-1 --dry-run true
want 1 "not found" show key --key $K
want 0 "version 1" create key --key $K --ticket CHG-1
want 1 "exists already" create key --key $K --ticket CHG-1
[ "$(jget <(api GET kek/estate/keys/retention-10y $R) data.exportable)" = False ] || fail "the key is exportable"
ok "create key: the policy's ticket asked for, made once, not exportable"

# a data key under version 1 (by the engine's owner: AO's command line is never given one)
api POST kek/estate/datakey/wrapped/retention-10y $R --data '{"bits":256}' --out "$D/keys/wrapped.json" || fail "a data key"
decrypts() { python3 -I -c 'import json,sys; json.dump({"ciphertext": json.load(open(sys.argv[1]))["data"]["ciphertext"]}, open(sys.argv[2],"w"))' "$1" "$D/keys/ct.json"; api POST kek/estate/decrypt/retention-10y $R --data-file "$D/keys/ct.json" --out "$D/keys/plain.json" 2>"$D/out/decrypt.err"; }
decrypts "$D/keys/wrapped.json" || fail "version 1 unwraps"

# ── a file under a data key of its own ──────────────────────────────
F="$D/files"; mkdir -p "$F"; python3 -I -c 'import secrets,sys; open(sys.argv[1],"w").write(("line " + secrets.token_hex(32) + "\n") * 4000)' "$F/plain"
opens() { rm -f "$F/back"; want 0 "data key of $K version $2" decrypt file --file "$1" --out "$F/back"; cmp -s "$F/plain" "$F/back" || fail "$1 does not open to the plain file"; }
want 3 "never to the command line" encrypt file --file "$F/plain" --key $K
[ "$(ls "$F")" = plain ] || fail "a refused command wrote something"
# as a step of a run: the engine names it in AO_RUN_ID
want() { local job=""; case "$3" in encrypt|decrypt) job=files-drill ;; esac; AO_RUN_ID="$job" want_it "$@"; }
want 0 "DRY RUN: nothing changed" encrypt file --file "$F/plain" --key $K --dry-run true
[ "$(ls "$F")" = plain ] || fail "the dry run wrote something"
want 0 "under $K version 1" encrypt file --file "$F/plain" --key $K
want 1 "is there already" encrypt file --file "$F/plain" --key $K
want 1 "encrypted already" encrypt file --file "$F/plain.enc" --key $K
grep -qF "$(head -1 "$F/plain" | cut -c6-40)" "$F/plain.enc" "$F/plain.enc.key" && fail "the plain text lies in the encrypted file"
[ "$(stat -c %a "$F/plain.enc")" = 600 ] || fail "the encrypted file is not private"
opens "$F/plain.enc" 1
want 1 "is there already" decrypt file --file "$F/plain.enc" --out "$F/back"
python3 -I - "$F/plain.enc" "$F/changed.enc" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read()); b[len(b) // 2] ^= 1; open(sys.argv[2], "wb").write(b)
PY
want 1 "changed.enc" decrypt file --file "$F/changed.enc" --out "$F/none"; [ ! -e "$F/none" ] || fail "a changed file left something"
api POST kek/estate/keys/files $R --data '{"type":"aes256-gcm96"}' >/dev/null || fail "a second key, made by the engine's owner"
want 0 "version 1" encrypt file --file "$F/plain" --key safe://lab/kek/estate/files --out "$F/sealed.enc"
want 3 "no rule allows" decrypt file --file "$F/sealed.enc" --out "$F/none"
want 0 "1 wrapped data key(s)" show key --key $K
cp "$F/plain.enc" "$F/lone.enc"; SUM="$(sha256sum < "$F/plain.enc")"
ok "a file encrypted under a data key of its own opens again; typed by hand it is refused, a changed file, an existing target and a key the policy does not open leave nothing"

# ── four eyes ───────────────────────────────────────────────────────
want 3 "four eyes" rotate key --key $K --ticket CHG-2 --overlap-seconds 45
grep -qF 'aoex usrm request approval --for "aoex safe rotate key --from-version=1 --key=safe://bao/kek/estate/retention-10y --overlap-seconds=45"' "$D/out/last" || fail "the refusal does not say how to ask"
want 3 "four eyes" rotate key --key $K --ticket CHG-2 --overlap-seconds 45 --changes-approval ap-none
want 0 "four eyes another account approves it" rotate key --key $K --ticket CHG-2 --overlap-seconds 45 --dry-run true
[ "$(latest)" = 1 ] || fail "rotated without four eyes"
request() { AO_SESSION="$BOB" usrm request approval --for "$1" --reason drill --output json > "$D/out/req.json" && jget "$D/out/req.json" id; }
CALL="aoex safe rotate key --from-version=1 --key=$K --overlap-seconds=45"
ID="$(request "$CALL")" || fail "request approval"
want 3 "four eyes" rotate key --key $K --ticket CHG-2 --overlap-seconds 45 --changes-approval "$ID"
AO_SESSION="$BOB" usrm grant approval --request "$ID" >/dev/null 2>&1 && fail "bob granted his own request"
AO_SESSION="$ANN" usrm grant approval --request "$ID" >/dev/null || fail "ann grants"
want 3 "four eyes" rotate key --key $K --ticket CHG-2 --overlap-seconds 60 --changes-approval "$ID"
[ "$(latest)" = 1 ] || fail "rotated under another change's approval"
ok "refused without four eyes: no approval, an unknown one, one not granted, one's own, one for another overlap — still version 1"

# 45 s: the checks inside the overlap are over before it ends, on a busy machine too; its end is waited for
want 0 "version 2 is in use; version 1 unwraps until" rotate key --key $K --ticket CHG-2 --overlap-seconds 45 --changes-approval "$ID"
rotated_at=$(date +%s)
[ "$(latest)" = 2 ] && [ "$(bao_min)" = 1 ] || fail "not in the overlap"
decrypts "$D/keys/wrapped.json" || fail "the old version does not unwrap in the overlap"
want 3 "four eyes" rotate key --key $K --ticket CHG-3 --overlap-seconds 45 --changes-approval "$ID"
want 0 "unwraps (overlap)" show key --key $K
opens "$F/plain.enc" 1
want 1 "the overlap runs until" end key --key $K --ticket CHG-2
opens "$F/plain.enc" 2; opens "$F/lone.enc" 1
[ "$(bao_min)" = 1 ] || fail "ended within the overlap"
ok "rotated with another account's approval, used once; old and new version unwrap, end key ends nothing yet"

until [ "$(date +%s)" -ge $((rotated_at + 46)) ]; do sleep 1; done
want 0 "DRY RUN: nothing changed" end key --key $K --dry-run true
[ "$(bao_min)" = 1 ] || fail "a dry run ended the old version"
want 0 "the versions before 2 ended" end key
[ "$(bao_min)" = 2 ] || fail "the old version did not end"
decrypts "$D/keys/wrapped.json" && fail "the old version still unwraps"
want 0 "ended" show key --key $K
want 0 "nothing to end" end key --key $K --ticket CHG-2
opens "$F/plain.enc" 2; [ "$(sha256sum < "$F/plain.enc")" = "$SUM" ] || fail "the data was encrypted again"
want 1 "would be refused" decrypt file --file "$F/lone.enc" --out "$F/none" --dry-run true
AO_RUN_ID=files-drill run decrypt file --file "$F/lone.enc" --out "$F/none" && fail "a copy without its key file opened under an ended version"
[ ! -e "$F/none" ] || fail "a copy without its key file opened under an ended version"
ok "after the overlap the old version is ended in OpenBao: it unwraps nothing ($(cut -c1-110 "$D/out/decrypt.err"))"

# a lab backend (production: false) rotates alone; the policy still decides
L=safe://lab/kek/estate/retention-10y
want 0 "version 3 is in use" rotate key --key $L --overlap-seconds 0
want 3 "no rule allows" create key --key safe://lab/kek/estate/x
want 0 "generate-dek" show capabilities --backend bao
# a key that signs: every algorithm, each signature checked outside OpenBao with the public key it gives
printf 'a text to sign\n' > "$F/text"; printf 'another text\n' > "$F/other"
for a in ec-p256 ec-p384 ed25519 rsa-2048 rsa-3072 rsa-4096; do
  S=safe://bao/kek/estate/sign-$a
  want 0 "$a, not exportable" create key --key $S --key-algorithm $a --ticket CHG-5
  want 0 '"signs": true' show key --key $S --output json; jget "$D/out/last" public_key > "$F/$a.pem"
  want 0 "with $S version 1" sign file --file "$F/text" --key $S --out "$F/$a.sig"
  case $a in
    ed25519) checks() { openssl pkeyutl -verify -rawin -pubin -inkey "$F/$a.pem" -in "$1" -sigfile "$F/$a.sig" > /dev/null 2>&1; } ;;
    ec-p384) checks() { openssl dgst -sha384 -verify "$F/$a.pem" -signature "$F/$a.sig" "$1" > /dev/null 2>&1; } ;;
    *) checks() { openssl dgst -sha256 -verify "$F/$a.pem" -signature "$F/$a.sig" "$1" > /dev/null 2>&1; } ;;
  esac
  checks "$F/text" || fail "$a: the signature does not check"
  checks "$F/other" && fail "$a: the signature checks for another text"
done
want 3 "no rule allows" sign file --file "$F/text" --key $K --out "$F/none.sig"
want 1 "nothing rotated" rotate key --key safe://bao/kek/estate/sign-ed25519 --ticket CHG-5
ok "a signing key of every algorithm made, its signatures checked outside OpenBao; only a rule that names sign signs"

# an estate without accounts has no second person
( export AO_USERS_FILE="$D/estate/nobody.toml"; AO_SESSION="" safe rotate key --key $K --ticket CHG-4 --changes-approval x ) > "$D/out/last" 2>&1; [ $? = 3 ] || fail "an estate without accounts rotated: $(cat "$D/out/last")"
[ "$(latest)" = 3 ] || fail "rotated without accounts"
ok "production: false rotates without a second person; an estate without accounts never counts as one"

if [ -n "${AO_SAFE_LIVE_TEST:-}" ]; then
  AO_SAFE_LIVE_ADDR="$ADDR" AO_SAFE_LIVE_CA="$BAO_CA" AO_SAFE_LIVE_TOKEN_FILE="$ROOT" AO_SAFE_LIVE_MOUNT=kek/estate "$AO_SAFE_LIVE_TEST" --nocapture > "$D/out/live" 2>&1 || fail "the data test: $(tail -5 "$D/out/live")"
  grep -q '^live: readable before' "$D/out/live" || grep -q 'live: readable before' "$D/out/live" || fail "the data test did not run"
  ok "a stream stays readable before, in and after the overlap; the old version ended, then destroyed"
fi

# ── no key and no token anywhere but in <dir>/keys ──────────────────
python3 -I - "$D" <<'PY' || fail "a key or a token left its place"
import json, os, sys
d = sys.argv[1]; secrets = []
for n in ("root-token", "secret-id"): secrets.append(open(f"{d}/keys/{n}").read().strip())
secrets.append(json.load(open(f"{d}/keys/wrapped.json"))["data"]["ciphertext"])
if os.path.exists(f"{d}/keys/plain.json"): secrets.append(json.load(open(f"{d}/keys/plain.json"))["data"]["plaintext"])
for base in ("out", "estate"):
    for r, _, fs in os.walk(f"{d}/{base}"):
        for f in fs:
            p = os.path.join(r, f)
            if os.path.islink(p): continue
            b = open(p, "rb").read()
            assert not any(s.encode() in b for s in secrets), p
PY
want 0 "rotate" list events --pattern "safe://bao/kek/*"
ok "no token and no data key in any output, ledger or audit; the audit chain holds"
echo "openbao keys e2e: ok ($N checks)"
