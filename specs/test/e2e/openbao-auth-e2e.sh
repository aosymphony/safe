#!/usr/bin/env bash
# openbao-auth-e2e.sh — THE LOGINS BY JWT AND BY CERTIFICATE against a REAL
# OpenBao, through the command line.
#
#   the owner's setup   a KV v2 secret; the jwt auth method trusting one
#                       issuer's public key (the stand-in of idra or
#                       Keycloak: a key pair of this run), a role bound to
#                       the audience `ao-safe`; the cert auth method trusting
#                       a client CA of this run; both with a policy that
#                       reads the secret
#   jwt                 `aoex safe test ref` through a backend with `auth:
#                       jwt`: a token the issuer signed for the audience
#                       reads; one for another audience, an expired one and
#                       one another key signed are refused (exit 1), with
#                       OpenBao's words and never the token
#   cert                through a backend with `auth: cert`: the client
#                       certificate the CA signed reads; one of another CA is
#                       refused
#   sessions            each login's token is the driver's own and is revoked
#                       at the end of the command (`auth/token/lookup-accessor`
#                       finds it gone)
#
# Everything lives in the run directory; the container, the unseal keys,
# the root token and the private keys are gone at its end.
#
#   AUTH_E2E_DIR   the run directory (default: a new one under $TMPDIR)
#   AO_SAFE_BIN    the binary (default: from the PATH)
set -u
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=openbao-scratch.sh
. "$SELF/openbao-scratch.sh"
SAFE="${AO_SAFE_BIN:-$(command -v aoex-safe 2>/dev/null || true)}"
[ -x "$SAFE" ] || skip "no aoex-safe binary (AO_SAFE_BIN)"
D="${AUTH_E2E_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/ao-safe-auth.XXXXXX")}"; mkdir -p "$D" && D="$(cd "$D" && pwd)"
TAG="ao-safe-auth-$$"
cleanup() { rc=$?; bao_scratch_stop; podman unshare rm -rf "$D" 2>/dev/null || rm -rf "$D"; echo "the containers are gone: $(podman ps -a --format '{{.Names}}' | grep -c "^$TAG-") container(s) left"; exit $rc; }
trap cleanup EXIT
bao_scratch_start
R="--token-file $ROOT"

# ── the owner's setup ───────────────────────────────────────────────
api POST sys/mounts/kv $R --data '{"type":"kv","options":{"version":"2"}}' >/dev/null || fail "mount kv v2"
openssl rand -hex 16 | python3 -I -c 'import json,sys; print(json.dumps({"data":{"v":sys.stdin.read().strip()}}))' > "$D/keys/kv.json"
api POST kv/data/ao/db $R --data-file "$D/keys/kv.json" >/dev/null || fail "the secret"
printf '%s\n' '{"policy":"path \"kv/data/ao/*\" { capabilities = [\"read\"] }"}' > "$D/out/policy.json"
api PUT sys/policies/acl/ao-read $R --data-file "$D/out/policy.json" >/dev/null || fail "the policy"
# the issuer: an RSA key pair of this run (RS256), and another one nobody trusts
( cd "$D/keys" && openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out issuer.key && openssl pkey -in issuer.key -pubout -out issuer.pub \
  && openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rogue.key ) >/dev/null 2>&1 || fail "the issuer's keys"
python3 -I - "$D/keys/issuer.pub" "$D/out/jwt-config.json" <<'PY'
import json, sys
json.dump({"jwt_validation_pubkeys": [open(sys.argv[1]).read()], "bound_issuer": "https://idra.ao-e2e.invalid"}, open(sys.argv[2], "w"))
PY
api POST sys/auth/jwt $R --data '{"type":"jwt"}' >/dev/null || fail "enable jwt"
api POST auth/jwt/config $R --data-file "$D/out/jwt-config.json" >/dev/null || fail "the jwt config"
api POST auth/jwt/role/ao-safe $R --data '{"role_type":"jwt","bound_audiences":["ao-safe"],"user_claim":"sub","token_policies":["ao-read"],"token_ttl":"5m"}' >/dev/null || fail "the jwt role"
# a JWT: header.payload signed RS256 with openssl (the token stays in a 0600 file)
jwt() { # KEY AUD EXP_OFFSET OUT
  python3 -I - "$@" <<'PY'
import base64, json, os, subprocess, sys, time
key, aud, off, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
b = lambda x: base64.urlsafe_b64encode(x).rstrip(b"=")
now = int(time.time())
head = b(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()) + b"." + b(json.dumps({"iss": "https://idra.ao-e2e.invalid", "sub": "svc-wfen", "aud": aud, "iat": now - 60, "nbf": now - 60, "exp": now + off}).encode())
sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=head, capture_output=True, check=True).stdout
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, head + b"." + b(sig)); os.close(fd)
PY
}
jwt "$D/keys/issuer.key" ao-safe 300 "$D/keys/good.jwt" && jwt "$D/keys/issuer.key" other 300 "$D/keys/aud.jwt" \
  && jwt "$D/keys/issuer.key" ao-safe -120 "$D/keys/expired.jwt" && jwt "$D/keys/rogue.key" ao-safe 300 "$D/keys/rogue.jwt" || fail "the JWTs"
# the cert method: a client CA of this run, its certificate, and one of another CA
(
  cd "$D/keys" || exit 1
  for ca in client-ca other-ca; do openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=ao e2e $ca" -keyout $ca.key -out $ca.pem; done
  printf 'extendedKeyUsage=clientAuth\n' > client.ext
  for c in good:client-ca rogue:other-ca; do n=${c%%:*}; ca=${c#*:}
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=ao-safe-$n" -keyout client-$n.key -out client-$n.csr
    openssl x509 -req -in client-$n.csr -CA $ca.pem -CAkey $ca.key -CAcreateserial -days 2 -extfile client.ext -out client-$n.pem; done
  chmod 600 client-*.key
) >/dev/null 2>&1 || fail "the client certificates"
python3 -I - "$D/keys/client-ca.pem" "$D/out/cert-role.json" <<'PY'
import json, sys
json.dump({"certificate": open(sys.argv[1]).read(), "token_policies": ["ao-read"], "token_ttl": "5m"}, open(sys.argv[2], "w"))
PY
api POST sys/auth/cert $R --data '{"type":"cert"}' >/dev/null || fail "enable cert"
api POST auth/cert/certs/ao-safe $R --data-file "$D/out/cert-role.json" >/dev/null || fail "the cert role"
ok "the owner's setup: a KV v2 secret, the jwt method trusting this run's issuer (audience ao-safe), the cert method trusting this run's client CA"

# ── AO's estate ─────────────────────────────────────────────────────
export AO_HOME="$D/estate/appl" AO_DATA="$D/estate/data"
# HOME is the estate's for aoex only: podman keeps its containers under the real one
SAFE_BIN="$SAFE"; SAFE="$D/estate/aoex-safe"; mkdir -p "$D/estate"
printf '#!/bin/sh\nHOME="%s" exec "%s" "$@"\n' "$D/estate/home" "$SAFE_BIN" > "$SAFE"; chmod 700 "$SAFE"
unset AO_SAFE_CONFIG_DIR AO_RUN_ID AO_DRY_RUN AO_TENANT AO_CONNECTIONS_DIR
mkdir -p "$AO_HOME/config/safe" "$AO_DATA" "$D/estate/home"
backends() { # JWT_FILE CLIENT
  cat > "$AO_HOME/config/safe/backends.yaml" <<YAML
backends:
  idp:
    kind: bao
    address: $ADDR
    ca_file: $BAO_CA
    auth: jwt
    jwt_role: ao-safe
    jwt_file: $1
  tls:
    kind: bao
    address: $ADDR
    ca_file: $BAO_CA
    auth: cert
    cert_role: ao-safe
    client_cert_file: $D/keys/client-$2.pem
    client_key_file: $D/keys/client-$2.key
YAML
}
printf '%s\n' 'policy:' '  - refs: "safe://*/kv/ao/*"' '    operations: [probe]' > "$AO_HOME/config/safe/policy.yaml"
backends "$D/keys/good.jwt" good
"$SAFE" test ref --reference 'safe://idp/kv/ao/db#v' > "$D/out/jwt-ok.txt" 2>&1 || fail "the JWT login: $(cat "$D/out/jwt-ok.txt")"
ok "jwt: a token of the trusted issuer for the audience ao-safe logs in, the secret reads (never shown)"
for bad in aud expired rogue; do
  backends "$D/keys/$bad.jwt" good; rc=0
  "$SAFE" test ref --reference 'safe://idp/kv/ao/db#v' > "$D/out/jwt-$bad.txt" 2>&1 || rc=$?
  [ "$rc" = 1 ] || fail "jwt $bad: exit $rc, not 1: $(cat "$D/out/jwt-$bad.txt")"
  grep -q 'JWT login at auth/jwt (role ao-safe)' "$D/out/jwt-$bad.txt" || fail "jwt $bad: $(cat "$D/out/jwt-$bad.txt")"
done
ok "jwt: another audience, an expired token and a token another key signed are refused (exit 1, OpenBao's words)"
backends "$D/keys/good.jwt" good
"$SAFE" test ref --reference 'safe://tls/kv/ao/db#v' > "$D/out/cert-ok.txt" 2>&1 || fail "the certificate login: $(cat "$D/out/cert-ok.txt")"
ok "cert: the client certificate of the trusted CA logs in, the secret reads"
backends "$D/keys/good.jwt" rogue; rc=0
"$SAFE" test ref --reference 'safe://tls/kv/ao/db#v' > "$D/out/cert-rogue.txt" 2>&1 || rc=$?
[ "$rc" = 1 ] && grep -q 'certificate login at auth/cert' "$D/out/cert-rogue.txt" || fail "cert rogue: exit $rc: $(cat "$D/out/cert-rogue.txt")"
ok "cert: a client certificate of another CA is refused (exit 1)"
# every login's token was the driver's own and is gone: no token of the jwt or cert method lives
api LIST auth/token/accessors $R > "$D/out/accessors.json" 2>/dev/null || api GET 'auth/token/accessors?list=true' $R > "$D/out/accessors.json" || fail "list the accessors"
python3 -I - "$D/out/accessors.json" "$D" "$ROOT" <<'PY' || fail "a login token was left alive"
import json, os, ssl, sys, urllib.request
acc = json.load(open(sys.argv[1]))["data"]["keys"]
root = open(sys.argv[3]).read().strip()
ctx = ssl.create_default_context(cafile=os.environ["BAO_CA"])
left = []
for a in acc:
    req = urllib.request.Request(os.environ["BAO_ADDR"] + "/v1/auth/token/lookup-accessor", json.dumps({"accessor": a}).encode(), {"X-Vault-Token": root}, method="POST")
    d = json.load(urllib.request.urlopen(req, context=ctx))["data"]
    if d.get("path", "").startswith(("auth/jwt/", "auth/cert/")):
        left.append(d["path"])
sys.exit("left: %s" % left if left else 0)
PY
ok "sessions: no token of a jwt or cert login is left alive (each revoked by the command that obtained it)"
for t in good aud expired rogue; do f="$D/keys/$t.jwt"; if grep -rqF -f "$f" "$D/out" "$AO_DATA" "$AO_HOME"; then fail "the $t JWT lies in a file of AO or the output"; fi; done
ok "no JWT in AO's files or the output"
echo "PASS: $N checks"
