#!/usr/bin/env bash
# openbao-scratch.sh — A THROWAWAY OPENBAO for an end-to-end test, sourced:
# one container on the loopback, storage on disk (integrated Raft, one
# node), TLS with a throwaway CA, initialised with three key shares and
# unsealed with two. The unseal keys and the root token exist only in
# $D/keys (0600) and are never printed; `bao_scratch_stop` removes the
# container and the keys.
#
#   D          the run directory (made by the caller)
#   TAG        the container's name prefix
#   BAO_IMAGE  default quay.io/openbao/openbao:latest
#
# Gives: ADDR, BAO_CA, ROOT (the root token's file), api METHOD PATH […],
# jget FILE KEY, secret_out FILE KEY OUT, fail, skip, ok.
BAO_IMAGE="${BAO_IMAGE:-quay.io/openbao/openbao:latest}"
skip() { echo "skip: $*"; exit 0; }
fail() { echo "FAIL: $*" >&2; exit 1; }
N=0
ok() { N=$((N + 1)); printf 'ok %2d  %s\n' "$N" "$*"; }
jget() { python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v=v[int(k)] if isinstance(v,list) else v[k]
print(v)' "$@"; }
secret_out() { python3 -I -c 'import json,os,sys
v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v=v[k]
fd=os.open(sys.argv[3],os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600); os.write(fd,v.encode()); os.close(fd)' "$@"; }
free_port() { python3 -I -c 'import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

bao_scratch_stop() {
  podman rm -f "$TAG-bao" >/dev/null 2>&1
  rm -rf "$D/keys"
}

bao_scratch_start() {
  command -v podman >/dev/null 2>&1 || skip "no podman"
  command -v openssl >/dev/null 2>&1 || skip "no openssl"
  command -v python3 >/dev/null 2>&1 || skip "no python3"
  podman image exists "$BAO_IMAGE" 2>/dev/null || podman pull -q "$BAO_IMAGE" >/dev/null 2>&1 || skip "the image $BAO_IMAGE is not here and cannot be pulled"
  umask 077
  mkdir -p "$D"/{pki,keys,conf,file,out}
  local port cluster i
  port="$(free_port)"; cluster="$(free_port)"
  ADDR="https://127.0.0.1:$port"; BAO_CA="$D/pki/ca.pem"; ROOT="$D/keys/root-token"
  export BAO_ADDR="$ADDR" BAO_CA
  (
    cd "$D/pki" || exit 1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=ao e2e throwaway CA" -keyout ca.key -out ca.pem
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=127.0.0.1" -keyout bao.key -out bao.csr
    printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n' > ext.cnf
    openssl x509 -req -in bao.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out bao.pem
    chmod 644 ca.pem bao.pem; chmod 640 bao.key
  ) >/dev/null 2>&1 || fail "the throwaway PKI"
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
    raw = urllib.request.urlopen(req, context=ssl.create_default_context(cafile=os.environ["BAO_CA"]), timeout=20).read()
except urllib.error.HTTPError as e:
    sys.exit("%s %s: HTTP %s %s" % (a.method, a.path, e.code, e.read()[:200].decode(errors="replace")))
if a.out:
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, raw); os.close(fd)
else:
    sys.stdout.write(raw.decode())
PY
  cat > "$D/conf/bao.hcl" <<HCL
storage "raft" {
  path    = "/bao/file"
  node_id = "e2e"
}
listener "tcp" {
  address       = "127.0.0.1:$port"
  tls_cert_file = "/bao/pki/bao.pem"
  tls_key_file  = "/bao/pki/bao.key"
}
api_addr     = "$ADDR"
cluster_addr = "https://127.0.0.1:$cluster"
ui           = false
HCL
  podman run -d --name "$TAG-bao" --network host --user 0 --entrypoint bao \
    -v "$D/conf:/bao/conf:ro,Z" -v "$D/pki:/bao/pki:ro,z" -v "$D/file:/bao/file:Z" \
    "$BAO_IMAGE" server -config=/bao/conf/bao.hcl >/dev/null 2>"$D/out/bao-run.err" || fail "the OpenBao container: $(cat "$D/out/bao-run.err")"
  for i in $(seq 100); do api GET sys/seal-status > "$D/out/seal.json" 2>/dev/null && break; sleep 0.3; done
  [ -s "$D/out/seal.json" ] || fail "OpenBao does not answer on $ADDR"
  [ "$(jget "$D/out/seal.json" initialized)" = False ] || fail "a fresh OpenBao should not be initialised"
  api PUT sys/init --data '{"secret_shares":3,"secret_threshold":2}' --out "$D/keys/init.json" || fail "init"
  python3 -I - "$D/keys" <<'PY'
import json, os, sys
d = sys.argv[1]; v = json.load(open(d + "/init.json"))
def w(name, text):
    fd = os.open(d + "/" + name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, text.encode()); os.close(fd)
w("root-token", v["root_token"])
for i, k in enumerate(v["keys_base64"]): w("unseal-%d.json" % i, json.dumps({"key": k}))
PY
  api PUT sys/unseal --data-file "$D/keys/unseal-0.json" >/dev/null && api PUT sys/unseal --data-file "$D/keys/unseal-2.json" > "$D/out/seal.json" || fail "unseal"
  [ "$(jget "$D/out/seal.json" sealed)" = False ] || fail "still sealed after two of three keys"
  # a fresh raft node takes a moment to lead
  for i in $(seq 50); do api GET sys/mounts --token-file "$ROOT" >/dev/null 2>&1 && break; sleep 0.2; done
  ok "a throwaway OpenBao $(jget "$D/out/seal.json" version) on the loopback: TLS, storage on disk, initialised and unsealed"
}
api() { python3 -I "$D/api.py" "$@"; }
