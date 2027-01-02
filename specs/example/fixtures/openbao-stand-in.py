#!/usr/bin/env python3
"""A stand-in OpenBao for safe's examples, scenarios and tests — never a
real one (the real one: specs/test/e2e/openbao-e2e.sh). Standard library only.

  openbao-stand-in.py serve DIR [--port N] [--ttl SECONDS] [--lease-ttl SECONDS]

serves on 127.0.0.1 what safe's bao driver asks of OpenBao's HTTP API:

  login      POST auth/approle/login {role_id, secret_id} — DIR/role-id and
             DIR/secret-id (made by the caller, mode 0600) → a token of
             600 s with an accessor; DIR/token (if there) is a token an
             operator configured. Any other token: 403.
  KV v2      mount `kv`: GET|POST kv/data/<path> (versions, check-and-set),
             GET kv/metadata/<path> (versions), GET kv/metadata/<path>?list=true
             — seeded from DIR/kv.json ({"<path>": {"<field>": "<value>"}})
  dynamic    GET database/creds/<role> — an "account" with a lease of
             --lease-ttl seconds (default 60); PUT sys/leases/renew|revoke
  tokens     PUT auth/token/renew-accessor|revoke-accessor, POST
             auth/token/revoke-self — a token revoked takes its leases with it,
             as OpenBao does
  transit    mounts `kek` and `transit` and what lies below them: keys/<name>
             (create, read, rotate, config), datakey, decrypt, rewrap — the
             versions and their minimums, no cryptography; sign of a key
             of another type than aes256-gcm96, its private key in
             DIR/signing (openssl makes it and signs). Every data key
             given out stands in DIR/material (mode 0600), plain and wrapped:
             what a test searches for where it must not be
  sealed     while DIR/sealed exists every request but sys/seal-status
             answers 503 "Vault is sealed"
  posture    what `aoex safe check store` reads: DIR/posture.json holds
             recorded answers by path (sys/audit, sys/config/state/sanitized,
             sys/policies/acl, sys/policies/acl/<name>, auth/token/accessors,
             auth/token/lookup-accessor/<accessor>, a transit key's
             <mount>/keys/<name>); a posture path it does not name is refused
             (403). auth/token/lookup-self answers for the login;
             GET <transit mount>/keys?list=true names the keys. With
             "sys/seal-status" in the file, that answer is the seal status
  found      what `aoex safe trace secret --lookup true` asks: GET
             auth/token/lookup-self with a token that is no login of this
             stand-in — DIR/found-tokens.json ({"<token>": {<the data of its
             lookup-self answer>}}) names the tokens it knows (answered,
             with nothing else opened to them); any other is refused (403).
             state.json counts every such question in "found_lookups": a
             test proves with it that a found token was sent, or was not

After every change DIR/state.json says what a test checks: the live
accounts and tokens, and how often each lease was revoked. Writes DIR/url
and DIR/pid (to stop it: kill "$(cat DIR/pid)"); ends by itself after --ttl
seconds (default 600). Logs no request, no value.
"""
import argparse
import base64
import hmac
import http.server
import json
import os
import pathlib
import secrets
import subprocess
import threading
import time


def serve(d: pathlib.Path, port: int, ttl: int, lease_ttl: int):
    threading.Timer(ttl, lambda: os._exit(0)).start()
    lock = threading.Lock()
    read = lambda name: (d / name).read_text().strip() if (d / name).exists() else None
    kv = {}  # path -> [ {data, created, deleted} ]  (index 0 = version 1)
    if (d / "kv.json").exists():
        for path, data in json.loads((d / "kv.json").read_text()).items():
            kv[path.strip("/")] = [{"data": data, "created": "2026-01-01T00:00:00Z"}]
    tokens = {}  # token -> {accessor, expires}
    leases = {}  # lease id -> {token, expires, user}
    revoked = {}  # lease id -> times revoked
    keks = {}  # <mount>/<name> -> {made, dec, enc, kept, deks}
    n = [0]
    found_lookups = [0]

    def state():
        tmp = d / ".state.tmp"
        tmp.write_text(json.dumps({"accounts": len(leases), "tokens": len(tokens), "revoked": revoked, "renewed": n[0], "found_lookups": found_lookups[0], "keys": {k: {"latest": len(v["made"]), "oldest_usable": v["dec"], "oldest_kept": max(1, v["kept"])} for k, v in keks.items()}}))
        tmp.replace(d / "state.json")

    def drop_token(tok):
        tokens.pop(tok, None)
        for lid in [l for l, v in leases.items() if v["token"] == tok]:
            leases.pop(lid)
            revoked[lid] = revoked.get(lid, 0) + 1

    class H(http.server.BaseHTTPRequestHandler):
        def end_headers(self):
            # HTTP/1.0 without it: the caller may use the connection again before it sees the close
            self.send_header("Connection", "close")
            super().end_headers()

        def log_message(self, *a):
            pass

        def answer(self, code, body=None):
            # THE STATE FIRST, then the answer: who reads state.json the moment
            # it has its answer (a test, right after its command returned)
            # finds the change there — written after the answer, the file
            # was the state before the request for as long as this thread
            # waited for its turn
            state()
            raw = b"" if body is None else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def body(self):
            n_ = int(self.headers.get("Content-Length") or 0)
            try:
                return json.loads(self.rfile.read(n_) or b"{}")
            except ValueError:
                return {}

        def authed(self):
            given = self.headers.get("X-Vault-Token", "")
            static = read("token")
            if static and hmac.compare_digest(given.encode(), static.encode()):
                return given
            t = tokens.get(given)
            return given if t and t["expires"] > time.time() else None

        def handle_one(self, method):
            with lock:
                try:
                    self.route(method)
                finally:
                    state()

        def route(self, method):
            path, _, query = self.path.partition("?")
            path = path[len("/v1/"):].strip("/") if path.startswith("/v1/") else path
            if path == "sys/seal-status":
                recorded = json.loads((d / "posture.json").read_text()).get("sys/seal-status") if (d / "posture.json").exists() else None
                return self.answer(200, dict(recorded or {"initialized": True, "version": "stand-in"}, sealed=(d / "sealed").exists()))
            if (d / "sealed").exists():
                return self.answer(503, {"errors": ["Vault is sealed"]})
            if path == "auth/approle/login" and method == "POST":
                b = self.body()
                if b.get("role_id") == read("role-id") and b.get("secret_id") == read("secret-id") and read("role-id"):
                    tok, acc = "s." + secrets.token_hex(12), secrets.token_hex(8)
                    tokens[tok] = {"accessor": acc, "expires": time.time() + 600}
                    return self.answer(200, {"auth": {"client_token": tok, "accessor": acc, "lease_duration": 600, "renewable": True}})
                return self.answer(400, {"errors": ["invalid role or secret ID"]})
            tok = self.authed()
            if tok is None and path == "auth/token/lookup-self":
                # a FOUND token asks what it is: known from found-tokens.json
                # (answered as OpenBao answers lookup-self), else refused
                found_lookups[0] += 1
                known = json.loads((d / "found-tokens.json").read_text()) if (d / "found-tokens.json").exists() else {}
                given = self.headers.get("X-Vault-Token", "")
                if given in known:
                    return self.answer(200, {"data": dict(known[given], id=given)})
            if tok is None:
                return self.answer(403, {"errors": ["permission denied"]})
            if path == "auth/token/revoke-self":
                drop_token(tok)
                return self.answer(204)
            if path in ("auth/token/renew-accessor", "auth/token/revoke-accessor"):
                acc = self.body().get("accessor")
                hit = [t for t, v in tokens.items() if v["accessor"] == acc]
                if not hit:
                    return self.answer(400, {"errors": ["invalid accessor"]})
                if path.endswith("revoke-accessor"):
                    drop_token(hit[0])
                    return self.answer(204)
                tokens[hit[0]]["expires"] = time.time() + 600
                n[0] += 1
                return self.answer(200, {"auth": {"lease_duration": 600, "renewable": True}})
            if path in ("sys/leases/renew", "sys/leases/revoke"):
                lid = self.body().get("lease_id")
                if path.endswith("revoke"):
                    # as OpenBao: revoking what is gone is no error
                    if leases.pop(lid, None) is not None or lid in revoked:
                        revoked[lid] = revoked.get(lid, 0) + 1
                    return self.answer(204)
                if lid not in leases:
                    return self.answer(400, {"errors": ["lease not found"]})
                leases[lid]["expires"] = time.time() + lease_ttl
                n[0] += 1
                return self.answer(200, {"lease_id": lid, "lease_duration": lease_ttl, "renewable": True})
            if path.startswith("database/creds/") and method == "GET":
                role = path.rsplit("/", 1)[1]
                if role == "closed":
                    return self.answer(403, {"errors": ["1 error occurred:\n\t* permission denied\n\n"]})
                lid = "%s/%s" % (path, secrets.token_hex(10))
                user = "v-%s-%s" % (role, secrets.token_hex(4))
                leases[lid] = {"token": tok, "expires": time.time() + lease_ttl, "user": user}
                return self.answer(200, {"lease_id": lid, "lease_duration": lease_ttl, "renewable": True, "data": {"username": user, "password": secrets.token_hex(12)}})
            # ── the posture reads of `aoex safe check store` ──
            # DIR/posture.json holds recorded answers of OpenBao's API:
            # {"<path>": <body>} or {"<path>": {"__status": 403}}; the lookup of
            # an accessor is "auth/token/lookup-accessor/<accessor>". A path it
            # names is answered from it (a transit key too: "kek/keys/<name>").
            # A posture path it does not name — or all of them, with no file —
            # is refused (403), as OpenBao refuses a login without the
            # capability: the stand-in never invents a "fine". lookup-self
            # answers with the token itself, as OpenBao does.
            posture = json.loads((d / "posture.json").read_text()) if (d / "posture.json").exists() else {}
            asked = path + "/" + str(self.body().get("accessor", "")) if path == "auth/token/lookup-accessor" else path
            # ("GET <path>" = that method alone: a login that may write a path and not read it)
            asked = method + " " + asked if method + " " + asked in posture else asked
            if asked in posture:
                got = posture[asked]
                if isinstance(got, dict) and "__status" in got:
                    return self.answer(got["__status"], {"errors": got.get("errors", ["permission denied"])})
                return self.answer(200, got)
            if path == "auth/token/lookup-self":
                return self.answer(200, {"data": {"id": tok, "accessor": tokens.get(tok, {}).get("accessor", "configured"), "policies": ["ao", "default"], "display_name": "approle" if tok in tokens else "token"}})
            if path.startswith("sys/") or path in ("auth/token/accessors", "auth/token/lookup-accessor"):
                return self.answer(403, {"errors": ["1 error occurred:\n\t* permission denied\n\n"]})
            if path.startswith(("kek/", "transit/")) and path.endswith("/keys") and "list=true" in query:
                mount = path[: -len("/keys")]
                names = {k[len(mount) + 1:] for k in keks if k.startswith(mount + "/")} | {k[len(mount) + 6:] for k in posture if k.startswith(mount + "/keys/")}
                return self.answer(200, {"data": {"keys": sorted(n for n in names if "/" not in n)}}) if names else self.answer(404, {"errors": []})
            if path.startswith(("kek/", "transit/")):
                return self.transit(method, path)
            if path.startswith("kv/data/"):
                key = path[len("kv/data/"):]
                if key.startswith("closed/"):
                    return self.answer(403, {"errors": ["1 error occurred:\n\t* permission denied\n\n"]})
                vs = kv.get(key, [])
                # a path that takes a value and never gives it back: every read finds nothing
                if method == "GET" and key.startswith("writeonly/"):
                    return self.answer(404, {"errors": []})
                if method == "GET":
                    want = [q[8:] for q in query.split("&") if q.startswith("version=")]
                    i = int(want[0]) if want else len(vs)
                    if not 1 <= i <= len(vs):
                        return self.answer(404, {"errors": []})
                    return self.answer(200, {"data": {"data": vs[i - 1]["data"], "metadata": {"version": i, "created_time": vs[i - 1]["created"], "deletion_time": "", "destroyed": False}}})
                b = self.body()
                cas = (b.get("options") or {}).get("cas")
                if cas is not None and cas != len(vs):
                    return self.answer(400, {"errors": ["check-and-set parameter did not match the current version"]})
                kv.setdefault(key, []).append({"data": b.get("data") or {}, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
                return self.answer(200, {"data": {"version": len(kv[key])}})
            if path == "kv/metadata" or path.startswith("kv/metadata/"):
                key = path[len("kv/metadata"):].strip("/")
                if "list=true" in query:
                    below = set()
                    for k in kv:
                        if key == "" or k.startswith(key + "/"):
                            rest = k[len(key):].strip("/")
                            below.add(rest.split("/")[0] + ("/" if "/" in rest else ""))
                    return self.answer(200, {"data": {"keys": sorted(below)}}) if below else self.answer(404, {"errors": []})
                if key not in kv:
                    return self.answer(404, {"errors": []})
                return self.answer(200, {"data": {"current_version": len(kv[key]), "versions": {str(i + 1): {"created_time": v["created"], "deletion_time": "", "destroyed": False} for i, v in enumerate(kv[key])}}})
            return self.answer(404, {"errors": []})

        def transit(self, method, path):
            # the transit engine's versions and their minimums; a data key is
            # random bytes kept beside the text that stands for its wrapping —
            # no cryptography in here
            p = path.split("/")
            i = max(j for j, s in enumerate(p[:-1]) if s in ("keys", "datakey", "decrypt", "rewrap", "sign"))
            mount, op, rest = "/".join(p[:i]), p[i], p[i + 1:]
            name = "%s/%s" % (mount, rest[1] if op == "datakey" else rest[0])
            act = rest[1] if op == "keys" and len(rest) > 1 else ""
            k = keks.get(name)
            if op == "keys" and not act and method == "POST":
                kind = self.body().get("type", "aes256-gcm96")
                if name not in keks:
                    keks[name] = {"made": [int(time.time())], "dec": 1, "enc": 0, "kept": 0, "deks": {}, "type": kind}
                    if kind != "aes256-gcm96":
                        (d / "signing").mkdir(mode=0o700, exist_ok=True)
                        how = {"ecdsa-p256": ["EC", "ec_paramgen_curve:P-256"], "ecdsa-p384": ["EC", "ec_paramgen_curve:P-384"], "ed25519": ["ED25519"]}.get(kind) or ["RSA", "rsa_keygen_bits:" + kind[4:]]
                        keks[name]["key"] = str(d / "signing" / name.replace("/", "_"))
                        subprocess.run(["openssl", "genpkey", "-algorithm", how[0], *(["-pkeyopt", how[1]] if how[1:] else []), "-out", keks[name]["key"]], check=True, capture_output=True)
                return self.answer(204)
            if k is None:
                return self.answer(404 if method == "GET" else 400, {"errors": [] if method == "GET" else ["encryption key not found"]})
            latest = len(k["made"])

            def wrap(raw):
                c = "vault:v%d:%s" % (latest, secrets.token_hex(20))
                k["deks"][c] = raw
                with os.fdopen(os.open(d / "material", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a") as f:
                    f.write("%s\n%s\n" % (raw, c))
                return c

            if op == "keys" and not act and k["type"] != "aes256-gcm96":
                der = subprocess.run(["openssl", "pkey", "-in", k["key"], "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
                # as OpenBao: the bare 32 bytes of an Ed25519 key, the PEM of every other
                pub = base64.b64encode(der[-32:]).decode() if k["type"] == "ed25519" else subprocess.run(["openssl", "pkey", "-in", k["key"], "-pubout"], check=True, capture_output=True, text=True).stdout
                made = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(k["made"][0]))
                return self.answer(200, {"data": {"type": k["type"], "exportable": False, "latest_version": latest, "min_decryption_version": k["dec"], "min_available_version": k["kept"], "keys": {"1": {"creation_time": made, "public_key": pub}}}})
            if op == "sign":
                b = self.body()
                if k["type"] == "aes256-gcm96":
                    return self.answer(400, {"errors": ["key type aes256-gcm96 does not support signing"]})
                text = d / "signing" / ("text-" + secrets.token_hex(8))
                text.write_bytes(base64.b64decode(b["input"]))
                how = ["pkeyutl", "-sign", "-rawin", "-inkey", k["key"], "-in", str(text)] if k["type"] == "ed25519" else ["dgst", "-" + b.get("hash_algorithm", "sha2-256").replace("sha2-", "sha"), "-sign", k["key"], str(text)]
                got = subprocess.run(["openssl", *how], check=True, capture_output=True).stdout
                text.unlink()
                return self.answer(200, {"data": {"signature": "vault:v1:" + base64.b64encode(got).decode()}})
            if op == "keys" and not act:
                return self.answer(200, {"data": {"type": "aes256-gcm96", "exportable": False, "latest_version": latest, "min_decryption_version": k["dec"], "min_encryption_version": k["enc"], "min_available_version": k["kept"], "keys": {str(v + 1): at for v, at in enumerate(k["made"]) if v + 1 >= max(k["dec"], k["kept"])}}})
            if act == "rotate":
                k["made"].append(int(time.time()))
                return self.answer(204)
            b = self.body()
            if act == "config":
                k["dec"], k["enc"] = b.get("min_decryption_version", k["dec"]), b.get("min_encryption_version", k["enc"])
                return self.answer(204)
            if act == "trim":
                # as OpenBao: only versions that unwrap nothing any more, and the
                # data keys of a trimmed version are gone with it
                want = int(b.get("min_available_version", 0))
                if want > k["dec"] or want > latest:
                    return self.answer(400, {"errors": ["cannot trim versions that are still in use"]})
                k["kept"] = max(k["kept"], want)
                k["deks"] = {c: v for c, v in k["deks"].items() if int(c.split(":")[1][1:]) >= k["kept"]}
                return self.answer(204)
            if op == "datakey":
                raw = base64.b64encode(secrets.token_bytes(32)).decode()
                return self.answer(200, {"data": dict({"ciphertext": wrap(raw)}, **({"plaintext": raw} if rest[0] == "plaintext" else {}))})
            c = b.get("ciphertext", "")
            if c not in k["deks"]:
                return self.answer(400, {"errors": ["invalid ciphertext: unable to decrypt"]})
            if int(c.split(":")[1][1:]) < k["dec"]:
                return self.answer(400, {"errors": ["ciphertext or signature version is disallowed by policy (too old)"]})
            return self.answer(200, {"data": {"plaintext": k["deks"][c]} if op == "decrypt" else {"ciphertext": wrap(k["deks"][c])}})

        def do_GET(self):
            self.handle_one("GET")

        def do_POST(self):
            self.handle_one("POST")

        def do_PUT(self):
            self.handle_one("PUT")

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
    state()
    (d / "url").write_text(f"http://127.0.0.1:{srv.server_port}\n")
    (d / "pid").write_text(f"{os.getpid()}\n")
    srv.serve_forever()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="verb", required=True)
    s = sub.add_parser("serve")
    s.add_argument("dir")
    s.add_argument("--port", type=int, default=0)
    s.add_argument("--ttl", type=int, default=600)
    s.add_argument("--lease-ttl", type=int, default=60)
    a = p.parse_args()
    serve(pathlib.Path(a.dir), a.port, a.ttl, a.lease_ttl)


if __name__ == "__main__":
    main()
