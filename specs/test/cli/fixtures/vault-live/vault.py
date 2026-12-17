#!/usr/bin/env python3
"""vault.py seed <dir> | apply <work>: the vault-kv-live scenario's calls to
the Vault of the case with its root token (<dir>/url, <dir>/root).
seed   two KV version 2 secrets (secret/app/db with a random password kept in
       <dir>/value, secret/closed/x); prints the server's version
apply  the owner's manifest (<work>/manifest.json) as the Vault policy ao-hv,
       and a token of that policy alone into <work>/vault/limited"""
import json, os, sys, urllib.request

def call(url, root, path, body=None, method="POST"):
    r = urllib.request.Request(url + "/v1/" + path, method=method,
                               data=None if body is None else json.dumps(body).encode(),
                               headers={"X-Vault-Token": root})
    return json.loads(urllib.request.urlopen(r, timeout=10).read() or b"null")

cmd, where = sys.argv[1], sys.argv[2]
d = where if cmd == "seed" else os.path.join(where, "vault")
url = open(os.path.join(d, "url")).read().strip()
root = open(os.path.join(d, "root")).read().strip()
if cmd == "seed":
    pw = os.urandom(12).hex()
    with open(os.path.join(d, "value"), "w") as f:
        f.write(pw)
    call(url, root, "secret/data/app/db", {"data": {"password": pw, "username": "svc-ao"}})
    call(url, root, "secret/data/closed/x", {"data": {"password": "closed"}})
    print("vault", call(url, root, "sys/health", method="GET")["version"])
elif cmd == "apply":
    b = json.load(open(os.path.join(where, "manifest.json")))["manifest"]["backends"]["hv"]
    assert b["kind"] == "vault-kv", b
    pols = b["openbao_policies"]
    assert len(pols) == 1, pols
    paths = list(pols.values())[0]["paths"]
    assert paths == [{"path": "secret/data/app/*", "capabilities": ["read"]}], paths
    text = "".join('path "%s" { capabilities = %s }\n' % (p["path"], json.dumps(p["capabilities"])) for p in paths)
    call(url, root, "sys/policies/acl/ao-hv", {"policy": text})
    tok = call(url, root, "auth/token/create", {"policies": ["ao-hv"], "no_default_policy": True, "ttl": "30m"})["auth"]["client_token"]
    fd = os.open(os.path.join(d, "limited"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, tok.encode()); os.close(fd)
