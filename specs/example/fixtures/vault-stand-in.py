#!/usr/bin/env python3
"""A stand-in HashiCorp Vault / OpenBao KV version 2 server for safe's
examples — never a real one. Standard library only.

  vault-stand-in.py serve DIR [--mount secret] [--port N] [--ttl SECONDS]
      serves GET /v1/<mount>/data/<path> (KV v2: {"data": {"data": {...}}})
      and GET /v1/auth/token/lookup-self on 127.0.0.1, from DIR/kv.json
      ({"<path>": {"<field>": "<value>", …}}, written by the example at run
      time). A request must carry DIR/token (mode 0600, made by the example)
      in X-Vault-Token, else 403 — as Vault answers. Writes DIR/url (the
      address) and DIR/pid (to stop it: kill "$(cat DIR/pid)"); ends by
      itself after --ttl seconds (default 600), so a run that fails before
      its stop step leaves nothing behind. Logs no request, no value.
"""
import argparse
import hmac
import http.server
import json
import os
import pathlib
import threading


def serve(d: pathlib.Path, mount: str, port: int, ttl: int):
    threading.Timer(ttl, lambda: os._exit(0)).start()
    token = (d / "token").read_text().strip()
    prefix = f"/v1/{mount.strip('/')}/data/"

    class H(http.server.BaseHTTPRequestHandler):
        def end_headers(self):
            # HTTP/1.0 without it: the caller may use the connection again before it sees the close
            self.send_header("Connection", "close")
            super().end_headers()

        def log_message(self, *a):
            pass

        def answer(self, code, body):
            raw = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            given = self.headers.get("X-Vault-Token", "")
            if not hmac.compare_digest(given.encode(), token.encode()):
                return self.answer(403, {"errors": ["permission denied"]})
            if self.path == "/v1/auth/token/lookup-self":
                return self.answer(200, {"data": {"display_name": "token-ao-example", "policies": ["ao-read"]}})
            if self.path.startswith(prefix):
                kv = json.loads((d / "kv.json").read_text())
                path = self.path[len(prefix):].split("?", 1)[0].strip("/")
                if path in kv:
                    return self.answer(200, {"data": {"data": kv[path], "metadata": {"version": 1}}})
            return self.answer(404, {"errors": []})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
    (d / "url").write_text(f"http://127.0.0.1:{srv.server_port}\n")
    (d / "pid").write_text(f"{os.getpid()}\n")
    srv.serve_forever()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="verb", required=True)
    s = sub.add_parser("serve")
    s.add_argument("dir")
    s.add_argument("--mount", default="secret")
    s.add_argument("--port", type=int, default=0)
    s.add_argument("--ttl", type=int, default=600)
    a = p.parse_args()
    serve(pathlib.Path(a.dir), a.mount, a.port, a.ttl)


if __name__ == "__main__":
    main()
