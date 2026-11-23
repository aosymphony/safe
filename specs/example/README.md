# SAFE examples

What ships under `specs/example`: one runnable workflow per example (`wf/`) and the stand-in vault they use (`fixtures/`). This page is what the GUI's examples documents window shows for the safe family.

- Every example runs in its own sandbox: `AO_HOME`, `AO_DATA`, `HOME`, safe's configuration directory and prvd's connections directory are directories of the run.
- Every secret value is a random value made by the run (`openssl rand`) and is gone with it; no example file holds a value.
- The only network an example uses is a stand-in vault on `127.0.0.1` that the example starts and stops itself.
- Backends, accounts and names are fictitious: `bao.example.net`, `svc:ao-prot-worker`, alice, bob, `CHG-1042`.
- An example that reports a command's dry run names its variable `DRY_RUN_FLAG`: a variable `DRY_RUN: 'true'` makes the workflow engine dry-run the example itself (its steps listed, not run).

## Run them

```sh
scripts/aoex.sh safe example --list                      # the examples by name
scripts/aoex.sh safe example all                         # every example, as a smoke test
scripts/aoex.sh safe example check-access-fail-closed
```

## References, one per form — group `execute`

| Example | Command | What it shows |
|---|---|---|
| `test-ref-safe` | `test ref` | `safe://<backend>/<path>#<field>`: the development driver (store, then readable), an OpenBao whose driver is not built yet (unsupported, exit 2), an unknown backend |
| `test-ref-env` | `test ref` | `env:NAME`: the canonical form, readable, the value never shown or audited; not set (exit 1); no rule (exit 3) |
| `test-ref-file` | `test ref` | `file:/path`: readable at mode 0600, refused at 0644, a relative path malformed |
| `test-ref-vault` | `test ref` | `vault:<connection>/<path>#<field>` through a prvd vault connection against a stand-in KV v2 vault; a missing field and a missing path |
| `test-ref-malformed` | `test ref` | what is no reference (exit 2, with the reason); a pasted value is not echoed |
| `scan-secret-values` | `test ref` | the secret scanner (the fleet gate `check-secret-values`) on a scratch checkout: three values found, replaced by references, the scan clean, the reference readable |

## The access policy — group `execute`

| Example | Command | What it shows |
|---|---|---|
| `check-access` | `check access` | one rule; a request allowed with its rule (exit 0) and six refused with the reason (exit 3); a value never released to the command line or the GUI |
| `check-access-fail-closed` | `check access` | no policy file: everything refused; a reference without a rule; operations a rule never implies; a malformed request (exit 2) |
| `check-access-four-eyes` | `check access` | assurance, a second person and a ticket for a key rotation; approving oneself refused; the break-glass path |
| `render-manifest` | `render manifest` | the policy as what AO needs inside each backend, with the OpenBao policies per service account; YAML, JSON, one backend |
| `show-capabilities` | `show capabilities` | the backends, their drivers' status in this build and their capabilities; a `backends.yaml` with an inline secret refused |

## Secrets, keys and the audit — group `execute`

| Example | Command | What it shows |
|---|---|---|
| `set-secret` | `set secret` | a development secret from stdin: dry run, store, encrypted at rest, refused stores |
| `rotate-key-dry-run` | `rotate key` | a key rotation as a dry run: described, or refused by the policy; the real run not built yet (exit 2) |
| `list-events` | `list events` | the hash-chained audit: all, by pattern, by date, JSON; a removed line found (exit 1) |
| `info` | `info` | what safe is and which commands are built, text and JSON |
| `docs` | `docs` | the family's documents, one of them by name, an unknown name refused |

## Parameter policies — group `govern`

| Example | Command | What it shows |
|---|---|---|
| `set-policy-check-access` | `set policy` | the parameters of `check access` stored as a named policy: dry run, set, asked with `--policy` |
| `get-policy` | `get policy` | the stored parameter policies: all, by name, JSON; an unknown name refused |

## The fixture — `fixtures/vault-stand-in.py`

- `serve DIR [--mount secret] [--ttl S]`: a HashiCorp Vault / OpenBao KV version 2 server on `127.0.0.1` (an ephemeral port) answering `GET /v1/<mount>/data/<path>` from `DIR/kv.json` to requests that carry the token of `DIR/token`.
- The token and the secret are written by the example at run time; the stand-in writes `DIR/url` and `DIR/pid` and ends by itself after `--ttl` seconds.

## What depends on the host

- `set-secret` and `test-ref-safe` use the development driver: it needs `systemd-creds --user` (the examples skip without it) and is closed in a production build, where the examples show that refusal (exit 3) and stop.
- `scan-secret-values` runs the scanner of the ao checkout beside this one (`op/ao/gate/check-secret-values.py`) and skips where it is not there.

## Not covered

- The vault drivers (OpenBao, CyberArk, Conjur, KMIP, PKCS#11): not built yet; the examples show their "not built yet" answers.
- A secret read inside a job by a worker (the value handed over): the command line never gets a value, so no example can show one.
