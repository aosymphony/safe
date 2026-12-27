# SAFE examples

What ships under `specs/example`: one runnable workflow per example (`wf/`) and the stand-in vault and stand-in OpenBao they use (`fixtures/`). This page is what the GUI's examples documents window shows for the safe family.

- Every example runs in its own sandbox: `AO_HOME`, `AO_DATA`, `HOME`, safe's configuration directory and prvd's connections directory are directories of the run.
- Every secret value is a random value made by the run (`openssl rand`) and is gone with it; no example file holds a value.
- The only network an example uses is a stand-in vault or a stand-in OpenBao on `127.0.0.1` that the example starts and stops itself.
- Backends, accounts and names are fictitious: `bao.example.net`, `svc:ao-prot-worker`, alice, bob, `CHG-1042`.
- An example that reports a command's dry run names its variable `DRY_RUN_FLAG`: a variable `DRY_RUN: 'true'` makes the workflow engine dry-run the example itself (its steps listed, not run).

## Run them

```sh
aoex sdlc run example --family safe --list-only true                      # the examples by name
aoex sdlc run example --family safe                         # every example, as a smoke test
aoex sdlc run example --family safe --name check-access-fail-closed
```

## References, one per form — group `execute`

| Example | Command | What it shows |
|---|---|---|
| `test-ref-safe` | `test ref` | `safe://<backend>/<path>#<field>`: the development driver (store, then readable), a Conjur whose driver is not built yet (unsupported, exit 2), an unknown backend |
| `test-ref-env` | `test ref` | `env:NAME`: the canonical form, readable, the value never shown or audited; not set (exit 1); no rule (exit 3) |
| `test-ref-file` | `test ref` | `file:/path`: readable at mode 0600, refused at 0644, a relative path malformed |
| `test-ref-vault` | `test ref` | `vault:<connection>/<path>#<field>` through a prvd vault connection against a stand-in KV v2 vault; a missing field and a missing path |
| `test-ref-openbao` | `test ref` | an OpenBao backend (stand-in): a KV v2 field through an AppRole login; a dynamic database credential leased and revoked at once, or held by a process; OpenBao's own refusal; a sealed OpenBao |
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
| `list-secrets` | `list secrets` | the names below a path of an OpenBao KV v2 store: folders and secrets, text and JSON, never a value; nothing there, refused, a backend that cannot list |
| `check-store` | `check store` | the posture of an OpenBao as findings, from recorded answers: no audit device, a root token alive, a policy granting every path, an exportable key never ended, secrets not rotated — text, JSON and the readers' document; refused reads are unknown with the reason; never a value; refused by AO's policy (exit 3) |
| `trace-secret` | `trace secret` | where a found secret leads: an SSH key made by the example opens an account of a scratch accounts file, a value in a configuration file is the value of a secret of the stand-in store (a keyed hash, never the value), a token is asked of the store only with `--lookup true`; what is not read is unknown with the reason; text and the readers' document |
| `show-secret` | `show secret` | the versions of a KV v2 secret; `set secret` writes a field as a new version and keeps the others; never a value |
| `rotate-key` | `rotate key` | a key made (`create key`), rotated with an overlap, shown (`show key`), its old version ended (`end key`); the overlap that still runs (exit 1); a production backend refused without four eyes (exit 3) |
| `encrypt-file` | `encrypt file` | a file encrypted under a data key of its own (`encrypt file`) and opened again (`decrypt file`): a dry run; a target that is there already (exit 1); a file without its key file, opened by its header |
| `sign-file` | `sign file` | a signing key made (`create key --key-algorithm`), its public key shown, a file signed: a dry run; a signature that is there already (exit 1); a key no rule lets sign (exit 3) |
| `list-leases` | `list leases` | the lease ledger: a held dynamic credential and its login as table, JSON, gauges and line protocol; the consumer ends — unrevoked, exit 1; revoked, closed |
| `renew-leases` | `renew leases` | the tracker's pass: nothing due, a dry run, a renewal; the consumer ends — the alert once per lease, then the pass revokes |
| `resolve-ref` | `resolve ref` | a family's secret through safe's resolver: the value onto a pipe as stored, audited for the family (never the value); a reference no rule allows refused (exit 3), nothing on stdout |
| `revoke-lease` | `revoke lease` | an operator's revocation: a dry run, by short name, by job, by ended consumers; no such lease, nothing named, refused by the policy |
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

## The fixture — `fixtures/openbao-stand-in.py`

- `serve DIR [--ttl S] [--lease-ttl S]`: a stand-in OpenBao on `127.0.0.1` (an ephemeral port) for what safe's `bao` driver asks: an AppRole login (`DIR/role-id`, `DIR/secret-id`), a KV v2 mount `kv` with versions and check-and-set (seeded from `DIR/kv.json`), dynamic accounts at `database/creds/<role>` with leases, `sys/leases/renew|revoke`, a token's renewal and revocation by its accessor, and a sealed state (`DIR/sealed`).
- A token revoked takes its leases with it, as OpenBao does.
- The posture reads of `check store` are answered from `DIR/posture.json`, recorded answers of OpenBao's API by path; a posture path the file does not name is refused (403), so the stand-in never invents an answer that is fine.
- A token found in a file (`trace secret --lookup true`) asks `auth/token/lookup-self` as its own login: `DIR/found-tokens.json` names the tokens the stand-in knows, any other is refused; `state.json` counts the questions (`found_lookups`).
- `DIR/state.json` says what an example checks: the live accounts and tokens, how often each lease was revoked, the renewals.
- It writes `DIR/url` and `DIR/pid` and ends by itself after `--ttl` seconds; it logs no request and no value.
- The same journeys against a real OpenBao: `specs/test/e2e/openbao-e2e.sh` (the scenario `openbao-live`).

## What depends on the host

- `set-secret` and `test-ref-safe` use the development driver: it needs `systemd-creds --user` (the examples skip without it) and is closed in a production build, where the examples show that refusal (exit 3) and stop.
- `scan-secret-values` runs the scanner of the ao checkout beside this one (`op/ao/gate/check-secret-values.py`) and skips where it is not there.

## Not covered

- A real OpenBao: the examples use the stand-in; the real one is the scenario `openbao-live` (for `check store`: `openbao-posture-live`).
- The vault drivers CyberArk and Conjur: not built yet; `test-ref-safe` shows the "not built yet" answer.
- The drivers KMIP and PKCS#11: built; their scenarios run against PyKMIP and SoftHSM2.
- A secret read inside a job by a worker (the value handed over): the command line never gets a value, so no example can show one.
