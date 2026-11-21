# Configuration and files

## 1. Files

| file | what | written by |
|---|---|---|
| `$AO_HOME/config/safe/backends.yaml` | the estate's backends: id → kind and settings | the operator |
| `$AO_HOME/config/safe/policy.yaml` | AO's access policy | the operator |
| `$AO_DATA/state/safe/audit.jsonl` | the audit: one hash-chained JSON line per access (0600, directory 0700) | every safe operation |
| `$AO_DATA/wfen/journal/<run>/audit.jsonl` | inside a run: one line per access, in the run journal's format | every safe operation inside a run |
| `$AO_DATA/state/safe/file/<backend>/<path>/<field>.cred` | the development driver's credentials (systemd-creds encrypted, 0600, directories 0700) | `aoex safe set secret` |

One estate per customer: the design's per-tenant backends table is the customer estate's `backends.yaml`.

## 2. Environment

| variable | meaning |
|---|---|
| `AO_SAFE_CONFIG_DIR` | the configuration directory instead of `$AO_HOME/config/safe` (`--config-dir`) |
| `AO_HOME` | the installation root (default `/appl/ao`) |
| `AO_DATA` | the data root (default `/dat/ao`) |
| `AO_RUN_ID` | the workflow run a call belongs to: the job id of `test ref`, and the run journal the audit line goes to |
| `AO_TENANT` | the tenant named in audit events |
| `AO_CONNECTIONS_DIR` | prvd's shared connections directory (the implied `vault-kv` backends) |
| `AO_PRVD_BIN` | the `aoex-prvd` binary that reads `vault:` references |
| `SAFE_SYSTEMD_CREDS` | the `systemd-creds` binary of the development driver |

## 3. backends.yaml

```yaml
backends:
  dev:
    kind: file                 # development only
    dir: /path/to/creds        # optional; default $AO_DATA/state/safe/file/dev
  bao:
    kind: bao                  # OpenBao / HashiCorp Vault
    address: https://bao.aomation.net:8200
```

- The kinds: `file`, `env`, `plain`, `vault-kv`, `bao`, `cyberark-ccp`, `conjur`, `kmip`, `pkcs11`, `azure`, `aws`; which are built is [drivers.md](drivers.md).
- `env` and `plain` are built in and cannot be configured.
- An id that is not configured but names a prvd `vault` connection (`$AO_HOME/config/connections/vault/<id>.yaml`) is that connection's KV v2 store (`vault-kv`).
- A setting named like a secret (prvd's rule: `password`, `token`, `secret`, `api_key`, `private_key`, …) is refused unless it is a reference (`<x>_file`, `<x>_env`, `<x>_ref`, or a value that parses as a reference).
- Unknown top-level keys are refused.

## 4. policy.yaml

The design writes the rules as TOML (`[[safe.policy]]`); AO's configuration files are YAML, with the same fields:

```yaml
policy:
  - refs: "safe://bao/database/creds/oracle-*"
    principals: ["svc:wfen"]
    require: { job_kind: ["prot.backup", "prot.restore"] }

  - refs: "safe://kmip/kek/*"
    operations: [destroy]
    require: { assurance: aal3, approval: dual, ticket: true }

  - refs: "safe://bao/kv/ao/*"
    principals: ["svc:ao-*"]
    break_glass: true
    note: break-glass access to AO's own secrets
```

| field | meaning |
|---|---|
| `refs` | a reference pattern; `*` matches any run of characters, `/` included |
| `principals` | account names, or `svc:<name>` for a service account; patterns allowed; absent = anyone |
| `operations` | `get` `probe` `store` `lease` `renew` `revoke` `checkout` `checkin` `generate-dek` `unwrap` `rotate` `rewrap` `destroy`; absent = every operation except `rotate`, `destroy` and `store` |
| `require.job_kind` | the job's kind is one of these (`<family>.<activity>`) |
| `require.assurance` | at least `aal1`, `aal2` or `aal3` |
| `require.approval` | `dual`: four eyes, an approver other than the principal |
| `require.ticket` | `true`: a change or incident reference |
| `break_glass` | the rule serves break-glass requests only; its allowance is reviewed afterwards |
| `note` | why the rule exists (shown by `check access`) |

The decision (crate `safe-policy`):

1. An operation that hands a value over (`get`, `lease`, `renew`, `checkout`, `generate-dek`, `unwrap`) is refused on the command line and in the GUI, whatever the rules say.
2. A rule matches when its pattern, principals and operations match and its `break_glass` equals the request's.
3. The first matching rule whose requirements all hold allows the request.
4. Otherwise the request is refused, with the failed requirements of each matching rule, or "no rule allows …".
5. A missing `policy.yaml` is a policy without rules: everything is refused.

## 5. The audit event

`ts`, `tenant`, `principal`, `assurance`, `channel`, `job`, `job_kind`, `reason`, `ticket`, `reference` (canonical, never the value), `written` (the legacy form, if any), `backend`, `operation`, `result` (`ok` · `denied` · `refused` · `unsupported` · `not-found` · `invalid` · `failed` · `dry-run`), `detail`, `lease`, `approvers`, `break_glass`, `prev` (the SHA-256 of the line before).

- Appends take an exclusive `flock` on the file, so concurrent workers keep the chain whole.
- `aoex safe list events` checks the chain and names a removed or edited line.
- The format and the chain are those of cfgs' setting changes and op/user's login audit; the SIEM reads the file as it reads those.
