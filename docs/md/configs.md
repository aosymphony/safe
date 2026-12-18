# Configuration and files

## 1. Files

| file | what | written by |
|---|---|---|
| `$AO_HOME/config/safe/backends.yaml` | the estate's backends: id → kind and settings | the operator |
| `$AO_HOME/config/safe/policy.yaml` | AO's access policy | the operator |
| `$AO_DATA/state/safe/audit.jsonl` | the audit: one hash-chained JSON line per access (0600, directory 0700) | every safe operation |
| `$AO_DATA/wfen/journal/<run>/audit.jsonl` | inside a run: one line per access, in the run journal's format | every safe operation inside a run |
| `$AO_DATA/state/safe/leases/<short>.json` | the lease ledger: one record per lease, no value (0600, directory 0700) — [leases.md](leases.md) §1 | the lease tracker (`test ref` of a dynamic credential, `renew leases`, `revoke lease`, a consumer) |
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
    kind: bao                  # OpenBao
    address: https://bao.aomation.net:8200
    ca_file: /etc/pki/ao/bao-ca.pem                   # only this CA is trusted
    namespace: ao                                     # optional
    role_id_file: /etc/credstore/ao/bao-role-id       # AppRole …
    secret_id_file: /etc/credstore/ao/bao-secret-id
    # token_file: /etc/credstore/ao/bao-token         # … or a configured token
    kv_mounts: [kv]                                   # default: kv, secret
    database_mounts: [database]                       # default: database
    key_mounts: [kek]                                 # default: transit, kek
    # production: false                               # a lab: keys change without four eyes
```

The settings of a `bao` backend:

| setting | meaning |
|---|---|
| `address` | `https://host:port`; `http://` for a loopback address only |
| `ca_file` | a PEM file; with it only its certificates are trusted, without it the public web roots |
| `namespace` | sent as `X-Vault-Namespace` |
| `auth` | `token` or `approle`; default: `approle` when a role or secret id is named, else `token` |
| `token_file` · `token_env` · `token_ref` | where the configured token is: a 0600 file, a variable, `env:NAME` or `file:/path` |
| `role_id` · `role_id_file` · `role_id_env` | the AppRole's role id (an identifier: inline is allowed) |
| `secret_id_file` · `secret_id_env` · `secret_id_ref` | where the AppRole's secret id is; never inline |
| `approle_mount` | the AppRole auth mount (default `approle`) |
| `kv_mounts` | the KV v2 mounts (default `kv`, `secret`) |
| `database_mounts` | the database secrets engines (default `database`) |
| `key_mounts` | the transit engines; a mount below one of them counts too (default `transit`, `kek`) |
| `production` | `false`: a lab whose keys rotate and end without a second person; absent or `true`: four eyes |
| `timeout` | a request's limit in seconds (default 15) |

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
| `operations` | `get` `probe` `list` `store` `lease` `renew` `revoke` `checkout` `checkin` `create-key` `generate-dek` `unwrap` `rotate` `rewrap` `destroy` `sign`; absent = every operation except `create-key`, `rotate`, `destroy`, `store` and `sign` |
| `require.job_kind` | the job's kind is one of these (`<family>.<activity>`) |
| `require.assurance` | at least `aal1`, `aal2` or `aal3` |
| `require.approval` | `dual`: four eyes, an approver other than the principal |
| `require.ticket` | `true`: a change or incident reference |
| `break_glass` | the rule serves break-glass requests only; its allowance is reviewed afterwards |
| `note` | why the rule exists (shown by `check access`) |

The decision (crate `safe-policy`):

1. An operation that hands a value over (`get`, `lease`, `checkout`, `generate-dek`, `unwrap`) is refused on the command line and in the GUI, whatever the rules say; a renewal hands nothing over (it extends a lease its holder has), and `list` is names and versions only.
2. A rule matches when its pattern, principals and operations match and its `break_glass` equals the request's.
3. The first matching rule whose requirements all hold allows the request.
4. Otherwise the request is refused, with the failed requirements of each matching rule, or "no rule allows …".
5. A missing `policy.yaml` is a policy without rules: everything is refused.

## 5. The audit event

`ts`, `tenant`, `principal`, `assurance`, `channel`, `job`, `job_kind`, `reason`, `ticket`, `reference` (canonical, never the value), `written` (the legacy form, if any), `backend`, `operation`, `result` (`ok` · `denied` · `refused` · `unsupported` · `not-found` · `invalid` · `failed` · `dry-run`; of the lease tracker also `unrevoked` — the alert — and `expired`), `detail`, `lease` (the lease's id; a login's accessor), `approvers`, `break_glass`, `prev` (the SHA-256 of the line before).

- Appends take an exclusive `flock` on the file, so concurrent workers keep the chain whole.
- `aoex safe list events` checks the chain and names a removed or edited line.
- The format and the chain are those of cfgs' setting changes and op/usrm's login audit; the SIEM reads the file as it reads those.

<!-- GENERATED by ao-ao/scripts/build/gen-firewall-docs.py — do not edit; source: specs/deploy/host/ports.yaml -->
## Firewall configuration

The ports the safe family listens on, and what opens them.
The zone, the GUI and REST port blocks, the services `ao-gui` and `ao-api`, and opening or checking a port by hand are the same for every family: [the fleet's firewall](../../../ao/docs/md/firewall.md).

| port | proto | what | binds by default | opened by |
|---|---|---|---|---|
| 7882 | tcp | the GUI (its port P in `$AO_DATA/ao/fgui-ports.map`) | 127.0.0.1 (`AO_FGUI_HOST`) | service `ao-gui` |

- 7882 is the reference host's value of P.
<!-- END GENERATED firewall -->
