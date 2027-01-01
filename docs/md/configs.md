---
kind: reference
---

# Configuration and files

## 1. Files

| file | what | written by |
|---|---|---|
| `$AO_HOME/config/safe/backends.yaml` | the estate's backends: id → kind and settings | the operator |
| `$AO_HOME/config/safe/policy.yaml` | AO's access policy | the operator |
| `$AO_HOME/config/safe/safe.env` | the settings (§6): `NAME=value` lines; absent = the defaults | the operator (`aoex cfgs set key`) |
| `$AO_DATA/state/safe/audit.jsonl` | the audit: one hash-chained JSON line per access (0600, directory 0700) | every safe operation |
| `$AO_DATA/wfen/journal/<run>/audit.jsonl` | inside a run: one line per access, in the run journal's format | every safe operation inside a run |
| `$AO_DATA/state/safe/leases/<short>.json` | the lease ledger: one record per lease, no value (0600, directory 0700) — [leases.md](leases.md) §1 | the lease tracker (`test ref` of a dynamic credential, `renew leases`, `revoke lease`, a consumer) |
| `$AO_DATA/state/safe/keys/` | the ledger of the keys this node rotated and of the files that hold their wrapped data keys, no key material — [key-rotation.md](key-rotation.md) §5 | `create key`, `rotate key`, `end key`, `delete key`, `encrypt file` |
| `$AO_DATA/state/safe/moves/<id>.json` | the journal of a move: kinds, paths, lines, references, states, never a value (0600) — [moves.md](moves.md) §2 | `aoex safe move secrets` |
| `$AO_DATA/state/safe/forward/<name>.json` | the cursor of `send events` per receiver: the last line sent and its chain link (0600) | `aoex safe send events` |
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
  bao-idp:
    kind: bao
    address: https://bao.aomation.net:8200
    auth: jwt                                         # a token of idra or Keycloak
    jwt_role: ao-wfen
    jwt_file: /run/ao/wfen.jwt
  bao-cert:
    kind: bao
    address: https://bao.aomation.net:8200
    auth: cert                                        # a TLS client certificate
    client_cert_file: /etc/pki/ao/node.pem
    client_key_file: /etc/pki/ao/node.key
  bao-pod:
    kind: bao
    address: https://bao.example.net:8200
    auth: kubernetes                                  # AO in a pod: its service account
    kubernetes_role: ao-engine
  hsm:
    kind: pkcs11                                      # a PKCS#11 token: keys plane only
    module: /usr/lib64/pkcs11/libsofthsm2.so
    token: ao-keys
    pin_file: /etc/credstore/ao/hsm-pin
  km:
    kind: kmip                                        # a KMIP key manager: keys plane only
    address: kmip.aomation.net:5696
    ca_file: /etc/pki/ao/kmip-ca.pem
    client_cert_file: /etc/pki/ao/kmip-client.pem
    client_key_file: /etc/pki/ao/kmip-client.key
```

The settings of a `bao` backend:

| setting | meaning |
|---|---|
| `address` | `https://host:port`; `http://` for a loopback address only |
| `ca_file` | a PEM file; with it only its certificates are trusted, without it the public web roots |
| `namespace` | sent as `X-Vault-Namespace` |
| `auth` | `token`, `approle`, `jwt`, `kubernetes` or `cert`; default: `approle` when a role or secret id is named, else `token` |
| `token_file` · `token_env` · `token_ref` | where the configured token is: a 0600 file, a variable, `env:NAME` or `file:/path` |
| `role_id` · `role_id_file` · `role_id_env` | the AppRole's role id (an identifier: inline is allowed) |
| `secret_id_file` · `secret_id_env` · `secret_id_ref` | where the AppRole's secret id is; never inline |
| `approle_mount` | the AppRole auth mount (default `approle`) |
| `jwt_role` · `jwt_mount` | the role of the jwt auth method and its mount (default `jwt`) — `auth: jwt` |
| `jwt_file` · `jwt_env` · `jwt_ref` | where the JWT is; never inline |
| `kubernetes_role` · `kubernetes_mount` | the role of the kubernetes auth method and its mount (default `kubernetes`) — `auth: kubernetes` |
| `kubernetes_token_file` | the pod's own token (default `/var/run/secrets/kubernetes.io/serviceaccount/token`), read at every login; the one login file the 0600 rule does not hold for: the kubelet writes it into the pod's own mount |
| `client_cert_file` · `client_key_file` | the TLS client certificate and its key (PEM, the key 0600) — `auth: cert` |
| `cert_role` · `cert_mount` | the role of the cert auth method (optional) and its mount (default `cert`) |
| `fallback_addresses` | the other members of the same cluster, asked when a member cannot be reached or answers 503; a request that may have been carried out and must not run twice (a database account, a write, a rotation) is not asked of another member |
| `kv_mounts` | the KV v2 mounts (default `kv`, `secret`) |
| `kv1_mounts` | the KV mounts of version 1 (default none; a mount named here is not one of `kv_mounts`): read, written and listed; no versions, no check that another writer came in between |
| `database_mounts` | the database secrets engines (default `database`) |
| `key_mounts` | the transit engines; a mount below one of them counts too (default `transit`, `kek`) |
| `production` | `false`: a lab whose keys rotate and end without a second person; absent or `true`: four eyes |
| `timeout` | a request's limit in seconds (default 15) |

The settings of a `pkcs11` backend: `module` (the token's PKCS#11 module), `token` (its label), `pin_file` or `pin_env` (the user PIN).

The settings of a `kmip` backend: `address` (`host:port`, default port 5696), `ca_file`, `client_cert_file`, `client_key_file` (0600), `server_name` (default the host), `timeout_seconds` (default 15).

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
- `aoex safe send events --target <receiver>` sends the lines a receiver has not had: syslog (RFC 5424 over UDP, or TCP with octet counting), HTTP (a JSON batch with the chain head) or OTLP logs; a cursor per receiver; a rewritten audit is refused, a chain break is sent and reported (exit 1).

## 6. The settings

The catalogue is `specs/configs/settings.yaml` (the fleet's format; `aoex cfgs help safe` shows it).
A setting is read from the process environment, then from `$AO_HOME/config/safe/safe.env`, then its default; a change applies at the next command.
The backends and AO's access policy are not settings (§3, §4).

| setting | variable | default | meaning |
|---|---|---|---|
| `safe.posture.secret-max-age` | `AO_SAFE_POSTURE_SECRET_MAX_AGE` | `180d` | `check store`: a secret whose current version was written longer ago is the finding `secret-not-rotated`; a number with s, m, h or d; `off` = the secrets are not walked |
| `safe.posture.key-max-age` | `AO_SAFE_POSTURE_KEY_MAX_AGE` | `365d` | `check store`: a key whose newest version is older is the finding `key-not-rotated`; `off` = not checked |
| `safe.posture.key-overlap-max` | `AO_SAFE_POSTURE_KEY_OVERLAP_MAX` | `30d` | `check store`: old versions of a key that still unwrap longer than this after the newest was made are the finding `key-old-versions-open`; `off` = not checked |
| `safe.posture.seal` | `AO_SAFE_POSTURE_SEAL` | `any` | `check store`: `any` reports the seal's kind; `auto` makes a Shamir seal the finding `store-seal` |
| `safe.posture.max-secrets` | `AO_SAFE_POSTURE_MAX_SECRETS` | `5000` | `check store`: the most secrets whose version metadata is read per KV mount (1 to 1000000); beyond it the mount is `unknown` for the rest |
| `safe.reach.accounts-file` | `AO_SAFE_REACH_ACCOUNTS_FILE` | `/etc/passwd` | `trace secret`: the accounts of this node (name and home directory) whose `authorized_keys` a found private key is compared with |
| `safe.reach.ssh-fingerprints-file` | `AO_SAFE_REACH_SSH_FINGERPRINTS_FILE` | `off` | `trace secret`: the estate's list of fingerprints, `<node> <account> SHA256:<fingerprint>` per line; `off` = this node's accounts only |
| `safe.reach.certificates` | `AO_SAFE_REACH_CERTIFICATES` | `ao` | `trace secret`: files and directories of PEM certificates, separated by `:`; `ao` = `$AO_DATA/ao/tls`; `off` = no certificate is compared |
| `safe.reach.max-secrets` | `AO_SAFE_REACH_MAX_SECRETS` | `500` | `trace secret`: the most secrets read per store and run (1 to 100000); beyond it the store is `unknown` for the rest |
| `safe.keys.nodes` | `AO_SAFE_KEYS_NODES` | empty | `end key`, `delete key`: the nodes asked for their own holders before a version goes; one that does not answer refuses it — [key-rotation.md](key-rotation.md) §3 |
| `safe.reach.min-length` | `AO_SAFE_REACH_MIN_LENGTH` | `8` | `trace secret`: the shortest value compared with the store (4 to 256); a shorter one is `unknown` |

- A value that is no time, no word of the setting or out of its range is refused with the setting's name (exit 2); nothing is read with a guessed value.
- What the checks are: [posture.md](posture.md).
- What the trace reads: [reach.md](reach.md).

<!-- GENERATED by ao-ao/scripts/build/gen-firewall-docs.py — do not edit; source: specs/deploy/host/ports.yaml -->
## Firewall configuration

The ports the safe family listens on, and what opens them.
The zone, the GUI and REST port blocks, the services `ao-gui` and `ao-api`, and opening or checking a port by hand are the same for every family: [the fleet's firewall](../../../ao/docs/md/firewall.md).

| port | proto | what | binds by default | opened by |
|---|---|---|---|---|
| 7882 | tcp | the GUI (its port P in `$AO_DATA/ao/guip-ports.map`) | 127.0.0.1 (`AO_GUIP_HOST`) | service `ao-gui` |

- 7882 is the reference host's value of P.
<!-- END GENERATED firewall -->
