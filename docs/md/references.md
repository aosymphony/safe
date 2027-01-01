---
kind: reference
---

# References

A reference names where a secret or a key is; it is never secret itself, so it may appear in configuration, logs, job definitions and the audit.

## 1. The canonical form

```
safe://<backend-id>/<path>[#<field>]
```

| example | meaning |
|---|---|
| `safe://bao/kv/ao/storage/ontap-prod01#password` | a static credential's field in OpenBao |
| `safe://cyberark/Safe-AO-Storage/ontap-prod01` | a PAM account in CyberArk |
| `safe://bao/database/creds/oracle-rman-prod` | a dynamic credential (a lease per job) |
| `safe://kmip/kek/tenant-acme/retention-10y` | a key-encryption key (the keys plane) |
| `safe://dev/app/db#password` | a development secret (the file driver) |

The rules (crate `safe-core`, module `reference`):

- the scheme is exactly `safe://`, lower case;
- the backend id is 1–64 letters, digits, `-`, `_` or `.`, not starting with `.` (the rule of a prvd connection name);
- the path is one or more segments separated by `/`; no empty segment, no `.` or `..`, no `/` at either end;
- a segment holds letters, digits and `- _ . @ + = , : ~`; no space, `%`, `?`, `*` or control character — a reference is never URL-encoded and never a pattern;
- the field after `#` is 1–128 letters, digits, `-`, `_` or `.`; at most one `#`;
- no white space around the reference; at most 1024 bytes;
- a key reference (`KeyRef`) takes no field and no legacy backend.

A malformed reference is refused with the reason; a text that does not even start like a reference is not echoed (only its length is named), so a value pasted by mistake does not reach a terminal or a log.

## 2. The legacy forms

Before safe, AO referenced secrets with prvd's one-word forms (`prvd_conn::Reference`): wfen credential files (`$AO_HOME/config/wfen/credentials/<name>.yaml`, `ref:`), disc probe credentials, connection files.
safe takes them as spellings of the same model — one reference model, not a second syntax:

| legacy form | canonical form | backend kind | resolved by |
|---|---|---|---|
| `env:NAME` | `safe://env/NAME` | `env` (built in) | safe-core (`legacy::read_env`, prvd's rule) |
| `file:/run/s/db` | `safe://plain/run/s/db` | `plain` (built in) | safe-core (`legacy::read_secret_file`, prvd's rule: mode 0600 or stricter) |
| `vault:<conn>/<path>#<field>` | `safe://<conn>/<path>#<field>` | `vault-kv` (prvd's `vault` connection `<conn>`) | `aoex-prvd secret read`, as wfen reads it |
| `vault:<path>#<field>` | `safe://default/<path>#<field>` | `vault-kv` (the connection `default`) | `aoex-prvd secret read` |

- `SecretRef::parse_any` accepts both; `SecretRef::parse` the canonical form only.
- The legacy forms follow prvd's grammar exactly; a test runs every legacy example through both parsers and requires the same reading.
- A `vault:` reference and its equivalents read the same bytes: against a real OpenBao, `vault:<conn>/<path>#<field>` through prvd-conn, `safe://<bao backend>/<kv mount>/<path>#<field>` through the bao driver and the legacy spelling through `vault-kv` give what was written — text, a number, a flag, a structure (its JSON text), on the connection's default `kv_mount` (`secret`) and on another; a field or a path that is not there fails in all three (`safe-drv-bao` test `vault_ref_parity_live`, AO_SAFE_LIVE=1).
- The bao driver's reference names the mount (`safe://bao/secret/ao/sso#f`); the `vault:` reference does not — its connection's `kv_mount` does (`vault:main/ao/sso#f`).
- The backend ids `env` and `plain` are reserved: an estate cannot configure them, and a vault connection of that name is refused.
- A legacy file path with a character the canonical model refuses (a space) is refused with the reason.
- The audit records the canonical form and, for a legacy reference, the form it was written in.
- The policy matches the canonical form: a rule for `safe://env/DB_*` covers `env:DB_PASS`.

## 3. Who resolves references through safe

The workflow engine wfen links `safe-core`, `safe-policy`, `safe-audit`, `safe-lease` and the drivers `safe-drv-file`, `safe-drv-prvd` and `safe-drv-bao`, and resolves as the worker of a run's step.
The other families start safe's resolver, `aoex-safe resolve ref` ([moves.md](moves.md) §5).

| where the reference is written | resolved |
|---|---|
| a wfen credential, `ref: safe://<store>/<path>#<key>` (`$AO_HOME/config/wfen/credentials/<name>.yaml`) | at the start of a step that names the credential |
| an entry of a step's `env:` whose whole value is a `safe://` reference (written there, or a variable holding it) | at the start of that step |
| a wfen bus's `hmac-secret` | when the ingress verifies a signature |

- The context of an access: the run's account as wfen's admission knows it (a verified token's account, else the operating-system account), channel `worker`, operation `get` (`lease` for a dynamic credential, [leases.md](leases.md) §10), the job `AO_RUN_ID` with the kind `<family>.<workflow>`, the reason `workflow <name>, step <step>: credential <name>` or `… env <NAME>`.
- The order is fixed: the store is found, the policy decides, the driver reads, the audit line is written; the value is handed over only after its audit line.
- A refusal is audited with its outcome (`invalid` for an unknown store, `denied`, `not-found`, `failed`) and fails the step before it starts.
- `aoex wfen test credential` on a `safe://` reference is a probe (operation `probe`, channel `cli`): read once and dropped.
- A variable of a card is not resolved: it keeps the reference, so a command that takes a reference (`aoex safe test ref --reference "${REFERENCE}"`) receives the reference.
- A dry run asks no store and writes no audit line: the reference is what is shown.
- The value goes into the step's private directory (0700, an env file 0600 sourced by the step's shell, overwritten and removed when the step ends) and is redacted from the step's output; the engine's records keep the reference.
- The store kinds wfen can read are the built ones: `file` (development builds), `env`, `plain`, `vault-kv` and `bao`; another kind answers "not built yet".

## 4. The other secret references of the fleet

- A prvd connection file references its secret fields as `<field>_file`, `<field>_env` or `<field>_ref`; a `_ref` value is a `safe://` reference (read through safe's resolver), `vault:<connection>/<path>#<field>`, `keyfile:` or `vault-kv:`.
- fndn-crypto's key providers (`keyfile:PATH`, `vault-transit:KEY`, `vault-kv:PATH`) select the key that wraps a package's data key (`pkgm --encryption-key`, `AO_ENCRYPTION_KEY`).
- These forms stay accepted where they are; how safe takes them over is [secrets-today.md](secrets-today.md) §4.

## 5. The rule of the gate

- The fleet gate `check-secret-values` (op/ao `gate/check-secret-values.py`, declared in `specs/gates/check-secret-values.yaml`) refuses a secret-looking value in a config file of any live checkout.
- A key named like a secret (prvd's list) must hold a reference, an interpolation, a path, a placeholder or nothing.
- A PEM private key, a well-known token shape (AWS, GitHub, Slack, Vault/OpenBao, Google, JSON Web Token) and a URL with a password are findings anywhere.
- Test fixtures (`specs/test/`, `tests/`, `fixtures/`) get the private-key and token rules only: a scenario's deliberately fake password is no configuration.
- A reviewed line passes with `# safe-scan: allow <why>`.
- A finding names the key, the rule and the value's length — never the value.
- The same rules for any checkout or directory: `aoex safe scan secrets --path <PATH>` (exit 0 clean, 1 a finding or a file or folder that could not be read, 2 no such path). What was left out is named: on stderr, and as `left_out` in the JSON.

### The readers' document

- `aoex safe scan secrets --path <PATH> --source <name> --output findings` writes one JSON document for a reader (secm: `aoex secm import findings --source <name> --format safe --file <FILE>`), schema `safe-secret-scan/1`, in the shape of `check store` and `trace secret`.
- `--source` names what is scanned (a pipeline names its repository): lower-case letters, digits and `-`, 32 at most; empty = the last part of the path in that form.

| Field | What |
|---|---|
| `schema` | `safe-secret-scan/1` |
| `state` | `read`: the path was scanned |
| `read_at` | when |
| `read` | `scan@<source>` when no file was left out; empty when one was (too large, unreadable): only a source read whole fixes what a later document no longer names |
| `value` | the findings, in secm's eight fields |

| Finding | Kind, severity | When |
|---|---|---|
| `secret-in-code.<source>.<file>.<rule>-<key>` | `secret`; high for `secret-key`, critical for `private-key`, `token`, `url-password` | a secret value stands in the file; the place names its lines — a line that moves is the same finding |
| `secret-scan-unread.<source>` | `unread`, unknown | a file was left out of the scan |

- The fix names `aoex safe set secret` and the reference to write; a value that was committed stays in the history and is rotated at its issuer.
- Never a value: the document holds the file, the lines, the rule, the key and the value's length.
- A pipeline step for a customer's repository that writes the document and hands it to secm is shipped with secm (`specs/deploy/pipeline/`).
