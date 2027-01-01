---
kind: explanation
---

# The posture of the store: `check store`

`aoex safe check store` reads the posture of the estate's secret store and its key service and reports it as findings: what a security platform reports about a key vault — no audit, a root token alive, access that is too broad, keys that may leave, secrets and keys not rotated.
It reads an OpenBao backend (kind `bao`); it changes nothing and opens no value.

## 1. The three results

| result | meaning |
|---|---|
| `ok` | the check was read and is in order |
| `finding` | the check was read and is not in order; it has a severity (critical, high, medium, low) and a fix |
| `unknown` | the check could not be read; the reason is named |

- A check OpenBao refuses to AO's login (HTTP 403) is `unknown`, never `ok`.
- A check whose answer lacks the field the rule reads is `unknown`.
- A secret or key whose name AO's policy does not let the account `list` is counted in one `unknown`, never named.
- The exit code: 0 no finding (unknowns are named), 1 a finding or a backend that answered nothing, 2 usage, 3 refused by AO's policy.

## 2. The checks

| rule | group | reads | finding when | severity | fix |
|---|---|---|---|---|---|
| `store-sealed` | backend | `sys/seal-status` (no token) | the store is sealed | high | its key holders unseal it |
| `store-seal` | backend | `sys/seal-status` | the seal is Shamir and `safe.posture.seal` is `auto`; with `any` the kind is reported only | medium | the store's owners migrate the seal |
| `store-tls-off` | backend | the backend's `address` and `fallback_addresses` | AO asks over `http://` (accepted for the loopback only) | medium | a certificate on the listener, `https://` and `ca_file` in `backends.yaml` |
| `store-listener-tls-off` | backend | `sys/config/state/sanitized` | a TCP listener has `tls_disable` | high; medium for a loopback listener | the store's owners |
| `store-audit-off` | backend | `sys/audit` | no audit device is enabled | high | the store's owners enable one |
| `store-login-root` | access | `auth/token/lookup-self` | AO's own login holds the policy `root` | critical | an AppRole, JWT or certificate login bound to AO's policies (`aoex safe render manifest`) |
| `store-root-token` | access | `auth/token/accessors`, then `auth/token/lookup-accessor` per accessor | a token with the policy `root` is alive | high | the store's owners revoke it |
| `policy-too-broad` | access | `sys/policies/acl`, then each policy | a path grants every path or a whole mount (§3) | critical, high or medium | the store's owners narrow the policy |
| `key-not-rotated` | keys | `<transit mount>/keys`, then each key | the newest version is older than `safe.posture.key-max-age` | medium | `aoex safe rotate key --key <reference>` |
| `key-old-versions-open` | keys | each key | `min_decryption_version` is below the newest version longer than `safe.posture.key-overlap-max` after the newest was made | medium | `aoex safe end key --key <reference>` |
| `key-exportable` | keys | each key | `exportable` is set | high | a new key replaces it |
| `key-plaintext-backup` | keys | each key | `allow_plaintext_backup` is set | high | the store's owners |
| `key-deletion-allowed` | keys | each key | `deletion_allowed` is set | medium | the store's owners |
| `secret-not-rotated` | secrets | `<kv mount>/metadata/…` (list, then each secret) | the `created_time` of the current version is older than `safe.posture.secret-max-age` | medium | `aoex safe rotate secret --secret <reference>` for a secret AO owns and for a static role; any other is written anew by its owner |

- The age of a secret comes from the version metadata of KV v2; `<kv mount>/data/…` is never asked.
- A secret whose current version is deleted or destroyed has no value to rotate and is no finding.
- The keys are those of the backend's `key_mounts`, the secrets those of its `kv_mounts`; a mount that is not there holds nothing.
- At most `safe.posture.max-secrets` secrets are read per mount, at most 2000 token accessors are looked up; beyond either the check is `unknown` for the rest.
- A root token is named by its display name, the day it was made and its end; no accessor and no token is shown.
- The token of AO's own login, which `lookup-self` answers with, never leaves the driver.
- The checks apply to the namespace the backend logs in to.
- `--scope backend | access | keys | secrets` reads one group; `all` is the default.

## 3. A policy that is too broad

| the path grants | with | severity |
|---|---|---|
| every path (`*`, `+/*`) | a changing capability (`create`, `update`, `patch`, `delete`) or `sudo` | critical |
| every path | `read` or `list` alone — every secret of every mount | high |
| the whole of `sys/`, `auth/` or `identity/` (`sys/*`) | a changing capability or `sudo` | high |
| the whole of another mount (`kv/*`) | a changing capability or `sudo` | medium |

- A policy is read in OpenBao's HCL (`path "…" { capabilities = […] }`, and the older `policy = "write"`) and in its JSON form.
- `deny` grants nothing; `cubbyhole/` is each token's own store and is left out; a whole mount with `read` and `list` alone is no finding.
- A path of two or more segments before its `*` (`kv/data/ao/*`) is not a whole mount.
- The policy `root` has no text; its holders are the check `store-root-token`.
- A finding names the policy and up to three of its paths; the worst path gives the severity.
- A `path` block that holds another block before its capabilities (`allowed_parameters`) is read up to the first closing brace.

## 4. What the reading needs

AO's own policy (`policy.yaml`) — the gate of the command, and of every name it shows:

```yaml
policy:
  - refs: "safe://bao/sys/posture"     # the reading itself
    operations: [list]
  - refs: "safe://bao/kv/ao/*"         # the secrets that may be named
    operations: [list]
  - refs: "safe://bao/kek/*"           # the keys that may be named
    operations: [list]
```

The OpenBao policy of the login that reads everything (the store's owners create it; AO's working logins do not need it):

```hcl
path "sys/audit"                  { capabilities = ["read", "sudo"] }
path "sys/config/state/sanitized" { capabilities = ["read", "sudo"] }
path "auth/token/accessors"       { capabilities = ["list", "sudo"] }
path "auth/token/lookup-accessor" { capabilities = ["update"] }
path "sys/policies/acl"           { capabilities = ["list"] }
path "sys/policies/acl/*"         { capabilities = ["read"] }
path "kv/metadata/*"              { capabilities = ["read", "list"] }
path "kek/keys"                   { capabilities = ["list"] }
path "kek/keys/*"                 { capabilities = ["read"] }
```

- `sys/seal-status` needs no token; `auth/token/lookup-self` is granted by OpenBao's `default` policy.
- A login without a line above gets `unknown` for that check, with the path and the capability in the reason.
- A login made for the reading (AppRole, JWT, certificate) is revoked when the command ends.
- Each reading of a backend is one line of safe's audit: reference `safe://<backend>/sys/posture`, operation `list`, the counts of findings, unknowns and oks.

## 5. The readers' document: `--output findings`

One JSON document on stdout, for a family that keeps findings (secm): the shape of a reading as secm keeps it (`state`, `reason`, `value`), with findings in secm's fields.

```json
{
  "schema": "safe-store-posture/1",
  "state": "read",
  "reason": "",
  "read_at": "2026-12-23T10:00:00Z",
  "read": ["store@bao/backend", "store@bao/keys"],
  "value": [
    {
      "id": "secret-not-rotated.bao.kv-ao-app-db",
      "kind": "store",
      "severity": "medium",
      "node": "estate",
      "what": "version 2, the current one, was written 2026-01-01 (356 day(s) ago, limit 180 day(s))",
      "place": "safe://bao/kv/ao/app/db",
      "source": "store@bao/secrets",
      "fix": {
        "family": "safe",
        "command": "aoex safe rotate secret --secret safe://bao/kv/ao/app/db",
        "dry_run": "aoex safe rotate secret --secret safe://bao/kv/ao/app/db --dry-run true",
        "note": "a secret AO owns in the store, and the account of a static role, gets a new value by the command; any other is written anew by its owner"
      }
    }
  ]
}
```

| field | meaning |
|---|---|
| `schema` | `safe-store-posture/1`; a change of a field's meaning is a new number |
| `state` | `read`: at least one backend answered a check; `unknown`: none did (no backend of kind `bao`, none reachable, all refused) — then `reason` says why and `value` proves nothing |
| `reason` | empty with `read` |
| `read_at` | when, RFC 3339 UTC |
| `read` | the sources read whole: `store@<backend>/<group>` for each group that was read and holds no `unknown`; only a finding of a source named here is fixed when it is no longer in `value` |
| `value` | one finding per check that is a finding or unknown; an `ok` check is not in it |
| `value[].id` | `<rule>.<backend>` for the backend itself, `<rule>.<backend>.<subject>` otherwise; lower case, letters and digits, every other run of characters one `-` (`kv/ao/app/db` → `kv-ao-app-db`); stable between readings |
| `value[].kind` | `store` for a finding; `unread` for an unknown |
| `value[].severity` | `critical`, `high`, `medium`, `low`; `unknown` for an unknown |
| `value[].node` | `estate`: the store is no node's |
| `value[].what` | the sentence; for an unknown it starts `not read:` and names the reason |
| `value[].place` | `safe://<backend>` or `safe://<backend>/<subject>` — a reference path, never a value |
| `value[].source` | `store@<backend>/<group>`; group is `backend`, `access`, `keys` or `secrets` |
| `value[].fix` | `family`, `command`, `dry_run` where an AO command fixes it; `note` otherwise and for an unknown |

- A backend AO's policy refuses is one finding `store-unread.<backend>` of the kind `unread`, source `store@<backend>`.
- A group switched off by its setting (`safe.posture.secret-max-age` = `off`) or left out by `--scope` is not in `read`.
- The fields of a finding are exactly secm's (`id`, `kind`, `severity`, `node`, `what`, `place`, `source`, `fix`); nothing else is in it.
- secm takes the document into its list of findings: `aoex secm import findings --format safe`.
- `--output json` is the full reading for a person or a script: every check with its status, the counts of what is in order, the settings in force.

## 6. The settings

`$AO_HOME/config/safe/safe.env`, or the process environment ([configs.md](configs.md) §6).

| setting | default | meaning |
|---|---|---|
| `safe.posture.secret-max-age` | `180d` | the oldest current version of a secret; `off` = the secrets are not walked |
| `safe.posture.key-max-age` | `365d` | the oldest newest version of a key; `off` = not checked |
| `safe.posture.key-overlap-max` | `30d` | how long after a rotation old versions may still unwrap; `off` = not checked |
| `safe.posture.seal` | `any` | `auto`: a Shamir seal is a finding |
| `safe.posture.max-secrets` | `5000` | the most secrets read per KV mount |

## 7. What was proven, and against what

- The rules: unit tests on recorded answers of OpenBao's API, one per rule (`lib/drv-bao/src/posture.rs`).
- The command: through the binary against the stand-in OpenBao, which answers the posture reads from a recording and refuses what the recording does not name (`cli/tests/posture.rs`, the scenario `store-posture`, the example `check-store`).
- A real OpenBao: `specs/test/e2e/openbao-posture-e2e.sh` (the scenario `openbao-posture-live`) ran against OpenBao 2.7.3 in a container (TLS, initialised and unsealed), nine checks: no audit device, the root token alive, a policy granting every path, an exportable key, a secret and a key not rotated and an old key version never ended (from metadata only), the readers' document, a least-privilege login whose refused checks are unknown, the root token revoked and the finding gone, no token and no value in any output or the audit.
- Not proven: an audit device seen as `ok` on a real OpenBao (OpenBao 2.7.3 takes no audit device over its API, only from its configuration; the scratch OpenBao declares none — judged from a recorded answer); an auto-unseal seal (HSM, key service) — its answer of `sys/seal-status` is judged from a recorded answer only; a listener with `tls_disable` on a real OpenBao (the scratch OpenBao runs with TLS); HashiCorp Vault (it shares the API; no Vault was asked); OpenBao on ao01–ao03.
- Not built: the posture of a KMIP key manager, a PKCS#11 token or a cloud key service; a schedule that runs the reading.
