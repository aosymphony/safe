# Commands

`aoex safe <verb> <object>`; every command has a card (`specs/run/wf/atomic/`) and a man page (`cli/man/`).
The command line never shows a value.

| command | what | exit |
|---|---|---|
| `aoex safe test ref <REFERENCE>` | parse the reference, find its backend, ask the policy for `probe`, read the value once and drop it; a dynamic credential is leased and revoked at once, or left held by `--hold-pid` | 0 readable · 1 backend failure or not found · 2 malformed or driver not built · 3 refused |
| `aoex safe check access <REFERENCE> --operation OP` | evaluate the policy for one request: allowed by which rule, or refused and why; reads no backend, writes no audit | 0 allowed · 3 refused · 2 malformed |
| `aoex safe show capabilities [BACKEND]` | every backend (configured, built in, prvd vault connections), its kind, its driver's status in this build, its capabilities | 0 |
| `aoex safe render manifest [--backend B]` | what AO needs inside each backend, from the policy; OpenBao policies per principal for `bao` and `vault-kv` | 0 |
| `aoex safe set secret <REFERENCE>` | store a value read from stdin: the development driver, or one field of an OpenBao KV v2 secret (a new version); every other kind is written by its owners | 0 stored · 1 backend failure · 2 not this kind · 3 refused |
| `aoex safe list secrets [--kind K] [--check C] [--family F] [--output json]` | THE INVENTORY: every secret AO knows of on this node and in the estate store, one row each — name, kind, where, backend, owner:mode, changed, used by, check, last access; metadata only, a secret file is stat-ed and never opened ([secrets-today.md](secrets-today.md) §5) | 0 · 2 an unknown kind or check |
| `aoex safe list secrets <REFERENCE>` | the names directly below a path of a store that can list (OpenBao KV v2); a name ending in `/` is a folder; no value | 0 · 1 nothing there or backend failure · 2 cannot list (or a filter given with a reference) · 3 refused |
| `aoex safe show secret <REFERENCE>` | the versions of one secret: written when, deleted, destroyed, current; no value | 0 · 1 not there or backend failure · 2 no versions · 3 refused |
| `aoex safe list leases` | the lease ledger: each dynamic credential and login AO holds, its status, time left and consumer; `--emit gauges` and `--emit lines` for monitoring | 0 · 1 a lease is unrevoked or expired (table and JSON) |
| `aoex safe renew leases` | one pass of the lease tracker: renew what a living consumer holds, raise the alert for and revoke what an ended consumer left, close what expired | 0 · 1 a renewal or revocation failed, or an unrevoked lease was left standing |
| `aoex safe revoke lease [LEASE_NAME]` | revoke at the backend now: one lease, a job's leases (`--job-id`), or every lease an ended consumer left (`--ended`) | 0 · 1 no such lease or backend failure · 2 nothing named · 3 refused |
| `aoex safe rotate secret <REFERENCE> [--via B] [--grace-seconds N]` | a new key for a secret AO owns in the store (the session key, the access key, ctpl's secret): stored at a new path through `--via`, read back, the reference file names it with the old one under `previous:` until the grace ends, the consumer asked to load it (a failure puts the file back); any other kind refused with the way it is rotated ([moves.md](moves.md) §7) | 0 · 1 failed (as before) or nothing names it · 2 usage or a kind safe does not rotate · 3 refused |
| `aoex safe rotate key <KEY_REFERENCE> --dry-run` | what a rotation would do and whether it would be allowed; the rotation itself comes with Phase 2 | the real run's code (2 not built, 3 refused) |
| `aoex safe move secrets [--to T] [--via B] [--kind K]` | AO's file secrets into the store (every kind but the access key, which moves only with `--kind access-key`): the plan (move · held · stays · moved) with every line and reference file that changes; each move stored through `--via`, read back through the destination's own login, its configuration line rewritten (or its key's reference file written) and its consumer asked (a failure puts it back); the old file kept; `--remove-old` the second pass, `--back` the reverse, both by `--kind` ([`moves.md`](moves.md)) | 0 · 1 a move failed (left as it was) · 2 usage · 3 refused |
| `aoex safe resolve ref <REFERENCE> --family FAMILY` | A STEP, NO COMMAND OF ITS OWN (no card, not in `--help`: a card run would put the value into the engine's step output) — SAFE'S RESOLVER FOR A FAMILY: the value of one reference onto the pipe of the program that started it (a family reading its own secret: prvd-conn, user, ctpl, the access key), as stored, no newline added — after AO's policy (`get`, channel worker, this account) and safe's audit line; never onto a terminal; a dynamic credential is not handed out here ([moves.md](moves.md) §5) | 0 · 1 not there or backend failure · 2 a terminal, or malformed · 3 refused |
| `aoex safe list events [PATTERN]` | the audit, filtered by a reference pattern and `--since`; the hash chain checked | 0 · 1 broken chain |
| `aoex safe info [--json]` | what safe is, and which of its commands are built | 0 |
| `aoex safe docs [--name N] [--json]` | safe's documents (installed, else the checkout's), or one of them | 0 · 1 no such document |
| `aoex safe set policy` / `get policy` | the fleet's stored commands (every family) | |

## Parameters

| parameter | commands | meaning |
|---|---|---|
| `REFERENCE` | test ref, check access, set secret, list secrets, show secret, rotate secret | a reference in any form ([references.md](references.md)); list secrets without one lists the inventory |
| `LEASE_NAME` | revoke lease | a lease's short name in the ledger (a prefix that names one lease), or its id |
| `KEY_REFERENCE` | rotate key | a key reference: `safe://<backend>/<path>`, no field |
| `--operation` | check access | the operation asked (default `get`) |
| `--principal` | check access | an account, or `svc:<name>` (default: you) |
| `--assurance` | check access | `aal1` (default) · `aal2` · `aal3` |
| `--job-id`, `--job-kind` | test ref, check access | the job (`--job-id` defaults to `AO_RUN_ID`) |
| `--job-id` | revoke lease | every open lease of this job |
| `--hold-pid` | test ref | a dynamic credential: the process that holds the lease (0 = lease and revoke at once) |
| `--state` | list leases | `open` (default) · `all` |
| `--near-seconds` | list leases | near expiry at this many seconds left (default 300) |
| `--emit` | list leases | `table` (default) · `gauges` · `lines` |
| `--before-seconds` | renew leases | renew at this many seconds left (0 = a third of the time to live) |
| `--revoke-ended` | renew leases | `false` = raise the alert, leave the revocation to an operator |
| `--ended` | revoke lease | every lease whose consumer ended |
| `--ticket` | check access, rotate key, rotate secret | a change or incident reference |
| `--approver` | check access | an approver; repeat for more |
| `--channel` | check access | `worker` (default) · `cli` · `gui` |
| `--break-glass` | check access | the break-glass path |
| `--reason` | test ref, set secret, rotate key, rotate secret, revoke lease, move secrets, resolve ref | why, recorded in the audit; empty = no reason recorded (never the verb's name) |
| `--dry-run` | set secret, rotate key, rotate secret, renew leases, revoke lease, move secrets | report, change nothing |
| `--backend` | render manifest | one backend |
| `--to` | move secrets | the store and the KV path below which every secret goes (default `safe://bao/kv/ao`) |
| `--via` | move secrets, rotate secret | the backend the values are written through, of the destination's kind (the migration login `bao-migrate`; default: the destination's own) |
| `--kind` | move secrets | only these kinds (repeat; default every kind but the access key) |
| `--replace` | move secrets | a value the store already holds at a reference is replaced by the file's (default: not overwritten, the item fails) |
| `--grace-seconds` | rotate secret | how long the old key still verifies the tokens it signed (default 86400) |
| `--home`, `--data-root` | move secrets, rotate secret | the tree looked at (default `$AO_HOME`, `$AO_DATA`) |
| `--confirm-by` | move secrets, rotate secret | `consumer` (default: the consumer reads the reference) · `store` (the read-back only) |
| `--remove-old` | move secrets | the second pass: remove the old files of moved items |
| `--back` | move secrets | put every rewritten line back, write a removed file again from the store |
| `--since` | list events | from this date or time on |
| `--kind` | list secrets | the inventory: one kind — `ao-key` · `service-key` · `tls-key` · `idp-client` · `platform-credential` · `connection-field` · `wfen-credential` · `safe-store` · `node-service` |
| `--check` | list secrets | the inventory: one check — `ok` · `too-open` · `missing` · `dangling` · `root-held` · `not-checked` |
| `--family` | list secrets | the inventory: the secrets one family uses |
| `--output` | list secrets | `text` (default) · `json` |
| `--json` | test ref, check access, show capabilities, render manifest, list events, list leases, list secrets, show secret, renew leases, move secrets, rotate secret | JSON instead of text |
| `--config-dir` | every command | the configuration directory (`AO_SAFE_CONFIG_DIR`) |

## The caller

The principal of `test ref`, `set secret`, `list secrets`, `show secret`, `revoke lease`, `rotate key`, `rotate secret` and `move secrets` is the operating-system account running the command, a person at assurance `aal1`.
A pass (`renew leases`) decides each renewal for the principal and job recorded with the lease ([leases.md](leases.md) §5).
The identity layer (idpr) provides the session's principal and assurance; safe takes it from there once idpr's `AoPrincipal` is linked (`safe_core::AoPrincipal` is the interim type).
