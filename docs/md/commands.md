# Commands

`aoex safe <verb> <object>`; every command has a card (`specs/run/wf/atomic/`) and a man page (`cli/man/`).
The command line never shows a value.

| command | what | exit |
|---|---|---|
| `aoex safe test ref <REFERENCE>` | parse the reference, find its backend, ask the policy for `probe`, read the value once and drop it | 0 readable · 1 backend failure or not found · 2 malformed or driver not built · 3 refused |
| `aoex safe check access <REFERENCE> --operation OP` | evaluate the policy for one request: allowed by which rule, or refused and why; reads no backend, writes no audit | 0 allowed · 3 refused · 2 malformed |
| `aoex safe show capabilities [BACKEND]` | every backend (configured, built in, prvd vault connections), its kind, its driver's status in this build, its capabilities | 0 |
| `aoex safe render manifest [--backend B]` | what AO needs inside each backend, from the policy; OpenBao policies per principal for `bao` and `vault-kv` | 0 |
| `aoex safe set secret <REFERENCE>` | store a value read from stdin through the development driver; every other kind is written by its owners | 0 stored · 2 not this kind · 3 refused |
| `aoex safe rotate key <KEY_REFERENCE> --dry-run` | what a rotation would do and whether it would be allowed; the rotation itself comes with Phase 2 | the real run's code (2 not built, 3 refused) |
| `aoex safe list events [PATTERN]` | the audit, filtered by a reference pattern and `--since`; the hash chain checked | 0 · 1 broken chain |
| `aoex safe info [--json]` | what safe is, and which of its commands are built | 0 |
| `aoex safe docs [--name N] [--json]` | safe's documents (installed, else the checkout's), or one of them | 0 · 1 no such document |
| `aoex safe set policy` / `get policy` | the fleet's stored commands (every family) | |

## Parameters

| parameter | commands | meaning |
|---|---|---|
| `REFERENCE` | test ref, check access, set secret | a reference in any form ([references.md](references.md)) |
| `KEY_REFERENCE` | rotate key | a key reference: `safe://<backend>/<path>`, no field |
| `--operation` | check access | the operation asked (default `get`) |
| `--principal` | check access | an account, or `svc:<name>` (default: you) |
| `--assurance` | check access | `aal1` (default) · `aal2` · `aal3` |
| `--job-id`, `--job-kind` | test ref, check access | the job (`--job-id` defaults to `AO_RUN_ID`) |
| `--ticket` | check access, rotate key | a change or incident reference |
| `--approver` | check access | an approver; repeat for more |
| `--channel` | check access | `worker` (default) · `cli` · `gui` |
| `--break-glass` | check access | the break-glass path |
| `--reason` | test ref, set secret, rotate key | why, recorded in the audit |
| `--dry-run` | set secret, rotate key | report, change nothing |
| `--backend` | render manifest | one backend |
| `--since` | list events | from this date or time on |
| `--json` | test ref, check access, show capabilities, render manifest, list events | JSON instead of text |
| `--config-dir` | every command | the configuration directory (`AO_SAFE_CONFIG_DIR`) |

## The caller

The principal of `test ref`, `set secret` and `rotate key` is the operating-system account running the command, a person at assurance `aal1`.
The identity layer (idnt) provides the session's principal and assurance; safe takes it from there once idnt's `AoPrincipal` is linked (`safe_core::AoPrincipal` is the interim type).
