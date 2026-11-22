# ao-safe — secrets and keys

**AO holds references, never secrets.**

- AO configuration names a secret or a key by its reference: `safe://<backend>/<path>[#<field>]`.
- safe resolves the reference through the product the estate put behind the backend: OpenBao, HashiCorp Vault, CyberArk, a KMIP key manager, an HSM — or, for development, systemd-creds files.
- AO's access policy decides who may use which reference, in which job, with which assurance, approval and ticket; the backend's own ACLs decide too.
- Every access is a line in a hash-chained audit, never with the value.
- The older references `env:NAME`, `file:/path` and `vault:<connection>/<path>#<field>` are spellings of the same model.

> **substrate · platform** · surfaces: **CLI** (`aoex-safe`) + **libraries** (`safe-core`, `safe-policy`, `safe-audit`, `safe-drv-*`)

## The command

```
aoex safe test ref <REFERENCE>                      # parse, find the backend, check the policy, read once — never shown
aoex safe check access <REFERENCE> --operation OP   # would the policy allow it? which rule, or why not
aoex safe show capabilities [BACKEND]               # the backends, their drivers, what each can do
aoex safe render manifest [--backend B]             # what AO needs inside each backend (OpenBao policies)
aoex safe set secret <REFERENCE>                    # store from stdin — the development driver only
aoex safe rotate key <KEY_REFERENCE> --dry-run      # what a rotation would do (the rotation: Phase 2)
aoex safe list events [PATTERN]                     # the audit, its hash chain checked
```

## Examples

- `specs/example/wf/` holds 18 runnable examples: a reference tested in each form (`safe://`, `env:`, `file:`, `vault:`), the access policy allowing and refusing (fail closed, four eyes, break-glass), the manifest, the capabilities, the development driver, the key rotation's dry run, the audit and its chain, the secret scanner.
- Each runs in its own sandbox with random values made for the run and a stand-in vault on `127.0.0.1`: `scripts/aoex.sh safe example all` (one: `scripts/aoex.sh safe example check-access-fail-closed`).
- What each shows: [specs/example/README.md](specs/example/README.md).

## The crates

| crate | what |
|---|---|
| `safe-core` | references (and the legacy forms), the `SecretBackend` and `KeyBackend` traits, `AccessContext`, errors, the memory-safety types (no `Debug`, `Display`, `Clone` or serde of a value), the backends file, worker hardening (`RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0) |
| `safe-policy` | AO's access policy (`policy.yaml`), fail closed |
| `safe-audit` | the audit event into `$AO_DATA/state/safe/audit.jsonl` (hash-chained) and, inside a run, the run journal's audit |
| `safe-drv-file` | the development driver: systemd-creds encrypted files, refused in production builds |
| `safe-drv-prvd` | the legacy references through prvd's code |
| `aoex-safe` | the command |

## Status

**Built:**

- the reference model, its parser and the mapping of the legacy forms (tested against prvd's parser);
- the traits of both planes, with refusals (never fake success) for what a driver cannot do;
- the access policy of design §7, including the worker-only release, four eyes, assurance, tickets and break-glass;
- the audit with its hash chain and the run-journal line;
- the development driver (systemd-creds) and the legacy driver (prvd);
- the command `aoex safe`: test ref · check access · show capabilities · render manifest · set secret · rotate key (dry run) · list events;
- the fleet gate `check-secret-values` (op/ao): no secret-looking value in a config file.

**Not yet:**

- the vault drivers (OpenBao: Phase 1; CyberArk, Conjur, KMIP, PKCS#11: Phase 3) — `show capabilities` says so per backend;
- the envelope encryption (`safe-envelope`, Phase 2) and with it key rotation, rewrap and crypto-shredding;
- references resolved through safe by another family (wfen credentials, prvd connections, identity providers) — [docs/md/secrets-today.md](docs/md/secrets-today.md) §4;
- the principal from the identity layer idnt (the caller is the operating-system account until then).

## Documents

- [docs/md/manifesto.md](docs/md/manifesto.md) — the promises
- [docs/md/design.md](docs/md/design.md) — the design
- [docs/md/references.md](docs/md/references.md) — the reference syntax and the legacy forms
- [docs/md/commands.md](docs/md/commands.md) — the commands
- [docs/md/configs.md](docs/md/configs.md) — the files, the policy, the audit
- [docs/md/drivers.md](docs/md/drivers.md) — the drivers
- [docs/md/secrets-today.md](docs/md/secrets-today.md) — how AO keeps secrets today and how safe takes them over
- [docs/md/crate-evaluation.md](docs/md/crate-evaluation.md) — OpenBao/Vault, KMIP and PKCS#11 crates
- [docs/md/plans.md](docs/md/plans.md) — the phases after this one (OpenBao, cert's signer, envelope encryption, bank backends)
