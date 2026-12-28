# safe — secrets and keys

**AO holds references, never secrets.**

- AO configuration names a secret or a key by its reference: `safe://<backend>/<path>[#<field>]`.
- safe resolves the reference through the product the estate put behind the backend: OpenBao, HashiCorp Vault (static secrets), a KMIP key manager, a PKCS#11 token — or, for development, systemd-creds files. CyberArk and the cloud key services are planned, not built.
- A secret with a time to live — a dynamic database account, a login token — is a lease: recorded with its consumer, renewed while the consumer lives, revoked when it ended, and an alert when it was left.
- AO's access policy decides who may use which reference, in which job, with which assurance, approval and ticket; the backend's own ACLs decide too.
- Every access is a line in a hash-chained audit, never with the value.
- The older references `env:NAME`, `file:/path` and `vault:<connection>/<path>#<field>` are spellings of the same model.

> **substrate · platform** · surfaces: **CLI** (`aoex-safe`) + **libraries** (`safe-core`, `safe-policy`, `safe-audit`, `safe-drv-*`)

## The command

```
aoex safe test ref --reference <REFERENCE>                      # parse, find the backend, check the policy, read once — never shown
aoex safe check access --reference <REFERENCE> --operation OP   # would the policy allow it? which rule, or why not
aoex safe check store [--backend B] [--output findings]  # the posture of the store and its keys as findings: audit, root tokens, TLS, policies, rotation — never a value
aoex safe trace secret --path <PATH> [--lookup] [--output findings]  # where a found secret leads: accounts, certificates, the store's secrets, a token's policies — by fingerprint, never a value
aoex safe show capabilities [--backend B]           # the backends, their drivers, what each can do
aoex safe render manifest [--backend B]             # what AO needs inside each backend (OpenBao policies)
aoex safe set secret --secret <REFERENCE>                    # store from stdin — the development driver, an OpenBao KV v2 field
aoex safe list secrets [--check too-open]           # the inventory: every secret AO knows of here — metadata only, never opened
aoex safe list secrets --reference <REFERENCE>                  # the names below a path — never a value
aoex safe show secret --secret <REFERENCE>                   # the versions of one secret — never a value
aoex safe list leases [--emit gauges|lines]         # the leases AO holds: status, time left, consumer; the monitoring feed
aoex safe renew leases                              # one pass: renew what is held, revoke what an ended consumer left
aoex safe revoke lease --lease <LEASE_NAME> | --job-id J | --ended   # end a lease at its backend now
aoex safe create key --key <KEY_REFERENCE>                # a key-encryption key in OpenBao's transit engine, never exportable
aoex safe show key --key <KEY_REFERENCE>                  # its versions, which of them unwrap, its rotations — never a key
aoex safe rotate key --key <KEY_REFERENCE>                # a new version; the old one unwraps until the overlap is over (four eyes)
aoex safe end key [--key <KEY_REFERENCE>]           # the old version ended after its overlap
aoex safe delete key --key <KEY_REFERENCE> --version N --ticket T   # crypto-shredding: ended versions destroyed for good
aoex safe encrypt file | decrypt file                # a file under a data key of its own, as a step of a workflow
aoex safe move secrets [--dry-run true]             # AO's file secrets into the store, reversible
aoex safe rotate secret --secret <REFERENCE>        # a new value for a secret AO made itself, or a static role
aoex safe scan secrets --path <PATH>                # secret-looking values in a checkout — never a value
aoex safe send events --target <RECEIVER>           # the audit to a SIEM
aoex safe sign file --file <FILE> --key <KEY_REFERENCE>    # its signature, made by a key that never leaves OpenBao
aoex safe list events [--pattern P]                 # the audit, its hash chain checked
```

## Examples

- `specs/example/wf/` holds 29 runnable examples: a reference tested in each form (`safe://`, `env:`, `file:`, `vault:`), an OpenBao backend (a KV v2 field, a dynamic credential, the names and versions of a store), the leases (listed, renewed, revoked), the access policy allowing and refusing (fail closed, four eyes, break-glass), the manifest, the capabilities, the development driver, a key made, rotated and its old version ended, a file encrypted and opened, a file signed, the audit and its chain, the secret scanner, the posture of the store.
- Each runs in its own sandbox with random values made for the run and a stand-in vault or OpenBao on `127.0.0.1`: `scripts/aoex.sh safe example all` (one: `scripts/aoex.sh safe example check-access-fail-closed`).
- What each shows: [specs/example/README.md](specs/example/README.md).

## The crates

| crate | what |
|---|---|
| `safe-core` | references (and the legacy forms), the `SecretBackend` and `KeyBackend` traits, `AccessContext`, errors, the memory-safety types (no `Debug`, `Display`, `Clone` or serde of a value), the backends file, the worker hardening `harden_process` (`RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0; `aoex safe` calls it at its start) |
| `safe-policy` | AO's access policy (`policy.yaml`), fail closed |
| `safe-audit` | the audit event into `$AO_DATA/state/safe/audit.jsonl` (hash-chained) and, inside a run, the run journal's audit |
| `safe-drv-file` | the development driver: systemd-creds encrypted files, refused in production builds |
| `safe-drv-prvd` | the legacy references by prvd's rules; a `vault:` reference is read by the program `aoex-prvd` |
| `safe-drv-bao` | the OpenBao driver: KV v2 (read, write, list, versions) and dynamic database credentials over the HTTP API; token and AppRole login, namespaces, TLS against a named CA; key-encryption keys and signing keys of the transit engine |
| `safe-drv-pkcs11` | the keys plane on a PKCS#11 token: key-encryption keys and signing keys made there, never leaving it |
| `safe-drv-kmip` | the keys plane in a KMIP key manager: key-encryption keys made there, never leaving it |
| `safe-envelope` | the envelope encryption of a file |
| `safe-keys` | the life of a key-encryption key: the ledger of its rotations and of the files that hold its wrapped data keys, the overlap, the end |
| `safe-lease` | the lease tracker: the ledger of leases with their consumers, the pass that renews and revokes, the alert of a lease left unrevoked, the gauges |
| `aoex-safe` | the command |

## Status

**Built:**

- the reference model, its parser and the mapping of the legacy forms (tested against prvd's parser);
- the traits of both planes, with refusals (never fake success) for what a driver cannot do;
- the access policy of design §7, including the worker-only release, four eyes, assurance, tickets and break-glass;
- the audit with its hash chain and the run-journal line;
- the development driver (systemd-creds) and the legacy driver (prvd); a `vault:` reference read from a real HashiCorp Vault 2.2 (static secrets of KV v2, scenario `vault-kv-live`);
- the OpenBao driver's secrets plane: KV v2, dynamic database credentials (PostgreSQL, MySQL, MariaDB) and static roles, token, AppRole, JWT/OIDC and certificate logins, namespaces, TLS against a named CA — proven against OpenBao 2.7 in containers, one member and a cluster of three with a leader change during a job ([docs/md/drivers.md](docs/md/drivers.md) §3);
- the OpenBao driver's keys plane on the transit engine, and the rotation of a key with an overlap: old and new version unwrap, then the old one ends; four eyes on a production backend ([docs/md/key-rotation.md](docs/md/key-rotation.md));
- the envelope encryption of a file (`encrypt file`, `decrypt file`): a data key of its own, wrapped by a key that never leaves its backend, wrapped anew at a rotation without touching the data ([docs/md/envelope.md](docs/md/envelope.md));
- signing keys that never leave OpenBao (`create key --key-algorithm`, `sign file`): the signer of `aoex cert`'s requests ([docs/md/signing-keys.md](docs/md/signing-keys.md));
- the keys plane on a PKCS#11 token (`pkcs11`, proven against SoftHSM2) and in a KMIP key manager (`kmip`, KMIP 1.4 over mutual TLS, proven against PyKMIP) ([docs/md/drivers.md](docs/md/drivers.md) §7, §8);
- crypto-shredding (`delete key`): ended key versions destroyed under a ticket, four eyes and the legal-hold check, the files made unreadable in the audit ([docs/md/key-rotation.md](docs/md/key-rotation.md) §6);
- `rotate secret` of an OpenBao static role (a database or system account's password), and the shipped schedules `safe-leases` (the lease pass, seeded switched off) and `safe-rotate-daily` ([docs/md/moves.md](docs/md/moves.md) §7);
- `send events`: the audit to a SIEM — syslog (UDP, TCP), HTTP or OTLP logs, a cursor per receiver, the chain head with every batch;
- `scan secrets`: secret-looking values in any checkout or directory (the rules of the fleet gate), never printing a value; `--output findings` is the readers' document secm takes into its list (`safe-secret-scan/1`);
- `check store`: the posture of an OpenBao and its transit keys as findings — no audit device, a root token alive, AO logging in as root, TLS off, a policy that is too broad, keys that may leave, secrets and keys not rotated within a set age (from version metadata, never a value), old key versions never ended; a check that cannot be read is `unknown` with the reason; `--output findings` is the document a findings family reads — proven against OpenBao 2.7.3 in a container, the audit device and auto-unseal answers on recorded answers only ([docs/md/posture.md](docs/md/posture.md));
- `trace secret`: where a secret found in a file leads — the accounts whose `authorized_keys` hold a private key's public key (this node, and the estate's list of fingerprints), the certificates it is the key of, the secrets of an OpenBao that hold the same value (a keyed hash of the run, both sides hashed in the worker, only what AO's policy lets the account probe), the policies of an OpenBao token (`--lookup true` only); a value is never shown, logged or kept; what was not read is `unknown` with the reason; `--output findings` is the document a findings family reads; proven on keys the tests make and on the stand-in OpenBao — partial until a recorded run on real nodes and a real OpenBao ([docs/md/reach.md](docs/md/reach.md));
- `render manifest --format tofu`: AO's OpenBao policies as OpenTofu resources, applied end to end by OpenTofu;
- the lease tracker: every lease recorded with its consumer, renewed while the consumer lives, revoked when it ended, the alert and the gauges ([docs/md/leases.md](docs/md/leases.md));
- wfen resolves its `safe://` references through safe (linked in, [docs/md/references.md](docs/md/references.md) §3) and takes a step's dynamic credential through the lease tracker: revoked when the step ends ([docs/md/leases.md](docs/md/leases.md) §10);
- the OpenBao driver names its node's member first and passes a sealed or unreachable one over for the next (`fallback_addresses`);
- `move secrets`: AO's file secrets into the store with the configuration rewritten, each read back by its own consumer, the old files kept until a second pass, reversible ([docs/md/moves.md](docs/md/moves.md));
- `resolve ref` (a step, no card): safe's resolver for a family that reads its own secret from the store (prvd-conn's `_ref`, op/usrl's keys and client secrets, ctpl's JWT secret, the access key) — by AO's policy, audited, the value over a pipe;
- the command `aoex safe`: test ref · check access · show capabilities · render manifest · set secret · list secrets · show secret · list leases · renew leases · revoke lease · create key · show key · rotate key · end key · delete key · encrypt file · decrypt file · sign file · move secrets · rotate secret · list events · send events · scan secrets · check store · trace secret (and the step `resolve ref`);
- the fleet gate `check-secret-values` (op/ao): no secret-looking value in a config file.

**Not yet:**

- AO's own OpenBao in service: it is installed on ao01–ao03 and NOT initialised, so it holds no secret; its initialisation is the session of its five key holders (op/ao `docs/md/openbao-day.md`, rehearsed in podman);
- AO's own secrets in the store: they are files on the nodes until that day; the consumers read a reference already and `move secrets` moves them ([docs/md/moves.md](docs/md/moves.md) §1);
- the worker hardening in the engines: `aoex safe` calls `harden_process` before it reads a value, the workers of wfen and wlen do not;
- Kubernetes and cloud IAM logins, and a Kubernetes delivery;
- a monitoring check pack over the lease gauges (the pass is a shipped schedule, switched off);
- the CyberArk, Conjur and Azure Key Vault drivers (each needs an instance of the product) — `show capabilities` says so per backend;
- ML-DSA signing keys (OpenBao 2.7.3's transit engine makes none);
- GUI windows of safe beside the Secrets table (the inventory of `list secrets`);
- the posture of a KMIP key manager, a PKCS#11 token or a cloud key service; a schedule for the reading;
- for `trace secret`: the inventory of the family cert as a source, a key of a cloud account or another product traced at its issuer, accounts of a directory service, the compare with a backend of another kind than OpenBao;
- the envelope encryption of packages and backups through safe (pkgm, prot);
- the principal from the identity layer idpr (the caller is the operating-system account until then).

## Documents

- [docs/md/manifesto.md](docs/md/manifesto.md) — the promises
- [docs/md/design.md](docs/md/design.md) — the design
- [docs/md/references.md](docs/md/references.md) — the reference syntax and the legacy forms
- [docs/md/commands.md](docs/md/commands.md) — the commands
- [docs/md/configs.md](docs/md/configs.md) — the files, the policy, the audit
- [docs/md/drivers.md](docs/md/drivers.md) — the drivers (development, legacy, OpenBao, PKCS#11, KMIP)
- [docs/md/key-rotation.md](docs/md/key-rotation.md) — the runbook of a key rotation: the overlap, the end, the way back
- [docs/md/envelope.md](docs/md/envelope.md) — encrypting a file: the two files, who may, a rotation
- [docs/md/signing-keys.md](docs/md/signing-keys.md) — keys that sign and never leave their backend
- [docs/md/posture.md](docs/md/posture.md) — `check store`: the posture of the store and its keys as findings, the checks, what the reading needs, the readers' document
- [docs/md/reach.md](docs/md/reach.md) — `trace secret`: where a found secret leads, the three results, never the value, what the trace needs, the readers' document
- [docs/md/leases.md](docs/md/leases.md) — the lease tracker: ledger, consumers, the pass, the alert, the gauges
- [docs/md/moves.md](docs/md/moves.md) — `move secrets`: AO's file secrets into the store, the plan, the run, the second pass, the way back
- [docs/md/secrets-today.md](docs/md/secrets-today.md) — how AO keeps secrets today and how safe takes them over
- [docs/md/crate-evaluation.md](docs/md/crate-evaluation.md) — OpenBao/Vault, KMIP and PKCS#11 crates
- [docs/md/plans.md](docs/md/plans.md) — the work after this (envelope encryption of packages, the bank backends)

## Diagrams

- Every picture below is generated by `aoex diag` from a source AO holds — never drawn by hand; `aoex diag export --docs` on this page redraws them, and the fleet gate check-doc-diagrams fails on a stale one.
- The terms: a DAG (directed acyclic graph) has arrows one way and no path that comes back — a card, a build order, a chain; a DG (directed graph) may have one — the families' needs, a network, a state machine.

- As a UML component: what it uses, what uses it, the daemons it ships.

<!-- diag:view uml_component_safe -->
![UML: safe — components](docs/diagrams/types/uml_component_safe.svg)

- The requirements of the standards its features serve (SysML requirement diagram).

<!-- diag:view sysml_requirement_safe -->
![SysML: safe — the requirements it serves](docs/diagrams/types/sysml_requirement_safe.svg)
