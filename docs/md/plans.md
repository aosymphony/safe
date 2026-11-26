# Plans

What is built is in the README's status; this is the work after it, by phase (design §11).

## Phase 1: OpenBao / Vault

- `safe-drv-bao`'s keys plane: Transit wrap, unwrap, generate, rotate and destroy (its secrets plane — KV v2, dynamic database credentials — is built, [drivers.md](drivers.md) §3).
- Authentication by FreeIPA client certificate or iris JWT beside the built token and AppRole logins; until FreeIPA runs, an AppRole secret id kept as an encrypted systemd credential ([secrets-today.md](secrets-today.md) §4.3).
- The OpenBao cluster on ao01–ao03 (three nodes, Raft on local disks, cluster traffic on the 100 GbE network): open decisions — whether it runs on the nodes, and who holds the Shamir unseal keys (or which auto-unseal); nothing is installed there.
- wfen's leases renewed by the engine itself for a step longer than its lease (today the scheduled pass renews them, [leases.md](leases.md) §10); a step of a Petri net taking a dynamic credential.
- A schedule that runs `aoex safe renew leases` on an estate, and a moni check pack over the gauges of `aoex safe list leases --emit gauges` ([leases.md](leases.md) §7).
- The driver against a cluster: a leader change during a job, a lease renewed across it; HashiCorp Vault itself; database engines beside PostgreSQL.
- The next consumers of references: prvd connection `<field>_ref`, then identity provider client secrets ([secrets-today.md](secrets-today.md) §4.2).
- A per-job cache of resolved values (off by default, in memory, no longer than the job) for runs whose steps read one reference many times.
- wfen's worker hardening (`RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0, design §3.3) before it holds a value.
- A prot backup job takes a dynamic database credential and revokes it at job end (the tracker raises the alert when it does not).
- The principal comes from idnt (`idnt-core`'s `AoPrincipal` replaces `safe_core::AoPrincipal`).

## Phase 1: signing keys for cert

- cert defines the signer of a certificate request, `cert_csr::CsrSigner` (synchronous: the key's store reference, its algorithm, the raw public key, a DER signature over the whole request); it answers "not built yet" for a key store `safe:<backend>/<path>`.
- safe implements that trait for its key references in an adapter crate `safe-cert` (in this repo), so neither family depends on the other's internals and there is no second signer trait.
- The adapter needs an asymmetric operation in the keys plane: `KeyBackend::public_key` and `KeyBackend::sign` (an operation `sign` in the policy's vocabulary), served by Transit (`bao`), PKCS#11 (`pkcs11`) and KMIP (`kmip`).
- Not in Phase 0: safe has no keys-plane driver yet, and the development driver holds secrets, not signing keys; the adapter comes with the first driver that signs (Transit, Phase 1).
- cert writes key store references as `safe:<backend>/<path>` and reads `safe://…`; the canonical form is `safe://<backend>/<path>` ([references.md](references.md) §1), which cert writes once the adapter exists.
- ACME account credentials are stored as safe secrets (`safe://bao/kv/ao/cert/acme/<account>#key`) and read by cert's worker through safe.

## Phase 2: envelope encryption

- `safe-envelope` on fndn-crypto's segmented stream format and `KeyEnvelope`, integrated with pkmg's package writer and reader.
- Rotation with background rewrap; crypto-shredding with assurance aal3, four eyes, a ticket and the legal-hold check (prot's `legal-holds.json`).
- `aoex safe rotate key` without `--dry-run`.

## Phase 3: bank backends

- `safe-drv-cyberark-ccp`, `safe-drv-conjur`, `safe-drv-kmip` (on `kmip-protocol`, tested against PyKMIP), `safe-drv-pkcs11` (on `cryptoki`, tested against SoftHSM2).
- `aoex safe render manifest` for CyberArk and KMIP, and as Terraform where providers exist.
