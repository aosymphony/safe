---
kind: design
---

# Plans

What is built is in the README's status; this is the work after it, by phase (design §11).

## Phase 1: OpenBao / Vault

- The OpenBao cluster on ao01–ao03 (three nodes, Raft on local disks, cluster traffic on the 100 GbE network): installed by op/ao's node kit, not initialised; its initialisation is the session of the key holders, the move of AO's secrets follows it.
- wfen's leases renewed by the engine itself for a step longer than its lease (today the scheduled pass renews them, [leases.md](leases.md) §10); a step of a Petri net taking a dynamic credential.
- A moni check pack over the gauges of `aoex safe list leases --emit gauges` ([leases.md](leases.md) §7); the pass itself is shipped as the schedule `safe-leases`, switched off.
- The driver `bao` against HashiCorp Vault itself (its static secrets are read through `vault-kv`, proven against Vault 2.2); MongoDB where OpenBao ships its plugin; Oracle through its external plugin.
- Kubernetes and cloud IAM logins; a Kubernetes delivery (an External Secrets Operator provider or a CSI driver) once the design is ruled.
- A per-job cache of resolved values (off by default, in memory, no longer than the job) for runs whose steps read one reference many times.
- The worker hardening (`RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0, design §3.3) called by the workers of wfen and wlen before they hold a value: `harden_process` is built, `aoex safe` alone calls it.
- A prot backup job takes a dynamic database credential and revokes it at job end (the tracker raises the alert when it does not).
- The principal comes from idpr (`idpr-core`'s `AoPrincipal` replaces `safe_core::AoPrincipal`).

## Phase 1: the posture of the store

- Built: `aoex safe check store` ([posture.md](posture.md)) — the posture of an OpenBao and its transit keys as findings, and the readers' document.
- secm reads the document into its ledger (its reader belongs to secm), with secm's standards ids on the store's findings.
- A shipped schedule for the reading, with the login of the reader's policy.
- The posture of a KMIP key manager, a PKCS#11 token and a cloud key service, once each has a driver that can be asked.
- An auto-unseal seal and a listener without TLS read on a real OpenBao (judged from recorded answers so far).

## Phase 1: where a found secret leads

- Built: `aoex safe trace secret` ([reach.md](reach.md)) — a found private key to the accounts and certificates it opens, a found value to the secrets of the store that hold it, a found OpenBao token to its policies, and the readers' document.
- A recorded run on ao01–ao03 as root and against the estate's OpenBao (proven on keys of the tests and the stand-in so far).
- secm reads the document and raises the severity of its `secret-not-in-safe` findings (its reader belongs to secm).
- The certificates of the family cert's inventory as a source, through a command of cert that lists public-key hashes.
- The estate's list of fingerprints written by a command that reads every node's `authorized_keys`.
- A key of a cloud account or of another product traced at its issuer, once the provider's driver can be asked.

## Phase 1: signing keys

- Built: OpenBao's transit engine and a PKCS#11 token sign ([signing-keys.md](signing-keys.md)), and `aoex cert` has its requests signed through the command; neither family links the other.
- ML-DSA keys, once OpenBao's transit engine makes them (OpenBao 2.7.3 does not).

## Phase 2: envelope encryption

- `safe-envelope` encrypts files ([envelope.md](envelope.md)); its integration with pkgm's package writer and reader.
- Built: crypto-shredding (`delete key`, [key-rotation.md](key-rotation.md) §6); the assurance level aal3 for it once the principal comes from idpr.

## Phase 3: bank backends

- Built: `safe-drv-pkcs11` (on `cryptoki`, proven against SoftHSM2) and `safe-drv-kmip` (KMIP 1.4 of its own, proven against PyKMIP).
- `safe-drv-cyberark-ccp`, `safe-drv-conjur` and an Azure Key Vault driver: each needs an instance of the product to be proven.
- `aoex safe render manifest` for CyberArk and KMIP; as OpenTofu it renders the OpenBao policies (`--format tofu`).
- GUI windows of safe beside the Secrets table (leases, keys, the audit with its chain state).
