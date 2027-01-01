---
kind: design
---

# safe — design

**Owner:** aomation GmbH
**Audience:** AO's maintainers and the reviewers of an estate
**Read with:** the README's status — this is the whole design; what is built, and against what it was proven, stands there and in [`drivers.md`](drivers.md)
**Related:** the idpr family (identity layer, `idpr-*` crates), the idra family (AO identity provider)

---

## 1. Purpose

`safe` is the **secrets and key abstraction layer** of the AO platform. AO components never store secrets or encryption keys themselves. They ask safe, and each tenant configures which product sits behind it: OpenBao, HashiCorp Vault, a KMIP key manager or an HSM; CyberArk and the cloud key services are designed and not built.

safe does four jobs:
1. **Static credentials:** read credentials AO needs to reach systems (storage arrays, databases, hypervisors, S3, SSH).
2. **Dynamic and PAM credentials:** obtain short-lived credentials per job, or check credentials out of a PAM vault and back in so the vault can rotate them.
3. **Encryption keys:** protect backup and archive data with envelope encryption, so that key material never leaves the key manager in plain form, and support crypto-shredding.
4. **AO's own secrets:** signing keys, database passwords, the idra SAML key, and similar.

```
AO components (prot, migr, disc, wfen/wlen workers, idra, idpr)
        │  SecretRef / KeyRef  (never values in config)
        ▼
safe
   ├── secrets plane   get │ lease/renew/revoke │ checkout/checkin
   ├── keys plane      generate DEK │ wrap/unwrap │ rotate │ destroy (crypto-shred)
   ├── policy + audit  who, which job, why
   └── drivers: OpenBao/Vault │ CyberArk CCP │ Conjur │ KMIP │ PKCS#11 │ Azure KV │ AWS │ file (dev)
```

### Goals
- No secret or key value appears in AO configuration, logs, job definitions, the asset graph, or pkgm packages (except wrapped DEKs, §5).
- One API for all AO components, whatever product the tenant uses.
- Banks keep their existing vault (typically CyberArk) and key manager (KMIP/HSM). AO adapts to them.
- Backup data is encrypted with keys that the customer controls, and can be made unreadable by destroying a key.
- Every secret access is attributable to a principal, a job and a reason.

### Non-goals
- Being a vault. safe holds secrets only in memory, briefly. The vault products store them.
- Issuing certificates. The family cert requests them from the certificate authority the estate connects.
- Managing the backend's own users or policies, beyond generating the configuration AO needs (§9, manifest).

---

## 2. Secret and key classes

| Class | Example | Backend operation | Lifetime in AO memory |
|---|---|---|---|
| Static credential | ONTAP admin API user, S3 access key | `get` | for one operation or job |
| Dynamic credential | Oracle/PostgreSQL account created per backup job | `lease` → `renew` → `revoke` | lease TTL, revoked at job end |
| PAM credential | CyberArk-managed Db2 instance owner | `checkout` → `checkin` (the vault rotates after check-in) | for the job |
| Data encryption key (DEK) | per-backup AES-256-GCM key | `generate_dek` → `wrap`, later `unwrap` | for the encryption/decryption stream |
| Key encryption key (KEK) | per tenant and retention class | never leaves the backend | — |
| AO internal secret | AO PostgreSQL password, idra SAML signing key | `get` (or HSM signing via PKCS#11) | process lifetime, zeroised on rotation |

---

## 3. Core model (`safe-core`)

### 3.1 References
Configuration contains references only:

```
safe://<backend-id>/<path>[#<field>]

safe://bao/kv/ao/storage/ontap-prod01#password
safe://cyberark/Safe-AO-Storage/ontap-prod01
safe://bao/database/creds/oracle-rman-prod      # dynamic
safe://kmip/kek/tenant-acme/retention-10y        # KEK reference (keys plane)
```

Backend IDs are per tenant (`[tenant.acme.safe.backends]`). The same AO configuration can point to OpenBao in one tenant and CyberArk in another.

### 3.2 Traits
```rust
#[async_trait]
pub trait SecretBackend: Send + Sync {
    fn capabilities(&self) -> SecretCaps;                      // static, dynamic, pam_checkout, …
    async fn get(&self, r: &SecretRef, ctx: &AccessContext) -> Result<Secret>;
    async fn lease(&self, r: &SecretRef, ctx: &AccessContext) -> Result<Lease>;
    async fn renew(&self, l: &Lease) -> Result<Lease>;
    async fn revoke(&self, l: &Lease) -> Result<()>;
    async fn checkout(&self, r: &SecretRef, ctx: &AccessContext) -> Result<Checkout>;
    async fn checkin(&self, c: Checkout) -> Result<()>;
}

#[async_trait]
pub trait KeyBackend: Send + Sync {
    fn capabilities(&self) -> KeyCaps;                         // wrap, generate, destroy, rotate, versions
    async fn generate_dek(&self, kek: &KeyRef, ctx: &AccessContext) -> Result<(Dek, WrappedDek)>;
    async fn unwrap(&self, w: &WrappedDek, ctx: &AccessContext) -> Result<Dek>;
    async fn rotate(&self, kek: &KeyRef, ctx: &AccessContext) -> Result<KeyVersion>;
    async fn rewrap(&self, w: &WrappedDek, ctx: &AccessContext) -> Result<WrappedDek>;   // after rotation
    async fn destroy(&self, kek: &KeyRef, version: KeyVersion, ctx: &AccessContext) -> Result<()>;
}

pub struct AccessContext {
    pub principal: AoPrincipal,     // from idpr (user or service principal)
    pub job: Option<JobId>,         // wfen/wlen job or AO operation
    pub reason: String,             // shown in audit, e.g. "nightly backup ora-prod01"
    pub ticket: Option<String>,     // change or incident reference
}
```

### 3.3 Memory handling
- Values are wrapped in `secrecy::SecretBox` / `zeroize`; no `Debug`/`Display` of values; serde serialisation of secret types is not implemented.
- No secret value is ever written to disk by AO, including core dumps: a process that holds a value sets `RLIMIT_CORE=0` and `PR_SET_DUMPABLE=0` (`safe_core::hardening::harden_process`: `aoex safe` calls it at its start; the workers of wfen and wlen do not yet).
- Caching is off by default. Where enabled (e.g. many parallel streams of one job), it is per job, in memory, with a TTL no longer than the job.

---

## 4. Crates

| Crate | Responsibility |
|---|---|
| `safe-core` | References, traits, `AccessContext`, errors, memory-safety types |
| `safe-policy` | Checks that the principal and job may use a reference (AO RBAC/ABAC); approval requirements |
| `safe-audit` | Audit events to the AO audit trail |
| `safe-envelope` | Envelope encryption for data streams (§5): AEAD, chunking, header format |
| `safe-drv-bao` | OpenBao and HashiCorp Vault: KV v2, database secrets, Transit (wrap/unwrap), auth via cert or JWT |
| `safe-drv-cyberark-ccp` | CyberArk Central Credential Provider REST (`AIMWebService/api/Accounts`) |
| `safe-drv-conjur` | CyberArk Conjur / Secrets Manager REST |
| `safe-drv-kmip` | KMIP 1.4/2.x client for key managers (Thales CipherTrust, Entrust KeyControl, Fortanix, IBM GKLM) |
| `safe-drv-pkcs11` | HSMs via PKCS#11 (`cryptoki` crate) |
| `safe-drv-azure` / `-aws` | Azure Key Vault; AWS Secrets Manager + KMS (later) |
| `safe-drv-file` | Development only: `systemd-creds`-encrypted files; refused in production builds |
| `aoex-safe` | `aoex safe <command> <object>`: `test ref`, `check access`, `show capabilities`, `render manifest`, `set secret`, `create key`, `rotate key`, `end key`, `encrypt file`, `decrypt file`, `sign file`, `list events` — all of them in [`commands.md`](commands.md) |

- Not built: `safe-drv-cyberark-ccp`, `safe-drv-conjur`, `safe-drv-azure`, `safe-drv-aws`.
- HashiCorp Vault: its static secrets (KV v2) are read through `safe-drv-prvd` (`vault-kv`); `safe-drv-bao` was proven against OpenBao only.
- The crate choices are recorded in [`crate-evaluation.md`](crate-evaluation.md).

Toolchain: Rust **1.100.0** (the fleet pin in every repo's `rust-toolchain.toml`, set by `op/ao/fleet/sync-toolchain.sh`).

---

## 5. Encryption keys for backup and archive data

> Built: the envelope of a file ([`envelope.md`](envelope.md)), rotation with an overlap and crypto-shredding ([`key-rotation.md`](key-rotation.md)). Not built: the packages of pkgm and the backups of prot under keys of safe — they are encrypted with key providers of their own configuration.

### 5.1 Key hierarchy
```
Tenant root key          (HSM / KMIP / OpenBao Transit; never leaves the backend)
  └── KEK per retention class   e.g. tenant-acme/retention-30d, /retention-10y, /legal-hold
        └── DEK per pkgm package (or per backup set)   generated per job, used in AO memory only
```

- **DEK:** AES-256-GCM (or XChaCha20-Poly1305), random per package. Data is encrypted in chunks with a per-chunk nonce derived from the chunk index; each chunk is authenticated.
- **Wrapped DEK:** stored in the pkgm package metadata together with the KEK reference and KEK version. Without access to the KEK in the customer's backend, the package cannot be decrypted, including by aomation.
- **Hashes:** the BLAKE3/xxh3 hashes of the pkgm package format are computed over the **plaintext** for deduplication and integrity, and are stored inside the encrypted manifest, so they do not leak content to anyone reading the storage. (Deduplication across tenants is not done.)

### 5.2 Rotation
- KEK rotation creates a new version in the backend. New packages use the new version.
- Old packages keep working (the backend keeps old versions for unwrap) until a background `rewrap` job re-wraps their DEKs with the new version. The data itself is not re-encrypted.

### 5.3 Crypto-shredding
- Destroying a KEK version makes every package wrapped under it unreadable. This is how AO implements deletion at the end of retention, in addition to deleting the data.
- `destroy` requires: AAL3 (idpr; asked for only where a rule of the policy names it), four-eyes approval (on a production backend), a ticket reference, and a check that no package under that KEK version is under **legal hold**. Packages on legal hold use the separate `legal-hold` KEK.
- Before destroy, AO lists the affected packages and records the list in the audit trail.

### 5.4 Database backups in vendor format
Where prot writes vendor-native backups (RMAN, `pg_basebackup`, `mongodump`, Db2 `BACKUP DATABASE`), encryption follows the same envelope model when AO writes the stream. Where the database encrypts natively (e.g. RMAN encryption, Oracle TDE with an external keystore), safe supplies or references the key, and AO records which mechanism protected the backup.

---

## 6. Authentication to backends (bootstrap)

AO needs one credential to reach the vault. It must not itself become a static secret in a config file.
The `bao` driver logs in by a token, an AppRole, a JWT or a TLS client certificate; AO's own nodes are prepared for one AppRole per node (§10).

| Backend | How AO authenticates | Bootstrap material on the node |
|---|---|---|
| OpenBao / Vault | **TLS client certificate** auth (certificate issued by the FreeIPA CA via `ipa-getcert`, renewed by certmonger); or **JWT** auth with a client-credentials token from idra | the certificate key, in `/etc/pki` with certmonger, or the idra client secret protected by `systemd-creds` |
| CyberArk CCP | Application ID + allowed machines and/or client certificate | client certificate (from the customer's PKI) |
| Conjur | host identity with API key, or cert/JWT authenticator | `systemd-creds`-encrypted API key, or certificate |
| KMIP | mutual TLS with a client certificate registered in the key manager | client certificate |
| PKCS#11 | slot PIN | `systemd-creds`, TPM2-bound where available |

- `systemd-creds` with TPM2 binding keeps node-local bootstrap material unreadable when copied off the node.
- Each AO node and each AO service principal has its **own** backend identity. No shared credential across nodes.

---

## 7. Access policy

A request succeeds only if **both** layers allow it:
1. **AO policy (`safe-policy`):** the principal (user or service principal from idpr) holds a permission for that reference, in the context of that job. Example rules:
   ```toml
   [[safe.policy]]
   refs       = "safe://bao/database/creds/oracle-*"
   principals = ["svc:wfen"]
   require    = { job_kind = ["prot.backup", "prot.restore"] }

   [[safe.policy]]
   refs       = "safe://kmip/kek/*"
   operations = ["destroy"]
   require    = { assurance = "aal3", approval = "dual", ticket = true }
   ```
2. **Backend policy:** the backend's own ACLs (OpenBao policies, CyberArk safe membership, KMIP object permissions). The manifest (§9) generates the least-privilege setup.

Further rules:
- Secrets are released only to the worker process executing the job, not to the GUI or the CLI. A user who starts a restore never sees the database password.
- **Four-eyes approval:** done in AO policy. Where the backend supports it (OpenBao control groups, CyberArk dual control), the backend enforces it too.
- **Break-glass:** a separate, audited policy path with mandatory review; alarms go to the tenant's security contact.

---

## 8. Audit

Every operation creates an audit event:
`timestamp, tenant, principal, assurance level, job, reason, ticket, reference (never the value), backend, operation, result, lease/checkout ID, approver(s)`.

Leases and checkouts that are not revoked or checked in at job end raise an alert.

---

## 9. Management plane (manifest)

Same modes as idpr: **manifest** (default for banks), **assisted**, **managed**.

The manifest describes what AO needs inside each backend:
- OpenBao/Vault: mounts (KV, database, Transit), roles for dynamic credentials, policies per AO service principal, auth roles (cert or JWT).
- CyberArk: safes, the AO application ID, allowed machines, account objects AO needs (names only).
- KMIP: KEK objects per tenant and retention class, client identities and permissions.

Rendered as YAML for the customer's team; the policies of OpenBao also as OpenTofu resources. Built for OpenBao and HashiCorp Vault, not for CyberArk and KMIP.

---

## 10. Deployment on ao01–ao03 (own environment)

> The cluster is installed and NOT initialised: it holds no secret and serves none. The points below are how it runs once its key holders have initialised it (op/ao `docs/md/openbao-day.md`).

- **OpenBao** as a three-node cluster with integrated Raft storage on local disks, installed by op/ao's node kit (`fleet/nodes/install/openbao-node.sh`, `docs/md/openbao.md`) so all nodes are identical.
- The package is OpenBao's own RPM of the GitHub release, its version pinned, downloaded and proven by the kit (`checksums.txt` signed by OpenBao's release key, the sha256s pinned); dnf's own updates exclude it (`openbao*` in `excludepkgs` of dnf.conf), so dnf-automatic and EPEL cannot replace it.
- TLS server certificates from the estate's node CA; AO's daemons log in with one AppRole per node.
- **Unsealing:** Shamir 3 of 5 key holders, held by different people; with one HSM per node (Nitrokey HSM 2) the members unseal themselves through the `pkcs11` seal, which runs in OpenBao's PKCS#11 KMS plugin (installed and pinned by its sha256 by the kit), and the shares become recovery shares (op/ao `docs/md/openbao-hsm.md`).
- Raft snapshots are backed up **encrypted** by prot, but the unseal keys and recovery keys are stored separately and offline. Otherwise a restore would be impossible.
- AO components use the `safe-drv-bao` driver. idra and idpr are to keep their own secrets (signing keys, client secrets) in OpenBao through safe.

---

## 11. Phases and acceptance criteria

- The criteria of the design; which of them are met is the README's status, what is open is [`plans.md`](plans.md).

### Phase 0: Core
- `safe-core`, `-policy`, `-audit` exist. References are resolved in one AO component instead of config values.
- Crate evaluation recorded (OpenBao/Vault client, KMIP, PKCS#11).
- Rule enforced by the fleet's gate: no secret-looking values in config files.

### Phase 1: OpenBao / Vault
- KV, dynamic database credentials (PostgreSQL, Oracle), Transit wrap/unwrap.
- Cert auth with FreeIPA certificates; JWT auth with idra tokens.
- OpenBao cluster running on ao01–ao03.
- A prot backup job uses a dynamic credential, which is revoked at job end.

### Phase 2: Envelope encryption
- `safe-envelope`, integrated with the pkgm package writer and reader (pack, unpack).
- Rotation and rewrap tested; crypto-shredding with approval and legal-hold check tested.
- Restore of an encrypted package after KEK rotation tested.

### Phase 3: Bank backends
- CyberArk CCP and Conjur drivers.
- KMIP driver tested against at least one commercial key manager (or a vendor test instance), plus PyKMIP in CI.
- PKCS#11 driver tested against SoftHSM2 in CI.
- Manifest generation for OpenBao, CyberArk and KMIP.

### Release gate
- External penetration test and code review of `safe-envelope` and the drivers.
- A cryptographic design review of §5 by an independent reviewer.

---

## 12. Test plan

| Level | What |
|---|---|
| Unit | reference parsing; policy evaluation; envelope format (known-answer tests, tamper detection, truncation detection); zeroisation |
| Integration | OpenBao container; Conjur open-source container; PyKMIP server; SoftHSM2 |
| Negative / security | wrong principal, wrong job kind, missing approval, destroy under legal hold, expired lease reuse, backend unavailable mid-job, secret value in logs (log scanner on test output) |
| Crypto | restore after rotation; rewrap correctness; crypto-shred makes the package unreadable; nonce uniqueness across chunks and streams |
| HA | OpenBao leader failure during a job; lease renewal across failover |

---

## 13. Open questions

1. **Granularity of DEKs:** one per pkgm package, or one per container inside a package (allows partial crypto-shredding)?
2. **Customer-held keys only:** should AO refuse to encrypt with an AO-provided KMS for bank tenants, so the bank always controls the root key?
3. **CyberArk access mode:** CCP only, or also the older Credential Provider agent for customers that require it?
4. **Approval enforcement:** AO-only, or require backend-side dual control where available?
