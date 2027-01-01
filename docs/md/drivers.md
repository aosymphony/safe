---
kind: reference
---

# Drivers

A driver implements the `SecretBackend` or `KeyBackend` trait of `safe-core` for one backend kind.
An operation the driver does not implement answers "not supported" (exit 2); it never fakes success.

## 1. Where each kind stands

| kind | crate | planes | status |
|---|---|---|---|
| `file` | `safe-drv-file` | secrets: get, store | built; development builds only |
| `env` | `safe-drv-prvd` | secrets: get | built (legacy `env:`) |
| `plain` | `safe-drv-prvd` | secrets: get | built (legacy `file:`) |
| `vault-kv` | `safe-drv-prvd` | secrets: get | built (legacy `vault:`, through `aoex-prvd secret read`), proven against HashiCorp Vault 2.2 (§4) |
| `bao` | `safe-drv-bao` | secrets: get, store, list, versions, lease (renew, revoke), rotate (a static role); keys: wrap, generate, rotate, destroy, versions, sign | both planes built, proven against OpenBao 2.7 (one member and a cluster of three) |
| `cyberark-ccp` | `safe-drv-cyberark-ccp` | secrets: get, checkout | not built (Phase 3) |
| `conjur` | `safe-drv-conjur` | secrets: get | not built (Phase 3) |
| `kmip` | `safe-drv-kmip` | keys: wrap, generate, rotate, destroy, versions | built, proven against PyKMIP 0.11 (§8) |
| `pkcs11` | `safe-drv-pkcs11` | keys: wrap, generate, rotate, destroy, versions, sign | built, proven against SoftHSM2 2.6 (§7) |
| `azure`, `aws` | `safe-drv-azure`, `safe-drv-aws` | secrets: get; keys: wrap, generate, rotate, versions | not built (later) |

`aoex safe show capabilities` shows the same per configured backend, for the running build.

## 2. The development driver (`file`)

- A secret is a file encrypted by `systemd-creds`: `safe://<id>/<path>#<field>` is `<dir>/<path>/<field>.cred` (no field: `value.cred`).
- `<dir>` is the backend's `dir` setting, else `$AO_DATA/state/safe/file/<id>`.
- Directories are 0700, files 0600, written beside and renamed into place.
- As a non-root user it uses `systemd-creds --user` (a key derived from the host key and the user; systemd ≥ 256); as root the host key (`--with-key=host`).
- TPM2 binding is not used: on ao01–ao03 `systemd-analyze has-tpm2` reports `partial` (`-firmware -driver`), so TPM2-bound credentials are not available there. A credential copied off the host stays unreadable, because the host key stays behind.
- Each credential embeds the name `safe-<sha256 of the canonical reference>`: a file moved to another reference's place is refused on decrypt.
- The value goes to `systemd-creds` on stdin and comes back on its stdout; never on argv, never in the environment.
- Refused in production builds: a release build (`cargo build --release`, what `install bin` builds) refuses to open the driver (exit 3). Debug builds — development and the gate fleet — use it.

## 3. The OpenBao driver (`bao`)

`safe-drv-bao` speaks OpenBao's HTTP API (`/v1/…`) with the fleet's client (`ureq`) on AO's TLS provider (`fndn-tls`).
It is built in every build, development and production.

### 3.1 What a reference names

| reference | what | operations |
|---|---|---|
| `safe://<id>/<kv mount>/<path>#<field>` | one field of a KV v2 secret | get, probe, store, list, versions |
| `safe://<id>/<kv1 mount>/<path>#<field>` | one field of a KV secret of version 1 | get, probe, store, list |
| `safe://<id>/<database mount>/creds/<role>[#<field>]` | a dynamic database account, made per request | lease, renew, revoke |
| `safe://<id>/<database mount>/static-creds/<role>[#<field>]` | a static database or system account whose password OpenBao keeps | get, probe, rotate (`rotate secret`) |

- The first segment of the path is the mount.
- `kv_mounts` names the KV v2 mounts (default `kv`, `secret`), `kv1_mounts` those of version 1 (default none); `database_mounts` names the database secrets engines (default `database`).
- A path whose first segment is neither is refused as no mount of the backend (exit 2).
- A KV reference without a field reads the field `value`.
- A field that is a number or a structure is handed over as its JSON text.
- A dynamic credential with a field (`#username`, `#password`) is that field; without one it is both as one JSON object — one lease, one account.
- `get` refuses a dynamic credential: it is leased, held by a consumer and revoked at its end ([leases.md](leases.md)).
- `safe://<id>/<database mount>/creds/<role>` is the reference's whole path: one role per reference, no deeper path.

### 3.2 KV v2

- `get` reads the current version (`GET <mount>/data/<path>`); `BaoBackend::get_version` reads a named one.
- `store` writes one field: the other fields of the current version are kept, the write is a new version, and it carries the version it read as check-and-set, so a writer in between refuses it.
- `list` returns the names directly below a path (`<mount>/metadata/<path>?list=true`); a name ending in `/` is a folder.
- `versions` returns every version with when it was written, whether it is deleted or destroyed and which is current (`<mount>/metadata/<path>`).
- `list` and `versions` read metadata only; the policy's operation for both is `list`.
- A deleted current version and a missing path are both "not found" (exit 1).

### 3.3 The login

| settings | login |
|---|---|
| `token_file`, `token_env` or `token_ref` | a token an operator configured |
| `role_id` (or `role_id_file`, `role_id_env`) and `secret_id_file`, `secret_id_env` or `secret_id_ref` | AppRole (`auth/<approle_mount>/login`, mount default `approle`) |
| `auth: jwt`, `jwt_role`, and `jwt_file`, `jwt_env` or `jwt_ref` | JWT/OIDC (`auth/<jwt_mount>/login`, mount default `jwt`): a token of an identity provider (idra, Keycloak), checked by OpenBao against the provider's keys and the role's audience |
| `auth: kubernetes`, `kubernetes_role`, `kubernetes_token_file` (optional) | the service account of the pod AO runs in (`auth/<kubernetes_mount>/login`, mount default `kubernetes`): OpenBao asks the cluster whose token it is |
| `auth: cert`, `client_cert_file`, `client_key_file`, `cert_role` (optional) | TLS certificate (`auth/<cert_mount>/login`, mount default `cert`): the client certificate presented in every TLS handshake, `https://` addresses only |

- A credential of the login is never inline: `secret_id: <value>` and `token: <value>` are refused.
- A `_ref` is `env:NAME` or `file:/path` only: the vault's own credential cannot be kept in the vault it opens.
- A file source must be mode 0600 or stricter (prvd's rule); the pod's token of a Kubernetes login is the exception.
- The login happens with the first request; `show capabilities` asks the server nothing.
- An AppRole, JWT, Kubernetes or certificate login gives a token with a time to live: the driver's session, a lease of its own.
- The driver renews its session once two thirds of its time are gone, and logs in again when the renewal is refused.
- A command ends its own session before it exits (`auth/token/revoke-self`), and a driver that is dropped does the same: no token of AO outlives the process that obtained it.
- A configured token is the operator's: the driver never renews or revokes it.
- OpenBao revokes a token's leases with the token, so a consumer that holds a dynamic credential holds the session that took it ([leases.md](leases.md) §3).
- The client key of a certificate login is read from a file of mode 0600 or stricter; a JWT file likewise.

### 3.4 The transport

- `address` is `https://host:port`; `http://` is accepted for a loopback address only.
- With `ca_file` only the certificates of that file are trusted: a private CA pins the server.
- Without `ca_file` the public web roots are trusted.
- TLS runs on `fndn-tls` (aws-lc-rs, the hybrid post-quantum key exchange offered first).
- `namespace` is sent as `X-Vault-Namespace` with every request.
- `timeout` is the whole request's limit in seconds (default 15).

### 3.5 Failures

| what | answer | exit |
|---|---|---|
| OpenBao is sealed | `OpenBao is sealed — nothing was read`, a backend failure | 1 |
| OpenBao's policy refuses | `permission denied — the OpenBao policy of AO's login does not allow it` | 1 |
| the login is refused | `AppRole login at auth/<mount>: …` with OpenBao's words | 1 |
| the server's certificate is not signed by `ca_file` | the transport's certificate error | 1 |
| no such path or field | not found | 1 |
| a path that names no mount of the backend | malformed reference | 2 |

- An error names the reference, the HTTP status and OpenBao's own `errors` texts (cut at 240 characters); never data of an answer.
- An answer that holds values is overwritten in memory after the field was taken.

### 3.6 What was proven, and against what

- `specs/test/e2e/openbao-e2e.sh` (the scenario `openbao-live`) runs the command line against OpenBao 2.7.3 in a container: storage on disk (integrated Raft, one node), TLS with a throwaway CA, initialised with three key shares and unsealed with two.
- Proven there: KV v2 write, read, list and versions; AppRole and token logins; a namespace; a wrong CA; a wrong secret id; OpenBao's own refusal; a sealed server; the database secrets engine on PostgreSQL 16 (lease, renew, revoke — PostgreSQL itself asked whether the account is gone).
- With the workflow engine's binary (`AO_WFEN_BIN`) also: a step takes a dynamic credential, logs in to PostgreSQL with it, the pass renews it while the step runs, and the account and the login are gone when the step ended.
- The unit tests and the examples run against stand-ins (`lib/drv-bao/src/tests.rs`, `specs/example/fixtures/openbao-stand-in.py`).
- `specs/test/e2e/openbao-auth-e2e.sh` (`openbao-auth-live`): JWT logins against a role bound to an audience (another audience, an expired token and a token of another key refused) and certificate logins (a certificate of another CA refused); every login's token revoked by its command.
- `specs/test/e2e/openbao-dbengines-e2e.sh` (`openbao-dbengines-live`): dynamic accounts of MySQL 8.4 and MariaDB 11 — leased and revoked at once, held by a job, renewed, revoked by job, a left lease revoked by the pass.
- `specs/test/e2e/openbao-rotation-e2e.sh` (`openbao-rotation-live`): a static role on PostgreSQL rotated by `rotate secret` — the new password logs in, the old one is refused by PostgreSQL.
- `specs/test/e2e/openbao-ha-e2e.sh` (`openbao-ha-live`): three members (Raft, TLS); the leader stopped during a job, the job's lease and login renewed across the change through a fallback member, its account revoked through the new leader, the old leader back as a follower.
- `specs/test/e2e/openbao-tofu-e2e.sh` (`openbao-tofu-live`): `render manifest --format tofu` applied by OpenTofu; AO works under the applied policy, a path outside it is refused.
- `specs/test/e2e/openbao-posture-e2e.sh` (`openbao-posture-live`): `check store` — the findings of a store after its initialisation (no audit device, the root token alive, a policy granting every path, an exportable key, ages from metadata), a least-privilege login whose refused checks are unknown, the root token revoked and the finding gone ([posture.md](posture.md)).
- Not proven: this driver against HashiCorp Vault (it shares the API; the driver `vault-kv` of §4 is the one proven there), MongoDB (OpenBao 2.7.3's image has no mongodb-database-plugin; the script runs it where the plugin is), Oracle (its plugin is not part of OpenBao), KV version 1, OpenBao on ao01–ao03 (installed, not initialised: its initialisation is the key holders' session).

### 3.7 Not built

- Cloud IAM logins. The Kubernetes login is tested against a stand-in, not against a cluster.
- The installation of an OpenBao: safe installs and configures none (AO's own nodes: op/ao's node kit); where OpenBao runs and who holds its unseal keys is the estate's decision.

## 4. The legacy driver (`env`, `plain`, `vault-kv`)

- `safe-drv-prvd` follows prvd's rules; it links no crate of prvd.
- `env` reads a variable of the process environment (`safe_core::legacy::read_env`).
- `plain` reads a file of mode 0600 or stricter, a looser one is refused (`safe_core::legacy::read_secret_file`).
- `vault-kv` runs `aoex-prvd secret read --secret vault:<conn>/<path>#<field>` and takes the value from its stdout, as wfen's credentials do.
- `vault-kv` was proven against HashiCorp Vault 2.2.2, a development server on the loopback: both forms of the reference read under the policy `render manifest` writes; a missing field, a missing path and a path Vault refuses are exit 1 (scenario `vault-kv-live`).
- Static credentials only; leases, checkouts and keys are the vault drivers'.

## 5. The keys plane and fndn-crypto

- A data key in memory is `safe_core::Dek`, a wrapper of fndn's `SymmetricKey` (zeroised on drop).
- A wrapped data key is `safe_core::WrappedDek`: the KEK's reference and version plus fndn's `KeyEnvelope` — the record pkgm's encrypted packages (PKGM-1) already carry.
- The envelope encryption of a file (`safe-envelope`, [envelope.md](envelope.md)) builds on fndn's segmented stream format; safe adds no second crypto stack.
- The keys plane is served by OpenBao's transit engine (`bao`, §6), a PKCS#11 token (`pkcs11`, §7) and a KMIP key manager (`kmip`, §8).

## 6. The keys plane of OpenBao (transit)

- A key-encryption key is `safe://<backend>/<transit mount>/<name>`; the mount is, or lies below, one of the backend's `key_mounts` (default `transit`, `kek`).
- It is made as `aes256-gcm96`, not exportable and without a plaintext backup: it never leaves OpenBao.
- OpenBao hands out data keys, in the clear (into a zeroising buffer) and wrapped; a wrapped data key names the version that wrapped it.
- A rotation adds a version: new data keys are wrapped under it, every version from OpenBao's `min_decryption_version` on still unwraps.
- The end of an old version raises `min_decryption_version`: it unwraps nothing any more, its material is kept by OpenBao.
- The end is verified by asking OpenBao again.
- Destroying the material of ended versions (`trim`) is `aoex safe delete key` (crypto-shredding: a ticket, four eyes on a production backend, AO's policy, the legal-hold check — [key-rotation.md](key-rotation.md)).
- `aoex safe render manifest` writes the OpenBao policy these operations need. OpenBao judges a request by the most specific path alone, so a narrow path in it carries what a wider one beside it grants.
- A signing key is made the same way; OpenBao signs and gives the public key ([signing-keys.md](signing-keys.md)).
- How a rotation is run: [key-rotation.md](key-rotation.md).
- `specs/test/e2e/openbao-keys-e2e.sh` (the scenario `openbao-keys-live`) proves it against OpenBao 2.7.3 in a container, with the policy of AO's own manifest and real accounts for the four eyes.

## 7. The keys plane on a PKCS#11 token (`pkcs11`)

- A backend names the token's module (`module`), its label (`token`) and where its user PIN is (`pin_file` or `pin_env`); the PIN is handed to the module and dropped.
- A token whose user PIN is LOCKED or on its FINAL TRY is refused without a login.
- A key-encryption key is an AES-256 secret key made on the token: token object, private, sensitive, not extractable; each version one object labelled `ao-safe:<name>` with `CKA_ID` `v<N>`.
- A data key is made by AO and wrapped on the token with AES-GCM (`C_Encrypt`, a 96-bit IV from the token, the reference and version as additional data); unwrapped there (`C_Decrypt`).
- A rotation makes the next version; every version whose `CKA_DECRYPT` is true unwraps — the overlap.
- `end key` sets `CKA_DECRYPT` and `CKA_ENCRYPT` false and asks the token again; `delete key` destroys the objects (`C_DestroyObject`) of ended versions, never the newest.
- A signing key is a key pair made on the token (EC P-256, P-384, RSA 2048–4096; the private half sensitive and not extractable); AO hashes, the token signs; the public half is read as PEM. A signing key is not rotated: another key is made.
- `lib/drv-pkcs11/tests/softhsm.rs` proves it against SoftHSM2 2.6 (`AO_SAFE_SOFTHSM_MODULE`, `AO_SAFE_SOFTHSM_UTIL`): make, wrap, unwrap, rotate with an overlap, end, destroy; ECDSA and RSA signatures checked by openssl.
- Not proven against a hardware token.

## 8. The keys plane in a KMIP key manager (`kmip`)

- A backend names the key manager (`address: host:5696`), the CA that signed its certificate (`ca_file`, the only trust anchor) and AO's client certificate and key (`client_cert_file`, `client_key_file`, 0600 or stricter); KMIP 1.4 over mutual TLS on `fndn-tls`.
- A key-encryption key is an AES-256 symmetric key per version, made there (`Create`, usage Encrypt and Decrypt, no Export) and activated; named `ao-safe:<name>` and `ao-safe:<name>#v<N>`.
- A data key is made by AO and wrapped there with AES-GCM (`Encrypt`, a 96-bit IV, the reference and version as authenticated additional data, a 128-bit tag); unwrapped there (`Decrypt`). The driver never calls `Get`; the key manager's operation policy should refuse it to AO's certificate too.
- `end key` revokes the versions before one (reason: cessation of operation): the key manager keeps them, deactivated, and decrypts nothing with them; `delete key` destroys them (`Destroy`), never the newest.
- Signing keys are not made on a kmip backend.
- `lib/drv-kmip/tests/pykmip.rs` proves it against PyKMIP 0.11 (`AO_SAFE_PYKMIP_PYTHON`): make, wrap, unwrap, a changed ciphertext refused, rotate with an overlap, rewrap, end, destroy, a client certificate of another CA refused.
- Not proven against a commercial key manager or a storage array's KMIP client side.

## 9. Process hardening

`aoex safe` calls it at its start, before it reads a value; the workers of wfen and wlen do not yet.
`safe_core::hardening::harden_process()` sets `RLIMIT_CORE` to 0 and `PR_SET_DUMPABLE` to 0 in the process that calls it: no core file, no ptrace attach by the same user, `/proc/<pid>/mem` closed to others.
A worker that will hold a value is to call it first; a program it starts inherits the core limit alone and calls it itself.
