---
kind: analysis
---

# How AO keeps secrets today, and how safe takes them over

Read from the code and the install scripts, never from a secret file.
The store on AO's own nodes is installed and not initialised: until its key holders initialise it, every secret below is a file.

## 1. AO's own secrets

| secret | where | written by | read by |
|---|---|---|---|
| the session key (HMAC of AO's session tokens) | `$AO_DATA/ao/session.key` (0600) | op/usrl `load_or_create_key` (`lib/src/lib.rs`) | every family's session check |
| the access key (step tokens `AO_ACCESS_TOKEN`) | `$AO_DATA/ao/access.key` (32 bytes, 0600) | clap `command_spec::access_token` | every family's step-token check |
| service account keys (`wfen`, `review`, family-local `<fam>@<name>`) | `$AO_DATA/ao/service/<name>.key` (0600 in 0700, written beside and renamed) | op/usrl `write_service_key` (`aoex usrm create service-account`) | the engine acting as `AO_WFEN_ENGINE_SERVICE_ACCOUNT` |
| the estate's client CA key | `$AO_DATA/ao/tls/client-ca.key` (0600) | cert's local CA issuer `cert-localca` (called by the guip daemon) | cert-localca, issuing the guip daemon's client certificates |
| the guip daemon's TLS key | `$AO_DATA/<fam>/guip/tls/self.key` (`AO_GUIP_TLS=self`), or the file `AO_GUIP_TLS_KEY` names (`AO_GUIP_TLS=file`) | the guip daemon | the guip daemon |
| the estate's node key | `<estate store>/node.key` (0600; the store is `$AO_DATA/cephfs/estate` or `AO_ESTATE_STORE`) | vvft `add node` | the GUI daemons (a node's signed call to a peer) |
| ctpl's JWT secret | `$AO_DATA/ctpl/jwt.secret` (0600), `CTPL_JWT_SECRET_FILE`, or `CTPL_JWT_SECRET` | ctpl | ctpl |
| identity provider client secrets | `$AO_HOME/config/secrets/keycloak/<client>` (0600 in 0700), named in `identity.yaml` as `client_secret_file`, `admin_client_secret_file` | `keycloak-node.sh` | op/usrl's OIDC and Keycloak providers |
| the families' credential files | `$AO_HOME/config/ao/access.env`, `config/ai/keys.env`, `config/wfen/api-keys.json`, `config/ntfr/smtp.secret`, `config/disc/<name>.pass`, `config/vcft/credentials/`, `config/vvft/credentials/` (the estate store's `vvft/credentials/` with a store) … — the `kind: secret` entries of op/ao `specs/install/node-secrets.yaml` (0600) | the operator, the family | the family |
| environment files | `$AO_HOME/config/ao.env`, `wfen.env`, `wlen.env`, `guip.env` — settings, no secret (op/ao `specs/install/node-secrets.yaml`: `kind: config`, 0644) | the installer, cfgs | the `aoex` dispatcher, the services |

## 2. Secrets of outside systems

| what | how it is referenced | resolved by |
|---|---|---|
| wfen credentials | `$AO_HOME/config/wfen/credentials/<name>.yaml` with `ref: env:… · file:… · vault:<conn>/<path>#<field>`; resolved per step into a private 0700 directory, redacted from output | wfen `lib/core/src/credentials.rs`; `vault:` through `aoex-prvd secret read` |
| connection secrets | `$AO_HOME/config/connections/<type>/<name>.yaml` (or a family's own), secret fields only as `<field>_file`, `<field>_env`, `<field>_ref` | prvd-conn; an inline secret is refused |
| Vault KV v2 | prvd's `vault` connection (token or AppRole) | prvd-conn `vault.rs` |
| package encryption keys | `pkgm … --encryption-key` / `AO_ENCRYPTION_KEY`: `keyfile:PATH`, `vault-transit:KEY`, `vault-kv:PATH` | fndn-crypto key providers |

## 3. Node services (op/ao fleet/nodes/install)

| script | secrets | where |
|---|---|---|
| `keycloak-node.sh` | Keycloak admin and database passwords, the client secrets (`ao-fleet`, `ao-sync`, `pomerium`), the AO break-glass password and authenticator, the node CA key | `/root/keycloak/` (`KC_SECRETS`, 0600, root); fed to the containers as podman secrets (`kc-db-password`, `kc-admin-password`, `kc-tls-key`); the two client secrets copied to `$AO_HOME/config/secrets/keycloak/` |
| `public-access-node.sh` | Pomerium's cookie secret, shared secret, IdP client secret | `/etc/credstore/pomerium/` (root, 0600), handed to the service by systemd `LoadCredential=` (SELinux keeps `LoadCredential` from reading `/root`) |
| `rustfs-node.sh` | the RustFS cluster's access key and secret key | `/etc/rustfs/access-key`, `/etc/rustfs/secret-key` (0400, user rustfs), `RUSTFS_SECRET_KEY_FILE` |
| `keycloak-cluster.sh` (keycloak-cluster) | the Keycloak cluster's passwords and keys; the CA key only on the seed node | `/root/kc-cluster/` (`KEYCLOAK_SECRETS`, 0600, root) |
| `apps-db.sh`, `wikijs-cluster.sh` | the apps database's passwords and CA, the Wiki.js admin password and API key | `/root/apps-db/` (`APPS_SECRETS`, 0600, root) |
| `openbao-init.sh`, `openbao-node.sh` | the unseal key shares until their holders take them, the operator login, a root token while one is out; each member's TLS key; AO's AppRole logins on the node | `/root/openbao-init/` (the shares, 0600, the directory 0700), `/root/openbao/` (0600, root), `/etc/openbao.d/tls/` (root:openbao 0640); `$AO_HOME/config/secrets/openbao/<name>-id` (0600, the application owner) and the snapshot key `$AO_HOME/config/secrets/openbao-backup.key` (op/ao `docs/md/openbao.md`) |

All of these are plaintext files protected by mode and ownership; `/etc/credstore` is used as a plain directory, not with encrypted credentials.

## 4. How safe takes them over

Each line is one step; a step changes the family named in it.

### 4.1 Before the store is initialised

- Every legacy reference (`env:`, `file:`, `vault:`) is a spelling of a safe reference and resolves by prvd's rules (`safe-drv-prvd`: a file and a variable by safe-core's `legacy`, a vault field through the `aoex-prvd` binary — safe links no prvd crate) — [references.md](references.md) §2.
- Nothing has moved: the files of §1–§3 are where they are.
- `aoex safe test ref` probes any of the legacy references and records the probe.

### 4.2 With OpenBao (Phase 1)

- The driver for it is built (`safe-drv-bao`, [drivers.md](drivers.md) §3); it names its node's member first and the other members after it (`fallback_addresses`).
- The cluster on ao01–ao03 is installed; it is initialised and backed up by op/ao's node kit (`fleet/nodes/install/openbao-*.sh`, op/ao `docs/md/openbao.md`): three Raft members, Shamir 3 of 5 with five holders, the root token revoked after the bootstrap.
- It is the backend `bao`; AO's own secrets move under `safe://bao/kv/ao/…` with `aoex safe move secrets` ([moves.md](moves.md)): what a consumer reads by reference moves, the rest is held until its family reads one.
- A family reads its own secret through safe's resolver, `aoex-safe resolve ref --reference <reference> --family <family>` (policy `get`, audited, the value over a pipe) — [moves.md](moves.md) §5.
- Service account keys: `$AO_DATA/ao/service/<name>.key` → `safe://bao/kv/ao/service/<name>#key`, named by `service/<name>.key.ref`; the engine reads it when it takes its service session (audited); a key in the store is rotated there.
- Session and access keys: `safe://bao/kv/ao/user/session#key`, `…/user/access#key` (base64), named by `session.key.ref` and `access.key.ref`; the access key moves only when named (`--kind access-key`: every token-checking process would log in to the store — [moves.md](moves.md) §1); loaded into memory once at a process's start (a verification never waits on the vault); a store that cannot answer at start is a refusal — no other key, none created — and the file is read only where the reference file names it as its fallback; a rotation lists the old key (`previous:`) until its tokens expire.
- Identity client secrets: `identity.yaml` and the identity-provider connections take `client_secret_ref: safe://bao/kv/ao/idp/ao-fleet#client_secret` (and `admin_client_secret_ref`) beside `client_secret_file`; `keycloak-node.sh` still writes the generated secrets to `/root/keycloak/` (not built: writing them to OpenBao).
- ctpl's JWT secret: `safe://bao/kv/ao/ctpl#jwt`, named by `$AO_DATA/ctpl/jwt.secret.ref`, read at the server's start (a store that cannot answer refuses the start).
- The break-glass password and authenticator stay offline and outside OpenBao: break-glass must work while OpenBao is down.
- wfen credentials and a step's `env:` take `safe://bao/…` references as they take every `safe://` reference today ([references.md](references.md) §3); `vault:` keeps working, as the same reference.
- prvd connection files accept a safe reference in `<field>_ref` (`password_ref: safe://bao/kv/ao/connections/<type>/<name>#password`).
- vvft's platform credentials move line by line: vvft reads `<KEY>_ref=safe://…` in a platform's `.env` ([moves.md](moves.md) §6).

### 4.3 Bootstrap material on the nodes

- The one credential that reaches OpenBao (design §6) is node-local bootstrap material; until FreeIPA issues client certificates it is an AppRole secret id: one role per node (`ao-node-<node>`, bound to its address and the loopback), the secret id handed over wrapped (single use) and unwrapped on the node into `$AO_HOME/config/secrets/openbao/secret-id` (0600, the application owner).
- Next, it is kept as a systemd credential encrypted with the host key: `systemd-creds encrypt` into `/etc/credstore.encrypted/`, handed over by `LoadCredentialEncrypted=` to the units — the command line (`aoex` as the application owner) then needs its own way to the login.
- TPM2 binding is not available on ao01–ao03 (`systemd-analyze has-tpm2`: `partial`); host-key encryption keeps a copied file unreadable off the node.
- Pomerium's secrets in `/etc/credstore/pomerium/` move the same way to encrypted credentials (`LoadCredentialEncrypted=`).
- RustFS's keys move to OpenBao (`safe://bao/kv/ao/rustfs#secret-key`) and reach the service as an encrypted credential.

### 4.4 Keys (Phase 2)

- Not built: `pkgm --encryption-key` takes a key reference (`safe://bao/transit/keys/<name>`, `safe://kmip/kek/<tenant>/<retention>`); the wrapped data key stays fndn's `KeyEnvelope` in the package.
- fndn's `vault-transit:KEY` and `vault-kv:PATH` provider specs stay accepted then and map to the same key references.

## 5. The inventory: `aoex safe list secrets`

`aoex safe list secrets` without a reference lists every secret of §1–§3 found on this node and in the estate store, one row each ([commands.md](commands.md)); the GUI's Secrets window shows the same table.

- METADATA ONLY: a secret file is stat-ed (owner, mode, mtime) and a directory listed — never opened; no value, length or hash is read.
- The configuration files that hold references are read: the connection files (`config/connections/<type>/`, `config/<family>/connections/<type>/`, every `<field>_ref`, and every `<field>_file` and `<field>_env` of a secret field), the wfen credentials (`ref:`), `identity.yaml` (`client_secret_file` …), safe's `backends.yaml` and safe's audit (the last access).
- A reference to a file the catalogue lists already is one row: the reference stands in its note.
- Root-held secrets of §3 are listed as declared, check `root-held (not readable by AO)`; only what the account may stat is stat-ed, never by sudo.
- The checks: `ok` · `too open` (a mode wider than 0600 — the licence 0640 —, a directory wider than 0700, or a private directory — `ao/service/`, `config/secrets/` — wider than 0700) · `missing` (the session or the access key absent while `$AO_DATA` is there) · `dangling reference` (its file is not there, it names no backend, or it is no reference) · `root-held (not readable by AO)` · `not checked` (an environment variable this shell does not hold, a vault or OpenBao reference — no backend is asked).
- The catalogue is `CATALOGUE` in `cli/src/inventory.rs`; a new secret file a family reads is added there and in op/ao `specs/install/node-secrets.yaml`.
- Read-only: nothing is written and nothing recorded in safe's audit.
