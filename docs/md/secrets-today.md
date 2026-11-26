# How AO keeps secrets today, and how safe takes them over

Read from the code and the install scripts, never from a secret file.

## 1. AO's own secrets

| secret | where | written by | read by |
|---|---|---|---|
| the session key (HMAC of AO's session tokens) | `$AO_DATA/ao/session.key` (0600) | op/user `load_or_create_key` (`user/lib/src/lib.rs`) | every family's session check |
| the access key (step tokens `AO_ACCESS_TOKEN`) | `$AO_DATA/ao/access.key` (32 bytes, 0600) | clap `command_spec::access_token` | every family's step-token check |
| service account keys (`wfen`, `review`, family-local `<fam>@<name>`) | `$AO_DATA/ao/service/<name>.key` (0600 in 0700, written beside and renamed) | op/user `write_service_key` (`aoex user create service-account`) | the engine acting as `AO_WFEN_SERVICE_ACCOUNT` |
| the estate's client CA key | `$AO_DATA/ao/tls/client-ca.key` | the fgui daemon | the fgui daemon (client certificates) |
| the fgui daemon's TLS key | `$AO_DATA/<fam>/fgui/tls/` | the fgui daemon (`AO_FGUI_TLS=self`) | the fgui daemon |
| ctpl's JWT secret | `$AO_DATA/ctpl/jwt.secret` (0600) or `CTPL_JWT_SECRET` | ctpl | ctpl |
| identity provider client secrets | `$AO_HOME/config/secrets/keycloak/<client>` (0600 in 0700), named in `identity.yaml` as `client_secret_file`, `admin_client_secret_file` | `keycloak-node.sh` | op/user's OIDC and Keycloak providers |
| environment files | `$AO_HOME/config/ao.env`, `wfen.env` (0600 in 0700) | the installer, cfgs | the `aoex` dispatcher, the services |

## 2. Secrets of outside systems

| what | how it is referenced | resolved by |
|---|---|---|
| wfen credentials | `$AO_HOME/config/wfen/credentials/<name>.yaml` with `ref: env:… · file:… · vault:<conn>/<path>#<field>`; resolved per step into a private 0700 directory, redacted from output | wfen `lib/core/src/credentials.rs`; `vault:` through `aoex-prvd secret read` |
| connection secrets | `$AO_HOME/config/connections/<type>/<name>.yaml` (or a family's own), secret fields only as `<field>_file`, `<field>_env`, `<field>_ref` | prvd-conn; an inline secret is refused |
| Vault KV v2 | prvd's `vault` connection (token or AppRole) | prvd-conn `vault.rs` |
| package encryption keys | `pkmg … --encryption-key` / `AO_ENCRYPTION_KEY`: `keyfile:PATH`, `vault-transit:KEY`, `vault-kv:PATH` | fndn-crypto key providers |

## 3. Node services (op/ao fleet/nodes/install)

| script | secrets | where |
|---|---|---|
| `keycloak-node.sh` | Keycloak admin and database passwords, the client secrets (`ao-fleet`, `ao-sync`, `pomerium`), the AO break-glass password and authenticator, the node CA key | `/root/keycloak/` (`KC_SECRETS`, 0600, root); fed to the containers as podman secrets (`kc-db-password`, `kc-admin-password`, `kc-tls-key`); the two client secrets copied to `$AO_HOME/config/secrets/keycloak/` |
| `public-access-node.sh` | Pomerium's cookie secret, shared secret, IdP client secret | `/etc/credstore/pomerium/` (root, 0600), handed to the service by systemd `LoadCredential=` (SELinux keeps `LoadCredential` from reading `/root`) |
| `rustfs-node.sh` | the RustFS cluster's access key and secret key | `/etc/rustfs/access-key`, `/etc/rustfs/secret-key` (0400, user rustfs), `RUSTFS_SECRET_KEY_FILE` |

All of these are plaintext files protected by mode and ownership; `/etc/credstore` is used as a plain directory, not with encrypted credentials.

## 4. How safe takes them over

Each line is one step; a step changes the family named in it.

### 4.1 Now (Phase 0, this repo)

- Every legacy reference (`env:`, `file:`, `vault:`) is a spelling of a safe reference and resolves through prvd's code (`safe-drv-prvd`) — [references.md](references.md) §2.
- Nothing moves yet: the files of §1–§3 stay where they are.
- `aoex safe test ref` probes any of the legacy references and records the probe.

### 4.2 With OpenBao (Phase 1)

- The driver for it is built (`safe-drv-bao`, [drivers.md](drivers.md) §3); it names its node's member first and the other members after it (`fallback_addresses`).
- The cluster on ao01–ao03 is installed, initialised and backed up by op/ao's node kit (`fleet/nodes/install/openbao-*.sh`, op/ao `docs/md/openbao.md`): three Raft members, Shamir 3 of 5 with five holders, the root token revoked after the bootstrap.
- It is the backend `bao`; AO's own secrets move under `safe://bao/kv/ao/…` with `aoex safe move secrets` ([moves.md](moves.md)): what a consumer reads by reference moves, the rest is held until its family reads one.
- Service account keys: `$AO_DATA/ao/service/<name>.key` → `safe://bao/kv/ao/service/<name>#key`; op/user writes the key through safe, the engine reads it at start (a worker read, audited).
- Session and access keys: kept in OpenBao and loaded into memory at service start (a verification never waits on the vault); rotation becomes a rotation in OpenBao with the old key listed until its tokens expire.
- Identity client secrets: `identity.yaml` takes `client_secret_ref: safe://bao/kv/ao/idp/keycloak#ao-fleet` beside `client_secret_file`; `keycloak-node.sh` writes the generated secrets to OpenBao instead of `/root/keycloak/`.
- ctpl's JWT secret: `safe://bao/kv/ao/ctpl#jwt`.
- The break-glass password and authenticator stay offline and outside OpenBao: break-glass must work while OpenBao is down.
- wfen credentials and a step's `env:` take `safe://bao/…` references as they take every `safe://` reference today ([references.md](references.md) §3); `vault:` keeps working, as the same reference.
- prvd connection files accept a safe reference in `<field>_ref`.

### 4.3 Bootstrap material on the nodes

- The one credential that reaches OpenBao (design §6) is node-local bootstrap material; until FreeIPA issues client certificates it is an AppRole secret id: one role per node (`ao-node-<node>`, bound to its address and the loopback), the secret id handed over wrapped (single use) and unwrapped on the node into `$AO_HOME/config/secrets/openbao/secret-id` (0600, the application owner).
- Next, it is kept as a systemd credential encrypted with the host key: `systemd-creds encrypt` into `/etc/credstore.encrypted/`, handed over by `LoadCredentialEncrypted=` to the units — the command line (`aoex` as the application owner) then needs its own way to the login.
- TPM2 binding is not available on ao01–ao03 (`systemd-analyze has-tpm2`: `partial`); host-key encryption keeps a copied file unreadable off the node.
- Pomerium's secrets in `/etc/credstore/pomerium/` move the same way to encrypted credentials (`LoadCredentialEncrypted=`).
- RustFS's keys move to OpenBao (`safe://bao/kv/ao/rustfs#secret-key`) and reach the service as an encrypted credential.

### 4.4 Keys (Phase 2)

- `pkmg --encryption-key` takes a key reference (`safe://bao/transit/keys/<name>`, `safe://kmip/kek/<tenant>/<retention>`); the wrapped data key stays fndn's `KeyEnvelope` in the package.
- fndn's `vault-transit:KEY` and `vault-kv:PATH` provider specs stay accepted and map to the same key references.
