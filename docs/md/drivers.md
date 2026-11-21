# Drivers

A driver implements the `SecretBackend` or `KeyBackend` trait of `safe-core` for one backend kind.
An operation the driver does not implement answers "not supported" (exit 2); it never fakes success.

## 1. Where each kind stands

| kind | crate | planes | status |
|---|---|---|---|
| `file` | `safe-drv-file` | secrets: get, store | built; development builds only |
| `env` | `safe-drv-prvd` | secrets: get | built (legacy `env:`) |
| `plain` | `safe-drv-prvd` | secrets: get | built (legacy `file:`) |
| `vault-kv` | `safe-drv-prvd` | secrets: get | built (legacy `vault:`, through `aoex-prvd secret read`) |
| `bao` | `safe-drv-bao` | secrets: get, lease; keys: wrap, generate, rotate, destroy, versions | Phase 1 |
| `cyberark-ccp` | `safe-drv-cyberark-ccp` | secrets: get, checkout | Phase 3 |
| `conjur` | `safe-drv-conjur` | secrets: get | Phase 3 |
| `kmip` | `safe-drv-kmip` | keys: wrap, generate, rotate, destroy, versions | Phase 3 |
| `pkcs11` | `safe-drv-pkcs11` | keys: wrap, generate, destroy | Phase 3 |
| `azure`, `aws` | `safe-drv-azure`, `safe-drv-aws` | secrets: get; keys: wrap, generate, rotate, versions | later |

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

## 3. The legacy driver (`env`, `plain`, `vault-kv`)

- `safe-drv-prvd` wraps prvd's code; it adds no second resolver.
- `env` reads a variable of the process environment (`prvd_conn::SecretRef::Env`).
- `plain` reads a file of mode 0600 or stricter, a looser one is refused (`prvd_conn::read_secret_file`).
- `vault-kv` runs `aoex-prvd secret read vault:<conn>/<path>#<field>` and takes the value from its stdout, as wfen's credentials do.
- Static credentials only; leases, checkouts and keys are the vault drivers'.

## 4. The keys plane and fndn-crypto

- A data key in memory is `safe_core::Dek`, a wrapper of fndn's `SymmetricKey` (zeroised on drop).
- A wrapped data key is `safe_core::WrappedDek`: the KEK's reference and version plus fndn's `KeyEnvelope` — the record pkmg's encrypted packages (PKMG-1) already carry.
- The envelope encryption of Phase 2 (`safe-envelope`) builds on fndn's segmented stream format; safe adds no second crypto stack.
- No keys-plane driver is built yet; `aoex safe rotate key --dry-run` reports what a rotation would do and that the real run would be refused.

## 5. Process hardening

`safe_core::hardening::harden_process()` sets `RLIMIT_CORE` to 0 and `PR_SET_DUMPABLE` to 0: no core file, no ptrace attach by the same user, `/proc/<pid>/mem` closed to others.
A worker that will hold a value calls it first; children inherit both.
