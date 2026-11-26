# Crate evaluation

The crates for the backend drivers, as of 2026-11-21 (crates.io; downloads total / last 90 days).
Licences acceptable for AO: MIT, Apache-2.0, BSD.
The fleet already has `reqwest`, `tokio` and `ureq`; the drivers add as little as possible beside them.

## 1. OpenBao and HashiCorp Vault (`safe-drv-bao`)

| crate | version | licence | downloads | notes |
|---|---|---|---|---|
| `vaultrs` | 0.8.0 (2026-03) | MIT | 14.7 M / 3.6 M | async over `reqwest` (via `rustify`); KV v1/v2, database secrets, Transit, PKI, AppRole, cert, JWT/OIDC, Kubernetes, token and userpass auth; `rustls` or `native-tls`; lease renew/revoke support to be confirmed in Phase 1 (else a raw `sys/leases` call through its client) |
| `openbao` | 2.2.6 (2026-11) | MIT OR Apache-2.0 | 3.5 k / 1.6 k | OpenBao-first client, many features (approle, cert-auth, database, transit); young, one maintainer, MSRV 1.90 |
| `vault-client-rs` | 0.8.0 (2026-03) | Apache-2.0 OR MIT | 0.9 k | small |
| `hashicorp_vault` | 2.1.1 (2022-11) | MIT | 187 k | unmaintained since 2022 |
| prvd-conn `vault.rs` + fndn-crypto `VaultTransitProvider` | in the fleet | — | — | blocking `ureq`: KV v2 read (token, AppRole) and Transit wrap/unwrap; no leases, no database engine, no cert auth |

**Built on: the fleet's own `ureq`, with TLS on `fndn-tls`** — no client crate.

- `safe-drv-bao` calls OpenBao's HTTP API directly: KV v2, the database secrets engine, `sys/leases`, AppRole and token logins are about a dozen plain JSON requests.
- A client crate would bring a second HTTP stack (`reqwest`, an async runtime in a command that has none) and its own TLS configuration; AO's TLS provider (`fndn-tls`: aws-lc-rs, the hybrid post-quantum key exchange first) is set once, on `ureq`, as in op/user's OIDC client.
- The driver controls what an error may carry (OpenBao's `errors` texts, never an answer's data) and overwrites parsed answers in memory; a client crate's error and response types would decide that instead.
- OpenBao keeps the Vault API; the driver is proven against an OpenBao 2.7 container ([drivers.md](drivers.md) §3.6).
- `vaultrs` (the earlier recommendation) and `openbao` stay the candidates if Transit, PKI or the certificate login need more of the API than is worth writing by hand.
- The fleet's own `ureq` readers of prvd stay for the legacy `vault:` references (`vault-kv`).

## 2. KMIP key managers (`safe-drv-kmip`)

| crate | version | licence | downloads | notes |
|---|---|---|---|---|
| `kmip-protocol` | 0.5.1 (2026-11) | BSD-3-Clause | 56 k / 8 k | NLnet Labs (for Krill and Cascade); a PARTIAL implementation of KMIP 1.0–1.2 messages, interface not yet stable; sync and tokio clients; TLS by `rustls` or OpenSSL; MSRV 1.88; tested by its authors against PyKMIP and a Kryptus HSM |
| `kmip-ttlv` | 0.3.5 (2023-01) | BSD-3-Clause | 100 k | the TTLV encoding `kmip-protocol` builds on |
| `cosmian_kmip` | 5.28.0 (2026-10) | BUSL-1.1 | 18 k | KMIP 1.x and 2.x, client and server; Business Source Licence — not acceptable for a shipped AO family |

**Recommendation: `kmip-protocol`** with `tls-with-rustls`.

- It stops at KMIP 1.2; the 1.4 operations the design needs (Encrypt/Decrypt for wrapping, Re-key, Get Attributes for versions) are added as TTLV requests on `kmip-ttlv` inside the driver, or upstream.
- Its interface may still change: the driver pins the version.
- KMIP 2.x is checked against the bank's key manager in Phase 3 (Thales CipherTrust, Entrust KeyControl, Fortanix, IBM GKLM all keep 1.4).
- CI tests against a PyKMIP server container.

## 3. HSMs via PKCS#11 (`safe-drv-pkcs11`)

| crate | version | licence | downloads | notes |
|---|---|---|---|---|
| `cryptoki` | 0.12.1 (2026-09) | Apache-2.0 | 3.9 M / 1.6 M | the Parsec project; idiomatic PKCS#11 wrapper; loads the vendor module at run time (`libloading`); uses `secrecy` for PINs already; MSRV 1.77 |

**Recommendation: `cryptoki`.**

- The slot PIN comes from a systemd credential (design §6), never from configuration.
- CI tests against SoftHSM2.

## 4. What safe-core itself uses

- `secrecy` 0.10 and `zeroize` 1 for values in memory.
- `async-trait` for object-safe async traits (`dyn SecretBackend`, `dyn KeyBackend`).
- `fndn-crypto` (the fleet's AES-256-GCM, ChaCha20-Poly1305, envelope and stream format) for the keys plane; no second crypto crate.
- `prvd-conn` for the legacy references and the secret-like-name rule.
- `libc` for `setrlimit`, `prctl` and `flock`.
