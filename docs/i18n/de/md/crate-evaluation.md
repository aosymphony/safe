---
translated_from: {source: md/crate-evaluation.md, sha256: 6ba08d8625ac1c7363ecabe1b68eb09d5344746ffe9056f8b83465a87dd6fc59, lang: de}
---

# Bewertung der Crates

Die Crates für die Backend-Treiber, Stand 2026-11-21 (crates.io; Downloads gesamt / letzte 90 Tage).
Für AO annehmbare Lizenzen: MIT, Apache-2.0, BSD.
Die Flotte hat bereits `reqwest`, `tokio` und `ureq`; die Treiber fügen daneben so wenig wie möglich hinzu.

## 1. OpenBao und HashiCorp Vault (`safe-drv-bao`)

| Crate | Version | Lizenz | Downloads | Anmerkungen |
|---|---|---|---|---|
| `vaultrs` | 0.8.0 (2026-03) | MIT | 14,7 M / 3,6 M | asynchron über `reqwest` (via `rustify`); KV v1/v2, Datenbank-Secrets, Transit, PKI, AppRole, cert, JWT/OIDC, Kubernetes, Token- und Userpass-Authentifizierung; `rustls` oder `native-tls`; Unterstützung für Lease-Erneuerung/-Widerruf in Phase 1 zu bestätigen (sonst ein roher `sys/leases`-Aufruf über seinen Client) |
| `openbao` | 2.2.6 (2026-11) | MIT OR Apache-2.0 | 3,5 k / 1,6 k | Client mit Fokus auf OpenBao, viele Funktionen (approle, cert-auth, database, transit); jung, ein Maintainer, MSRV 1.90 |
| `vault-client-rs` | 0.8.0 (2026-03) | Apache-2.0 OR MIT | 0,9 k | klein |
| `hashicorp_vault` | 2.1.1 (2022-11) | MIT | 187 k | seit 2022 nicht gepflegt |
| prvd-conn `vault.rs` + fndn-crypto `VaultTransitProvider` | in der Flotte | — | — | blockierendes `ureq`: KV-v2-Lesen (Token, AppRole) und Transit wrap/unwrap; keine Leases, keine Datenbank-Engine, keine Zertifikats-Authentifizierung |

**Gebaut auf: dem eigenen `ureq` der Flotte, mit TLS über `fndn-tls`** — keine Client-Crate.

- `safe-drv-bao` ruft die HTTP-API von OpenBao direkt auf: KV v2, die Database-Secrets-Engine, `sys/leases`, AppRole- und Token-Anmeldungen sind etwa ein Dutzend einfacher JSON-Anfragen.
- Eine Client-Crate brächte einen zweiten HTTP-Stack (`reqwest`, eine asynchrone Runtime in einem Kommando, das keine hat) und eine eigene TLS-Konfiguration; AOs TLS-Provider (`fndn-tls`: aws-lc-rs, der hybride Post-Quanten-Schlüsselaustausch zuerst) wird einmal gesetzt, auf `ureq`, wie im OIDC-Client von op/usrm.
- Der Treiber steuert, was ein Fehler tragen darf (die `errors`-Texte von OpenBao, nie die Daten einer Antwort), und überschreibt geparste Antworten im Speicher; bei einer Client-Crate würden stattdessen deren Fehler- und Antworttypen darüber entscheiden.
- OpenBao behält die Vault-API; der Treiber ist gegen einen OpenBao-2.7-Container nachgewiesen ([drivers.md](drivers.md) §3.6).
- `vaultrs` (die frühere Empfehlung) und `openbao` bleiben die Kandidaten, falls Transit, PKI oder die Zertifikatsanmeldung mehr von der API brauchen, als es sich lohnt, von Hand zu schreiben.
- Die eigenen `ureq`-Leser von prvd in der Flotte bleiben für die alten `vault:`-Referenzen (`vault-kv`).

## 2. KMIP-Schlüsselmanager (`safe-drv-kmip`)

| Crate | Version | Lizenz | Downloads | Anmerkungen |
|---|---|---|---|---|
| `kmip-protocol` | 0.5.1 (2026-11) | BSD-3-Clause | 56 k / 8 k | NLnet Labs (für Krill und Cascade); eine TEILWEISE Implementierung der Nachrichten von KMIP 1.0–1.2, Schnittstelle noch nicht stabil; synchrone und tokio-Clients; TLS über `rustls` oder OpenSSL; MSRV 1.88; von seinen Autoren gegen PyKMIP und ein Kryptus-HSM getestet |
| `kmip-ttlv` | 0.3.5 (2023-01) | BSD-3-Clause | 100 k | die TTLV-Kodierung, auf der `kmip-protocol` aufbaut |
| `cosmian_kmip` | 5.28.0 (2026-10) | BUSL-1.1 | 18 k | KMIP 1.x und 2.x, Client und Server; Business Source Licence — für eine ausgelieferte AO-Familie nicht annehmbar |

**Empfehlung: `kmip-protocol`** mit `tls-with-rustls`.

- Es endet bei KMIP 1.2; die Operationen aus 1.4, die das Design braucht (Encrypt/Decrypt zum Umhüllen, Re-key, Get Attributes für Versionen), werden als TTLV-Anfragen auf `kmip-ttlv` im Treiber ergänzt, oder upstream.
- Seine Schnittstelle kann sich noch ändern: Der Treiber pinnt die Version.
- KMIP 2.x wird in Phase 3 gegen den Schlüsselmanager der Bank geprüft (Thales CipherTrust, Entrust KeyControl, Fortanix, IBM GKLM halten alle 1.4).
- CI testet gegen einen PyKMIP-Server-Container.

## 3. HSMs über PKCS#11 (`safe-drv-pkcs11`)

| Crate | Version | Lizenz | Downloads | Anmerkungen |
|---|---|---|---|---|
| `cryptoki` | 0.12.1 (2026-09) | Apache-2.0 | 3,9 M / 1,6 M | das Parsec-Projekt; idiomatischer PKCS#11-Wrapper; lädt das Herstellermodul zur Laufzeit (`libloading`); nutzt bereits `secrecy` für PINs; MSRV 1.77 |

**Empfehlung: `cryptoki`.**

- Die Slot-PIN kommt aus einer systemd-Credential (Design §6), nie aus der Konfiguration.
- CI testet gegen SoftHSM2.

## 4. Was safe-core selbst nutzt

- `secrecy` 0.10 und `zeroize` 1 für Werte im Speicher.
- `async-trait` für objektsichere asynchrone Traits (`dyn SecretBackend`, `dyn KeyBackend`).
- `fndn-crypto` (AES-256-GCM, ChaCha20-Poly1305, Umschlag- und Stream-Format der Flotte) für die Schlüsselebene; keine zweite Krypto-Crate.
- `prvd-conn` für die alten Referenzen und die Regel für Secret-ähnliche Namen.
- `libc` für `setrlimit`, `prctl` und `flock`.
