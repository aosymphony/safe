---
translated_from: {source: md/design.md, sha256: a5dbd7952e6d4c3b3760c53f3fb2aee1c5e952d8b8a6ef591b02a36b4b63d4c3, lang: de}
---

# safe — Design

**Verantwortlich:** aomation GmbH
**Zielgruppe:** die Maintainer von AO und die Prüfer eines Bestands
**Dazu lesen:** der Status in der README — dies ist das ganze Design; was gebaut ist und wogegen es nachgewiesen wurde, steht dort und in [`drivers.md`](drivers.md)
**Verwandt:** die Familie idpr (Identitätsschicht, Crates `idpr-*`), die Familie idra (AO-Identity-Provider)

---

## 1. Zweck

`safe` ist die **Abstraktionsschicht für Secrets und Schlüssel** der AO-Plattform. AO-Komponenten speichern Secrets oder Verschlüsselungsschlüssel nie selbst. Sie fragen safe, und jeder Mandant konfiguriert, welches Produkt dahinter steht: OpenBao, HashiCorp Vault, ein KMIP-Schlüsselmanager oder ein HSM; CyberArk und die Schlüsseldienste der Clouds sind entworfen und nicht gebaut.

safe erfüllt vier Aufgaben:
1. **Statische Credentials:** Credentials lesen, die AO braucht, um Systeme zu erreichen (Storage-Arrays, Datenbanken, Hypervisoren, S3, SSH).
2. **Dynamische und PAM-Credentials:** kurzlebige Credentials pro Job beziehen oder Credentials aus einem PAM-Tresor auschecken und wieder einchecken, damit der Tresor sie rotieren kann.
3. **Verschlüsselungsschlüssel:** Backup- und Archivdaten mit Umschlagverschlüsselung schützen, sodass Schlüsselmaterial den Schlüsselmanager nie im Klartext verlässt, und Crypto-Shredding unterstützen.
4. **AOs eigene Secrets:** Signaturschlüssel, Datenbankpasswörter, der SAML-Schlüssel von idra und Ähnliches.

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

### Ziele
- Kein Secret- oder Schlüsselwert erscheint in AO-Konfiguration, Logs, Job-Definitionen, dem Asset-Graphen oder pkgm-Paketen (außer umhüllten DEKs, §5).
- Eine API für alle AO-Komponenten, gleich welches Produkt der Mandant nutzt.
- Banken behalten ihren vorhandenen Tresor (typischerweise CyberArk) und Schlüsselmanager (KMIP/HSM). AO passt sich ihnen an.
- Backup-Daten werden mit Schlüsseln verschlüsselt, die der Kunde kontrolliert, und können durch Vernichten eines Schlüssels unlesbar gemacht werden.
- Jeder Zugriff auf ein Secret ist einem Principal, einem Job und einem Grund zuordenbar.

### Nicht-Ziele
- Ein Tresor sein. safe hält Secrets nur kurz im Speicher. Die Tresor-Produkte speichern sie.
- Zertifikate ausstellen. Die Familie cert fordert sie bei der Zertifizierungsstelle an, die der Bestand anbindet.
- Die eigenen Benutzer oder Richtlinien des Backends verwalten, über das Erzeugen der Konfiguration hinaus, die AO braucht (§9, Manifest).

---

## 2. Klassen von Secrets und Schlüsseln

| Klasse | Beispiel | Backend-Operation | Lebensdauer im Speicher von AO |
|---|---|---|---|
| Statische Credential | ONTAP-Admin-API-Benutzer, S3-Zugriffsschlüssel | `get` | für eine Operation oder einen Job |
| Dynamische Credential | Oracle-/PostgreSQL-Konto, pro Backup-Job erzeugt | `lease` → `renew` → `revoke` | Lease-TTL, am Job-Ende widerrufen |
| PAM-Credential | von CyberArk verwalteter Db2-Instanzeigentümer | `checkout` → `checkin` (der Tresor rotiert nach dem Einchecken) | für den Job |
| Datenschlüssel (DEK) | AES-256-GCM-Schlüssel pro Backup | `generate_dek` → `wrap`, später `unwrap` | für den Ver-/Entschlüsselungs-Stream |
| Schlüsselverschlüsselungsschlüssel (KEK) | pro Mandant und Aufbewahrungsklasse | verlässt das Backend nie | — |
| Internes Secret von AO | AO-PostgreSQL-Passwort, SAML-Signaturschlüssel von idra | `get` (oder HSM-Signatur über PKCS#11) | Prozesslebensdauer, bei Rotation genullt |

---

## 3. Kernmodell (`safe-core`)

### 3.1 Referenzen
Die Konfiguration enthält nur Referenzen:

```
safe://<backend-id>/<path>[#<field>]

safe://bao/kv/ao/storage/ontap-prod01#password
safe://cyberark/Safe-AO-Storage/ontap-prod01
safe://bao/database/creds/oracle-rman-prod      # dynamic
safe://kmip/kek/tenant-acme/retention-10y        # KEK reference (keys plane)
```

Backend-IDs gelten pro Mandant (`[tenant.acme.safe.backends]`). Dieselbe AO-Konfiguration kann in einem Mandanten auf OpenBao und in einem anderen auf CyberArk zeigen.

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

### 3.3 Umgang mit dem Speicher
- Werte werden in `secrecy::SecretBox` / `zeroize` gehüllt; kein `Debug`/`Display` von Werten; serde-Serialisierung von Secret-Typen ist nicht implementiert.
- Kein Secret-Wert wird je von AO auf Platte geschrieben, auch nicht in Core-Dumps: Worker sollen `RLIMIT_CORE=0` und `PR_SET_DUMPABLE=0` setzen (`safe_core::hardening::harden_process` ist gebaut; noch kein Programm ruft es auf).
- Caching ist standardmäßig aus. Wo es eingeschaltet ist (zum Beispiel viele parallele Streams eines Jobs), gilt es pro Job, im Speicher, mit einer TTL, die nicht länger ist als der Job.

---

## 4. Crates

| Crate | Verantwortung |
|---|---|
| `safe-core` | Referenzen, Traits, `AccessContext`, Fehler, speichersichere Typen |
| `safe-policy` | Prüft, ob der Principal und der Job eine Referenz nutzen dürfen (AO RBAC/ABAC); Genehmigungsanforderungen |
| `safe-audit` | Audit-Ereignisse in den AO-Audit-Trail |
| `safe-envelope` | Umschlagverschlüsselung für Daten-Streams (§5): AEAD, Chunking, Header-Format |
| `safe-drv-bao` | OpenBao und HashiCorp Vault: KV v2, Datenbank-Secrets, Transit (wrap/unwrap), Authentifizierung per Zertifikat oder JWT |
| `safe-drv-cyberark-ccp` | CyberArk Central Credential Provider REST (`AIMWebService/api/Accounts`) |
| `safe-drv-conjur` | CyberArk Conjur / Secrets Manager REST |
| `safe-drv-kmip` | KMIP-1.4/2.x-Client für Schlüsselmanager (Thales CipherTrust, Entrust KeyControl, Fortanix, IBM GKLM) |
| `safe-drv-pkcs11` | HSMs über PKCS#11 (Crate `cryptoki`) |
| `safe-drv-azure` / `-aws` | Azure Key Vault; AWS Secrets Manager + KMS (später) |
| `safe-drv-file` | Nur Entwicklung: mit `systemd-creds` verschlüsselte Dateien; in Produktions-Builds abgewiesen |
| `aoex-safe` | `aoex safe <command> <object>`: `test ref`, `check access`, `show capabilities`, `render manifest`, `set secret`, `create key`, `rotate key`, `end key`, `encrypt file`, `decrypt file`, `sign file`, `list events` — alle in [`commands.md`](commands.md) |

- Nicht gebaut: `safe-drv-cyberark-ccp`, `safe-drv-conjur`, `safe-drv-azure`, `safe-drv-aws`.
- HashiCorp Vault: Seine statischen Secrets (KV v2) werden über `safe-drv-prvd` (`vault-kv`) gelesen; `safe-drv-bao` wurde nur gegen OpenBao nachgewiesen.
- Die Wahl der Crates ist in [`crate-evaluation.md`](crate-evaluation.md) festgehalten.

Toolchain: Rust **1.100.0** (der Pin der Flotte in `rust-toolchain.toml` jedes Repos, gesetzt von `op/ao/fleet/sync-toolchain.sh`).

---

## 5. Verschlüsselungsschlüssel für Backup- und Archivdaten

> Gebaut: der Umschlag einer Datei ([`envelope.md`](envelope.md)), die Rotation mit Überlappung und das Crypto-Shredding ([`key-rotation.md`](key-rotation.md)). Nicht gebaut: die Pakete von pkgm und die Backups von prot unter Schlüsseln von safe — sie werden mit Schlüsselanbietern ihrer eigenen Konfiguration verschlüsselt.

### 5.1 Schlüsselhierarchie
```
Tenant root key          (HSM / KMIP / OpenBao Transit; never leaves the backend)
  └── KEK per retention class   e.g. tenant-acme/retention-30d, /retention-10y, /legal-hold
        └── DEK per pkgm package (or per backup set)   generated per job, used in AO memory only
```

- **DEK:** AES-256-GCM (oder XChaCha20-Poly1305), zufällig pro Paket. Die Daten werden in Chunks verschlüsselt, mit einer Nonce pro Chunk, die aus dem Chunk-Index abgeleitet wird; jeder Chunk wird authentifiziert.
- **Umhüllter DEK:** in den Metadaten des pkgm-Pakets gespeichert, zusammen mit KEK-Referenz und KEK-Version. Ohne Zugriff auf den KEK im Backend des Kunden kann das Paket nicht entschlüsselt werden, auch nicht von aomation.
- **Hashes:** Die BLAKE3/xxh3-Hashes des pkgm-Paketformats werden für Deduplizierung und Integrität über den **Klartext** berechnet und im verschlüsselten Manifest gespeichert, sodass sie niemandem, der den Speicher liest, Inhalt verraten. (Deduplizierung über Mandanten hinweg findet nicht statt.)

### 5.2 Rotation
- Eine KEK-Rotation erzeugt im Backend eine neue Version. Neue Pakete nutzen die neue Version.
- Alte Pakete funktionieren weiter (das Backend behält alte Versionen zum Entschlüsseln), bis ein `rewrap`-Job im Hintergrund ihre DEKs mit der neuen Version neu umhüllt. Die Daten selbst werden nicht neu verschlüsselt.

### 5.3 Crypto-Shredding
- Das Vernichten einer KEK-Version macht jedes darunter umhüllte Paket unlesbar. So setzt AO das Löschen am Ende der Aufbewahrung um, zusätzlich zum Löschen der Daten.
- `destroy` verlangt: AAL3 (idpr; nur gefordert, wo eine Regel der Richtlinie es nennt), Genehmigung nach dem Vier-Augen-Prinzip (auf einem Produktions-Backend), eine Ticket-Referenz und eine Prüfung, dass kein Paket unter dieser KEK-Version unter **Legal Hold** steht. Pakete unter Legal Hold nutzen den separaten KEK `legal-hold`.
- Vor dem Vernichten listet AO die betroffenen Pakete auf und hält die Liste im Audit-Trail fest.

### 5.4 Datenbank-Backups im Herstellerformat
Wo prot herstellereigene Backups schreibt (RMAN, `pg_basebackup`, `mongodump`, Db2 `BACKUP DATABASE`), folgt die Verschlüsselung demselben Umschlagmodell, wenn AO den Stream schreibt. Wo die Datenbank selbst verschlüsselt (zum Beispiel RMAN-Verschlüsselung, Oracle TDE mit einem externen Keystore), liefert oder referenziert safe den Schlüssel, und AO hält fest, welcher Mechanismus das Backup geschützt hat.

---

## 6. Authentifizierung bei Backends (Bootstrap)

AO braucht eine Credential, um den Tresor zu erreichen. Sie darf selbst nicht zu einem statischen Secret in einer Konfigurationsdatei werden.
Der Treiber `bao` meldet sich mit einem Token, einer AppRole, einem JWT oder einem TLS-Client-Zertifikat an; die eigenen Knoten von AO sind für eine AppRole pro Knoten vorbereitet (§10).

| Backend | Wie sich AO authentifiziert | Bootstrap-Material auf dem Knoten |
|---|---|---|
| OpenBao / Vault | Authentifizierung per **TLS-Client-Zertifikat** (Zertifikat von der FreeIPA-CA über `ipa-getcert` ausgestellt, von certmonger erneuert); oder **JWT**-Authentifizierung mit einem Client-Credentials-Token von idra | der Zertifikatsschlüssel, in `/etc/pki` mit certmonger, oder das Client-Secret von idra, geschützt durch `systemd-creds` |
| CyberArk CCP | Application ID + erlaubte Maschinen und/oder Client-Zertifikat | Client-Zertifikat (aus der PKI des Kunden) |
| Conjur | Host-Identität mit API-Schlüssel oder Zertifikats-/JWT-Authenticator | mit `systemd-creds` verschlüsselter API-Schlüssel oder Zertifikat |
| KMIP | gegenseitiges TLS mit einem im Schlüsselmanager registrierten Client-Zertifikat | Client-Zertifikat |
| PKCS#11 | Slot-PIN | `systemd-creds`, an TPM2 gebunden, wo verfügbar |

- `systemd-creds` mit TPM2-Bindung hält knotenlokales Bootstrap-Material unlesbar, wenn es vom Knoten kopiert wird.
- Jeder AO-Knoten und jeder AO-Dienst-Principal hat seine **eigene** Backend-Identität. Keine gemeinsame Credential über Knoten hinweg.

---

## 7. Zugriffsrichtlinie

Eine Anfrage gelingt nur, wenn **beide** Schichten sie erlauben:
1. **AO-Richtlinie (`safe-policy`):** Der Principal (Benutzer oder Dienst-Principal aus idpr) hat eine Berechtigung für diese Referenz, im Kontext dieses Jobs. Beispielregeln:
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
2. **Backend-Richtlinie:** die eigenen ACLs des Backends (OpenBao-Richtlinien, CyberArk-Safe-Mitgliedschaft, KMIP-Objektberechtigungen). Das Manifest (§9) erzeugt die Einrichtung mit minimalen Rechten.

Weitere Regeln:
- Secrets werden nur an den Worker-Prozess herausgegeben, der den Job ausführt, nicht an die GUI oder die CLI. Ein Benutzer, der eine Wiederherstellung startet, sieht nie das Datenbankpasswort.
- **Vier-Augen-Prinzip:** umgesetzt in der AO-Richtlinie. Wo das Backend es unterstützt (OpenBao Control Groups, CyberArk Dual Control), erzwingt es auch das Backend.
- **Break-Glass:** ein separater, auditierter Richtlinienpfad mit Pflichtprüfung; Alarme gehen an den Sicherheitskontakt des Mandanten.

---

## 8. Audit

Jede Operation erzeugt ein Audit-Ereignis:
`timestamp, tenant, principal, assurance level, job, reason, ticket, reference (never the value), backend, operation, result, lease/checkout ID, approver(s)`.

Leases und Checkouts, die am Job-Ende nicht widerrufen oder eingecheckt sind, lösen einen Alarm aus.

---

## 9. Verwaltungsebene (Manifest)

Dieselben Modi wie bei idpr: **manifest** (Standard für Banken), **assisted**, **managed**.

Das Manifest beschreibt, was AO in jedem Backend braucht:
- OpenBao/Vault: Mounts (KV, Datenbank, Transit), Rollen für dynamische Credentials, Richtlinien pro AO-Dienst-Principal, Authentifizierungsrollen (Zertifikat oder JWT).
- CyberArk: Safes, die Application ID von AO, erlaubte Maschinen, Kontenobjekte, die AO braucht (nur Namen).
- KMIP: KEK-Objekte pro Mandant und Aufbewahrungsklasse, Client-Identitäten und Berechtigungen.

Als YAML für das Team des Kunden erzeugt; die Richtlinien von OpenBao auch als OpenTofu-Ressourcen. Gebaut für OpenBao und HashiCorp Vault, nicht für CyberArk und KMIP.

---

## 10. Bereitstellung auf ao01–ao03 (eigene Umgebung)

> Der Cluster ist installiert und NICHT initialisiert: Er hält kein Secret und liefert keines aus. Die folgenden Punkte beschreiben, wie er läuft, sobald seine Schlüsselhalter ihn initialisiert haben (op/ao `docs/md/openbao-day.md`).

- **OpenBao** als Cluster mit drei Knoten und integriertem Raft-Speicher auf lokalen Platten, installiert vom Knoten-Kit von op/ao (`fleet/nodes/install/openbao-node.sh`, `docs/md/openbao.md`), sodass alle Knoten identisch sind.
- Das Paket ist OpenBaos eigenes RPM aus dem GitHub-Release, seine Version gepinnt, vom Kit heruntergeladen und nachgewiesen (`checksums.txt`, signiert mit dem Release-Schlüssel von OpenBao, die sha256-Werte gepinnt); die eigenen Aktualisierungen von dnf schließen es aus (`openbao*` in `excludepkgs` von dnf.conf), sodass dnf-automatic und EPEL es nicht ersetzen können.
- TLS-Serverzertifikate von der Knoten-CA des Bestands; AOs Daemons melden sich mit einer AppRole pro Knoten an.
- **Entsiegeln:** Shamir 3 aus 5 Schlüsselhaltern, gehalten von verschiedenen Personen; mit einem HSM pro Knoten (Nitrokey HSM 2) entsiegeln sich die Mitglieder selbst über das `pkcs11`-Seal, das im PKCS#11-KMS-Plugin von OpenBao läuft (vom Kit installiert und über seinen sha256 gepinnt), und die Anteile werden zu Recovery-Anteilen (op/ao `docs/md/openbao-hsm.md`).
- Raft-Snapshots werden von prot **verschlüsselt** gesichert, aber die Unseal-Schlüssel und Recovery-Schlüssel werden getrennt und offline aufbewahrt. Sonst wäre eine Wiederherstellung unmöglich.
- AO-Komponenten nutzen den Treiber `safe-drv-bao`. idra und idpr sollen ihre eigenen Secrets (Signaturschlüssel, Client-Secrets) über safe in OpenBao halten.

---

## 11. Phasen und Abnahmekriterien

- Die Kriterien des Designs; welche davon erfüllt sind, steht im Status der README, was offen ist, in [`plans.md`](plans.md).

### Phase 0: Kern
- `safe-core`, `-policy`, `-audit` existieren. Referenzen werden in einer AO-Komponente statt Konfigurationswerten aufgelöst.
- Bewertung der Crates festgehalten (OpenBao-/Vault-Client, KMIP, PKCS#11).
- Vom Gate der Flotte erzwungene Regel: keine nach Secrets aussehenden Werte in Konfigurationsdateien.

### Phase 1: OpenBao / Vault
- KV, dynamische Datenbank-Credentials (PostgreSQL, Oracle), Transit wrap/unwrap.
- Zertifikatsauthentifizierung mit FreeIPA-Zertifikaten; JWT-Authentifizierung mit idra-Tokens.
- OpenBao-Cluster läuft auf ao01–ao03.
- Ein prot-Backup-Job nutzt eine dynamische Credential, die am Job-Ende widerrufen wird.

### Phase 2: Umschlagverschlüsselung
- `safe-envelope`, integriert mit dem Paket-Schreiber und -Leser von pkgm (pack, unpack).
- Rotation und Rewrap getestet; Crypto-Shredding mit Genehmigung und Legal-Hold-Prüfung getestet.
- Wiederherstellung eines verschlüsselten Pakets nach KEK-Rotation getestet.

### Phase 3: Bank-Backends
- CyberArk-CCP- und Conjur-Treiber.
- KMIP-Treiber gegen mindestens einen kommerziellen Schlüsselmanager getestet (oder eine Testinstanz eines Herstellers), dazu PyKMIP in der CI.
- PKCS#11-Treiber gegen SoftHSM2 in der CI getestet.
- Manifest-Erzeugung für OpenBao, CyberArk und KMIP.

### Release-Gate
- Externer Penetrationstest und Code-Review von `safe-envelope` und den Treibern.
- Ein kryptografisches Design-Review von §5 durch einen unabhängigen Prüfer.

---

## 12. Testplan

| Ebene | Was |
|---|---|
| Unit | Parsen von Referenzen; Auswertung von Richtlinien; Umschlagformat (Known-Answer-Tests, Erkennung von Manipulation, Erkennung von Abschneiden); Nullung |
| Integration | OpenBao-Container; Open-Source-Container von Conjur; PyKMIP-Server; SoftHSM2 |
| Negativ / Sicherheit | falscher Principal, falsche Job-Art, fehlende Genehmigung, Vernichten unter Legal Hold, Wiederverwendung einer abgelaufenen Lease, Backend mitten im Job nicht verfügbar, Secret-Wert in Logs (Log-Scanner auf der Testausgabe) |
| Krypto | Wiederherstellung nach Rotation; Korrektheit des Rewrap; Crypto-Shredding macht das Paket unlesbar; Eindeutigkeit der Nonce über Chunks und Streams |
| HA | Ausfall des OpenBao-Leaders während eines Jobs; Lease-Erneuerung über ein Failover hinweg |

---

## 13. Offene Fragen

1. **Granularität der DEKs:** einer pro pkgm-Paket oder einer pro Container in einem Paket (erlaubt teilweises Crypto-Shredding)?
2. **Nur vom Kunden gehaltene Schlüssel:** Soll AO für Bank-Mandanten die Verschlüsselung mit einem von AO bereitgestellten KMS verweigern, damit die Bank immer den Wurzelschlüssel kontrolliert?
3. **CyberArk-Zugriffsmodus:** nur CCP oder auch der ältere Credential-Provider-Agent für Kunden, die ihn verlangen?
4. **Durchsetzung der Genehmigung:** nur in AO, oder backendseitiges Dual Control verlangen, wo verfügbar?
