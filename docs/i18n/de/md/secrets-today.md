---
translated_from: {source: md/secrets-today.md, sha256: dc408415535b7b5ce800a7c27f9e057de0f86e40c2614d1b9a0fd6570c74e88a, lang: de}
---

# Wie AO Secrets heute hält und wie safe sie übernimmt

Gelesen aus dem Code und den Installationsskripten, nie aus einer Secret-Datei.
Der Speicher auf den eigenen Knoten von AO ist installiert und nicht initialisiert: Bis seine Schlüsselhalter ihn initialisieren, ist jedes Secret unten eine Datei.

## 1. Die eigenen Secrets von AO

| Secret | Wo | geschrieben von | gelesen von |
|---|---|---|---|
| der Sitzungsschlüssel (HMAC der Sitzungstoken von AO) | `$AO_DATA/ao/session.key` (0600) | op/usrl `load_or_create_key` (`lib/src/lib.rs`) | der Sitzungsprüfung jeder Familie |
| der Zugriffsschlüssel (Schritt-Token `AO_ACCESS_TOKEN`) | `$AO_DATA/ao/access.key` (32 Bytes, 0600) | clap `command_spec::access_token` | der Schritt-Token-Prüfung jeder Familie |
| Dienstkonto-Schlüssel (`wfen`, `review`, familienlokal `<fam>@<name>`) | `$AO_DATA/ao/service/<name>.key` (0600 in 0700, daneben geschrieben und umbenannt) | op/usrl `write_service_key` (`aoex usrm create service-account`) | der Engine, die als `AO_WFEN_ENGINE_SERVICE_ACCOUNT` handelt |
| der Client-CA-Schlüssel des Bestands | `$AO_DATA/ao/tls/client-ca.key` (0600) | dem lokalen CA-Aussteller von cert, `cert-localca` (vom guip-Daemon aufgerufen) | cert-localca, das die Client-Zertifikate des guip-Daemons ausstellt |
| der TLS-Schlüssel des guip-Daemons | `$AO_DATA/<fam>/guip/tls/self.key` (`AO_GUIP_TLS=self`) oder die Datei, die `AO_GUIP_TLS_KEY` nennt (`AO_GUIP_TLS=file`) | dem guip-Daemon | dem guip-Daemon |
| der Knotenschlüssel des Bestands | `<estate store>/node.key` (0600; der Store ist `$AO_DATA/cephfs/estate` oder `AO_ESTATE_STORE`) | vvft `add node` | den GUI-Daemons (ein signierter Aufruf eines Knotens an einen Nachbarn) |
| das JWT-Secret von ctpl | `$AO_DATA/ctpl/jwt.secret` (0600), `CTPL_JWT_SECRET_FILE` oder `CTPL_JWT_SECRET` | ctpl | ctpl |
| Client-Secrets der Identity-Provider | `$AO_HOME/config/secrets/keycloak/<client>` (0600 in 0700), in `identity.yaml` genannt als `client_secret_file`, `admin_client_secret_file` | `keycloak-node.sh` | den OIDC- und Keycloak-Providern von op/usrl |
| die Zugangsdaten-Dateien der Familien | `$AO_HOME/config/ao/access.env`, `config/ai/keys.env`, `config/wfen/api-keys.json`, `config/ntfr/smtp.secret`, `config/disc/<name>.pass`, `config/vcft/credentials/`, `config/vvft/credentials/` (mit einem Bestands-Store dessen `vvft/credentials/`) … — die Einträge `kind: secret` von op/ao `specs/install/node-secrets.yaml` (0600) | dem Betreiber, der Familie | der Familie |
| Umgebungsdateien | `$AO_HOME/config/ao.env`, `wfen.env`, `wlen.env`, `guip.env` — Einstellungen, kein Secret (op/ao `specs/install/node-secrets.yaml`: `kind: config`, 0644) | dem Installer, cfgs | dem `aoex`-Dispatcher, den Diensten |

## 2. Secrets fremder Systeme

| Was | wie es referenziert wird | aufgelöst von |
|---|---|---|
| wfen-Zugangsdaten | `$AO_HOME/config/wfen/credentials/<name>.yaml` mit `ref: env:… · file:… · vault:<conn>/<path>#<field>`; je Schritt in ein privates 0700-Verzeichnis aufgelöst, in der Ausgabe geschwärzt | wfen `lib/core/src/credentials.rs`; `vault:` über `aoex-prvd secret read` |
| Verbindungs-Secrets | `$AO_HOME/config/connections/<type>/<name>.yaml` (oder die einer Familie), Secret-Felder nur als `<field>_file`, `<field>_env`, `<field>_ref` | prvd-conn; ein Inline-Secret wird abgelehnt |
| Vault KV v2 | die `vault`-Verbindung von prvd (Token oder AppRole) | prvd-conn `vault.rs` |
| Schlüssel zur Paketverschlüsselung | `pkgm … --encryption-key` / `AO_ENCRYPTION_KEY`: `keyfile:PATH`, `vault-transit:KEY`, `vault-kv:PATH` | die Schlüssel-Provider von fndn-crypto |

## 3. Knotendienste (op/ao fleet/nodes/install)

| Skript | Secrets | Wo |
|---|---|---|
| `keycloak-node.sh` | Admin- und Datenbankpasswörter von Keycloak, die Client-Secrets (`ao-fleet`, `ao-sync`, `pomerium`), das Break-Glass-Passwort und der Authenticator von AO, der CA-Schlüssel des Knotens | `/root/keycloak/` (`KC_SECRETS`, 0600, root); an die Container als podman-Secrets übergeben (`kc-db-password`, `kc-admin-password`, `kc-tls-key`); die zwei Client-Secrets nach `$AO_HOME/config/secrets/keycloak/` kopiert |
| `public-access-node.sh` | das Cookie-Secret, das Shared Secret und das IdP-Client-Secret von Pomerium | `/etc/credstore/pomerium/` (root, 0600), dem Dienst von systemd per `LoadCredential=` übergeben (SELinux hindert `LoadCredential` daran, `/root` zu lesen) |
| `rustfs-node.sh` | Access Key und Secret Key des RustFS-Clusters | `/etc/rustfs/access-key`, `/etc/rustfs/secret-key` (0400, Benutzer rustfs), `RUSTFS_SECRET_KEY_FILE` |
| `keycloak-cluster.sh` (keycloak-cluster) | die Passwörter und Schlüssel des Keycloak-Clusters; den CA-Schlüssel nur auf dem Seed-Knoten | `/root/kc-cluster/` (`KEYCLOAK_SECRETS`, 0600, root) |
| `apps-db.sh`, `wikijs-cluster.sh` | die Passwörter und die CA der Apps-Datenbank, das Admin-Passwort und den API-Schlüssel von Wiki.js | `/root/apps-db/` (`APPS_SECRETS`, 0600, root) |
| `openbao-init.sh`, `openbao-node.sh` | die Unseal-Key-Anteile, bis ihre Halter sie übernehmen, die Betreiber-Anmeldung, ein Root-Token, solange eines ausgegeben ist; den TLS-Schlüssel jedes Mitglieds; die AppRole-Anmeldungen von AO auf dem Knoten | `/root/openbao-init/` (die Anteile, 0600, das Verzeichnis 0700), `/root/openbao/` (0600, root), `/etc/openbao.d/tls/` (root:openbao 0640); `$AO_HOME/config/secrets/openbao/<name>-id` (0600, der Eigentümer der Anwendung) und der Snapshot-Schlüssel `$AO_HOME/config/secrets/openbao-backup.key` (op/ao `docs/md/openbao.md`) |

All dies sind Klartextdateien, geschützt durch Modus und Eigentümer; `/etc/credstore` wird als einfaches Verzeichnis genutzt, nicht mit verschlüsselten Credentials.

## 4. Wie safe sie übernimmt

Jede Zeile ist ein Schritt; ein Schritt ändert die Familie, die in ihm genannt ist.

### 4.1 Bevor der Speicher initialisiert ist

- Jede Altreferenz (`env:`, `file:`, `vault:`) ist eine Schreibweise einer safe-Referenz und wird nach den Regeln von prvd aufgelöst (`safe-drv-prvd`: eine Datei und eine Variable über `legacy` von safe-core, ein Vault-Feld über das Binary `aoex-prvd` — safe linkt kein Crate von prvd) — [references.md](references.md) §2.
- Noch ist nichts umgezogen: Die Dateien aus §1–§3 sind, wo sie sind.
- `aoex safe test ref` prüft jede der Altreferenzen und zeichnet die Prüfung auf.

### 4.2 Mit OpenBao (Phase 1)

- Der Treiber dafür ist gebaut (`safe-drv-bao`, [drivers.md](drivers.md) §3); er nennt zuerst das Mitglied seines Knotens und danach die anderen Mitglieder (`fallback_addresses`).
- Der Cluster auf ao01–ao03 ist installiert; initialisiert und gesichert wird er vom Knoten-Kit von op/ao (`fleet/nodes/install/openbao-*.sh`, op/ao `docs/md/openbao.md`): drei Raft-Mitglieder, Shamir 3 aus 5 mit fünf Haltern, das Root-Token nach dem Bootstrap widerrufen.
- Er ist das Backend `bao`; die eigenen Secrets von AO ziehen mit `aoex safe move secrets` unter `safe://bao/kv/ao/…` um ([moves.md](moves.md)): Was ein Verbraucher per Referenz liest, zieht um, der Rest wird zurückgehalten, bis seine Familie eine Referenz liest.
- Eine Familie liest ihr eigenes Secret über den Resolver von safe, `aoex-safe resolve ref --reference <reference> --family <family>` (Richtlinie `get`, auditiert, der Wert über eine Pipe) — [moves.md](moves.md) §5.
- Dienstkonto-Schlüssel: `$AO_DATA/ao/service/<name>.key` → `safe://bao/kv/ao/service/<name>#key`, benannt durch `service/<name>.key.ref`; die Engine liest ihn, wenn sie ihre Dienstsitzung aufnimmt (auditiert); ein Schlüssel im Store wird dort rotiert.
- Sitzungs- und Zugriffsschlüssel: `safe://bao/kv/ao/user/session#key`, `…/user/access#key` (base64), benannt durch `session.key.ref` und `access.key.ref`; der Zugriffsschlüssel zieht nur um, wenn er genannt wird (`--kind access-key`: Jeder Prozess, der Token prüft, würde sich am Store anmelden — [moves.md](moves.md) §1); er wird einmal beim Start eines Prozesses in den Speicher geladen (eine Prüfung wartet nie auf den Vault); ein Store, der beim Start nicht antworten kann, ist eine Ablehnung — kein anderer Schlüssel, keiner angelegt —, und die Datei wird nur dort gelesen, wo die Referenzdatei sie als Rückfall nennt; eine Rotation führt den alten Schlüssel (`previous:`), bis seine Token ablaufen.
- Client-Secrets der Identität: `identity.yaml` und die Identity-Provider-Verbindungen nehmen `client_secret_ref: safe://bao/kv/ao/idp/ao-fleet#client_secret` (und `admin_client_secret_ref`) neben `client_secret_file`; `keycloak-node.sh` schreibt die erzeugten Secrets weiterhin nach `/root/keycloak/` (nicht gebaut: sie nach OpenBao zu schreiben).
- Das JWT-Secret von ctpl: `safe://bao/kv/ao/ctpl#jwt`, benannt durch `$AO_DATA/ctpl/jwt.secret.ref`, beim Start des Servers gelesen (ein Store, der nicht antworten kann, verhindert den Start).
- Das Break-Glass-Passwort und der Authenticator bleiben offline und außerhalb von OpenBao: Break-Glass muss funktionieren, während OpenBao ausgefallen ist.
- wfen-Zugangsdaten und das `env:` eines Schritts nehmen `safe://bao/…`-Referenzen so, wie sie heute jede `safe://`-Referenz nehmen ([references.md](references.md) §3); `vault:` funktioniert weiter, als dieselbe Referenz.
- Verbindungsdateien von prvd akzeptieren eine safe-Referenz in `<field>_ref` (`password_ref: safe://bao/kv/ao/connections/<type>/<name>#password`).
- Die Plattform-Zugangsdaten von vvft ziehen Zeile für Zeile um: vvft liest `<KEY>_ref=safe://…` in der `.env` einer Plattform ([moves.md](moves.md) §6).

### 4.3 Bootstrap-Material auf den Knoten

- Das eine Credential, das OpenBao erreicht (Entwurf §6), ist knotenlokales Bootstrap-Material; bis FreeIPA Client-Zertifikate ausstellt, ist es eine AppRole-Secret-ID: eine Rolle je Knoten (`ao-node-<node>`, gebunden an seine Adresse und das Loopback), die Secret-ID verpackt übergeben (einmalig verwendbar) und auf dem Knoten nach `$AO_HOME/config/secrets/openbao/secret-id` entpackt (0600, der Eigentümer der Anwendung).
- Als Nächstes wird es als systemd-Credential gehalten, verschlüsselt mit dem Host-Schlüssel: `systemd-creds encrypt` nach `/etc/credstore.encrypted/`, den Units per `LoadCredentialEncrypted=` übergeben — die Kommandozeile (`aoex` als Eigentümer der Anwendung) braucht dann einen eigenen Weg zur Anmeldung.
- Eine TPM2-Bindung ist auf ao01–ao03 nicht verfügbar (`systemd-analyze has-tpm2`: `partial`); die Verschlüsselung mit dem Host-Schlüssel hält eine kopierte Datei außerhalb des Knotens unlesbar.
- Die Secrets von Pomerium in `/etc/credstore/pomerium/` ziehen auf demselben Weg in verschlüsselte Credentials um (`LoadCredentialEncrypted=`).
- Die Schlüssel von RustFS ziehen nach OpenBao um (`safe://bao/kv/ao/rustfs#secret-key`) und erreichen den Dienst als verschlüsseltes Credential.

### 4.4 Schlüssel (Phase 2)

- Nicht gebaut: `pkgm --encryption-key` nimmt eine Schlüsselreferenz (`safe://bao/transit/keys/<name>`, `safe://kmip/kek/<tenant>/<retention>`); der verpackte Datenschlüssel bleibt der `KeyEnvelope` von fndn im Paket.
- Die Provider-Angaben `vault-transit:KEY` und `vault-kv:PATH` von fndn werden dann weiter akzeptiert und auf dieselben Schlüsselreferenzen abgebildet.

## 5. Das Inventar: `aoex safe list secrets`

`aoex safe list secrets` ohne Referenz listet jedes Secret aus §1–§3, das auf diesem Knoten und im Bestands-Store gefunden wird, je eine Zeile ([commands.md](commands.md)); das Fenster „Secrets“ der GUI zeigt dieselbe Tabelle.

- NUR METADATEN: Eine Secret-Datei wird per stat gelesen (Eigentümer, Modus, mtime) und ein Verzeichnis gelistet — nie geöffnet; kein Wert, keine Länge, kein Hash wird gelesen.
- Die Konfigurationsdateien, die Referenzen halten, werden gelesen: die Verbindungsdateien (`config/connections/<type>/`, `config/<family>/connections/<type>/`, jedes `<field>_ref` sowie jedes `<field>_file` und `<field>_env` eines Secret-Felds), die wfen-Zugangsdaten (`ref:`), `identity.yaml` (`client_secret_file` …), die `backends.yaml` von safe und das Audit von safe (der letzte Zugriff).
- Eine Referenz auf eine Datei, die der Katalog schon führt, ist eine Zeile: Die Referenz steht in ihrer Notiz.
- Secrets aus §3, die root hält, werden wie deklariert gelistet, Prüfung `root-held (not readable by AO)`; per stat gelesen wird nur, was das Konto lesen darf, nie über sudo.
- Die Prüfungen: `ok` · `too open` (ein Modus weiter als 0600 — die Lizenz 0640 —, ein Verzeichnis weiter als 0700 oder ein privates Verzeichnis — `ao/service/`, `config/secrets/` — weiter als 0700) · `missing` (der Sitzungs- oder der Zugriffsschlüssel fehlt, während `$AO_DATA` vorhanden ist) · `dangling reference` (ihre Datei ist nicht da, sie nennt kein Backend, oder sie ist keine Referenz) · `root-held (not readable by AO)` · `not checked` (eine Umgebungsvariable, die diese Shell nicht hat, eine Vault- oder OpenBao-Referenz — kein Backend wird gefragt).
- Der Katalog ist `CATALOGUE` in `cli/src/inventory.rs`; eine neue Secret-Datei, die eine Familie liest, wird dort und in op/ao `specs/install/node-secrets.yaml` hinzugefügt.
- Nur lesend: Nichts wird geschrieben und nichts im Audit von safe aufgezeichnet.
