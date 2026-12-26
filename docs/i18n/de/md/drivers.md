---
translated_from: {source: md/drivers.md, sha256: 4098452e487edd39be5040117d3213d1dc3a7cf95521970e9812313a390c06ad, lang: de}
---

# Treiber

Ein Treiber implementiert den Trait `SecretBackend` oder `KeyBackend` von `safe-core` für eine Backend-Art.
Eine Operation, die der Treiber nicht implementiert, antwortet „not supported“ (Exit 2); er täuscht nie Erfolg vor.

## 1. Wo jede Art steht

| Art | Crate | Ebenen | Status |
|---|---|---|---|
| `file` | `safe-drv-file` | Secrets: get, store | gebaut; nur Entwicklungs-Builds |
| `env` | `safe-drv-prvd` | Secrets: get | gebaut (alt `env:`) |
| `plain` | `safe-drv-prvd` | Secrets: get | gebaut (alt `file:`) |
| `vault-kv` | `safe-drv-prvd` | Secrets: get | gebaut (alt `vault:`, über `aoex-prvd secret read`) |
| `bao` | `safe-drv-bao` | Secrets: get, store, list, versions, lease (renew, revoke); Schlüssel: wrap, generate, rotate, destroy, versions | beide Ebenen gebaut, gegen OpenBao 2.7 nachgewiesen |
| `cyberark-ccp` | `safe-drv-cyberark-ccp` | Secrets: get, checkout | Phase 3 |
| `conjur` | `safe-drv-conjur` | Secrets: get | Phase 3 |
| `kmip` | `safe-drv-kmip` | Schlüssel: wrap, generate, rotate, destroy, versions | Phase 3 |
| `pkcs11` | `safe-drv-pkcs11` | Schlüssel: wrap, generate, destroy | Phase 3 |
| `azure`, `aws` | `safe-drv-azure`, `safe-drv-aws` | Secrets: get; Schlüssel: wrap, generate, rotate, versions | später |

`aoex safe show capabilities` zeigt dasselbe pro konfiguriertem Backend, für den laufenden Build.

## 2. Der Entwicklungstreiber (`file`)

- Ein Secret ist eine von `systemd-creds` verschlüsselte Datei: `safe://<id>/<path>#<field>` ist `<dir>/<path>/<field>.cred` (kein Feld: `value.cred`).
- `<dir>` ist die Einstellung `dir` des Backends, sonst `$AO_DATA/state/safe/file/<id>`.
- Verzeichnisse sind 0700, Dateien 0600, daneben geschrieben und an ihren Platz umbenannt.
- Als Nicht-root-Benutzer nutzt er `systemd-creds --user` (ein aus dem Host-Schlüssel und dem Benutzer abgeleiteter Schlüssel; systemd ≥ 256); als root den Host-Schlüssel (`--with-key=host`).
- TPM2-Bindung wird nicht genutzt: Auf ao01–ao03 meldet `systemd-analyze has-tpm2` `partial` (`-firmware -driver`), daher sind an TPM2 gebundene Credentials dort nicht verfügbar. Eine vom Host kopierte Credential bleibt unlesbar, weil der Host-Schlüssel zurückbleibt.
- Jede Credential bettet den Namen `safe-<sha256 of the canonical reference>` ein: Eine an den Platz einer anderen Referenz verschobene Datei wird beim Entschlüsseln abgewiesen.
- Der Wert geht über stdin an `systemd-creds` und kommt über dessen stdout zurück; nie auf argv, nie in der Umgebung.
- In Produktions-Builds abgewiesen: Ein Release-Build (`cargo build --release`, was `install bin` baut) verweigert das Öffnen des Treibers (Exit 3). Debug-Builds — Entwicklung und die Gate-Flotte — nutzen ihn.

## 3. Der OpenBao-Treiber (`bao`)

`safe-drv-bao` spricht die HTTP-API von OpenBao (`/v1/…`) mit dem Client der Flotte (`ureq`) auf AOs TLS-Provider (`fndn-tls`).
Er ist in jedem Build enthalten, Entwicklung und Produktion.

### 3.1 Was eine Referenz nennt

| Referenz | was | Operationen |
|---|---|---|
| `safe://<id>/<kv mount>/<path>#<field>` | ein Feld eines KV-v2-Secrets | get, probe, store, list, versions |
| `safe://<id>/<database mount>/creds/<role>[#<field>]` | ein dynamisches Datenbankkonto, pro Anfrage erzeugt | lease, renew, revoke |

- Das erste Segment des Pfads ist der Mount.
- `kv_mounts` nennt die KV-v2-Mounts (Standard `kv`, `secret`); `database_mounts` nennt die Database-Secrets-Engines (Standard `database`).
- Ein Pfad, dessen erstes Segment keines von beiden ist, wird als kein Mount des Backends abgewiesen (Exit 2).
- Eine KV-Referenz ohne Feld liest das Feld `value`.
- Ein Feld, das eine Zahl oder eine Struktur ist, wird als sein JSON-Text übergeben.
- Eine dynamische Credential mit einem Feld (`#username`, `#password`) ist dieses Feld; ohne eines ist sie beides als ein JSON-Objekt — eine Lease, ein Konto.
- `get` weist eine dynamische Credential ab: Sie wird geleast, von einem Nutzer gehalten und an dessen Ende widerrufen ([leases.md](leases.md)).
- `safe://<id>/<database mount>/creds/<role>` ist der ganze Pfad der Referenz: eine Rolle pro Referenz, kein tieferer Pfad.

### 3.2 KV v2

- `get` liest die aktuelle Version (`GET <mount>/data/<path>`); `BaoBackend::get_version` liest eine benannte.
- `store` schreibt ein Feld: Die anderen Felder der aktuellen Version werden behalten, das Schreiben ist eine neue Version, und es trägt die gelesene Version als Check-and-Set, sodass ein Schreiber dazwischen es abweist.
- `list` gibt die Namen direkt unter einem Pfad zurück (`<mount>/metadata/<path>?list=true`); ein Name, der auf `/` endet, ist ein Ordner.
- `versions` gibt jede Version zurück, mit dem Zeitpunkt, zu dem sie geschrieben wurde, ob sie gelöscht oder vernichtet ist und welche aktuell ist (`<mount>/metadata/<path>`).
- `list` und `versions` lesen nur Metadaten; die Operation der Richtlinie für beide ist `list`.
- Eine gelöschte aktuelle Version und ein fehlender Pfad sind beide „not found“ (Exit 1).

### 3.3 Die Anmeldung

| Einstellungen | Anmeldung |
|---|---|
| `token_file`, `token_env` oder `token_ref` | ein Token, das ein Betreiber konfiguriert hat |
| `role_id` (oder `role_id_file`, `role_id_env`) und `secret_id_file`, `secret_id_env` oder `secret_id_ref` | AppRole (`auth/<approle_mount>/login`, Mount-Standard `approle`) |

- Eine Credential der Anmeldung steht nie inline: `secret_id: <value>` und `token: <value>` werden abgewiesen.
- Ein `_ref` ist nur `env:NAME` oder `file:/path`: Die eigene Credential des Tresors kann nicht in dem Tresor liegen, den sie öffnet.
- Eine Dateiquelle muss Modus 0600 oder strenger haben (Regel von prvd).
- Die Anmeldung geschieht mit der ersten Anfrage; `show capabilities` fragt den Server nichts.
- Eine AppRole-Anmeldung liefert ein Token mit einer Lebensdauer: die Sitzung des Treibers, eine eigene Lease.
- Der Treiber erneuert seine Sitzung, sobald zwei Drittel ihrer Zeit verstrichen sind, und meldet sich erneut an, wenn die Erneuerung abgewiesen wird.
- Ein Kommando beendet seine eigene Sitzung, bevor es endet (`auth/token/revoke-self`), und ein verworfener Treiber tut dasselbe: Kein Token von AO überlebt den Prozess, der es erhalten hat.
- Ein konfiguriertes Token gehört dem Betreiber: Der Treiber erneuert oder widerruft es nie.
- OpenBao widerruft die Leases eines Tokens mit dem Token, daher hält ein Nutzer, der eine dynamische Credential hält, die Sitzung, die sie genommen hat ([leases.md](leases.md) §3).
- Zertifikats- und JWT-Anmeldungen (Design §6) sind nicht gebaut.

### 3.4 Der Transport

- `address` ist `https://host:port`; `http://` wird nur für eine Loopback-Adresse angenommen.
- Mit `ca_file` werden nur die Zertifikate dieser Datei vertraut: Eine private CA pinnt den Server.
- Ohne `ca_file` werden die öffentlichen Web-Wurzeln vertraut.
- TLS läuft auf `fndn-tls` (aws-lc-rs, der hybride Post-Quanten-Schlüsselaustausch zuerst angeboten).
- `namespace` wird mit jeder Anfrage als `X-Vault-Namespace` gesendet.
- `timeout` ist das Limit der ganzen Anfrage in Sekunden (Standard 15).

### 3.5 Fehler

| was | Antwort | Exit |
|---|---|---|
| OpenBao ist versiegelt | `OpenBao is sealed — nothing was read`, ein Backend-Fehler | 1 |
| die Richtlinie von OpenBao weist ab | `permission denied — the OpenBao policy of AO's login does not allow it` | 1 |
| die Anmeldung wird abgewiesen | `AppRole login at auth/<mount>: …` mit den Worten von OpenBao | 1 |
| das Zertifikat des Servers ist nicht von `ca_file` signiert | der Zertifikatsfehler des Transports | 1 |
| kein solcher Pfad oder kein solches Feld | not found | 1 |
| ein Pfad, der keinen Mount des Backends nennt | fehlerhafte Referenz | 2 |

- Ein Fehler nennt die Referenz, den HTTP-Status und die eigenen `errors`-Texte von OpenBao (bei 240 Zeichen abgeschnitten); nie Daten einer Antwort.
- Eine Antwort, die Werte enthält, wird im Speicher überschrieben, nachdem das Feld entnommen wurde.

### 3.6 Was nachgewiesen wurde, und wogegen

- `specs/test/e2e/openbao-e2e.sh` (das Szenario `openbao-live`) führt die Kommandozeile gegen OpenBao 2.7.3 in einem Container aus: Speicher auf Platte (integriertes Raft, ein Knoten), TLS mit einer Wegwerf-CA, initialisiert mit drei Schlüsselanteilen und mit zweien entsiegelt.
- Dort nachgewiesen: KV-v2-Schreiben, -Lesen, -Auflisten und -Versionen; AppRole- und Token-Anmeldungen; ein Namespace; eine falsche CA; eine falsche Secret-ID; die eigene Abweisung von OpenBao; ein versiegelter Server; die Database-Secrets-Engine auf PostgreSQL 16 (lease, renew, revoke — PostgreSQL selbst wird gefragt, ob das Konto weg ist).
- Mit dem Binary der Workflow-Engine (`AO_WFEN_BIN`) außerdem: Ein Schritt nimmt eine dynamische Credential, meldet sich damit bei PostgreSQL an, der Durchlauf erneuert sie, während der Schritt läuft, und das Konto und die Anmeldung sind weg, wenn der Schritt geendet hat.
- Die Unit-Tests und die Beispiele laufen gegen Stellvertreter (`lib/drv-bao/src/tests.rs`, `specs/example/fixtures/openbao-stand-in.py`).
- Nicht nachgewiesen: HashiCorp Vault (es teilt die API; kein Vault wurde gefragt), ein Cluster mit mehreren Knoten und ein Leader-Wechsel, andere Datenbank-Engines als PostgreSQL, KV Version 1.

### 3.7 Nicht gebaut

- Zertifikats- und JWT-Anmeldungen.
- Ein OpenBao auf den Knoten: Kein Knoten wird von safe installiert oder konfiguriert; wo OpenBao läuft und wer seine Unseal-Schlüssel hält, entscheidet der Bestand.

## 4. Der alte Treiber (`env`, `plain`, `vault-kv`)

- `safe-drv-prvd` umhüllt den Code von prvd; er fügt keinen zweiten Resolver hinzu.
- `env` liest eine Variable der Prozessumgebung (`prvd_conn::SecretRef::Env`).
- `plain` liest eine Datei mit Modus 0600 oder strenger, eine lockerere wird abgewiesen (`prvd_conn::read_secret_file`).
- `vault-kv` führt `aoex-prvd secret read --secret vault:<conn>/<path>#<field>` aus und nimmt den Wert aus dessen stdout, wie es die Credentials von wfen tun.
- Nur statische Credentials; Leases, Checkouts und Schlüssel sind Sache der Tresor-Treiber.

## 5. Die Schlüsselebene und fndn-crypto

- Ein Datenschlüssel im Speicher ist `safe_core::Dek`, eine Hülle um fndns `SymmetricKey` (beim Verwerfen genullt).
- Ein umhüllter Datenschlüssel ist `safe_core::WrappedDek`: Referenz und Version des KEK plus fndns `KeyEnvelope` — der Datensatz, den pkgms verschlüsselte Pakete (PKGM-1) bereits tragen.
- Die Umschlagverschlüsselung der Phase 2 (`safe-envelope`) baut auf fndns segmentiertem Stream-Format auf; safe fügt keinen zweiten Krypto-Stack hinzu.
- Der Treiber `bao` bedient die Schlüsselebene mit der Transit-Engine von OpenBao (§6); kein anderer Treiber der Schlüsselebene ist gebaut.

## 6. Prozesshärtung

`safe_core::hardening::harden_process()` setzt `RLIMIT_CORE` auf 0 und `PR_SET_DUMPABLE` auf 0: keine Core-Datei, kein ptrace-Anhängen durch denselben Benutzer, `/proc/<pid>/mem` für andere geschlossen.
Ein Worker, der einen Wert halten wird, ruft es zuerst auf; Kindprozesse erben beides.

## 6. Die Schlüsselebene von OpenBao (Transit)

- Ein Schlüsselverschlüsselungsschlüssel ist `safe://<backend>/<transit mount>/<name>`; der Mount ist einer der `key_mounts` des Backends (Standard `transit`, `kek`) oder liegt darunter.
- Er wird als `aes256-gcm96` erzeugt, nicht exportierbar und ohne Klartext-Backup: Er verlässt OpenBao nie.
- OpenBao gibt Datenschlüssel heraus, im Klartext (in einen sich nullenden Puffer) und umhüllt; ein umhüllter Datenschlüssel nennt die Version, die ihn umhüllt hat.
- Eine Rotation fügt eine Version hinzu: Neue Datenschlüssel werden darunter umhüllt, jede Version ab `min_decryption_version` von OpenBao entschlüsselt noch.
- Das Ende einer alten Version hebt `min_decryption_version` an: Sie entschlüsselt nichts mehr, ihr Material behält OpenBao.
- Das Ende wird verifiziert, indem OpenBao erneut gefragt wird.
- Das Vernichten des Materials beendeter Versionen (`trim`) ist im Treiber; kein Kommando ruft es auf.
- `aoex safe render manifest` schreibt die OpenBao-Richtlinie, die diese Operationen brauchen. OpenBao beurteilt eine Anfrage allein nach dem spezifischsten Pfad, daher trägt ein enger Pfad darin, was ein weiterer daneben gewährt.
- Ein Signaturschlüssel wird auf dieselbe Weise erzeugt; OpenBao signiert und gibt den öffentlichen Schlüssel heraus ([signing-keys.md](signing-keys.md)).
- Wie eine Rotation ausgeführt wird: [key-rotation.md](key-rotation.md).
- `specs/test/e2e/openbao-keys-e2e.sh` (das Szenario `openbao-keys-live`) weist es gegen OpenBao 2.7.3 in einem Container nach, mit der Richtlinie aus AOs eigenem Manifest und echten Konten für das Vier-Augen-Prinzip.
