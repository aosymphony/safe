---
translated_from: {source: md/drivers.md, sha256: da9b8ea07ce3d5c3137dfdf92e12867fa818fa891dfe95df027c3728b44176e5, lang: de}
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
| `vault-kv` | `safe-drv-prvd` | Secrets: get | gebaut (alt `vault:`, über `aoex-prvd secret read`), gegen HashiCorp Vault 2.2 nachgewiesen (§4) |
| `bao` | `safe-drv-bao` | Secrets: get, store, list, versions, lease (renew, revoke), rotate (eine statische Rolle); Schlüssel: wrap, generate, rotate, destroy, versions, sign | beide Ebenen gebaut, gegen OpenBao 2.7 nachgewiesen (ein Mitglied und ein Cluster aus drei) |
| `cyberark-ccp` | `safe-drv-cyberark-ccp` | Secrets: get, checkout | nicht gebaut (Phase 3) |
| `conjur` | `safe-drv-conjur` | Secrets: get | nicht gebaut (Phase 3) |
| `kmip` | `safe-drv-kmip` | Schlüssel: wrap, generate, rotate, destroy, versions | gebaut, gegen PyKMIP 0.11 nachgewiesen (§8) |
| `pkcs11` | `safe-drv-pkcs11` | Schlüssel: wrap, generate, rotate, destroy, versions, sign | gebaut, gegen SoftHSM2 2.6 nachgewiesen (§7) |
| `azure`, `aws` | `safe-drv-azure`, `safe-drv-aws` | Secrets: get; Schlüssel: wrap, generate, rotate, versions | nicht gebaut (später) |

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
| `safe://<id>/<database mount>/static-creds/<role>[#<field>]` | ein statisches Datenbank- oder Systemkonto, dessen Passwort OpenBao führt | get, probe, rotate (`rotate secret`) |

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
| `auth: jwt`, `jwt_role` und `jwt_file`, `jwt_env` oder `jwt_ref` | JWT/OIDC (`auth/<jwt_mount>/login`, Mount-Standard `jwt`): ein Token eines Identity-Providers (idra, Keycloak), von OpenBao gegen die Schlüssel des Providers und die Audience der Rolle geprüft |
| `auth: cert`, `client_cert_file`, `client_key_file`, `cert_role` (optional) | TLS-Zertifikat (`auth/<cert_mount>/login`, Mount-Standard `cert`): das Client-Zertifikat in jedem TLS-Handshake vorgelegt, nur `https://`-Adressen |

- Eine Credential der Anmeldung steht nie inline: `secret_id: <value>` und `token: <value>` werden abgewiesen.
- Ein `_ref` ist nur `env:NAME` oder `file:/path`: Die eigene Credential des Tresors kann nicht in dem Tresor liegen, den sie öffnet.
- Eine Dateiquelle muss Modus 0600 oder strenger haben (Regel von prvd).
- Die Anmeldung geschieht mit der ersten Anfrage; `show capabilities` fragt den Server nichts.
- Eine Anmeldung per AppRole, JWT oder Zertifikat liefert ein Token mit einer Lebensdauer: die Sitzung des Treibers, eine eigene Lease.
- Der Treiber erneuert seine Sitzung, sobald zwei Drittel ihrer Zeit verstrichen sind, und meldet sich erneut an, wenn die Erneuerung abgewiesen wird.
- Ein Kommando beendet seine eigene Sitzung, bevor es endet (`auth/token/revoke-self`), und ein verworfener Treiber tut dasselbe: Kein Token von AO überlebt den Prozess, der es erhalten hat.
- Ein konfiguriertes Token gehört dem Betreiber: Der Treiber erneuert oder widerruft es nie.
- OpenBao widerruft die Leases eines Tokens mit dem Token, daher hält ein Nutzer, der eine dynamische Credential hält, die Sitzung, die sie genommen hat ([leases.md](leases.md) §3).
- Der Client-Schlüssel einer Zertifikatsanmeldung wird aus einer Datei mit Modus 0600 oder strenger gelesen; eine JWT-Datei ebenso.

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
- `specs/test/e2e/openbao-auth-e2e.sh` (`openbao-auth-live`): JWT-Anmeldungen gegen eine an eine Audience gebundene Rolle (eine andere Audience, ein abgelaufenes Token und ein Token eines anderen Schlüssels abgewiesen) und Zertifikatsanmeldungen (ein Zertifikat einer anderen CA abgewiesen); das Token jeder Anmeldung von ihrem Kommando widerrufen.
- `specs/test/e2e/openbao-dbengines-e2e.sh` (`openbao-dbengines-live`): dynamische Konten von MySQL 8.4 und MariaDB 11 — geleast und sofort widerrufen, von einem Job gehalten, erneuert, nach Job widerrufen, eine zurückgelassene Lease vom Durchlauf widerrufen.
- `specs/test/e2e/openbao-rotation-e2e.sh` (`openbao-rotation-live`): eine statische Rolle auf PostgreSQL, von `rotate secret` rotiert — das neue Passwort meldet sich an, das alte weist PostgreSQL ab.
- `specs/test/e2e/openbao-ha-e2e.sh` (`openbao-ha-live`): drei Mitglieder (Raft, TLS); der Leader während eines Jobs gestoppt, Lease und Anmeldung des Jobs über den Wechsel hinweg durch ein Ausweichmitglied erneuert, sein Konto über den neuen Leader widerrufen, der alte Leader als Follower zurück.
- `specs/test/e2e/openbao-tofu-e2e.sh` (`openbao-tofu-live`): `render manifest --format tofu`, von OpenTofu angewendet; AO arbeitet unter der angewendeten Richtlinie, ein Pfad außerhalb wird abgewiesen.
- `specs/test/e2e/openbao-posture-e2e.sh` (`openbao-posture-live`): `check store` — die Befunde eines Speichers nach seiner Initialisierung (kein Audit-Gerät, das Root-Token lebt, eine Richtlinie, die jeden Pfad gewährt, ein exportierbarer Schlüssel, Alter aus Metadaten), eine Anmeldung mit minimalen Rechten, deren abgewiesene Prüfungen unbekannt sind, das Root-Token widerrufen und der Befund weg ([posture.md](posture.md)).
- Nicht nachgewiesen: dieser Treiber gegen HashiCorp Vault (es teilt die API; dort nachgewiesen ist der Treiber `vault-kv` aus §4), MongoDB (das Image von OpenBao 2.7.3 hat kein mongodb-database-plugin; das Skript führt es aus, wo das Plugin vorhanden ist), Oracle (sein Plugin gehört nicht zu OpenBao), KV Version 1, OpenBao auf ao01–ao03 (installiert, nicht initialisiert: Seine Initialisierung ist die Sitzung der Schlüsselhalter).

### 3.7 Nicht gebaut

- Anmeldungen über Kubernetes und Cloud-IAM.
- Die Installation eines OpenBao: safe installiert und konfiguriert keines (die eigenen Knoten von AO: das Knoten-Kit von op/ao); wo OpenBao läuft und wer seine Unseal-Schlüssel hält, entscheidet der Bestand.

## 4. Der alte Treiber (`env`, `plain`, `vault-kv`)

- `safe-drv-prvd` folgt den Regeln von prvd; er bindet keine Crate von prvd ein.
- `env` liest eine Variable der Prozessumgebung (`safe_core::legacy::read_env`).
- `plain` liest eine Datei mit Modus 0600 oder strenger, eine lockerere wird abgewiesen (`safe_core::legacy::read_secret_file`).
- `vault-kv` führt `aoex-prvd secret read --secret vault:<conn>/<path>#<field>` aus und nimmt den Wert aus dessen stdout, wie es die Credentials von wfen tun.
- `vault-kv` wurde gegen HashiCorp Vault 2.2.2 nachgewiesen, einen Entwicklungsserver auf dem Loopback: beide Formen der Referenz unter der Richtlinie gelesen, die `render manifest` schreibt; ein fehlendes Feld, ein fehlender Pfad und ein Pfad, den Vault abweist, sind Exit 1 (Szenario `vault-kv-live`).
- Nur statische Credentials; Leases, Checkouts und Schlüssel sind Sache der Tresor-Treiber.

## 5. Die Schlüsselebene und fndn-crypto

- Ein Datenschlüssel im Speicher ist `safe_core::Dek`, eine Hülle um fndns `SymmetricKey` (beim Verwerfen genullt).
- Ein umhüllter Datenschlüssel ist `safe_core::WrappedDek`: Referenz und Version des KEK plus fndns `KeyEnvelope` — der Datensatz, den pkgms verschlüsselte Pakete (PKGM-1) bereits tragen.
- Die Umschlagverschlüsselung einer Datei (`safe-envelope`, [envelope.md](envelope.md)) baut auf fndns segmentiertem Stream-Format auf; safe fügt keinen zweiten Krypto-Stack hinzu.
- Die Schlüsselebene bedienen die Transit-Engine von OpenBao (`bao`, §6), ein PKCS#11-Token (`pkcs11`, §7) und ein KMIP-Schlüsselmanager (`kmip`, §8).

## 6. Die Schlüsselebene von OpenBao (Transit)

- Ein Schlüsselverschlüsselungsschlüssel ist `safe://<backend>/<transit mount>/<name>`; der Mount ist einer der `key_mounts` des Backends (Standard `transit`, `kek`) oder liegt darunter.
- Er wird als `aes256-gcm96` erzeugt, nicht exportierbar und ohne Klartext-Backup: Er verlässt OpenBao nie.
- OpenBao gibt Datenschlüssel heraus, im Klartext (in einen sich nullenden Puffer) und umhüllt; ein umhüllter Datenschlüssel nennt die Version, die ihn umhüllt hat.
- Eine Rotation fügt eine Version hinzu: Neue Datenschlüssel werden darunter umhüllt, jede Version ab `min_decryption_version` von OpenBao entschlüsselt noch.
- Das Ende einer alten Version hebt `min_decryption_version` an: Sie entschlüsselt nichts mehr, ihr Material behält OpenBao.
- Das Ende wird verifiziert, indem OpenBao erneut gefragt wird.
- Das Vernichten des Materials beendeter Versionen (`trim`) ist `aoex safe delete key` (Crypto-Shredding: ein Ticket, das Vier-Augen-Prinzip auf einem Produktions-Backend, AOs Richtlinie, die Legal-Hold-Prüfung — [key-rotation.md](key-rotation.md)).
- `aoex safe render manifest` schreibt die OpenBao-Richtlinie, die diese Operationen brauchen. OpenBao beurteilt eine Anfrage allein nach dem spezifischsten Pfad, daher trägt ein enger Pfad darin, was ein weiterer daneben gewährt.
- Ein Signaturschlüssel wird auf dieselbe Weise erzeugt; OpenBao signiert und gibt den öffentlichen Schlüssel heraus ([signing-keys.md](signing-keys.md)).
- Wie eine Rotation ausgeführt wird: [key-rotation.md](key-rotation.md).
- `specs/test/e2e/openbao-keys-e2e.sh` (das Szenario `openbao-keys-live`) weist es gegen OpenBao 2.7.3 in einem Container nach, mit der Richtlinie aus AOs eigenem Manifest und echten Konten für das Vier-Augen-Prinzip.

## 7. Die Schlüsselebene auf einem PKCS#11-Token (`pkcs11`)

- Ein Backend nennt das Modul des Tokens (`module`), sein Label (`token`) und wo seine Benutzer-PIN steht (`pin_file` oder `pin_env`); die PIN wird dem Modul übergeben und verworfen.
- Ein Token, dessen Benutzer-PIN GESPERRT ist oder nur noch EINEN Versuch hat, wird ohne Anmeldung abgewiesen.
- Ein Schlüsselverschlüsselungsschlüssel ist ein geheimer AES-256-Schlüssel, auf dem Token erzeugt: Token-Objekt, privat, sensibel, nicht extrahierbar; jede Version ein Objekt mit dem Label `ao-safe:<name>` und der `CKA_ID` `v<N>`.
- Einen Datenschlüssel erzeugt AO; umhüllt wird er auf dem Token mit AES-GCM (`C_Encrypt`, ein 96-Bit-IV vom Token, Referenz und Version als zusätzliche Daten) und dort entschlüsselt (`C_Decrypt`).
- Eine Rotation erzeugt die nächste Version; jede Version, deren `CKA_DECRYPT` wahr ist, entschlüsselt — die Überlappung.
- `end key` setzt `CKA_DECRYPT` und `CKA_ENCRYPT` auf falsch und fragt das Token erneut; `delete key` vernichtet die Objekte (`C_DestroyObject`) beendeter Versionen, nie die neueste.
- Ein Signaturschlüssel ist ein auf dem Token erzeugtes Schlüsselpaar (EC P-256, P-384, RSA 2048–4096; die private Hälfte sensibel und nicht extrahierbar); AO hasht, das Token signiert; die öffentliche Hälfte wird als PEM gelesen. Ein Signaturschlüssel wird nicht rotiert: Es wird ein anderer Schlüssel erzeugt.
- `lib/drv-pkcs11/tests/softhsm.rs` weist es gegen SoftHSM2 2.6 nach (`AO_SAFE_SOFTHSM_MODULE`, `AO_SAFE_SOFTHSM_UTIL`): erzeugen, umhüllen, entschlüsseln, mit Überlappung rotieren, beenden, vernichten; ECDSA- und RSA-Signaturen, von openssl geprüft.
- Nicht gegen ein Hardware-Token nachgewiesen.

## 8. Die Schlüsselebene in einem KMIP-Schlüsselmanager (`kmip`)

- Ein Backend nennt den Schlüsselmanager (`address: host:5696`), die CA, die sein Zertifikat signiert hat (`ca_file`, der einzige Vertrauensanker), und AOs Client-Zertifikat und -Schlüssel (`client_cert_file`, `client_key_file`, 0600 oder strenger); KMIP 1.4 über gegenseitiges TLS auf `fndn-tls`.
- Ein Schlüsselverschlüsselungsschlüssel ist je Version ein symmetrischer AES-256-Schlüssel, dort erzeugt (`Create`, Verwendung Encrypt und Decrypt, kein Export) und aktiviert; benannt `ao-safe:<name>` und `ao-safe:<name>#v<N>`.
- Einen Datenschlüssel erzeugt AO; umhüllt wird er dort mit AES-GCM (`Encrypt`, ein 96-Bit-IV, Referenz und Version als authentifizierte zusätzliche Daten, ein 128-Bit-Tag) und dort entschlüsselt (`Decrypt`). Der Treiber ruft `Get` nie auf; auch die Operationsrichtlinie des Schlüsselmanagers sollte es dem Zertifikat von AO verweigern.
- `end key` widerruft die Versionen vor einer (Grund: Einstellung des Betriebs): Der Schlüsselmanager behält sie, deaktiviert, und entschlüsselt nichts mit ihnen; `delete key` vernichtet sie (`Destroy`), nie die neueste.
- Signaturschlüssel werden auf einem kmip-Backend nicht erzeugt.
- `lib/drv-kmip/tests/pykmip.rs` weist es gegen PyKMIP 0.11 nach (`AO_SAFE_PYKMIP_PYTHON`): erzeugen, umhüllen, entschlüsseln, ein geänderter Geheimtext abgewiesen, mit Überlappung rotieren, neu umhüllen, beenden, vernichten, ein Client-Zertifikat einer anderen CA abgewiesen.
- Nicht gegen einen kommerziellen Schlüsselmanager oder die KMIP-Clientseite eines Speichersystems nachgewiesen.

## 9. Prozesshärtung

Gebaut, nicht in Gebrauch: Noch kein Programm von AO ruft sie auf, daher ist heute kein Prozess von AO so gehärtet.
`safe_core::hardening::harden_process()` setzt im aufrufenden Prozess `RLIMIT_CORE` auf 0 und `PR_SET_DUMPABLE` auf 0: keine Core-Datei, kein ptrace-Anhängen durch denselben Benutzer, `/proc/<pid>/mem` für andere geschlossen.
Ein Worker, der einen Wert halten wird, soll es zuerst aufrufen; Kindprozesse erben das Limit.
