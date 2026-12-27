---
translated_from: {source: md/moves.md, sha256: ecdd457ae59cea48394be23b480d085092de35a62bc945f985bb8490d04f0d53, lang: de}
---

# AOs Secrets in den Speicher verschieben

`aoex safe move secrets` übernimmt AOs Datei-Secrets ([secrets-today.md](secrets-today.md) §1–§2) in den Secret-Speicher des Bestands und schreibt die Konfiguration, die jede Datei nennt, so um, dass sie stattdessen die Referenz nennt.
Der Speicher auf ao01–ao03 ist OpenBao (op/ao `docs/md/openbao.md`); das Ziel ist `safe://bao/kv/ao`, sofern `--to` nichts anderes sagt.

## 1. Der Plan

Für den Plan wird kein Wert gelesen; keiner wird je gezeigt.
Jedes unter `$AO_HOME` und `$AO_DATA` (oder `--home`, `--data-root`) gefundene Secret erhält ein Urteil:

| Urteil | Bedeutung |
|---|---|
| `move` | sein Nutzer liest eine Referenz der Art des Speichers: Es wird verschoben |
| `held` | sein Nutzer liest es nur über den Pfad oder nimmt noch keine Referenz dieser Art: Es bleibt eine Datei; die Zeile nennt die Änderung, die es verschiebt |
| `stays` | es darf nicht verschoben werden |
| `moved` | seine Konfiguration nennt bereits den Speicher |

| Art | gefunden in | Nutzer | Referenz | was der Nutzer danach liest | Urteil |
|---|---|---|---|---|---|
| `wfen-credential` | `$AO_HOME/config/wfen/credentials/<name>.yaml`, `ref: file:…` | wfen | `…/wfen/credentials/<name>#value` | `ref: safe://…` | move |
| `connection-secret` | `$AO_HOME/config/[<family>/]connections/<type>/<name>.yaml`, `<field>_file:` oder `<field>_ref: file:<path>` (die ACME-Verbindung von ClouDNS) | prvd-conn (und op/usrm für seine Identity-Provider-Verbindungen) | `…/connections/<type>/<name>#<field>` | `<field>_ref: safe://…` | move |
| `idp-client-secret` | `identity.yaml` (`$AO_DATA/ao`, `$AO_HOME/config`), `client_secret_file:`, `admin_client_secret_file:` | op/usrm | `…/idp/<client>#client_secret` | `client_secret_ref: safe://…` | move |
| `service-key` | `$AO_DATA/ao/service/<name>.key` | op/usrm (die Engine, die ihre Dienstsitzung nimmt) | `…/service/<name>#key` | `service/<name>.key.ref` | move |
| `session-key` | `$AO_DATA/ao/session.key` | die Sitzungsprüfung jeder Familie | `…/user/session#key` (base64) | `session.key.ref` — beim Start geladen | move |
| `access-key` | `$AO_DATA/ao/access.key` | die Schritt-Token-Prüfung jeder Familie | `…/user/access#key` (base64) | `access.key.ref` — beim Start jedes Prozesses geladen | held, sofern nicht benannt: `--kind access-key` (die Kosten unten) |
| `ctpl-jwt-secret` | `$AO_DATA/ctpl/jwt.secret` | ctpl | `…/ctpl#jwt` | `jwt.secret.ref` — beim Start geladen | move |
| `platform-credentials` | `$AO_HOME/config/vvft/credentials/<host>_<port>.env`, im Bestandsspeicher `$AO_DATA/cephfs/estate/vvft/credentials/<host>_<port>.env` — jede `PASSWORD=`- und `TOKEN=`-Zeile | vvft | `…/vvft/credentials/<host>_<port>#<KEY>` | `<KEY>_ref=safe://…` auf der Zeile selbst (§6) | move |
| `ai-key` | `$AO_HOME/config/ai/keys.env` (die des Hosts), `$AO_HOME/config/ai/users/<account>/keys.env` — jede Schlüsselzeile (`…_API_KEY`, `…_TOKEN`) | guip (die KI-Provider) | `…/ai/host#<VAR>`, `…/ai/users/<account>#<VAR>` | `<VAR>_ref=safe://…` auf der Zeile selbst, bei jeder Nutzung gelesen (fünf Minuten behalten) | move; der `ANTHROPIC_API_KEY` des Hosts held: Der Docs-Übersetzer liest ihn auch als Wert |
| `docs-secret` | `$AO_HOME/config/docs/confluence.env` (ihre Secret-Zeilen: `CONFLUENCE_TOKEN`), `$AO_HOME/config/docs/wikijs/api-key.txt` | die Wiki-Synchronisation der Docs-Werkzeuge; die Token-Probe von hlth | `…/docs/confluence#<KEY>`, `…/docs/wikijs#api-key` | `<KEY>_ref=safe://…` auf der Zeile; `api-key.txt.ref` | move; eine Secret-Zeile von `docs.env` (Shell-Einstellungen) held |
| `provider-credential` | `$AO_HOME/config/prot/ontap/<cluster>.password` (prots ONTAP-Konten), `$AO_HOME/config/<family>/providers/<provider>/<name>.password` (vvfts ontap-sim: `admin`, `aoprot`) | prot (das Standardpasswort des Kontos); das Provider-Rezept der Familie (`ontap-sim-vm.sh setup`) | `…/prot/ontap/<cluster>#password`, `…/<family>/providers/<provider>/<name>#password` | `<name>.password.ref`, als die Familie über den Resolver von safe aufgelöst | move |
| `estate-node-key` | `node.key` des Bestandsspeichers (`AO_ESTATE_STORE`, sonst `$AO_DATA/cephfs/estate`) | vvft und die guip-Daemons (ein Aufruf an einen Nachbarknoten wird damit signiert) | `…/estate#node-key` | `node.key.ref` — einmal pro Prozess geladen | move: Die GUI-Daemons jedes Knotens und vvft müssen zuerst die Referenz lesen (§8) |
| `arti-read-token` | `$AO_HOME/config/arti/read-token` (`arti-node.sh token`) | vvft (der Abruf einer `arti:`-Image-Quelle) | `…/arti#read-token` | `read-token.ref`, bei jedem Abruf gelesen | move; die dnf-Repository-Dateien behalten ihre eigene Kopie (die von root, aus `arti-node.sh dnf`) |
| `openbao-login` | `$AO_HOME/config/secrets/openbao/*-id` | der bao-Treiber von safe | — | — | stays: Die eigene Anmeldung des Speichers muss stehen, bevor der Speicher gelesen werden kann; vom OpenBao-Kit rotiert |
| `backup-key` | `$AO_HOME/config/secrets/openbao-backup.key` | openbao-snapshot.sh | — | — | stays: Eine Wiederherstellung braucht ihn, während der Speicher weg ist (auch offline aufbewahrt) |
| `tls-key` | `$AO_DATA/ao/tls/client-ca.key`, `$AO_DATA/<family>/guip/tls/*.key` | der TLS-Stack | — | — | stays: geht zu FreeIPA/certmonger, nicht in einen KV-Speicher |
| `break-glass` | `$AO_DATA/ao/break-glass*` | die Break-Glass-Anmeldung von op/usrm | — | — | stays: Sie muss funktionieren, während der Speicher ausgefallen ist |

- Eine Art ist `move`, wenn ihr Nutzer `safe://`-Referenzen der Art des Speichers liest: Die Tabelle in `cli/src/moves.rs` (`KINDS`) ändert sich mit der Änderung dieser Familie.
- `env:`-Credentials haben keine Datei und werden nicht gelistet.
- DIE KOSTEN DES ZUGRIFFSSCHLÜSSELS: Der Zugriffsschlüssel wird von jedem aoex-Prozess geladen, der ein Schritt-Token prüft — dem Dispatcher und jedem Familienkommando, für jeden Schritt jedes Laufs. Verschoben, startet jeder solche Prozess einmal den Resolver von safe: eine AppRole-Anmeldung bei OpenBao, ein Lesevorgang, eine Zeile im Audit von safe (ein Ende-zu-Ende-Lauf der Verschiebungsreise schrieb etwa hundert Audit-Zeilen). Ein Speicher, der nicht antworten kann, lässt diese Prüfungen ohne Schlüssel (sie schlagen geschlossen fehl). Deshalb hält der Plan ihn zurück (`held`, mit diesem Grund), sofern er nicht benannt wird — `--kind access-key` —, und der Plan und der Lauf sagen dann `WARNING: the access key moves …`. Der Sitzungsschlüssel wird von der Kontenebene und den GUI-Daemons geladen, weit weniger Prozessen; er wird standardmäßig verschoben.
- Ein über seinen Pfad gelesener Schlüssel erhält eine REFERENZDATEI daneben, `<key>.ref` (0600): `ref: <reference>`, für die Sitzungs- und Zugriffsschlüssel `encoding: base64` (der Speicher hält die 32 Bytes des Schlüssels als base64); sein Nutzer liest den Speicher, wenn sie da ist (§5).
- Eine Zeile oder Referenzdatei, die das Ziel bereits nennt, ist `moved`; ein Schlüssel, dessen alte Datei weg ist, ist allein durch seine Referenzdatei `moved`.

## 2. Ein Lauf

Für jedes `move`, in dieser Reihenfolge:

1. AOs Richtlinie: `store` auf der Referenz, wie `--via` sie schreibt (`safe://bao-migrate/kv/ao/…`), `probe` auf der des Ziels (`safe://bao/kv/ao/…`); eine Abweisung lässt das Element, wie es war (Exit 3).
2. Die Quelldatei, gelesen wie ihr Nutzer sie liest (Modus 0600 oder strenger, ein abschließender Zeilenumbruch entfernt).
3. Über `--via` gespeichert, sofern der Speicher diesen Wert nicht schon hält (eine Wiederholung schreibt keine neue Version); EIN ANDERER Wert an der Referenz — das gleichnamige Secret eines anderen Knotens, ein älteres — wird nicht überschrieben, und das Element schlägt fehl, außer mit `--replace` (ein in seiner Datei absichtlich geändertes Secret, wie es `aoex usrm rotate service-account` tut). Ein Knoten mit eigenen Secrets verschiebt sie auf seinen eigenen Pfad: `--to safe://bao/kv/ao/nodes/<node>`.
4. Über die eigene Anmeldung des Ziels — die Anmeldung der Daemons — zurückgelesen und im Speicher verglichen. Der Schreibvorgang geht an das aktive Mitglied des Speichers, und die Anmeldung eines Knotens fragt zuerst ihr eigenes Mitglied: Ein Standby wendet den Schreibvorgang einen Moment später an, daher wird eine fehlende oder ältere Antwort bis zu acht Sekunden lang erneut erfragt, bevor das Element fehlschlägt.
5. Die eine Konfigurationszeile umgeschrieben (die Datei daneben geschrieben und umbenannt, ihr Modus behalten) oder die Referenzdatei des Schlüssels geschrieben (0600, nie über eine vorhandene); eine Zeile, die sich seit dem Plan geändert hat, wird nicht angefasst.
6. Der Nutzer gefragt (`--confirm-by consumer`, der Standard) — er liest die Referenz so, wie er es im Betrieb tut, über den Resolver von safe; ein Fehlschlag setzt die Zeile zurück (entfernt die Referenzdatei):

   | Art | das eigene Lesen des Nutzers | besteht, wenn |
   |---|---|---|
   | wfen-credential | `aoex wfen test credential <name>` | Exit 0 |
   | connection-secret | `aoex prvd [--family F] check connection <type>/<name>`; eine ACME-Verbindung (`acme/<name>`, die von cert): der Resolver von safe als cert | Exit 0; der Wert des Resolvers hat den Fingerabdruck der Datei |
   | idp-client-secret | `aoex usrm check identity --provider <name>` (der Identity-Provider wird gefragt) | Exit 0 |
   | service-key | `aoex usrm check service-account --service-account <name>` | Exit 0: Der Schlüssel des Speichers passt zum Datensatz des Kontos |
   | session-key, access-key | `aoex usrm check keys --output json` | der geladene Schlüssel hat den Fingerabdruck der Datei |
   | ctpl-jwt-secret | `aoex ctpl check jwt-secret --output json` | das geladene Secret hat den Fingerabdruck der Datei |
   | platform-credentials | `aoex vvft verify platform --platform <uri>` (die Plattform, die `aoex vvft list platforms` mit der Datei nennt; die Plattform wird gefragt) | Exit 0 |
   | ai-key, docs-secret, estate-node-key, arti-read-token, provider-credential | der Resolver von safe für die Familie, so wie der Nutzer ihn liest (`aoex-safe resolve ref --reference <reference> --family guip` · `--family docs` · `--family vvft` · die Familie der Provider-Datei: `vvft`, `prot`; keine hat ein eigenes Kommando) | was er übergibt, hat den Fingerabdruck des Werts |

   `--confirm-by store` fragt keinen Nutzer (nur das Zurücklesen): für einen Identity-Provider, der von hier aus nicht erreichbar ist.
7. Die alte Datei BLEIBT.

- Der Lauf ist ein Journal, `$AO_DATA/state/safe/moves/<id>.json` (0600): Arten, Pfade, Zeilen, Referenzen, Zustände — nie ein Wert.
- Jedes Speichern und jedes Entfernen ist eine Audit-Zeile ([design.md](design.md) §8).
- Die Anmeldung des Schreibers endet mit dem Kommando.

## 3. Der zweite Durchgang und der Rückweg

- `--remove-old`: Für jedes verschobene Element der Journale, dessen Zeile (oder Referenzdatei) noch die Referenz nennt, wird der Wert des Speichers mit dem der Datei verglichen; sind sie gleich, wird die Datei überschrieben und entfernt; sonst wird sie behalten, und das wird gesagt. Eine Referenzdatei, die die Datei als ihren Rückfall nennt (`fallback: file`), behält sie. Eine vvft-Credentials-Zeile hat keine alte Datei: Ihr Wert hat die `.env` verlassen, als die Zeile umgeschrieben wurde; die `.env` bleibt mit ihren anderen Zeilen.
- `--back`: Jede Zeile der Journale wird zurückgesetzt und jede Referenzdatei entfernt (jüngster Lauf zuerst); eine entfernte Datei wird aus dem Speicher neu geschrieben (0600, wie ihre Familie sie schreibt: die Bytes eines Schlüssels, ein Dienstschlüssel und das Secret von ctpl ohne Zeilenumbruch); eine vvft-Credentials-Zeile wird neu als `KEY=<the store's value>` geschrieben; die Werte bleiben im Speicher.
- Beide nehmen `--dry-run` und `--kind` (nur die Elemente dieser Arten).

## 4. Die Anmeldungen

- `--via` nennt ein Backend der Art des Ziels, dessen Anmeldung schreiben darf: auf ao01–ao03 die Migrationsanmeldung `bao-migrate` (`openbao-init.sh migrate-login`, 4 Stunden); die eigene Anmeldung der Daemons liest nur.
- AOs Richtlinie unterscheidet die zwei Schreibweisen, sodass das Manifest das Schreiben nur der Migrationsanmeldung gibt:

  ```yaml
  policy:
    - refs: "safe://bao/kv/ao/*"
      principals: ["aoadm"]
      operations: [get, probe, list]
    - refs: "safe://bao-migrate/kv/ao/*"
      principals: ["aoadm"]
      operations: [store, probe]
  ```

## 5. Wie eine Familie den Speicher liest: der Resolver von safe

- `aoex safe resolve ref` ist ein SCHRITT (`step: true` in der Spec, in `--help` verborgen, keine Karte): Es übergibt einen Wert an das Programm, das es gestartet hat, und ein Kartenlauf würde diesen Wert in die Schrittausgabe der Engine schreiben.
- Ein Nutzer bindet keinen Speichertreiber und keinen Richtliniencode ein: Er startet `aoex-safe resolve ref --reference <reference> --family <family>` (`fndn_prim::secret`, der eine Auflösungsweg der Flotte; command-spec `safe_ref` für die Schlüssel) — `AOEX_SAFE_BIN` oder `AO_SAFE_BIN`, sonst `aoex-safe` neben dem Programm, in `$AO_HOME/bin`, in `AO_PLUGIN_DIR`, im PATH.
- Der Resolver findet den Speicher in `backends.yaml`, fragt AOs Richtlinie nach `get` auf dem Kanal worker für das Konto, unter dem der Nutzer läuft, schreibt die Audit-Zeile von safe (`resolved for <family>`) und übergibt den Wert über die Pipe; nie auf ein Terminal.
- Das Schritt-Token wird nicht weitergegeben (die eigene Prüfung des Kontos); innerhalb des Resolvers (`AO_SAFE_RESOLVING`) wird keiner `safe://`-Referenz erneut gefolgt.
- Ein SCHLÜSSEL wird EINMAL PRO PROZESS GELADEN (ein Dienst bei seinem Start, ein Kommando bei seiner ersten Prüfung): Eine Verifikation wartet nie auf den Speicher; jeder Prozess, der einen lädt, ist eine Zeile im Audit von safe.
- Ein SPEICHER, DER NICHT ANTWORTEN KANN, ist eine Abweisung: kein anderer Schlüssel (die Prüfungen schlagen geschlossen fehl), keiner erzeugt, ctpl startet nicht; die alte Datei wird nur dort stattdessen gelesen, wo die Referenzdatei `fallback: file` sagt.
- Ein Speicher, der nicht geantwortet hat, wird nach 30 Sekunden erneut gefragt, und eine geänderte Referenzdatei wird erneut gelesen: Kein Dienst braucht dafür einen Neustart.
- `memory: <file>` in der Referenzdatei: die Kopie des Knotens im Speicher, gelesen, bevor der Speicher gefragt wird (op/ao `fleet/nodes/install/access-key.sh` füllt sie). Sie zählt nur so, wie eine Schlüsseldatei zählen würde.
- `old_file_until: <epoch>` in der Referenzdatei: Die Schlüsseldatei daneben verifiziert bis dahin noch und signiert nie (ein Knoten, der auf einen Schlüssel des Speichers umstellt).
- Eine ROTATION listet den alten Schlüssel in der Referenzdatei: `previous: [{ref: …, until: <epoch>}]` — die von ihm signierten Tokens verifizieren bis `until`; ein Dienstschlüssel im Speicher wird dort rotiert (`aoex usrm rotate service-account` weist ihn ab).

## 6. Die Plattform-Zugangsdaten von vvft

- Die Zugangsdaten einer Plattform sind eine `KEY=value`-Datei (0600): `$AO_HOME/config/vvft/credentials/<host>_<port>.env`, in einem Bestand `vvft/credentials/<host>_<port>.env` des Speichers.
- Der Wert eines Schlüssels kann stattdessen eine Referenz sein: `<KEY>_ref=safe://bao/kv/ao/vvft/credentials/<host>_<port>#<KEY>` (auch als `<KEY>_ref: safe://…` gelesen) für `USER`, `PASSWORD`, `TOKEN_ID`, `TOKEN`.
- vvft löst jede Referenz über `command_spec::safe_ref::resolve(reference, "vvft", …)` auf, wenn es die Plattform erreicht (eine Aktion an einer VM, `verify platform`, `list vms`); der Wert bleibt im Speicher. Eine Liste der Plattformen löst nichts auf: Sie sagt, wie viele Schlüssel per Referenz sind.
- Ein Schlüssel, der sowohl als Wert als auch als Referenz angegeben ist, oder eine Referenz, die keine `safe://`-Referenz ist, wird unter Nennung des Schlüssels abgewiesen.
- `move secrets` verschiebt die Secret-Zeilen, `PASSWORD` und `TOKEN`, jede als ein Element; `USER` und `TOKEN_ID` nennen die Anmeldung und bleiben Werte (eine von Hand geschriebene Referenz wird gelesen).
- Der Wert steht auf der Zeile selbst: Der Plan und das Journal nennen die Zeile als `KEY=<the value>`, nie den Wert; die Zeile wird nur umgeschrieben, solange sie noch den gespeicherten Wert hält.
- `import platforms` kopiert eine `.env` Zeile für Zeile: Eine Referenzzeile bleibt eine Referenz, nichts wird aufgelöst.

## 7. Rotation

`aoex safe rotate secret --secret <reference>` gibt einem Schlüssel, den AO selbst erzeugt hat, gelesen über seine Referenzdatei, einen neuen Wert:

| Art | rotiert durch | danach |
|---|---|---|
| `session-key` | `aoex safe rotate secret --secret safe://…/user/session#key --via bao-migrate` | die Dienste des Knotens neu gestartet (sie haben den alten Schlüssel beim Start geladen); Sitzungen des alten Schlüssels verifizieren für `--grace-seconds` |
| `access-key` | ein Knoten allein: `aoex safe rotate secret --secret safe://…/user/access#key --via bao-migrate`; mehrere Knoten mit einem Schlüssel: `access-key.sh next`, `learn`, `use` (op/ao `fleet/nodes/install`) | nichts: Jeder Prozess lädt ihn bei seinem Start; Schritt-Tokens des alten Schlüssels verifizieren für `--grace-seconds` |
| `ctpl-jwt-secret` | `aoex safe rotate secret --secret safe://…/ctpl#jwt --via bao-migrate` | ao-ctpl neu gestartet; ctpl prüft nur mit dem aktuellen Secret — seine Sitzungen enden |
| `service-key` | `aoex usrm rotate service-account <name>` (der neue Schlüssel in seine Datei, die Referenzdatei entfernt: Die Engine liest die Datei sofort), dann `aoex safe move secrets --kind service-key --via bao-migrate --replace true` | — |
| `openbao-login` | das OpenBao-Kit: `openbao-init.sh approle --node <member> [--role …] --destroy-old --apply` auf ao01, der Wrap von `openbao-node.sh approle --apply` zum Mitglied gebracht | ein Knoten kann seine eigene Secret-ID nicht erzeugen: Eine gestohlene könnte sich sonst über ihren Widerruf hinaus selbst erneuern |
| `idp-client-secret` | der Identity-Provider: dort ein neues Client-Secret (Keycloak: Credentials des Clients → Regenerate, oder kcadm), dann `aoex safe set secret --secret <reference> --backend bao-migrate` (stdin), dann `aoex usrm check identity` | — |
| `connection-secret`, `platform-credentials`, `wfen-credential`, `ai-key`, `docs-secret`, `provider-credential` | zuerst das andere System, dann `aoex safe set secret --secret <reference> --backend bao-migrate` (stdin) | der Nutzer liest es bei seiner nächsten Nutzung |
| `estate-node-key` | ein neuer Schlüssel (32 Zufallsbytes als Hex): `aoex safe set secret --secret <reference> --backend bao-migrate` (stdin) | die GUI-Daemons jedes Knotens neu gestartet; zwischen dem ersten und dem letzten Neustart werden die Aufrufe der Knoten abgewiesen |
| `arti-read-token` | `arti-node.sh token --rotate` (das neue Token ausgestellt, das alte widerrufen), dann `aoex safe set secret --secret <reference> --backend bao-migrate` (stdin) | vvft liest es bei seinem nächsten Abruf; die dnf-Dateien aus dem dnf-Schritt des Kits |
| `static-role` (`safe://<backend>/<database mount>/static-creds/<role>`) | OpenBao: `aoex safe rotate secret --secret <reference>` lässt OpenBao ein neues Passwort an der Datenbank setzen und behalten (`rotate-role`); die letzte Rotation der Rolle muss sich bewegen | die Nutzer lesen das neue Passwort über dieselbe Referenz bei ihrer nächsten Nutzung; eine mit dem alten geöffnete Verbindung bleibt offen, bis sie endet |

- Der neue Schlüssel: 32 Zufallsbytes — base64 für die Sitzungs- und Zugriffsschlüssel, Hex für das Secret von ctpl —, über `--via` an einem NEUEN Pfad gespeichert, dem alten Pfad mit `-<UTC stamp>` (`…/user/session-20261127T101500Z#key`), und mit der Anmeldung der Daemons zurückgelesen.
- Die Referenzdatei wird umgeschrieben (0600, daneben und umbenannt): `ref:` die neue Referenz, die alte zuerst unter `previous:` mit `until:` jetzt + `--grace-seconds` (Standard 86400), danach die früheren Schlüssel, die noch in ihrer Zeit sind; abgelaufene werden entfernt. Der alte Wert bleibt im Speicher unter seinem Pfad.
- Der Nutzer wird gefragt (`aoex usrm check keys`, `aoex ctpl check jwt-secret`): Ein neuer Prozess lädt den neuen Schlüssel über seinen Fingerabdruck; ein Fehlschlag setzt die Referenzdatei zurück (der neue Wert bleibt ungenutzt an seinem Pfad).
- Abgewiesen, solange die alte Schlüsseldatei noch da ist (zuerst `move secrets --remove-old`) oder die Referenzdatei sie als ihren Rückfall nennt: Die Datei würde den alten Schlüssel neben dem neuen halten, und `--back` würde den alten zurücksetzen.
- Jeder Knoten hat sein eigenes `$AO_DATA` und seine eigenen Referenzdateien: Eine Rotation gilt pro Knoten; ein Knoten, dessen Secrets nach `--to …/nodes/<node>` verschoben wurden, rotiert seinen eigenen Pfad.
- Jede andere Art wird abgewiesen (Exit 2), mit ihrem Weg aus der Tabelle; eine Referenz, die nichts nennt, ist Exit 1.
- Eine statische Rolle braucht `rotate` auf ihrer Referenz in AOs Richtlinie (sonst Exit 3) und, in OpenBao, `read` auf `<mount>/static-creds/<role>` und `update` auf `<mount>/rotate-role/<role>` (`render manifest` schreibt beides). Auf dem Knoten wird nichts geschrieben und kein Passwort gezeigt; das Audit nennt das Konto und den Zeitpunkt der Rotation.
- Nach Zeitplan: OpenBao rotiert eine statische Rolle nach ihrer eigenen `rotation_period`; eine Rotation durch AO daneben läuft nach dem ausgelieferten Zeitplan `safe-rotate-daily` (02:30), vom Betreiber mit der Referenz der Rolle zugewiesen (`aoex wfen schedule map assign --family safe --command 'rotate secret' --schedule safe-rotate-daily`).
- Der Durchlauf über die Leases nach Zeitplan: der ausgelieferte Zeitplan `safe-leases` (alle 5 Minuten) und der Eintrag `safe.renew-leases@safe-leases` in der Live-Zeitplankarte, ausgeschaltet übernommen; `aoex wfen schedule map enable safe.renew-leases@safe-leases --space live` schaltet ihn nach einem Durchlauf von Hand ein. Die moni-Prüfung liest `aoex safe list leases --emit gauges` (`safe.leases.unrevoked` über 0 ist der Alarm).

## 8. Über ihren Pfad gelesene Dateien: prot, vvft, arti, der Bestand

- Jede solche Datei erhält eine REFERENZDATEI daneben (`<file>.ref`, 0600, `ref: <reference>`); der Nutzer liest den Speicher, wenn die Referenzdatei da ist, sonst die Datei.
- prot: das Standardpasswort eines ONTAP-Kontos `config/prot/ontap/<cluster>.password` — mit `<cluster>.password.ref` daneben ist die Standardreferenz die des Speichers (`password=` auf dem Ziel nennt weiterhin jede andere).
- Das Provider-Rezept `ontap-sim-vm.sh` von vvft: `admin.password.ref` und `aoprot.password.ref` werden als vvft aufgelöst (`aoex-safe resolve ref --reference … --family vvft`), in eine private Datei für den Lauf des Setups, die danach entfernt wird.
- Der Knotenschlüssel des Bestands: vvft und die guip-Daemons laden `node.key.ref` einmal pro Prozess (command-spec `safe_ref::load`); kein Knoten erzeugt ein neues `node.key`, solange die Referenzdatei da ist. Der Bestandsspeicher ist gemeinsam: Verschieben Sie ihn einmal (von einem Knoten aus), nachdem die GUI-Daemons jedes Knotens und vvft die Referenz lesen; `--remove-old` erst dann.
- Das Lese-Token des arti-Knotens: vvft liest `read-token.ref` bei jedem Abruf einer `arti:`-Quelle; die dnf-Repository-Dateien (`arti-node.sh dnf`, die von root) behalten ihre Kopie — eine Token-Änderung läuft über das Kit.
- AOs Richtlinie muss jedem Nutzer `get` auf seinem Pfad geben (OpenBao: die Richtlinien des Kits, `openbao-init.sh policies`).
