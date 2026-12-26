---
translated_from: {source: ../README.md, sha256: e635c38d780569741b10f44d44ab7cf60a17727fc1782820021aa27e5d9aeb48, lang: de}
---

# safe — Secrets und Schlüssel

**AO hält Referenzen, nie Secrets.**

- Die AO-Konfiguration nennt ein Secret oder einen Schlüssel über seine Referenz: `safe://<backend>/<path>[#<field>]`.
- safe löst die Referenz über das Produkt auf, das der Bestand hinter das Backend gestellt hat: OpenBao, HashiCorp Vault (statische Secrets), einen KMIP-Schlüsselmanager, ein PKCS#11-Token — oder, für die Entwicklung, systemd-creds-Dateien. CyberArk und die Schlüsseldienste der Clouds sind geplant, nicht gebaut.
- Ein Secret mit einer Lebensdauer — ein dynamisches Datenbankkonto, ein Anmelde-Token — ist eine Lease: mit ihrem Verbraucher aufgezeichnet, erneuert, solange der Verbraucher lebt, widerrufen, wenn er endete, und ein Alarm, wenn sie zurückgelassen wurde.
- Die Zugriffsrichtlinie von AO entscheidet, wer welche Referenz nutzen darf, in welchem Auftrag, mit welcher Vertrauensstufe, Freigabe und welchem Ticket; die eigenen ACLs des Backends entscheiden mit.
- Jeder Zugriff ist eine Zeile in einem hash-verketteten Audit, nie mit dem Wert.
- Die älteren Referenzen `env:NAME`, `file:/path` und `vault:<connection>/<path>#<field>` sind Schreibweisen desselben Modells.

> **Substrat · Plattform** · Oberflächen: **CLI** (`aoex-safe`) + **Bibliotheken** (`safe-core`, `safe-policy`, `safe-audit`, `safe-drv-*`)

## Das Kommando

```
aoex safe test ref --reference <REFERENCE>                      # parse, find the backend, check the policy, read once — never shown
aoex safe check access --reference <REFERENCE> --operation OP   # would the policy allow it? which rule, or why not
aoex safe check store [--backend B] [--output findings]  # the posture of the store and its keys as findings: audit, root tokens, TLS, policies, rotation — never a value
aoex safe trace secret --path <PATH> [--lookup] [--output findings]  # where a found secret leads: accounts, certificates, the store's secrets, a token's policies — by fingerprint, never a value
aoex safe show capabilities [--backend B]           # the backends, their drivers, what each can do
aoex safe render manifest [--backend B]             # what AO needs inside each backend (OpenBao policies)
aoex safe set secret --secret <REFERENCE>                    # store from stdin — the development driver, an OpenBao KV v2 field
aoex safe list secrets [--check too-open]           # the inventory: every secret AO knows of here — metadata only, never opened
aoex safe list secrets --reference <REFERENCE>                  # the names below a path — never a value
aoex safe show secret --secret <REFERENCE>                   # the versions of one secret — never a value
aoex safe list leases [--emit gauges|lines]         # the leases AO holds: status, time left, consumer; the monitoring feed
aoex safe renew leases                              # one pass: renew what is held, revoke what an ended consumer left
aoex safe revoke lease --lease <LEASE_NAME> | --job-id J | --ended   # end a lease at its backend now
aoex safe create key --key <KEY_REFERENCE>                # a key-encryption key in OpenBao's transit engine, never exportable
aoex safe show key --key <KEY_REFERENCE>                  # its versions, which of them unwrap, its rotations — never a key
aoex safe rotate key --key <KEY_REFERENCE>                # a new version; the old one unwraps until the overlap is over (four eyes)
aoex safe end key [--key <KEY_REFERENCE>]           # the old version ended after its overlap
aoex safe delete key --key <KEY_REFERENCE> --version N --ticket T   # crypto-shredding: ended versions destroyed for good
aoex safe encrypt file | decrypt file                # a file under a data key of its own, as a step of a workflow
aoex safe move secrets [--dry-run true]             # AO's file secrets into the store, reversible
aoex safe rotate secret --secret <REFERENCE>        # a new value for a secret AO made itself, or a static role
aoex safe scan secrets --path <PATH>                # secret-looking values in a checkout — never a value
aoex safe send events --target <RECEIVER>           # the audit to a SIEM
aoex safe sign file --file <FILE> --key <KEY_REFERENCE>    # its signature, made by a key that never leaves OpenBao
aoex safe list events [--pattern P]                 # the audit, its hash chain checked
```

## Beispiele

- `specs/example/wf/` hält 29 ausführbare Beispiele: eine Referenz, in jeder Form getestet (`safe://`, `env:`, `file:`, `vault:`), ein OpenBao-Backend (ein KV-v2-Feld, ein dynamisches Zugangsdatum, die Namen und Versionen eines Speichers), die Leases (gelistet, erneuert, widerrufen), die Zugriffsrichtlinie, die erlaubt und abweist (Fail Closed, vier Augen, Break-Glass), das Manifest, die Fähigkeiten, der Entwicklungstreiber, ein Schlüssel, angelegt, rotiert und seine alte Version beendet, eine Datei verschlüsselt und geöffnet, eine Datei signiert, das Audit und seine Kette, der Secret-Scanner, die Sicherheitslage des Speichers.
- Jedes läuft in seiner eigenen Sandbox mit Zufallswerten, die für den Lauf erzeugt werden, und einem Vault- oder OpenBao-Stellvertreter auf `127.0.0.1`: `scripts/aoex.sh safe example all` (eines: `scripts/aoex.sh safe example check-access-fail-closed`).
- Was jedes zeigt: [specs/example/README.md](specs/example/README.md).

## Die Crates

| Crate | was |
|---|---|
| `safe-core` | Referenzen (und die alten Formen), die Traits `SecretBackend` und `KeyBackend`, `AccessContext`, Fehler, die Typen für Speichersicherheit (kein `Debug`, `Display`, `Clone` oder serde eines Werts), die Backends-Datei, die Härtung der Worker `harden_process` (`RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0; noch kein Programm ruft sie auf) |
| `safe-policy` | die Zugriffsrichtlinie von AO (`policy.yaml`), Fail Closed |
| `safe-audit` | das Audit-Ereignis in `$AO_DATA/state/safe/audit.jsonl` (hash-verkettet) und, innerhalb eines Laufs, das Audit des Laufjournals |
| `safe-drv-file` | der Entwicklungstreiber: mit systemd-creds verschlüsselte Dateien, in Produktions-Builds abgewiesen |
| `safe-drv-prvd` | die alten Referenzen nach den Regeln von prvd; eine `vault:`-Referenz liest das Programm `aoex-prvd` |
| `safe-drv-bao` | der OpenBao-Treiber: KV v2 (Lesen, Schreiben, Auflisten, Versionen) und dynamische Datenbank-Zugangsdaten über die HTTP-API; Token- und AppRole-Anmeldung, Namespaces, TLS gegen eine benannte CA; Schlüssel zur Schlüsselverschlüsselung und Signaturschlüssel der Transit-Engine |
| `safe-drv-pkcs11` | die Schlüsselebene auf einem PKCS#11-Token: Schlüssel zur Schlüsselverschlüsselung und Signaturschlüssel, dort erzeugt, verlassen es nie |
| `safe-drv-kmip` | die Schlüsselebene in einem KMIP-Schlüsselmanager: Schlüssel zur Schlüsselverschlüsselung, dort erzeugt, verlassen ihn nie |
| `safe-envelope` | die Umschlagverschlüsselung einer Datei |
| `safe-keys` | das Leben eines Schlüssels zur Schlüsselverschlüsselung: das Journal seiner Rotationen und der Dateien, die seine umhüllten Datenschlüssel halten, die Überlappung, das Ende |
| `safe-lease` | der Lease-Tracker: das Journal der Leases mit ihren Verbrauchern, der Durchgang, der erneuert und widerruft, der Alarm einer nicht widerrufenen Lease, die Messgrößen |
| `aoex-safe` | das Kommando |

## Status

**Gebaut:**

- das Referenzmodell, sein Parser und die Abbildung der alten Formen (gegen den Parser von prvd getestet);
- die Traits beider Ebenen, mit Abweisungen (nie vorgetäuschter Erfolg) für das, was ein Treiber nicht kann;
- die Zugriffsrichtlinie aus Design §7, einschließlich der Herausgabe nur an Worker, vier Augen, Vertrauensstufe, Tickets und Break-Glass;
- das Audit mit seiner Hash-Kette und der Zeile im Laufjournal;
- der Entwicklungstreiber (systemd-creds) und der alte Treiber (prvd); eine `vault:`-Referenz, aus einem echten HashiCorp Vault 2.2 gelesen (statische Secrets von KV v2, Szenario `vault-kv-live`);
- die Secret-Ebene des OpenBao-Treibers: KV v2, dynamische Datenbank-Zugangsdaten (PostgreSQL, MySQL, MariaDB) und statische Rollen, Anmeldung mit Token, AppRole, JWT/OIDC und Zertifikat, Namespaces, TLS gegen eine benannte CA — nachgewiesen gegen OpenBao 2.7 in Containern, mit einem Mitglied und als Cluster aus drei mit einem Leader-Wechsel während eines Auftrags ([docs/md/drivers.md](docs/md/drivers.md) §3);
- die Schlüsselebene des OpenBao-Treibers auf der Transit-Engine und die Rotation eines Schlüssels mit Überlappung: alte und neue Version entpacken, dann endet die alte; vier Augen auf einem Produktions-Backend ([docs/md/key-rotation.md](docs/md/key-rotation.md));
- die Schlüsselebene auf einem PKCS#11-Token (`pkcs11`, nachgewiesen gegen SoftHSM2) und in einem KMIP-Schlüsselmanager (`kmip`, KMIP 1.4 über gegenseitiges TLS, nachgewiesen gegen PyKMIP) ([docs/md/drivers.md](docs/md/drivers.md) §7, §8);
- Crypto-Shredding (`delete key`): beendete Schlüsselversionen vernichtet, mit Ticket, vier Augen und der Prüfung auf Legal Hold, die unlesbar gemachten Dateien im Audit ([docs/md/key-rotation.md](docs/md/key-rotation.md) §6);
- `rotate secret` einer statischen Rolle von OpenBao (das Passwort eines Datenbank- oder Systemkontos) und die ausgelieferten Zeitpläne `safe-leases` (der Durchgang über die Leases, ausgeschaltet ausgeliefert) und `safe-rotate-daily` ([docs/md/moves.md](docs/md/moves.md) §7);
- `send events`: das Audit an ein SIEM — syslog (UDP, TCP), HTTP oder OTLP-Logs, ein Cursor je Empfänger, der Kopf der Kette mit jedem Stapel;
- `scan secrets`: Werte, die wie ein Secret aussehen, in einem beliebigen Checkout oder Verzeichnis (die Regeln des Flotten-Gates), nie mit Ausgabe eines Werts;
- `check store`: die Sicherheitslage eines OpenBao und seiner Transit-Schlüssel als Befunde — kein Audit-Gerät, ein lebendes Root-Token, AO als root angemeldet, TLS aus, eine zu weite Richtlinie, Schlüssel, die ihn verlassen dürfen, Secrets und Schlüssel, die in einem festgelegten Alter nicht rotiert wurden (aus den Metadaten der Versionen, nie ein Wert), alte Schlüsselversionen, die nie beendet wurden; eine Prüfung, die nicht gelesen werden kann, ist `unknown` mit dem Grund; `--output findings` ist das Dokument, das eine Familie für Befunde liest — nachgewiesen gegen OpenBao 2.7.3 in einem Container, die Antworten zu Audit-Gerät und Auto-Unseal nur an aufgezeichneten Antworten ([docs/md/posture.md](docs/md/posture.md));
- `trace secret`: wohin ein in einer Datei gefundenes Secret führt — die Konten, deren `authorized_keys` den öffentlichen Schlüssel eines privaten Schlüssels halten (dieser Knoten und die Liste der Fingerabdrücke des Bestands), die Zertifikate, deren Schlüssel er ist, die Secrets eines OpenBao, die denselben Wert halten (ein Hash mit einem Schlüssel des Laufs, beide Seiten im Worker gehasht, nur was die Richtlinie von AO das Konto prüfen lässt), die Richtlinien eines OpenBao-Tokens (nur mit `--lookup true`); ein Wert wird nie gezeigt, protokolliert oder behalten; was nicht gelesen wurde, ist `unknown` mit dem Grund; `--output findings` ist das Dokument, das eine Familie für Befunde liest; nachgewiesen an Schlüsseln, die die Tests erzeugen, und am Stellvertreter von OpenBao — teilweise, bis zu einem aufgezeichneten Lauf auf echten Knoten und einem echten OpenBao ([docs/md/reach.md](docs/md/reach.md));
- `render manifest --format tofu`: die OpenBao-Richtlinien von AO als OpenTofu-Ressourcen, von OpenTofu durchgängig angewendet;
- die Umschlagverschlüsselung einer Datei (`encrypt file`, `decrypt file`): ein eigener Datenschlüssel, umhüllt von einem Schlüssel, der sein Backend nie verlässt, bei einer Rotation neu umhüllt, ohne die Daten anzufassen ([docs/md/envelope.md](docs/md/envelope.md));
- Signaturschlüssel, die OpenBao nie verlassen (`create key --key-algorithm`, `sign file`): der Signierer der Anfragen von `aoex cert` ([docs/md/signing-keys.md](docs/md/signing-keys.md));
- der Lease-Tracker: jede Lease mit ihrem Verbraucher aufgezeichnet, erneuert, solange der Verbraucher lebt, widerrufen, wenn er endete, der Alarm und die Messgrößen ([docs/md/leases.md](docs/md/leases.md));
- wfen löst seine `safe://`-Referenzen über safe auf (fest eingebunden, [docs/md/references.md](docs/md/references.md) §3) und nimmt das dynamische Zugangsdatum eines Schritts über den Lease-Tracker: widerrufen, wenn der Schritt endet ([docs/md/leases.md](docs/md/leases.md) §10);
- der OpenBao-Treiber nennt zuerst das Mitglied seines Knotens und überspringt ein versiegeltes oder unerreichbares zugunsten des nächsten (`fallback_addresses`);
- `move secrets`: die Datei-Secrets von AO in den Speicher, mit umgeschriebener Konfiguration, jedes von seinem eigenen Verbraucher zurückgelesen, die alten Dateien bis zu einem zweiten Durchgang behalten, umkehrbar ([docs/md/moves.md](docs/md/moves.md));
- `resolve ref` (ein Schritt, keine Karte): der Resolver von safe für eine Familie, die ihr eigenes Secret aus dem Speicher liest (`_ref` von prvd-conn, die Schlüssel und Client-Secrets von op/usrl, das JWT-Secret von ctpl, der Zugriffsschlüssel) — nach der Richtlinie von AO, auditiert, der Wert über eine Pipe;
- das Kommando `aoex safe`: test ref · check access · show capabilities · render manifest · set secret · list secrets · show secret · list leases · renew leases · revoke lease · create key · show key · rotate key · end key · delete key · encrypt file · decrypt file · sign file · move secrets · rotate secret · list events · send events · scan secrets · check store · trace secret (und der Schritt `resolve ref`);
- die Flotten-Gate-Prüfung `check-secret-values` (op/ao): kein Wert, der wie ein Secret aussieht, in einer Konfigurationsdatei.

**Noch nicht:**

- das eigene OpenBao von AO in Betrieb: Es ist auf ao01–ao03 installiert und NICHT initialisiert, hält also kein Secret; seine Initialisierung ist die Sitzung seiner fünf Schlüsselhalter (op/ao `docs/md/openbao-day.md`, in podman geprobt);
- die eigenen Secrets von AO im Speicher: Bis zu diesem Tag sind sie Dateien auf den Knoten; die Verbraucher lesen bereits eine Referenz, und `move secrets` verschiebt sie ([docs/md/moves.md](docs/md/moves.md) §1);
- die Härtung der Worker eingeschaltet: Noch kein Programm ruft `harden_process` auf;
- Anmeldungen über Kubernetes und Cloud-IAM und eine Auslieferung für Kubernetes;
- ein Paket von Monitoring-Prüfungen über den Messgrößen der Leases (der Durchgang ist ein ausgelieferter Zeitplan, ausgeschaltet);
- die Treiber für CyberArk, Conjur und Azure Key Vault (jeder braucht eine Instanz des Produkts) — `show capabilities` sagt das je Backend;
- Signaturschlüssel mit ML-DSA (die Transit-Engine von OpenBao 2.7.3 erzeugt keine);
- GUI-Fenster von safe neben der Secrets-Tabelle (das Inventar von `list secrets`);
- die Sicherheitslage eines KMIP-Schlüsselmanagers, eines PKCS#11-Tokens oder eines Schlüsseldienstes einer Cloud; der Leser von `check store --output findings` in secm; ein Zeitplan für das Lesen;
- für `trace secret`: das Inventar der Familie cert als Quelle, ein Schlüssel eines Cloud-Kontos oder eines anderen Produkts, bei seinem Aussteller verfolgt, Konten eines Verzeichnisdienstes, der Vergleich mit einem Backend anderer Art als OpenBao; der Leser von `trace secret --output findings` in secm;
- die Umschlagverschlüsselung von Paketen und Backups über safe (pkgm, prot);
- der Principal aus der Identitätsschicht idpr (bis dahin ist der Aufrufer das Betriebssystemkonto).

## Dokumente

- [docs/md/manifesto.md](docs/md/manifesto.md) — die Versprechen
- [docs/md/design.md](docs/md/design.md) — das Design
- [docs/md/references.md](docs/md/references.md) — die Referenzsyntax und die alten Formen
- [docs/md/commands.md](docs/md/commands.md) — die Kommandos
- [docs/md/configs.md](docs/md/configs.md) — die Dateien, die Richtlinie, das Audit
- [docs/md/drivers.md](docs/md/drivers.md) — die Treiber (Entwicklung, alt, OpenBao, PKCS#11, KMIP)
- [docs/md/key-rotation.md](docs/md/key-rotation.md) — das Runbook einer Schlüsselrotation: die Überlappung, das Ende, der Weg zurück
- [docs/md/envelope.md](docs/md/envelope.md) — eine Datei verschlüsseln: die zwei Dateien, wer darf, eine Rotation
- [docs/md/signing-keys.md](docs/md/signing-keys.md) — Schlüssel, die signieren und ihr Backend nie verlassen
- [docs/md/leases.md](docs/md/leases.md) — der Lease-Tracker: Journal, Verbraucher, der Durchgang, der Alarm, die Messgrößen
- [docs/md/posture.md](docs/md/posture.md) — `check store`: die Sicherheitslage des Speichers und seiner Schlüssel als Befunde, die Prüfungen, was das Lesen braucht, das Dokument für die Leser
- [docs/md/reach.md](docs/md/reach.md) — `trace secret`: wohin ein gefundenes Secret führt, die drei Ergebnisse, nie der Wert, was die Suche braucht, das Dokument für die Leser
- [docs/md/moves.md](docs/md/moves.md) — `move secrets`: die Datei-Secrets von AO in den Speicher, der Plan, der Lauf, der zweite Durchgang, der Weg zurück
- [docs/md/secrets-today.md](docs/md/secrets-today.md) — wie AO Secrets heute hält und wie safe sie übernimmt
- [docs/md/crate-evaluation.md](docs/md/crate-evaluation.md) — Crates für OpenBao/Vault, KMIP und PKCS#11
- [docs/md/plans.md](docs/md/plans.md) — die Arbeit danach (Umschlagverschlüsselung von Paketen, die Bank-Backends)

## Diagramme

- Jedes Bild unten erzeugt `aoex diag` aus einer Quelle, die AO hält — nie von Hand gezeichnet; `aoex diag export --docs` auf dieser Seite zeichnet sie neu, und die Gate-Prüfung check-doc-diagrams der Flotte schlägt bei einem veralteten Bild fehl.
- Die Begriffe: Ein DAG (gerichteter azyklischer Graph) hat Pfeile in eine Richtung und keinen Pfad, der zurückführt — eine Karte, eine Build-Reihenfolge, eine Kette; ein DG (gerichteter Graph) darf einen haben — die Abhängigkeiten der Familien, ein Netzwerk, ein Zustandsautomat.

- Als UML-Komponente: was sie nutzt, wer sie nutzt, die Daemons, die sie mitbringt.

<!-- diag:view uml_component_safe -->
![UML: safe — Komponenten](docs/diagrams/types/uml_component_safe.svg)

- Die Anforderungen der Standards, denen seine Funktionen dienen (SysML-Anforderungsdiagramm).

<!-- diag:view sysml_requirement_safe -->
![SysML: safe — die Anforderungen, denen es dient](docs/diagrams/types/sysml_requirement_safe.svg)
