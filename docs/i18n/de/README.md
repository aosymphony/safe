---
translated_from: {source: ../README.md, sha256: ac678dd9eed366ea080ffbbd171f82bb895ea17748c871d764d2b0fb841da6a8, lang: de}
---

# ao-safe — Secrets und Schlüssel

**AO hält Referenzen, nie Secrets.**

- Die AO-Konfiguration nennt ein Secret oder einen Schlüssel über seine Referenz: `safe://<backend>/<path>[#<field>]`.
- safe löst die Referenz über das Produkt auf, das der Bestand hinter das Backend gestellt hat: OpenBao, HashiCorp Vault, CyberArk, einen KMIP-Schlüsselmanager, ein HSM — oder, für die Entwicklung, systemd-creds-Dateien.
- Ein Secret mit einer Lebensdauer — ein dynamisches Datenbankkonto, ein Anmelde-Token — ist eine Lease: mit ihrem Verbraucher aufgezeichnet, erneuert, solange der Verbraucher lebt, widerrufen, wenn er endete, und ein Alarm, wenn sie zurückgelassen wurde.
- Die Zugriffsrichtlinie von AO entscheidet, wer welche Referenz nutzen darf, in welchem Auftrag, mit welcher Vertrauensstufe, Freigabe und welchem Ticket; die eigenen ACLs des Backends entscheiden mit.
- Jeder Zugriff ist eine Zeile in einem hash-verketteten Audit, nie mit dem Wert.
- Die älteren Referenzen `env:NAME`, `file:/path` und `vault:<connection>/<path>#<field>` sind Schreibweisen desselben Modells.

> **Substrat · Plattform** · Oberflächen: **CLI** (`aoex-safe`) + **Bibliotheken** (`safe-core`, `safe-policy`, `safe-audit`, `safe-drv-*`)

## Das Kommando

```
aoex safe test ref --reference <REFERENCE>                      # parse, find the backend, check the policy, read once — never shown
aoex safe check access --reference <REFERENCE> --operation OP   # would the policy allow it? which rule, or why not
aoex safe show capabilities --backend [BACKEND]               # the backends, their drivers, what each can do
aoex safe render manifest [--backend B]             # what AO needs inside each backend (OpenBao policies)
aoex safe set secret --secret <REFERENCE>                    # store from stdin — the development driver, an OpenBao KV v2 field
aoex safe list secrets --reference [--check too-open]           # the inventory: every secret AO knows of here — metadata only, never opened
aoex safe list secrets --reference <REFERENCE>                  # the names below a path — never a value
aoex safe show secret --secret <REFERENCE>                   # the versions of one secret — never a value
aoex safe list leases [--emit gauges|lines]         # the leases AO holds: status, time left, consumer; the monitoring feed
aoex safe renew leases                              # one pass: renew what is held, revoke what an ended consumer left
aoex safe revoke lease --lease <LEASE_NAME> | --job-id J | --ended   # end a lease at its backend now
aoex safe create key --key <KEY_REFERENCE>                # a key-encryption key in OpenBao's transit engine, never exportable
aoex safe show key --key <KEY_REFERENCE>                  # its versions, which of them unwrap, its rotations — never a key
aoex safe rotate key --key <KEY_REFERENCE>                # a new version; the old one unwraps until the overlap is over (four eyes)
aoex safe end key --key [KEY_REFERENCE]                   # the old version ended after its overlap
aoex safe sign file --file <FILE> --key <KEY_REFERENCE>    # its signature, made by a key that never leaves OpenBao
aoex safe list events --pattern [PATTERN]                     # the audit, its hash chain checked
```

## Beispiele

- `specs/example/wf/` hält 27 ausführbare Beispiele: eine Referenz, in jeder Form getestet (`safe://`, `env:`, `file:`, `vault:`), ein OpenBao-Backend (ein KV-v2-Feld, ein dynamisches Zugangsdatum, die Namen und Versionen eines Speichers), die Leases (gelistet, erneuert, widerrufen), die Zugriffsrichtlinie, die erlaubt und abweist (Fail Closed, vier Augen, Break-Glass), das Manifest, die Fähigkeiten, der Entwicklungstreiber, ein Schlüssel, angelegt, rotiert und seine alte Version beendet, eine Datei verschlüsselt und geöffnet, eine Datei signiert, das Audit und seine Kette, der Secret-Scanner.
- Jedes läuft in seiner eigenen Sandbox mit Zufallswerten, die für den Lauf erzeugt werden, und einem Vault- oder OpenBao-Stellvertreter auf `127.0.0.1`: `scripts/aoex.sh safe example all` (eines: `scripts/aoex.sh safe example check-access-fail-closed`).
- Was jedes zeigt: [specs/example/README.md](specs/example/README.md).

## Die Crates

| Crate | was |
|---|---|
| `safe-core` | Referenzen (und die alten Formen), die Traits `SecretBackend` und `KeyBackend`, `AccessContext`, Fehler, die Typen für Speichersicherheit (kein `Debug`, `Display`, `Clone` oder serde eines Werts), die Backends-Datei, Härtung der Worker (`RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0) |
| `safe-policy` | die Zugriffsrichtlinie von AO (`policy.yaml`), Fail Closed |
| `safe-audit` | das Audit-Ereignis in `$AO_DATA/state/safe/audit.jsonl` (hash-verkettet) und, innerhalb eines Laufs, das Audit des Laufjournals |
| `safe-drv-file` | der Entwicklungstreiber: mit systemd-creds verschlüsselte Dateien, in Produktions-Builds abgewiesen |
| `safe-drv-prvd` | die alten Referenzen über den Code von prvd |
| `safe-drv-bao` | der OpenBao-Treiber: KV v2 (Lesen, Schreiben, Auflisten, Versionen) und dynamische Datenbank-Zugangsdaten über die HTTP-API; Token- und AppRole-Anmeldung, Namespaces, TLS gegen eine benannte CA; Schlüssel zur Schlüsselverschlüsselung und Signaturschlüssel der Transit-Engine |
| `safe-keys` | das Leben eines Schlüssels zur Schlüsselverschlüsselung: das Journal seiner Rotationen und der Dateien, die seine umhüllten Datenschlüssel halten, die Überlappung, das Ende |
| `safe-lease` | der Lease-Tracker: das Journal der Leases mit ihren Verbrauchern, der Durchgang, der erneuert und widerruft, der Alarm einer nicht widerrufenen Lease, die Messgrößen |
| `aoex-safe` | das Kommando |

## Status

**Gebaut:**

- das Referenzmodell, sein Parser und die Abbildung der alten Formen (gegen den Parser von prvd getestet);
- die Traits beider Ebenen, mit Abweisungen (nie vorgetäuschter Erfolg) für das, was ein Treiber nicht kann;
- die Zugriffsrichtlinie aus Design §7, einschließlich der Herausgabe nur an Worker, vier Augen, Vertrauensstufe, Tickets und Break-Glass;
- das Audit mit seiner Hash-Kette und der Zeile im Laufjournal;
- der Entwicklungstreiber (systemd-creds) und der alte Treiber (prvd);
- die Secret-Ebene des OpenBao-Treibers: KV v2 und dynamische Datenbank-Zugangsdaten, Token- und AppRole-Anmeldung, Namespaces, TLS gegen eine benannte CA — nachgewiesen gegen OpenBao 2.7 in einem Container ([docs/md/drivers.md](docs/md/drivers.md) §3);
- die Schlüsselebene des OpenBao-Treibers auf der Transit-Engine und die Rotation eines Schlüssels mit Überlappung: alte und neue Version entpacken, dann endet die alte; vier Augen auf einem Produktions-Backend ([docs/md/key-rotation.md](docs/md/key-rotation.md));
- die Umschlagverschlüsselung einer Datei (`encrypt file`, `decrypt file`): ein eigener Datenschlüssel, umhüllt von einem Schlüssel, der sein Backend nie verlässt, bei einer Rotation neu umhüllt, ohne die Daten anzufassen ([docs/md/envelope.md](docs/md/envelope.md));
- Signaturschlüssel, die OpenBao nie verlassen (`create key --key-algorithm`, `sign file`): der Signierer der Anfragen von `aoex cert` ([docs/md/signing-keys.md](docs/md/signing-keys.md));
- der Lease-Tracker: jede Lease mit ihrem Verbraucher aufgezeichnet, erneuert, solange der Verbraucher lebt, widerrufen, wenn er endete, der Alarm und die Messgrößen ([docs/md/leases.md](docs/md/leases.md));
- wfen löst seine `safe://`-Referenzen über safe auf (der erste Verbraucher, [docs/md/references.md](docs/md/references.md) §3) und nimmt das dynamische Zugangsdatum eines Schritts über den Lease-Tracker: widerrufen, wenn der Schritt endet ([docs/md/leases.md](docs/md/leases.md) §10);
- der OpenBao-Treiber nennt zuerst das Mitglied seines Knotens und überspringt ein versiegeltes oder unerreichbares zugunsten des nächsten (`fallback_addresses`);
- `move secrets`: die Datei-Secrets von AO in den Speicher, mit umgeschriebener Konfiguration, jedes von seinem eigenen Verbraucher zurückgelesen, die alten Dateien bis zu einem zweiten Durchgang behalten, umkehrbar ([docs/md/moves.md](docs/md/moves.md));
- `resolve ref` (ein Schritt, keine Karte): der Resolver von safe für eine Familie, die ihr eigenes Secret aus dem Speicher liest (`_ref` von prvd-conn, die Schlüssel und Client-Secrets von op/usrm, das JWT-Secret von ctpl, der Zugriffsschlüssel) — nach der Richtlinie von AO, auditiert, der Wert über eine Pipe;
- das Kommando `aoex safe`: test ref · check access · show capabilities · render manifest · set secret · list secrets · show secret · list leases · renew leases · revoke lease · create key · show key · rotate key · end key · encrypt file · decrypt file · sign file · move secrets · list events (und der Schritt `resolve ref`);
- die Flotten-Gate-Prüfung `check-secret-values` (op/ao): kein Wert, der wie ein Secret aussieht, in einer Konfigurationsdatei.

**Noch nicht:**

- ein OpenBao auf den Knoten: Das Knoten-Kit von op/ao installiert es, initialisiert es und sichert es (`fleet/nodes/install/openbao-*.sh`, in podman geprobt) — es kommt auf ao01–ao03, wenn seine fünf Schlüsselhalter anwesend sind;
- die Verbraucher, die ihr Secret über einen Pfad lesen (op/usrm, prvd-conn, vvft, ctpl, die Sitzungsschlüssel): Ihre Secrets bleiben Dateien, bis jeder eine Referenz liest ([docs/md/moves.md](docs/md/moves.md) §1);
- die Zertifikats- und JWT-Anmeldungen des OpenBao-Treibers;
- ein Zeitplan, der den Durchgang auf einem Bestand ausführt, und eine Monitoring-Prüfung über den Messgrößen;
- die anderen Vault-Treiber (CyberArk, Conjur, KMIP, PKCS#11: Phase 3) — `show capabilities` sagt das je Backend;
- die Umschlagverschlüsselung von Paketen und Backups über safe (pkmg, prot) und Crypto-Shredding;
- Referenzen, die die Familien nach wfen über safe auflösen (prvd-Verbindungen, Identity-Provider) — [docs/md/secrets-today.md](docs/md/secrets-today.md) §4;
- der Principal aus der Identitätsschicht idpr (bis dahin ist der Aufrufer das Betriebssystemkonto).

## Dokumente

- [docs/md/manifesto.md](docs/md/manifesto.md) — die Versprechen
- [docs/md/design.md](docs/md/design.md) — das Design
- [docs/md/references.md](docs/md/references.md) — die Referenzsyntax und die alten Formen
- [docs/md/commands.md](docs/md/commands.md) — die Kommandos
- [docs/md/configs.md](docs/md/configs.md) — die Dateien, die Richtlinie, das Audit
- [docs/md/drivers.md](docs/md/drivers.md) — die Treiber (Entwicklung, alt, OpenBao)
- [docs/md/key-rotation.md](docs/md/key-rotation.md) — das Runbook einer Schlüsselrotation: die Überlappung, das Ende, der Weg zurück
- [docs/md/envelope.md](docs/md/envelope.md) — eine Datei verschlüsseln: die zwei Dateien, wer darf, eine Rotation
- [docs/md/signing-keys.md](docs/md/signing-keys.md) — Schlüssel, die signieren und ihr Backend nie verlassen
- [docs/md/leases.md](docs/md/leases.md) — der Lease-Tracker: Journal, Verbraucher, der Durchgang, der Alarm, die Messgrößen
- [docs/md/moves.md](docs/md/moves.md) — `move secrets`: die Datei-Secrets von AO in den Speicher, der Plan, der Lauf, der zweite Durchgang, der Weg zurück
- [docs/md/secrets-today.md](docs/md/secrets-today.md) — wie AO Secrets heute hält und wie safe sie übernimmt
- [docs/md/crate-evaluation.md](docs/md/crate-evaluation.md) — Crates für OpenBao/Vault, KMIP und PKCS#11
- [docs/md/plans.md](docs/md/plans.md) — die Arbeit danach (der OpenBao-Cluster, Umschlagverschlüsselung von Paketen, Bank-Backends)

## Diagramme

- Jedes Bild unten erzeugt `aoex diag` aus einer Quelle, die AO hält — nie von Hand gezeichnet; `aoex diag export --docs` auf dieser Seite zeichnet sie neu, und die Gate-Prüfung check-doc-diagrams der Flotte schlägt bei einem veralteten Bild fehl.
- Die Begriffe: Ein DAG (gerichteter azyklischer Graph) hat Pfeile in eine Richtung und keinen Pfad, der zurückführt — eine Karte, eine Build-Reihenfolge, eine Kette; ein DG (gerichteter Graph) darf einen haben — die Abhängigkeiten der Familien, ein Netzwerk, ein Zustandsautomat.

- Als UML-Komponente: was sie nutzt, wer sie nutzt, die Daemons, die sie mitbringt.

<!-- diag:view uml_component_safe -->
![UML: safe — Komponenten](docs/diagrams/types/uml_component_safe.svg)

- Die Anforderungen der Standards, denen seine Funktionen dienen (SysML-Anforderungsdiagramm).

<!-- diag:view sysml_requirement_safe -->
![SysML: safe — die Anforderungen, denen es dient](docs/diagrams/types/sysml_requirement_safe.svg)
