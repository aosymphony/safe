---
translated_from: {source: md/envelope.md, sha256: 6142b3b5b50f0a4c956e234993ec57b9820248db49a8e16ef0cb3a18a22268ac, lang: de}
---

# Eine Datei verschlüsseln

`aoex safe encrypt file` verschlüsselt eine Datei unter einem eigenen Datenschlüssel; der Schlüsselverschlüsselungsschlüssel (KEK), der den Datenschlüssel umhüllt, verlässt nie sein Backend.

```sh
aoex safe encrypt file --file report.pdf --key safe://bao/kek/acme/retention-10y   # report.pdf.enc and report.pdf.enc.key
aoex safe decrypt file --file report.pdf.enc --out report.pdf
```

## Was herauskommt

| Datei | Was sie enthält |
|---|---|
| `<file>.enc` (oder `--out`) | die Daten, AES-256-GCM in authentifizierten Segmenten (fndns Stream-Format `AOCRYPT1`), und in ihrem Header den Datenschlüssel, wie er an jenem Tag umhüllt wurde |
| `<file>.enc.key` | der umhüllte Datenschlüssel, der zählt; kein Secret, dennoch Modus 0600 |

- Die beiden Dateien gehören zusammen: Verschieben, kopieren und sichern Sie beide.
- Die Klartextdatei bleibt; löschen Sie sie, wenn die verschlüsselte einmal geöffnet wurde.
- Eine vorhandene Datei wird nie ersetzt, eine verschlüsselte Datei wird nicht erneut verschlüsselt.
- Eine entschlüsselte Datei (Modus 0600) erscheint nur, wenn jedes Segment authentifiziert wurde; eine geänderte, abgeschnittene oder verlängerte Datei hinterlässt nichts.

## Wer darf

- Beide laufen als Schritt eines Workflows: AOs Richtlinie gibt einen Datenschlüssel an einen Worker, der einen Job ausführt, nie an ein von Hand eingegebenes Kommando (Exit 3).
- Die Richtlinie nennt für den Schlüssel die Operationen `generate-dek` (verschlüsseln) und `unwrap` (entschlüsseln); eine Regel kann die Job-Art `safe.encrypt-file` oder `safe.decrypt-file` verlangen.
- Das Audit (`aoex safe list events`) hält fest, wer, welcher Schlüssel, der Lauf und das Ergebnis; nie einen Schlüssel.

```yaml
policy:
  - refs: "safe://bao/kek/acme/*"
    operations: [generate-dek, unwrap]
```

## Eine Rotation des Schlüssels

- Das Ledger des Knotens kennt die Schlüsseldatei ab dem Moment, in dem sie geschrieben wird.
- `aoex safe end key` umhüllt den Datenschlüssel darin neu, bevor die alte Version endet; die verschlüsselten Daten ändern sich nicht ([key-rotation.md](key-rotation.md)).
- Eine Schlüsseldatei, die anderswohin verschoben oder kopiert wurde, ist dort nicht bekannt: `end key` nennt eine fehlende und behält die alte Version, eine Kopie bleibt unter der alten Version und öffnet sich nach deren Ende nicht mehr.
- Ohne ihre Schlüsseldatei öffnet sich die verschlüsselte Datei über ihren eigenen Header, solange die Version jenes Tages noch entschlüsselt.
- Ein Schlüssel, eine Referenz: Ein über zwei Backends benannter Schlüssel hat zwei Einträge im Ledger, und das Ende unter einem Namen kennt die Dateien unter dem anderen nicht.

## Nicht abgedeckt

- Pakete und Backups werden von pkgm und prot mit Schlüsseln aus deren eigener Konfiguration verschlüsselt; sie nutzen diese Kommandos nicht.
- Das Löschen einer Datei durch Vernichten ihres Schlüssels ist ein eigenes Kommando: `aoex safe delete key` ([key-rotation.md](key-rotation.md) §6).

## Nachweis

- `specs/test/e2e/openbao-keys-e2e.sh` (Szenario `openbao-keys-live`) gegen ein echtes OpenBao: vor, in und nach der Überlappung.
- Szenario `encrypt-file`; Unit-Tests von `safe-envelope`: ein geändertes Byte, ein Schnitt am Ende eines Segments, ein Byte mehr, ein anderer Schlüssel.
