---
translated_from: {source: md/key-rotation.md, sha256: 5a3dbd58c7c2eae0530020f2887874a7f5a2ef50ab249b6ddedb669cbbe7e284, lang: de}
---

# Einen Schlüsselverschlüsselungsschlüssel rotieren

Ein Schlüsselverschlüsselungsschlüssel (KEK) liegt in seinem Backend — der Transit-Engine von OpenBao, einem PKCS#11-Token oder einem KMIP-Schlüsselmanager — und verlässt es nie; er umhüllt die Datenschlüssel, unter denen Daten verschlüsselt werden.
Eine Rotation gibt ihm eine neue Version; die Daten werden nicht erneut verschlüsselt.

Nichts hier läuft von selbst: AO liefert keinen Zeitplan für eine Rotation oder ihr Ende.

## 1. Die Stufen

| Stufe | neue Datenschlüssel | zuvor umhüllte Datenschlüssel | wie sie beginnt |
|---|---|---|---|
| vorher | Version 1 | Version 1 entschlüsselt | `aoex safe create key` |
| Überlappung | Version 2 | Versionen 1 und 2 entschlüsseln | `aoex safe rotate key` |
| beendet | Version 2 | unter Version 2 neu umhüllt; Version 1 entschlüsselt nichts | `aoex safe end key`, nach der Überlappung |

- Die Überlappung ist `--overlap-seconds`, sieben Tage, wenn nichts anderes angegeben ist.
- `end key` umhüllt zuerst die Datenschlüssel neu, die dieser Knoten kennt, und beendet dann die alte Version.
- Ein Datenschlüssel, der sich nicht neu umhüllen lässt, hält die alte Version am Leben: `end key` nennt die Datei und endet mit Exit 1.
- `end key` vor dem Ende der Überlappung umhüllt neu, beendet nichts und endet mit Exit 1.

## 2. Wer darf

- AOs Zugriffsrichtlinie braucht eine Regel, die die Operationen nennt: `create-key`, `rotate` (deckt auch das Ende ab) und `list` (für `show key`); eine Regel ohne `operations` gewährt die ersten beiden nie.
- Ein Produktions-Backend verlangt für `rotate key` das Vier-Augen-Prinzip: Ein anderes Konto genehmigt genau diesen Schlüssel, diese Version und diese Überlappung; die Genehmigung wird einmal verwendet.
- Die Genehmigung einer Rotation deckt das Ende der Version ab, die sie ersetzt hat.
- Ein Backend ist ein Produktionssystem, sofern seine Einstellungen nicht `production: false` sagen.
- Ein Bestand ohne Konten oder ohne die Kontenfamilie kann keinen Schlüssel eines Produktions-Backends rotieren.

## 3. Der Ablauf

1. `aoex safe show key --key <KEY_REFERENCE>`: die Versionen, und dass keine Rotation offen ist.
2. `aoex safe rotate key --key <KEY_REFERENCE> --ticket CHG-… --dry-run true`: was es tun würde, und die Zeile, für die eine Genehmigung angefordert wird.
3. `aoex usrm request approval --for "<that line>"`: die Anforderung; ein anderes Konto gewährt sie mit `aoex usrm grant approval --request <ID>`.
4. `aoex safe rotate key --key <KEY_REFERENCE> --ticket CHG-… --changes-approval <ID>`: die neue Version; die Antwort nennt das Ende der Überlappung.
5. Nach der Überlappung auf jedem ANDEREN Knoten, der Datenschlüssel dieses Schlüssels hält: `aoex safe end key --key <KEY_REFERENCE>`: Es umhüllt sie neu und beendet nichts.
6. Dann auf dem Knoten, der rotiert hat: `aoex safe end key --key <KEY_REFERENCE> --dry-run true`, und ohne `--dry-run`.
7. `aoex safe show key --key <KEY_REFERENCE>`: Die alte Version ist `ended`.

- JEDER KNOTEN HAT SEIN EIGENES LEDGER (`$AO_DATA/state/safe/keys/`): Der Knoten, der rotiert hat, weiß nicht, was ein anderer Knoten hält. Schritt 5 vor Schritt 6, sonst entschlüsseln die Datenschlüssel des anderen Knotens nichts mehr bis zum Rückweg unten.
- EIN SCHLÜSSEL, EINE REFERENZ: Ein über zwei Backends benannter Schlüssel hat zwei Einträge im Ledger; sein Ende unter einem Namen kennt die unter dem anderen notierten Dateien nicht.
- `aoex safe end key` ohne Referenz führt Schritt 5 oder 6 für jeden Schlüssel im Ledger des Knotens aus.

## 4. Der Rückweg

- Eine Rotation wird nicht rückgängig gemacht: Die alte Version bleibt für die Überlappung lesbar; das ist die Zeit, um zu finden, was mit der neuen nicht funktioniert.
- Eine beendete Version stellen die Betreiber von OpenBao wieder her, solange ihr Material nicht gekürzt wurde: `min_decryption_version` des Schlüssels auf die alte Version gesetzt (`POST <mount>/keys/<name>/config`).
- `aoex safe delete key` vernichtet Schlüsselmaterial endgültig: Crypto-Shredding, §6; danach gibt es keinen Rückweg mehr.
- Eine Antwort, die nie kam (das Netz, ein Absturz), klärt das nächste `end key` oder `rotate key`: Das Ledger wurde geschrieben, bevor OpenBao gefragt wurde, und wird mit den Versionen verglichen, die OpenBao nennt.

## 5. Was festgehalten wird

- Das Audit (`aoex safe list events`): wer, welcher Schlüssel, welche Version, das Ticket, die Genehmigung; nie ein Schlüssel.
- Das Ledger: Versionen, Zeiten, die Genehmigung und die Dateien, die einen umhüllten Datenschlüssel halten; kein Schlüsselmaterial.

## 6. Crypto-Shredding: `delete key`

`aoex safe delete key --key <KEY_REFERENCE> --version <N> --ticket CHG-…` vernichtet das Material der Version N und jeder Version davor endgültig: Kein darunter umhüllter Datenschlüssel lässt sich je wieder entschlüsseln, und die damit verschlüsselten Daten sind unlesbar.

- Nur beendete Versionen (zuerst `end key`), nie die neueste; ein Signaturschlüssel wird nicht vernichtet.
- Ein Ticket ist Pflicht; auf einem Produktions-Backend die Genehmigung eines anderen Kontos (`--changes-approval`), wie bei `rotate key`; AOs Richtlinie muss `destroy` für den Schlüssel erlauben.
- Ein Schlüssel, dessen Pfad ein Segment `legal-hold` hat, wird abgewiesen.
- Die Dateien im Ledger des Knotens, die einen unter diesen Versionen umhüllten Datenschlüssel halten, sind die Dateien, die unlesbar werden; ein bestehender Legal Hold über einer davon weist das ganze Kommando ab. Der Hold ist der Datensatz der Kette, in der die Datei liegt (`legal-holds.json` von prot und pkcm, der erste oberhalb der Datei); ein aktiver Hold hat kein `released_at`; ein Datensatz, der nicht gelesen werden kann, gilt als Hold.
- `--dry-run true` nennt die Versionen und die Dateien, die unlesbar würden, und vernichtet nichts.
- Das Audit nennt den Schlüssel, die Versionen, das Ticket, die Genehmigung und jede unlesbar gemachte Datei; das Ledger streicht diese Dateien.
- Exit 0 vernichtet (oder nichts mehr zu vernichten), 1 ein Backend-Fehler, 2 Aufruf, 3 abgewiesen (Richtlinie, Vier-Augen-Prinzip, Ticket, Legal Hold).
- Auf OpenBao werden die Versionen gekürzt (`min_available_version`); auf einem PKCS#11-Token werden die Objekte vernichtet (`C_DestroyObject`); in einem KMIP-Schlüsselmanager werden die Objekte vernichtet (`Destroy`).
