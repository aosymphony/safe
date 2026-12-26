---
translated_from: {source: md/manifesto.md, sha256: 28763f5de5c7d14a8152598d365a849f5d6f3b75fd440bdbd2d91340dc10ec1b, lang: de}
---

# Das safe-Manifest

**AO hält Referenzen, nie Secrets.**

safe ist die Secret- und Schlüsselschicht von AO: Jede Komponente fragt safe über ihre Referenz nach einem Zugangsdatum oder einem Schlüssel, und der Bestand entscheidet, welcher Vault, welches PAM oder welcher Key-Manager antwortet.

## Werte

- **Referenzen** mehr als Werte in der Konfiguration.
- **Der Vault des Kunden** mehr als ein eigener Vault von AO.
- **Im Zweifel geschlossen (Fail closed)** mehr als Bequemlichkeit.
- **Zurechenbarer Zugriff** mehr als anonymes Lesen.
- **Ein Referenzmodell** mehr als eine Syntax je Familie.

## Thesen

- **1.1** Kein Secret- oder Schlüsselwert gehört in die Konfiguration von AO, in Logs, Job-Definitionen, den Asset-Graphen oder Pakete; ein Paket trägt nur einen umhüllten Datenschlüssel.
- **1.2** Ein Wert lebt nur im Speicher von AO, kurz, in einem Typ, der sich nicht ausgeben, klonen oder serialisieren lässt, und wird beim Freigeben mit Nullen überschrieben.
- **1.3** Ein Worker, der einen Wert hält, soll keinen Core-Dump schreiben und einen angehängten Debugger abweisen (gebaut, noch nicht eingeschaltet).
- **2.1** Eine Anfrage gelingt nur, wenn die Richtlinie von AO und die eigenen ACLs des Backends sie beide erlauben.
- **2.2** Ohne eine Regel, die sie erlaubt, wird eine Anfrage abgewiesen.
- **2.3** Ein Wert wird nur an einen Worker herausgegeben, der einen Job ausführt, nie an die GUI oder die Kommandozeile.
- **2.4** Eine Schlüsselversion zu vernichten braucht ein Ticket und, auf einem Produktionssystem, das Vier-Augen-Prinzip; die Richtlinie des Bestands kann die höchste Vertrauensstufe verlangen; es wird abgewiesen, solange eine Datei unter ihr einer Legal-Hold-Sperre unterliegt.
- **3.1** Jeder Zugriff ist eine Zeile in einem hash-verketteten Audit, die den Principal, den Job, den Grund und die Referenz nennt, nie den Wert.
- **3.2** Innerhalb eines Workflow-Laufs nennt das eigene Audit des Laufs die Secrets, die seine Schritte benutzt haben.
- **4.1** Banken behalten ihren Vault und ihren Key-Manager; AO passt sich ihnen an.
- **4.2** Der Entwicklungstreiber läuft nie in einem Produktions-Build.
- **4.3** Ein Kommando, das nicht gebaut ist, sagt das und schlägt fehl; es gibt nie vor, erfolgreich zu sein.

## Maximen

1. *Fragen Sie safe; behalten Sie nie.*
2. *Eine Referenz lässt sich ausgeben; ein Wert nie.*
