---
translated_from: {source: md/manifesto.md, sha256: c74257bc2b7f0e72207d8b944d0973100ced82d632161c490f013d5bd2673a82, lang: de}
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

- **1.1** Kein Secret- oder Schlüsselwert erscheint in der Konfiguration von AO, in Logs, Job-Definitionen, dem Asset-Graphen oder Paketen; ein Paket trägt nur einen umhüllten Datenschlüssel.
- **1.2** Ein Wert lebt nur im Speicher von AO, kurz, in einem Typ, der sich nicht ausgeben, klonen oder serialisieren lässt, und wird beim Freigeben mit Nullen überschrieben.
- **1.3** Ein Worker, der einen Wert hält, schreibt keinen Core-Dump, und niemand kann sich an ihn anhängen.
- **2.1** Eine Anfrage gelingt nur, wenn die Richtlinie von AO und die eigenen ACLs des Backends sie beide erlauben.
- **2.2** Ohne eine Regel, die sie erlaubt, wird eine Anfrage abgewiesen.
- **2.3** Ein Wert wird nur an einen Worker herausgegeben, der einen Job ausführt, nie an die GUI oder die Kommandozeile.
- **2.4** Einen Schlüssel zu vernichten braucht die höchste Vertrauensstufe, das Vier-Augen-Prinzip und ein Ticket, und es wird abgewiesen, solange ein Paket unter diesem Schlüssel einer Legal-Hold-Sperre unterliegt.
- **3.1** Jeder Zugriff ist eine Zeile in einem hash-verketteten Audit, die den Principal, den Job, den Grund und die Referenz nennt, nie den Wert.
- **3.2** Innerhalb eines Workflow-Laufs nennt das eigene Audit des Laufs die Secrets, die seine Schritte benutzt haben.
- **4.1** Banken behalten ihren Vault und ihren Key-Manager; AO passt sich ihnen an.
- **4.2** Der Entwicklungstreiber läuft nie in einem Produktions-Build.
- **4.3** Ein Kommando, das nicht gebaut ist, sagt das und schlägt fehl; es gibt nie vor, erfolgreich zu sein.

## Maximen

1. *Fragen Sie safe; behalten Sie nie.*
2. *Eine Referenz lässt sich ausgeben; ein Wert nie.*

## Wo die Versprechen stehen

- Drei Versprechen sind heute nicht ganz gehalten; die anderen gelten, wie sie dastehen.
- These 1.1, teilweise gehalten: safe löst Verweise auf, weist direkt eingetragene Werte ab und versiegelt den Datenschlüssel eines Pakets; die eigene Konfiguration von AO auf seinen Knoten hält ihre Secrets noch als private Dateien, weil der Speicher dort (OpenBao) installiert, aber nicht initialisiert ist. Die fehlende Arbeit: den Speicher in Betrieb nehmen und die Dateien in ihn verschieben.
- These 1.3, noch nicht gehalten: Die Härtung des Prozesses (kein Core-Dump, kein angehängter Debugger) ist gebaut, aber kein Programm ruft sie auf. Die fehlende Arbeit: Die Worker der Workflow-Engine und `aoex safe` rufen sie bei ihrem Start auf.
- These 2.4, teilweise gehalten: Eine Schlüsselversion zu vernichten braucht ein Ticket und, auf einem Produktionssystem, das Vier-Augen-Prinzip, und es wird abgewiesen, solange eine Datei unter ihr einer Legal-Hold-Sperre unterliegt; die höchste Vertrauensstufe wird nur verlangt, wo die Richtlinie des Bestands es sagt. Die fehlende Arbeit: die höchste Vertrauensstufe als Standard verlangen.
