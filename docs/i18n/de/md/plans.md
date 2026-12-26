---
translated_from: {source: md/plans.md, sha256: 0acc7b0b980f7fd5130256c58d918b81ff9db358305fea794738e104c6d978cf, lang: de}
---

# Pläne

Was gebaut ist, steht im Status der README; dies ist die Arbeit danach, nach Phasen (Design §11).

## Phase 1: OpenBao / Vault

- Der OpenBao-Cluster auf ao01–ao03 (drei Knoten, Raft auf lokalen Platten, Cluster-Verkehr im 100-GbE-Netz): vom Knoten-Kit von op/ao installiert, nicht initialisiert; seine Initialisierung ist die Sitzung der Schlüsselhalter, der Umzug der Secrets von AO folgt darauf.
- wfens Leases, von der Engine selbst erneuert für einen Schritt, der länger dauert als seine Lease (heute erneuert sie der geplante Durchlauf, [leases.md](leases.md) §10); ein Schritt eines Petri-Netzes, der eine dynamische Credential nimmt.
- Ein moni-Check-Paket über die Messgrößen von `aoex safe list leases --emit gauges` ([leases.md](leases.md) §7); der Durchlauf selbst wird als Zeitplan `safe-leases` ausgeliefert, ausgeschaltet.
- Der Treiber `bao` gegen HashiCorp Vault selbst (dessen statische Secrets werden über `vault-kv` gelesen, gegen Vault 2.2 nachgewiesen); MongoDB, wo OpenBao sein Plugin mitliefert; Oracle über sein externes Plugin.
- Anmeldungen über Kubernetes und Cloud-IAM; eine Auslieferung für Kubernetes (ein Provider des External Secrets Operator oder ein CSI-Treiber), sobald das Design entschieden ist.
- Ein Cache aufgelöster Werte pro Job (standardmäßig aus, im Speicher, nicht länger als der Job) für Läufe, deren Schritte eine Referenz oft lesen.
- Die Härtung der Worker (`RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0, Design §3.3), von wfen und vom eigenen Programm von safe aufgerufen, bevor sie einen Wert halten: `harden_process` ist gebaut, nichts ruft es auf.
- Ein prot-Backup-Job nimmt eine dynamische Datenbank-Credential und widerruft sie am Job-Ende (der Tracker löst den Alarm aus, wenn er es nicht tut).
- Der Principal kommt aus idpr (`AoPrincipal` von `idpr-core` ersetzt `safe_core::AoPrincipal`).

## Phase 1: die Sicherheitslage des Speichers

- Gebaut: `aoex safe check store` ([posture.md](posture.md)) — die Sicherheitslage eines OpenBao und seiner Transit-Schlüssel als Befunde und das Dokument für die Leser.
- secm liest das Dokument in sein Ledger (der Leser gehört zu secm), mit den Standard-IDs von secm an den Befunden des Speichers.
- Ein ausgelieferter Zeitplan für das Lesen, mit der Anmeldung der Richtlinie des Lesers.
- Die Sicherheitslage eines KMIP-Schlüsselmanagers, eines PKCS#11-Tokens und eines Schlüsseldienstes einer Cloud, sobald jeder einen Treiber hat, der gefragt werden kann.
- Ein Auto-Unseal-Seal und ein Listener ohne TLS, an einem echten OpenBao gelesen (bisher an aufgezeichneten Antworten beurteilt).

## Phase 1: wohin ein gefundenes Secret führt

- Gebaut: `aoex safe trace secret` ([reach.md](reach.md)) — ein gefundener privater Schlüssel zu den Konten und Zertifikaten, die er öffnet, ein gefundener Wert zu den Secrets des Speichers, die ihn halten, ein gefundenes OpenBao-Token zu seinen Richtlinien, und das Dokument für die Leser.
- Ein aufgezeichneter Lauf auf ao01–ao03 als root und gegen das OpenBao des Bestands (bisher an Schlüsseln der Tests und am Stellvertreter nachgewiesen).
- secm liest das Dokument und hebt den Schweregrad seiner Befunde `secret-not-in-safe` an (der Leser gehört zu secm).
- Die Zertifikate im Inventar der Familie cert als Quelle, über ein Kommando von cert, das Hashes öffentlicher Schlüssel auflistet.
- Die Liste der Fingerabdrücke des Bestands, geschrieben von einem Kommando, das die `authorized_keys` jedes Knotens liest.
- Ein Schlüssel eines Cloud-Kontos oder eines anderen Produkts, bei seinem Aussteller verfolgt, sobald der Treiber des Providers gefragt werden kann.

## Phase 1: Signaturschlüssel

- Gebaut: Die Transit-Engine von OpenBao und ein PKCS#11-Token signieren ([signing-keys.md](signing-keys.md)), und `aoex cert` lässt seine Anforderungen über das Kommando signieren; keine der beiden Familien bindet die andere ein.
- ML-DSA-Schlüssel, sobald die Transit-Engine von OpenBao sie erzeugt (OpenBao 2.7.3 tut es nicht).

## Phase 2: Umschlagverschlüsselung

- `safe-envelope` verschlüsselt Dateien ([envelope.md](envelope.md)); seine Integration mit dem Paket-Schreiber und -Leser von pkgm.
- Gebaut: Crypto-Shredding (`delete key`, [key-rotation.md](key-rotation.md) §6); die Vertrauensstufe aal3 dafür, sobald der Principal aus idpr kommt.

## Phase 3: Bank-Backends

- Gebaut: `safe-drv-pkcs11` (auf `cryptoki`, nachgewiesen gegen SoftHSM2) und `safe-drv-kmip` (eigenes KMIP 1.4, nachgewiesen gegen PyKMIP).
- `safe-drv-cyberark-ccp`, `safe-drv-conjur` und ein Treiber für Azure Key Vault: Jeder braucht eine Instanz des Produkts, um nachgewiesen zu werden.
- `aoex safe render manifest` für CyberArk und KMIP; als OpenTofu erzeugt es die OpenBao-Richtlinien (`--format tofu`).
- GUI-Fenster von safe neben der Secrets-Tabelle (Leases, Schlüssel, das Audit mit dem Zustand seiner Kette).
