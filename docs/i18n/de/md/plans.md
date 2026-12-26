---
translated_from: {source: md/plans.md, sha256: b7deb67c11a8a7fe817a2ed44297fa7569d03ef52ffd2c246c3229e0a49263ba, lang: de}
---

# Pläne

Was gebaut ist, steht im Status der README; dies ist die Arbeit danach, nach Phasen (Design §11).

## Phase 1: OpenBao / Vault

- Authentifizierung per FreeIPA-Client-Zertifikat oder idra-JWT neben den gebauten Token- und AppRole-Anmeldungen; bis FreeIPA läuft, eine AppRole-Secret-ID, als verschlüsselte systemd-Credential gehalten ([secrets-today.md](secrets-today.md) §4.3).
- Der OpenBao-Cluster auf ao01–ao03 (drei Knoten, Raft auf lokalen Platten, Cluster-Verkehr im 100-GbE-Netz): offene Entscheidungen — ob er auf den Knoten läuft und wer die Shamir-Unseal-Schlüssel hält (oder welches Auto-Unseal); dort ist nichts installiert.
- wfens Leases, von der Engine selbst erneuert für einen Schritt, der länger dauert als seine Lease (heute erneuert sie der geplante Durchlauf, [leases.md](leases.md) §10); ein Schritt eines Petri-Netzes, der eine dynamische Credential nimmt.
- Ein Zeitplan, der `aoex safe renew leases` auf einem Bestand ausführt, und ein moni-Check-Paket über die Messgrößen von `aoex safe list leases --emit gauges` ([leases.md](leases.md) §7).
- Der Treiber gegen einen Cluster: ein Leader-Wechsel während eines Jobs, eine darüber hinweg erneuerte Lease; HashiCorp Vault selbst; Datenbank-Engines neben PostgreSQL.
- Die nächsten Nutzer von Referenzen: prvd-Verbindung `<field>_ref`, dann Client-Secrets von Identity-Providern ([secrets-today.md](secrets-today.md) §4.2).
- Ein Cache aufgelöster Werte pro Job (standardmäßig aus, im Speicher, nicht länger als der Job) für Läufe, deren Schritte eine Referenz oft lesen.
- Die Härtung von wfens Worker (`RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0, Design §3.3), bevor er einen Wert hält.
- Ein prot-Backup-Job nimmt eine dynamische Datenbank-Credential und widerruft sie am Job-Ende (der Tracker löst den Alarm aus, wenn er es nicht tut).
- Der Principal kommt aus idpr (`AoPrincipal` von `idpr-core` ersetzt `safe_core::AoPrincipal`).

## Phase 1: Signaturschlüssel

- Gebaut: Die Transit-Engine von OpenBao signiert ([signing-keys.md](signing-keys.md)), und `aoex cert` lässt seine Anforderungen über das Kommando signieren; keine der beiden Familien bindet die andere ein.
- Signaturschlüssel in einem PKCS#11-Token und bei einem KMIP-Schlüsselmanager, mit diesen Treibern.
- ML-DSA-Schlüssel, sobald nachgewiesen ist, dass die Transit-Engine von OpenBao sie erzeugt.

## Phase 2: Umschlagverschlüsselung

- `safe-envelope` verschlüsselt Dateien ([envelope.md](envelope.md)); seine Integration mit dem Paket-Schreiber und -Leser von pkgm.
- Crypto-Shredding mit Vertrauensstufe aal3, Vier-Augen-Prinzip, einem Ticket und der Legal-Hold-Prüfung (prots `legal-holds.json`).

## Phase 3: Bank-Backends

- `safe-drv-cyberark-ccp`, `safe-drv-conjur`, `safe-drv-kmip` (auf `kmip-protocol`, getestet gegen PyKMIP), `safe-drv-pkcs11` (auf `cryptoki`, getestet gegen SoftHSM2).
- `aoex safe render manifest` für CyberArk und KMIP, und als Terraform, wo es Provider gibt.
