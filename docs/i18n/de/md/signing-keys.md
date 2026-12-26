---
translated_from: {source: md/signing-keys.md, sha256: 7a8351bbd8fbc13164a98c99ffb0c6c74e8af53eca9d3e356cf0d700b990af9a, lang: de}
---

# Signaturschlüssel

Ein Signaturschlüssel liegt in der Transit-Engine von OpenBao und verlässt sie nie.
AO sendet, was signiert werden soll, und erhält die Signatur; der öffentliche Schlüssel ist offen.

## 1. Der Schlüssel

- `aoex safe create key --key <KEY_REFERENCE> --key-algorithm ec-p256` erzeugt ihn: nicht exportierbar, kein Klartext-Backup.
- Die Algorithmen: `ec-p256`, `ec-p384`, `ed25519`, `rsa-2048`, `rsa-3072`, `rsa-4096`.
- `aoex safe show key --key <KEY_REFERENCE>` gibt den öffentlichen Schlüssel aus; `--output json` hält ihn als `public_key` (PEM).
- Ein Signaturschlüssel wird nicht rotiert: Eine Signatur und ein Zertifikat nennen einen Schlüssel. Erzeugen Sie einen anderen Schlüssel und wechseln Sie zu ihm.

## 2. Die Signatur

- `aoex safe sign file --file <FILE> --key <KEY_REFERENCE>` schreibt sie in `<FILE>.sig` oder in die Datei, die `--out` nennt; eine vorhandene Datei wird nie ersetzt.

| Algorithmus | Signatur |
|---|---|
| `ec-p256` | ECDSA mit SHA-256, DER |
| `ec-p384` | ECDSA mit SHA-384, DER |
| `ed25519` | Ed25519, 64 Bytes |
| `rsa-2048`, `rsa-3072`, `rsa-4096` | RSA PKCS#1 v1.5 mit SHA-256 |

- Das sind die Formen, die eine Zertifikatsanforderung trägt: `aoex cert` lässt seine Anforderungen so signieren, wenn der Schlüsselspeicher eines Zertifikats eine `safe://`-Referenz ist.
- Signiert wird eine Datei von höchstens 16 MiB.

## 3. Wer darf

- AOs Zugriffsrichtlinie braucht eine Regel, die `sign` nennt; eine Regel ohne `operations` gewährt es nie.
- `create-key` wird ebenso genannt; `show key` braucht `list`.
- Eine Regel, die das Vier-Augen-Prinzip verlangt, weist `sign file` ab: Das Kommando nimmt keine Genehmigung entgegen.
- Das Audit (`aoex safe list events`) hält fest, wer mit welchem Schlüssel und welcher Version signiert hat, und den SHA-256 der Datei; auch eine Abweisung wird festgehalten.

## 4. Was nicht gebaut ist

- ML-DSA-Schlüssel, RSA-PSS-Signaturen, ein Signaturschlüssel in einem TPM über safe.
- Ein Signaturschlüssel auf einem PKCS#11-Token: in Vorbereitung.
