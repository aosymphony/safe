---
kind: explanation
---

# Signing keys

A signing key lives in OpenBao's transit engine or on a PKCS#11 token and never leaves it.
AO sends what is to be signed and gets the signature; the public key is open.

## 1. The key

- `aoex safe create key --key <KEY_REFERENCE> --key-algorithm ec-p256` makes it: not exportable, no plaintext backup.
- The algorithms: `ec-p256`, `ec-p384`, `ed25519`, `rsa-2048`, `rsa-3072`, `rsa-4096`; a PKCS#11 token makes all of them but `ed25519` ([drivers.md](drivers.md) §7).
- `aoex safe show key --key <KEY_REFERENCE>` prints the public key; `--output json` holds it as `public_key` (PEM).
- A signing key is not rotated: a signature and a certificate name one key. Create another key and move to it.

## 2. The signature

- `aoex safe sign file --file <FILE> --key <KEY_REFERENCE>` writes it into `<FILE>.sig`, or the file `--out` names; a file that is there is never replaced.

| algorithm | signature |
|---|---|
| `ec-p256` | ECDSA with SHA-256, DER |
| `ec-p384` | ECDSA with SHA-384, DER |
| `ed25519` | Ed25519, 64 bytes |
| `rsa-2048`, `rsa-3072`, `rsa-4096` | RSA PKCS#1 v1.5 with SHA-256 |

- These are the forms a certificate request carries: `aoex cert` has its requests signed this way when a certificate's key store is a `safe://` reference.
- A file of at most 16 MiB is signed.

## 3. Who may

- AO's access policy needs a rule that names `sign`; a rule without `operations` never grants it.
- `create-key` is named the same way; `show key` needs `list`.
- A rule that requires four eyes refuses `sign file`: the command takes no approval.
- The audit (`aoex safe list events`) holds who signed, with which key and version, and the SHA-256 of the file; a refusal is recorded too.

## 4. What is not built

- ML-DSA keys, RSA-PSS signatures, a signing key in a TPM through safe.
- Signing keys in a KMIP key manager.
