---
kind: explanation
---

# Encrypting a file

`aoex safe encrypt file` encrypts a file under a data key of its own; the key-encryption key (KEK) that wraps the data key never leaves its backend.

```sh
aoex safe encrypt file --file report.pdf --key safe://bao/kek/acme/retention-10y   # report.pdf.enc and report.pdf.enc.key
aoex safe decrypt file --file report.pdf.enc --out report.pdf
```

## What comes out

| File | What it holds |
|---|---|
| `<file>.enc` (or `--out`) | the data, AES-256-GCM in authenticated segments (fndn's stream format `AOCRYPT1`), and in its header the data key as it was wrapped that day |
| `<file>.enc.key` | the wrapped data key that counts; no secret, yet mode 0600 |

- The two files belong together: move, copy and back up both.
- The plain file stays; delete it when the encrypted one was opened once.
- A file that is there is never replaced, an encrypted file is not encrypted again.
- A decrypted file (mode 0600) appears only when every segment was authenticated; a changed, cut or extended file leaves nothing.

## Who may

- Both run as a step of a workflow: AO's policy hands a data key to a worker executing a job, never to a command typed by hand (exit 3).
- The policy names the operations `generate-dek` (encrypt) and `unwrap` (decrypt) for the key; a rule can ask for the job kind `safe.encrypt-file` or `safe.decrypt-file`.
- The audit (`aoex safe list events`) records who, which key, the run and the outcome; never a key.

```yaml
policy:
  - refs: "safe://bao/kek/acme/*"
    operations: [generate-dek, unwrap]
```

## A rotation of the key

- The node's ledger knows the key file from the moment it is written.
- `aoex safe end key` wraps the data key in it anew before the old version ends; the encrypted data does not change ([key-rotation.md](key-rotation.md)).
- A key file that was moved or copied elsewhere is not known there: `end key` names a missing one and keeps the old version, a copy stays under the old version and opens no more after its end.
- Without its key file the encrypted file opens by its own header, as long as the version of that day still unwraps.
- One key, one reference: a key named through two backends has two entries in the ledger, and the end under one name does not know the files under the other.

## Not covered

- Packages and backups are encrypted by pkgm and prot with keys of their own configuration; they do not use these commands.
- The deletion of a file by destroying its key is a command of its own: `aoex safe delete key` ([key-rotation.md](key-rotation.md) §6).

## Proof

- `specs/test/e2e/openbao-keys-e2e.sh` (scenario `openbao-keys-live`) against a real OpenBao: before, in and after the overlap.
- Scenario `encrypt-file`; unit tests of `safe-envelope`: a changed byte, a cut at a segment's end, a byte more, another key.
