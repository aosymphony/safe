---
kind: guide
---

# Rotating a key-encryption key

A key-encryption key (KEK) lives in its backend — OpenBao's transit engine, a PKCS#11 token or a KMIP key manager — and never leaves it; it wraps the data keys under which data is encrypted.
A rotation gives it a new version; the data is not encrypted again.

Nothing here runs by itself: AO ships no schedule for a rotation or for its end.

## 1. The stages

| stage | new data keys | data keys wrapped before | how it starts |
|---|---|---|---|
| before | version 1 | version 1 unwraps | `aoex safe create key` |
| overlap | version 2 | versions 1 and 2 unwrap | `aoex safe rotate key` |
| ended | version 2 | wrapped anew under version 2; version 1 unwraps nothing | `aoex safe end key`, after the overlap |

- The overlap is `--overlap-seconds`, seven days unless said.
- `end key` first wraps the data keys this node knows anew, then ends the old version.
- A data key that cannot be wrapped anew keeps the old version alive: `end key` names the file and exits 1.
- `end key` before the overlap is over wraps anew, ends nothing and exits 1.

## 2. Who may

- AO's access policy needs a rule that names the operations: `create-key`, `rotate` (it covers the end too) and `list` (for `show key`); a rule without `operations` never grants the first two.
- A production backend needs four eyes for `rotate key`: another account approves exactly this key, this version and this overlap; the approval is used once.
- The approval of a rotation covers the end of the version it replaced.
- A backend is a production system unless its settings say `production: false`.
- An estate without accounts, or without the account family, cannot rotate a key of a production backend.

## 3. The run

1. `aoex safe show key --key <KEY_REFERENCE>`: the versions, and that no rotation is open.
2. `aoex safe rotate key --key <KEY_REFERENCE> --ticket CHG-… --dry-run true`: what it would do, and the line an approval is requested for.
3. `aoex usrm request approval --for "<that line>"`: the request; another account grants it with `aoex usrm grant approval --request <ID>`.
4. `aoex safe rotate key --key <KEY_REFERENCE> --ticket CHG-… --changes-approval <ID>`: the new version; the answer names the end of the overlap.
5. After the overlap, on every OTHER node that holds data keys of this key: `aoex safe end key --key <KEY_REFERENCE>`: it wraps them anew and ends nothing.
6. Then on the node that rotated: `aoex safe end key --key <KEY_REFERENCE> --dry-run true`, and without `--dry-run`.
7. `aoex safe show key --key <KEY_REFERENCE>`: the old version is `ended`.

- THE OTHER NODES ARE ASKED when the setting `safe.keys.nodes` names them: before a version ends, `end key` reads every node's own holders (`aoex safe show key --output json` there, over ssh with a key; the account needs `list` on the key in that node's policy). A holder still under the old version, one that cannot be read, or a node that does not answer: nothing ends, exit 1, each reason on a line of its own. The holders of this node are wrapped anew all the same. Without the setting no node is asked, and the output says so.
- EACH NODE HAS ITS OWN LEDGER (`$AO_DATA/state/safe/keys/`): the node that rotated does not know what another node holds. Step 5 before step 6, else the other node's data keys unwrap nothing until the way back below.
- ONE KEY, ONE REFERENCE: a key named through two backends has two entries in the ledger; its end under one name does not know the files noted under the other.
- `aoex safe end key` without a reference does step 5 or 6 for every key of the node's ledger.

## 4. The way back

- A rotation is not undone: the old version stays readable for the overlap, which is the time to find what does not work with the new one.
- An ended version is put back by OpenBao's operators, as long as its material was not trimmed: `min_decryption_version` of the key set to the old version (`POST <mount>/keys/<name>/config`).
- `aoex safe delete key` destroys key material for good: crypto-shredding, §6; after it the way back is gone.
- An answer that never came (the network, a crash) is settled by the next `end key` or `rotate key`: the ledger was written before OpenBao was asked and is compared with the versions OpenBao names.

## 5. What is recorded

- The audit (`aoex safe list events`): who, which key, which version, the ticket, the approval; never a key.
- The ledger: versions, times, the approval, and the files that hold a wrapped data key; no key material.

## 6. Crypto-shredding: `delete key`

`aoex safe delete key --key <KEY_REFERENCE> --version <N> --ticket CHG-…` destroys the material of version N and of every version before it, for good: every data key wrapped under them can never be unwrapped again, and the data it encrypted is unreadable.

- Only ended versions (`end key` first), never the newest; a signing key is not shredded.
- A ticket is required; on a production backend the approval of another account (`--changes-approval`), as for `rotate key`; AO's policy must allow `destroy` on the key.
- A key whose path has a `legal-hold` segment is refused.
- The files of the node's ledger that hold a data key wrapped under those versions are the files that become unreadable; a standing legal hold over any of them refuses the whole command. The hold is the record of the chain the file lies in (`legal-holds.json` of prot and pkcm, the first one above the file); an active hold has no `released_at`; a record that cannot be read counts as a hold. A file of the ledger that cannot be read (a share that is not mounted) refuses the command too: `end key --forget-missing true` forgets a file that is gone for good.
- The nodes of `safe.keys.nodes` are asked for their files too: one under a legal hold, one that cannot be read or a node that does not answer refuses the command; the other files are named as unreadable (`<node>:<file>`), in the audit too. Their entries stay in the ledger of their node until `end key --forget-missing true` there. Without the setting no other node is asked, and the output says so.
- `--dry-run true` names the versions and the files that would become unreadable and destroys nothing.
- The audit names the key, the versions, the ticket, the approval and every file made unreadable; the ledger drops those files.
- Exit 0 destroyed (or nothing left to destroy), 1 a backend failure, 2 usage, 3 refused (policy, four eyes, ticket, legal hold).
- On OpenBao the versions are trimmed (`min_available_version`); on a PKCS#11 token the objects are destroyed (`C_DestroyObject`); in a KMIP key manager the objects are destroyed (`Destroy`).
