# Rotating a key-encryption key

A key-encryption key (KEK) lives in OpenBao's transit engine and never leaves it; it wraps the data keys under which data is encrypted.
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

- EACH NODE HAS ITS OWN LEDGER (`$AO_DATA/state/safe/keys/`): the node that rotated does not know what another node holds. Step 5 before step 6, else the other node's data keys unwrap nothing until the way back below.
- ONE KEY, ONE REFERENCE: a key named through two backends has two entries in the ledger; its end under one name does not know the files noted under the other.
- `aoex safe end key` without a reference does step 5 or 6 for every key of the node's ledger.

## 4. The way back

- A rotation is not undone: the old version stays readable for the overlap, which is the time to find what does not work with the new one.
- An ended version is put back by OpenBao's operators, as long as its material was not trimmed: `min_decryption_version` of the key set to the old version (`POST <mount>/keys/<name>/config`).
- AO has no command that destroys key material.
- An answer that never came (the network, a crash) is settled by the next `end key` or `rotate key`: the ledger was written before OpenBao was asked and is compared with the versions OpenBao names.

## 5. What is recorded

- The audit (`aoex safe list events`): who, which key, which version, the ticket, the approval; never a key.
- The ledger: versions, times, the approval, and the files that hold a wrapped data key; no key material.
