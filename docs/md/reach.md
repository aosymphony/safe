---
kind: explanation
---

# Where a found secret leads: `trace secret`

`aoex safe trace secret` takes the secrets found in a file or a tree (the findings of `aoex safe scan secrets`) and says what each one opens: the accounts a private key lets in, the certificates it is the key of, the secrets of the store that hold the same value, the policies of a token.
It is what a security platform shows as the path from an exposed key to what it opens, on AO's own data.
It reads only; it changes nothing; it never shows a value.

## 1. The three results

Every source answers for every found secret with one of three results.

| result | meaning |
|---|---|
| `LEAD` | what the secret opens, with a severity (critical, high) and a fix |
| `UNKNOWN` | the source was not read or the secret was not compared; the reason is named |
| `none` | the source was read and does not hold the secret; what was read is counted |

- No result says that a secret leads nowhere: a kind without a trace is `UNKNOWN — no trace for this kind`.
- A secret the account may not read is `UNKNOWN` with the reason, never `none`.
- `none` beside an `UNKNOWN` of the same source covers only the part that was read.
- The exit code: 0 no lead (unknowns are named), 1 a lead, 2 usage, 3 a store refused by AO's policy.

## 2. What is traced

| found | source | compared by | lead | severity |
|---|---|---|---|---|
| a private key | `ssh`: `~/.ssh/authorized_keys` and `authorized_keys2` of the accounts of this node | the SSH fingerprint of its public key | `opens the account X on the node Y (<file> line N)` | critical for `root`, high otherwise |
| a private key | `ssh`: the estate's list of fingerprints (`safe.reach.ssh-fingerprints-file`) | the same fingerprint | `opens the account X on the node Y (by the estate's list of fingerprints, …)` | critical for `root`, high otherwise |
| a private key | `certificate`: the certificates of `safe.reach.certificates` or `--certs` | the hash of its public key | `is the key of the certificate Z (<file>)` | high |
| any value of at least `safe.reach.min-length` characters | `store`: the secrets of the OpenBao backend(s) | a keyed hash of this run (§3) | `is the value of safe://…#<field> — used by <consumers>` | high |
| an OpenBao or Vault token (by its shape) | `token`: the configured backend, with `--lookup true` only | `auth/token/lookup-self` (§4) | `is a live token of the store B: policies …; <time left>` | critical with the policy `root`, high otherwise |
| any other kind | `kind` | — | none: `UNKNOWN — no trace for this kind` | — |

- The found secrets are the findings of `scan secrets` under `--path`: a file or a directory, `--all-files true` for files that are no configuration (a key file without an extension); `--key` and `--line` choose among them.
- A value found on one line by two rules (a token under a secret name) is one secret.
- A private key is read in OpenSSH's own form, PKCS#1 (`RSA PRIVATE KEY`), SEC1 (`EC PRIVATE KEY`) and PKCS#8 (`PRIVATE KEY`); RSA, ECDSA P-256, P-384, P-521 and Ed25519.
- The SSH fingerprint is `SHA256:…` as `ssh-keygen -lf` prints it; the public-key hash is the SHA-256 of the DER SubjectPublicKeyInfo, as `openssl pkey -pubout -outform der | sha256sum` prints it.
- Both are shown: a fingerprint of a public key is public.
- An OpenSSH key under a passphrase still shows its public half; a PEM key under a passphrase gives none and is `UNKNOWN` with that reason.
- A private key is also compared with the store as a value: its block, lines trimmed.
- The accounts are those of `safe.reach.accounts-file` (`/etc/passwd`); an account whose `authorized_keys` this account may not read is `UNKNOWN`, named, and not compared.
- Not read: an account of a directory service that is not in the accounts file; keys sshd takes from another place (`AuthorizedKeysFile`, `AuthorizedKeysCommand`); certificates of SSH certificate authorities.
- The estate's list has one record per line, `<node> <account> SHA256:<fingerprint>`, `#` starts a comment; a line of another form makes the whole list `UNKNOWN`.
- The certificates are PEM `CERTIFICATE` blocks in the files and directories named (six levels deep, links not followed); `ao` names `$AO_DATA/ao/tls`.
- The inventory of the family cert is not asked: safe links no crate of cert; its certificates are compared where their files are named.
- The consumers of a store secret are the rows of `aoex safe list secrets` on this node whose reference names it; none there is said as `no consumer in AO's inventory of this node`.
- A value of an AWS, GitHub, Slack or Google key or a JSON Web Token is compared with the store; what it opens at its issuer is not asked: `UNKNOWN — no trace for this kind`.

## 3. Never the value

| step | what happens to the value |
|---|---|
| read | the found value is read back from its line into a buffer that is wiped when dropped (`safe_core::Secret`: no `Debug`, no `Display`, no serialisation) |
| a private key | its public key is derived on AO's crypto provider (aws-lc-rs); only the public key is kept |
| the keyed hash | HMAC-SHA-256 under 32 random bytes drawn for this run; the key is dropped with the run |
| the store's side | each field of each secret is hashed with the same key inside the driver (`safe_drv_bao::reach`); the store's answer is wiped there; only the field's name and its hash leave the driver |
| the compare | hash against hash; the hashes are dropped with the run |
| the output | the file, the line, the rule, the key's name, the value's length, a public key's fingerprint, references, names of accounts and certificates |
| the audit | the file, the line, the rule, the counts — and one line per secret of the store that was read |

- A keyed hash is never printed, logged or kept: it says nothing after its run, and inside its run it would let two outputs be joined.
- A value is compared as its text with every line trimmed and empty lines dropped, on both sides: a key block indented in a YAML file is the block as the store holds it.
- A match says that the store holds this value at this reference; a value shorter than `safe.reach.min-length` is not compared, because a short value would be a guess at the store.
- Only secrets AO's policy lets the account `list` are named; only secrets and fields it lets the account `probe` are read.
- A secret the policy does not open, a secret OpenBao refuses to AO's login and every secret beyond `safe.reach.max-secrets` is counted in one `UNKNOWN` with the reasons.
- The compare is built for an OpenBao backend (kind `bao`, KV v2 mounts); every other kind of backend is not compared.

## 4. A found token

- Without `--lookup true` a found token is sent nowhere: its shape is recognised and the result is `UNKNOWN` with that reason.
- With `--lookup true` the token is asked of the configured backend(s) with `auth/token/lookup-self`, the token as its own login for that one question.
- It goes to the addresses of the backend in `backends.yaml` and to no other place; the backend's configuration refuses clear text off the loopback.
- What leaves the driver: the policies, the time left, the display name; never the token and never its accessor.
- A token the store refuses (HTTP 403) is `none`: revoked, expired, or of another store — it opens nothing at this one.
- The question needs the same rule of AO's policy as the compare (§5) and is one line of the audit.
- A token of another product is never sent anywhere.

## 5. What the trace needs

AO's own policy (`policy.yaml`) — the gate of the compare with a store, and of every secret read for it:

```yaml
policy:
  - refs: "safe://bao/sys/reach"       # the compare with this store, and the question about a token
    operations: [probe]
  - refs: "safe://bao/kv/ao/*"         # the secrets that may be named and compared
    operations: [list, probe]
```

The OpenBao policy of the login that reads (AO's working login has it for its own paths):

```hcl
path "kv/metadata/*" { capabilities = ["list"] }
path "kv/data/ao/*"  { capabilities = ["read"] }
```

- `probe` is the operation of `aoex safe test ref`: the value is read and dropped, never handed over; the command line never gets `get`.
- A store without the rule on `safe://<backend>/sys/reach` is not asked at all: `UNKNOWN`, exit 3, one line `denied` of the audit.
- The accounts and the certificates are read with the rights of the operating-system account that runs the command; the whole node needs an account that may read every `authorized_keys` (root).
- Each traced secret is one line of safe's audit: reference `safe://plain/<file>`, operation `probe`, the rule, the line, the counts of leads and unknowns.
- Each secret of the store that was read is one line: its reference, operation `probe`.
- A login made for the trace (AppRole, JWT, certificate) is revoked when the command ends.

## 6. The readers' document: `--output findings`

One JSON document on stdout, for a family that keeps findings (secm), in the shape of `check store --output findings` ([posture.md](posture.md) §5).

```json
{
  "schema": "safe-secret-reach/1",
  "state": "read",
  "reason": "",
  "read_at": "2026-12-23T10:00:00Z",
  "read": ["reach@ao01/ssh", "reach@ao01/certificate"],
  "value": [
    {
      "id": "secret-reach.ao01.config-prvd-snow-env.snow-password.store-bao-kv-ao-prvd-snow-password",
      "kind": "reach",
      "severity": "high",
      "node": "ao01",
      "what": "config/prvd/snow.env:3 secret-key SNOW_PASSWORD: is the value of safe://bao/kv/ao/prvd/snow#password — used by prvd (snow.password)",
      "place": "safe://bao/kv/ao/prvd/snow#password",
      "source": "reach@bao/store",
      "fix": {
        "family": "safe",
        "command": "aoex safe rotate secret --secret safe://bao/kv/ao/prvd/snow",
        "dry_run": "aoex safe rotate secret --secret safe://bao/kv/ao/prvd/snow --dry-run true",
        "note": "a secret AO owns in the store, and the account of a static role, gets a new value by the command; any other is written anew by its owner — and the file gets the reference in place of the value"
      }
    }
  ]
}
```

| field | meaning |
|---|---|
| `schema` | `safe-secret-reach/1`; a change of a field's meaning is a new number |
| `state` | `read`: the path was scanned; `unknown`: it was not — then `reason` says why and `value` proves nothing |
| `read_at` | when, RFC 3339 UTC |
| `read` | the sources read whole: `reach@<node>/ssh`, `reach@<node>/certificate`, `reach@<backend>/store`; only a finding of a source named here is fixed when it is no longer in `value` |
| `value` | one finding per lead and one per unknown; a `none` is not in it |
| `value[].id` | `secret-reach.<node>.<file>.<key>.<source>-<what it opens>`; an unknown ends `<source>-unread-<what>`; lower case, letters and digits, every other run of characters one `-`; a second finding of the same key in the same file carries `.l<line>` after the key |
| `value[].kind` | `reach` for a lead; `unread` for an unknown |
| `value[].severity` | `critical`, `high`; `unknown` for an unknown |
| `value[].node` | the node the command ran on |
| `value[].what` | `<file>:<line> <rule> <key>:` and the sentence; for an unknown `not read:` and the reason |
| `value[].place` | what it opens: an `authorized_keys` file, a certificate file, a reference, `safe://<backend>`; for an unknown the found secret's `<file>:<line>` — never a value |
| `value[].source` | `reach@<node>/<source>` for `ssh`, `certificate`, `kind`; `reach@<backend>/<source>` for `store` and `token` |
| `value[].fix` | `family`, `command`, `dry_run` where an AO command fixes it; `note` otherwise and for an unknown |

- The words `<node>.<file>.<key>` of an id are the ones secm's finding `secret-not-in-safe.<node>.<file>.<key>` ends with, when both read the same tree: a reader raises the severity of that finding to the highest lead of the same three words.
- The fields of a finding are exactly secm's (`id`, `kind`, `severity`, `node`, `what`, `place`, `source`, `fix`); nothing else is in it.
- secm takes the document into its list of findings: `aoex secm import findings --format safe`.
- `--output json` is the full trace for a person or a script: every found secret with its fingerprint and every step with its status, and the settings in force.

## 7. The settings

`$AO_HOME/config/safe/safe.env`, or the process environment ([configs.md](configs.md) §6).

| setting | default | meaning |
|---|---|---|
| `safe.reach.accounts-file` | `/etc/passwd` | the accounts of this node (name and home directory) whose `authorized_keys` are read |
| `safe.reach.ssh-fingerprints-file` | `off` | the estate's list: `<node> <account> SHA256:<fingerprint>` per line; `off` = this node only |
| `safe.reach.certificates` | `ao` | files and directories of PEM certificates, separated by `:`; `ao` = `$AO_DATA/ao/tls`; `off` = none |
| `safe.reach.max-secrets` | `500` | the most secrets read per store and run (1 to 100000) |
| `safe.reach.min-length` | `8` | the shortest value compared with the store (4 to 256) |

## 8. What was proven, and against what

- The parts: unit tests — the fingerprint and the public-key hash against values `ssh-keygen` and `openssl` printed for public keys made for the tests, every key form read, `authorized_keys` lines, a certificate's frame, the matching of every source, the three results, the readers' document, the settings, the messages (`cli/src/reach_keys.rs`, `cli/src/reach.rs`, `lib/drv-bao/src/reach.rs`).
- The command: through the binary with keys and certificates the test makes at its start with `ssh-keygen` and `openssl` (gone with its scratch directory), accounts of a scratch accounts file, and the stand-in OpenBao (`cli/tests/reach.rs`, the scenario `secret-reach`, the example `trace-secret`).
- No value: tests search every output form, the standard error and the audit for each found value, each value of the store, each token, each line of each private key, and the keyed hash.
- A found token: the stand-in counts every question a foreign token asks; the tests prove none without `--lookup true`, one per token with it, none when AO's policy refuses.
- Partial until a recorded run: the accounts of a real node read as root (ao01–ao03); the compare against a real OpenBao (the stand-in answers KV v2 reads as OpenBao does; no OpenBao was asked); `lookup-self` of a found token against a real OpenBao (its answer is a recording of OpenBao 2.x's shape).
- Not built: the inventory of the family cert as a source; a key or secret of a cloud account, a database or another product traced at its issuer; SSH certificates and keys of `AuthorizedKeysCommand`; accounts of a directory service; the compare with a backend of another kind than OpenBao; `scan secrets` adding the trace to its own findings (the trace is its own command); a schedule for the trace.
