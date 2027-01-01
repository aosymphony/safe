---
kind: reference
title: SAFE — examples of every command
---

# SAFE: examples of every command

27 commands, 90 examples. Find the task in the list, copy the call, change the names.

Names, paths and addresses are examples (`example.com`, `192.0.2.x`, `/srv/demo`). A secret is always a reference (`safe://…`, `file:…`, `env:…`), never a value.

What stands behind an example:

- **tested in** a scenario: the test suite runs a call with these parameters; names and paths are replaced here. *Needs the real system* means the scenario runs only where that system is present.
- **checked against the command's parameters**: every name and value is accepted, but nobody ran this call in a test.

Every parameter of a command: `aoex safe <command> --help`. The tests: [`tests.md`](tests.md).

## Find a task

**Look** (see, changing nothing)

| You want to | Command |
|---|---|
| Show the backends and what each can do | [`show capabilities`](#safe-show-capabilities) |
| List the audit events | [`list events`](#safe-list-events) |
| Show a key: its versions and rotations, a signing key's public key — never the key | [`show key`](#safe-show-key) |
| List the leases AO holds | [`list leases`](#safe-list-leases) |
| List the secrets AO knows, never a value | [`list secrets`](#safe-list-secrets) |
| Show the versions of one secret | [`show secret`](#safe-show-secret) |
| Trace a found secret to what it opens | [`trace secret`](#safe-trace-secret) |
| What safe is, and which of its commands are built | [`info`](#safe-info) |

**Check** (judge whether it is right)

| You want to | Command |
|---|---|
| Check an access against AO's policy | [`check access`](#safe-check-access) |
| Test a reference | [`test ref`](#safe-test-ref) |
| Scan files for secret values | [`scan secrets`](#safe-scan-secrets) |
| Check the posture of the secret store and its key service | [`check store`](#safe-check-store) |

**Run** (start or steer work)

| You want to | Command |
|---|---|
| End the old versions of a rotated key once their overlap is over | [`end key`](#safe-end-key) |

**Make & delete** (AO makes something new, or deletes it)

| You want to | Command |
|---|---|
| Create a key in its backend, which it never leaves | [`create key`](#safe-create-key) |
| Destroy the old versions of a key for good | [`delete key`](#safe-delete-key) |
| Render the manifest | [`render manifest`](#safe-render-manifest) |

**Change** (change something that exists)

| You want to | Command |
|---|---|
| Rotate a key-encryption key | [`rotate key`](#safe-rotate-key) |
| One pass of the lease tracker | [`renew leases`](#safe-renew-leases) |
| Move AO's file secrets into the secret store and rewrite the configuration that names them | [`move secrets`](#safe-move-secrets) |
| Rotate a secret AO owns that moved into the store | [`rotate secret`](#safe-rotate-secret) |
| Store a secret read from stdin | [`set secret`](#safe-set-secret) |

**Move data** (content in or out)

| You want to | Command |
|---|---|
| Send the audit to a SIEM | [`send events`](#safe-send-events) |
| Encrypt a file under a data key of its own | [`encrypt file`](#safe-encrypt-file) |
| Decrypt a file that `encrypt file` made | [`decrypt file`](#safe-decrypt-file) |

**Decide** (approve, sign, hand over)

| You want to | Command |
|---|---|
| Sign a file with a key that never leaves its backend | [`sign file`](#safe-sign-file) |
| Revoke a lease at its backend now | [`revoke lease`](#safe-revoke-lease) |

**Settings & reference** (read or set the setup)

| You want to | Command |
|---|---|
| The documents of safe, or one of them | [`docs`](#safe-docs) |

## Look

### safe show capabilities

**Show the backends and what each can do**

```sh
aoex safe show capabilities --backend bao
```

Shows: `--backend`. Result: The text `secrets get, lease, store, list, versions`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

**The answer as JSON, for a script**

```sh
aoex safe show capabilities --backend bao --output json
```

Shows: `--output json`. Checked against the command's parameters.

### safe list events

**List the audit events**

```sh
aoex safe list events --pattern 'safe://*/kek/*'
```

Shows: `--pattern`. Result: The text `rotate`. Tested in [`key-rotation`](../../specs/test/cli/wf/key-rotation.yaml).

**The answer as JSON, for a script**

```sh
aoex safe list events --pattern 'safe://bao/secret/ao/cert/acme/svc#key' --output json
```

Shows: `--output json`. Result: The text `destroyed` and `records.enc.key`. Tested in [`delete-key`](../../specs/test/cli/wf/delete-key.yaml).

**Only what happened since a day**

```sh
aoex safe list events --since 2027-01-01
```

Shows: `--since`. Checked against the command's parameters.

### safe show key

**Show a key: its versions and rotations, a signing key's public key — never the key**

```sh
aoex safe show key --key safe://lab/transit/ed25519
```

Result: The text `public key -----BEGIN PUBLIC KEY-----`. Tested in [`sign-file`](../../specs/test/cli/wf/sign-file.yaml).

**The answer as JSON, for a script**

```sh
aoex safe show key --key region --output json
```

Shows: `--output json`. Tested in [`sign-file`](../../specs/test/cli/wf/sign-file.yaml).

### safe list leases

**List the leases AO holds**

```sh
aoex safe list leases
```

Result: Exit 1 from the table when a lease is unrevoked or expired — the alert; a feed carries it as a gauge and exits 0. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

**Only one state**

```sh
aoex safe list leases --state all
```

Shows: `--state all`. Checked against the command's parameters.

**For emit `lines`**

```sh
aoex safe list leases --emit lines
```

Shows: `--emit lines`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

**For emit `gauges`**

```sh
aoex safe list leases --emit gauges
```

Shows: `--emit gauges`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

**The answer as JSON, for a script**

```sh
aoex safe list leases --output json
```

Shows: `--output json`. Checked against the command's parameters.

### safe list secrets

**List the secrets AO knows, never a value**

```sh
aoex safe list secrets
```

Result: Exit 0, 1 no such path or the backend failed, 2 a backend that cannot list (or a filter with a reference), 3 refused by policy. Checked against the command's parameters.

**With the inventory**

```sh
aoex safe list secrets --check dangling
```

Shows: `--check`. Result: The text `ontap/prod.token_file`. Tested in [`secrets-inventory`](../../specs/test/cli/wf/secrets-inventory.yaml).

**The answer as JSON, for a script; with the inventory**

```sh
aoex safe list secrets --kind connection-field --family prvd --output json
```

Shows: `--kind`, `--family`, `--output json`. Tested in [`secrets-inventory`](../../specs/test/cli/wf/secrets-inventory.yaml).

**With the path: safe://<backend>/<mount>[/<path>] (empty = the inventory of this node**

```sh
aoex safe list secrets --reference safe://bao/kv/ao
```

Shows: `--reference`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

**A call that ends with an error**

```sh
aoex safe list secrets --kind nonsense
```

Shows: a call that fails. Result: The text `--kind nonsense`. Tested in [`secrets-inventory`](../../specs/test/cli/wf/secrets-inventory.yaml).

### safe show secret

**Show the versions of one secret**

```sh
aoex safe show secret --secret safe://bao/kv/ao/app/db
```

Result: Exit 0, 1 no such secret or the backend failed, 2 a backend without versions, 3 refused by policy. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

**The answer as JSON, for a script**

```sh
aoex safe show secret --secret safe://demo/secret --output json
```

Shows: `--output json`. Checked against the command's parameters.

**Refused: refused by policy**

```sh
aoex safe show secret --secret safe://bao/kv/other/x
```

Shows: a call that fails. Result: The text `refused by policy`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

### safe trace secret

**Trace a found secret to what it opens**

```sh
aoex safe trace secret --path /srv/demo
```

Result: Exit 0 no lead (unknowns are named), 1 a lead, 2 usage, 3 a store refused by AO's policy. Checked against the command's parameters.

**The answer as JSON, for a script**

```sh
aoex safe trace secret --path /srv/demo --output json
```

Shows: `--output json`. Checked against the command's parameters.

**Only the findings of this key**

```sh
aoex safe trace secret --path /srv/demo --key region
```

Shows: `--key`. Checked against the command's parameters.

**A call that ends with an error**

```sh
aoex safe trace secret --path /srv/demo/app.yaml --backend bao
```

Shows: a call that fails. Result: The text `app.yaml:3 secret-key: password (20 characters) — value`. Tested in [`secret-reach`](../../specs/test/cli/wf/secret-reach.yaml).

### safe info

**What safe is, and which of its commands are built**

```sh
aoex safe info
```

Result: One line per command and whether it is built. Tested in [`info-docs`](../../specs/test/cli/wf/info-docs.yaml).

**The answer as JSON, for a script**

```sh
aoex safe info --output json
```

Shows: `--output json`. Tested in [`info-docs`](../../specs/test/cli/wf/info-docs.yaml).

## Check

### safe check access

**Check an access against AO's policy**

```sh
aoex safe check access --reference safe://bao/database/creds/oracle-rman
```

Result: Exit 0 allowed, 3 refused, 2 a malformed request. Checked against the command's parameters.

**With the operation; with the principal**

```sh
aoex safe check access \
  --reference safe://bao/database/creds/oracle-rman \
  --operation lease \
  --principal svc:ao-prot-worker \
  --job-kind prot.backup
```

Shows: `--operation`, `--principal`, `--job-kind`. Tested in [`reference-policy`](../../specs/test/cli/wf/reference-policy.yaml).

**With the break-glass path; with a change or incident reference**

```sh
aoex safe check access \
  --reference safe://bao/kv/ao/fleet/signing-key \
  --operation probe \
  --principal svc:ao-wfen \
  --break-glass true \
  --ticket INC-0077
```

Shows: `--break-glass true`, `--ticket`. Checked against the command's parameters.

**The answer as JSON, for a script**

```sh
aoex safe check access --reference safe://bao/database/creds/oracle-rman --output json
```

Shows: `--output json`. Checked against the command's parameters.

**A call that ends with an error**

```sh
aoex safe check access \
  --reference safe://bao/database/creds/oracle-rman \
  --operation get \
  --channel cli
```

Shows: a call that fails. Result: The text `released only to a worker`. Tested in [`reference-policy`](../../specs/test/cli/wf/reference-policy.yaml).

### safe test ref

**Test a reference**

```sh
aoex safe test ref --reference env:SAFE_SC_PASS
```

Result: The text `safe://env/SAFE_SC_PASS` and `readable`. Tested in [`reference-policy`](../../specs/test/cli/wf/reference-policy.yaml).

**The answer as JSON, for a script**

```sh
aoex safe test ref --reference 'safe://bao/kv/ao/app/db#password' --output json
```

Shows: `--output json`. Checked against the command's parameters.

**Give the reason, for the record**

```sh
aoex safe test ref --reference 'safe://bao/kv/ao/app/db#password' --reason 'planned maintenance'
```

Shows: `--reason`. Checked against the command's parameters.

**A call that ends with an error**

```sh
aoex safe test ref --reference 'safe://bao/kv/ao/app/db#serial'
```

Shows: a call that fails. Result: The text `not-found`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

### safe scan secrets

**Scan files for secret values**

```sh
aoex safe scan secrets --path /srv/demo/ok.toml
```

Result: The text `0 finding(s)`. Tested in [`scan-secrets`](../../specs/test/cli/wf/scan-secrets.yaml).

**With the name of what is scanned in the readers' document**

```sh
aoex safe scan secrets --path /srv/demo/ok.toml --source shop --output findings
```

Shows: `--source`, `--output findings`. Tested in [`scan-secrets`](../../specs/test/cli/wf/scan-secrets.yaml).

**A call that ends with an error**

```sh
aoex safe scan secrets --path /srv/demo/tree
```

Shows: a call that fails. Result: The text `conf/app.yaml:2 secret-key: password (18 characters)` and `1 finding(s)`. Tested in [`scan-secrets`](../../specs/test/cli/wf/scan-secrets.yaml).

### safe check store

**Check the posture of the secret store and its key service**

```sh
aoex safe check store
```

Result: Exit 0 no finding (unknowns are named), 1 a finding or a backend that answered nothing, 2 usage, 3 refused by AO's policy. Checked against the command's parameters.

**For scope `backend`: seal, audit, TLS**

```sh
aoex safe check store --scope backend
```

Shows: `--scope backend`. Checked against the command's parameters.

**A call that ends with an error**

```sh
aoex safe check store --backend closed
```

Shows: a call that fails. Result: The text `store-posture`. Tested in [`store-posture`](../../specs/test/cli/wf/store-posture.yaml).

## Run

### safe end key

**End the old versions of a rotated key once their overlap is over**

```sh
aoex safe end key
```

Result: The text `the versions before 2 ended`. Tested in [`key-rotation`](../../specs/test/cli/wf/key-rotation.yaml).

**See what would happen, and change nothing**

```sh
aoex safe end key --key region --dry-run true
```

Shows: `--key`, `--dry-run true`. Result: The text `DRY RUN: nothing changed`. Tested in [`key-rotation`](../../specs/test/cli/wf/key-rotation.yaml).

**With the approval of exactly this change by another account**

```sh
aoex safe end key --changes-approval ap-nobody
```

Shows: `--changes-approval`. Checked against the command's parameters.

**A call that ends with an error**

```sh
aoex safe end key --key region
```

Shows: a call that fails. Result: The text `the overlap runs until`. Tested in [`key-rotation`](../../specs/test/cli/wf/key-rotation.yaml).

## Make & delete

### safe create key

**Create a key in its backend, which it never leaves**

```sh
aoex safe create key --key region
```

Result: The text `version 1`. Tested in [`key-rotation`](../../specs/test/cli/wf/key-rotation.yaml).

**See what would happen, and change nothing**

```sh
aoex safe create key --key region --dry-run true
```

Shows: `--dry-run true`. Result: The text `DRY RUN: nothing changed`. Tested in [`key-rotation`](../../specs/test/cli/wf/key-rotation.yaml).

**For key algorithm `ed25519`**

```sh
aoex safe create key --key safe://bao/transit/ed --key-algorithm ed25519
```

Shows: `--key-algorithm ed25519`. Tested in `cert:sign-through-safe` (needs the real system).

**For key algorithm `ec-p256`: alias ecdsa-p256**

```sh
aoex safe create key --key safe://bao/transit/web --key-algorithm ec-p256
```

Shows: `--key-algorithm ec-p256`. Tested in `cert:sign-through-safe` (needs the real system).

### safe delete key

**Destroy the old versions of a key for good**

```sh
aoex safe delete key --key region --version 1 --ticket CHG-9
```

Shows: `--key`, `--version`, `--ticket`. Result: The text `destroyed already`. Tested in [`delete-key`](../../specs/test/cli/wf/delete-key.yaml).

**See what would happen, and change nothing**

```sh
aoex safe delete key --key region --version 1 --ticket CHG-9 --dry-run true
```

Shows: `--dry-run true`. Result: The text `DRY RUN: nothing changed`. Tested in [`delete-key`](../../specs/test/cli/wf/delete-key.yaml).

**Give the reason, for the record**

```sh
aoex safe delete key --key region --version 1 --ticket CHG-9 --reason 'retention of 2016 over'
```

Shows: `--reason`. Result: The text `versions 1–1: destroyed for good`. Tested in [`delete-key`](../../specs/test/cli/wf/delete-key.yaml).

**A call that ends with an error**

```sh
aoex safe delete key --key region --version 1
```

Shows: a call that fails. Result: The text `--ticket`. Tested in [`delete-key`](../../specs/test/cli/wf/delete-key.yaml).

### safe render manifest

**Render the manifest**

```sh
aoex safe render manifest --backend bao
```

Shows: `--backend`. Result: The text `openbao_policies`. Tested in [`reference-policy`](../../specs/test/cli/wf/reference-policy.yaml).

**The answer as JSON, for a script**

```sh
aoex safe render manifest --backend bao --output json
```

Shows: `--output json`. Checked against the command's parameters.

## Change

### safe rotate key

**Rotate a key-encryption key**

```sh
aoex safe rotate key --key region --overlap-seconds 3
```

Shows: `--key`, `--overlap-seconds`. Result: The text `version 2 is in use; version 1 unwraps until`. Tested in [`key-rotation`](../../specs/test/cli/wf/key-rotation.yaml).

**See what would happen, and change nothing**

```sh
aoex safe rotate key --key region --overlap-seconds 3 --dry-run true
```

Shows: `--dry-run true`. Result: The text `DRY RUN: nothing changed`. Tested in [`key-rotation`](../../specs/test/cli/wf/key-rotation.yaml).

**With the approval of exactly this change by another account**

```sh
aoex safe rotate key --key region --changes-approval ap-nobody
```

Shows: `--changes-approval`. Checked against the command's parameters.

**A call that ends with an error**

```sh
aoex safe rotate key --key region
```

Shows: a call that fails. Result: The text `four eyes`. Tested in [`key-rotation`](../../specs/test/cli/wf/key-rotation.yaml).

### safe renew leases

**One pass of the lease tracker**

```sh
aoex safe renew leases
```

Result: Exit 0, 1 when a renewal or a revocation failed or an unrevoked lease was left standing. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

**See what would happen, and change nothing**

```sh
aoex safe renew leases --before-seconds 3600 --dry-run true
```

Shows: `--before-seconds`, `--dry-run true`. Result: The text `DRY RUN: nothing changed`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

**A call that ends with an error**

```sh
aoex safe renew leases --revoke-ended false
```

Shows: a call that fails. Result: The text `left unrevoked: the consumer`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

### safe move secrets

**Move AO's file secrets into the secret store and rewrite the configuration that names them**

```sh
aoex safe move secrets
```

Result: Exit 0, 1 a move failed (the item is left as it was), 2 usage, 3 refused by policy. Checked against the command's parameters.

**See what would happen, and change nothing**

```sh
aoex safe move secrets --via bao-migrate --dry-run true --output json
```

Shows: `--via`, `--dry-run true`, `--output json`. Result: What it would do; nothing is changed. Tested in [`move-secrets`](../../specs/test/cli/wf/move-secrets.yaml).

**For confirm by `store`: the read-back only**

```sh
aoex safe move secrets --confirm-by store
```

Shows: `--confirm-by store`. Checked against the command's parameters.

**Only these kinds**

```sh
aoex safe move secrets --kind connection-field
```

Shows: `--kind`. Checked against the command's parameters.

### safe rotate secret

**Rotate a secret AO owns that moved into the store**

```sh
aoex safe rotate secret --secret safe://demo/secret
```

Result: Exit 0, 1 the rotation failed (the reference file as before) or no configuration names the reference, 2 usage or a kind safe does not rotate, 3 refused by policy. Checked against the command's parameters.

**See what would happen, and change nothing**

```sh
aoex safe rotate secret --secret safe://demo/secret --via bao-migrate --dry-run true
```

Shows: `--via`, `--dry-run true`. Result: The text `would rotate`. Tested in [`move-secrets`](../../specs/test/cli/wf/move-secrets.yaml).

**For confirm by `store`: the read-back only**

```sh
aoex safe rotate secret --secret safe://demo/secret --confirm-by store
```

Shows: `--confirm-by store`. Checked against the command's parameters.

**The answer as JSON, for a script**

```sh
aoex safe rotate secret --secret safe://demo/secret --output json
```

Shows: `--output json`. Checked against the command's parameters.

### safe set secret

**Store a secret read from stdin**

```sh
aoex safe set secret --secret safe://demo/secret
```

Result: Only the development driver (kind file, systemd-creds) stores; every vault product is written by its owners, and the command says so (exit 2). Checked against the command's parameters.

**See what would happen, and change nothing**

```sh
aoex safe set secret --secret 'safe://dev/app/db#password' --dry-run true
```

Shows: `--dry-run true`. Result: What it would do; nothing is changed. Checked against the command's parameters.

## Move data

### safe send events

**Send the audit to a SIEM**

```sh
aoex safe send events --target syslog+tcp://192.0.2.10:514
```

Result: The text `nothing new`. Tested in [`send-events`](../../specs/test/cli/wf/send-events.yaml).

**See what would happen, and change nothing**

```sh
aoex safe send events --target syslog+tcp://192.0.2.10:514 --dry-run true
```

Shows: `--dry-run true`. Result: The text `DRY RUN: nothing changed` and `2 event(s) (lines 1–2)`. Tested in [`send-events`](../../specs/test/cli/wf/send-events.yaml).

**The answer as JSON, for a script**

```sh
aoex safe send events --target syslog+tcp://192.0.2.10:514 --output json
```

Shows: `--output json`. Checked against the command's parameters.

### safe encrypt file

**Encrypt a file under a data key of its own**

```sh
aoex safe encrypt file --file /srv/demo/report --key region
```

Result: The text `version 1`. Tested in [`encrypt-file`](../../specs/test/cli/wf/encrypt-file.yaml).

**See what would happen, and change nothing**

```sh
aoex safe encrypt file --file /srv/demo/report --key region --dry-run true
```

Shows: `--dry-run true`. Result: The text `DRY RUN: nothing changed`. Tested in [`encrypt-file`](../../specs/test/cli/wf/encrypt-file.yaml).

**Write the result to a file or directory**

```sh
aoex safe encrypt file --file /srv/demo/input.yaml --key region --out /srv/demo/out
```

Shows: `--out`. Checked against the command's parameters.

### safe decrypt file

**Decrypt a file that `encrypt file` made**

```sh
aoex safe decrypt file --file /srv/demo/report.enc --out /srv/demo/back
```

Result: The text `version 2`. Tested in [`encrypt-file`](../../specs/test/cli/wf/encrypt-file.yaml).

**See what would happen, and change nothing**

```sh
aoex safe decrypt file --file /srv/demo/input.yaml --out /srv/demo/out --dry-run true
```

Shows: `--dry-run true`. Result: What it would do; nothing is changed. Checked against the command's parameters.

## Decide

### safe sign file

**Sign a file with a key that never leaves its backend**

```sh
aoex safe sign file --file /srv/demo/text --key safe://demo/transit/release
```

Result: `show key` prints the public key it is checked with. Tested in [`sign-file`](../../specs/test/cli/wf/sign-file.yaml).

**See what would happen, and change nothing**

```sh
aoex safe sign file --file /srv/demo/text --key safe://demo/transit/release --dry-run true
```

Shows: `--dry-run true`. Result: The text `DRY RUN: nothing changed`. Tested in [`sign-file`](../../specs/test/cli/wf/sign-file.yaml).

**Write the result to a file or directory**

```sh
aoex safe sign file --file /srv/demo/text --key safe://demo/transit/release --out /srv/demo/out
```

Shows: `--out`. Tested in [`sign-file`](../../specs/test/cli/wf/sign-file.yaml).

### safe revoke lease

**Revoke a lease at its backend now**

```sh
aoex safe revoke lease
```

Result: Exit 0, 1 no such lease or the backend failed, 2 nothing named, 3 refused by policy. Checked against the command's parameters.

**See what would happen, and change nothing**

```sh
aoex safe revoke lease --ended true --dry-run true
```

Shows: `--ended true`, `--dry-run true`. Result: The text `DRY RUN: nothing changed`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

**Give the reason, for the record**

```sh
aoex safe revoke lease --ended true --reason 'the consumer died'
```

Shows: `--reason`. Result: The text `2 of 2 lease(s) revoked`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

**Refused: not found**

```sh
aoex safe revoke lease --lease 0000dead
```

Shows: a call that fails. Result: The text `not found`. Tested in [`openbao-leases`](../../specs/test/cli/wf/openbao-leases.yaml).

## Settings & reference

### safe docs

**The documents of safe, or one of them**

```sh
aoex safe docs
```

Result: The list of the documents; with a name the document itself. Tested in [`info-docs`](../../specs/test/cli/wf/info-docs.yaml).

**The answer as JSON, for a script**

```sh
aoex safe docs --output json
```

Shows: `--output json`. Tested in [`info-docs`](../../specs/test/cli/wf/info-docs.yaml).

**The one with this name**

```sh
aoex safe docs --name commands
```

Shows: `--name`. Tested in [`info-docs`](../../specs/test/cli/wf/info-docs.yaml).

## Without an example

- `delete policy`, `get policy`, `set policy`: the same in every family
