---
kind: guide
---

# Moving AO's secrets into the store

`aoex safe move secrets` takes AO's file secrets ([secrets-today.md](secrets-today.md) §1–§2) into the estate's secret store and rewrites the configuration that names each file to name the reference instead.
The store on ao01–ao03 is OpenBao (op/ao `docs/md/openbao.md`); the destination is `safe://bao/kv/ao` unless `--to` says otherwise.

## 1. The plan

No value is read for the plan; none is ever shown.
Every secret found below `$AO_HOME` and `$AO_DATA` (or `--home`, `--data-root`) gets one verdict:

| verdict | meaning |
|---|---|
| `move` | its consumer reads a reference of the store's kind: it moves |
| `held` | its consumer reads it by path only, or takes no reference of this kind yet: it stays a file; the line names the change that moves it |
| `stays` | it must not move |
| `moved` | its configuration names the store already |

| kind | found in | consumer | reference | what the consumer reads afterwards | verdict |
|---|---|---|---|---|---|
| `wfen-credential` | `$AO_HOME/config/wfen/credentials/<name>.yaml`, `ref: file:…` | wfen | `…/wfen/credentials/<name>#value` | `ref: safe://…` | move |
| `connection-secret` | `$AO_HOME/config/[<family>/]connections/<type>/<name>.yaml`, `<field>_file:` or `<field>_ref: file:<path>` (ClouDNS's acme connection) | prvd-conn (and op/usrm for its identity-provider connections) | `…/connections/<type>/<name>#<field>` | `<field>_ref: safe://…` | move |
| `idp-client-secret` | `identity.yaml` (`$AO_DATA/ao`, `$AO_HOME/config`), `client_secret_file:`, `admin_client_secret_file:` | op/usrm | `…/idp/<client>#client_secret` | `client_secret_ref: safe://…` | move |
| `service-key` | `$AO_DATA/ao/service/<name>.key` | op/usrm (the engine taking its service session) | `…/service/<name>#key` | `service/<name>.key.ref` | move |
| `session-key` | `$AO_DATA/ao/session.key` | every family's session check | `…/user/session#key` (base64) | `session.key.ref` — loaded at start | move |
| `access-key` | `$AO_DATA/ao/access.key` | every family's step-token check | `…/user/access#key` (base64) | `access.key.ref` — loaded at each process's start | held unless named: `--kind access-key` (the cost below) |
| `ctpl-jwt-secret` | `$AO_DATA/ctpl/jwt.secret` | ctpl | `…/ctpl#jwt` | `jwt.secret.ref` — loaded at start | move |
| `platform-credentials` | `$AO_HOME/config/vvft/credentials/<host>_<port>.env`, the estate store's `$AO_DATA/cephfs/estate/vvft/credentials/<host>_<port>.env` — each `PASSWORD=` and `TOKEN=` line | vvft | `…/vvft/credentials/<host>_<port>#<KEY>` | `<KEY>_ref=safe://…` on the line itself (§6) | move |
| `ai-key` | `$AO_HOME/config/ai/keys.env` (the host's), `$AO_HOME/config/ai/users/<account>/keys.env` — each key line (`…_API_KEY`, `…_TOKEN`) | guip (the AI providers) | `…/ai/host#<VAR>`, `…/ai/users/<account>#<VAR>` | `<VAR>_ref=safe://…` on the line itself, read at each use (kept five minutes) | move; the host's `ANTHROPIC_API_KEY` has a second reader, the docs translator (`aoex docu translate`), which reads the same line's reference |
| `docu-secret` | `$AO_HOME/config/docu/confluence.env` (its secret lines: `CONFLUENCE_TOKEN`), `$AO_HOME/config/docu/wikijs/api-key.txt` | the docs tooling's wiki sync; hlth's token probe | `…/docs/confluence#<KEY>`, `…/docs/wikijs#api-key` | `<KEY>_ref=safe://…` on the line; `api-key.txt.ref` | move; a secret line of `docu.env` (shell settings) held |
| `provider-credential` | `$AO_HOME/config/prot/ontap/<cluster>.password` (prot's ONTAP accounts), `$AO_HOME/config/<family>/providers/<provider>/<name>.password` (vvft's ontap-sim: `admin`, `aoprot`) | prot (the account's default password); the family's provider recipe (`ontap-sim-vm.sh setup`) | `…/prot/ontap/<cluster>#password`, `…/<family>/providers/<provider>/<name>#password` | `<name>.password.ref`, resolved as the family through safe's resolver | move |
| `estate-node-key` | the estate store's `node.key` (`AO_ESTATE_STORE`, else `$AO_DATA/cephfs/estate`) | vvft and the guip daemons (a call to a peer node is signed with it) | `…/estate#node-key` | `node.key.ref` — loaded once per process | move: every node's GUI daemons and vvft must read the reference first (§8) |
| `arti-read-token` | `$AO_HOME/config/arti/read-token` (`arti-node.sh token`) | vvft (an `arti:` image source's fetch) | `…/arti#read-token` | `read-token.ref`, read at each fetch | move; the dnf repository files keep their own copy (root's, from `arti-node.sh dnf`) |
| `openbao-login` | `$AO_HOME/config/secrets/openbao/*-id` | safe's bao driver | — | — | stays: the store's own login must stand before the store can be read; rotated by the OpenBao kit |
| `backup-key` | `$AO_HOME/config/secrets/openbao-backup.key` | openbao-snapshot.sh | — | — | stays: a restore needs it while the store is gone (kept offline too) |
| `tls-key` | `$AO_DATA/ao/tls/client-ca.key`, `$AO_DATA/<family>/guip/tls/*.key` | the TLS stack | — | — | stays: moves to FreeIPA/certmonger, not into a KV store |
| `break-glass` | `$AO_DATA/ao/break-glass*` | op/usrm's break-glass login | — | — | stays: it must work while the store is down |

- A kind is `move` when its consumer reads `safe://` references of the store's kind: the table in `cli/src/moves.rs` (`KINDS`) changes with that family's change.
- `env:` credentials have no file and are not listed.
- THE ACCESS KEY'S COST: the access key is loaded by every aoex process that checks a step token — the dispatcher and each family command, for every step of every run. Moved, each such process starts safe's resolver once: an AppRole login to OpenBao, one read, one line of safe's audit (an end-to-end run of the move journey wrote about a hundred audit lines). A store that cannot answer leaves those checks without a key (they fail closed). So the plan holds it (`held`, with this reason) unless it is named — `--kind access-key` — and the plan and the run then say `WARNING: the access key moves …`. The session key is loaded by the account plane and the GUI daemons, far fewer processes; it moves by default.
- A key read by its path gets a REFERENCE FILE beside it, `<key>.ref` (0600): `ref: <reference>`, for the session and access keys `encoding: base64` (the store holds the key's 32 bytes as base64); its consumer reads the store when it is there (§5).
- A line or reference file that names the destination already is `moved`; a key whose old file is gone is `moved` by its reference file alone.

## 2. A run

For each `move`, in this order:

1. AO's policy: `store` on the reference as `--via` spells it (`safe://bao-migrate/kv/ao/…`), `probe` on the destination's (`safe://bao/kv/ao/…`); a refusal leaves the item as it was (exit 3). Where the policy has no rule at all for an access, the run — a dry run too — ends with the rules that are missing, as text for `policy.yaml`: one rule per account and reference, the reference whole (no pattern), with the operations refused. An administrator adds them; the command adds none.
2. The source file read as its consumer reads it (mode 0600 or stricter, one trailing newline dropped).
3. Stored through `--via`, unless the store holds that value already (a rerun writes no new version); ANOTHER value at the reference — another node's secret of the same name, an older one — is not overwritten and the item fails, unless `--replace` (a secret changed in its file on purpose, as `aoex usrm rotate service-account` does). A node with secrets of its own moves them to its own path: `--to safe://bao/kv/ao/nodes/<node>`.
4. Read back through the destination's own login — the daemons' login — and compared in memory. The write goes to the store's active member and a node's login asks its own member first: a standby applies the write a moment later, so a missing or older answer is asked again for up to eight seconds before the item fails.
5. The one configuration line rewritten (the file written beside and renamed, its mode kept), or the key's reference file written (0600, never over one that is there); a line that changed since the plan is not touched.
6. The consumer asked (`--confirm-by consumer`, the default) — it reads the reference as it does in service, through safe's resolver; a failure puts the line back (removes the reference file):

   | kind | the consumer's own read | passes when |
   |---|---|---|
   | wfen-credential | `aoex wfen test credential <name>` | exit 0 |
   | connection-secret | `aoex prvd [--family F] check connection <type>/<name>`; an ACME connection (`acme/<name>`, cert's): safe's resolver as cert | exit 0; the resolver's value has the file's fingerprint |
   | idp-client-secret | `aoex usrm check identity --provider <name>` (the identity provider is asked) | exit 0 |
   | service-key | `aoex usrm check service-account --service-account <name>` | exit 0: the store's key matches the account's record |
   | session-key, access-key | `aoex usrm check keys --output json` | the key it loaded has the file's fingerprint |
   | ctpl-jwt-secret | `aoex ctpl check jwt-secret --output json` | the secret it loaded has the file's fingerprint |
   | platform-credentials | `aoex vvft verify platform --platform <uri>` (the platform `aoex vvft list platforms` names with the file; the platform is asked) | exit 0 |
   | ai-key, docu-secret, estate-node-key, arti-read-token, provider-credential | safe's resolver for the family, as the consumer reads it (`aoex-safe resolve ref --reference <reference> --family guip` · `--family docu` · `--family vvft` · the provider file's family: `vvft`, `prot`; none has a command of its own) | what it hands over has the value's fingerprint |

   `--confirm-by store` asks no consumer (the read-back only): for an identity provider that cannot be reached from here.
7. The old file STAYS.

- The run is a journal, `$AO_DATA/state/safe/moves/<id>.json` (0600): kinds, paths, lines, references, states — never a value. An item is in it as `moving` before the first change, and with its end after the last: a run that dies in between is known to both passes.
- An answer of the store other than "nothing there" (no right to read, no leader) is not taken for an empty place: the item fails and nothing is written; `--replace` writes without looking.
- A journal that cannot be read stops both passes, and is named.
- Every store and every removal is an audit line ([design.md](design.md) §8).
- The writer's login ends with the command.

## 3. The second pass and the way back

- `--remove-old`: for every moved item of the journals whose line (or reference file) still names the reference, the store's value is compared with the file's; equal, the file is overwritten and removed; otherwise it is kept and said so. A reference file that names the file as its fallback (`fallback: file`) keeps it. A vvft credentials line has no old file: its value left the `.env` when the line was rewritten, the `.env` stays with its other lines.
- `--back`: every line of the journals put back and every reference file removed (newest run first); a file that was removed is written again from the store (0600, as its family writes it: a key's bytes, a service key and ctpl's secret without a newline); a vvft credentials line is written again as `KEY=<the store's value>`; the values stay in the store. An item whose line or reference file does not name the moved reference any more (rotated or changed since) fails, and nothing is written.
- Both take `--dry-run` and `--kind` (only the items of those kinds).

## 4. The logins

- `--via` names a backend of the destination's kind whose login may write: on ao01–ao03 the migration login `bao-migrate` (`openbao-init.sh migrate-login`, 4 hours); the daemons' own login only reads.
- AO's policy names the two spellings apart, so the manifest gives the write to the migration login only:

  ```yaml
  policy:
    - refs: "safe://bao/kv/ao/*"
      principals: ["aoadm"]
      operations: [get, probe, list]
    - refs: "safe://bao-migrate/kv/ao/*"
      principals: ["aoadm"]
      operations: [store, probe]
  ```

## 5. How a family reads the store: safe's resolver

- `aoex safe resolve ref` is a STEP (`step: true` in the spec, hidden from `--help`, no card): it hands a value to the program that started it, and a card run would put that value into the engine's step output.
- A consumer links no store driver and no policy code: it starts `aoex-safe resolve ref --reference <reference> --family <family>` (`fndn_prim::secret`, the fleet's one resolution path; command-spec `safe_ref` for the keys) — `AOEX_SAFE_BIN` or `AO_SAFE_BIN`, else `aoex-safe` beside the program, in `$AO_HOME/bin`, in `AO_PLUGIN_DIR`, on PATH.
- The resolver finds the store in `backends.yaml`, asks AO's policy for `get` on channel worker for the account the consumer runs as, writes safe's audit line (`resolved for <family>`) and hands the value over the pipe; never onto a terminal.
- The step token is not handed on (the account's own check); inside the resolver (`AO_SAFE_RESOLVING`) no `safe://` reference is followed again.
- A KEY is LOADED ONCE PER PROCESS (a service at its start, a command at its first check): a verification never waits on the store; each process that loads one is a line of safe's audit.
- A STORE THAT CANNOT ANSWER is a refusal: no other key (the checks fail closed), none created, ctpl does not start; the old file is read instead only where the reference file says `fallback: file`.
- A store that did not answer is asked again after 30 seconds, and a changed reference file is read again: no service needs a restart for it.
- `memory: <file>` in the reference file: the node's copy in memory, read before the store is asked (op/ao `fleet/nodes/install/access-key.sh` fills it). It counts only as a key file would.
- `old_file_until: <epoch>` in the reference file: the key file beside it still verifies until then, and never signs (a node that changes over to a key of the store).
- A ROTATION lists the old key in the reference file: `previous: [{ref: …, until: <epoch>}]` — the tokens it signed verify until `until`; a service key in the store is rotated there (`aoex usrm rotate service-account` refuses it).

## 6. vvft's platform credentials

- A platform's credentials are a `KEY=value` file (0600): `$AO_HOME/config/vvft/credentials/<host>_<port>.env`, in an estate the store's `vvft/credentials/<host>_<port>.env`.
- A key's value may be a reference instead: `<KEY>_ref=safe://bao/kv/ao/vvft/credentials/<host>_<port>#<KEY>` (also read as `<KEY>_ref: safe://…`) for `USER`, `PASSWORD`, `TOKEN_ID`, `TOKEN`.
- vvft resolves each reference through `command_spec::safe_ref::resolve(reference, "vvft", …)` when it reaches the platform (a VM's act, `verify platform`, `list vms`); the value stays in memory. A list of the platforms resolves nothing: it says how many keys are by reference.
- A key given both by value and by reference, or a reference that is no `safe://` one, is refused, naming the key.
- `move secrets` moves the secret lines, `PASSWORD` and `TOKEN`, one item each; `USER` and `TOKEN_ID` name the login and stay values (a reference written by hand is read).
- The value is on the line itself: the plan and the journal name the line as `KEY=<the value>`, never the value; the line is rewritten only while it still holds the value that was stored.
- `import platforms` copies a `.env` line by line: a reference line stays a reference, nothing is resolved.

## 7. Rotation

`aoex safe rotate secret --secret <reference>` gives a key AO made itself, read through its reference file, a new value:

| kind | rotated by | after it |
|---|---|---|
| `session-key` | `aoex safe rotate secret --secret safe://…/user/session#key --via bao-migrate` | the services of the node restarted (they loaded the old key at start); sessions of the old key verify for `--grace-seconds` |
| `access-key` | one node alone: `aoex safe rotate secret --secret safe://…/user/access#key --via bao-migrate`; several nodes with one key: `access-key.sh next`, `learn`, `use` (op/ao `fleet/nodes/install`) | nothing: each process loads it at its start; step tokens of the old key verify for `--grace-seconds` |
| `ctpl-jwt-secret` | `aoex safe rotate secret --secret safe://…/ctpl#jwt --via bao-migrate` | ao-ctpl restarted; ctpl checks with the current secret only — its sessions end |
| `service-key` | `aoex usrm rotate service-account <name>` (the new key into its file, the reference file removed: the engine reads the file at once), then `aoex safe move secrets --kind service-key --via bao-migrate --replace true` | — |
| `openbao-login` | the OpenBao kit: `openbao-init.sh approle --node <member> [--role …] --destroy-old --apply` on ao01, the wrap taken to the member by `openbao-node.sh approle --apply` | a node cannot mint its own secret id: a stolen one could otherwise renew itself past its revocation |
| `idp-client-secret` | the identity provider: a new client secret there (Keycloak: the client's Credentials → Regenerate, or kcadm), then `aoex safe set secret --secret safe://bao-migrate/<path>#<key>` (stdin), then `aoex usrm check identity` | — |
| `connection-secret`, `platform-credentials`, `wfen-credential`, `ai-key`, `docu-secret`, `provider-credential` | the other system first, then `aoex safe set secret --secret safe://bao-migrate/<path>#<key>` (stdin) | the consumer reads it at its next use |
| `estate-node-key` | a new key (32 random bytes as hex): `aoex safe set secret --secret safe://bao-migrate/<path>#<key>` (stdin) | the GUI daemons of every node restarted; between the first and the last restart the nodes' calls are refused |
| `arti-read-token` | `arti-node.sh token --rotate` (the new token issued, the old revoked), then `aoex safe set secret --secret safe://bao-migrate/<path>#<key>` (stdin) | vvft reads it at its next fetch; the dnf files from the kit's dnf step |
| `static-role` (`safe://<backend>/<database mount>/static-creds/<role>`) | OpenBao: `aoex safe rotate secret --secret <reference>` asks OpenBao to set a new password at the database and keep it (`rotate-role`); the role's last rotation must move | the consumers read the new password by the same reference at their next use; a connection open with the old one stays open until it ends |

- The new key: 32 random bytes — base64 for the session and access keys, hex for ctpl's secret — stored through `--via` at a NEW path, the old path with `-<UTC stamp>` (`…/user/session-20261127T101500Z#key`), and read back with the daemons' login.
- The reference file is rewritten (0600, beside and renamed): `ref:` the new reference, the old one first under `previous:` with `until:` now + `--grace-seconds` (default 86400), the previous keys still in their time after it; expired ones are dropped. The old value stays in the store under its path.
- The consumer is asked (`aoex usrm check keys`, `aoex ctpl check jwt-secret`): a new process loads the new key by its fingerprint; a failure puts the reference file back (the new value stays unused at its path).
- Refused while the old key file is still there (`move secrets --remove-old` first) or the reference file names it as its fallback: the file would hold the old key beside the new one, and `--back` would put the old one back.
- Each node has its own `$AO_DATA` and its own reference files: a rotation is per node; a node whose secrets moved to `--to …/nodes/<node>` rotates its own path.
- Any other kind is refused (exit 2) with its way from the table; a reference nothing names is exit 1.
- A static role needs `rotate` on its reference in AO's policy (exit 3 without it) and, in OpenBao, `read` on `<mount>/static-creds/<role>` and `update` on `<mount>/rotate-role/<role>` (`render manifest` writes both). Nothing is written on the node and no password is shown; the audit names the account and the time of the rotation.
- On a schedule: OpenBao rotates a static role by its own `rotation_period`; a rotation by AO beside it runs on the shipped schedule `safe-rotate-daily` (02:30), assigned by the operator with the role's reference (`aoex wfen schedule map assign --family safe --command 'rotate secret' --schedule safe-rotate-daily`).
- The lease pass on a schedule: the shipped schedule `safe-leases` (every 5 minutes) and the seed `safe.renew-leases@safe-leases` in the live schedule map, taken switched off; `aoex wfen schedule map enable safe.renew-leases@safe-leases --space live` switches it on after one pass by hand. The moni check reads `aoex safe list leases --emit gauges` (`safe.leases.unrevoked` above 0 is the alert).

## 8. Files read by their path: prot, vvft, arti, the estate

- Each such file gets a REFERENCE FILE beside it (`<file>.ref`, 0600, `ref: <reference>`); the consumer reads the store when the reference file is there, the file otherwise.
- prot: an ONTAP account's default password `config/prot/ontap/<cluster>.password` — with `<cluster>.password.ref` beside it, the default reference is the store's (`password=` on the target still names any other).
- vvft's provider recipe `ontap-sim-vm.sh`: `admin.password.ref` and `aoprot.password.ref` are resolved as vvft (`aoex-safe resolve ref --reference … --family vvft`) into a private file for the setup's run, removed after it.
- The estate's node key: vvft and the guip daemons load `node.key.ref` once per process (command-spec `safe_ref::load`); no node makes a new `node.key` while the reference file is there. The estate store is shared: move it once (from one node), after every node's GUI daemons and vvft read the reference; `--remove-old` only then.
- arti's node read token: vvft reads `read-token.ref` at each fetch of an `arti:` source; the dnf repository files (`arti-node.sh dnf`, root's) keep their copy — a token change goes through the kit.
- AO's policy must give each consumer `get` on its path (OpenBao: the kit's policies, `openbao-init.sh policies`).
