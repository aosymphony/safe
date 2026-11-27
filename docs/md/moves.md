# Moving AO's secrets into the store

`aoex safe move secrets` takes AO's file secrets ([secrets-today.md](secrets-today.md) §1–§2) into the estate's secret store and rewrites the configuration that names each file to name the reference instead.
The store on ao01–ao03 is OpenBao (op/ao `docs/md/openbao.md`); the destination is `safe://bao/kv/ao` unless `--to` says otherwise.

## 1. The plan

No value is read for the plan; none is ever shown.
Every secret found below `$AO_HOME` and `$AO_DATA` (or `--home`, `--data`) gets one verdict:

| verdict | meaning |
|---|---|
| `move` | its consumer reads a reference of the store's kind: it moves |
| `held` | its consumer reads it by path only, or takes no reference of this kind yet: it stays a file; the line names the change that moves it |
| `stays` | it must not move |
| `moved` | its configuration names the store already |

| kind | found in | consumer | reference | what the consumer reads afterwards | verdict |
|---|---|---|---|---|---|
| `wfen-credential` | `$AO_HOME/config/wfen/credentials/<name>.yaml`, `ref: file:…` | wfen | `…/wfen/credentials/<name>#value` | `ref: safe://…` | move |
| `connection-secret` | `$AO_HOME/config/[<family>/]connections/<type>/<name>.yaml`, `<field>_file:` | prvd-conn (and op/user for its identity-provider connections) | `…/connections/<type>/<name>#<field>` | `<field>_ref: safe://…` | move |
| `idp-client-secret` | `identity.yaml` (`$AO_DATA/ao`, `$AO_HOME/config`), `client_secret_file:`, `admin_client_secret_file:` | op/user | `…/idp/<client>#client_secret` | `client_secret_ref: safe://…` | move |
| `service-key` | `$AO_DATA/ao/service/<name>.key` | op/user (the engine taking its service session) | `…/service/<name>#key` | `service/<name>.key.ref` | move |
| `session-key` | `$AO_DATA/ao/session.key` | every family's session check | `…/user/session#key` (base64) | `session.key.ref` — loaded at start | move |
| `access-key` | `$AO_DATA/ao/access.key` | every family's step-token check | `…/user/access#key` (base64) | `access.key.ref` — loaded at each process's start | held unless named: `--kind access-key` (the cost below) |
| `ctpl-jwt-secret` | `$AO_DATA/ctpl/jwt.secret` | ctpl | `…/ctpl#jwt` | `jwt.secret.ref` — loaded at start | move |
| `platform-credentials` | `$AO_HOME/config/vvft/credentials/<host>_<port>.env`, the estate store's `$AO_DATA/cephfs/estate/vvft/credentials/<host>_<port>.env` — each `PASSWORD=` and `TOKEN=` line | vvft | `…/vvft/credentials/<host>_<port>#<KEY>` | `<KEY>_ref=safe://…` on the line itself (§6) | move |
| `ai-key` | `$AO_HOME/config/ai/keys.env` (the host's), `$AO_HOME/config/ai/users/<account>/keys.env` — each key line (`…_API_KEY`, `…_TOKEN`) | fgui (the AI providers) | `…/ai/host#<VAR>`, `…/ai/users/<account>#<VAR>` | `<VAR>_ref=safe://…` on the line itself, read at each use (kept five minutes) | move; the host's `ANTHROPIC_API_KEY` held: the docs translator reads it by value too |
| `docs-secret` | `$AO_HOME/config/docs/confluence.env` (its secret lines: `CONFLUENCE_TOKEN`), `$AO_HOME/config/docs/wikijs/api-key.txt` | the docs tooling's wiki sync; hlth's token probe | `…/docs/confluence#<KEY>`, `…/docs/wikijs#api-key` | `<KEY>_ref=safe://…` on the line; `api-key.txt.ref` | move; a secret line of `docs.env` (shell settings) held |
| `openbao-login` | `$AO_HOME/config/secrets/openbao/*-id` | safe's bao driver | — | — | stays: the store's own login must stand before the store can be read; rotated by the OpenBao kit |
| `backup-key` | `$AO_HOME/config/secrets/openbao-backup.key` | openbao-snapshot.sh | — | — | stays: a restore needs it while the store is gone (kept offline too) |
| `tls-key` | `$AO_DATA/ao/tls/client-ca.key`, `$AO_DATA/<family>/fgui/tls/*.key` | the TLS stack | — | — | stays: moves to FreeIPA/certmonger, not into a KV store |
| `break-glass` | `$AO_DATA/ao/break-glass*` | op/user's break-glass login | — | — | stays: it must work while the store is down |

- A kind is `move` when its consumer reads `safe://` references of the store's kind: the table in `cli/src/moves.rs` (`KINDS`) changes with that family's change.
- `env:` credentials have no file and are not listed.
- THE ACCESS KEY'S COST: the access key is loaded by every aoex process that checks a step token — the dispatcher and each family command, for every step of every run. Moved, each such process starts safe's resolver once: an AppRole login to OpenBao, one read, one line of safe's audit (an end-to-end run of the move journey wrote about a hundred audit lines). A store that cannot answer leaves those checks without a key (they fail closed). So the plan holds it (`held`, with this reason) unless it is named — `--kind access-key` — and the plan and the run then say `WARNING: the access key moves …`. The session key is loaded by the account plane and the GUI daemons, far fewer processes; it moves by default.
- A key read by its path gets a REFERENCE FILE beside it, `<key>.ref` (0600): `ref: <reference>`, for the session and access keys `encoding: base64` (the store holds the key's 32 bytes as base64); its consumer reads the store when it is there (§5).
- A line or reference file that names the destination already is `moved`; a key whose old file is gone is `moved` by its reference file alone.

## 2. A run

For each `move`, in this order:

1. AO's policy: `store` on the reference as `--via` spells it (`safe://bao-migrate/kv/ao/…`), `probe` on the destination's (`safe://bao/kv/ao/…`); a refusal leaves the item as it was (exit 3).
2. The source file read as its consumer reads it (mode 0600 or stricter, one trailing newline dropped).
3. Stored through `--via`, unless the store holds that value already (a rerun writes no new version); ANOTHER value at the reference — another node's secret of the same name, an older one — is not overwritten and the item fails, unless `--replace` (a secret changed in its file on purpose, as `aoex user rotate service-account` does). A node with secrets of its own moves them to its own path: `--to safe://bao/kv/ao/nodes/<node>`.
4. Read back through the destination's own login — the daemons' login — and compared in memory. The write goes to the store's active member and a node's login asks its own member first: a standby applies the write a moment later, so a missing or older answer is asked again for up to eight seconds before the item fails.
5. The one configuration line rewritten (the file written beside and renamed, its mode kept), or the key's reference file written (0600, never over one that is there); a line that changed since the plan is not touched.
6. The consumer asked (`--verify consumer`, the default) — it reads the reference as it does in service, through safe's resolver; a failure puts the line back (removes the reference file):

   | kind | the consumer's own read | passes when |
   |---|---|---|
   | wfen-credential | `aoex wfen test credential <name>` | exit 0 |
   | connection-secret | `aoex prvd [--family F] check connection <type>/<name>` | exit 0 |
   | idp-client-secret | `aoex user check identity --provider <name>` (the identity provider is asked) | exit 0 |
   | service-key | `aoex user check service-account --service-account <name>` | exit 0: the store's key matches the account's record |
   | session-key, access-key | `aoex user check keys --output json` | the key it loaded has the file's fingerprint |
   | ctpl-jwt-secret | `aoex ctpl check jwt-secret --output json` | the secret it loaded has the file's fingerprint |
   | platform-credentials | `aoex vvft verify platform --target <uri>` (the platform `aoex vvft list platforms` names with the file; the platform is asked) | exit 0 |
   | ai-key, docs-secret | safe's resolver for the family, as the consumer reads it (`aoex-safe resolve ref <reference> --family fgui` · `--family docs`; neither has a command of its own) | what it hands over has the value's fingerprint |

   `--verify store` asks no consumer (the read-back only): for an identity provider that cannot be reached from here.
7. The old file STAYS.

- The run is a journal, `$AO_DATA/state/safe/moves/<id>.json` (0600): kinds, paths, lines, references, states — never a value.
- Every store and every removal is an audit line ([design.md](design.md) §8).
- The writer's login ends with the command.

## 3. The second pass and the way back

- `--remove-old`: for every moved item of the journals whose line (or reference file) still names the reference, the store's value is compared with the file's; equal, the file is overwritten and removed; otherwise it is kept and said so. A reference file that names the file as its fallback (`fallback: file`) keeps it. A vvft credentials line has no old file: its value left the `.env` when the line was rewritten, the `.env` stays with its other lines.
- `--back`: every line of the journals put back and every reference file removed (newest run first); a file that was removed is written again from the store (0600, as its family writes it: a key's bytes, a service key and ctpl's secret without a newline); a vvft credentials line is written again as `KEY=<the store's value>`; the values stay in the store.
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
- A consumer links no store driver and no policy code: it starts `aoex-safe resolve ref <reference> --family <family>` (command-spec `safe_ref`; prvd-conn's own copy of it) — `AO_SAFE_BIN`, else `aoex-safe` in `AO_PLUGIN_DIR`, beside the program, on PATH.
- The resolver finds the store in `backends.yaml`, asks AO's policy for `get` on channel worker for the account the consumer runs as, writes safe's audit line (`resolved for <family>`) and hands the value over the pipe; never onto a terminal.
- The step token is not handed on (the account's own check); inside the resolver (`AO_SAFE_RESOLVING`) no `safe://` reference is followed again.
- A KEY is LOADED ONCE PER PROCESS (a service at its start, a command at its first check): a verification never waits on the store; each process that loads one is a line of safe's audit.
- A STORE THAT CANNOT ANSWER is a refusal: no other key (the checks fail closed), none created, ctpl does not start; the old file is read instead only where the reference file says `fallback: file`.
- A ROTATION lists the old key in the reference file: `previous: [{ref: …, until: <epoch>}]` — the tokens it signed verify until `until`; a service key in the store is rotated there (`aoex user rotate service-account` refuses it).

## 6. vvft's platform credentials

- A platform's credentials are a `KEY=value` file (0600): `$AO_HOME/config/vvft/credentials/<host>_<port>.env`, in an estate the store's `vvft/credentials/<host>_<port>.env`.
- A key's value may be a reference instead: `<KEY>_ref=safe://bao/kv/ao/vvft/credentials/<host>_<port>#<KEY>` (also read as `<KEY>_ref: safe://…`) for `USER`, `PASSWORD`, `TOKEN_ID`, `TOKEN`.
- vvft resolves each reference through `command_spec::safe_ref::resolve(reference, "vvft", …)` when it reaches the platform (a VM's act, `verify platform`, `list vms`); the value stays in memory. A list of the platforms resolves nothing: it says how many keys are by reference.
- A key given both by value and by reference, or a reference that is no `safe://` one, is refused, naming the key.
- `move secrets` moves the secret lines, `PASSWORD` and `TOKEN`, one item each; `USER` and `TOKEN_ID` name the login and stay values (a reference written by hand is read).
- The value is on the line itself: the plan and the journal name the line as `KEY=<the value>`, never the value; the line is rewritten only while it still holds the value that was stored.
- `import platforms` copies a `.env` line by line: a reference line stays a reference, nothing is resolved.

## 7. Rotation

`aoex safe rotate secret <reference>` gives a key AO made itself, read through its reference file, a new value:

| kind | rotated by | after it |
|---|---|---|
| `session-key` | `aoex safe rotate secret safe://…/user/session#key --via bao-migrate` | the services of the node restarted (they loaded the old key at start); sessions of the old key verify for `--grace-seconds` |
| `access-key` | `aoex safe rotate secret safe://…/user/access#key --via bao-migrate` | nothing: each process loads it at its start; step tokens of the old key verify for `--grace-seconds` |
| `ctpl-jwt-secret` | `aoex safe rotate secret safe://…/ctpl#jwt --via bao-migrate` | ao-ctpl restarted; ctpl checks with the current secret only — its sessions end |
| `service-key` | `aoex user rotate service-account <name>` (the new key into its file, the reference file removed: the engine reads the file at once), then `aoex safe move secrets --kind service-key --via bao-migrate --replace` | — |
| `openbao-login` | the OpenBao kit: `openbao-init.sh approle --node <member> [--role …] --destroy-old --apply` on ao01, the wrap taken to the member by `openbao-node.sh approle --apply` | a node cannot mint its own secret id: a stolen one could otherwise renew itself past its revocation |
| `idp-client-secret` | the identity provider: a new client secret there (Keycloak: the client's Credentials → Regenerate, or kcadm), then `aoex safe set secret <reference> --backend bao-migrate` (stdin), then `aoex user check identity` | — |
| `connection-secret`, `platform-credentials`, `wfen-credential`, `ai-key`, `docs-secret` | the other system first, then `aoex safe set secret <reference> --backend bao-migrate` (stdin) | the consumer reads it at its next use |

- The new key: 32 random bytes — base64 for the session and access keys, hex for ctpl's secret — stored through `--via` at a NEW path, the old path with `-<UTC stamp>` (`…/user/session-20261127T101500Z#key`), and read back with the daemons' login.
- The reference file is rewritten (0600, beside and renamed): `ref:` the new reference, the old one first under `previous:` with `until:` now + `--grace-seconds` (default 86400), the previous keys still in their time after it; expired ones are dropped. The old value stays in the store under its path.
- The consumer is asked (`aoex user check keys`, `aoex ctpl check jwt-secret`): a new process loads the new key by its fingerprint; a failure puts the reference file back (the new value stays unused at its path).
- Refused while the old key file is still there (`move secrets --remove-old` first) or the reference file names it as its fallback: the file would hold the old key beside the new one, and `--back` would put the old one back.
- Each node has its own `$AO_DATA` and its own reference files: a rotation is per node; a node whose secrets moved to `--to …/nodes/<node>` rotates its own path.
- Any other kind is refused (exit 2) with its way from the table; a reference nothing names is exit 1.
