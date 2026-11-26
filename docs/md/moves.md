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

| kind | found in | consumer | reference | verdict |
|---|---|---|---|---|
| `wfen-credential` | `$AO_HOME/config/wfen/credentials/<name>.yaml`, `ref: file:…` | wfen | `…/wfen/credentials/<name>#value` | move |
| `connection-secret` | `$AO_HOME/config/[<family>/]connections/<type>/<name>.yaml`, `<field>_file:` | prvd-conn | `…/connections/<type>/<name>#<field>` | held: prvd-conn's `_ref` takes `keyfile:` and `vault-kv:` only |
| `idp-client-secret` | `identity.yaml` (`$AO_DATA/ao`, `$AO_HOME/config`), `client_secret_file:`, `admin_client_secret_file:` | op/user | `…/idp/<client>#client_secret` | held: op/user's `client_secret_ref` takes `keyfile:` only |
| `service-key` | `$AO_DATA/ao/service/<name>.key` | op/user | `…/service/<name>#key` | held: read by its path |
| `session-key` | `$AO_DATA/ao/session.key`, `access.key` | every family's checks | `…/user/<name>#key` | held: loaded at service start is not built |
| `platform-credentials` | `$AO_HOME/config/vvft/credentials/<host>_<port>.env` | vvft | `…/vvft/credentials/<name>#env` | held: read by its path |
| `ctpl-jwt-secret` | `$AO_DATA/ctpl/jwt.secret` | ctpl | `…/ctpl#jwt` | held |
| `tls-key` | `$AO_DATA/ao/tls/client-ca.key`, `$AO_DATA/<family>/fgui/tls/*.key` | the TLS stack | — | stays: moves to FreeIPA/certmonger, not into a KV store |
| `break-glass` | `$AO_DATA/ao/break-glass*` | op/user's break-glass login | — | stays: it must work while the store is down |

- A kind becomes `move` when its consumer reads `safe://` references of the store's kind: the table in `cli/src/moves.rs` (`KINDS`) changes with that family's change.
- `env:` credentials have no file and are not listed.

## 2. A run

For each `move`, in this order:

1. AO's policy: `store` on the reference as `--via` spells it (`safe://bao-migrate/kv/ao/…`), `probe` on the destination's (`safe://bao/kv/ao/…`); a refusal leaves the item as it was (exit 3).
2. The source file read as its consumer reads it (mode 0600 or stricter, one trailing newline dropped).
3. Stored through `--via`, unless the store holds that value already (a rerun writes no new version).
4. Read back through the destination's own login — the daemons' login — and compared in memory.
5. The one configuration line rewritten (the file written beside and renamed, its mode kept); a line that changed since the plan is not touched.
6. The consumer asked (`--verify consumer`, the default): `aoex wfen test credential <name>`; a failure puts the line back.
7. The old file STAYS.

- The run is a journal, `$AO_DATA/state/safe/moves/<id>.json` (0600): kinds, paths, lines, references, states — never a value.
- Every store and every removal is an audit line ([design.md](design.md) §8).
- The writer's login ends with the command.

## 3. The second pass and the way back

- `--remove-old`: for every moved item of the journals whose line still names the reference, the store's value is compared with the file's; equal, the file is overwritten and removed; otherwise it is kept and said so.
- `--back`: every line of the journals put back (newest run first); a file that was removed is written again from the store (0600); the values stay in the store.
- Both take `--dry-run`.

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
