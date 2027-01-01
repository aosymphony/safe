---
kind: explanation
---

# Leases

A lease is a secret with a time to live that its backend ends: a dynamic credential (a database account OpenBao made for one consumer) or a driver's own login token.
The lease tracker (crate `safe-lease`) records every lease AO takes, renews it while its consumer lives, revokes it when the consumer ended, and writes each of these to the audit.

## 1. The ledger

- One file per lease: `$AO_DATA/state/safe/leases/<short>.json` (0600 in a 0700 directory, written beside and renamed into place).
- `<short>` is the lease's name in the ledger: 16 hex digits of the SHA-256 of its kind, backend and id.
- Every change is made under an exclusive `flock` of `.lock`; a record another process closed meanwhile is never written open again.
- A record holds no value.

| field | meaning |
|---|---|
| `id` | the backend's lease id; for a login token its accessor (which can renew and revoke the token and is not the token) |
| `kind` | `dynamic` (a dynamic credential) or `token` (a driver's login) |
| `backend`, `reference` | where it is; a login's reference is `safe://<backend>/auth/<method>` |
| `operation` | what made it: `lease`, or `probe` (a test) |
| `principal`, `assurance`, `channel`, `job`, `job_kind`, `reason` | the access context it was taken in |
| `holder` | the consumer: `pid`, the kernel's start time of that pid, the host |
| `issued`, `ttl`, `expires`, `renewable` | its time: seconds since the epoch, the time to live last granted |
| `renewals`, `renewed` | how often and when it was renewed |
| `state` | `held` · `revoked` · `expired` · `gone` |
| `closed`, `closed_why` | when and why it was closed |
| `alerted` | the alert `unrevoked` was raised |
| `abandoned` | its consumer gave it up and could not revoke it |
| `last_error` | why the last renewal or revocation failed |

- Closed records are kept seven days, then removed by a pass.

## 2. The consumer

- A lease is held by a process on a host: the workflow engine running a step, a daemon, the process `--hold-pid` names.
- The consumer is identified by its pid and the kernel's start time of that pid (`/proc/<pid>/stat`), so a recycled pid is not taken for it.
- A zombie has ended.
- A lease held on another host is never judged from here: its status stays `held` until its time is over.

## 3. A login is a lease too

- OpenBao ends a token's leases when the token ends.
- A consumer that holds a dynamic credential therefore holds the login that took it: the tracker records the token's accessor as a second lease of the same consumer and job.
- The login is renewed and revoked by its accessor (`auth/token/renew-accessor`, `auth/token/revoke-accessor`), with the same rules as the credential.
- A pass handles the credentials before the logins, so a credential is revoked by its own id and not only found gone.
- The token's maximum time to live bounds the credential's: a lease lives no longer than the login that took it.
- A command that does not hold a lease ends its own login before it exits; that is one `revoke` line of the audit.

## 4. The status of a lease

| status | meaning | open |
|---|---|---|
| `held` | its consumer runs, more than `--near-seconds` left | yes |
| `near-expiry` | its consumer runs, `--near-seconds` left or fewer | yes |
| `unrevoked` | its consumer ended, or gave it up without revoking it — the alert | yes |
| `expired` | past its time to live and never revoked by AO; the backend ended it | until a pass closes it |
| `revoked` | revoked at its backend | no |
| `gone` | the backend no longer knew it when AO renewed or revoked | no |

## 5. The pass

`aoex safe renew leases` goes once over the ledger; a schedule runs it (every minute for leases of minutes).

1. A lease past its time to live is closed as `expired`, with an `expired` event in the audit.
2. A lease whose consumer ended (or gave it up) raises the alert: one `unrevoked` event in the audit, once per lease however often the pass runs.
3. That lease is then revoked at its backend and closed (`--revoke-ended false` leaves it standing for an operator; the pass then exits 1).
4. A lease a living consumer holds is renewed when a third of its time to live is left, or `--before-seconds`.
5. A renewal of a dynamic credential needs AO's policy: the rule that allows `renew`, or still allows the operation that made the lease, for the recorded principal and job; a lease whose rule was removed is not renewed.
6. A login is renewed without a rule: it is the driver's own, no reference of the policy.
7. A lease the backend no longer knows is closed as `gone`.
8. A renewal or revocation that fails leaves the lease open with the reason in `last_error`; the next pass tries again.
9. Closed records older than seven days are removed.
10. A record that cannot be read is named and counts as failed; every other lease is handled as always. `list leases` and `revoke lease` name it too and exit 1; the gauge `safe.leases.unread` counts such records.

- One pass runs at a time: a second one started meanwhile does nothing and says so.
- `--dry-run` reports what the pass would do, asks no backend and changes nothing.
- The pass logs in with the backend's configured login and ends that login when it is done.

## 6. The alert

- A lease left by an ended consumer is the alert of design §8.
- It is the audit event `lease` with the result `unrevoked`, the lease's id, its job and the seconds left.
- `aoex safe list leases` exits 1 while a lease is `unrevoked` or `expired`.
- The gauge `safe.leases.unrevoked` counts them.
- A revocation — by the pass, or `aoex safe revoke lease` — clears it.

## 7. The gauges

`aoex safe list leases --emit gauges` prints one JSON object, the form moni's `exec` collector binding reads:

| gauge | meaning |
|---|---|
| `safe.leases.held` | open leases |
| `safe.leases.near_expiry` | open leases with `--near-seconds` left or fewer (default 300) and a living consumer |
| `safe.leases.unrevoked` | leases left by an ended consumer |
| `safe.leases.expired` | leases past their time to live that no pass closed yet |
| `safe.lease.seconds_left` | the fewest seconds any open lease has left; absent when none is open |

- `--emit lines` prints InfluxDB line protocol: `safe_lease_seconds_left` per open lease (tags `lease`, `backend`, `kind`, `status`, `job`, `principal`) and the counts.
- A feed carries the fault as a gauge and exits 0; the collector keeps its reading.
- safe prints the feed and sends nothing: a collector binding or a schedule runs the command.
- No moni check pack reads these gauges yet.

## 8. Commands

| command | what |
|---|---|
| `aoex safe list leases` | the ledger: status, kind, time left, renewals, reference, consumer |
| `aoex safe renew leases` | one pass |
| `aoex safe revoke lease --lease <LEASE_NAME>` | revoke one lease by its short name (a prefix that names one) or its id |
| `aoex safe revoke lease --job-id J` | revoke every open lease of a job: the credential and its login |
| `aoex safe revoke lease --ended true` | revoke every lease whose consumer ended |
| `aoex safe test ref --reference <dynamic reference>` | lease, drop the value, revoke at once |
| `aoex safe test ref --reference <dynamic reference> --hold-pid P` | lease, drop the value, leave the lease and its login held by process P |

- `revoke lease` needs a policy rule that allows `revoke` on the lease's reference; a login's reference is `safe://<backend>/auth/<method>`.
- The revocation's audit line names who revoked and why (`--reason`).

## 9. For a consumer in Rust

| call | when |
|---|---|
| `Tracker::acquire(backend, reference, Operation::Lease, ctx, Holder::me(), detail)` | take a dynamic credential: the value comes back, the lease is recorded and audited; without a record the lease is revoked at once |
| `Tracker::record_session(backend_id, session, ctx, Holder::me())` then `backend.leave_session()` | hold the login that took it |
| `Tracker::release_job(drivers, job, why)` | the job ends: revoke its leases |
| `Tracker::release_holder(drivers, &Holder::me(), why)` | the consumer stops: revoke everything it holds |
| `Tracker::pass(drivers, policy, options)` | a daemon's own pass, instead of the scheduled command |

- The caller asks AO's policy before `acquire`, as for every access.
- `acquire` writes the audit line first, then the record: when either cannot be written the lease is revoked at once and no value is handed over.
- `Tracker::release_named(drivers, shorts, why)` gives back named leases; one that cannot be revoked is marked `abandoned`: never renewed, `unrevoked` for the next pass although its consumer's process still runs.

## 10. The workflow engine as a consumer

- wfen takes a dynamic credential a step names (a credential, or an `env:` entry written as `safe://<store>/<database mount>/creds/<role>`) through `Tracker::acquire`, asking the policy for `lease`.
- The consumer is the engine process, the job is the run (`AO_RUN_ID`, kind `<family>.<workflow>`).
- The login that took the lease is held with it.
- When the step ends — ok, failed, timed out — the engine revokes both; what it cannot revoke it gives up to the pass.
- An engine that dies leaves leases whose consumer ended; the pass revokes them.
- A step longer than its lease's time to live relies on the scheduled pass for the renewal.
- Each reference of a step is a lease of its own: `#username` and `#password` written as two references are two accounts; the reference without a field hands over both as one JSON object.

## 11. What the backend's owners grant

A login that takes dynamic credentials and keeps leases needs, in OpenBao's own policy:

| path | capability | for |
|---|---|---|
| `<database mount>/creds/<role>` | `read` | the lease |
| `sys/leases/renew` | `update` | renewals |
| `sys/leases/revoke` | `update` | revocations |
| `auth/token/renew-accessor` | `update` | renewing a held login |
| `auth/token/revoke-accessor` | `update` | revoking a held login |

- `aoex safe render manifest` renders the four `sys/` and `auth/` paths for every principal of a `bao` backend whose rules name `lease`, `renew` or `revoke`, beside the paths of the rules themselves.
