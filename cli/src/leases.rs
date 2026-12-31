//! THE LEASE COMMANDS — `list leases`, `renew leases`, `revoke lease` —
//! and the two metadata reads of a versioned store, `list secrets` and
//! `show secret`. The tracker is `safe-lease`; this is its command line.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{json, Value};

use safe_audit::Event;
use safe_core::{AccessContext, Channel, Operation, SafeError, SecretBackend, SecretRef};
use safe_lease::{Holder, Liveness, PassOptions, Record, Status, Tracker};

use crate::ops::{audit, caller, driver, print_json, Env, R};

/// The drivers of one command, opened once per backend; their sessions
/// (an AppRole login) are ended when the command is done.
struct Pool<'a> {
    env: &'a Env,
    open: RefCell<BTreeMap<String, Arc<dyn SecretBackend>>>,
}

impl<'a> Pool<'a> {
    fn new(env: &'a Env) -> Pool<'a> {
        Pool { env, open: RefCell::new(BTreeMap::new()) }
    }

    fn get(&self, id: &str) -> R<Arc<dyn SecretBackend>> {
        if let Some(d) = self.open.borrow().get(id) {
            return Ok(d.clone());
        }
        let d = driver(self.env, &self.env.backends()?.resolve(id)?)?;
        self.open.borrow_mut().insert(id.to_string(), d.clone());
        Ok(d)
    }

    fn close(&self, ctx: &AccessContext) {
        for d in self.open.borrow().values() {
            end_session(self.env, d, ctx);
        }
    }
}

/// END THE COMMAND'S OWN LOGIN: a driver that logged in (AppRole) holds a
/// token with a time to live — a lease of the command. It is revoked now
/// and that is one line of the audit; when the revocation fails the token
/// is recorded in the ledger, held by this (ending) process: the next pass
/// finds it unrevoked and revokes it by its accessor.
pub(crate) fn end_session(env: &Env, d: &Arc<dyn SecretBackend>, ctx: &AccessContext) {
    let Some(s) = d.session() else { return };
    let Ok(r) = SecretRef::parse(&format!("safe://{}/auth/{}", d.id(), s.method)) else { return };
    let mut ev = Event::of(&r, Operation::Revoke, ctx);
    ev.lease = s.id.0.clone();
    match pollster::block_on(d.end_session()) {
        Ok(()) => {
            let _ = audit(env, ev.result("ok", &format!("the command's own {} login (a token of {} s) ended", s.method, s.ttl.as_secs())));
        }
        Err(e) => {
            eprintln!("aoex safe: the login token at {} could not be revoked ({e}) — tracked as a lease, the next `renew leases` revokes it", d.id());
            let _ = audit(env, ev.result(e.outcome(), &format!("the command's own {} login could not be ended: {e} — tracked", s.method)));
            let _ = Tracker::open(&env.ao_data).record_session(d.id(), &s, ctx, Holder::me());
        }
    }
}

/// `test ref` of a dynamic credential: lease it through the tracker, drop
/// the value; revoke at once, or leave it held by the process `hold_pid`.
/// Returns the answer's `lease` line and its detail.
pub(crate) fn probe_dynamic(env: &Env, d: &Arc<dyn SecretBackend>, r: &SecretRef, ctx: &AccessContext, hold_pid: u32, rule: &str) -> R<(String, String)> {
    let tracker = Tracker::open(&env.ao_data);
    let holder = if hold_pid == 0 { Holder::me() } else { Holder::of(hold_pid) };
    if hold_pid != 0 && holder.liveness() != Liveness::Alive {
        return Err(SafeError::InvalidRef { reference: r.canonical(), why: format!("--hold-pid {hold_pid}: no such process — a lease is held by a consumer that runs") });
    }
    let (lease, rec) = pollster::block_on(tracker.acquire(d.as_ref(), r, Operation::Probe, ctx, holder, rule))?;
    // the value is dropped here: a test never hands it on
    drop(lease);
    if hold_pid != 0 {
        // a lease lives no longer than the login that took it: the held
        // lease's login is held by the same consumer, not ended by this command
        if let Some(s) = d.session() {
            tracker.record_session(d.id(), &s, ctx, Holder::of(hold_pid))?;
            d.leave_session();
        }
    }
    let line = format!("{} ({} s to live, {})", rec.short, rec.ttl, if rec.renewable { "renewable" } else { "not renewable" });
    if hold_pid != 0 {
        return Ok((line, format!("a dynamic credential was leased and its value dropped — never shown; the lease (and the login that took it) is held by pid {hold_pid}: renewed while that process lives, revoked when it ended (aoex safe renew leases)")));
    }
    pollster::block_on(tracker.revoke(d.as_ref(), &rec, "a test: leased and revoked at once"))?;
    Ok((line, "a dynamic credential was leased, its value dropped — never shown — and the lease revoked at once".into()))
}

// ── list leases ─────────────────────────────────────────────────────

fn duration(secs: i64) -> String {
    let (sign, s) = if secs < 0 { ("-", -secs) } else { ("", secs) };
    match s {
        s if s >= 86_400 => format!("{sign}{}d{}h", s / 86_400, s % 86_400 / 3600),
        s if s >= 3600 => format!("{sign}{}h{}m", s / 3600, s % 3600 / 60),
        s if s >= 60 => format!("{sign}{}m{}s", s / 60, s % 60),
        s => format!("{sign}{s}s"),
    }
}

fn lease_json(r: &Record, now: u64, near: u64) -> Value {
    let st = r.status(now, near);
    json!({
        "lease": r.short, "id": r.id, "status": st.as_str(), "kind": r.kind.as_str(), "backend": r.backend, "reference": r.reference,
        "principal": r.principal, "job": r.job, "job_kind": r.job_kind, "holder": { "pid": r.holder.pid, "host": r.holder.host },
        "issued": safe_audit::rfc3339(r.issued as i64), "expires": safe_audit::rfc3339(r.expires as i64), "seconds_left": if st.open() || st == Status::Expired && r.is_open() { json!(r.left(now)) } else { Value::Null },
        "ttl": r.ttl, "renewable": r.renewable, "renewals": r.renewals, "closed_why": r.closed_why, "last_error": r.last_error,
    })
}

pub(crate) fn list_leases(env: &Env, state: &str, near: u64, emit: &str, json_out: bool) -> R<u8> {
    let tracker = Tracker::open(&env.ao_data);
    let (all, unread) = tracker.list_known()?;
    say_unread(&unread);
    let now = safe_lease::now();
    match emit {
        // a feed carries the fault itself (safe.leases.unrevoked): the collector keeps its reading
        "gauges" => {
            let mut g = safe_lease::gauges(&all, now, near);
            if !unread.is_empty() {
                g["safe.leases.unread"] = json!(unread.len());
            }
            print_json(&g);
            return Ok(0);
        }
        "lines" => {
            print!("{}", safe_lease::lines(&all, now, near));
            return Ok(0);
        }
        _ => {}
    }
    let shown: Vec<&Record> = all.iter().filter(|r| state == "all" || r.is_open()).collect();
    let status = |r: &Record| r.status(now, near);
    let alerts = all.iter().filter(|r| r.is_open() && matches!(status(r), Status::Unrevoked | Status::Expired)).count();
    if json_out {
        print_json(&json!({
            "ledger": tracker.dir(), "near_seconds": near,
            "leases": shown.iter().map(|r| lease_json(r, now, near)).collect::<Vec<_>>(),
            "gauges": safe_lease::gauges(&all, now, near),
            "unread": unread,
        }));
    } else if shown.is_empty() {
        println!("no {}lease in {}", if state == "all" { "" } else { "open " }, tracker.dir().display());
    } else {
        println!("{:<16}  {:<11}  {:<7}  {:>8}  {:>8}  {:>3}  {:<44}  CONSUMER", "LEASE", "STATUS", "KIND", "LEFT", "TTL", "REN", "REFERENCE");
        for r in &shown {
            let st = status(r);
            let left = if r.is_open() { duration(r.left(now)) } else { "—".into() };
            println!("{:<16}  {:<11}  {:<7}  {:>8}  {:>8}  {:>3}  {:<44}  {}", r.short, st.as_str(), r.kind.as_str(), left, duration(r.ttl as i64), r.renewals, r.reference, r.consumer());
        }
    }
    if alerts > 0 {
        eprintln!("aoex safe: {alerts} lease(s) left unrevoked by an ended consumer or past their time to live — `aoex safe renew leases` revokes and closes them (or: revoke lease --ended)");
        return Ok(1);
    }
    Ok(u8::from(!unread.is_empty()))
}

/// The records of the ledger that cannot be read, by name.
fn say_unread(unread: &[String]) {
    for u in unread {
        eprintln!("aoex safe: a lease is not known: {u}");
    }
}

// ── renew leases ────────────────────────────────────────────────────

pub(crate) fn renew_leases(env: &Env, before: u64, revoke_ended: bool, dry: bool, json_out: bool) -> R<u8> {
    let tracker = Tracker::open(&env.ao_data);
    let policy = env.policy()?;
    let pool = Pool::new(env);
    let drivers = |id: &str| pool.get(id);
    let opts = PassOptions { renew_before: (before > 0).then_some(before), revoke_ended, dry_run: dry, ..Default::default() };
    let report = pollster::block_on(tracker.pass(&drivers, &policy, &opts));
    pool.close(&AccessContext::new(caller(), Channel::Cli, "renew leases"));
    let report = report?;
    let standing = if revoke_ended { 0 } else { report.alerts };
    if json_out {
        print_json(&json!({ "ledger": tracker.dir(), "dry_run": dry, "report": report }));
    } else {
        for l in &report.lines {
            println!("{l}");
        }
        let summary = format!("renewed {}, revoked {}, unrevoked found {}, expired {}, failed {}", report.renewed, report.revoked, report.alerts, report.expired, report.failed);
        if dry {
            eprintln!("aoex safe renew leases: DRY RUN: nothing changed — the pass over {} would have: {summary} (found, not done)", tracker.dir().display());
        } else {
            println!("{summary}");
        }
    }
    Ok(u8::from(!dry && (report.failed > 0 || standing > 0)))
}

// ── revoke lease ────────────────────────────────────────────────────

pub(crate) fn revoke_lease(env: &Env, lease: Option<&str>, job: Option<&str>, ended: bool, reason: &str, dry: bool) -> R<u8> {
    let tracker = Tracker::open(&env.ao_data);
    let lease = lease.filter(|l| !l.trim().is_empty());
    let job = job.filter(|j| !j.trim().is_empty());
    let (known, unread) = tracker.list_known()?;
    say_unread(&unread);
    let chosen: Vec<Record> = match (lease, job, ended) {
        (Some(l), None, false) => vec![tracker.find(l)?],
        (None, Some(j), false) => known.into_iter().filter(|r| r.is_open() && r.job == j).collect(),
        (None, None, true) => known.into_iter().filter(|r| r.is_open() && (r.abandoned || r.holder.liveness() == Liveness::Ended)).collect(),
        (None, None, false) => return Err(SafeError::InvalidRef { reference: "revoke lease".into(), why: "name the lease (its short name), or --job-id, or --ended".into() }),
        _ => return Err(SafeError::InvalidRef { reference: "revoke lease".into(), why: "one of: a lease, --job-id, --ended".into() }),
    };
    let mut chosen = chosen;
    chosen.sort_by_key(|r| r.kind == safe_core::LeaseKind::Token);
    if chosen.is_empty() {
        println!("no open lease {} — nothing to revoke", job.map(|j| format!("of job {j}")).unwrap_or_else(|| "left by an ended consumer".into()));
        return Ok(u8::from(!unread.is_empty()));
    }
    let me = caller();
    let ctx = AccessContext::new(me.clone(), Channel::Cli, reason);
    let policy = env.policy()?;
    let pool = Pool::new(env);
    // naming one lease, the others are not asked for
    let (mut worst, mut done) = (u8::from(lease.is_none() && !unread.is_empty()), 0usize);
    for rec in &chosen {
        let name = format!("{} {} ({})", rec.short, rec.reference, rec.consumer());
        if !rec.is_open() {
            println!("already {}  {name}", rec.state);
            continue;
        }
        let r = SecretRef::parse(&rec.reference)?;
        let allowed = match policy.decide(&r, Operation::Revoke, &ctx) {
            Ok(a) => a,
            Err(e) => {
                let mut ev = Event::of(&r, Operation::Revoke, &ctx).result(e.outcome(), &e.to_string());
                ev.lease = rec.id.clone();
                audit(env, ev)?;
                if dry {
                    eprintln!("aoex safe revoke lease: DRY RUN: the run would be refused — {name}: {e}");
                } else {
                    eprintln!("aoex safe: {name}: {e}");
                }
                worst = worst.max(e.exit_code());
                continue;
            }
        };
        if dry {
            eprintln!("aoex safe revoke lease: DRY RUN: nothing changed — would revoke {name} at {} ({} s left), allowed by rule {}", rec.backend, rec.left(safe_lease::now()), allowed.rule);
            continue;
        }
        let why = format!("revoked by {}: {reason}", me.id());
        let res = match pool.get(&rec.backend) {
            Ok(d) => pollster::block_on(tracker.revoke(d.as_ref(), rec, &why)),
            Err(e) => Err(e),
        };
        match res {
            Ok(closed) => {
                done += 1;
                println!("{:<8} {name}", closed.state);
            }
            Err(e) => {
                eprintln!("aoex safe: {name}: not revoked — {e}");
                worst = worst.max(e.exit_code().max(1));
            }
        }
    }
    pool.close(&ctx);
    if !dry && chosen.len() > 1 {
        println!("{done} of {} lease(s) revoked", chosen.len());
    }
    Ok(worst)
}

// ── list secrets · show secret ──────────────────────────────────────

/// The common part of the two metadata reads: the reference, the policy
/// for `list`, the driver; the read itself; the audit line.
fn metadata<T>(env: &Env, input: &str, what: &str, read: impl Fn(&dyn SecretBackend, &SecretRef, &AccessContext) -> R<T>) -> R<Result<(SecretRef, T), u8>> {
    let r = SecretRef::parse_any(input)?;
    let b = env.backends()?.resolve(r.backend())?;
    let ctx = AccessContext::new(caller(), Channel::Cli, what);
    let ev = Event::of(&r, Operation::List, &ctx);
    let fail = |e: SafeError| -> R<Result<(SecretRef, T), u8>> {
        audit(env, ev.clone().result(e.outcome(), &e.to_string()))?;
        eprintln!("aoex safe: {e}");
        Ok(Err(e.exit_code()))
    };
    let allowed = match env.policy()?.decide(&r, Operation::List, &ctx) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let d = match driver(env, &b) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let res = read(d.as_ref(), &r, &ctx);
    end_session(env, &d, &ctx);
    match res {
        Ok(v) => {
            audit(env, ev.result("ok", &format!("rule {} — {what}: names only", allowed.rule)))?;
            Ok(Ok((r, v)))
        }
        Err(e) => fail(e),
    }
}

pub(crate) fn list_secrets(env: &Env, input: &str, json_out: bool) -> R<u8> {
    let (r, names) = match metadata(env, input, "list secrets", |d, r, ctx| pollster::block_on(d.list(r, ctx)))? {
        Ok(x) => x,
        Err(code) => return Ok(code),
    };
    if json_out {
        print_json(&json!({ "reference": r.canonical(), "names": names }));
    } else if names.is_empty() {
        println!("nothing below {}", r.canonical());
    } else {
        for n in &names {
            println!("{n}");
        }
    }
    Ok(0)
}

pub(crate) fn show_secret(env: &Env, input: &str, json_out: bool) -> R<u8> {
    let (r, versions) = match metadata(env, input, "show secret", |d, r, ctx| pollster::block_on(d.versions(r, ctx)))? {
        Ok(x) => x,
        Err(code) => return Ok(code),
    };
    let path = format!("{}{}/{}", safe_core::reference::SCHEME, r.backend(), r.path());
    if json_out {
        print_json(&json!({ "secret": path, "versions": versions }));
        return Ok(0);
    }
    println!("{path}");
    println!("  {:>7}  {:<32}  STATE", "VERSION", "WRITTEN");
    for v in &versions {
        let state = match (v.destroyed, v.deleted.is_empty(), v.current) {
            (true, _, _) => "destroyed".to_string(),
            (false, false, _) => format!("deleted {}", v.deleted),
            (false, true, true) => "current".to_string(),
            _ => String::new(),
        };
        println!("  {:>7}  {:<32}  {state}", v.version, v.created);
    }
    Ok(0)
}

#[cfg(test)]
mod command_tests {
    //! ONE TEST PER COMMAND, through its handler, against an estate in a
    //! temporary directory whose ledger is seeded by the tracker itself; no
    //! backend answers (the backend's side: cli/tests/bao.rs, and the real
    //! OpenBao: specs/test/e2e/openbao-e2e.sh).
    use super::*;
    use safe_core::{AoPrincipal, Lease, LeaseId, Secret};

    fn estate() -> (tempfile::TempDir, Env) {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        // an OpenBao nobody listens on: every command here must decide before it asks
        std::fs::write(cfg.join("backends.yaml"), "backends:\n  bao:\n    kind: bao\n    address: http://127.0.0.1:1\n    token_env: SAFE_U_NO_TOKEN\n    timeout: 2\n").unwrap();
        std::fs::write(cfg.join("policy.yaml"), "policy:\n  - refs: \"safe://bao/database/creds/ro\"\n    operations: [probe, renew, revoke]\n  - refs: \"safe://bao/kv/ao/*\"\n    operations: [probe, list]\n").unwrap();
        let env = Env { config_dir: cfg, home: Some(d.path().join("home")), ao_data: d.path().join("data") };
        (d, env)
    }

    fn code(r: R<u8>) -> u8 {
        r.unwrap_or_else(|e| e.exit_code())
    }

    /// A lease in the ledger, held by `holder`, of `role`.
    fn seed(env: &Env, role: &str, job: &str, holder: Holder) -> Record {
        let r = SecretRef::parse(&format!("safe://bao/database/creds/{role}")).unwrap();
        let lease = Lease { id: LeaseId(format!("database/creds/{role}/{job}")), reference: r, secret: Secret::from_vec(b"seeded-value".to_vec()), ttl: std::time::Duration::from_secs(600), renewable: true };
        let ctx = AccessContext::new(AoPrincipal::service("wfen"), Channel::Worker, "unit").with_job(job, "prot.backup");
        Tracker::open(&env.ao_data).record(&lease, Operation::Lease, &ctx, holder, "rule 1").unwrap()
    }

    fn ended() -> Holder {
        let mut c = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        let h = Holder::of(c.id());
        c.kill().unwrap();
        c.wait().unwrap();
        h
    }

    // tests: list leases
    #[test]
    fn list_leases_shows_the_ledger_and_exits_1_on_a_lease_left_unrevoked() {
        let (_d, env) = estate();
        assert_eq!(code(list_leases(&env, "open", 300, "table", false)), 0, "an empty ledger");
        seed(&env, "ro", "run-1", Holder::me());
        for (emit, json) in [("table", false), ("table", true), ("gauges", false), ("lines", false)] {
            assert_eq!(code(list_leases(&env, "all", 300, emit, json)), 0, "{emit}");
        }
        seed(&env, "ro", "run-2", ended());
        assert_eq!(code(list_leases(&env, "open", 300, "table", false)), 1, "the alert");
        assert_eq!(code(list_leases(&env, "open", 300, "gauges", false)), 0, "a feed carries the fault as a gauge");
        let g = safe_lease::gauges(&Tracker::open(&env.ao_data).list().unwrap(), safe_lease::now(), 300);
        assert_eq!((g["safe.leases.held"].as_u64(), g["safe.leases.unrevoked"].as_u64()), (Some(2), Some(1)));
        assert!(!std::fs::read_to_string(env.ao_data.join("state/safe/audit.jsonl")).unwrap().contains("seeded-value"));
    }

    // tests: renew leases
    #[test]
    fn renew_leases_dry_run_reports_and_asks_no_backend() {
        let (_d, env) = estate();
        assert_eq!(code(renew_leases(&env, 0, true, false, false)), 0, "nothing to do is no failure");
        let held = seed(&env, "ro", "run-1", Holder::me());
        let left = seed(&env, "ro", "run-2", ended());
        assert_eq!(code(renew_leases(&env, 100_000, true, true, true)), 0, "the dry pass");
        let t = Tracker::open(&env.ao_data);
        assert!(t.find(&held.short).unwrap().renewals == 0 && t.find(&left.short).unwrap().is_open(), "nothing changed");
        // the real pass against a backend nobody listens on: it fails and says so (exit 1), the leases stay
        assert_eq!(code(renew_leases(&env, 100_000, true, false, false)), 1);
        assert!(t.find(&left.short).unwrap().is_open() && !t.find(&left.short).unwrap().last_error.is_empty());
        // told to leave what an ended consumer left: the alert stands (exit 1)
        assert_eq!(code(renew_leases(&env, 0, false, false, false)), 1);
    }

    // tests: revoke lease
    #[test]
    fn revoke_lease_names_its_leases_checks_the_policy_and_dry_runs() {
        let (_d, env) = estate();
        assert_eq!(code(revoke_lease(&env, None, None, false, "unit", false)), 2, "nothing named");
        assert_eq!(code(revoke_lease(&env, Some("abcd1234"), Some("run-1"), false, "unit", false)), 2, "one way of naming");
        assert_eq!(code(revoke_lease(&env, Some("0000dead"), None, false, "unit", false)), 1, "no such lease");
        assert_eq!(code(revoke_lease(&env, None, None, true, "unit", false)), 0, "no lease left by an ended consumer");
        let rec = seed(&env, "ro", "run-1", Holder::me());
        assert_eq!(code(revoke_lease(&env, Some(&rec.short[..8]), None, false, "unit", true)), 0, "the dry run");
        assert_eq!(code(revoke_lease(&env, None, Some("run-1"), false, "unit", true)), 0, "by job, dry");
        assert!(Tracker::open(&env.ao_data).find(&rec.short).unwrap().is_open(), "a dry run revokes nothing");
        let other = seed(&env, "rw", "run-3", Holder::me());
        assert_eq!(code(revoke_lease(&env, Some(&other.short), None, false, "unit", false)), 3, "no rule allows revoke on that reference");
        assert_eq!(code(revoke_lease(&env, Some(&rec.short), None, false, "unit", false)), 1, "allowed, but nobody listens: not revoked");
        assert!(Tracker::open(&env.ao_data).find(&rec.short).unwrap().is_open());
    }

    // tests: list secrets
    #[test]
    fn list_secrets_needs_a_rule_and_a_backend_that_lists() {
        let (_d, env) = estate();
        assert_eq!(code(list_secrets(&env, "safe://bao/kv/other", false)), 3, "refused by policy");
        assert_eq!(code(list_secrets(&env, "safe://bao/kv/ao/app", true)), 1, "allowed; nobody listens");
        std::fs::write(env.config_dir.join("policy.yaml"), "policy:\n  - refs: \"safe://env/*\"\n    operations: [list]\n").unwrap();
        assert_eq!(code(list_secrets(&env, "env:SAFE_U_X", false)), 2, "the environment has no names to list");
        assert_eq!(code(list_secrets(&env, "no reference", false)), 2);
    }

    // tests: show secret
    #[test]
    fn show_secret_needs_a_rule_and_a_versioned_store() {
        let (_d, env) = estate();
        assert_eq!(code(show_secret(&env, "safe://bao/kv/other/x", false)), 3, "refused by policy");
        assert_eq!(code(show_secret(&env, "safe://bao/kv/ao/app/db", true)), 1, "allowed; nobody listens");
        std::fs::write(env.config_dir.join("policy.yaml"), "policy:\n  - refs: \"safe://env/*\"\n    operations: [list]\n").unwrap();
        assert_eq!(code(show_secret(&env, "env:SAFE_U_X", false)), 2, "a variable has no versions");
    }

    // tests: test ref
    #[test]
    fn test_ref_holds_only_the_lease_of_a_dynamic_credential() {
        let (_d, env) = estate();
        std::fs::write(env.config_dir.join("policy.yaml"), "policy:\n  - refs: \"safe://env/SAFE_U_*\"\n    operations: [probe]\n").unwrap();
        std::env::set_var("SAFE_U_HOLD", "v");
        assert_eq!(code(crate::ops::test_ref(&env, "env:SAFE_U_HOLD", "unit", None, None, std::process::id(), false)), 2, "--hold-pid on a static secret");
        assert_eq!(duration(59), "59s");
        assert_eq!((duration(61).as_str(), duration(3700).as_str(), duration(90_000).as_str(), duration(-5).as_str()), ("1m1s", "1h1m", "1d1h", "-5s"));
    }
}
