//! The tracker against a backend that counts: leases, renewals, revocations.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use async_trait::async_trait;

use super::*;
use safe_core::{LeaseTerm, Secret, SecretCaps};

#[derive(Default)]
struct Fake {
    leases: AtomicUsize,
    renewals: Mutex<Vec<String>>,
    revoked: Mutex<Vec<String>>,
    /// lease ids the backend "no longer knows"
    gone: Mutex<Vec<String>>,
    /// refuse every revocation (the backend is down)
    down: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl SecretBackend for Fake {
    fn id(&self) -> &str {
        "bao"
    }
    fn kind(&self) -> &str {
        "fake"
    }
    fn capabilities(&self) -> SecretCaps {
        SecretCaps { dynamic: true, ..Default::default() }
    }
    async fn get(&self, r: &SecretRef, _ctx: &AccessContext) -> Result<Secret> {
        Err(SafeError::NotFound { reference: r.canonical(), backend: "bao".into() })
    }
    async fn lease(&self, r: &SecretRef, _ctx: &AccessContext) -> Result<Lease> {
        let n = self.leases.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Lease { id: LeaseId(format!("{}/L{n}", r.path())), reference: r.clone(), secret: Secret::from_vec(b"dyn-value-9".to_vec()), ttl: Duration::from_secs(90), renewable: true })
    }
    async fn renew_id(&self, _kind: LeaseKind, id: &LeaseId) -> Result<LeaseTerm> {
        if self.gone.lock().unwrap().contains(&id.0) {
            return Err(SafeError::NotFound { reference: format!("lease {}", id.0), backend: "bao".into() });
        }
        self.renewals.lock().unwrap().push(id.0.clone());
        Ok(LeaseTerm { ttl: Duration::from_secs(120), renewable: true })
    }
    async fn revoke_id(&self, _kind: LeaseKind, id: &LeaseId) -> Result<()> {
        if self.down.load(Ordering::SeqCst) {
            return Err(SafeError::Backend { backend: "bao".into(), message: "OpenBao is sealed".into() });
        }
        if self.gone.lock().unwrap().contains(&id.0) {
            return Err(SafeError::NotFound { reference: format!("lease {}", id.0), backend: "bao".into() });
        }
        self.revoked.lock().unwrap().push(id.0.clone());
        Ok(())
    }
}

struct World {
    _d: tempfile::TempDir,
    data: PathBuf,
    tracker: Tracker,
    fake: Arc<Fake>,
    policy: Policy,
}

fn world() -> World {
    let d = tempfile::tempdir().unwrap();
    let data = d.path().join("data");
    let policy = Policy::parse("policy:\n  - refs: \"safe://bao/database/creds/*\"\n    principals: [\"svc:wfen\"]\n    require: { job_kind: [\"prot.backup\"] }\n", Path::new("policy.yaml")).unwrap();
    World { tracker: Tracker::open(&data), data, _d: d, fake: Arc::new(Fake::default()), policy }
}

impl World {
    fn drivers(&self) -> impl Fn(&str) -> Result<Arc<dyn SecretBackend>> + '_ {
        move |id: &str| if id == "bao" { Ok(self.fake.clone() as Arc<dyn SecretBackend>) } else { Err(SafeError::UnknownBackend { backend: id.to_string() }) }
    }

    fn take(&self, holder: Holder, job: &str) -> Record {
        let ctx = AccessContext::new(AoPrincipal::service("wfen"), Channel::Worker, "nightly backup").with_job(job, "prot.backup");
        let r = SecretRef::parse("safe://bao/database/creds/ora-rman").unwrap();
        let (lease, rec) = pollster::block_on(self.tracker.acquire(self.fake.as_ref(), &r, Operation::Lease, &ctx, holder, "rule 1")).unwrap();
        assert_eq!(lease.secret.expose(), b"dyn-value-9");
        rec
    }

    fn pass(&self, opts: PassOptions) -> PassReport {
        let d = self.drivers();
        pollster::block_on(self.tracker.pass(&d, &self.policy, &opts)).unwrap()
    }

    fn audit(&self) -> Vec<safe_audit::Event> {
        let (events, breaks) = safe_audit::read(&self.data).unwrap();
        assert!(breaks.is_empty(), "the audit chain is whole");
        events
    }
}

/// A consumer that has ended: a child started, killed by its pid and reaped.
fn ended_holder() -> Holder {
    let mut c = std::process::Command::new("sleep").arg("60").spawn().unwrap();
    let h = Holder::of(c.id());
    assert_eq!(h.liveness(), Liveness::Alive);
    c.kill().unwrap();
    c.wait().unwrap();
    assert_eq!(h.liveness(), Liveness::Ended);
    h
}

#[test]
fn a_holder_is_a_process_and_a_recycled_pid_is_not_it() {
    let me = Holder::me();
    assert!(me.started > 0);
    assert_eq!(me.liveness(), Liveness::Alive);
    assert_eq!(Holder { started: me.started + 1, ..me.clone() }.liveness(), Liveness::Ended, "the same pid, another process");
    assert_eq!(Holder { host: "another-node".into(), ..me }.liveness(), Liveness::Elsewhere, "never judged from here");
}

#[test]
fn a_lease_is_recorded_without_its_value_and_audited() {
    let w = world();
    let rec = w.take(Holder::me(), "run-1");
    assert_eq!((rec.state.as_str(), rec.ttl, rec.renewable, rec.kind), ("held", 90, true, LeaseKind::Dynamic));
    assert_eq!(rec.status(now(), 30), Status::Held);
    assert_eq!(rec.status(now(), 120), Status::NearExpiry);
    let f = w.tracker.dir().join(format!("{}.json", rec.short));
    let text = std::fs::read_to_string(&f).unwrap();
    assert!(!text.contains("dyn-value-9"), "the ledger holds no value");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(w.tracker.dir()).unwrap().permissions().mode() & 0o777, 0o700);
    }
    let ev = w.audit();
    assert_eq!((ev[0].operation.as_str(), ev[0].result.as_str(), ev[0].lease.as_str(), ev[0].job.as_str()), ("lease", "ok", rec.id.as_str(), "run-1"));
    assert!(!std::fs::read_to_string(safe_audit::path(&w.data)).unwrap().contains("dyn-value-9"));
    // found by its id, its short name, a prefix of it
    for key in [rec.id.as_str(), rec.short.as_str(), &rec.short[..6]] {
        assert_eq!(w.tracker.find(key).unwrap().short, rec.short);
    }
    assert!(matches!(w.tracker.find("ffff0000"), Err(SafeError::NotFound { .. })));
}

#[test]
fn a_living_consumers_lease_is_renewed_when_due_and_not_before() {
    let w = world();
    let rec = w.take(Holder::me(), "run-1");
    // 90 s to live: due at 30 s left
    let r = w.pass(PassOptions::default());
    assert_eq!((r.renewed, r.revoked, r.alerts), (0, 0, 0), "{:?}", r.lines);
    let dry = w.pass(PassOptions { now: rec.expires - 20, dry_run: true, ..Default::default() });
    assert!(dry.lines[0].contains("would be renewed"), "{:?}", dry.lines);
    assert!(w.fake.renewals.lock().unwrap().is_empty(), "a dry pass asks no backend");
    let r = w.pass(PassOptions { now: rec.expires - 20, ..Default::default() });
    assert_eq!(r.renewed, 1, "{:?}", r.lines);
    let after = w.tracker.find(&rec.short).unwrap();
    assert_eq!((after.renewals, after.ttl, after.state.as_str()), (1, 120, "held"));
    assert!(after.expires > rec.expires);
    assert!(w.audit().iter().any(|e| e.operation == "renew" && e.result == "ok" && e.lease == rec.id));
    // --before: renew earlier than a third
    let r = w.pass(PassOptions { renew_before: Some(100_000), ..Default::default() });
    assert_eq!(r.renewed, 1);
}

#[test]
fn a_renewal_needs_the_policy_that_made_the_lease() {
    let mut w = world();
    let rec = w.take(Holder::me(), "run-1");
    w.policy = Policy::default();
    let r = w.pass(PassOptions { now: rec.expires - 5, ..Default::default() });
    assert_eq!((r.renewed, r.failed), (0, 1));
    assert!(r.lines[0].starts_with("refused"), "{:?}", r.lines);
    assert!(w.fake.renewals.lock().unwrap().is_empty());
    assert!(w.audit().iter().any(|e| e.operation == "renew" && e.result == "denied"));
}

#[test]
fn a_lease_left_by_an_ended_consumer_raises_the_alert_and_a_revocation_clears_it() {
    let w = world();
    let rec = w.take(ended_holder(), "run-2");
    assert_eq!(w.tracker.find(&rec.short).unwrap().status(now(), 30), Status::Unrevoked);
    let g = gauges(&w.tracker.list().unwrap(), now(), 30);
    assert_eq!((g[GAUGE_UNREVOKED].as_u64(), g[GAUGE_HELD].as_u64()), (Some(1), Some(1)));
    // the pass told to leave it: the alert, once
    for _ in 0..2 {
        let r = w.pass(PassOptions { revoke_ended: false, ..Default::default() });
        assert_eq!((r.alerts, r.revoked), (1, 0), "{:?}", r.lines);
    }
    let alerts: Vec<_> = w.audit().into_iter().filter(|e| e.result == "unrevoked").collect();
    assert_eq!(alerts.len(), 1, "the alert is one event, not one per pass");
    assert!(alerts[0].detail.contains("left unrevoked") && alerts[0].lease == rec.id && alerts[0].job == "run-2");
    assert!(w.fake.revoked.lock().unwrap().is_empty());
    // the revocation clears it
    let d = w.drivers();
    let closed = pollster::block_on(w.tracker.revoke(w.fake.as_ref(), &w.tracker.find(&rec.short).unwrap(), "revoked by anna")).unwrap();
    drop(d);
    assert_eq!(closed.state, "revoked");
    assert_eq!(*w.fake.revoked.lock().unwrap(), vec![rec.id.clone()]);
    let g = gauges(&w.tracker.list().unwrap(), now(), 30);
    assert_eq!((g[GAUGE_UNREVOKED].as_u64(), g[GAUGE_HELD].as_u64()), (Some(0), Some(0)));
    assert!(g.get(GAUGE_SECONDS_LEFT).is_none(), "no open lease: no reading of the seconds");
    assert_eq!(w.pass(PassOptions::default()), PassReport::default(), "nothing left to do");
    assert!(w.audit().iter().any(|e| e.operation == "revoke" && e.result == "ok" && e.detail == "revoked by anna"));
}

#[test]
fn the_pass_revokes_what_an_ended_consumer_left_and_keeps_what_fails() {
    let w = world();
    let a = w.take(ended_holder(), "run-3");
    let alive = w.take(Holder::me(), "run-4");
    w.fake.down.store(true, Ordering::SeqCst);
    let r = w.pass(PassOptions::default());
    assert_eq!((r.alerts, r.revoked, r.failed), (1, 0, 1), "{:?}", r.lines);
    let kept = w.tracker.find(&a.short).unwrap();
    assert!(kept.is_open() && kept.last_error.contains("sealed") && kept.alerted);
    w.fake.down.store(false, Ordering::SeqCst);
    let r = w.pass(PassOptions::default());
    assert_eq!((r.alerts, r.revoked, r.failed), (1, 1, 0), "{:?}", r.lines);
    assert_eq!(w.tracker.find(&a.short).unwrap().state, "revoked");
    assert_eq!(w.tracker.find(&alive.short).unwrap().state, "held", "a living consumer keeps its lease");
    assert_eq!(*w.fake.revoked.lock().unwrap(), vec![a.id.clone()]);
}

#[test]
fn a_consumer_that_ends_releases_its_leases_and_a_job_its_own() {
    let w = world();
    let mine = w.take(Holder::me(), "run-5");
    let also = w.take(Holder::me(), "run-6");
    let d = w.drivers();
    let (n, errs) = pollster::block_on(w.tracker.release_job(&d, "run-6", "the job ended"));
    assert_eq!((n, errs.len()), (1, 0));
    assert_eq!(w.tracker.find(&also.short).unwrap().state, "revoked");
    let (n, errs) = pollster::block_on(w.tracker.release_holder(&d, &Holder::me(), "the consumer ended"));
    assert_eq!((n, errs.len()), (1, 0));
    assert_eq!(w.tracker.find(&mine.short).unwrap().state, "revoked");
    let (n, _) = pollster::block_on(w.tracker.release_job(&d, "", "x"));
    assert_eq!(n, 0, "no job named: nothing");
}

#[test]
fn what_the_backend_ended_is_closed_as_expired_or_gone() {
    let w = world();
    let old = w.take(Holder::me(), "run-7");
    let r = w.pass(PassOptions { now: old.expires + 1, ..Default::default() });
    assert_eq!(r.expired, 1, "{:?}", r.lines);
    assert_eq!(w.tracker.find(&old.short).unwrap().state, "expired");
    assert!(w.audit().iter().any(|e| e.result == "expired" && e.lease == old.id));
    // a lease the backend no longer knows: closed as gone, at a renewal or a revocation
    let lost = w.take(Holder::me(), "run-8");
    w.fake.gone.lock().unwrap().push(lost.id.clone());
    let r = w.pass(PassOptions { now: lost.expires - 5, ..Default::default() });
    assert_eq!(r.failed, 1);
    assert_eq!(w.tracker.find(&lost.short).unwrap().state, "gone");
    let lost2 = w.take(Holder::me(), "run-9");
    w.fake.gone.lock().unwrap().push(lost2.id.clone());
    assert_eq!(pollster::block_on(w.tracker.revoke(w.fake.as_ref(), &lost2, "x")).unwrap().state, "gone");
    // closed records are pruned after their keeping time
    let r = w.pass(PassOptions { now: now() + DEFAULT_KEEP_CLOSED + 10, ..Default::default() });
    assert_eq!(r, PassReport::default());
    assert!(w.tracker.list().unwrap().is_empty());
}

#[test]
fn a_drivers_login_is_a_lease_too() {
    let w = world();
    let s = SessionLease { id: LeaseId("acc-7".into()), method: "approle".into(), ttl: Duration::from_secs(600), renewable: true };
    let ctx = AccessContext::new(AoPrincipal::service("moni"), Channel::Worker, "the daemon's session");
    let rec = w.tracker.record_session("bao", &s, &ctx, Holder::me()).unwrap();
    assert_eq!((rec.kind, rec.reference.as_str()), (LeaseKind::Token, "safe://bao/auth/approle"));
    // no rule of the policy names it: a login is renewed all the same
    let r = w.pass(PassOptions { now: rec.expires - 10, ..Default::default() });
    assert_eq!(r.renewed, 1, "{:?}", r.lines);
    assert_eq!(*w.fake.renewals.lock().unwrap(), vec!["acc-7".to_string()]);
}

#[test]
fn the_gauges_and_the_lines() {
    let w = world();
    let rec = w.take(Holder::me(), "run 1,a=b");
    let all = w.tracker.list().unwrap();
    let g = gauges(&all, rec.issued, 300);
    assert_eq!(g, serde_json::json!({"safe.lease.seconds_left": 90, "safe.leases.held": 1, "safe.leases.near_expiry": 1, "safe.leases.unrevoked": 0, "safe.leases.expired": 0}));
    assert_eq!(gauges(&all, rec.issued, 30)[GAUGE_NEAR_EXPIRY], 0);
    assert_eq!(gauges(&all, rec.expires + 5, 30)[GAUGE_EXPIRED], 1);
    let l = lines(&all, rec.issued, 30);
    assert!(l.contains(&format!("safe_lease_seconds_left,lease={},backend=bao,kind=dynamic,status=held,job=run\\ 1\\,a\\=b,principal=svc:wfen value=90i ", rec.short)), "{l}");
    assert!(l.contains("safe_leases_unrevoked value=0i ") && l.contains("safe_leases_held value=1i "), "{l}");
    assert_eq!(gauges(&[], 0, 30), serde_json::json!({"safe.leases.held": 0, "safe.leases.near_expiry": 0, "safe.leases.unrevoked": 0, "safe.leases.expired": 0}));
}

#[test]
fn a_record_closed_meanwhile_is_never_written_open_again() {
    let w = world();
    let rec = w.take(Holder::me(), "run-1");
    // this process read the record open ...
    let stale = w.tracker.find(&rec.short).unwrap();
    // ... another closed it ...
    assert_eq!(pollster::block_on(w.tracker.revoke(w.fake.as_ref(), &rec, "an operator")).unwrap().state, "revoked");
    // ... and this one's revocation fails at the backend: the record stays closed, no second event
    w.fake.down.store(true, Ordering::SeqCst);
    let after = pollster::block_on(w.tracker.revoke(w.fake.as_ref(), &stale, "the pass")).unwrap();
    assert_eq!((after.state.as_str(), after.closed_why.as_str()), ("revoked", "an operator"));
    assert_eq!(w.tracker.find(&rec.short).unwrap().state, "revoked");
    w.fake.down.store(false, Ordering::SeqCst);
    // a revocation that succeeds twice closes once
    let again = pollster::block_on(w.tracker.revoke(w.fake.as_ref(), &Record { state: "held".into(), ..stale }, "the pass")).unwrap();
    assert_eq!(again.closed_why, "an operator");
    assert_eq!(w.audit().iter().filter(|e| e.operation == "revoke").count(), 1);
}

#[test]
fn a_step_gives_back_what_it_took_and_what_it_cannot_revoke_is_left_to_the_pass() {
    let w = world();
    let a = w.take(Holder::me(), "run-1");
    let b = w.take(Holder::me(), "run-1");
    let d = w.drivers();
    let (n, errs) = pollster::block_on(w.tracker.release_named(&d, std::slice::from_ref(&a.short), "the step ended"));
    assert_eq!((n, errs.len()), (1, 0));
    assert_eq!((w.tracker.find(&a.short).unwrap().state.as_str(), w.tracker.find(&b.short).unwrap().state.as_str()), ("revoked", "held"));
    // the backend is down when the second step ends: given up, not revoked
    w.fake.down.store(true, Ordering::SeqCst);
    let (n, errs) = pollster::block_on(w.tracker.release_named(&d, std::slice::from_ref(&b.short), "the step ended"));
    assert_eq!((n, errs.len()), (0, 1));
    let left = w.tracker.find(&b.short).unwrap();
    assert!(left.is_open() && left.abandoned);
    assert_eq!(left.status(now(), 30), Status::Unrevoked, "the alert although its consumer's process still runs");
    // never renewed again; the next pass raises the alert and revokes it
    w.fake.down.store(false, Ordering::SeqCst);
    let r = w.pass(PassOptions { renew_before: Some(100_000), ..Default::default() });
    assert_eq!((r.renewed, r.alerts, r.revoked), (0, 1, 1), "{:?}", r.lines);
    assert!(w.fake.renewals.lock().unwrap().is_empty());
    assert!(w.audit().iter().any(|e| e.result == "unrevoked" && e.detail.contains("gave it up")));
}

#[test]
fn no_lease_without_its_audit_line() {
    let w = world();
    // the audit cannot be written: a directory stands where its file belongs
    std::fs::create_dir_all(safe_audit::path(&w.data)).unwrap();
    let ctx = AccessContext::new(AoPrincipal::service("wfen"), Channel::Worker, "x").with_job("run-1", "prot.backup");
    let r = SecretRef::parse("safe://bao/database/creds/ora-rman").unwrap();
    let res = pollster::block_on(w.tracker.acquire(w.fake.as_ref(), &r, Operation::Lease, &ctx, Holder::me(), "rule 1"));
    assert!(res.is_err(), "the value is not handed over");
    assert_eq!(w.fake.revoked.lock().unwrap().len(), 1, "the lease taken at the backend is revoked at once");
    assert!(w.tracker.list().unwrap().is_empty(), "and no record claims it");
}

/// One damaged record: every other lease is still listed, renewed and given
/// back — and the damaged one is named, never left out in silence.
#[test]
fn a_record_that_cannot_be_read_takes_no_other_lease_with_it() {
    let w = world();
    let left = w.take(ended_holder(), "run-1");
    let held = w.take(Holder::me(), "run-2");
    let dir = w.data.join("state/safe/leases");
    std::fs::write(dir.join("00000000.json"), "{\"short\": \"0000").unwrap();
    let report = w.pass(PassOptions::default());
    assert_eq!((report.revoked, report.failed), (1, 1), "{:?}", report.lines);
    assert!(report.lines.iter().any(|l| l.contains("00000000.json")), "{:?}", report.lines);
    assert!(!w.tracker.find(&left.short).unwrap().is_open(), "the lease left behind is given back");
    assert!(w.tracker.find(&held.short).unwrap().is_open());
    assert!(w.tracker.find("ffffffff").unwrap_err().to_string().contains("00000000.json"), "what is not found may be the damaged one");
    let (known, unread) = w.tracker.list_known().unwrap();
    assert_eq!((known.len(), unread.len()), (2, 1));
    assert!(w.tracker.list().is_err(), "whoever needs all of them is told");
}

/// The pass lock is free the moment its holder lets go — also while a copy
/// of its descriptor lives on elsewhere: what a process forked by another
/// thread holds until its exec (here a dup, the same open file description).
/// A lock released by the close alone would stay taken for that long, and a
/// pass right after another would find "another pass runs now".
#[test]
fn a_released_pass_lock_is_free_although_its_descriptor_lives_on() {
    let w = world();
    let held = w.tracker.pass_lock().unwrap().expect("nobody holds it");
    assert!(w.tracker.pass_lock().unwrap().is_none(), "one pass at a time");
    let inherited = held.0.try_clone().unwrap();
    drop(held);
    assert!(w.tracker.pass_lock().unwrap().is_some(), "released, although the descriptor lives on");
    drop(inherited);
}
