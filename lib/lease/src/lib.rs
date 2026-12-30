//! # safe-lease — the lease tracker (design §8: "leases that are not
//! revoked at job end raise an alert")
//!
//! A LEASE is a secret with a time to live that its backend ends: a
//! dynamic credential (a database account OpenBao made for one consumer)
//! or a driver's own login token. Every lease AO takes is RECORDED here —
//! its id (never its value), its backend and reference, who took it, for
//! which job, WHO HOLDS IT (a process: a wfen run, a daemon), when it was
//! issued and when it ends — and then kept right:
//!
//! - RENEWED before it ends, while its consumer lives (and while AO's
//!   policy still allows what made it);
//! - REVOKED when its consumer ended — by the consumer itself
//!   ([`Tracker::release_holder`], [`Tracker::revoke`]) or, when the
//!   consumer died without, by the next [`Tracker::pass`];
//! - AUDITED: every lease, renewal, revocation, and the ALERT of a lease
//!   left unrevoked, is an event of safe's hash-chained audit.
//!
//! THE LEDGER: `$AO_DATA/state/safe/leases/<short>.json`, one file per
//! lease (0600 in a 0700 directory, written beside and renamed), every
//! change under an exclusive `flock` of `.lock`. A record holds no value.
//!
//! A LOGIN IS A LEASE TOO: OpenBao ends a token's leases with the token,
//! so a consumer that holds a dynamic credential holds the login that
//! took it — recorded by [`Tracker::record_session`] under the token's
//! ACCESSOR (which can renew and revoke the token, and is not the token),
//! renewed and revoked with the same rules, after the credentials.
//!
//! THE CONSUMER is a process on a host: its pid and the kernel's start
//! time of that pid (`/proc/<pid>/stat`), so a recycled pid is not taken
//! for the consumer. A lease held on another host is never judged from
//! here (its holder is `elsewhere`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use safe_audit::Event;
use safe_core::{AccessContext, AoPrincipal, Assurance, Channel, Lease, LeaseId, LeaseKind, Operation, SafeError, SecretBackend, SecretRef, SessionLease};
use safe_policy::Policy;

type Result<T> = std::result::Result<T, SafeError>;

/// The gauges' names (dotted: moni's collector, obsv's events).
pub const GAUGE_HELD: &str = "safe.leases.held";
pub const GAUGE_NEAR_EXPIRY: &str = "safe.leases.near_expiry";
pub const GAUGE_UNREVOKED: &str = "safe.leases.unrevoked";
pub const GAUGE_EXPIRED: &str = "safe.leases.expired";
pub const GAUGE_SECONDS_LEFT: &str = "safe.lease.seconds_left";

/// A lease's default "near expiry": this many seconds left, or fewer.
pub const DEFAULT_NEAR_SECONDS: u64 = 300;
/// Closed records are kept this long (for `list leases --state all`).
pub const DEFAULT_KEEP_CLOSED: u64 = 7 * 86_400;

/// THE CONSUMER of a lease: a process on a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holder {
    pub pid: u32,
    /// the kernel's start time of the pid (clock ticks since boot; 0: unknown)
    #[serde(default)]
    pub started: u64,
    pub host: String,
}

/// Whether a consumer still runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    Alive,
    Ended,
    /// held on another host: not judged from here
    Elsewhere,
}

/// This host's name (`/proc/sys/kernel/hostname`, else `HOSTNAME`).
pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).or_else(|| std::env::var("HOSTNAME").ok()).unwrap_or_else(|| "localhost".into())
}

/// Field 22 of `/proc/<pid>/stat` (after the command's closing parenthesis).
fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // state is field 3 (index 0 here): a zombie has ended
    if fields.first() == Some(&"Z") {
        return None;
    }
    fields.get(19)?.parse().ok()
}

impl Holder {
    /// The process `pid` on this host, as it runs now.
    pub fn of(pid: u32) -> Holder {
        Holder { pid, started: start_time(pid).unwrap_or(0), host: hostname() }
    }

    /// This process.
    pub fn me() -> Holder {
        Holder::of(std::process::id())
    }

    pub fn liveness(&self) -> Liveness {
        if self.host != hostname() {
            return Liveness::Elsewhere;
        }
        match start_time(self.pid) {
            Some(t) if self.started == 0 || t == self.started => Liveness::Alive,
            _ => Liveness::Ended,
        }
    }
}

/// One lease of the ledger. No value, ever.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// the backend's lease id (a token's ACCESSOR for kind `token`)
    pub id: String,
    /// the ledger's short name of the lease (16 hex digits)
    pub short: String,
    pub kind: LeaseKind,
    pub backend: String,
    /// the canonical reference (a token: `safe://<backend>/auth/<method>`)
    pub reference: String,
    /// the operation that made it: `lease`, or `probe` (a test's)
    pub operation: String,
    pub principal: String,
    pub assurance: String,
    pub channel: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub job: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub job_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub holder: Holder,
    /// seconds since the epoch
    pub issued: u64,
    /// the time to live last granted, seconds
    pub ttl: u64,
    pub expires: u64,
    pub renewable: bool,
    #[serde(default)]
    pub renewals: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub renewed: u64,
    /// `held` · `revoked` · `expired` (ended by the backend at its time to
    /// live, never revoked by AO) · `gone` (the backend no longer knew it)
    pub state: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub closed: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub closed_why: String,
    /// the alert "left unrevoked" was raised (once)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub alerted: bool,
    /// its consumer gave it up (its step or job ended) and the revocation
    /// failed: left unrevoked although the consumer's process still runs —
    /// never renewed, revoked by the next pass
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub abandoned: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_error: String,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Where a lease stands now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Held,
    NearExpiry,
    /// its consumer ended and it is neither revoked nor expired — THE ALERT
    Unrevoked,
    /// past its time to live and never revoked by AO
    Expired,
    Revoked,
    Gone,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Held => "held",
            Status::NearExpiry => "near-expiry",
            Status::Unrevoked => "unrevoked",
            Status::Expired => "expired",
            Status::Revoked => "revoked",
            Status::Gone => "gone",
        }
    }

    /// Still a lease at its backend, as far as AO knows.
    pub fn open(self) -> bool {
        matches!(self, Status::Held | Status::NearExpiry | Status::Unrevoked)
    }
}

impl Record {
    pub fn is_open(&self) -> bool {
        self.state == "held"
    }

    /// Seconds left (negative: past its end).
    pub fn left(&self, now: u64) -> i64 {
        self.expires as i64 - now as i64
    }

    pub fn status(&self, now: u64, near: u64) -> Status {
        match self.state.as_str() {
            "revoked" => Status::Revoked,
            "gone" => Status::Gone,
            "expired" => Status::Expired,
            _ if self.left(now) <= 0 => Status::Expired,
            _ if self.abandoned || self.holder.liveness() == Liveness::Ended => Status::Unrevoked,
            _ if self.left(now) <= near as i64 => Status::NearExpiry,
            _ => Status::Held,
        }
    }

    pub fn lease_id(&self) -> LeaseId {
        LeaseId(self.id.clone())
    }

    /// The context the lease was taken in — what a renewal is decided on.
    pub fn context(&self) -> AccessContext {
        let assurance = Assurance::parse(&self.assurance).unwrap_or(Assurance::Aal1);
        let mut ctx = AccessContext::new(AoPrincipal { assurance, ..AoPrincipal::parse(&self.principal, assurance) }, Channel::parse(&self.channel).unwrap_or(Channel::Worker), &self.reason);
        if !self.job.is_empty() || !self.job_kind.is_empty() {
            ctx = ctx.with_job(&self.job, &self.job_kind);
        }
        ctx
    }

    fn secret_ref(&self) -> Result<SecretRef> {
        SecretRef::parse(&self.reference)
    }

    /// `pid 4711` / `pid 4711 on ao02` and the job.
    pub fn consumer(&self) -> String {
        let host = if self.holder.host == hostname() { String::new() } else { format!(" on {}", self.holder.host) };
        let job = if self.job.is_empty() { String::new() } else { format!(", job {}", self.job) };
        format!("pid {}{host}{job}", self.holder.pid)
    }
}

/// Seconds since the epoch.
pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn short_of(kind: LeaseKind, backend: &str, id: &str) -> String {
    Sha256::digest(format!("{}:{backend}:{id}", kind.as_str()).as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// What one pass of the tracker is asked to do.
#[derive(Debug, Clone)]
pub struct PassOptions {
    /// renew a lease when this many seconds are left, or fewer (`None`: a
    /// third of the time to live last granted)
    pub renew_before: Option<u64>,
    /// revoke the leases whose consumer ended (after raising the alert)
    pub revoke_ended: bool,
    /// say what would happen; change nothing, ask no backend
    pub dry_run: bool,
    /// remove closed records older than this many seconds
    pub keep_closed: u64,
    pub now: u64,
}

impl Default for PassOptions {
    fn default() -> PassOptions {
        PassOptions { renew_before: None, revoke_ended: true, dry_run: false, keep_closed: DEFAULT_KEEP_CLOSED, now: now() }
    }
}

/// What a pass did (or, dry, would do).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PassReport {
    pub renewed: usize,
    pub revoked: usize,
    /// leases found left unrevoked by an ended consumer
    pub alerts: usize,
    /// leases the backend ended at their time to live
    pub expired: usize,
    /// renewals and revocations that failed
    pub failed: usize,
    /// another pass ran at the same moment: this one did nothing
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub busy: bool,
    /// one line per lease touched
    pub lines: Vec<String>,
}

/// The driver of a backend id, for a pass.
pub type Drivers<'a> = &'a dyn Fn(&str) -> Result<Arc<dyn SecretBackend>>;

/// The lease tracker of an estate.
pub struct Tracker {
    ao_data: PathBuf,
    dir: PathBuf,
}

/// A held `flock`. Released EXPLICITLY when dropped, not by the close
/// alone: the lock belongs to the open file description, and a process
/// another thread forks at that moment inherits the descriptor until its
/// exec — after a mere close the lock would live on in that child, and the
/// next taker would find it busy with nobody holding it.
struct Locked(std::fs::File);

impl Drop for Locked {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: flock on the open descriptor this value owns.
            #[allow(unsafe_code)]
            unsafe {
                libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

impl Tracker {
    pub fn open(ao_data: &Path) -> Tracker {
        Tracker { ao_data: ao_data.to_path_buf(), dir: ao_data.join("state").join("safe").join("leases") }
    }

    /// Where the ledger is.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn lock(&self) -> Result<Locked> {
        std::fs::create_dir_all(&self.dir).map_err(|e| SafeError::io(self.dir.display(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
        }
        let p = self.dir.join(".lock");
        let f = std::fs::OpenOptions::new().create(true).append(true).open(&p).map_err(|e| SafeError::io(p.display(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: flock on an open descriptor; released when `Locked` drops.
            #[allow(unsafe_code)]
            unsafe {
                libc::flock(f.as_raw_fd(), libc::LOCK_EX);
            }
        }
        Ok(Locked(f))
    }

    fn write(&self, rec: &Record) -> Result<()> {
        let f = self.dir.join(format!("{}.json", rec.short));
        let tmp = self.dir.join(format!(".{}.{}.tmp", rec.short, std::process::id()));
        let text = serde_json::to_string_pretty(rec).map_err(|e| SafeError::io(f.display(), e))?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp).map_err(|e| SafeError::io(tmp.display(), e))?;
        writeln!(file, "{text}").and_then(|()| file.sync_all()).map_err(|e| SafeError::io(tmp.display(), e))?;
        drop(file);
        std::fs::rename(&tmp, &f).map_err(|e| SafeError::io(f.display(), e))?;
        // the record is all that knows of the lease: it survives a loss of power
        std::fs::File::open(&self.dir).and_then(|d| d.sync_all()).map_err(|e| SafeError::io(self.dir.display(), e))
    }

    /// The records that can be read, and why each other one cannot.
    fn read_all(&self) -> Result<(Vec<Record>, Vec<String>)> {
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
            Err(e) => return Err(SafeError::io(self.dir.display(), e)),
        };
        let (mut out, mut unread) = (Vec::new(), Vec::new());
        for e in rd {
            let p = e.map_err(|e| SafeError::io(self.dir.display(), e))?.path();
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            if name.starts_with('.') || p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            match std::fs::read_to_string(&p).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str::<Record>(&t).map_err(|e| format!("no lease record: {e}"))) {
                Ok(r) => out.push(r),
                Err(e) => unread.push(format!("{}: {e}", p.display())),
            }
        }
        out.sort_by(|a, b| (a.issued, &a.short).cmp(&(b.issued, &b.short)));
        unread.sort();
        Ok((out, unread))
    }

    /// Every record of the ledger, oldest first; one that cannot be read is
    /// an error ([`Self::list_known`] goes on without it).
    pub fn list(&self) -> Result<Vec<Record>> {
        let (all, unread) = self.list_known()?;
        match unread.into_iter().next() {
            None => Ok(all),
            Some(e) => Err(SafeError::Io { at: "the lease ledger".into(), message: e }),
        }
    }

    /// Every record that can be read, oldest first, and by name what cannot:
    /// a damaged record takes no other lease with it — each of them ends at
    /// its backend when nobody renews it.
    pub fn list_known(&self) -> Result<(Vec<Record>, Vec<String>)> {
        if !self.dir.is_dir() {
            return Ok(Default::default());
        }
        let _l = self.lock()?;
        self.read_all()
    }

    /// One record by the lease's id, its short name, or a prefix of the
    /// short name that names one lease.
    pub fn find(&self, key: &str) -> Result<Record> {
        let (all, unread) = self.list_known()?;
        let key = key.trim();
        let hits: Vec<&Record> = match all.iter().find(|r| r.id == key || r.short == key) {
            Some(r) => vec![r],
            None if key.len() >= 4 => all.iter().filter(|r| r.short.starts_with(key)).collect(),
            None => Vec::new(),
        };
        match hits.as_slice() {
            [one] => Ok((*one).clone()),
            [] if !unread.is_empty() => Err(SafeError::Io { at: format!("lease {key}"), message: format!("no readable record names it, and {} cannot be read: {}", unread.len(), unread.join("; ")) }),
            [] => Err(SafeError::NotFound { reference: format!("lease {key}"), backend: "the ledger".into() }),
            many => Err(SafeError::InvalidRef { reference: key.to_string(), why: format!("names {} leases — give more of the short name", many.len()) }),
        }
    }

    fn audit_strict(&self, rec: &Record, op: Operation, result: &str, detail: &str) -> Result<()> {
        let r = rec.secret_ref()?;
        let mut ev = Event::of(&r, op, &rec.context()).result(result, detail);
        ev.lease = rec.id.clone();
        safe_audit::emit(&self.ao_data, ev).map(drop).map_err(|e| SafeError::Io { at: "the audit".into(), message: e })
    }

    fn audit(&self, rec: &Record, op: Operation, result: &str, detail: &str) {
        // the ledger is the state; an audit that cannot be written is reported, not fatal to a revocation
        if let Err(e) = self.audit_strict(rec, op, result, detail) {
            eprintln!("aoex safe: {e}");
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new_record(&self, kind: LeaseKind, backend: &str, id: &str, reference: &str, operation: Operation, ttl: Duration, renewable: bool, ctx: &AccessContext, holder: Holder) -> Record {
        let at = now();
        Record {
            id: id.to_string(),
            short: short_of(kind, backend, id),
            kind,
            backend: backend.to_string(),
            reference: reference.to_string(),
            operation: operation.as_str().into(),
            principal: ctx.principal.id(),
            assurance: ctx.principal.assurance.as_str().into(),
            channel: ctx.channel.as_str().into(),
            job: ctx.job.as_ref().map(|j| j.id.clone()).unwrap_or_default(),
            job_kind: ctx.job.as_ref().map(|j| j.kind.clone()).unwrap_or_default(),
            reason: ctx.reason.clone(),
            holder,
            issued: at,
            ttl: ttl.as_secs(),
            expires: at + ttl.as_secs(),
            renewable,
            renewals: 0,
            renewed: 0,
            state: "held".into(),
            closed: 0,
            closed_why: String::new(),
            alerted: false,
            abandoned: false,
            last_error: String::new(),
        }
    }

    /// Record a lease a consumer took (the value stays with the consumer):
    /// the audit's `lease` event first — NO LEASE WITHOUT ITS AUDIT LINE —
    /// then the ledger's record.
    pub fn record(&self, lease: &Lease, operation: Operation, ctx: &AccessContext, holder: Holder, detail: &str) -> Result<Record> {
        let rec = self.new_record(LeaseKind::Dynamic, lease.reference.backend(), &lease.id.0, &lease.reference.canonical(), operation, lease.ttl, lease.renewable, ctx, holder);
        let d = format!("{detail}{}ttl {} s, held by {}", if detail.is_empty() { "" } else { " — " }, rec.ttl, rec.consumer());
        self.audit_strict(&rec, Operation::Lease, "ok", &d)?;
        let _l = self.lock()?;
        self.write(&rec)?;
        Ok(rec)
    }

    /// Record a driver's own login (its token's accessor) as a lease held
    /// by a consumer — for a long-running consumer; a command ends its
    /// session itself.
    pub fn record_session(&self, backend: &str, s: &SessionLease, ctx: &AccessContext, holder: Holder) -> Result<Record> {
        let rec = self.new_record(LeaseKind::Token, backend, &s.id.0, &format!("safe://{backend}/auth/{}", s.method), Operation::Lease, s.ttl, s.renewable, ctx, holder);
        self.audit_strict(&rec, Operation::Lease, "ok", &format!("the driver's {} login, ttl {} s, held by {}", s.method, rec.ttl, rec.consumer()))?;
        let _l = self.lock()?;
        self.write(&rec)?;
        Ok(rec)
    }

    /// TAKE A LEASE FOR A CONSUMER: ask the backend, record it. The caller
    /// has asked AO's policy (as for every access). When the audit line or
    /// the record cannot be written the lease is revoked at once and the
    /// value dropped — no lease without its audit line and its record.
    pub async fn acquire(&self, backend: &dyn SecretBackend, r: &SecretRef, operation: Operation, ctx: &AccessContext, holder: Holder, detail: &str) -> Result<(Lease, Record)> {
        let lease = backend.lease(r, ctx).await?;
        match self.record(&lease, operation, ctx, holder, detail) {
            Ok(rec) => Ok((lease, rec)),
            Err(e) => {
                let _ = backend.revoke_id(LeaseKind::Dynamic, &lease.id).await;
                Err(e)
            }
        }
    }

    /// Close a record — once: when another process closed it meanwhile
    /// (an operator's revocation and a pass at the same moment), `rec`
    /// becomes that record and `false` says nothing was written.
    fn close(&self, rec: &mut Record, state: &str, why: &str) -> Result<bool> {
        let _l = self.lock()?;
        let f = self.dir.join(format!("{}.json", rec.short));
        if let Some(current) = std::fs::read_to_string(&f).ok().and_then(|t| serde_json::from_str::<Record>(&t).ok()) {
            if !current.is_open() {
                *rec = current;
                return Ok(false);
            }
        }
        rec.state = state.into();
        rec.closed = now();
        rec.closed_why = why.into();
        rec.last_error.clear();
        self.write(rec)?;
        Ok(true)
    }

    /// Change an OPEN record — read again under the lock, so a record
    /// another process closed meanwhile is never written over (it would be
    /// open again). `None`: it is closed; `rec` becomes what is on disk.
    fn update(&self, rec: &mut Record, change: impl FnOnce(&mut Record)) -> Result<bool> {
        let _l = self.lock()?;
        let f = self.dir.join(format!("{}.json", rec.short));
        if let Some(current) = std::fs::read_to_string(&f).ok().and_then(|t| serde_json::from_str::<Record>(&t).ok()) {
            if !current.is_open() {
                *rec = current;
                return Ok(false);
            }
            *rec = current;
        }
        change(rec);
        self.write(rec)?;
        Ok(true)
    }

    /// ONE PASS AT A TIME: `None` when another process runs a pass now.
    fn pass_lock(&self) -> Result<Option<Locked>> {
        std::fs::create_dir_all(&self.dir).map_err(|e| SafeError::io(self.dir.display(), e))?;
        let p = self.dir.join(".pass.lock");
        let f = std::fs::OpenOptions::new().create(true).append(true).open(&p).map_err(|e| SafeError::io(p.display(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: flock on an open descriptor; released when `Locked` drops.
            #[allow(unsafe_code)]
            let busy = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0;
            if busy {
                return Ok(None);
            }
        }
        Ok(Some(Locked(f)))
    }

    /// REVOKE a lease at its backend and close its record. A lease the
    /// backend no longer knows is closed as `gone`. `why` goes to the audit.
    pub async fn revoke(&self, backend: &dyn SecretBackend, rec: &Record, why: &str) -> Result<Record> {
        let mut rec = rec.clone();
        if !rec.is_open() {
            return Ok(rec);
        }
        match backend.revoke_id(rec.kind, &rec.lease_id()).await {
            Ok(()) => {
                if self.close(&mut rec, "revoked", why)? {
                    self.audit(&rec, Operation::Revoke, "ok", why);
                }
                Ok(rec)
            }
            Err(SafeError::NotFound { .. }) => {
                if self.close(&mut rec, "gone", "the backend no longer knew the lease")? {
                    self.audit(&rec, Operation::Revoke, "not-found", &format!("{why} — the backend no longer knew the lease"));
                }
                Ok(rec)
            }
            Err(e) => {
                let said = e.to_string();
                if self.update(&mut rec, |r| r.last_error = said)? {
                    self.audit(&rec, Operation::Revoke, e.outcome(), &format!("{why} — {e}"));
                    return Err(e);
                }
                // closed by another process meanwhile: that is the outcome
                Ok(rec)
            }
        }
    }

    /// A CONSUMER ENDS: revoke every lease it holds (what a wfen run does
    /// at its end, a daemon when it stops). Returns the leases revoked and
    /// the failures.
    pub async fn release_holder(&self, drivers: Drivers<'_>, holder: &Holder, why: &str) -> (usize, Vec<SafeError>) {
        self.release(drivers, |r| &r.holder == holder, why).await
    }

    /// Revoke every open lease of a job.
    pub async fn release_job(&self, drivers: Drivers<'_>, job: &str, why: &str) -> (usize, Vec<SafeError>) {
        self.release(drivers, |r| !job.is_empty() && r.job == job, why).await
    }

    /// Revoke the leases of these short names (a step ends and gives back
    /// what it took).
    pub async fn release_named(&self, drivers: Drivers<'_>, shorts: &[String], why: &str) -> (usize, Vec<SafeError>) {
        self.release(drivers, |r| shorts.contains(&r.short), why).await
    }

    async fn release(&self, drivers: Drivers<'_>, which: impl Fn(&Record) -> bool, why: &str) -> (usize, Vec<SafeError>) {
        let (records, unread) = match self.list_known() {
            Ok(r) => r,
            Err(e) => return (0, vec![e]),
        };
        // one that cannot be read may be one of these: said, and the others are given back
        let (mut n, mut errs) = (0, unread.into_iter().map(|message| SafeError::Io { at: "the lease ledger".into(), message }).collect::<Vec<_>>());
        let mut records = records;
        records.sort_by_key(|r| r.kind == LeaseKind::Token);
        for rec in records.iter().filter(|r| r.is_open() && which(r)) {
            let res = match drivers(&rec.backend) {
                Ok(d) => self.revoke(d.as_ref(), rec, why).await.map(drop),
                Err(e) => Err(e),
            };
            match res {
                Ok(()) => n += 1,
                Err(e) => {
                    // given up but not revoked: never renewed again, the alert of the next pass,
                    // revoked by it — although the consumer's process may run on
                    let mut rec = rec.clone();
                    let _ = self.update(&mut rec, |r| r.abandoned = true);
                    errs.push(e);
                }
            }
        }
        (n, errs)
    }

    /// ONE PASS over the ledger: close what the backend ended, raise the
    /// alert for (and revoke) what an ended consumer left, renew what a
    /// living consumer still holds and what is due.
    pub async fn pass(&self, drivers: Drivers<'_>, policy: &Policy, opts: &PassOptions) -> Result<PassReport> {
        let mut report = PassReport::default();
        let now = opts.now;
        // one pass at a time: two would renew and revoke the same leases twice
        let _pass = if opts.dry_run {
            None
        } else {
            match self.pass_lock()? {
                Some(l) => Some(l),
                None => {
                    report.busy = true;
                    report.lines.push("another pass runs now — nothing done".into());
                    return Ok(report);
                }
            }
        };
        // the dynamic credentials before the logins: a login revoked first
        // takes its leases with it, and they would only be found gone
        let (mut records, unread) = self.list_known()?;
        for u in unread {
            report.failed += 1;
            report.lines.push(format!("unread    {u} — its lease is neither renewed nor revoked"));
        }
        records.sort_by_key(|r| r.kind == LeaseKind::Token);
        for rec in records {
            if !rec.is_open() {
                if !opts.dry_run && rec.closed > 0 && now.saturating_sub(rec.closed) > opts.keep_closed {
                    let _l = self.lock()?;
                    let _ = std::fs::remove_file(self.dir.join(format!("{}.json", rec.short)));
                }
                continue;
            }
            let mut rec = rec;
            let name = format!("{} {} ({})", rec.short, rec.reference, rec.consumer());
            let live = rec.holder.liveness();
            // 1. past its time to live: the backend ended it
            if rec.left(now) <= 0 {
                report.expired += 1;
                let why = format!("ended by the backend at its time to live — never revoked by AO{}", if live == Liveness::Ended { "; its consumer had ended" } else { "; its consumer still runs" });
                report.lines.push(format!("expired   {name}: {why}"));
                if !opts.dry_run && self.close(&mut rec, "expired", &why)? {
                    self.audit(&rec, Operation::Lease, "expired", &why);
                }
                continue;
            }
            // 2. its consumer ended (or gave it up) and left it: the alert, then the revocation
            if live == Liveness::Ended || rec.abandoned {
                report.alerts += 1;
                let why = if rec.abandoned && live != Liveness::Ended {
                    format!("left unrevoked: the consumer ({}) gave it up and could not revoke it, {} s of the lease left", rec.consumer(), rec.left(now))
                } else {
                    format!("left unrevoked: the consumer ({}) ended, {} s of the lease left", rec.consumer(), rec.left(now))
                };
                if !rec.alerted && !opts.dry_run {
                    if !self.update(&mut rec, |r| r.alerted = true)? {
                        continue;
                    }
                    self.audit(&rec, Operation::Lease, "unrevoked", &why);
                }
                if !opts.revoke_ended {
                    report.lines.push(format!("unrevoked {name}: {why}"));
                    continue;
                }
                if opts.dry_run {
                    report.lines.push(format!("unrevoked {name}: {why} — would be revoked"));
                    continue;
                }
                let res = match drivers(&rec.backend) {
                    Ok(d) => self.revoke(d.as_ref(), &rec, "the consumer ended").await,
                    Err(e) => Err(e),
                };
                match res {
                    Ok(_) => {
                        report.revoked += 1;
                        report.lines.push(format!("revoked   {name}: the consumer ended"));
                    }
                    Err(e) => {
                        report.failed += 1;
                        report.lines.push(format!("unrevoked {name}: {why} — the revocation failed: {e}"));
                    }
                }
                continue;
            }
            // 3. held: renew when due
            let before = opts.renew_before.unwrap_or(rec.ttl / 3);
            if rec.left(now) > before as i64 {
                continue;
            }
            if !rec.renewable {
                report.lines.push(format!("ending    {name}: {} s left and not renewable", rec.left(now)));
                continue;
            }
            // a renewal continues what made the lease: allowed while AO's
            // policy still allows that, for the same principal and job
            // (a driver's own login is no reference of the policy)
            if rec.kind == LeaseKind::Dynamic {
                let ctx = rec.context();
                let r = rec.secret_ref()?;
                let made = Operation::parse(&rec.operation).unwrap_or(Operation::Lease);
                if let Err(e) = policy.decide(&r, Operation::Renew, &ctx).or_else(|_| policy.decide(&r, made, &ctx)) {
                    report.failed += 1;
                    report.lines.push(format!("refused   {name}: not renewed — {e}"));
                    if !opts.dry_run {
                        self.audit(&rec, Operation::Renew, e.outcome(), &e.to_string());
                    }
                    continue;
                }
            }
            if opts.dry_run {
                report.lines.push(format!("renew     {name}: {} s left — would be renewed", rec.left(now)));
                continue;
            }
            let res = match drivers(&rec.backend) {
                Ok(d) => d.renew_id(rec.kind, &rec.lease_id()).await,
                Err(e) => Err(e),
            };
            match res {
                Ok(term) => {
                    let at = self::now();
                    let changed = self.update(&mut rec, |r| {
                        r.ttl = term.ttl.as_secs();
                        r.expires = at + r.ttl;
                        r.renewable = term.renewable;
                        r.renewals += 1;
                        r.renewed = at;
                        r.last_error.clear();
                    })?;
                    if !changed {
                        // revoked by an operator while it was renewed: revoked it is
                        continue;
                    }
                    self.audit(&rec, Operation::Renew, "ok", &format!("renewal {}: ttl {} s, held by {}", rec.renewals, rec.ttl, rec.consumer()));
                    report.renewed += 1;
                    report.lines.push(format!("renewed   {name}: ttl {} s", rec.ttl));
                }
                Err(SafeError::NotFound { .. }) => {
                    if self.close(&mut rec, "gone", "the backend no longer knew the lease at its renewal")? {
                        self.audit(&rec, Operation::Renew, "not-found", "the backend no longer knew the lease");
                    }
                    report.failed += 1;
                    report.lines.push(format!("gone      {name}: the backend no longer knew the lease"));
                }
                Err(e) => {
                    let said = e.to_string();
                    if !self.update(&mut rec, |r| r.last_error = said)? {
                        continue;
                    }
                    self.audit(&rec, Operation::Renew, e.outcome(), &e.to_string());
                    report.failed += 1;
                    report.lines.push(format!("failed    {name}: not renewed — {e}"));
                }
            }
        }
        Ok(report)
    }
}

/// THE GAUGES of a ledger: how many leases are held, near their end, left
/// unrevoked, past their end; and the fewest seconds any open lease has
/// left (absent when none is open — never a made-up reading).
pub fn gauges(records: &[Record], now: u64, near: u64) -> serde_json::Value {
    let st: Vec<(Status, &Record)> = records.iter().map(|r| (r.status(now, near), r)).collect();
    let count = |s: Status| st.iter().filter(|(x, r)| *x == s && r.is_open()).count();
    let open: Vec<&Record> = st.iter().filter(|(s, _)| s.open()).map(|(_, r)| *r).collect();
    let mut m = serde_json::Map::new();
    if let Some(least) = open.iter().map(|r| r.left(now)).min() {
        m.insert(GAUGE_SECONDS_LEFT.into(), least.into());
    }
    m.insert(GAUGE_HELD.into(), open.len().into());
    m.insert(GAUGE_NEAR_EXPIRY.into(), count(Status::NearExpiry).into());
    m.insert(GAUGE_UNREVOKED.into(), count(Status::Unrevoked).into());
    m.insert(GAUGE_EXPIRED.into(), count(Status::Expired).into());
    serde_json::Value::Object(m)
}

fn line_tag(s: &str) -> String {
    if s.is_empty() {
        return "-".into();
    }
    s.replace('\\', "\\\\").replace(' ', "\\ ").replace(',', "\\,").replace('=', "\\=")
}

/// The same in InfluxDB line protocol: `safe_lease_seconds_left` per open
/// lease (tags: lease, backend, kind, status, job, principal) and the counts.
pub fn lines(records: &[Record], now: u64, near: u64) -> String {
    let ts = now as u128 * 1_000_000_000;
    let mut out = String::new();
    for r in records {
        let s = r.status(now, near);
        if !r.is_open() {
            continue;
        }
        out.push_str(&format!(
            "safe_lease_seconds_left,lease={},backend={},kind={},status={},job={},principal={} value={}i {ts}\n",
            line_tag(&r.short),
            line_tag(&r.backend),
            r.kind.as_str(),
            s.as_str(),
            line_tag(&r.job),
            line_tag(&r.principal),
            r.left(now)
        ));
    }
    if let serde_json::Value::Object(g) = gauges(records, now, near) {
        for (name, v) in g.iter().filter(|(n, _)| n.as_str() != GAUGE_SECONDS_LEFT) {
            out.push_str(&format!("{} value={}i {ts}\n", name.replace('.', "_"), v));
        }
    }
    out
}

#[cfg(test)]
mod tests;
