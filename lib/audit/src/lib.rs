//! # safe-audit — every secret and key access, attributable (design §8)
//!
//! One [`Event`] per operation — timestamp, tenant, principal, assurance,
//! job, reason, ticket, the REFERENCE (never the value), backend,
//! operation, result, lease or checkout id, approvers — written on AO's
//! existing audit paths:
//!
//! 1. THE FAMILY'S AUDIT: `$AO_DATA/state/safe/audit.jsonl` (0600 in a 0700
//!    directory), one JSON line per event, each carrying the SHA-256 of
//!    the line before (`prev`) — the hash chain of cfgs' setting changes
//!    (`$AO_DATA/state/cfgs/audit.jsonl`) and op/user's login audit; a
//!    removed or edited line breaks it ([`verify`]). Appends are serialised
//!    by an exclusive `flock` on the file, so concurrent workers keep the
//!    chain whole.
//! 2. THE RUN JOURNAL: inside a workflow run (`AO_RUN_ID` set and its
//!    journal `$AO_DATA/wfen/journal/<run>/` present) the same event as one
//!    line `{at, by, local, what}` of the run's `audit.jsonl` — the line
//!    wfen writes for every decision and operator action — so a run's
//!    audit names the secrets its steps used.
//!
//! The SIEM reads both files (Wazuh agent on each node, as for the login
//! audit and the run journal).

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use safe_core::{AccessContext, Operation};

/// One audited operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Event {
    /// when (RFC 3339, UTC)
    pub ts: String,
    /// the estate's tenant (one estate per customer: `AO_TENANT`, else empty)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tenant: String,
    /// `svc:<name>` or the account name
    pub principal: String,
    pub assurance: String,
    /// worker · cli · gui
    pub channel: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub job: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub job_kind: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ticket: String,
    /// the canonical reference — NEVER a value
    pub reference: String,
    /// the legacy form it was written in (`vault:…`), if any
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub written: String,
    pub backend: String,
    pub operation: String,
    /// ok · denied · refused · unsupported · not-found · invalid · failed · dry-run;
    /// of the lease tracker also unrevoked (THE ALERT: a consumer ended and
    /// left its lease) · expired (the backend ended it at its time to live)
    pub result: String,
    /// the policy rule that allowed it, or why it ended as it did — never a value
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lease: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvers: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub break_glass: bool,
    /// the SHA-256 of the line before (empty: the first)
    #[serde(default)]
    pub prev: String,
}

impl Event {
    /// An event of a request: the context's who/why, the reference, the operation.
    pub fn of(r: &safe_core::SecretRef, op: Operation, ctx: &AccessContext) -> Event {
        Event {
            tenant: std::env::var("AO_TENANT").unwrap_or_default(),
            principal: ctx.principal.id(),
            assurance: ctx.principal.assurance.as_str().into(),
            channel: ctx.channel.as_str().into(),
            job: ctx.job.as_ref().map(|j| j.id.clone()).unwrap_or_default(),
            job_kind: ctx.job.as_ref().map(|j| j.kind.clone()).unwrap_or_default(),
            reason: ctx.reason.clone(),
            ticket: ctx.ticket.clone().unwrap_or_default(),
            reference: r.canonical(),
            written: if r.form() == safe_core::RefForm::Safe { String::new() } else { r.original() },
            backend: r.backend().into(),
            operation: op.as_str().into(),
            approvers: ctx.independent_approvers().into_iter().map(str::to_string).collect(),
            break_glass: ctx.break_glass,
            ..Event::default()
        }
    }

    pub fn result(mut self, result: &str, detail: &str) -> Event {
        self.result = result.into();
        self.detail = detail.into();
        self
    }

    /// The run journal's line (`what`).
    fn what(&self) -> String {
        let job = if self.job.is_empty() { String::new() } else { format!(" job {}", self.job) };
        let detail = if self.detail.is_empty() { String::new() } else { format!(" ({})", self.detail) };
        format!("safe {} {} → {}{job}{detail}", self.operation, self.reference, self.result)
    }
}

/// Where the family's audit is.
pub fn path(ao_data: &Path) -> PathBuf {
    ao_data.join("state").join("safe").join("audit.jsonl")
}

fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// The current time, RFC 3339 UTC (seconds).
pub fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    rfc3339(secs)
}

/// RFC 3339 (UTC, seconds) of seconds since the epoch.
pub fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let t = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", t / 3600, t / 60 % 60, t % 60)
}

#[cfg(unix)]
fn lock(f: &std::fs::File) {
    use std::os::unix::io::AsRawFd;
    // SAFETY: flock on an open descriptor; released when the file closes.
    #[allow(unsafe_code)]
    unsafe {
        libc::flock(f.as_raw_fd(), libc::LOCK_EX);
    }
}

#[cfg(not(unix))]
fn lock(_f: &std::fs::File) {}

/// Append one event to the family's audit (its `ts` and `prev` filled
/// here) and, inside a run, a line to the run journal's audit. Returns the
/// line written.
pub fn emit(ao_data: &Path, mut ev: Event) -> Result<String, String> {
    use std::io::{Read, Seek, SeekFrom};
    let f = path(ao_data);
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&f).map_err(|e| format!("{}: {e}", f.display()))?;
    lock(&file);
    let mut text = String::new();
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    file.read_to_string(&mut text).map_err(|e| format!("{}: {e}", f.display()))?;
    ev.prev = text.lines().rfind(|l| !l.trim().is_empty()).map(sha256_hex).unwrap_or_default();
    if ev.ts.is_empty() {
        ev.ts = now_rfc3339();
    }
    let line = serde_json::to_string(&ev).map_err(|e| e.to_string())?;
    writeln!(file, "{line}").map_err(|e| format!("{}: {e}", f.display()))?;
    drop(file);
    run_journal(ao_data, &ev);
    Ok(line)
}

/// Inside a run: the event as a line of the run journal's `audit.jsonl`
/// (wfen's format). Best effort, as wfen's own audit line.
fn run_journal(ao_data: &Path, ev: &Event) {
    let Some(run) = std::env::var("AO_RUN_ID").ok().filter(|r| !r.is_empty() && !r.contains('/') && r != "." && r != "..") else { return };
    let dir = ao_data.join("wfen").join("journal").join(&run);
    if !dir.is_dir() {
        return;
    }
    let line = serde_json::json!({ "at": ev.ts, "by": ev.principal, "local": false, "what": ev.what() });
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("audit.jsonl")) {
        let _ = f.write_all(format!("{line}\n").as_bytes());
    }
}

/// Every event of the family's audit, and the chain's breaks (line numbers, 1-based).
pub fn read(ao_data: &Path) -> Result<(Vec<Event>, Vec<usize>), String> {
    let f = path(ao_data);
    let text = match std::fs::read_to_string(&f) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
        Err(e) => return Err(format!("{}: {e}", f.display())),
    };
    Ok(parse(&text))
}

/// Parse an audit's text: the events, and the lines whose `prev` is not
/// the SHA-256 of the line before (or that do not parse).
pub fn parse(text: &str) -> (Vec<Event>, Vec<usize>) {
    let mut out = Vec::new();
    let mut breaks = Vec::new();
    let mut prev_line: Option<&str> = None;
    for (i, l) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        match serde_json::from_str::<Event>(l) {
            Ok(ev) => {
                let want = prev_line.map(sha256_hex).unwrap_or_default();
                if ev.prev != want {
                    breaks.push(i + 1);
                }
                out.push(ev);
            }
            Err(_) => breaks.push(i + 1),
        }
        prev_line = Some(l);
    }
    (out, breaks)
}

/// Is the chain whole?
pub fn verify(ao_data: &Path) -> Result<bool, String> {
    read(ao_data).map(|(_, b)| b.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use safe_core::{AoPrincipal, Assurance, Channel, SecretRef};

    fn ev() -> Event {
        let ctx = AccessContext::new(AoPrincipal::service("ao-prot-worker"), Channel::Worker, "nightly backup").with_job("run-9", "prot.backup").with_ticket("CHG-7").with_approver("ben");
        Event::of(&SecretRef::parse_any("vault:corp/app/db#password").unwrap(), Operation::Get, &ctx).result("ok", "rule 1")
    }

    #[test]
    fn an_event_names_the_reference_and_the_context() {
        let e = ev();
        assert_eq!(e.reference, "safe://corp/app/db#password");
        assert_eq!(e.written, "vault:corp/app/db#password");
        assert_eq!((e.principal.as_str(), e.assurance.as_str(), e.channel.as_str()), ("svc:ao-prot-worker", "aal1", "worker"));
        assert_eq!((e.job.as_str(), e.job_kind.as_str(), e.ticket.as_str()), ("run-9", "prot.backup", "CHG-7"));
        assert_eq!(e.approvers, vec!["ben"]);
        let p = AoPrincipal::person("anna", Assurance::Aal3);
        let e2 = Event::of(&SecretRef::parse("safe://dev/x").unwrap(), Operation::Probe, &AccessContext::new(p, Channel::Cli, "check"));
        assert_eq!((e2.written.as_str(), e2.assurance.as_str()), ("", "aal3"));
    }

    #[test]
    fn the_audit_is_a_hash_chain_and_a_break_is_found() {
        let d = tempfile::tempdir().unwrap();
        for _ in 0..3 {
            emit(d.path(), ev()).unwrap();
        }
        let (events, breaks) = read(d.path()).unwrap();
        assert_eq!(events.len(), 3);
        assert!(breaks.is_empty());
        assert!(events[0].prev.is_empty() && !events[1].prev.is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(path(d.path())).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(path(d.path()).parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        }
        // an edited line breaks the chain at the line after it
        let text = std::fs::read_to_string(path(d.path())).unwrap();
        std::fs::write(path(d.path()), text.replacen("nightly backup", "nightly backuq", 1)).unwrap();
        let (_, breaks) = read(d.path()).unwrap();
        assert_eq!(breaks, vec![2]);
        assert!(!verify(d.path()).unwrap());
    }

    #[test]
    fn concurrent_emitters_keep_the_chain_whole() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().to_path_buf();
        let hs: Vec<_> = (0..8)
            .map(|_| {
                let p = p.clone();
                std::thread::spawn(move || {
                    for _ in 0..10 {
                        emit(&p, ev()).unwrap();
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let (events, breaks) = read(&p).unwrap();
        assert_eq!(events.len(), 80);
        assert!(breaks.is_empty(), "{breaks:?}");
    }

    #[test]
    fn inside_a_run_the_journal_gets_the_line() {
        let d = tempfile::tempdir().unwrap();
        let run = format!("safe-test-{}", std::process::id());
        let j = d.path().join("wfen/journal").join(&run);
        std::fs::create_dir_all(&j).unwrap();
        // run_journal reads AO_RUN_ID; set it for this call only (single-threaded use)
        std::env::set_var("AO_RUN_ID", &run);
        let mut e = ev();
        e.ts = "2026-11-21T00:00:00Z".into();
        run_journal(d.path(), &e);
        std::env::remove_var("AO_RUN_ID");
        let line = std::fs::read_to_string(j.join("audit.jsonl")).unwrap();
        let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["by"], "svc:ao-prot-worker");
        assert_eq!(v["what"], "safe get safe://corp/app/db#password → ok job run-9 (rule 1)");
    }

    #[test]
    fn the_calendar() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_795_219_200), "2026-11-21T00:00:00Z");
    }
}
