//! `check store`: THE POSTURE OF THE SECRET STORE AND ITS KEY SERVICE, as
//! findings — what a cloud security platform reports about a key vault,
//! read of the estate's own OpenBao: no audit device, a root token alive,
//! AO itself logging in as root, TLS off, a policy that is too broad, a key
//! that may leave or be deleted, a key or a secret not rotated within a set
//! age, old key versions never ended. The seal's kind is reported.
//!
//! READ ONLY, METADATA ONLY: the reads and the rules are the driver's
//! (`safe_drv_bao::posture`); a secret's age is the time of its current
//! version in the store's version metadata — no value is opened, and no
//! name is shown that AO's policy does not allow this account to `list`.
//!
//! THREE RESULTS: ok, finding, `unknown` with the reason. A check OpenBao
//! refuses to AO's login is unknown — never fine.
//!
//! `--output findings` is THE READERS' FORM (docs/md/posture.md §5): one
//! JSON document in the shape secm keeps a reading in (state, reason,
//! value) with findings in secm's fields; secm is not edited here.

use std::sync::Arc;

use serde_json::{json, Value};

use safe_audit::Event;
use safe_core::config::Resolved;
use safe_core::{AccessContext, Channel, Operation, SecretBackend, SecretRef};
use safe_drv_bao::posture::{collect, Check, Options, Report, Seal, Status, GROUPS};
use safe_drv_bao::BaoBackend;

use crate::ops::{audit, caller, print_json, Env, R};

/// The catalogue of safe's settings, as shipped.
pub(crate) const CATALOGUE: &str = include_str!("../../specs/configs/settings.yaml");

/// The form of the readers' document; a change of a field's meaning is a new number.
pub(crate) const SCHEMA: &str = "safe-store-posture/1";

#[derive(serde::Deserialize)]
struct Entry {
    key: String,
    env: String,
    default: String,
}

#[derive(serde::Deserialize)]
struct Catalogue {
    settings: Vec<Entry>,
}

/// THE SETTINGS (specs/configs/settings.yaml): the process environment
/// wins, then `$AO_HOME/config/safe/safe.env`, then the catalogue's default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Settings(std::collections::BTreeMap<String, String>);

impl Settings {
    pub(crate) fn load(home: &std::path::Path, env: &dyn Fn(&str) -> Option<String>) -> Settings {
        let text = std::fs::read_to_string(home.join("config/safe/safe.env")).unwrap_or_default();
        let c: Catalogue = serde_yaml::from_str(CATALOGUE).expect("the shipped settings catalogue parses");
        Settings(
            c.settings
                .into_iter()
                .map(|e| {
                    let v = env(&e.env).or_else(|| fndn_prim::envfile::value(&text, &e.env).map(str::to_string));
                    (e.key, v.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).unwrap_or(e.default))
                })
                .collect(),
        )
    }

    pub(crate) fn get(&self, key: &str) -> &str {
        self.0.get(key).map(String::as_str).unwrap_or_default()
    }

    /// An age: `None` = `off`.
    fn age(&self, key: &str) -> Result<Option<u64>, String> {
        let v = self.get(key);
        if v == "off" {
            return Ok(None);
        }
        duration_s(v).map(Some).ok_or_else(|| format!("{key}: `{v}` is no time (a number with s, m, h or d: 180d; or off)"))
    }

    /// The limits of a reading at `now`, for the groups named.
    pub(crate) fn options(&self, now: u64, groups: Vec<String>) -> Result<Options, String> {
        let seal = match self.get("safe.posture.seal") {
            "any" => Seal::Any,
            "auto" => Seal::Auto,
            v => return Err(format!("safe.posture.seal: `{v}` is neither any nor auto")),
        };
        let max = self.get("safe.posture.max-secrets");
        let max_secrets = max.parse::<usize>().ok().filter(|n| (1..=1_000_000).contains(n)).ok_or_else(|| format!("safe.posture.max-secrets: `{max}` is no number from 1 to 1000000"))?;
        Ok(Options {
            now,
            secret_max_age: self.age("safe.posture.secret-max-age")?,
            key_max_age: self.age("safe.posture.key-max-age")?,
            key_overlap_max: self.age("safe.posture.key-overlap-max")?,
            seal,
            max_secrets,
            max_accessors: 2000,
            groups,
        })
    }
}

/// `90s`, `30m`, `24h`, `180d` → seconds.
fn duration_s(text: &str) -> Option<u64> {
    let t = text.trim();
    let (n, unit) = t.split_at(t.len().checked_sub(1)?);
    let n: u64 = n.trim().parse().ok()?;
    let f = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    n.checked_mul(f).filter(|s| *s > 0)
}

/// A word for an id: lower case, letters and digits, the rest `-` (secm's rule).
pub(crate) fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// One backend's reading, or why AO's own policy refused it.
pub(crate) struct Read {
    pub backend: String,
    pub address: String,
    pub report: Report,
    /// refused by AO's policy: nothing was asked
    pub refused: Option<String>,
}

impl Read {
    fn count(&self, s: Status) -> usize {
        self.report.checks.iter().filter(|c| c.status == s).count()
    }

    /// Did the backend answer anything? (Not: refused, or every check unknown.)
    fn answered(&self) -> bool {
        self.refused.is_none() && self.report.checks.iter().any(|c| c.status != Status::Unknown)
    }
}

/// The finding's id: the rule, the backend, the subject.
pub(crate) fn finding_id(backend: &str, c: &Check) -> String {
    if c.subject.is_empty() {
        format!("{}.{}", c.rule, slug(backend))
    } else {
        format!("{}.{}.{}", c.rule, slug(backend), slug(&c.subject))
    }
}

fn place(backend: &str, c: &Check) -> String {
    if c.subject.is_empty() {
        format!("safe://{backend}")
    } else {
        format!("safe://{backend}/{}", c.subject)
    }
}

/// The AO command that fixes a check, and the same as a dry run.
fn fix(backend: &str, c: &Check) -> (String, String) {
    let reference = place(backend, c);
    match c.fix_command {
        "rotate key" => (format!("aoex safe rotate key --key {reference}"), format!("aoex safe rotate key --key {reference} --dry-run true")),
        "end key" => (format!("aoex safe end key --key {reference}"), format!("aoex safe end key --key {reference} --dry-run true")),
        "rotate secret" => (format!("aoex safe rotate secret --secret {reference}"), format!("aoex safe rotate secret --secret {reference} --dry-run true")),
        _ => (String::new(), String::new()),
    }
}

fn check_json(backend: &str, c: &Check) -> Value {
    let (command, dry_run) = fix(backend, c);
    json!({
        "id": finding_id(backend, c), "rule": c.rule, "group": c.group, "status": c.status.as_str(), "severity": c.severity,
        "subject": c.subject, "place": place(backend, c), "what": c.what,
        "fix": { "command": command, "dry_run": dry_run, "note": c.fix_note },
    })
}

/// `--output json`: everything read, the checks in order.
pub(crate) fn as_json(reads: &[Read], settings: &Settings) -> Value {
    json!({
        "settings": settings.0,
        "findings": reads.iter().map(|r| r.count(Status::Finding)).sum::<usize>(),
        "unknown": reads.iter().map(|r| r.count(Status::Unknown) + usize::from(r.refused.is_some())).sum::<usize>(),
        "backends": reads.iter().map(|r| json!({
            "backend": r.backend, "kind": "bao", "address": r.address, "version": r.report.version, "seal": r.report.seal,
            "refused": r.refused,
            "checks": r.report.checks.iter().map(|c| check_json(&r.backend, c)).collect::<Vec<_>>(),
            "in_order": r.report.fine.iter().map(|(g, what, n)| json!({ "group": g, "what": what, "count": n })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// `--output findings`: THE READERS' DOCUMENT (docs/md/posture.md §5).
///
/// `state` is `read` when at least one backend answered, else `unknown`
/// with the `reason`. `value` holds one finding per check that is a finding
/// or unknown, in secm's fields; `read` names the sources read whole (the
/// group was read and holds no unknown): only what a whole source no
/// longer names is fixed.
pub(crate) fn as_findings(reads: &[Read], read_at: &str) -> Value {
    let mut value = Vec::new();
    let mut whole = Vec::new();
    for r in reads {
        if let Some(why) = &r.refused {
            value.push(json!({
                "id": format!("store-unread.{}", slug(&r.backend)), "kind": "unread", "severity": "unknown", "node": "estate",
                "what": format!("the posture of the store {} was not read: {why}", r.backend), "place": format!("safe://{}", r.backend),
                "source": format!("store@{}", r.backend), "fix": { "note": "a rule of AO's policy that allows `list` on safe://<backend>/sys/posture for the account that reads" },
            }));
            continue;
        }
        for g in &r.report.read {
            if r.answered() && !r.report.checks.iter().any(|c| c.group == *g && c.status == Status::Unknown) {
                whole.push(format!("store@{}/{g}", r.backend));
            }
        }
        for c in r.report.checks.iter().filter(|c| c.status != Status::Ok) {
            let (command, dry_run) = fix(&r.backend, c);
            let mut f = serde_json::Map::new();
            if !command.is_empty() {
                f.insert("family".into(), json!("safe"));
                f.insert("command".into(), json!(command));
                f.insert("dry_run".into(), json!(dry_run));
            }
            let note = if c.status == Status::Unknown { "an account whose OpenBao policy allows the read runs `aoex safe check store` (docs/md/posture.md §4)" } else { c.fix_note.as_str() };
            if !note.is_empty() {
                f.insert("note".into(), json!(note));
            }
            value.push(json!({
                "id": finding_id(&r.backend, c),
                "kind": if c.status == Status::Unknown { "unread" } else { "store" },
                "severity": c.severity,
                "node": "estate",
                "what": c.what,
                "place": place(&r.backend, c),
                "source": format!("store@{}/{}", r.backend, c.group),
                "fix": f,
            }));
        }
    }
    let answered = reads.iter().any(Read::answered);
    json!({
        "schema": SCHEMA,
        "state": if answered { "read" } else { "unknown" },
        "reason": if answered { String::new() } else if reads.is_empty() { "no OpenBao backend is configured (backends.yaml, kind bao)".to_string() } else { "no backend answered a check".to_string() },
        "read_at": read_at,
        "read": whole,
        "value": value,
    })
}

/// `--output text`.
pub(crate) fn as_text(reads: &[Read]) -> String {
    let mut out = String::new();
    for r in reads {
        let about = match (r.report.version.as_str(), r.report.seal.as_str()) {
            ("", "") => String::new(),
            (v, s) => format!(" — OpenBao {v}, seal {}", if s.is_empty() { "not read" } else { s }),
        };
        out.push_str(&format!("{} (bao) {}{about}\n", r.backend, r.address));
        if let Some(why) = &r.refused {
            out.push_str(&format!("  UNKNOWN            {:<24} not read: {why}\n", "store-posture"));
            continue;
        }
        for c in &r.report.checks {
            let (word, severity) = match c.status {
                Status::Finding => ("FINDING", c.severity),
                Status::Unknown => ("UNKNOWN", ""),
                Status::Ok => ("ok", ""),
            };
            let subject = if c.subject.is_empty() { String::new() } else { format!("{}: ", c.subject) };
            out.push_str(&format!("  {word:<8} {severity:<9} {:<24} {subject}{}\n", c.rule, c.what));
            let (command, _) = fix(&r.backend, c);
            if c.status == Status::Finding {
                match (command.is_empty(), c.fix_note.is_empty()) {
                    (false, false) => out.push_str(&format!("  {:<43} fix: {command} — {}\n", "", c.fix_note)),
                    (false, true) => out.push_str(&format!("  {:<43} fix: {command}\n", "")),
                    (true, false) => out.push_str(&format!("  {:<43} fix: {}\n", "", c.fix_note)),
                    (true, true) => {}
                }
            }
        }
        for (_, what, n) in &r.report.fine {
            out.push_str(&format!("  ok                 {n} {what}\n"));
        }
    }
    let (f, u, k) = (
        reads.iter().map(|r| r.count(Status::Finding)).sum::<usize>(),
        reads.iter().map(|r| r.count(Status::Unknown) + usize::from(r.refused.is_some())).sum::<usize>(),
        reads.iter().map(|r| r.count(Status::Ok)).sum::<usize>(),
    );
    out.push_str(&format!("{} backend(s): {f} finding(s), {u} unknown, {k} ok\n", reads.len()));
    out
}

/// The exit code: 3 a backend refused by AO's policy, 1 a finding or a
/// backend that answered nothing, 0 otherwise (an `unknown` is named, and
/// is no failure of the command).
pub(crate) fn exit_code(reads: &[Read]) -> u8 {
    if reads.iter().any(|r| r.refused.is_some()) {
        3
    } else if reads.iter().any(|r| r.count(Status::Finding) > 0 || !r.answered()) {
        1
    } else {
        0
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The groups of `--scope`.
fn groups_of(scope: &str) -> Option<Vec<String>> {
    match scope {
        "" | "all" => Some(GROUPS.iter().map(|g| g.to_string()).collect()),
        g if GROUPS.contains(&g) => Some(vec![g.to_string()]),
        _ => None,
    }
}

/// `aoex safe check store`.
pub(crate) fn check_store(env: &Env, backend: Option<&str>, scope: &str, output: &str) -> R<u8> {
    let usage = |m: String| -> R<u8> {
        eprintln!("aoex safe: check store: {m}");
        Ok(2)
    };
    let Some(groups) = groups_of(scope) else {
        return usage(format!("--scope {scope}: all · {}", GROUPS.join(" · ")));
    };
    let home = env.home.clone().unwrap_or_else(|| fndn_prim::place::ao_home(&|k| std::env::var(k).ok()));
    let settings = Settings::load(&home, &|k| std::env::var(k).ok());
    let opts = match settings.options(now(), groups.clone()) {
        Ok(o) => o,
        Err(m) => return usage(m),
    };
    let backends = env.backends()?;
    let list: Vec<Resolved> = match backend.filter(|b| !b.trim().is_empty()) {
        Some(id) => {
            let b = backends.resolve(id)?;
            if b.kind != "bao" {
                return usage(format!("--backend {id} is of kind {}: the posture is read of an OpenBao backend (kind bao)", b.kind));
            }
            vec![b]
        }
        None => backends.all().into_iter().filter(|b| b.kind == "bao").collect(),
    };
    if list.is_empty() && output != "findings" {
        return usage("no OpenBao backend is configured (backends.yaml, kind bao)".into());
    }
    let policy = env.policy()?;
    let ctx = AccessContext::new(caller(), Channel::Cli, "check store");
    let mut reads = Vec::new();
    for b in &list {
        let gate = SecretRef::parse(&format!("safe://{}/sys/posture", b.id))?;
        let ev = Event::of(&gate, Operation::List, &ctx);
        let cfg = b.config.as_ref().ok_or_else(|| safe_core::SafeError::Config { at: format!("backends.{}", b.id), why: "a bao backend is configured (address, login)".into() })?;
        let driver = Arc::new(BaoBackend::open(&b.id, cfg)?);
        let address = driver.config().address.clone();
        let rule = match policy.decide(&gate, Operation::List, &ctx) {
            Ok(a) => a.rule,
            Err(e) => {
                audit(env, ev.result(e.outcome(), &e.to_string()))?;
                eprintln!("aoex safe: check store: {} — {e}", b.id);
                reads.push(Read { backend: b.id.clone(), address, report: Report::default(), refused: Some(e.to_string()) });
                continue;
            }
        };
        let allowed = |below: &str| SecretRef::parse(&format!("safe://{}/{below}", b.id)).is_ok_and(|r| policy.decide(&r, Operation::List, &ctx).is_ok());
        let report = collect(&driver, &opts, &allowed);
        let as_secret: Arc<dyn SecretBackend> = driver.clone();
        crate::leases::end_session(env, &as_secret, &ctx);
        let read = Read { backend: b.id.clone(), address, report, refused: None };
        audit(
            env,
            ev.result("ok", &format!("rule {rule} — check store ({}): {} finding(s), {} unknown, {} ok — metadata only", groups.join(", "), read.count(Status::Finding), read.count(Status::Unknown), read.count(Status::Ok))),
        )?;
        reads.push(read);
    }
    match output {
        "json" => print_json(&as_json(&reads, &settings)),
        "findings" => print_json(&as_findings(&reads, &safe_audit::now_rfc3339())),
        _ => print!("{}", as_text(&reads)),
    }
    Ok(exit_code(&reads))
}

#[cfg(test)]
mod tests {
    use super::*;
    use safe_drv_bao::posture::{judge_addresses, judge_audit, judge_key, judge_secret};

    const NOW: u64 = 1_797_984_000; // 2026-12-23T00:00:00Z

    fn settings(values: &[(&str, &str)]) -> Settings {
        let mut s = Settings::load(std::path::Path::new("/nonexistent"), &|_| None);
        for (k, v) in values {
            s.0.insert(k.to_string(), v.to_string());
        }
        s
    }

    fn all() -> Vec<String> {
        GROUPS.iter().map(|g| g.to_string()).collect()
    }

    /// A reading made of the driver's own judges on recorded answers.
    fn reading() -> Read {
        let o = settings(&[]).options(NOW, all()).unwrap();
        let mut report = Report { version: "2.7.3".into(), seal: "shamir".into(), read: GROUPS.to_vec(), ..Report::default() };
        report.checks.push(judge_addresses(&["https://bao.example.net:8200"]));
        report.checks.push(judge_audit(&json!({ "data": {} })));
        report.checks.extend(judge_key("kek", "ao-files", &json!({ "data": { "latest_version": 2, "min_decryption_version": 1, "keys": { "1": NOW - 500 * 86_400, "2": NOW - 400 * 86_400 } } }), &o));
        report.checks.extend(judge_secret("kv", "ao/app/db", &json!({ "data": { "current_version": 1, "versions": { "1": { "created_time": "2026-01-01T00:00:00Z", "deletion_time": "", "destroyed": false } } } }), &o));
        report.checks.push(Check { rule: "store-root-token", group: "access", status: Status::Unknown, severity: "unknown", subject: String::new(), what: "not read: permission denied on auth/token/accessors".into(), fix_command: "", fix_note: String::new() });
        report.fine.push(("secrets", "secret(s) within the age", 7));
        Read { backend: "bao".into(), address: "https://bao.example.net:8200".into(), report, refused: None }
    }

    // tests: check store
    #[test]
    fn the_settings_come_from_the_environment_then_the_file_then_the_catalogue() {
        let d = tempfile::tempdir().unwrap();
        let o = Settings::load(d.path(), &|_| None).options(NOW, all()).unwrap();
        assert_eq!((o.secret_max_age, o.key_max_age, o.key_overlap_max, o.seal, o.max_secrets), (Some(180 * 86_400), Some(365 * 86_400), Some(30 * 86_400), Seal::Any, 5000));
        std::fs::create_dir_all(d.path().join("config/safe")).unwrap();
        std::fs::write(d.path().join("config/safe/safe.env"), "AO_SAFE_POSTURE_SECRET_MAX_AGE=90d\nAO_SAFE_POSTURE_SEAL=auto\nAO_SAFE_POSTURE_KEY_MAX_AGE=off\n").unwrap();
        let o = Settings::load(d.path(), &|_| None).options(NOW, all()).unwrap();
        assert_eq!((o.secret_max_age, o.key_max_age, o.seal), (Some(90 * 86_400), None, Seal::Auto));
        let e = |k: &str| (k == "AO_SAFE_POSTURE_SECRET_MAX_AGE").then(|| "12h".to_string());
        assert_eq!(Settings::load(d.path(), &e).options(NOW, all()).unwrap().secret_max_age, Some(43_200));
    }

    // tests: check store
    #[test]
    fn the_commands_messages_stand_in_the_catalogue_with_the_texts_it_prints() {
        let c: serde_yaml::Value = serde_yaml::from_str(include_str!("../../specs/msgs/messages.yaml")).unwrap();
        let text = |n: u64| c["messages"][serde_yaml::Value::from(n)]["text"].as_str().unwrap_or_else(|| panic!("message {n}")).to_string();
        assert_eq!(text(1303), "no OpenBao backend is configured (backends.yaml, kind bao)");
        assert!(as_findings(&[], "t")["reason"].as_str().unwrap() == text(1303));
        let said = settings(&[("safe.posture.key-max-age", "soon")]).options(NOW, all()).unwrap_err();
        assert_eq!(said, text(1304).replace("{setting}", "safe.posture.key-max-age").replace("{value}", "soon"));
        let r = reading();
        let last = as_text(std::slice::from_ref(&r)).lines().last().unwrap().to_string();
        assert_eq!(last, text(1301).replace("{backends}", "1").replace("{findings}", "4").replace("{unknown}", "1").replace("{ok}", "1"));
        assert_eq!(format!("--scope x: all · {}", GROUPS.join(" · ")), text(1306).replace("{scope}", "x"));
        assert!(text(1302).contains("{backend}") && text(1305).contains("{reason}"));
    }

    // tests: check store
    #[test]
    fn a_setting_that_is_no_time_or_no_word_is_refused_with_its_key() {
        let bad = |k: &str, v: &str| settings(&[(k, v)]).options(NOW, all()).unwrap_err();
        assert!(bad("safe.posture.secret-max-age", "soon").starts_with("safe.posture.secret-max-age: `soon` is no time"));
        assert!(bad("safe.posture.key-max-age", "0d").contains("safe.posture.key-max-age"));
        assert!(bad("safe.posture.seal", "hsm").contains("neither any nor auto"));
        assert!(bad("safe.posture.max-secrets", "0").contains("1 to 1000000"));
        assert_eq!((groups_of("all").unwrap().len(), groups_of("").unwrap().len(), groups_of("keys").unwrap(), groups_of("everything")), (4, 4, vec!["keys".to_string()], None));
    }

    // tests: check store
    #[test]
    fn the_readers_document_holds_findings_in_secms_fields_and_names_what_was_read_whole() {
        let doc = as_findings(&[reading()], "2026-12-23T00:00:00Z");
        assert_eq!((doc["schema"].as_str(), doc["state"].as_str(), doc["reason"].as_str(), doc["read_at"].as_str()), (Some(SCHEMA), Some("read"), Some(""), Some("2026-12-23T00:00:00Z")));
        // the group with an unknown check is not read whole
        assert_eq!(doc["read"], json!(["store@bao/backend", "store@bao/keys", "store@bao/secrets"]));
        let ids: Vec<&str> = doc["value"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap()).collect();
        assert_eq!(ids, ["store-audit-off.bao", "key-not-rotated.bao.kek-ao-files", "key-old-versions-open.bao.kek-ao-files", "secret-not-rotated.bao.kv-ao-app-db", "store-root-token.bao"]);
        let by = |id: &str| doc["value"].as_array().unwrap().iter().find(|f| f["id"] == id).unwrap().clone();
        let s = by("secret-not-rotated.bao.kv-ao-app-db");
        assert_eq!(
            (s["kind"].as_str(), s["severity"].as_str(), s["node"].as_str(), s["place"].as_str(), s["source"].as_str()),
            (Some("store"), Some("medium"), Some("estate"), Some("safe://bao/kv/ao/app/db"), Some("store@bao/secrets"))
        );
        assert_eq!((s["fix"]["family"].as_str(), s["fix"]["command"].as_str(), s["fix"]["dry_run"].as_str()), (Some("safe"), Some("aoex safe rotate secret --secret safe://bao/kv/ao/app/db"), Some("aoex safe rotate secret --secret safe://bao/kv/ao/app/db --dry-run true")));
        let a = by("store-audit-off.bao");
        assert!(a["fix"]["family"].is_null() && a["fix"]["command"].is_null() && a["fix"]["note"].as_str().unwrap().contains("bao audit enable"), "no AO command owns the store's audit devices");
        let u = by("store-root-token.bao");
        assert_eq!((u["kind"].as_str(), u["severity"].as_str()), (Some("unread"), Some("unknown")));
        // every field of a finding is one of secm's
        for f in doc["value"].as_array().unwrap() {
            let mut keys: Vec<&str> = f.as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort();
            assert_eq!(keys, ["fix", "id", "kind", "node", "place", "severity", "source", "what"]);
        }
    }

    // tests: check store
    #[test]
    fn nothing_answered_is_the_state_unknown_never_an_empty_list_of_findings() {
        let none = as_findings(&[], "t");
        assert_eq!((none["state"].as_str(), none["value"].as_array().map(Vec::len)), (Some("unknown"), Some(0)));
        assert!(none["reason"].as_str().unwrap().contains("no OpenBao backend"));
        let mut dead = reading();
        dead.report.checks.retain(|c| c.status == Status::Unknown);
        let doc = as_findings(&[dead], "t");
        assert_eq!((doc["state"].as_str(), doc["read"].as_array().map(Vec::len)), (Some("unknown"), Some(0)));
        let refused = Read { backend: "bao".into(), address: String::new(), report: Report::default(), refused: Some("refused by policy".into()) };
        let doc = as_findings(&[refused], "t");
        assert_eq!((doc["value"][0]["id"].as_str(), doc["value"][0]["kind"].as_str(), doc["value"][0]["severity"].as_str()), (Some("store-unread.bao"), Some("unread"), Some("unknown")));
    }

    // tests: check store
    #[test]
    fn the_text_names_every_check_its_fix_and_the_counts_and_the_exit_code_follows() {
        let r = reading();
        let t = as_text(std::slice::from_ref(&r));
        assert!(t.starts_with("bao (bao) https://bao.example.net:8200 — OpenBao 2.7.3, seal shamir\n"), "{t}");
        assert!(t.contains("FINDING  high      store-audit-off") && t.contains("UNKNOWN            store-root-token"), "{t}");
        assert!(t.contains("kek/ao-files: version 2, the newest, was made 400 day(s) ago") && t.contains("fix: aoex safe rotate key --key safe://bao/kek/ao-files"), "{t}");
        assert!(t.contains("ok                 7 secret(s) within the age") && t.ends_with("1 backend(s): 4 finding(s), 1 unknown, 1 ok\n"), "{t}");
        assert_eq!(exit_code(std::slice::from_ref(&r)), 1);
        let j = as_json(std::slice::from_ref(&r), &settings(&[]));
        assert_eq!((j["findings"].as_u64(), j["unknown"].as_u64(), j["backends"][0]["seal"].as_str(), j["settings"]["safe.posture.secret-max-age"].as_str()), (Some(4), Some(1), Some("shamir"), Some("180d")));
        // unknown alone is named and is no failure; nothing answered is one; refused is 3
        let mut fine = reading();
        fine.report.checks.retain(|c| c.status != Status::Finding);
        assert_eq!(exit_code(std::slice::from_ref(&fine)), 0);
        fine.report.checks.retain(|c| c.status == Status::Unknown);
        assert_eq!(exit_code(std::slice::from_ref(&fine)), 1);
        fine.refused = Some("refused by policy".into());
        assert_eq!(exit_code(&[fine]), 3);
    }
}
