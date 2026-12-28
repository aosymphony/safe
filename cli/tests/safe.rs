//! `aoex safe` end to end: the binary against a scratch configuration and
//! a scratch AO_DATA.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn me() -> String {
    String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout).unwrap().trim().to_string()
}

struct Estate {
    dir: tempfile::TempDir,
}

impl Estate {
    fn new() -> Estate {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("cfg")).unwrap();
        std::fs::write(dir.path().join("cfg/backends.yaml"), "backends:\n  dev:\n    kind: file\n  bao:\n    kind: bao\n    address: http://127.0.0.1:1\n    token_env: SAFE_T_NO_TOKEN\n    timeout: 2\n  conjur:\n    kind: conjur\n").unwrap();
        std::fs::write(
            dir.path().join("cfg/policy.yaml"),
            format!(
                "policy:\n  - refs: \"safe://dev/*\"\n    principals: [\"{}\"]\n    operations: [probe, store]\n  - refs: \"safe://env/SAFE_T_*\"\n    operations: [probe]\n  - refs: \"safe://bao/database/creds/oracle-*\"\n    principals: [\"svc:ao-prot-worker\"]\n    require: {{ job_kind: [\"prot.backup\"] }}\n  - refs: \"safe://bao/kek/*\"\n    operations: [rotate]\n    require: {{ assurance: aal3, approval: dual, ticket: true }}\n  - refs: \"safe://env/SAFE_T_GET*\"\n    operations: [get]\n",
                me()
            ),
        )
        .unwrap();
        Estate { dir }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_aoex-safe"));
        c.env("AO_SAFE_CONFIG_DIR", self.dir.path().join("cfg"))
            .env("AO_DATA", self.dir.path().join("data"))
            .env("AO_HOME", self.dir.path().join("home"))
            .env_remove("AO_RUN_ID")
            .env_remove("AO_DRY_RUN")
            .env_remove("AO_TENANT");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd().args(args).stdin(Stdio::null()).output().unwrap()
    }

    fn run_in(&self, args: &[&str], stdin: &[u8]) -> Output {
        let mut c = self.cmd().args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(stdin).unwrap();
        c.wait_with_output().unwrap()
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("data/state/safe/audit.jsonl")).unwrap_or_default()
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn creds_usable() -> bool {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("t.cred");
    let mut c = match Command::new("systemd-creds").args(["--user", "encrypt", "--name=t", "-"]).arg(&f).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        Ok(c) => c,
        Err(_) => return false,
    };
    c.stdin.take().unwrap().write_all(b"x").unwrap();
    c.wait().map(|s| s.success()).unwrap_or(false)
}

#[test]
fn store_then_test_a_dev_secret_never_showing_it() {
    if !creds_usable() {
        eprintln!("systemd-creds --user is not usable here — skipped");
        return;
    }
    let e = Estate::new();
    let o = e.run(&["test", "ref", "--reference", "safe://dev/app/db#password"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("not-found"));
    let o = e.run_in(&["set", "secret", "--secret", "safe://dev/app/db#password"], b"correct horse\n");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let o = e.run(&["test", "ref", "--reference", "safe://dev/app/db#password"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let t = text(&o);
    assert!(t.contains("readable") && t.contains("allowed by rule 1"), "{t}");
    assert!(!t.contains("correct horse"), "{t}");
    let audit = e.audit();
    assert!(!audit.contains("correct horse"), "{audit}");
    assert_eq!(audit.lines().count(), 3);
    let o = e.run(&["list", "events", "--pattern", "safe://dev/*", "--output", "json"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["events"].as_array().unwrap().len(), 3);
    assert!(v["chain_breaks"].as_array().unwrap().is_empty());
    // a dry run stores nothing and reads no stdin
    let o = e.run(&["set", "secret", "--secret", "safe://dev/other", "--dry-run", "true"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("DRY RUN: nothing changed"));
    assert!(!e.dir.path().join("data/state/safe/file/dev/other").exists());
}

/// SAFE'S RESOLVER FOR A FAMILY: the value onto the pipe, exactly as
/// stored, after the policy (get, channel worker) and the audit line; a
/// reference the policy does not give is refused (exit 3), audited too.
/// THE AUDIT NAMES A FAMILY (P-parameters row 5): `--family` is a must —
/// without it the call is refused by name (exit 1), nothing on stdout,
/// never audited for "a family".
#[test]
fn resolve_ref_without_its_family_is_refused() {
    let e = Estate::new();
    let o = e.cmd().args(["resolve", "ref", "--reference", "safe://env/SAFE_T_GETME"]).env("SAFE_T_GETME", "v-resolved").stdin(Stdio::null()).output().unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(o.stdout.is_empty(), "{}", text(&o));
    assert!(text(&o).contains("missing needed parameter(s): --family"), "{}", text(&o));
    assert!(e.audit().is_empty(), "nothing audited: {}", e.audit());
}

#[test]
fn resolve_ref_hands_the_value_to_its_consumer_by_policy_and_audit() {
    let e = Estate::new();
    let o = e.cmd().args(["resolve", "ref", "--reference", "safe://env/SAFE_T_GETME", "--family", "user", "--reason", "the test"]).env("SAFE_T_GETME", "v-resolved").stdin(Stdio::null()).output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(o.stdout, b"v-resolved", "as stored, no newline added");
    let o = e.cmd().args(["resolve", "ref", "--reference", "env:SAFE_T_GETME", "--family", "prvd"]).env("SAFE_T_GETME", "v-resolved").stdin(Stdio::null()).output().unwrap();
    assert_eq!((o.status.code(), o.stdout.as_slice()), (Some(0), &b"v-resolved"[..]), "{}", text(&o));
    // the policy gives probe only on the others: refused, nothing on stdout
    let o = e.cmd().args(["resolve", "ref", "--reference", "safe://env/SAFE_T_OTHER", "--family", "user"]).env("SAFE_T_OTHER", "v-other").stdin(Stdio::null()).output().unwrap();
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(o.stdout.is_empty() && !text(&o).contains("v-other"), "{}", text(&o));
    // not there: exit 1
    let o = e.run(&["resolve", "ref", "--reference", "safe://env/SAFE_T_GETNONE", "--family", "user"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let audit = e.audit();
    assert!(audit.contains("resolved for user") && audit.contains("resolved for prvd"), "{audit}");
    assert!(!audit.contains("v-resolved") && !audit.contains("v-other"), "{audit}");
    assert_eq!(audit.lines().count(), 4, "every access, allowed or not, is a line");
}

#[test]
fn a_legacy_reference_is_shown_with_its_canonical_form() {
    let e = Estate::new();
    let o = e.cmd().args(["test", "ref", "--reference", "env:SAFE_T_PASS", "--output", "json"]).env("SAFE_T_PASS", "v").stdin(Stdio::null()).output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["reference"], "safe://env/SAFE_T_PASS");
    assert_eq!(v["written"], "env:SAFE_T_PASS");
    assert_eq!(v["result"], "readable");
    assert!(!String::from_utf8_lossy(&o.stdout).contains("\"v\""));
}

#[test]
fn refusals_carry_the_fleet_exit_codes() {
    let e = Estate::new();
    // malformed (and a pasted value is not echoed)
    let o = e.run(&["test", "ref", "--reference", "hunter2"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(!text(&o).contains("hunter2"));
    // no rule
    let o = e.run(&["test", "ref", "--reference", "safe://bao/kv/x#p"]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    // a driver of a later phase (allowed by policy first)
    std::fs::write(e.dir.path().join("cfg/policy.yaml"), "policy:\n  - refs: \"safe://conjur/*\"\n").unwrap();
    let o = e.run(&["test", "ref", "--reference", "safe://conjur/kv/x#p"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("not built yet — Phase 3"), "{}", text(&o));
    // unknown backend
    let o = e.run(&["test", "ref", "--reference", "safe://nope/x"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    // a driver that is not built stores nothing
    std::fs::write(e.dir.path().join("cfg/policy.yaml"), "policy:\n  - refs: \"safe://*/*\"\n    operations: [store]\n").unwrap();
    let o = e.run_in(&["set", "secret", "--secret", "safe://conjur/kv/x#p"], b"v\n");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    // every attempt is in the audit
    assert_eq!(e.audit().lines().count(), 3, "{}", e.audit());
}

#[test]
fn check_access_answers_the_policy_question() {
    let e = Estate::new();
    let ok = e.run(&["check", "access", "--reference", "safe://bao/database/creds/oracle-x", "--operation", "lease", "--principal", "svc:ao-prot-worker", "--job-kind", "prot.backup"]);
    assert_eq!(ok.status.code(), Some(0), "{}", text(&ok));
    assert!(text(&ok).contains("allowed") && text(&ok).contains("rule 3"));
    let no = e.run(&["check", "access", "--reference", "safe://bao/database/creds/oracle-x", "--operation", "lease", "--principal", "svc:ao-prot-worker", "--job-kind", "migr.copy"]);
    assert_eq!(no.status.code(), Some(3));
    assert!(text(&no).contains("the job is migr.copy"));
    let cli = e.run(&["check", "access", "--reference", "safe://bao/database/creds/oracle-x", "--operation", "get", "--channel", "cli"]);
    assert_eq!(cli.status.code(), Some(3));
    let bad = e.run(&["check", "access", "--reference", "safe://bao/x", "--operation", "explode"]);
    assert_eq!(bad.status.code(), Some(2));
    let four = e.run(&["check", "access", "--reference", "safe://bao/kek/acme", "--operation", "rotate", "--assurance", "aal3", "--approver", "ben", "--ticket", "CHG-1", "--principal", "anna", "--output", "json"]);
    assert_eq!(four.status.code(), Some(0), "{}", text(&four));
    // a question, not an access: no audit
    assert!(e.audit().is_empty());
}

#[test]
fn rotate_key_asks_the_policy_first() {
    // aal3, four eyes and a ticket by the rule: refused before OpenBao is asked
    let e = Estate::new();
    for dry in [&[][..], &["--dry-run", "true"][..]] {
        let o = e.run(&[&["rotate", "key", "--key", "safe://bao/kek/acme/r10y"], dry].concat());
        assert_eq!(o.status.code(), Some(3), "{}", text(&o));
        assert!(text(&o).contains("aal3"), "{}", text(&o));
    }
    let o = e.run(&["rotate", "key", "--key", "safe://bao/kek/acme/r10y#f", "--dry-run", "true"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn capabilities_and_manifest() {
    let e = Estate::new();
    let o = e.run(&["show", "capabilities", "--output", "json"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let ids: Vec<&str> = v["backends"].as_array().unwrap().iter().map(|b| b["backend"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["bao", "conjur", "dev", "env", "plain"]);
    assert!(v["backends"][0]["driver"].as_str().unwrap().starts_with("built"));
    assert_eq!(v["backends"][0]["secrets"], serde_json::json!(["get", "lease", "store", "list", "versions"]));
    assert!(v["backends"][1]["driver"].as_str().unwrap().starts_with("not built yet"));
    let o = e.run(&["render", "manifest", "--backend", "bao"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let t = text(&o);
    assert!(t.contains("openbao_policies") && t.contains("ao-prot-worker") && t.contains("database/creds/oracle-*"), "{t}");
    // who takes dynamic credentials keeps their leases: renew and revoke by id, the login by its accessor
    for path in ["sys/leases/renew", "sys/leases/revoke", "auth/token/renew-accessor", "auth/token/revoke-accessor"] {
        assert_eq!(t.matches(path).count(), 1, "{path} once, for the worker only: {t}");
    }
    assert!(!t.contains("dev:"), "{t}");
}

#[test]
fn a_broken_audit_chain_is_reported() {
    let e = Estate::new();
    for _ in 0..2 {
        e.run(&["test", "ref", "--reference", "safe://bao/kv/x#p", "--reason", "tamper check"]);
    }
    let f = e.dir.path().join("data/state/safe/audit.jsonl");
    let t = std::fs::read_to_string(&f).unwrap();
    let first = t.lines().next().unwrap().to_string();
    std::fs::write(&f, t.replacen(&first, &first.replace("tamper check", "tamper chock"), 1)).unwrap();
    let o = e.run(&["list", "events"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o).contains("broken at line(s) 2"), "{}", text(&o));
}

#[test]
fn the_generators_write_spec_and_man() {
    let d = tempfile::tempdir().unwrap();
    let spec = d.path().join("cli.yaml");
    let o = Command::new(env!("CARGO_BIN_EXE_aoex-safe")).env("AO_GENERATE", format!("specs-cli:{}", spec.display())).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    let y = std::fs::read_to_string(&spec).unwrap();
    for verb in ["test", "check", "show", "render", "set", "rotate", "list", "policy"] {
        assert!(y.contains(&format!("{verb}:")), "{verb} missing");
    }
    let o = Command::new(env!("CARGO_BIN_EXE_aoex-safe")).env("AO_GENERATE", format!("man:{}", d.path().join("man").display())).output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert!(Path::new(&d.path().join("man/aoex-safe-test-ref.1")).is_file());
    // build plumbing is no command: the tree has none of it
    let o = Command::new(env!("CARGO_BIN_EXE_aoex-safe")).arg("gen-man").output().unwrap();
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}

/// While safe holds a value it leaves no core file and opens its memory to
/// no other program of the same account: seen from outside, on a call that
/// waits for its value.
#[cfg(target_os = "linux")]
#[test]
fn the_running_program_is_closed_to_a_debugger_and_writes_no_core() {
    let e = Estate::new();
    let mut c = e.cmd().args(["set", "secret", "--secret", "safe://dev/closed#v"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let at = std::path::PathBuf::from(format!("/proc/{}", c.id()));
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let closed = loop {
        let core = std::fs::read_to_string(at.join("limits")).unwrap_or_default().lines().find(|l| l.starts_with("Max core file size")).is_some_and(|l| l.split_whitespace().skip(4).take(2).all(|w| w == "0"));
        if core && std::fs::File::open(at.join("mem")).is_err() && std::fs::read(at.join("environ")).is_err() {
            break true;
        }
        if std::time::Instant::now() >= end || c.try_wait().unwrap().is_some() {
            break false;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    drop(c.stdin.take());
    let _ = c.wait();
    assert!(closed, "the core limit is 0 and the memory is closed while it waits for the value");
}
