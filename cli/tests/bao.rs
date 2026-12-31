//! `aoex safe` and an OpenBao backend, end to end through the binary —
//! against the STAND-IN of specs/example/fixtures/openbao-stand-in.py
//! (python3; where there is none the tests say so and pass). The same
//! flows against a real OpenBao: specs/test/e2e/openbao-e2e.sh.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

struct Bao {
    dir: tempfile::TempDir,
    server: Child,
}

impl Drop for Bao {
    fn drop(&mut self) {
        // the stand-in is this test's own child: ended by its handle
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

fn secret_file(p: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(p, text).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

impl Bao {
    /// The stand-in, an estate with the backends `bao` (AppRole) and
    /// `baotok` (a token), and a policy. `None`: no python3 here.
    fn start() -> Option<Bao> {
        if Command::new("python3").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| !s.success()).unwrap_or(true) {
            eprintln!("no python3 here — the stand-in OpenBao cannot run; skipped");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let b = dir.path().join("bao");
        std::fs::create_dir_all(&b).unwrap();
        secret_file(&b.join("role-id"), "role-7\n");
        secret_file(&b.join("secret-id"), "sid-stand-in-1\n");
        secret_file(&b.join("token"), "tok-stand-in-1\n");
        secret_file(&b.join("wrong"), "sid-wrong\n");
        std::fs::write(b.join("kv.json"), r#"{"ao/app/db": {"password": "kv-value-41", "username": "svc-ao"}, "ao/app/api": {"token": "kv-value-42"}, "ao/net/sw1": {"community": "kv-value-43"}}"#).unwrap();
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../specs/example/fixtures/openbao-stand-in.py");
        let server = Command::new("python3").arg(&fixture).arg("serve").arg(&b).args(["--ttl", "120", "--lease-ttl", "60"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let mut url = String::new();
        for _ in 0..100 {
            url = std::fs::read_to_string(b.join("url")).unwrap_or_default().trim().to_string();
            if !url.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(!url.is_empty(), "the stand-in did not start");
        let cfg = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(
            cfg.join("backends.yaml"),
            format!(
                "backends:\n  bao:\n    kind: bao\n    address: {url}\n    role_id_file: {d}/role-id\n    secret_id_file: {d}/secret-id\n  baotok:\n    kind: bao\n    address: {url}\n    token_file: {d}/token\n  baobad:\n    kind: bao\n    address: {url}\n    role_id: role-7\n    secret_id_file: {d}/wrong\n",
                d = b.display()
            ),
        )
        .unwrap();
        std::fs::write(
            cfg.join("policy.yaml"),
            "policy:\n  - refs: \"safe://*/kv/ao/*\"\n    operations: [probe, store, list]\n  - refs: \"safe://bao/kv/ao\"\n    operations: [list]\n  - refs: \"safe://bao/kv/closed/*\"\n    operations: [probe]\n  - refs: \"safe://bao*/database/creds/*\"\n    operations: [probe, renew, revoke]\n  - refs: \"safe://bao/auth/*\"\n    operations: [revoke]\n".replace("safe://bao*/database", "safe://bao/database"),
        )
        .unwrap();
        Some(Bao { dir, server })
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

    /// What the stand-in says of itself: live accounts, tokens, revocations.
    fn state(&self) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(self.dir.path().join("bao/state.json")).unwrap()).unwrap()
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("data/state/safe/audit.jsonl")).unwrap_or_default()
    }

    fn gauges(&self) -> serde_json::Value {
        serde_json::from_slice(&self.run(&["list", "leases", "--emit", "gauges"]).stdout).unwrap()
    }

    fn everything(&self) -> String {
        fn walk(p: &Path, out: &mut String) {
            for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                let p: PathBuf = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else {
                    out.push_str(&String::from_utf8_lossy(&std::fs::read(&p).unwrap_or_default()));
                }
            }
        }
        let mut s = String::new();
        walk(&self.dir.path().join("data"), &mut s);
        s
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

/// A consumer: a process that runs until the test ends it by its handle.
fn consumer() -> Child {
    Command::new("sleep").arg("300").spawn().unwrap()
}

fn end(mut c: Child) {
    c.kill().unwrap();
    c.wait().unwrap();
}

// tests: test ref, set secret, list secrets, show secret, show capabilities
#[test]
fn the_kv_store_is_read_written_listed_and_versioned_without_a_value_shown() {
    let Some(b) = Bao::start() else { return };
    let o = b.run(&["show", "capabilities", "--backend", "bao"]);
    assert!(code(&o) == 0 && text(&o).contains("secrets  get, lease, store, list, versions"), "{}", text(&o));
    let o = b.run(&["test", "ref", "--reference", "safe://bao/kv/ao/app/db#password"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("readable") && !text(&o).contains("kv-value-41"), "{}", text(&o));
    assert_eq!(code(&b.run(&["test", "ref", "--reference", "safe://baotok/kv/ao/app/db#password"])), 0, "a token login");
    assert_eq!(code(&b.run(&["test", "ref", "--reference", "safe://bao/kv/ao/app/db#serial"])), 1, "no such field");
    let o = b.run(&["test", "ref", "--reference", "safe://bao/kv/closed/x#p"]);
    assert!(code(&o) == 1 && text(&o).contains("permission denied"), "allowed by AO, refused by the vault: {}", text(&o));
    assert_eq!(code(&b.run(&["test", "ref", "--reference", "safe://bao/kv/other/x#p"])), 3, "refused by AO's policy");
    let o = b.run(&["test", "ref", "--reference", "safe://baobad/kv/ao/app/db#password"]);
    assert!(code(&o) == 1 && text(&o).contains("invalid role or secret ID") && !text(&o).contains("sid-wrong"), "{}", text(&o));
    // a write is a new version and keeps the other field
    let o = b.run_in(&["set", "secret", "--secret", "safe://bao/kv/ao/app/db#password"], b"written-value-7\n");
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(!text(&o).contains("written-value-7"));
    let o = b.run(&["show", "secret", "--secret", "safe://bao/kv/ao/app/db", "--output", "json"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["versions"].as_array().unwrap().len(), 2);
    assert_eq!(v["versions"][1]["current"], true);
    assert_eq!(code(&b.run(&["test", "ref", "--reference", "safe://bao/kv/ao/app/db#username"])), 0, "the other field is still there");
    let o = b.run(&["list", "secrets", "--reference", "safe://bao/kv/ao"]);
    assert_eq!((code(&o), String::from_utf8_lossy(&o.stdout).trim()), (0, "app/\nnet/"), "{}", text(&o));
    let o = b.run(&["list", "secrets", "--reference", "safe://bao/kv/ao/app", "--output", "json"]);
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()["names"], serde_json::json!(["api", "db"]));
    assert_eq!(code(&b.run(&["list", "secrets", "--reference", "safe://bao/kv/ao/none"])), 1);
    assert_eq!(code(&b.run(&["show", "secret", "--secret", "safe://bao/kv/ao/none"])), 1);
    // no login outlives its command; no value anywhere
    assert_eq!(b.state()["tokens"], 0, "every AppRole command ended its own session");
    let all = b.everything();
    for v in ["kv-value-41", "written-value-7", "sid-stand-in-1", "tok-stand-in-1"] {
        assert!(!all.contains(v), "{v} is in the estate's files");
    }
    assert_eq!(code(&b.run(&["list", "events"])), 0, "the audit chain is whole");
}

// tests: test ref, list leases, renew leases, revoke lease
#[test]
fn a_lease_lives_with_its_consumer_alert_and_revocation() {
    let Some(b) = Bao::start() else { return };
    // leased and revoked at once
    let o = b.run(&["test", "ref", "--reference", "safe://bao/database/creds/ro"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("revoked at once"), "{}", text(&o));
    assert_eq!((b.state()["accounts"].as_u64(), b.state()["tokens"].as_u64()), (Some(0), Some(0)));
    // held by a running consumer, with the login that took it
    let c = consumer();
    let o = b.run(&["test", "ref", "--reference", "safe://bao/database/creds/ro", "--hold-pid", &c.id().to_string(), "--job-id", "run-1", "--job-kind", "prot.backup"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!((b.state()["accounts"].as_u64(), b.state()["tokens"].as_u64()), (Some(1), Some(1)));
    let o = b.run(&["list", "leases"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("dynamic") && text(&o).contains("token") && text(&o).contains("job run-1"), "{}", text(&o));
    let g = b.gauges();
    assert_eq!((g["safe.leases.held"].as_u64(), g["safe.leases.near_expiry"].as_u64(), g["safe.leases.unrevoked"].as_u64()), (Some(2), Some(1), Some(0)), "{g}");
    assert!(g["safe.lease.seconds_left"].as_i64().unwrap() <= 60);
    let o = b.run(&["list", "leases", "--emit", "lines"]);
    assert!(String::from_utf8_lossy(&o.stdout).contains("safe_lease_seconds_left,lease="), "{}", text(&o));
    // renewed while the consumer lives
    let o = b.run(&["renew", "leases", "--before-seconds", "100000"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("renewed 2, revoked 0"), "{}", text(&o));
    assert_eq!(b.state()["renewed"], 2);
    // the consumer ends without revoking: THE ALERT
    end(c);
    let o = b.run(&["list", "leases"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(text(&o).contains("unrevoked"));
    assert_eq!(b.gauges()["safe.leases.unrevoked"], 2);
    let o = b.run(&["renew", "leases", "--revoke-ended", "false"]);
    assert_eq!(code(&o), 1, "the alert stands: {}", text(&o));
    let _ = b.run(&["renew", "leases", "--revoke-ended", "false"]);
    assert_eq!(b.audit().lines().filter(|l| l.contains("\"result\":\"unrevoked\"")).count(), 2, "one alert event per lease, not per pass");
    assert_eq!(b.state()["accounts"], 1, "nothing revoked it yet");
    // a dry run names it and changes nothing; the revocation clears the alert
    let o = b.run(&["revoke", "lease", "--ended", "true", "--dry-run", "true"]);
    assert!(code(&o) == 0 && text(&o).contains("DRY RUN: nothing changed"), "{}", text(&o));
    assert_eq!(b.state()["accounts"], 1);
    let o = b.run(&["revoke", "lease", "--ended", "true", "--reason", "the consumer died"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!((b.state()["accounts"].as_u64(), b.state()["tokens"].as_u64()), (Some(0), Some(0)));
    assert_eq!(code(&b.run(&["list", "leases"])), 0, "cleared");
    assert_eq!(b.gauges()["safe.leases.unrevoked"], 0);
    // the pass alone revokes what an ended consumer left
    let c = consumer();
    assert_eq!(code(&b.run(&["test", "ref", "--reference", "safe://bao/database/creds/ro", "--hold-pid", &c.id().to_string(), "--job-id", "run-2"])), 0);
    end(c);
    let o = b.run(&["renew", "leases"]);
    assert!(code(&o) == 0 && text(&o).contains("revoked 2, unrevoked found 2"), "{}", text(&o));
    assert_eq!((b.state()["accounts"].as_u64(), b.state()["tokens"].as_u64()), (Some(0), Some(0)));
    // an operator revokes one lease by its short name, a job's leases by the job
    let c = consumer();
    let o = b.run(&["test", "ref", "--reference", "safe://bao/database/creds/ro", "--hold-pid", &c.id().to_string(), "--job-id", "run-3", "--output", "json"]);
    let short = serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()["lease"].as_str().unwrap()[..16].to_string();
    assert_eq!(code(&b.run(&["test", "ref", "--reference", "safe://bao/database/creds/rw", "--hold-pid", &c.id().to_string(), "--job-id", "run-4"])), 0);
    let o = b.run(&["revoke", "lease", "--lease", &short[..8]]);
    assert!(code(&o) == 0 && text(&o).contains(&short), "{}", text(&o));
    assert_eq!(code(&b.run(&["revoke", "lease", "--job-id", "run-4"])), 0);
    assert_eq!(b.state()["accounts"], 0);
    assert_eq!(code(&b.run(&["revoke", "lease", "--lease", "0000dead"])), 1, "no such lease");
    assert_eq!(code(&b.run(&["revoke", "lease"])), 2, "nothing named");
    end(c);
    assert_eq!(code(&b.run(&["renew", "leases"])), 0);
    assert_eq!(b.state()["tokens"], 0, "run-3's login went with its consumer");
    let o = b.run(&["list", "leases", "--state", "all", "--output", "json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v["leases"].as_array().unwrap().iter().all(|l| l["status"] == "revoked" || l["status"] == "gone"), "{v}");
    assert_eq!(code(&b.run(&["list", "events"])), 0, "the audit chain is whole");
}

// tests: test ref, renew leases, revoke lease, list leases
// kinds: failure
#[test]
fn a_sealed_backend_is_a_clean_failure_and_no_lease_is_lost() {
    let Some(b) = Bao::start() else { return };
    let c = consumer();
    assert_eq!(code(&b.run(&["test", "ref", "--reference", "safe://bao/database/creds/ro", "--hold-pid", &c.id().to_string(), "--job-id", "run-9"])), 0);
    end(c);
    // the fault: OpenBao seals
    std::fs::write(b.dir.path().join("bao/sealed"), "").unwrap();
    let o = b.run(&["test", "ref", "--reference", "safe://bao/kv/ao/app/db#password"]);
    assert!(code(&o) == 1 && text(&o).contains("OpenBao is sealed") && !text(&o).contains("kv-value-41"), "{}", text(&o));
    let o = b.run(&["renew", "leases"]);
    assert_eq!(code(&o), 1, "the revocations fail and the pass says so: {}", text(&o));
    assert!(text(&o).contains("the revocation failed") && text(&o).contains("sealed"), "{}", text(&o));
    assert_eq!(code(&b.run(&["revoke", "lease", "--ended", "true"])), 1);
    assert_eq!(code(&b.run(&["list", "leases"])), 1, "the leases are still there, still the alert");
    assert_eq!(b.gauges()["safe.leases.unrevoked"], 2);
    // unsealed: the next pass does what the failed one could not
    std::fs::remove_file(b.dir.path().join("bao/sealed")).unwrap();
    let o = b.run(&["renew", "leases"]);
    assert!(code(&o) == 0 && text(&o).contains("revoked 2"), "{}", text(&o));
    assert_eq!((b.state()["accounts"].as_u64(), b.state()["tokens"].as_u64()), (Some(0), Some(0)));
    assert_eq!(code(&b.run(&["list", "events"])), 0);
}

// tests: renew leases, revoke lease, list leases
// kinds: stress
#[test]
fn concurrent_passes_and_revocations_keep_the_ledger_and_the_audit_whole() {
    let Some(b) = Bao::start() else { return };
    // twelve leases left by ended consumers (each with its login)
    for i in 0..12 {
        let c = consumer();
        assert_eq!(code(&b.run(&["test", "ref", "--reference", "safe://bao/database/creds/ro", "--hold-pid", &c.id().to_string(), "--job-id", &format!("run-{i}")])), 0);
        end(c);
    }
    assert_eq!((b.state()["accounts"].as_u64(), b.state()["tokens"].as_u64()), (Some(12), Some(12)));
    // eight passes, four operators and four readers at once
    let mut children: Vec<Child> = Vec::new();
    for i in 0..16 {
        let args: &[&str] = match i % 4 {
            0 | 1 => &["renew", "leases"],
            2 => &["revoke", "lease", "--ended", "true"],
            _ => &["list", "leases", "--state", "all", "--output", "json"],
        };
        children.push(b.cmd().args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    }
    for mut c in children {
        c.wait().unwrap();
    }
    // whatever raced, one more pass leaves nothing
    assert_eq!(code(&b.run(&["renew", "leases"])), 0);
    assert_eq!((b.state()["accounts"].as_u64(), b.state()["tokens"].as_u64()), (Some(0), Some(0)));
    let o = b.run(&["list", "leases", "--state", "all", "--output", "json"]);
    assert_eq!(code(&o), 0, "every record parses, none is open: {}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["leases"].as_array().unwrap().len(), 24);
    assert!(v["leases"].as_array().unwrap().iter().all(|l| l["status"] == "revoked" || l["status"] == "gone"), "{v}");
    assert_eq!(code(&b.run(&["list", "events"])), 0, "the audit chain is whole");
    // a record is closed once: one closing event per lease
    let closing = b.audit().lines().filter(|l| l.contains("\"operation\":\"revoke\"") && (l.contains("\"result\":\"ok\"") || l.contains("\"result\":\"not-found\"")) && !l.contains("the command's own")).count();
    if closing != 24 {
        let mut by: std::collections::BTreeMap<String, usize> = Default::default();
        for l in b.audit().lines() {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            *by.entry(format!("{} {} {} | {}", v["operation"].as_str().unwrap(), v["result"].as_str().unwrap(), v["reference"].as_str().unwrap(), v["detail"].as_str().unwrap_or("").chars().take(60).collect::<String>())).or_default() += 1;
        }
        panic!("one closing event per lease, found {closing}: {by:#?}");
    }
}

#[test]
fn a_key_is_made_rotated_with_an_overlap_and_its_old_version_ended() {
    let Some(b) = Bao::start() else { return };
    let cfg = b.dir.path().join("cfg");
    let more = |f: &str, s: &str| std::fs::write(cfg.join(f), format!("{}{s}", std::fs::read_to_string(cfg.join(f)).unwrap())).unwrap();
    let url = std::fs::read_to_string(b.dir.path().join("bao/url")).unwrap();
    more("backends.yaml", &format!("  lab:\n    kind: bao\n    production: false\n    address: {}\n    token_file: {}/bao/token\n", url.trim(), b.dir.path().display()));
    more("policy.yaml", "  - refs: \"safe://lab/kek/**\"\n    operations: [create-key, rotate, list]\n  - refs: \"safe://baotok/kek/**\"\n    operations: [create-key, rotate, list]\n".replace("**", "*").as_str());
    let k = "safe://lab/kek/acme/r10y";
    let key = |b: &Bao| b.state()["keys"]["kek/acme/r10y"].clone();
    let o = b.run(&["show", "key", "--key", k]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    let o = b.run(&["create", "key", "--key", k, "--dry-run", "true"]);
    assert!(code(&o) == 0 && text(&o).contains("DRY RUN") && key(&b).is_null(), "{}", text(&o));
    let o = b.run(&["create", "key", "--key", k]);
    assert!(code(&o) == 0 && key(&b)["latest"] == 1, "{}", text(&o));
    let o = b.run(&["create", "key", "--key", k]);
    assert!(code(&o) == 1 && text(&o).contains("exists already"), "{}", text(&o));

    // the same key through a production backend: nobody else approved it
    let o = b.run(&["rotate", "key", "--key", "safe://baotok/kek/acme/r10y"]);
    assert!(code(&o) == 3 && text(&o).contains("four eyes") && text(&o).contains("aoex usrm request approval --for \"aoex safe rotate key"), "{}", text(&o));
    let o = b.run(&["rotate", "key", "--key", "safe://baotok/kek/acme/r10y", "--changes-approval", "ap-1"]);
    assert!(code(&o) == 3 && key(&b)["latest"] == 1, "{}", text(&o));

    let o = b.run(&["rotate", "key", "--key", k, "--dry-run", "true"]);
    assert!(code(&o) == 0 && key(&b)["latest"] == 1, "{}", text(&o));
    let o = b.run(&["rotate", "key", "--key", k]);
    assert!(code(&o) == 0 && key(&b)["latest"] == 2 && key(&b)["oldest_usable"] == 1, "{}", text(&o));
    // the overlap runs (seven days unless said): nothing ended, exit 1
    let o = b.run(&["end", "key", "--key", k]);
    assert!(code(&o) == 1 && text(&o).contains("the overlap runs until") && key(&b)["oldest_usable"] == 1, "{}", text(&o));
    // a second rotation within the overlap; then one without any
    let o = b.run(&["rotate", "key", "--key", k, "--overlap-seconds", "0"]);
    println!("{}", text(&o));
    assert!(code(&o) == 0 && key(&b)["latest"] == 3, "{}", text(&o));
    let o = b.run(&["show", "key", "--key", k]);
    assert!(code(&o) == 0 && text(&o).contains("overlap"), "{}", text(&o));
    println!("{}", text(&o));
    let o = b.run(&["end", "key"]);
    println!("{}", text(&o));
    let all = format!("{}{}", b.everything(), b.audit());
    assert!(!all.contains("vault:v"), "no wrapped key in a ledger or the audit");
}

// tests: delete key
// tests: end key
// tests: show key
#[test]
fn a_key_version_goes_only_when_every_node_said_what_it_holds() {
    use std::os::unix::fs::PermissionsExt;
    let Some(b) = Bao::start() else { return };
    let p = b.dir.path();
    let cfg = p.join("cfg");
    let more = |f: &str, s: &str| std::fs::write(cfg.join(f), format!("{}{s}", std::fs::read_to_string(cfg.join(f)).unwrap())).unwrap();
    let url = std::fs::read_to_string(p.join("bao/url")).unwrap();
    more("backends.yaml", &format!("  lab:\n    kind: bao\n    production: false\n    address: {}\n    token_file: {}/bao/token\n", url.trim(), p.display()));
    more("policy.yaml", "  - refs: \"safe://lab/kek/*\"\n    operations: [create-key, rotate, list, destroy]\n");
    // ssh, a stand-in: the file of the node is its answer, no file no answer
    let bin = p.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("ssh"), format!("#!/bin/sh\necho \"$*\" >> {d}/asked\nshift 8\nif [ -f {d}/$1.json ]; then cat {d}/$1.json; else echo \"ssh: connect to host $1 port 22: No route to host\" >&2; exit 255; fi\n", d = p.display())).unwrap();
    std::fs::set_permissions(bin.join("ssh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let k = "safe://lab/kek/acme/share";
    let run = |args: &[&str]| b.cmd().env("PATH", &path).env("AO_SAFE_KEYS_NODES", "n2,n3").args(args).stdin(Stdio::null()).output().unwrap();
    let key = || b.state()["keys"]["kek/acme/share"].clone();
    let says = |n: &str, wrapped: serde_json::Value| std::fs::write(p.join(format!("{n}.json")), serde_json::to_string_pretty(&serde_json::json!({"key": k, "node": n, "wrapped": wrapped})).unwrap()).unwrap();
    assert_eq!(code(&run(&["create", "key", "--key", k])), 0);
    assert_eq!(code(&run(&["rotate", "key", "--key", k, "--overlap-seconds", "0"])), 0);
    // what this node says of itself is what the others read
    let o = run(&["show", "key", "--key", k, "--output", "json"]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v["node"].as_str().is_some_and(|n| !n.is_empty()) && v["wrapped"].is_array(), "{v}");
    // n2 holds a data key under the old version, n3 does not answer
    says("n2", serde_json::json!([{"file": "/d2/a.key", "version": 1}, {"file": "/d2/b.key", "version": 2}]));
    for dry in ["true", "false"] {
        let o = run(&["end", "key", "--key", k, "--dry-run", dry]);
        let t = text(&o);
        assert!(code(&o) == 1 && t.contains("node n2: /d2/a.key is wrapped under version 1") && !t.contains("b.key") && t.contains("node n3") && t.contains("No route to host"), "{t}");
        assert_eq!(key()["oldest_usable"], 1, "nothing ended");
    }
    assert!(std::fs::read_to_string(p.join("asked")).unwrap().contains(&format!("n2 aoex safe show key --key '{k}' --output json")));
    says("n2", serde_json::json!([{"file": "/d2/a.key", "version": 2}]));
    says("n3", serde_json::json!([]));
    let o = run(&["end", "key", "--key", k]);
    assert!(code(&o) == 0 && text(&o).contains("asked, and nothing stands against it: n2, n3") && key()["oldest_usable"] == 2, "{}", text(&o));
    // the deletion: a legal hold on another node refuses it, a file without one is named
    let delete = |dry: &str| run(&["delete", "key", "--key", k, "--version", "1", "--ticket", "CHG-1", "--dry-run", dry]);
    says("n3", serde_json::json!([{"file": "/d3/c.key", "version": 1, "holds": ["/d3/legal-holds.json hold-1 (case C-1, placed by anna)"]}]));
    let o = delete("false");
    assert!(code(&o) == 3 && text(&o).contains("node n3: /d3/c.key is under legal hold") && key()["oldest_kept"] == 1, "{}", text(&o));
    says("n3", serde_json::json!([{"file": "/d3/c.key", "version": 1}]));
    let o = delete("true");
    assert!(code(&o) == 0 && text(&o).contains("n3:/d3/c.key") && key()["oldest_kept"] == 1, "{}", text(&o));
    let o = delete("false");
    assert!(code(&o) == 0 && text(&o).contains("n3:/d3/c.key") && key()["oldest_kept"] == 2, "{}", text(&o));
    assert!(b.audit().contains("n3:/d3/c.key"), "the audit names what became unreadable there");
}

// tests: delete key
// tests: end key
#[test]
fn a_key_version_is_not_destroyed_over_a_holder_that_cannot_be_read() {
    let Some(b) = Bao::start() else { return };
    let cfg = b.dir.path().join("cfg");
    let more = |f: &str, s: &str| std::fs::write(cfg.join(f), format!("{}{s}", std::fs::read_to_string(cfg.join(f)).unwrap())).unwrap();
    let url = std::fs::read_to_string(b.dir.path().join("bao/url")).unwrap();
    more("backends.yaml", &format!("  lab:\n    kind: bao\n    production: false\n    address: {}\n    token_file: {}/bao/token\n", url.trim(), b.dir.path().display()));
    more("policy.yaml", "  - refs: \"safe://lab/kek/*\"\n    operations: [create-key, rotate, list, destroy]\n");
    let k = "safe://lab/kek/acme/share";
    let key = |b: &Bao| b.state()["keys"]["kek/acme/share"].clone();
    assert_eq!(code(&b.run(&["create", "key", "--key", k])), 0);
    let o = b.run(&["rotate", "key", "--key", k, "--overlap-seconds", "0"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = b.run(&["end", "key", "--key", k]);
    assert!(code(&o) == 0 && key(&b)["oldest_usable"] == 2, "{}", text(&o));
    assert!(text(&o).contains("other nodes"), "what this node cannot know is said: {}", text(&o));
    // the ledger names a holder on a share that is not mounted now
    let ledger = std::fs::read_dir(b.dir.path().join("data/state/safe/keys")).unwrap().flatten().map(|e| e.path()).find(|p| p.extension().is_some_and(|x| x == "json")).unwrap();
    let mut rec: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&ledger).unwrap()).unwrap();
    rec["holders"] = serde_json::json!([b.dir.path().join("share/chain/data.enc.key")]);
    std::fs::write(&ledger, rec.to_string()).unwrap();
    let delete = |dry: &str| b.run(&["delete", "key", "--key", k, "--version", "1", "--ticket", "CHG-1", "--dry-run", dry]);
    for dry in ["true", "false"] {
        let o = delete(dry);
        assert!(code(&o) == 3 && text(&o).contains("data.enc.key") && text(&o).contains("cannot be read"), "{}", text(&o));
    }
    assert_eq!(key(&b)["oldest_kept"], 1, "nothing destroyed");
    // forgotten on purpose: then it goes
    let o = b.run(&["end", "key", "--key", k, "--forget-missing", "true"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = delete("false");
    assert!(code(&o) == 0 && key(&b)["oldest_kept"] == 2, "{}", text(&o));
}
