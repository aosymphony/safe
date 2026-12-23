//! `aoex safe check store`, end to end through the binary — against the
//! STAND-IN of specs/example/fixtures/openbao-stand-in.py, which answers
//! the posture reads from recorded answers of OpenBao's API (posture.json)
//! and refuses what the recording does not name (python3; where there is
//! none the tests say so and pass). Partial until a recorded run against a
//! real OpenBao: specs/test/e2e/openbao-posture-e2e.sh.

use std::path::Path;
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

/// What a badly kept OpenBao answers (the shapes of OpenBao 2.x).
const RECORDED: &str = r#"{
  "sys/seal-status": {"type": "shamir", "initialized": true, "sealed": false, "t": 3, "n": 5, "version": "2.7.3", "recovery_seal": false},
  "sys/audit": {"request_id": "r1", "data": {}},
  "sys/config/state/sanitized": {"data": {"listeners": [{"type": "tcp", "config": {"address": "0.0.0.0:8200", "tls_disable": true}}]}},
  "sys/policies/acl": {"data": {"keys": ["admin", "ao", "default", "root"]}},
  "sys/policies/acl/admin": {"data": {"name": "admin", "policy": "path \"*\" {\n  capabilities = [\"create\", \"read\", \"update\", \"delete\", \"list\", \"sudo\"]\n}\n"}},
  "sys/policies/acl/ao": {"data": {"name": "ao", "policy": "path \"kv/data/ao/*\" { capabilities = [\"read\"] }\npath \"kv/metadata/ao/*\" { capabilities = [\"read\", \"list\"] }\n"}},
  "sys/policies/acl/default": {"data": {"name": "default", "policy": "path \"auth/token/lookup-self\" { capabilities = [\"read\"] }\npath \"cubbyhole/*\" { capabilities = [\"create\", \"read\", \"update\", \"delete\", \"list\"] }\n"}},
  "auth/token/accessors": {"data": {"keys": ["acc-root-1", "acc-svc-2"]}},
  "auth/token/lookup-accessor/acc-root-1": {"data": {"accessor": "acc-root-1", "creation_time": 1764547200, "display_name": "root", "expire_time": null, "id": "", "policies": ["root"], "ttl": 0}},
  "auth/token/lookup-accessor/acc-svc-2": {"data": {"accessor": "acc-svc-2", "creation_time": 1797000000, "display_name": "approle", "expire_time": "2027-01-01T00:00:00Z", "id": "", "policies": ["ao", "default"], "ttl": 600}},
  "kek/keys/old-files": {"data": {"type": "aes256-gcm96", "exportable": true, "allow_plaintext_backup": false, "deletion_allowed": false, "latest_version": 2, "min_decryption_version": 1, "min_encryption_version": 0, "keys": {"1": 1600000000, "2": 1700000000}}}
}"#;

impl Bao {
    /// The stand-in with `recorded` as its posture answers (`None`: none —
    /// every posture read is refused), an estate with the backends `bao`
    /// (AppRole) and `baotok` (a token), and a policy that opens the
    /// posture of `baotok` and the names below kv/ao and kek.
    fn start(recorded: Option<&str>) -> Option<Bao> {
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
        // seeded secrets are written 2026-01-01 by the stand-in
        std::fs::write(b.join("kv.json"), r#"{"ao/app/db": {"password": "kv-value-41", "username": "svc-ao"}, "ao/net/sw1": {"community": "kv-value-43"}, "other/hr": {"password": "kv-value-44"}}"#).unwrap();
        if let Some(r) = recorded {
            std::fs::write(b.join("posture.json"), r).unwrap();
        }
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../specs/example/fixtures/openbao-stand-in.py");
        let server = Command::new("python3").arg(&fixture).arg("serve").arg(&b).args(["--ttl", "120"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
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
            format!("backends:\n  bao:\n    kind: bao\n    address: {url}\n    role_id_file: {d}/role-id\n    secret_id_file: {d}/secret-id\n    kv_mounts: [kv]\n    key_mounts: [kek]\n  baotok:\n    kind: bao\n    address: {url}\n    token_file: {d}/token\n    kv_mounts: [kv]\n    key_mounts: [kek]\n", d = b.display()),
        )
        .unwrap();
        std::fs::write(
            cfg.join("policy.yaml"),
            "policy:\n  - refs: \"safe://baotok/sys/posture\"\n    operations: [list]\n  - refs: \"safe://baotok/kv/ao/*\"\n    operations: [list, probe, store]\n  - refs: \"safe://baotok/kek/*\"\n    operations: [list]\n  - refs: \"safe://approle/sys/posture\"\n    operations: [list]\n",
        )
        .unwrap();
        Some(Bao { dir, server })
    }

    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_aoex-safe"));
        c.env("AO_SAFE_CONFIG_DIR", self.dir.path().join("cfg"))
            .env("AO_DATA", self.dir.path().join("data"))
            .env("AO_HOME", self.dir.path().join("home"))
            .env_remove("AO_RUN_ID")
            .env_remove("AO_DRY_RUN")
            .env_remove("AO_TENANT");
        for k in ["AO_SAFE_POSTURE_SECRET_MAX_AGE", "AO_SAFE_POSTURE_KEY_MAX_AGE", "AO_SAFE_POSTURE_KEY_OVERLAP_MAX", "AO_SAFE_POSTURE_SEAL", "AO_SAFE_POSTURE_MAX_SECRETS"] {
            c.env_remove(k);
        }
        c.envs(env.iter().copied()).args(args).stdin(Stdio::null()).output().unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_env(args, &[])
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("data/state/safe/audit.jsonl")).unwrap_or_default()
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// No value of the store and no login of AO in what a command printed or recorded.
fn nothing_secret(b: &Bao, shown: &str) {
    let audit = b.audit();
    for v in ["kv-value-41", "kv-value-43", "kv-value-44", "tok-stand-in-1", "sid-stand-in-1"] {
        assert!(!shown.contains(v), "{v} in the output:\n{shown}");
        assert!(!audit.contains(v), "{v} in the audit");
    }
}

// tests: check store
#[test]
fn a_badly_kept_store_is_findings_with_their_fixes_and_no_value_is_opened() {
    let Some(b) = Bao::start(Some(RECORDED)) else { return };
    let o = b.run(&["check", "store", "--backend", "baotok"]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(1), "{t}");
    assert!(t.contains("baotok (bao) http://127.0.0.1:") && t.contains("OpenBao 2.7.3, seal shamir"), "{t}");
    for (word, rule) in [
        ("ok", "store-seal"),
        ("FINDING  medium", "store-tls-off"),
        ("FINDING  high", "store-listener-tls-off"),
        ("FINDING  high", "store-audit-off"),
        ("ok", "store-login-root"),
        ("FINDING  high", "store-root-token"),
        ("FINDING  critical", "policy-too-broad"),
        ("FINDING  medium", "key-not-rotated"),
        ("FINDING  medium", "key-old-versions-open"),
        ("FINDING  high", "key-exportable"),
        ("FINDING  medium", "secret-not-rotated"),
    ] {
        assert!(t.lines().any(|l| l.trim_start().starts_with(word) && l.contains(rule)), "{word} {rule} in:\n{t}");
    }
    assert!(t.contains("policy/admin: the policy `admin` grants every path") && t.contains("1 root token(s) alive: `root` (made 2025-12-01, never ends)"), "{t}");
    assert!(t.contains("kv/ao/app/db: version 1, the current one, was written 2026-01-01") && t.contains("fix: aoex safe rotate secret --secret safe://baotok/kv/ao/app/db"), "{t}");
    assert!(t.contains("fix: aoex safe end key --key safe://baotok/kek/old-files"), "{t}");
    // AO's policy opens kv/ao only: the secret below kv/other is counted, never named
    assert!(!t.contains("other/hr") && t.contains("1 secret(s) not judged — AO's policy does not allow `list`"), "{t}");
    assert!(t.contains("2 policies without a too broad path"), "{t}");
    assert!(!t.contains("acc-root-1"), "no accessor is shown");
    nothing_secret(&b, &t);
    // one line of the audit, and the stand-in was never asked for a value
    let audit = b.audit();
    assert!(audit.contains("safe://baotok/sys/posture") && audit.contains("check store (backend, access, keys, secrets)") && audit.contains("metadata only"), "{audit}");
}

// tests: check store
#[test]
fn the_readers_document_and_the_json_name_the_same_findings() {
    let Some(b) = Bao::start(Some(RECORDED)) else { return };
    let o = b.run(&["check", "store", "--backend", "baotok", "--output", "findings"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((doc["schema"].as_str(), doc["state"].as_str()), (Some("safe-store-posture/1"), Some("read")));
    let ids: Vec<&str> = doc["value"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap()).collect();
    for id in ["store-audit-off.baotok", "store-root-token.baotok", "policy-too-broad.baotok.policy-admin", "key-exportable.baotok.kek-old-files", "secret-not-rotated.baotok.kv-ao-app-db", "secret-not-rotated.baotok.kv-ao-net-sw1"] {
        assert!(ids.contains(&id), "{id} in {ids:?}");
    }
    // the secrets group holds an unknown (a name AO's policy hides): not read whole
    assert_eq!(doc["read"], serde_json::json!(["store@baotok/backend", "store@baotok/access", "store@baotok/keys"]));
    assert!(doc["value"].as_array().unwrap().iter().all(|f| f["node"] == "estate" && f["source"].as_str().unwrap().starts_with("store@baotok/")));
    let o = b.run(&["check", "store", "--backend", "baotok", "--scope", "keys", "--output", "json"]);
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let rules: Vec<&str> = j["backends"][0]["checks"].as_array().unwrap().iter().map(|c| c["rule"].as_str().unwrap()).collect();
    assert_eq!(rules, ["key-not-rotated", "key-old-versions-open", "key-exportable"], "--scope keys reads the keys only");
    assert_eq!((j["findings"].as_u64(), j["settings"]["safe.posture.key-max-age"].as_str()), (Some(3), Some("365d")));
    nothing_secret(&b, &format!("{}{}", String::from_utf8_lossy(&o.stdout), doc));
}

// tests: check store
#[test]
fn what_openbao_refuses_to_the_login_is_unknown_with_the_reason_never_fine() {
    // no recording: every posture read is refused (403), as to a least-privilege login
    let Some(b) = Bao::start(None) else { return };
    let o = b.run_env(&["check", "store", "--backend", "baotok"], &[("AO_SAFE_POSTURE_SECRET_MAX_AGE", "off"), ("AO_SAFE_POSTURE_KEY_MAX_AGE", "off")]);
    let t = text(&o);
    // unknowns alone (and the clear-text loopback) — the clear text is a finding
    assert_eq!(o.status.code(), Some(1), "{t}");
    for rule in ["store-audit-off", "store-listener-tls-off", "store-root-token", "policy-too-broad"] {
        let line = t.lines().find(|l| l.contains(rule)).unwrap_or_else(|| panic!("{rule} in:\n{t}"));
        assert!(line.trim_start().starts_with("UNKNOWN") && line.contains("not read: permission denied on") && line.contains("the OpenBao policy of AO's login does not allow it"), "{line}");
    }
    assert!(t.lines().any(|l| l.contains("store-audit-off") && l.contains("(read, sudo)")), "{t}");
    // the stand-in names no seal type: unknown, not fine
    assert!(t.lines().any(|l| l.trim_start().starts_with("UNKNOWN") && l.contains("store-seal")), "{t}");
    assert!(!t.lines().any(|l| l.trim_start().starts_with("ok") && (l.contains("store-audit-off") || l.contains("store-root-token"))), "{t}");
    // the readers' document: unknowns are findings of the kind unread, their groups not read whole
    let o = b.run_env(&["check", "store", "--backend", "baotok", "--output", "findings"], &[("AO_SAFE_POSTURE_SECRET_MAX_AGE", "off")]);
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let unread: Vec<&str> = doc["value"].as_array().unwrap().iter().filter(|f| f["kind"] == "unread").map(|f| f["id"].as_str().unwrap()).collect();
    assert!(unread.contains(&"store-audit-off.baotok") && unread.contains(&"store-root-token.baotok"), "{unread:?}");
    assert!(doc["value"].as_array().unwrap().iter().filter(|f| f["kind"] == "unread").all(|f| f["severity"] == "unknown"));
    // the secrets were switched off: not read, so not read whole
    assert_eq!(doc["read"], serde_json::json!(["store@baotok/keys"]));
    nothing_secret(&b, &t);
}

// tests: check store
#[test]
fn aos_policy_gates_the_reading_and_usage_errors_are_named() {
    let Some(b) = Bao::start(Some(RECORDED)) else { return };
    // no rule opens the posture of `bao`
    let o = b.run(&["check", "store", "--backend", "bao"]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(3), "{t}");
    assert!(t.contains("UNKNOWN") && t.contains("store-posture"), "{t}");
    assert!(b.audit().lines().any(|l| l.contains("safe://bao/sys/posture") && l.contains("\"denied\"")), "{}", b.audit());
    // every backend: the refused one is unknown, the open one is read; exit 3
    let o = b.run(&["check", "store", "--output", "findings"]);
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(doc["value"].as_array().unwrap().iter().any(|f| f["id"] == "store-unread.bao" && f["kind"] == "unread"));
    assert!(doc["value"].as_array().unwrap().iter().any(|f| f["id"] == "store-audit-off.baotok"));
    // usage
    let o = b.run(&["check", "store", "--backend", "env"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("kind env") && text(&o).contains("kind bao"));
    let o = b.run_env(&["check", "store", "--backend", "baotok"], &[("AO_SAFE_POSTURE_KEY_MAX_AGE", "yearly")]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("safe.posture.key-max-age: `yearly` is no time"));
    let o = b.run(&["check", "store", "--scope", "everything"]);
    assert_eq!(o.status.code(), Some(2));
}

// tests: check store
#[test]
fn an_approle_login_made_for_the_reading_is_ended_and_a_sealed_store_answers_nothing() {
    let Some(b) = Bao::start(Some(RECORDED)) else { return };
    let cfg = b.dir.path().join("cfg/backends.yaml");
    let text_cfg = std::fs::read_to_string(&cfg).unwrap().replace("  bao:\n", "  approle:\n");
    std::fs::write(&cfg, text_cfg).unwrap();
    let o = b.run(&["check", "store", "--backend", "approle", "--scope", "backend"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let state: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(b.dir.path().join("bao/state.json")).unwrap()).unwrap();
    assert_eq!(state["tokens"], 0, "the command's own login is revoked");
    assert!(b.audit().contains("the command's own approle login"), "{}", b.audit());
    // sealed: the seal status answers (a finding), everything else is unknown
    std::fs::write(b.dir.path().join("bao/sealed"), "").unwrap();
    let o = b.run(&["check", "store", "--backend", "approle"]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(1), "{t}");
    assert!(t.lines().any(|l| l.contains("FINDING  high") && l.contains("store-sealed")), "{t}");
    assert!(t.lines().any(|l| l.trim_start().starts_with("UNKNOWN") && l.contains("store-audit-off")), "{t}");
    nothing_secret(&b, &t);
}
