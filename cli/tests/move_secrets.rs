//! `aoex safe move secrets` through the binary, against the STAND-IN OpenBao
//! of specs/example/fixtures/openbao-stand-in.py (python3; where there is
//! none the test says so and passes). The same journey against a real
//! three-member OpenBao cluster: op/ao fleet/nodes/install/openbao/openbao-rehearsal.sh.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

struct Estate {
    dir: tempfile::TempDir,
    server: Child,
}

impl Drop for Estate {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

fn put(p: &Path, text: &str, mode: u32) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

const VALUE: &str = "mv-value-loader-7";

impl Estate {
    fn start() -> Option<Estate> {
        if Command::new("python3").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| !s.success()).unwrap_or(true) {
            eprintln!("no python3 here — the stand-in OpenBao cannot run; skipped");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let b = dir.path().join("bao");
        std::fs::create_dir_all(&b).unwrap();
        put(&b.join("role-id"), "role-7\n", 0o600);
        put(&b.join("secret-id"), "sid-stand-in-1\n", 0o600);
        std::fs::write(b.join("kv.json"), "{}").unwrap();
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
        let home = dir.path().join("home");
        put(&home.join("config/safe/backends.yaml"), &format!("backends:\n  bao:\n    kind: bao\n    address: {url}\n    role_id_file: {d}/role-id\n    secret_id_file: {d}/secret-id\n", d = b.display()), 0o640);
        put(&home.join("config/safe/policy.yaml"), "policy:\n  - refs: \"safe://bao/kv/ao/*\"\n    operations: [probe, store, list]\n", 0o640);
        put(&home.join("config/secrets/db-loader"), &format!("{VALUE}\n"), 0o600);
        put(&home.join("config/wfen/credentials/db-loader.yaml"), &format!("name: db-loader\ndescription: the loader's password\nref: file:{}\n", home.join("config/secrets/db-loader").display()), 0o640);
        put(&home.join("config/connections/s3/archive.yaml"), "endpoint: https://s3.example.net\nsecret_key_file: /etc/s3/secret\n", 0o640);
        put(&dir.path().join("data/ao/service/wfen.key"), "svc-key-not-moved\n", 0o600);
        // the consumer: a fake `aoex` whose `wfen test credential` reads the credential file as the engine would
        put(
            &dir.path().join("bin/aoex-ok"),
            "#!/bin/sh\n[ \"$1 $2 $3 $4\" = 'wfen test credential db-loader' ] || exit 2\ngrep -q '^ref: safe://bao/kv/ao/wfen/credentials/db-loader#value$' \"$AO_HOME/config/wfen/credentials/db-loader.yaml\"\n",
            0o755,
        );
        put(&dir.path().join("bin/aoex-old"), "#!/bin/sh\necho 'aoex wfen: the bao driver is not built yet' >&2\nexit 2\n", 0o755);
        Some(Estate { dir, server })
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn run(&self, args: &[&str], consumer: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_aoex-safe"))
            .args(args)
            .env("AO_HOME", self.home())
            .env("AO_DATA", self.dir.path().join("data"))
            .env("AO_AOEX_BIN", self.dir.path().join("bin").join(consumer))
            .env_remove("AO_SAFE_CONFIG_DIR")
            .env_remove("AO_RUN_ID")
            .env_remove("AO_DRY_RUN")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn cred(&self) -> String {
        std::fs::read_to_string(self.home().join("config/wfen/credentials/db-loader.yaml")).unwrap()
    }

    fn everything(&self) -> String {
        fn walk(p: &Path, out: &mut String) {
            for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else {
                    out.push_str(&String::from_utf8_lossy(&std::fs::read(&p).unwrap_or_default()));
                }
            }
        }
        let mut s = String::new();
        walk(&self.dir.path().join("data/state"), &mut s);
        s
    }
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn file_secrets_move_into_the_store_are_verified_removed_and_moved_back_without_a_value_shown() {
    let Some(e) = Estate::start() else { return };
    let src = e.home().join("config/secrets/db-loader");
    let before = e.cred();

    // the dry run: every move and every line, every held one — nothing changes
    let o = e.run(&["move", "secrets", "--dry-run"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("DRY RUN: nothing changed — 1 to move"), "{t}");
    assert!(t.contains("would move") && t.contains("- ref: file:") && t.contains("+ ref: safe://bao/kv/ao/wfen/credentials/db-loader#value"), "{t}");
    assert!(t.contains("held") && t.contains("connection-secret") && t.contains("service-key"), "{t}");
    assert!(t.contains("break-glass material stays outside the store"), "{t}");
    assert_eq!(e.cred(), before);
    assert!(!e.dir.path().join("data/state/safe/moves").exists(), "a dry run keeps no journal");

    // a consumer that cannot read the reference: the line is put back, the run fails
    let o = e.run(&["move", "secrets"], "aoex-old");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(1), "{t}");
    assert!(t.contains("the consumer cannot read it") && t.contains("the line is put back"), "{t}");
    assert_eq!(e.cred(), before, "the line is the old one again");

    // the move: stored, read back, the line rewritten, the consumer reads it; the old file stays
    let o = e.run(&["move", "secrets", "--kind", "wfen-credential"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("1 moved, 0 failed"), "{t}");
    assert!(e.cred().contains("ref: safe://bao/kv/ao/wfen/credentials/db-loader#value\n"), "{}", e.cred());
    assert!(src.exists(), "the old file stays until --remove-old");
    // a second run finds it moved
    let t = text(&e.run(&["move", "secrets", "--kind", "wfen-credential", "--dry-run"], "aoex-ok"));
    assert!(t.contains("moved already") && t.contains("0 to move, 0 held, 0 stay outside, 1 moved already"), "{t}");

    // the second pass: the store holds exactly the file's value → removed
    let t = text(&e.run(&["move", "secrets", "--remove-old", "--dry-run"], "aoex-ok"));
    assert!(t.contains("would remove"), "{t}");
    assert!(src.exists());
    let o = e.run(&["move", "secrets", "--remove-old"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(!src.exists(), "the old file is removed");

    // back: the line again, the file again (from the store, 0600)
    let t = text(&e.run(&["move", "secrets", "--back", "--dry-run"], "aoex-ok"));
    assert!(t.contains("would put back") && t.contains("written again from the store"), "{t}");
    let o = e.run(&["move", "secrets", "--back"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(e.cred(), before);
    assert_eq!(std::fs::read_to_string(&src).unwrap(), format!("{VALUE}\n"));
    assert_eq!(std::fs::metadata(&src).unwrap().permissions().mode() & 0o777, 0o600);
    let t = text(&e.run(&["move", "secrets", "--back"], "aoex-ok"));
    assert!(t.contains("nothing to do"), "{t}");

    // never a value: not in the journals, not in the audit
    let all = e.everything();
    assert!(all.contains("move secrets"), "the audit records the moves");
    assert!(!all.contains(VALUE), "a value in the journal or the audit");
}

#[test]
fn a_move_the_policy_refuses_changes_nothing() {
    let Some(e) = Estate::start() else { return };
    let before = e.cred();
    let o = e.run(&["move", "secrets", "--to", "safe://bao/kv/closed"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(3), "{t}");
    assert!(t.contains("refused") && t.contains("needs store on safe://bao/kv/closed/"), "{t}");
    assert_eq!(e.cred(), before);
    let o = e.run(&["move", "secrets", "--back", "--remove-old"], "aoex-ok");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let o = e.run(&["move", "secrets", "--kind", "nope"], "aoex-ok");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}
