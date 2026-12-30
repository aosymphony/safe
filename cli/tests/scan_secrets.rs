//! `aoex safe scan secrets` through the binary over a tree of this test: a
//! literal password in a YAML file is found (file, line, rule, length; never
//! the value; exit 1), a reference and a reviewed fake pass, a text file is
//! read only with `--all-files`, a clean file is exit 0.

use std::process::Command;

const VALUE: &str = "Xk9#mPq2Lw8vRt5zNa";

fn scan(dir: &std::path::Path, args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_aoex-safe"))
        .args(["scan", "secrets"])
        .args(args)
        .env("HOME", dir)
        .env("AO_HOME", dir.join("appl"))
        .env("AO_DATA", dir.join("data"))
        .env_remove("AO_SAFE_CONFIG_DIR")
        .output()
        .unwrap();
    (o.status.code().unwrap_or(-1), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

#[test]
fn scan_secrets_finds_a_literal_and_never_prints_it() {
    let d = tempfile::tempdir().unwrap();
    let tree = d.path().join("tree");
    std::fs::create_dir_all(tree.join("conf")).unwrap();
    std::fs::write(tree.join("conf/app.yaml"), format!("db:\n  password: \"{VALUE}\"\n  user: app\n")).unwrap();
    std::fs::write(tree.join("conf/ok.toml"), "token = \"safe://bao/kv/app#token\"\nsecret = \"Qz7!rT4wYp1mKs8dVb\"  # safe-scan: allow a reviewed fake\n").unwrap();
    std::fs::write(tree.join("notes.txt"), format!("password: {VALUE}\n")).unwrap();
    let t = tree.to_str().unwrap();

    let (rc, out) = scan(d.path(), &["--path", t]);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("conf/app.yaml:2 secret-key: password (18 characters)"), "{out}");
    assert!(out.contains("1 finding(s)") && !out.contains(VALUE) && !out.contains("Qz7!"), "{out}");

    let (rc, out) = scan(d.path(), &["--path", t, "--all-files", "true", "--output", "json"]);
    assert_eq!(rc, 1, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let mut f: Vec<(String, u64)> = v["findings"].as_array().unwrap().iter().map(|x| (x["file"].as_str().unwrap().to_string(), x["line"].as_u64().unwrap())).collect();
    f.sort();
    assert_eq!(f, vec![("conf/app.yaml".to_string(), 2), ("notes.txt".to_string(), 1)]);
    assert!(!out.contains(VALUE));

    let (rc, out) = scan(d.path(), &["--path", tree.join("conf/ok.toml").to_str().unwrap()]);
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("0 finding(s)"), "{out}");
}

// tests: scan secrets
#[test]
fn what_could_not_be_read_is_named_and_is_no_clean_scan() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let tree = d.path().join("tree");
    let closed = tree.join("closed");
    std::fs::create_dir_all(&closed).unwrap();
    std::fs::write(tree.join("ok.yaml"), "user: app\n").unwrap();
    std::fs::write(closed.join("app.yaml"), format!("password: \"{VALUE}\"\n")).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&closed).is_ok() {
        eprintln!("this account reads every folder — nothing to test here");
        return;
    }
    let t = tree.to_str().unwrap();
    let text = scan(d.path(), &["--path", t]);
    let json = scan(d.path(), &["--path", t, "--output", "json"]);
    let doc = scan(d.path(), &["--path", t, "--source", "s1", "--output", "findings"]);
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(text.0 == 1 && text.1.contains("not scanned: closed:"), "{text:?}");
    assert!(json.0 == 1 && json.1.contains("left_out"), "{json:?}");
    assert!(doc.1.contains("closed: "), "the reader's document names the folder: {doc:?}");
}
