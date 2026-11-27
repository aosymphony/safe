//! ONE SECRET, THREE READERS, THE SAME BYTES — LIVE, against a real OpenBao
//! (a development server of this test in a rootless podman container):
//!
//! - prvd-conn's `vault:<connection>/<path>#<field>` (what `aoex prvd connect
//!   --credentials vault:…` writes as `<field>_ref`; the connection's
//!   `kv_mount`, default `secret`, is the mount), read by prvd itself:
//!   `aoex-prvd secret read` (safe, open, links no prvd crate);
//! - safe's own OpenBao driver with the equivalent canonical reference
//!   `safe://<bao backend>/<kv mount>/<path>#<field>`;
//! - safe's legacy path: the `vault:` spelling parsed by
//!   `SecretRef::parse_any` (`safe://<connection>/<path>#<field>`), its
//!   backend id resolved from the estate (`Backends::resolve`: the prvd
//!   `vault` connection, kind `vault-kv`) and read by safe-drv-prvd through
//!   the real `aoex-prvd secret read` (when that binary is found).
//!
//! Each field — a random token, text with blanks, umlauts and a trailing
//! newline, a number, a flag, a structure — on the default mount and on a
//! second KV v2 mount, is compared with what was written, by digest: no
//! value is printed. A field and a path that are not there fail in every
//! reader.
//!
//! Runs with AO_SAFE_LIVE=1 (or AO_PRVD_LIVE=1) where podman and curl are;
//! says SKIPPED otherwise. The image is quay.io/openbao/openbao 2.7.3 by
//! digest (pulled when absent). `aoex-prvd`: AO_TEST_PRVD_BIN, else in
//! this test's target (`<target>/debug/aoex-prvd`), else that leg says
//! SKIPPED. The container has a name of this test's process and is removed
//! by that exact name whatever happens.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use safe_core::config::{BackendConfig, Backends};
use safe_core::{AccessContext, AoPrincipal, Channel, SecretBackend, SecretRef};
use safe_drv_bao::BaoBackend;
use safe_drv_prvd::{Kind, PrvdBackend};

const IMAGE: &str = "quay.io/openbao/openbao@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b";

fn live() -> bool {
    ["AO_SAFE_LIVE", "AO_PRVD_LIVE"].iter().any(|k| std::env::var(k).is_ok_and(|v| v == "1"))
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// The container, removed by its exact name when the test ends.
struct Bao {
    name: String,
}

impl Drop for Bao {
    fn drop(&mut self) {
        let _ = Command::new("podman").args(["rm", "--force", &self.name]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
}

/// prvd's own read of a `vault:` reference: `aoex-prvd secret read` (the
/// value on its stdout, no newline added).
fn prvd_read(bin: &Path, home: &Path, vref: &str) -> Result<Vec<u8>, String> {
    let out = Command::new(bin).args(["secret", "read", vref]).env("AO_HOME", home).env_remove("AO_OUTPUT").env_remove("AO_MODE").stdin(Stdio::null()).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn private(p: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(p, text).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn random(n: usize) -> String {
    let mut b = vec![0u8; n];
    use std::io::Read;
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut b).unwrap();
    b.iter().map(|x| char::from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[(*x as usize) % 62])).collect()
}

/// `curl` against the server with the token header from a file (never an argument).
fn api(addr: &str, header: &Path, method: &str, path: &str, body: Option<&Path>) -> bool {
    let mut c = Command::new("curl");
    c.args(["-fsS", "-o", "/dev/null", "-H"]).arg(format!("@{}", header.display())).args(["-X", method]);
    if let Some(b) = body {
        c.arg("--data").arg(format!("@{}", b.display()));
    }
    c.arg(format!("{addr}/v1/{path}")).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

fn digest(b: &[u8]) -> u64 {
    // FNV-1a: enough to compare without printing; never shown either
    b.iter().fold(0xcbf29ce484222325u64, |h, x| (h ^ *x as u64).wrapping_mul(0x100000001b3))
}

fn ctx() -> AccessContext {
    AccessContext::new(AoPrincipal::service("wfen"), Channel::Worker, "parity test")
}

fn prvd_bin() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("AO_TEST_PRVD_BIN").map(PathBuf::from) {
        return p.is_file().then_some(p);
    }
    // the target this test was built in: an ancestor of its executable
    // (`<target>/debug/deps/…`, `<target>/debug/build/<crate>/…/out/…`), or CARGO_TARGET_DIR
    let exe = std::env::current_exe().ok()?;
    let mut places: Vec<PathBuf> = exe.ancestors().skip(1).map(|a| a.join("aoex-prvd")).collect();
    places.extend(std::env::var_os("CARGO_TARGET_DIR").map(|t| PathBuf::from(t).join("debug/aoex-prvd")));
    places.into_iter().find(|p| p.is_file())
}

#[test]
fn a_vault_reference_reads_the_same_bytes_through_prvd_and_through_safe() {
    if !live() {
        eprintln!("SKIPPED: live — set AO_SAFE_LIVE=1 on a host with podman and curl");
        return;
    }
    if !have("podman") || !have("curl") {
        eprintln!("SKIPPED: podman or curl is not installed");
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let s = d.path().join("private");
    std::fs::create_dir_all(&s).unwrap();
    let token = random(32);
    private(&s.join("token"), &format!("{token}\n"));
    private(&s.join("bao.env"), &format!("BAO_DEV_ROOT_TOKEN_ID={token}\n"));
    private(&s.join("header"), &format!("X-Vault-Token: {token}\n"));

    let bao = Bao { name: format!("ao-safe-parity-{}", std::process::id()) };
    let run = Command::new("podman")
        .args(["run", "--detach", "--name", &bao.name, "--env-file"])
        .arg(s.join("bao.env"))
        // no host port named: podman takes one from the kernel and holds it
        // (`podman port` names it) — a port picked by binding and dropping
        // a listener is anyone's until podman publishes it
        .args(["--publish", "127.0.0.1::8200/tcp", IMAGE, "server", "-dev", "-dev-listen-address=0.0.0.0:8200"])
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(run.success(), "podman run of the OpenBao dev server failed");
    let published = Command::new("podman").args(["port", &bao.name, "8200/tcp"]).stderr(Stdio::null()).output().unwrap();
    let published = String::from_utf8_lossy(&published.stdout);
    let port: u16 = published.lines().find_map(|l| l.trim().rsplit(':').next()?.parse().ok()).unwrap_or_else(|| panic!("podman port names no host port: {published:?}"));
    let addr = format!("http://127.0.0.1:{port}");
    let up = (0..60).any(|_| {
        let ok = Command::new("curl").args(["-fsS", "-o", "/dev/null", &format!("{addr}/v1/sys/health")]).stderr(Stdio::null()).status().is_ok_and(|s| s.success());
        if !ok {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        ok
    });
    assert!(up, "the OpenBao dev server did not answer in 60 s");
    let header = s.join("header");
    // a second KV v2 mount beside the dev server's `secret/`
    private(&s.join("mount.json"), r#"{"type":"kv","options":{"version":"2"}}"#);
    assert!(api(&addr, &header, "POST", "sys/mounts/kv", Some(&s.join("mount.json"))), "enable kv/");

    // the values, as JSON values of the secret's data
    let fields: Vec<(&str, serde_json::Value)> = vec![
        ("client_secret", serde_json::Value::String(random(40))),
        ("phrase", serde_json::Value::String(format!("Grüße aus Köln — {} \n", random(8)))),
        ("port", serde_json::json!(5432)),
        ("enabled", serde_json::json!(true)),
        ("shape", serde_json::json!({"a": 1, "b": [true, "x"]})),
    ];
    let data: serde_json::Map<String, serde_json::Value> = fields.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    private(&s.join("put.json"), &serde_json::json!({ "data": data }).to_string());
    for mount in ["secret", "kv"] {
        assert!(api(&addr, &header, "POST", &format!("{mount}/data/ao/sso"), Some(&s.join("put.json"))), "write {mount}/ao/sso");
    }
    // what each reader must give: a text field's bytes, any other field's JSON text
    let wanted = |v: &serde_json::Value| -> Vec<u8> {
        match v {
            serde_json::Value::String(t) => t.as_bytes().to_vec(),
            other => serde_json::to_vec(other).unwrap(),
        }
    };

    // THE ESTATE: prvd's vault connections (the default mount, and kv/), safe's bao backend
    let home = d.path().join("appl");
    let vdir = home.join("config/connections/vault");
    std::fs::create_dir_all(&vdir).unwrap();
    let tf = s.join("token").display().to_string();
    std::fs::write(vdir.join("main.yaml"), format!("address: {addr}\ntoken_file: {tf}\n")).unwrap();
    std::fs::write(vdir.join("kvconn.yaml"), format!("address: {addr}\nkv_mount: kv\ntoken_file: {tf}\n")).unwrap();
    std::fs::create_dir_all(home.join("config/safe")).unwrap();
    std::fs::write(home.join("config/safe/backends.yaml"), format!("backends:\n  bao:\n    kind: bao\n    address: {addr}\n    token_file: {tf}\n")).unwrap();
    std::env::set_var("AO_HOME", &home);
    std::env::remove_var("AO_CONNECTIONS_DIR");

    let backends = Backends::load(&home.join("config/safe"), Some(&home)).unwrap();
    let cfg: BackendConfig = serde_yaml::from_str(&format!("kind: bao\naddress: {addr}\ntoken_file: {tf}\n")).unwrap();
    let bao_drv = BaoBackend::open("bao", &cfg).unwrap();
    let prvd = prvd_bin();
    if prvd.is_none() {
        eprintln!("SKIPPED (two legs): no aoex-prvd beside this target or in AO_TEST_PRVD_BIN — prvd's own read and safe's legacy vault-kv path are not read");
    }
    if let Some(p) = &prvd {
        std::env::set_var("AO_PRVD_BIN", p);
    }
    let legacy: Arc<dyn SecretBackend> = Arc::new(PrvdBackend::new("main", Kind::VaultKv));
    let legacy_kv: Arc<dyn SecretBackend> = Arc::new(PrvdBackend::new("kvconn", Kind::VaultKv));

    let mut compared = 0;
    for (conn, mount, legacy_drv) in [("main", "secret", &legacy), ("kvconn", "kv", &legacy_kv)] {
        for (field, value) in &fields {
            let want = digest(&wanted(value));
            let vref = format!("vault:{conn}/ao/sso#{field}");
            let sref = format!("safe://bao/{mount}/ao/sso#{field}");
            // 1. prvd-conn, through prvd's own binary
            if let Some(p) = &prvd {
                let a = prvd_read(p, &home, &vref).unwrap_or_else(|e| panic!("prvd-conn {vref}: {e}"));
                assert_eq!(digest(&a), want, "prvd-conn's {vref} is not what was written");
            }
            // 2. safe's OpenBao driver, the canonical reference
            let b = pollster::block_on(bao_drv.get(&SecretRef::parse(&sref).unwrap(), &ctx())).unwrap_or_else(|e| panic!("safe {sref}: {e}"));
            assert_eq!(digest(b.expose()), want, "safe's {sref} is not what was written");
            // 3. safe's legacy path: the vault: spelling, its backend resolved from the estate
            let r = SecretRef::parse_any(&vref).unwrap();
            assert_eq!(r.canonical(), format!("safe://{conn}/ao/sso#{field}"), "the legacy spelling maps onto safe://<connection>/<path>#<field>");
            let resolved = backends.resolve(r.backend()).unwrap();
            assert_eq!(resolved.kind, "vault-kv", "a backend id that is a prvd vault connection is that connection's KV v2 store");
            if prvd.is_some() {
                let c = pollster::block_on(legacy_drv.get(&r, &ctx())).unwrap_or_else(|e| panic!("safe (vault-kv) {vref}: {e}"));
                assert_eq!(digest(c.expose()), want, "safe's legacy {vref} is not what was written");
            }
            compared += 1;
        }
        // what is not there fails in every reader
        for missing in [format!("vault:{conn}/ao/sso#nope"), format!("vault:{conn}/ao/none#client_secret")] {
            if let Some(p) = &prvd {
                assert!(prvd_read(p, &home, &missing).is_err(), "prvd-conn read {missing}");
            }
            let canon = missing.replacen(&format!("vault:{conn}/"), &format!("safe://bao/{mount}/"), 1);
            assert!(pollster::block_on(bao_drv.get(&SecretRef::parse(&canon).unwrap(), &ctx())).is_err(), "safe read {canon}");
            if prvd.is_some() {
                assert!(pollster::block_on(legacy_drv.get(&SecretRef::parse_any(&missing).unwrap(), &ctx())).is_err(), "safe (vault-kv) read {missing}");
            }
        }
    }
    assert_eq!(compared, 10);
    // no value of the secret in a file of the estate
    for (_, v) in &fields {
        if let serde_json::Value::String(t) = v {
            for f in walk(&home) {
                let text = std::fs::read(&f).unwrap_or_default();
                assert!(!text.windows(t.len()).any(|w| w == t.as_bytes()), "a value is in {}", f.display());
            }
        }
    }
    drop(bao);
}

fn walk(d: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}
