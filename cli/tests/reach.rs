//! `aoex safe trace secret`, end to end through the binary.
//!
//! THE KEYS are made by this test at its start (ssh-keygen, openssl) in its
//! own scratch directory and are gone with it — no private key of anything
//! is kept in the repository. The fingerprints the command prints are
//! compared with what `ssh-keygen -lf` and `openssl` say of the same keys.
//! THE STORE is the stand-in of specs/example/fixtures/openbao-stand-in.py
//! (python3). Where a tool is not there the tests say so and pass. Partial
//! until a recorded run against real accounts and a real OpenBao.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

fn have(tool: &str, arg: &str) -> bool {
    Command::new(tool).arg(arg).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

fn sh(dir: &Path, line: &str) -> String {
    let o = Command::new("sh").arg("-c").arg(line).current_dir(dir).stdin(Stdio::null()).output().unwrap();
    assert!(o.status.success(), "{line}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// A scratch estate: its configuration, its data, and the settings of the
/// command pointed into the scratch (never at this machine's accounts).
struct Estate {
    dir: tempfile::TempDir,
}

impl Estate {
    fn new() -> Estate {
        let dir = tempfile::tempdir().unwrap();
        for d in ["cfg", "data", "home", "tree/conf", "tree/keys", "certs", "accounts/ops/.ssh"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        std::fs::write(dir.path().join("passwd"), format!("ops:x:1000:1000::{}:/bin/bash\n", dir.path().join("accounts/ops").display())).unwrap();
        Estate { dir }
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_aoex-safe"));
        c.env("AO_SAFE_CONFIG_DIR", self.p("cfg")).env("AO_DATA", self.p("data")).env("AO_HOME", self.p("home")).env("HOME", self.p("home")).env_remove("AO_RUN_ID").env_remove("AO_DRY_RUN").env_remove("AO_TENANT");
        for k in ["AO_SAFE_REACH_SSH_FINGERPRINTS_FILE", "AO_SAFE_REACH_CERTIFICATES", "AO_SAFE_REACH_MAX_SECRETS", "AO_SAFE_REACH_MIN_LENGTH"] {
            c.env_remove(k);
        }
        c.env("AO_SAFE_REACH_ACCOUNTS_FILE", self.p("passwd"));
        c.envs(env.iter().copied()).args(["trace", "secret"]).args(args).stdin(Stdio::null()).output().unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_env(args, &[])
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.p("data/state/safe/audit.jsonl")).unwrap_or_default()
    }

    /// The lines of a key file that are key material (not the BEGIN/END).
    fn material(&self, rel: &str) -> Vec<String> {
        std::fs::read_to_string(self.p(rel)).unwrap().lines().map(str::trim).filter(|l| l.len() >= 24 && !l.starts_with("-----")).map(str::to_string).collect()
    }
}

/// No line of a private key in what a command printed or recorded.
fn no_key_material(e: &Estate, shown: &str, files: &[&str]) {
    let audit = e.audit();
    for f in files {
        let lines = e.material(f);
        assert!(!lines.is_empty(), "{f} holds key material");
        for l in lines {
            assert!(!shown.contains(&l), "a line of {f} in the output:\n{shown}");
            assert!(!audit.contains(&l), "a line of {f} in the audit");
        }
    }
}

// tests: trace secret
#[test]
fn a_found_private_key_opens_accounts_and_is_the_key_of_a_certificate() {
    if !have("ssh-keygen", "-?") || !have("openssl", "version") {
        eprintln!("no ssh-keygen or no openssl here — the keys of this test cannot be made; skipped");
        return;
    }
    let e = Estate::new();
    let d = e.dir.path();
    // THE KEYS OF THIS RUN: an OpenSSH key, an EC key (SEC1), an RSA key (PKCS#8) with its certificate
    sh(d, "ssh-keygen -q -t ed25519 -N '' -C made-by-the-test -f tree/keys/id_ed25519");
    sh(d, "openssl ecparam -name prime256v1 -genkey -noout -out tree/keys/ec.pem");
    sh(d, "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out tls.key 2>/dev/null");
    sh(d, "openssl req -x509 -new -key tls.key -subj /CN=gui.reach-test.example -days 2 -out certs/gui.crt 2>/dev/null");
    sh(d, "openssl req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout other.key -subj /CN=other.reach-test.example -days 2 -out certs/other.crt 2>/dev/null");
    // what the tools say of them
    let fp_ed = sh(d, "ssh-keygen -lf tree/keys/id_ed25519.pub | cut -d' ' -f2");
    let fp_ec = sh(d, "chmod 600 tree/keys/ec.pem && ssh-keygen -y -f tree/keys/ec.pem > ec.pub && ssh-keygen -lf ec.pub | cut -d' ' -f2");
    let hash_rsa = sh(d, "openssl pkey -in tls.key -pubout -outform der | sha256sum | cut -d' ' -f1");
    assert!(fp_ed.starts_with("SHA256:") && fp_ec.starts_with("SHA256:") && hash_rsa.len() == 64);
    // the account `ops` lets both keys in; the estate's list knows the first on another node
    std::fs::write(e.p("accounts/ops/.ssh/authorized_keys"), format!("# the keys of ops\n{}\nno-pty {}\n", std::fs::read_to_string(e.p("tree/keys/id_ed25519.pub")).unwrap().trim(), std::fs::read_to_string(e.p("ec.pub")).unwrap().trim())).unwrap();
    std::fs::remove_file(e.p("tree/keys/id_ed25519.pub")).unwrap();
    std::fs::write(e.p("fingerprints"), format!("# node account fingerprint\nao77 root {fp_ed}\nao78 backup SHA256:{}\n", "A".repeat(43))).unwrap();
    // the RSA key stands in a configuration file, indented in a YAML block
    let rsa: String = std::fs::read_to_string(e.p("tls.key")).unwrap().lines().map(|l| format!("    {l}\n")).collect();
    std::fs::write(e.p("tree/conf/tls.yaml"), format!("tls:\n  certificate: /etc/ao/gui.crt\n  key: |\n{rsa}")).unwrap();

    let tree = e.p("tree");
    let certs = e.p("certs");
    let list = e.p("fingerprints");
    let args = ["--path", tree.to_str().unwrap(), "--all-files", "true", "--certs", certs.to_str().unwrap()];
    let o = e.run_env(&args, &[("AO_SAFE_REACH_SSH_FINGERPRINTS_FILE", list.to_str().unwrap())]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(1), "{t}");
    // the fingerprints are the tools' own
    assert!(t.contains(&format!("keys/id_ed25519:1 private-key: PEM block — private-key ssh-ed25519 {fp_ed}")), "{t}");
    assert!(t.contains(&format!("keys/ec.pem:1 private-key: PEM block — private-key ecdsa-sha2-nistp256 {fp_ec}")), "{t}");
    assert!(t.contains("conf/tls.yaml:4 private-key: PEM block — private-key ssh-rsa SHA256:"), "{t}");
    // where they lead
    let auth = e.p("accounts/ops/.ssh/authorized_keys");
    assert!(t.contains("LEAD     high      ssh          opens the account ops on the node ") && t.contains(&format!("({} line 2)", auth.display())) && t.contains(&format!("({} line 3)", auth.display())), "{t}");
    assert!(t.contains(&format!("LEAD     critical  ssh          opens the account root on the node ao77 (by the estate's list of fingerprints, {} line 2)", list.display())), "{t}");
    assert!(t.contains(&format!("LEAD     high      certificate  is the key of the certificate gui.reach-test.example ({}/gui.crt)", certs.display())), "{t}");
    // the EC and the SSH key are no certificate's; the RSA key opens no account: `none`, with what was read
    assert!(t.contains("none               certificate  2 certificate(s) in 2 file(s) read: none holds this key"), "{t}");
    assert!(t.contains("none               ssh          2 key(s) of 1 account(s) on the node ") && t.contains("and 2 listed fingerprint(s) read: none is this key"), "{t}");
    // no store is configured: unknown, never "no match"
    assert!(t.contains("UNKNOWN            store        no OpenBao backend is configured"), "{t}");
    assert!(t.trim_end().ends_with("3 secret(s) traced: 4 lead(s), 3 unknown"), "{t}");
    assert!(!t.to_lowercase().contains("nowhere"));
    no_key_material(&e, &t, &["tree/keys/id_ed25519", "tree/keys/ec.pem", "tls.key"]);

    // json: the public-key hash is openssl's; one file and one line can be named
    let yaml = e.p("tree/conf/tls.yaml");
    let o = e.run(&["--path", yaml.to_str().unwrap(), "--line", "4", "--certs", certs.to_str().unwrap(), "--output", "json"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((j["secrets"].as_u64(), j["traces"][0]["key_hash"].as_str(), j["traces"][0]["file"].as_str(), j["traces"][0]["kind"].as_str()), (Some(1), Some(hash_rsa.as_str()), Some("tls.yaml"), Some("private-key")));
    assert_eq!(j["settings"]["safe.reach.certificates"], "ao");
    let o = e.run(&["--path", yaml.to_str().unwrap(), "--line", "2"]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("0 secret(s) traced"));

    // the readers' document
    let o = e.run_env(&[args[0], args[1], args[2], args[3], args[4], args[5], "--output", "findings"], &[("AO_SAFE_REACH_SSH_FINGERPRINTS_FILE", list.to_str().unwrap())]);
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((doc["schema"].as_str(), doc["state"].as_str()), (Some("safe-secret-reach/1"), Some("read")));
    let node = doc["value"][0]["node"].as_str().unwrap().to_string();
    assert_eq!(doc["read"], serde_json::json!([format!("reach@{node}/ssh"), format!("reach@{node}/certificate")]));
    let ids: Vec<&str> = doc["value"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap()).collect();
    for id in [format!("secret-reach.{node}.keys-id-ed25519.pem-block.ssh-{node}-ops"), format!("secret-reach.{node}.keys-id-ed25519.pem-block.ssh-ao77-root"), format!("secret-reach.{node}.conf-tls-yaml.pem-block.store-unread-none")] {
        assert!(ids.contains(&id.as_str()), "{id} in {ids:?}");
    }
    assert!(ids.iter().any(|i| i.contains(".conf-tls-yaml.pem-block.certificate-gui-reach-test-example")), "{ids:?}");
    assert!(doc["value"].as_array().unwrap().iter().any(|f| f["severity"] == "critical" && f["kind"] == "reach" && f["source"] == format!("reach@{node}/ssh")));
    no_key_material(&e, &format!("{}{doc}", String::from_utf8_lossy(&o.stdout)), &["tree/keys/id_ed25519", "tree/keys/ec.pem", "tls.key"]);

    // THE AUDIT: one line per traced secret — the file, the counts, no value
    let audit = e.audit();
    assert!(audit.lines().any(|l| l.contains("keys/id_ed25519") && l.contains("\"probe\"") && l.contains("trace secret: private-key at line 1 (private-key): 2 lead(s), 1 unknown") && l.contains("the value not shown, not kept")), "{audit}");

    // a key under a passphrase: OpenSSH's own form still shows its public half; a PEM one does not
    std::fs::create_dir_all(e.p("locked")).unwrap();
    sh(d, "ssh-keygen -q -t ed25519 -N 'a passphrase of the test' -f locked/id_locked && ssh-keygen -lf locked/id_locked.pub | cut -d' ' -f2 > locked.fp && rm locked/id_locked.pub");
    sh(d, "openssl genpkey -algorithm ED25519 -aes-256-cbc -pass pass:of-the-test -out locked/p8.pem 2>/dev/null");
    let locked = e.p("locked");
    let o = e.run(&["--path", locked.to_str().unwrap(), "--all-files", "true", "--certs", certs.to_str().unwrap()]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains(&format!("private-key ssh-ed25519 {}", std::fs::read_to_string(e.p("locked.fp")).unwrap().trim())), "{t}");
    assert!(t.contains("UNKNOWN            kind         no public key of this private key: the key is protected by a passphrase"), "{t}");

    // usage
    let o = e.run(&["--path", e.p("no-such-tree").to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o).contains("no such file or directory"));
    let o = e.run_env(&["--path", tree.to_str().unwrap()], &[("AO_SAFE_REACH_MIN_LENGTH", "2")]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("safe.reach.min-length: `2` is no number from 4 to 256"));
}

// ── against the stand-in OpenBao ────────────────────────────────────

struct Bao {
    e: Estate,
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

/// The values the stand-in holds, and its logins.
const STORE: [&str; 7] = ["Zq8-reach-value-41", "Zq8-reach-value-43", "Zq8-reach-value-44", "Zq8-reach-value-45", "Zq8-reach-value-46", "tok-stand-in-1", "sid-stand-in-1"];

fn token(n: u8) -> String {
    format!("hvs.{}", format!("Tk{n}x").repeat(8))
}

impl Bao {
    /// The stand-in, an estate with the backends `bao` (AppRole) and
    /// `baotok` (a token), and a policy that opens the compare with
    /// `baotok`: kv/ao to list and probe, kv/other to list only, kv/closed
    /// to both (the stand-in itself refuses its reads), kv/hidden to nothing.
    fn start() -> Option<Bao> {
        if !have("python3", "--version") {
            eprintln!("no python3 here — the stand-in OpenBao cannot run; skipped");
            return None;
        }
        let e = Estate::new();
        let b = e.p("bao");
        std::fs::create_dir_all(&b).unwrap();
        secret_file(&b.join("role-id"), "role-7\n");
        secret_file(&b.join("secret-id"), "sid-stand-in-1\n");
        secret_file(&b.join("token"), "tok-stand-in-1\n");
        std::fs::write(
            b.join("kv.json"),
            r#"{"ao/app/db": {"password": "Zq8-reach-value-41", "username": "svc-ao", "port": 5432}, "ao/net/sw1": {"community": "Zq8-reach-value-43"}, "other/hr": {"password": "Zq8-reach-value-44"}, "closed/x": {"password": "Zq8-reach-value-45"}, "hidden/y": {"password": "Zq8-reach-value-46"}}"#,
        )
        .unwrap();
        std::fs::write(b.join("found-tokens.json"), format!(r#"{{"{}": {{"display_name": "root", "policies": ["root"], "ttl": 0, "expire_time": null, "accessor": "acc-found-root-1", "type": "service"}}}}"#, token(1))).unwrap();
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
        std::fs::write(
            e.p("cfg/backends.yaml"),
            format!("backends:\n  bao:\n    kind: bao\n    address: {url}\n    role_id_file: {d}/role-id\n    secret_id_file: {d}/secret-id\n    kv_mounts: [kv]\n  baotok:\n    kind: bao\n    address: {url}\n    token_file: {d}/token\n    kv_mounts: [kv]\n", d = b.display()),
        )
        .unwrap();
        let mut policy = String::from("policy:\n");
        for (refs, ops) in [("safe://baotok/sys/reach", "[probe]"), ("safe://baotok/kv/ao/*", "[list, probe]"), ("safe://baotok/kv/other/*", "[list]"), ("safe://baotok/kv/closed/*", "[list, probe]"), ("safe://approle/sys/reach", "[probe]"), ("safe://approle/kv/ao/*", "[list, probe]")] {
            policy.push_str(&format!("  - refs: \"{refs}\"\n    operations: {ops}\n"));
        }
        std::fs::write(e.p("cfg/policy.yaml"), policy).unwrap();
        // what was "found": a value the store holds, one it holds where this account may not probe, one of no store, a short one, two tokens
        std::fs::write(e.p("tree/conf/app.yaml"), "db:\n  user: svc-ao\n  password: Zq8-reach-value-41\nhr:\n  api_token: Zq8-reach-value-44\nmail:\n  client_secret: Zq8-of-no-store-at-all-9\n  pin_secret: Ab1!x9\n").unwrap();
        std::fs::write(e.p("tree/conf/ci.env"), format!("BAO_TOKEN={}\nOLD_BAO_TOKEN={}\n", token(1), token(2))).unwrap();
        Some(Bao { e, server })
    }

    fn state(&self, key: &str) -> u64 {
        let s: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(self.e.p("bao/state.json")).unwrap()).unwrap();
        s[key].as_u64().unwrap_or(u64::MAX)
    }

    /// No value of the store, no login of AO, no found value and no found
    /// token in what a command printed or recorded.
    fn nothing_secret(&self, shown: &str) {
        let audit = self.e.audit();
        let (t1, t2) = (token(1), token(2));
        for v in STORE.iter().copied().chain(["Zq8-of-no-store-at-all-9", "Ab1!x9", t1.as_str(), t2.as_str(), "acc-found-root-1"]) {
            assert!(!shown.contains(v), "{v} in the output:\n{shown}");
            assert!(!audit.contains(v), "{v} in the audit");
        }
    }
}

// tests: trace secret
#[test]
fn a_found_value_is_matched_with_the_store_by_keyed_hash_and_never_shown() {
    let Some(b) = Bao::start() else { return };
    let app = b.e.p("tree/conf/app.yaml");
    let o = b.e.run(&["--path", app.to_str().unwrap(), "--backend", "baotok"]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(1), "{t}");
    // the value the store holds where this account may probe: a lead, by its reference
    assert!(t.contains("app.yaml:3 secret-key: password (18 characters) — value"), "{t}");
    assert!(t.contains("LEAD     high      store        is the value of safe://baotok/kv/ao/app/db#password — no consumer in AO's inventory of this node"), "{t}");
    assert!(t.contains("fix: aoex safe rotate secret --secret safe://baotok/kv/ao/app/db — "), "{t}");
    // what was not compared is named with its reasons — on every found value
    let unknown = "UNKNOWN            store        secret(s) of the store baotok not compared: 1 AO's policy does not let this account `list`; 1 AO's policy does not let this account `probe`; 1 the store did not answer (";
    assert_eq!(t.matches(unknown).count(), 3, "{t}");
    assert!(t.contains("permission denied"), "{t}");
    // the value of kv/other/hr, which this account may not probe: never a lead, never "no match" alone
    let hr: Vec<&str> = t.lines().skip_while(|l| !l.contains("app.yaml:5 ")).take_while(|l| !l.contains("app.yaml:7 ")).collect();
    assert!(hr.iter().any(|l| l.contains("UNKNOWN") && l.contains("`probe`")) && !hr.iter().any(|l| l.contains("LEAD")), "{hr:?}");
    assert!(hr.iter().any(|l| l.contains("none               store        2 secret(s) of the store baotok compared by keyed hash: none holds this value")), "{hr:?}");
    assert!(!t.contains("other/hr") && !t.contains("hidden/y"), "a name AO's policy does not open for probe is not a lead: {t}");
    // a short value is not compared at all; a kind without a trace says so
    assert!(t.contains("app.yaml:8 secret-key: pin_secret (6 characters) — value") && t.contains("UNKNOWN            store        not compared with the store: the value is shorter than safe.reach.min-length (8)"), "{t}");
    assert!(t.contains("UNKNOWN            kind         no trace for this kind beyond the compare with the store"), "{t}");
    assert!(t.trim_end().ends_with("4 secret(s) traced: 1 lead(s), 8 unknown"), "{t}");
    b.nothing_secret(&t);

    // THE AUDIT: the gate, each secret read (a probe, hashed and dropped), each traced file — and nothing of kv/other, kv/hidden
    let audit = b.e.audit();
    assert!(audit.lines().any(|l| l.contains("\"safe://baotok/kv/ao/app/db\"") && l.contains("\"probe\"") && l.contains("hashed under the key of this run and dropped")), "{audit}");
    assert!(audit.lines().any(|l| l.contains("\"safe://baotok/sys/reach\"") && l.contains("2 secret(s) compared by keyed hash, 3 not compared")), "{audit}");
    assert!(audit.lines().any(|l| l.contains("\"safe://baotok/kv/closed/x\"") && !l.contains("\"ok\"")), "{audit}");
    assert!(!audit.contains("kv/other/hr") && !audit.contains("kv/hidden"), "{audit}");
    assert!(audit.lines().filter(|l| l.contains("conf/app.yaml") && l.contains("trace secret: secret-key at line")).count() == 4, "{audit}");

    // the readers' document: the lead with its fix, the unknowns as `unread`, the store not read whole
    let o = b.e.run(&["--path", app.to_str().unwrap(), "--backend", "baotok", "--output", "findings"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((doc["schema"].as_str(), doc["state"].as_str(), doc["read"].as_array().map(Vec::len)), (Some("safe-secret-reach/1"), Some("read"), Some(0)));
    let lead = doc["value"].as_array().unwrap().iter().find(|f| f["kind"] == "reach").unwrap();
    assert!(lead["id"].as_str().unwrap().ends_with(".app-yaml.password.store-baotok-kv-ao-app-db-password"), "{lead}");
    assert_eq!((lead["severity"].as_str(), lead["place"].as_str(), lead["source"].as_str(), lead["fix"]["command"].as_str()), (Some("high"), Some("safe://baotok/kv/ao/app/db#password"), Some("reach@baotok/store"), Some("aoex safe rotate secret --secret safe://baotok/kv/ao/app/db")));
    assert!(doc["value"].as_array().unwrap().iter().filter(|f| f["kind"] == "unread").all(|f| f["severity"] == "unknown"));
    b.nothing_secret(&String::from_utf8_lossy(&o.stdout));

    // the limit: beyond it the store is unknown for the rest
    let o = b.e.run_env(&["--path", app.to_str().unwrap(), "--backend", "baotok", "--key", "client_secret"], &[("AO_SAFE_REACH_MAX_SECRETS", "1")]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("the rest beyond safe.reach.max-secrets") && t.contains("1 secret(s) traced: 0 lead(s), 2 unknown"), "{t}");
}

// tests: trace secret
#[test]
fn aos_policy_gates_the_compare_and_a_login_made_for_it_is_ended() {
    let Some(b) = Bao::start() else { return };
    let app = b.e.p("tree/conf/app.yaml");
    // no rule opens the compare with `bao`: nothing is asked of it
    let o = b.e.run(&["--path", app.to_str().unwrap(), "--backend", "bao", "--key", "password"]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(3), "{t}");
    assert!(t.contains("UNKNOWN            store        the store bao was not asked: ") && !t.contains("LEAD"), "{t}");
    assert!(b.e.audit().lines().any(|l| l.contains("safe://bao/sys/reach") && l.contains("\"denied\"")), "{}", b.e.audit());
    assert_eq!(b.state("tokens"), 0, "no login was made, or it was ended");
    // every backend: the refused one is unknown, the open one leads; exit 3
    let o = b.e.run(&["--path", app.to_str().unwrap(), "--key", "password"]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(3), "{t}");
    assert!(t.contains("the store bao was not asked") && t.contains("is the value of safe://baotok/kv/ao/app/db#password"), "{t}");
    // a backend of another kind
    let o = b.e.run(&["--path", app.to_str().unwrap(), "--backend", "env"]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("is of kind env"));
    // an AppRole login made for the compare is revoked when the command ends
    let cfg = b.e.p("cfg/backends.yaml");
    std::fs::write(&cfg, std::fs::read_to_string(&cfg).unwrap().replace("  bao:\n", "  approle:\n")).unwrap();
    let o = b.e.run(&["--path", app.to_str().unwrap(), "--backend", "approle", "--key", "password"]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(1), "{t}");
    assert!(t.contains("is the value of safe://approle/kv/ao/app/db#password"), "{t}");
    assert_eq!(b.state("tokens"), 0, "the command's own login is revoked");
    assert!(b.e.audit().contains("the command's own approle login"), "{}", b.e.audit());
    b.nothing_secret(&t);
}

// tests: trace secret
#[test]
fn a_found_token_is_sent_nowhere_without_lookup_and_only_to_the_backend_with_it() {
    let Some(b) = Bao::start() else { return };
    let ci = b.e.p("tree/conf/ci.env");
    // default: the shape is recognised, the token is sent nowhere
    let o = b.e.run(&["--path", ci.to_str().unwrap(), "--backend", "baotok"]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("ci.env:1 token: vault token (36 characters) — openbao-token"), "{t}");
    assert_eq!(t.matches("UNKNOWN            token        an OpenBao or Vault token by its shape: not asked of a store — `--lookup true` asks the configured backend, and only it").count(), 2, "{t}");
    assert_eq!(b.state("found_lookups"), 0, "no found token reached the store");
    b.nothing_secret(&t);
    // --lookup true: the store says what the live one is; the other it refuses
    let o = b.e.run(&["--path", ci.to_str().unwrap(), "--backend", "baotok", "--lookup", "true"]);
    let t = text(&o);
    assert_eq!(o.status.code(), Some(1), "{t}");
    assert!(t.contains("LEAD     critical  token        is a live token of the store baotok: policies root; it never ends, display name `root`"), "{t}");
    assert!(t.contains("fix: the store's owners revoke the token"), "{t}");
    assert!(t.contains("none               token        the store baotok refuses the token: revoked, expired, or of another store"), "{t}");
    assert_eq!(b.state("found_lookups"), 2, "each found token was asked once, of the one backend");
    assert!(b.e.audit().lines().any(|l| l.contains("safe://baotok/sys/reach") && l.contains("a token found in ci.env line 1 asked of this store (lookup-self): alive")), "{}", b.e.audit());
    b.nothing_secret(&t);
    // AO's policy gates the question too: `bao` has no rule — the token is not sent
    let o = b.e.run(&["--path", ci.to_str().unwrap(), "--backend", "bao", "--lookup", "true", "--line", "1"]);
    let t = text(&o);
    assert!(t.contains("the store bao was not asked"), "{t}");
    assert_eq!(b.state("found_lookups"), 2, "refused by AO's policy: nothing more was sent");
    b.nothing_secret(&t);
}
