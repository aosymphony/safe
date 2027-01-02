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
const S3: &str = "mv-value-s3-archive-3";
const IDP: &str = "mv-value-idp-ao-fleet-5";
const SVC: &str = "mv-value-svc-key-wfen-9";
const JWT: &str = "mv-value-jwt-0123456789abcdef0123456789abcdef";
const PVE: &str = "mv-value-pve-token-4";
const SESSION: [u8; 32] = [0xa7; 32];
const ACCESS: [u8; 32] = [0x3c; 32];
const OPENAI: &str = "mv-value-openai-host-6";
const ANN: &str = "mv-value-anthropic-ann-2";
const CONFLUENCE: &str = "mv-value-confluence-8";
const WIKIJS: &str = "mv-value-wikijs-1";

/// THE CONSUMERS, as the families read: each reference through safe's
/// resolver (this test's aoex-safe, AO_SAFE_BIN), the keys by their
/// fingerprints (command-spec's safe_ref: sha256 over a label and the key).
const CONSUMER: &str = r#"#!/bin/sh
res() { "$AO_SAFE_BIN" resolve ref --reference "$1" --family test; }
refof() { sed -n 's/^ref: //p' "$1"; }
fp() { { printf 'ao-key-fingerprint\000'; cat; } | sha256sum | cut -c1-16; }
case "$1 $2 $3" in
  "wfen test credential") res "$(sed -n 's/^ref: //p' "$AO_HOME/config/wfen/credentials/$4.yaml")" >/dev/null ;;
  "prvd check connection") [ "$4" = --connection ] && res "$(sed -n 's/^[a-z_]*_ref: //p' "$AO_HOME/config/connections/$5.yaml")" >/dev/null ;;
  "usrm check identity") res "$(sed -n 's/^ *client_secret_ref: //p' "$AO_DATA/ao/identity.yaml")" >/dev/null ;;
  "usrm check service-account") res "$(refof "$AO_DATA/ao/service/$5.key.ref")" >/dev/null ;;
  "usrm check keys")
    s=$(res "$(refof "$AO_DATA/ao/session.key.ref")" | base64 -d | fp)
    a=$( [ -f "$AO_DATA/ao/access.key.ref" ] && res "$(refof "$AO_DATA/ao/access.key.ref")" | base64 -d | fp)
    printf '{"keys":[{"key":"session","fingerprint":"%s"},{"key":"access","fingerprint":"%s"}]}
' "$s" "$a" ;;
  "ctpl check jwt-secret") printf '{"fingerprint":"%s"}
' "$(res "$(refof "$AO_DATA/ctpl/jwt.secret.ref")" | tr -d '[:space:]' | fp)" ;;
  "vvft list platforms") printf '{"platforms":[{"uri":"proxmox://pve1:8006","credentials":"%s"}]}\n' "$AO_HOME/config/vvft/credentials/pve1_8006.env" ;;
  "vvft verify platform") [ "$4" = --platform ] && [ "$5" = proxmox://pve1:8006 ] && res "$(sed -n 's/^TOKEN_ref=//p' "$AO_HOME/config/vvft/credentials/pve1_8006.env")" >/dev/null ;;
  *) echo "no such consumer: $*" >&2; exit 2 ;;
esac
"#;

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
        put(&home.join("config/safe/policy.yaml"), "policy:\n  - refs: \"safe://bao/kv/ao/*\"\n    operations: [probe, store, list, get]\n", 0o640);
        put(&home.join("config/secrets/db-loader"), &format!("{VALUE}\n"), 0o600);
        put(&home.join("config/wfen/credentials/db-loader.yaml"), &format!("name: db-loader\ndescription: the loader's password\nref: file:{}\n", home.join("config/secrets/db-loader").display()), 0o640);
        put(&home.join("config/secrets/s3-archive"), &format!("{S3}\n"), 0o600);
        put(&home.join("config/connections/s3/archive.yaml"), &format!("endpoint: https://s3.example.net\nsecret_key_file: {}\n", home.join("config/secrets/s3-archive").display()), 0o640);
        put(&home.join("config/secrets/keycloak/ao-fleet"), &format!("{IDP}\n"), 0o600);
        let data = dir.path().join("data");
        put(&data.join("ao/identity.yaml"), &format!("providers:\n  - name: kc\n    kind: keycloak\n    client_secret_file: {}\n", home.join("config/secrets/keycloak/ao-fleet").display()), 0o640);
        put(&data.join("ao/service/wfen.key"), SVC, 0o600);
        for (f, k) in [("session.key", SESSION), ("access.key", ACCESS)] {
            std::fs::write(data.join("ao").join(f), k).unwrap();
            std::fs::set_permissions(data.join("ao").join(f), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        put(&data.join("ctpl/jwt.secret"), JWT, 0o600);
        put(&home.join("config/vvft/credentials/pve1_8006.env"), &format!("TOKEN_ID=ao@pve!vvft\nTOKEN={PVE}\n"), 0o600);
        put(&home.join("config/ai/keys.env"), &format!("ANTHROPIC_API_KEY=mv-value-anthropic-host\nOPENAI_API_KEY={OPENAI}\n"), 0o600);
        put(&home.join("config/ai/users/ann/keys.env"), &format!("ANTHROPIC_API_KEY={ANN}\n"), 0o600);
        put(&home.join("config/docu/confluence.env"), &format!("CONFLUENCE_USER=bot@example.net\nCONFLUENCE_TOKEN={CONFLUENCE}\n"), 0o600);
        put(&home.join("config/docu/wikijs/api-key.txt"), &format!("{WIKIJS}\n"), 0o600);
        put(&home.join("config/secrets/openbao/role-id"), "role-x\n", 0o600);
        put(&home.join("config/secrets/openbao/secret-id"), "sid-x\n", 0o600);
        put(&home.join("config/secrets/openbao-backup.key"), "0123456789abcdef0123456789abcdef", 0o600);
        put(&dir.path().join("bin/aoex-ok"), CONSUMER, 0o755);
        put(&dir.path().join("bin/aoex-old"), "#!/bin/sh\necho 'aoex wfen: the bao driver is not built yet' >&2\nexit 2\n", 0o755);
        Some(Estate { dir, server })
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn run(&self, args: &[&str], consumer: &str) -> Output {
        self.command(args, consumer).output().unwrap()
    }

    fn command(&self, args: &[&str], consumer: &str) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_aoex-safe"));
        c.args(args)
            .env("AO_HOME", self.home())
            .env("AO_DATA", self.dir.path().join("data"))
            .env("AO_AOEX_BIN", self.dir.path().join("bin").join(consumer))
            .env("AO_SAFE_BIN", env!("CARGO_BIN_EXE_aoex-safe"))
            .env_remove("AO_SAFE_CONFIG_DIR")
            .env_remove("AO_RUN_ID")
            .env_remove("AO_DRY_RUN")
            .stdin(Stdio::null());
        c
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

/// Every file of the estate the move touches, as bytes: (path, contents).
fn files(e: &Estate) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    fn walk(p: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let mut v: Vec<PathBuf> = std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path()).collect();
        v.sort();
        for p in v {
            if p.is_dir() {
                if !p.ends_with("state") {
                    walk(&p, out);
                }
            } else {
                out.push((p.clone(), std::fs::read(&p).unwrap_or_default()));
            }
        }
    }
    walk(&e.home().join("config"), &mut out);
    walk(&e.dir.path().join("data"), &mut out);
    out.retain(|(p, _)| !p.starts_with(e.home().join("config/safe")));
    out
}

#[test]
fn file_secrets_move_into_the_store_are_verified_removed_and_moved_back_without_a_value_shown() {
    let Some(e) = Estate::start() else { return };
    let src = e.home().join("config/secrets/db-loader");
    let data = e.dir.path().join("data");
    let before = e.cred();
    let all_before = files(&e);

    // the dry run: every move and every line, every held one — nothing changes
    let o = e.run(&["move", "secrets", "--dry-run", "true"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("DRY RUN: nothing changed — 12 to move, 1 held, 3 stay outside"), "{t}");
    assert!(t.contains("+ OPENAI_API_KEY_ref=safe://bao/kv/ao/ai/host#OPENAI_API_KEY") && t.contains("+ ANTHROPIC_API_KEY_ref=safe://bao/kv/ao/ai/users/ann#ANTHROPIC_API_KEY"), "{t}");
    assert!(t.contains("+ ANTHROPIC_API_KEY_ref=safe://bao/kv/ao/ai/host#ANTHROPIC_API_KEY") && !t.contains("AO's policy has no rule"), "the host's Anthropic key moves too, the translator reads its reference: {t}");
    assert!(t.contains("+ CONFLUENCE_TOKEN_ref=safe://bao/kv/ao/docu/confluence#CONFLUENCE_TOKEN") && !t.contains("CONFLUENCE_USER_ref"), "{t}");
    assert!(t.contains("api-key.txt.ref (new, 0600)") && t.contains("+ ref: safe://bao/kv/ao/docu/wikijs#api-key"), "{t}");
    assert!(t.contains("openbao-login") && t.contains("the store's own login") && t.contains("backup-key") && !t.contains("secret-id.ref"), "{t}");
    assert!(t.contains("access-key") && t.contains("moved only with --kind access-key") && !t.contains("WARNING: the access key moves"), "the access key is held by default: {t}");
    assert!(t.contains("would move") && t.contains("- ref: file:") && t.contains("+ ref: safe://bao/kv/ao/wfen/credentials/db-loader#value"), "{t}");
    assert!(t.contains("+ secret_key_ref: safe://bao/kv/ao/connections/s3/archive#secret_key"), "{t}");
    assert!(t.contains("+ client_secret_ref: safe://bao/kv/ao/idp/ao-fleet#client_secret"), "{t}");
    assert!(t.contains("service/wfen.key.ref (new, 0600)") && t.contains("+ ref: safe://bao/kv/ao/service/wfen#key"), "{t}");
    assert!(t.contains("session.key.ref (new, 0600)") && t.contains("+ encoding: base64"), "{t}");
    assert!(t.contains("+ ref: safe://bao/kv/ao/ctpl#jwt"), "{t}");
    assert!(t.contains("- TOKEN=<the value>") && t.contains("+ TOKEN_ref=safe://bao/kv/ao/vvft/credentials/pve1_8006#TOKEN"), "{t}");
    assert!(t.contains("break-glass material stays outside the store"), "{t}");
    assert_eq!(files(&e), all_before, "a dry run changes nothing");
    assert!(!data.join("state/safe/moves").exists(), "a dry run keeps no journal");

    // a consumer that cannot read the reference: every configuration put back, the run fails
    let seven = ["--kind", "wfen-credential", "--kind", "connection-secret", "--kind", "idp-client-secret", "--kind", "service-key", "--kind", "session-key", "--kind", "ctpl-jwt-secret", "--kind", "platform-credentials"];
    let o = e.run(&[&["move", "secrets"][..], &seven[..]].concat(), "aoex-old");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(1), "{t}");
    assert!(t.contains("the consumer cannot read it") && t.contains("the configuration is put back") && t.contains("0 moved, 7 failed"), "{t}");
    assert_eq!(files(&e), all_before, "every line and reference file as before");

    // one kind first: only it moves
    let o = e.run(&["move", "secrets", "--kind", "wfen-credential"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("1 moved, 0 failed"), "{t}");
    assert!(e.cred().contains("ref: safe://bao/kv/ao/wfen/credentials/db-loader#value\n"), "{}", e.cred());
    // the rest: stored, read back, configured, the consumer loads exactly the file's value
    let o = e.run(&["move", "secrets"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("11 moved, 0 failed") && t.contains("the consumer reads it"), "{t}");
    // the AI keys and the wiki's secrets: their lines name the store
    let keys = std::fs::read_to_string(e.home().join("config/ai/keys.env")).unwrap();
    assert_eq!(keys, "ANTHROPIC_API_KEY_ref=safe://bao/kv/ao/ai/host#ANTHROPIC_API_KEY\nOPENAI_API_KEY_ref=safe://bao/kv/ao/ai/host#OPENAI_API_KEY\n");
    let conf = std::fs::read_to_string(e.home().join("config/docu/confluence.env")).unwrap();
    assert_eq!(conf, "CONFLUENCE_USER=bot@example.net\nCONFLUENCE_TOKEN_ref=safe://bao/kv/ao/docu/confluence#CONFLUENCE_TOKEN\n");
    assert_eq!(std::fs::read_to_string(e.home().join("config/docu/wikijs/api-key.txt.ref")).unwrap(), "ref: safe://bao/kv/ao/docu/wikijs#api-key\n");
    assert!(!e.home().join("config/secrets/openbao/secret-id.ref").exists(), "the store's own login stays");
    assert!(!data.join("ao/access.key.ref").exists(), "the access key does not move unless named");
    // the access key, named: the plan warns of its cost, then it moves
    let t = text(&e.run(&["move", "secrets", "--kind", "access-key", "--dry-run", "true"], "aoex-ok"));
    assert!(t.contains("1 to move") && t.contains("WARNING: the access key moves") && t.contains("named on purpose"), "{t}");
    let o = e.run(&["move", "secrets", "--kind", "access-key"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("1 moved, 0 failed") && t.contains("WARNING: the access key moves"), "{t}");
    let conn = std::fs::read_to_string(e.home().join("config/connections/s3/archive.yaml")).unwrap();
    assert!(conn.contains("secret_key_ref: safe://bao/kv/ao/connections/s3/archive#secret_key") && !conn.contains("secret_key_file"), "{conn}");
    assert!(std::fs::read_to_string(data.join("ao/identity.yaml")).unwrap().contains("    client_secret_ref: safe://bao/kv/ao/idp/ao-fleet#client_secret"));
    assert_eq!(std::fs::read_to_string(data.join("ao/service/wfen.key.ref")).unwrap(), "ref: safe://bao/kv/ao/service/wfen#key\n");
    assert_eq!(std::fs::read_to_string(data.join("ao/access.key.ref")).unwrap(), "ref: safe://bao/kv/ao/user/access#key\nencoding: base64\n");
    assert_eq!(std::fs::metadata(data.join("ao/session.key.ref")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::read_to_string(data.join("ctpl/jwt.secret.ref")).unwrap(), "ref: safe://bao/kv/ao/ctpl#jwt\n");
    // vvft's credentials: the value's line names the store, the file keeps its other lines and its mode
    let pve = std::fs::read_to_string(e.home().join("config/vvft/credentials/pve1_8006.env")).unwrap();
    assert_eq!(pve, "TOKEN_ID=ao@pve!vvft\nTOKEN_ref=safe://bao/kv/ao/vvft/credentials/pve1_8006#TOKEN\n");
    assert_eq!(std::fs::metadata(e.home().join("config/vvft/credentials/pve1_8006.env")).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(src.exists() && data.join("ao/session.key").exists(), "the old files stay until --remove-old");
    // a second run finds them moved
    let t = text(&e.run(&["move", "secrets", "--dry-run", "true"], "aoex-ok"));
    assert!(t.contains("0 to move, 0 held, 3 stay outside, 13 moved already"), "{t}");

    // the second pass, one kind: only its file goes
    let o = e.run(&["move", "secrets", "--remove-old", "true", "--kind", "service-key"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(!data.join("ao/service/wfen.key").exists() && src.exists(), "{}", text(&o));
    // … then the rest: the store holds exactly each file's value (a key's bytes too) → removed
    let t = text(&e.run(&["move", "secrets", "--remove-old", "true", "--dry-run", "true"], "aoex-ok"));
    assert!(t.contains("would remove"), "{t}");
    assert!(src.exists());
    let o = e.run(&["move", "secrets", "--remove-old", "true"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    for f in [src.clone(), e.home().join("config/secrets/s3-archive"), e.home().join("config/secrets/keycloak/ao-fleet"), data.join("ao/session.key"), data.join("ao/access.key"), data.join("ctpl/jwt.secret"), e.home().join("config/docu/wikijs/api-key.txt")] {
        assert!(!f.exists(), "{} is removed", f.display());
    }
    // moved already, by their reference files alone
    let t = text(&e.run(&["move", "secrets", "--dry-run", "true"], "aoex-ok"));
    assert!(t.contains("13 moved already"), "{t}");

    // back: every line again, every file again from the store (0600, the same bytes)
    let t = text(&e.run(&["move", "secrets", "--back", "true", "--dry-run", "true"], "aoex-ok"));
    assert!(t.contains("would put back") && t.contains("written again from the store") && t.contains("session.key.ref removed"), "{t}");
    let o = e.run(&["move", "secrets", "--back", "true"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(e.cred(), before);
    assert_eq!(files(&e), all_before, "every file as it was, byte for byte; no reference file left");
    assert_eq!(std::fs::metadata(&src).unwrap().permissions().mode() & 0o777, 0o600);
    let t = text(&e.run(&["move", "secrets", "--back", "true"], "aoex-ok"));
    assert!(t.contains("nothing to do"), "{t}");

    // never a value: not in the journals, not in the audit
    let all = e.everything();
    assert!(all.contains("move secrets") && all.contains("resolved for test"), "the audit records the moves and the consumers' reads");
    assert!(all.contains("resolved for guip") && all.contains("resolved for docu"), "the AI keys and the wiki's secrets are read back as their consumers read them");
    for v in [VALUE, S3, IDP, SVC, JWT, PVE, OPENAI, ANN, CONFLUENCE, WIKIJS] {
        assert!(!all.contains(v), "a value in the journal or the audit");
    }
    use base64::Engine as _;
    for k in [SESSION, ACCESS] {
        assert!(!all.contains(&base64::engine::general_purpose::STANDARD.encode(k)), "a key in the journal or the audit");
    }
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
    // the dry run ends with the rules that are missing: each reference whole, the two operations,
    // the account — as text for an administrator; the policy file is not touched
    let policy_file = e.home().join("config/safe/policy.yaml");
    let policy_before = std::fs::read_to_string(&policy_file).unwrap();
    let o = e.run(&["move", "secrets", "--to", "safe://bao/kv/closed", "--kind", "wfen-credential", "--dry-run", "true"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(3), "{t}");
    let rules = &t.lines().filter(|l| l.starts_with("  - refs: ") || ["    principals: ", "    operations: ", "    note: "].iter().any(|k| l.starts_with(k))).map(|l| format!("{l}\n")).collect::<String>();
    assert!(!rules.is_empty(), "{t}");
    assert!(t.contains("AO's policy has no rule for 2 access(es) this move needs") && t.contains("this command added none"), "{t}");
    assert!(rules.starts_with("  - refs: \"safe://bao/kv/closed/wfen/credentials/db-loader#value\"\n    principals: [\"") && rules.contains("\n    operations: [store, probe]\n") && rules.matches("- refs:").count() == 1 && !rules.contains('*'), "{rules}");
    assert_eq!((std::fs::read_to_string(&policy_file).unwrap(), e.cred()), (policy_before.clone(), before.clone()), "nothing added, nothing moved");
    // an administrator adds exactly that text: the same dry run is allowed
    put(&policy_file, &format!("{policy_before}{rules}"), 0o640);
    let o = e.run(&["move", "secrets", "--to", "safe://bao/kv/closed", "--kind", "wfen-credential", "--dry-run", "true"], "aoex-ok");
    let t = text(&o);
    assert!(o.status.code() == Some(0) && t.contains("would move") && !t.contains("has no rule"), "{t}");
    // THE OLD PLACE STAYS UNTIL THE NEW ONE WAS READ BACK: a store that takes the value and does not
    // give it back — the move fails, the file and the configuration that names it are as before
    let all_before = files(&e);
    put(&policy_file, &format!("{policy_before}  - refs: \"safe://bao/kv/writeonly/*\"\n    operations: [probe, store, get]\n"), 0o640);
    let o = e.run(&["move", "secrets", "--to", "safe://bao/kv/writeonly", "--kind", "wfen-credential"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(1), "{t}");
    assert!(t.contains("stored, but the destination's login cannot read it") && t.contains("0 moved, 1 failed"), "{t}");
    put(&policy_file, &policy_before, 0o640);
    assert_eq!((files(&e), e.cred()), (all_before, before.clone()), "the secret's file and the configuration as before");
    let o = e.run(&["move", "secrets", "--back", "true", "--remove-old", "true"], "aoex-ok");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let o = e.run(&["move", "secrets", "--kind", "nope"], "aoex-ok");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
}

// tests: move secrets
#[test]
fn another_value_in_the_store_is_not_overwritten_unless_replace_says_so() {
    let Some(e) = Estate::start() else { return };
    // another node moved its own credential of the same name first
    let o = e.run(&["move", "secrets", "--kind", "wfen-credential"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let o = e.run(&["move", "secrets", "--back", "true", "--kind", "wfen-credential"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    put(&e.home().join("config/secrets/db-loader"), "mv-value-loader-of-another-node\n", 0o600);
    let before = e.cred();
    let o = e.run(&["move", "secrets", "--kind", "wfen-credential"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(1), "{t}");
    assert!(t.contains("the store holds another value at safe://bao/kv/ao/wfen/credentials/db-loader#value") && t.contains("--to safe://bao/kv/ao/nodes/<node>"), "{t}");
    assert_eq!(e.cred(), before, "the line is not rewritten");
    // this node's secrets to their own path
    let o = e.run(&["move", "secrets", "--kind", "wfen-credential", "--to", "safe://bao/kv/ao/nodes/ao02"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(e.cred().contains("ref: safe://bao/kv/ao/nodes/ao02/wfen/credentials/db-loader#value"), "{}", e.cred());
    let o = e.run(&["move", "secrets", "--back", "true", "--kind", "wfen-credential"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    // … or the value changed on purpose: --replace
    let o = e.run(&["move", "secrets", "--kind", "wfen-credential", "--replace", "true"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

// tests: move secrets
#[test]
fn a_move_that_dies_in_the_middle_is_known_to_the_way_back() {
    let Some(e) = Estate::start() else { return };
    let before = e.cred();
    // the consumer's check comes after the line was rewritten: here it ends the command that asks
    put(&e.dir.path().join("bin/aoex-kill"), "#!/bin/sh\nkill -9 $PPID\n", 0o755);
    let o = e.run(&["move", "secrets", "--kind", "wfen-credential"], "aoex-kill");
    assert_eq!(o.status.code(), None, "the command was killed: {}", text(&o));
    assert!(e.cred().contains("ref: safe://bao/"), "after the line was rewritten: {}", e.cred());
    let o = e.run(&["move", "secrets", "--back", "true"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(e.cred(), before, "the line is put back: {}", text(&o));
}

// tests: move secrets
#[test]
fn a_store_that_does_not_say_what_it_holds_is_not_overwritten() {
    let Some(e) = Estate::start() else { return };
    let run = |args: &[&str]| {
        let o = e.run(&[&["move", "secrets", "--kind", "wfen-credential"], args].concat(), "aoex-ok");
        (o.status.code(), text(&o))
    };
    assert_eq!(run(&[]).0, Some(0));
    assert_eq!(run(&["--back", "true"]).0, Some(0));
    let versions = || {
        let o = e.run(&["show", "secret", "--secret", "safe://bao/kv/ao/wfen/credentials/db-loader", "--output", "json"], "aoex-ok");
        serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()["versions"].as_array().unwrap().len()
    };
    let had = versions();
    let before = e.cred();
    put(&e.home().join("config/secrets/db-loader"), "mv-value-another\n", 0o600);
    // the login may write there, and not read
    std::fs::write(e.dir.path().join("bao/posture.json"), r#"{"GET kv/data/ao/wfen/credentials/db-loader": {"__status": 403}}"#).unwrap();
    let (rc, t) = run(&[]);
    assert!(rc == Some(1) && t.contains("cannot be read") && t.contains("--replace"), "{t}");
    std::fs::remove_file(e.dir.path().join("bao/posture.json")).unwrap();
    assert_eq!((versions(), e.cred()), (had, before), "nothing written, nothing rewritten");
}

// tests: move secrets
#[test]
fn the_way_back_after_a_rotation_writes_nothing() {
    let Some(e) = Estate::start() else { return };
    let run = |args: &[&str]| {
        let o = e.run(args, "aoex-ok");
        (o.status.code(), text(&o))
    };
    assert_eq!(run(&["move", "secrets", "--kind", "session-key"]).0, Some(0));
    assert_eq!(run(&["move", "secrets", "--remove-old", "true", "--kind", "session-key"]).0, Some(0));
    let (rc, t) = run(&["rotate", "secret", "--secret", "safe://bao/kv/ao/user/session#key"]);
    assert_eq!(rc, Some(0), "{t}");
    let (rc, t) = run(&["move", "secrets", "--back", "true", "--kind", "session-key"]);
    assert!(rc == Some(1) && t.contains("nothing written"), "{t}");
    assert!(!e.dir.path().join("data/ao/session.key").exists(), "no file is written again");
}

// tests: rotate secret
#[test]
fn a_rotation_waits_for_the_one_before_it_and_then_reads_what_it_left() {
    let Some(e) = Estate::start() else { return };
    let ask = "safe://bao/kv/ao/user/session#key";
    for args in [&["move", "secrets", "--kind", "session-key"][..], &["move", "secrets", "--remove-old", "true", "--kind", "session-key"]] {
        assert_eq!(e.run(args, "aoex-ok").status.code(), Some(0));
    }
    let rf = e.dir.path().join("data/ao/session.key.ref");
    let other = "ref: safe://bao/kv/ao/user/session-20270101T000000Z#key\nencoding: base64\n";
    // another rotation is at work: this test holds its lock
    let turn = fndn_prim::durable::StoreLock::of_file(&rf).unwrap();
    let mut second = e.command(&["rotate", "secret", "--secret", ask], "aoex-ok").stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let waits = |pid: u32| std::fs::read_to_string("/proc/locks").unwrap_or_default().lines().any(|l| l.contains("->") && l.split_whitespace().any(|w| w == pid.to_string()));
    while second.try_wait().unwrap().is_none() && !waits(second.id()) {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    put(&rf, other, 0o600);
    drop(turn);
    let o = second.wait_with_output().unwrap();
    assert!(o.status.code() == Some(2) && text(&o).contains("another rotation ended just now"), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&rf).unwrap(), other, "what the first one wrote stays");
}

// tests: rotate secret
#[test]
fn a_moved_session_key_is_rotated_and_its_consumer_loads_the_new_one() {
    let Some(e) = Estate::start() else { return };
    let data = e.dir.path().join("data");
    let rf = data.join("ao/session.key.ref");
    let o = e.run(&["move", "secrets", "--kind", "session-key", "--kind", "service-key"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    // the old key file still there: refused
    let o = e.run(&["rotate", "secret", "--secret", "safe://bao/kv/ao/user/session#key"], "aoex-ok");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("--remove-old"), "{}", text(&o));
    let o = e.run(&["move", "secrets", "--remove-old", "true", "--kind", "session-key"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let before = std::fs::read_to_string(&rf).unwrap();
    // the dry run: the lines before and after, nothing stored or written
    let o = e.run(&["rotate", "secret", "--secret", "safe://bao/kv/ao/user/session#key", "--dry-run", "true"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("would rotate") && t.contains("- ref: safe://bao/kv/ao/user/session#key") && t.contains("+   - ref: safe://bao/kv/ao/user/session#key"), "{t}");
    assert_eq!(std::fs::read_to_string(&rf).unwrap(), before);
    // the rotation: a new path, the old one under previous:, the consumer loads the new key
    let o = e.run(&["rotate", "secret", "--secret", "safe://bao/kv/ao/user/session#key", "--grace-seconds", "600"], "aoex-ok");
    let t = text(&o);
    assert_eq!(o.status.code(), Some(0), "{t}");
    assert!(t.contains("rotated") && t.contains("the consumer loads the new key") && t.contains("restart them"), "{t}");
    let now = std::fs::read_to_string(&rf).unwrap();
    let kr: Vec<&str> = now.lines().collect();
    assert!(kr[0].starts_with("ref: safe://bao/kv/ao/user/session-") && kr[0].ends_with("Z#key"), "{now}");
    assert_eq!((kr[1], kr[2], kr[3]), ("encoding: base64", "previous:", "  - ref: safe://bao/kv/ao/user/session#key"), "{now}");
    assert_eq!(std::fs::metadata(&rf).unwrap().permissions().mode() & 0o777, 0o600);
    // a second rotation keeps the first key's time and adds the second
    let new1 = kr[0].trim_start_matches("ref: ").to_string();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let o = e.run(&["rotate", "secret", "--secret", &new1, "--grace-seconds", "600"], "aoex-ok");
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let now2 = std::fs::read_to_string(&rf).unwrap();
    assert!(now2.contains(&format!("  - ref: {new1}")) && now2.contains("  - ref: safe://bao/kv/ao/user/session#key"), "{now2}");
    // the kinds safe does not rotate say how they are
    let o = e.run(&["rotate", "secret", "--secret", "safe://bao/kv/ao/service/wfen#key"], "aoex-ok");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("aoex usrm rotate service-account wfen"), "{}", text(&o));
    let o = e.run(&["rotate", "secret", "--secret", "safe://bao/kv/ao/nothing#here"], "aoex-ok");
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("openbao-init.sh approle"), "{}", text(&o));
    let o = e.run(&["rotate", "secret", "--secret", &new1, "--grace-seconds", "0"], "aoex-ok");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    // a consumer that does not load the new key: the reference file put back
    let before = std::fs::read_to_string(&rf).unwrap();
    let cur = before.lines().next().unwrap().trim_start_matches("ref: ").to_string();
    // (a rotation's path has a second's stamp: not two within one second)
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let o = e.run(&["rotate", "secret", "--secret", &cur], "aoex-old");
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("the reference file is put back"), "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&rf).unwrap(), before);
    // never a value in the journal or the audit
    let all = e.everything();
    assert!(all.contains("rotate secret: session-key"), "the rotation is audited");
}

/// THE ORDER A LOSS OF POWER ASKS FOR, as the kernel saw it: the new bytes of
/// a configuration file and of a reference file are on the disk before the
/// name points to them, and the directory after it.
#[test]
fn a_rewritten_configuration_and_its_reference_file_are_synced() {
    if Command::new("strace").args(["-e", "trace=none", "true"]).stderr(Stdio::null()).status().map(|s| !s.success()).unwrap_or(true) {
        eprintln!("strace cannot trace here — the order of the syncs is not looked at; skipped");
        return;
    }
    let Some(e) = Estate::start() else { return };
    let log = e.dir.path().join("trace");
    let real = e.command(&["move", "secrets", "--kind", "wfen-credential", "--kind", "service-key"], "aoex-ok");
    let mut c = Command::new("strace");
    c.args(["-f", "-y", "-e", "trace=fsync,fdatasync,rename,renameat,renameat2,openat", "-o"]).arg(&log).arg(real.get_program()).args(real.get_args()).stdin(Stdio::null());
    for (k, v) in real.get_envs() {
        match v {
            Some(v) => c.env(k, v),
            None => c.env_remove(k),
        };
    }
    let o = c.output().unwrap();
    assert!(text(&o).contains("2 moved, 0 failed"), "{}", text(&o));
    let trace = std::fs::read_to_string(&log).unwrap();
    // safe hides its memory (it holds values), so the trace has no paths of its own: the ORDER is what is
    // looked at, of safe's own process: C a file created, S a sync, R a rename
    let own = trace.split_whitespace().next().unwrap();
    let order: String = trace
        .lines()
        .filter_map(|l| l.strip_prefix(own))
        .map(str::trim_start)
        .filter_map(|l| match l {
            l if l.starts_with("fsync(") && l.ends_with("= 0") => Some('S'),
            l if l.starts_with("rename") && l.ends_with("= 0") => Some('R'),
            l if l.starts_with("openat(") && l.contains("O_WRONLY|O_CREAT|O_EXCL") => Some('C'),
            _ => None,
        })
        .collect();
    let files: Vec<&str> = order.split('C').skip(1).collect();
    // a file under its last name: bytes, directory; under a first name: bytes, the name, the directory, for each name
    for f in &files {
        assert!(["SS", "SRS", "SRSRS"].contains(f), "a file or its name was not synced: {f} in {order}\n{trace}");
    }
    assert!(files.contains(&"SRSRS"), "the configuration file is written beside its place first: {order}");
    assert!(files.contains(&"SS"), "the reference file is created in its place: {order}");
}
