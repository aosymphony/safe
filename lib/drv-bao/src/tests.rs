//! The driver against a STAND-IN OpenBao: a few lines of HTTP on the
//! loopback that answer as OpenBao's API does (the live proof against a
//! real OpenBao is the scenario `openbao-live` and `cli/tests/bao_live.rs`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use super::*;
use safe_core::{AoPrincipal, Channel};

type Seen = Arc<Mutex<Vec<(String, String, BTreeMap<String, String>, String)>>>;

/// Serve `answer(method, path, headers, body) -> (status, body)` on a free
/// loopback port; every request is kept in `seen`.
fn stand_in(answer: impl Fn(&str, &str, &BTreeMap<String, String>, &str) -> (u16, String) + Send + 'static) -> (String, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://{}", l.local_addr().unwrap());
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut rd = BufReader::new(s.try_clone().unwrap());
            let mut first = String::new();
            if rd.read_line(&mut first).is_err() || first.trim().is_empty() {
                continue;
            }
            let mut parts = first.split_whitespace();
            let (method, path) = (parts.next().unwrap_or_default().to_string(), parts.next().unwrap_or_default().to_string());
            let mut headers = BTreeMap::new();
            loop {
                let mut h = String::new();
                if rd.read_line(&mut h).is_err() || h.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            let n: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
            let mut body = vec![0u8; n];
            let _ = rd.read_exact(&mut body);
            let body = String::from_utf8_lossy(&body).to_string();
            let (status, out) = answer(&method, &path, &headers, &body);
            log.lock().unwrap().push((method, path, headers, body));
            if status == 0 {
                continue; // carried out, and the connection lost before the answer
            }
            let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
        }
    });
    (addr, seen)
}

fn ctx() -> AccessContext {
    AccessContext::new(AoPrincipal::service("wfen"), Channel::Worker, "test")
}

fn settings(yaml: &str) -> BackendConfig {
    serde_yaml::from_str(yaml).unwrap()
}

/// A token file (0600) in a scratch directory.
fn secret_file(d: &Path, name: &str, value: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let f = d.join(name);
    std::fs::write(&f, value).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    f
}

fn token_backend(addr: &str, d: &Path, more: &str) -> BaoBackend {
    let t = secret_file(d, "token", "t-root\n");
    BaoBackend::open("bao", &settings(&format!("kind: bao\naddress: {addr}\ntoken_file: {}\n{more}", t.display()))).unwrap()
}

fn r(s: &str) -> SecretRef {
    SecretRef::parse(s).unwrap()
}

#[test]
fn the_settings_name_sources_never_values() {
    let ok = |y: &str| BaoConfig::from_settings("bao", &settings(y));
    let c = ok("kind: bao\naddress: https://bao.example.net:8200/\nnamespace: /ao/\nca_file: /etc/pki/ao/ca.pem\nrole_id: r-1\nsecret_id_file: /etc/credstore/ao/sid\nkv_mounts: [kv, team]\n").unwrap();
    assert_eq!(c.address, "https://bao.example.net:8200");
    assert_eq!(c.namespace.as_deref(), Some("ao"));
    assert_eq!(c.kv_mounts, vec!["kv", "team"]);
    assert_eq!(c.database_mounts, vec!["database"]);
    assert!(matches!(&c.auth, Auth::AppRole { mount, role_id: RoleId::Inline(r), secret_id: Source::File(_) } if mount == "approle" && r == "r-1"));
    let t = ok("kind: bao\naddress: http://127.0.0.1:8200\ntoken_ref: env:BAO_T\n").unwrap();
    assert_eq!(t.auth, Auth::Token(Source::Env("BAO_T".into())));
    let j = ok("kind: bao\naddress: https://x\nauth: jwt\njwt_role: ao-wfen\njwt_file: /run/ao/idra.jwt\n").unwrap();
    assert_eq!(j.auth, Auth::Jwt { mount: "jwt".into(), role: "ao-wfen".into(), jwt: Source::File("/run/ao/idra.jwt".into()) });
    let c = ok("kind: bao\naddress: https://x\nauth: cert\ncert_mount: ao-cert\ncert_role: ao\nclient_cert_file: /etc/pki/ao/c.pem\nclient_key_file: /etc/pki/ao/c.key\n").unwrap();
    assert_eq!(c.auth, Auth::Cert { mount: "ao-cert".into(), role: Some("ao".into()) });
    assert_eq!(c.client_cert, Some(("/etc/pki/ao/c.pem".into(), "/etc/pki/ao/c.key".into())));
    assert_eq!((j.auth.method(), c.auth.method()), ("jwt", "cert"));
    for (y, why) in [
        ("kind: bao\n", "names its `address`"),
        ("kind: bao\naddress: http://bao.example.net:8200\ntoken_env: T\n", "loopback only"),
        ("kind: bao\naddress: ftp://x\ntoken_env: T\n", "https://host:port"),
        ("kind: bao\naddress: https://x\n", "name the token's source"),
        ("kind: bao\naddress: https://x\nrole_id: r\n", "secret id's source"),
        ("kind: bao\naddress: https://x\nrole_id: r\nsecret_id: 3f0c-inline-value\n", "holds a value inline"),
        ("kind: bao\naddress: https://x\ntoken_ref: safe://other/kv/t\n", "comes from env: or file:"),
        ("kind: bao\naddress: https://x\nauth: magic\n", "token · approle · jwt · kubernetes · cert"),
        ("kind: bao\naddress: https://x\nauth: cert\n", "client_cert_file and client_key_file"),
        ("kind: bao\naddress: http://127.0.0.1:8200\nauth: cert\nclient_cert_file: /c.pem\nclient_key_file: /k.pem\n", "https:// addresses only"),
        ("kind: bao\naddress: https://x\nauth: jwt\njwt_file: /j\n", "jwt_role"),
        ("kind: bao\naddress: https://x\nauth: jwt\njwt_role: ao\n", "token's source (jwt_file"),
        ("kind: bao\naddress: https://x\nauth: jwt\njwt_role: ao\njwt: eyJ3f0c-inline-value\n", "holds a value inline"),
        ("kind: bao\naddress: https://x\ntoken_env: T\nclient_cert_file: /c.pem\n", "client_cert_file AND client_key_file"),
    ] {
        let e = ok(y).unwrap_err().to_string();
        assert!(e.contains(why), "{y}: {e}");
        assert!(!e.contains("3f0c-inline-value"), "{e}");
    }
    assert!(loopback("http://127.0.0.1:1") && loopback("http://localhost:8200/x") && loopback("http://[::1]:8200") && !loopback("http://10.0.0.1:8200"));
}

#[test]
fn a_reference_names_a_kv_secret_or_a_dynamic_credential() {
    let d = tempfile::tempdir().unwrap();
    let b = token_backend("http://127.0.0.1:1", d.path(), "");
    assert_eq!(b.target(&r("safe://bao/kv/ao/storage/x#password")).unwrap(), Target::Kv { mount: "kv", path: "ao/storage/x" });
    assert_eq!(b.target(&r("safe://bao/database/creds/ao-ro")).unwrap(), Target::Dynamic { path: "database/creds/ao-ro" });
    assert!(b.dynamic(&r("safe://bao/database/creds/ao-ro#password")) && !b.dynamic(&r("safe://bao/kv/x")));
    for bad in ["safe://bao/transit/keys/k", "safe://bao/database/roles/x", "safe://bao/kv"] {
        assert!(matches!(b.target(&r(bad)), Err(SafeError::InvalidRef { .. })), "{bad}");
    }
    // nothing was asked of the server: no login yet
    assert!(b.session().is_none());
}

#[test]
fn kv_v2_read_field_version_list_and_versions() {
    let (addr, seen) = stand_in(|m, p, h, _| {
        if h.get("x-vault-token").map(String::as_str) != Some("t-root") {
            return (403, r#"{"errors":["permission denied"]}"#.into());
        }
        match (m, p) {
            ("GET", "/v1/kv/data/ao/db") => (200, r#"{"data":{"data":{"password":"hunter2","port":5432},"metadata":{"version":3}}}"#.into()),
            ("GET", "/v1/kv/data/ao/db?version=1") => (200, r#"{"data":{"data":{"password":"old-pw"},"metadata":{"version":1}}}"#.into()),
            ("GET", "/v1/kv/data/ao/deleted") => (404, r#"{"data":{"data":null,"metadata":{"version":2,"deletion_time":"2026-11-26T00:00:00Z"}}}"#.into()),
            ("GET", "/v1/kv/metadata/ao?list=true") => (200, r#"{"data":{"keys":["db","sub/"]}}"#.into()),
            ("GET", "/v1/kv/metadata/ao/db") => (200, r#"{"data":{"current_version":3,"versions":{"1":{"created_time":"2026-11-01T00:00:00Z","deletion_time":"","destroyed":false},"2":{"created_time":"2026-11-02T00:00:00Z","deletion_time":"2026-11-03T00:00:00Z","destroyed":true},"3":{"created_time":"2026-11-04T00:00:00Z","deletion_time":"","destroyed":false}}}}"#.into()),
            _ => (404, r#"{"errors":[]}"#.into()),
        }
    });
    let d = tempfile::tempdir().unwrap();
    let b = token_backend(&addr, d.path(), "namespace: ao\n");
    let get = |s: &str| pollster::block_on(b.get(&r(s), &ctx()));
    assert_eq!(get("safe://bao/kv/ao/db#password").unwrap().expose(), b"hunter2");
    assert_eq!(get("safe://bao/kv/ao/db#port").unwrap().expose(), b"5432", "a number as its text");
    assert!(matches!(get("safe://bao/kv/ao/db#nope"), Err(SafeError::NotFound { .. })));
    assert!(matches!(get("safe://bao/kv/ao/db"), Err(SafeError::NotFound { .. })), "no field named: the field `value`");
    assert!(matches!(get("safe://bao/kv/ao/deleted#password"), Err(SafeError::NotFound { .. })));
    assert!(matches!(get("safe://bao/kv/ao/none#password"), Err(SafeError::NotFound { .. })));
    assert_eq!(b.get_version(&r("safe://bao/kv/ao/db#password"), Some(1)).unwrap().expose(), b"old-pw");
    assert_eq!(pollster::block_on(b.list(&r("safe://bao/kv/ao"), &ctx())).unwrap(), vec!["db", "sub/"]);
    let v = pollster::block_on(b.versions(&r("safe://bao/kv/ao/db"), &ctx())).unwrap();
    assert_eq!(v.iter().map(|x| (x.version, x.current, x.destroyed)).collect::<Vec<_>>(), vec![(1, false, false), (2, false, true), (3, true, false)]);
    // a configured token is the operator's: no session of AO's, nothing revoked at the end
    assert!(b.session().is_none());
    pollster::block_on(b.end_session()).unwrap();
    let seen = seen.lock().unwrap();
    assert!(seen.iter().all(|(_, _, h, _)| h.get("x-vault-namespace").map(String::as_str) == Some("ao")), "the namespace goes on every request");
    assert!(!seen.iter().any(|(_, p, _, _)| p.contains("revoke")));
}

#[test]
fn a_kv_mount_of_version_1_is_read_written_and_listed_without_versions() {
    let (addr, seen) = stand_in(|m, p, _, _| match (m, p) {
        ("GET", "/v1/old/ao/db") => (200, r#"{"lease_duration":2764800,"data":{"user":"ao","password":"hunter1"}}"#.into()),
        ("GET", "/v1/old/ao?list=true") => (200, r#"{"data":{"keys":["db","sub/"]}}"#.into()),
        ("POST", "/v1/old/ao/db" | "/v1/old/ao/new") => (204, String::new()),
        _ => (404, r#"{"errors":[]}"#.into()),
    });
    let d = tempfile::tempdir().unwrap();
    let b = token_backend(&addr, d.path(), "kv1_mounts: [old, secret]\n");
    assert_eq!((b.config().kv_mounts.clone(), b.kv_all()), (vec!["kv".to_string()], vec!["kv", "old", "secret"]), "the default gives way");
    assert_eq!(pollster::block_on(b.get(&r("safe://bao/old/ao/db#password"), &ctx())).unwrap().expose(), b"hunter1");
    assert!(matches!(pollster::block_on(b.get(&r("safe://bao/old/ao/none#password"), &ctx())), Err(SafeError::NotFound { .. })));
    assert_eq!(pollster::block_on(b.list(&r("safe://bao/old/ao"), &ctx())).unwrap(), vec!["db", "sub/"]);
    for e in [b.get_version(&r("safe://bao/old/ao/db#password"), Some(1)).map(drop).unwrap_err(), pollster::block_on(b.versions(&r("safe://bao/old/ao/db"), &ctx())).map(drop).unwrap_err()] {
        assert!(matches!(e, SafeError::NotSupported { .. }) && e.to_string().contains("version 1"), "{e}");
    }
    for (at, v) in [("safe://bao/old/ao/db#password", "new-pw"), ("safe://bao/old/ao/new#token", "t-1")] {
        pollster::block_on(b.store(&r(at), Secret::from_vec(v.as_bytes().to_vec()), &ctx())).unwrap();
    }
    let seen = seen.lock().unwrap();
    let body = |path: &str| seen.iter().find(|(m, p, _, _)| m == "POST" && p == path).map(|x| serde_json::from_str::<Value>(&x.3).unwrap()).unwrap();
    assert_eq!(body("/v1/old/ao/db"), json!({"user": "ao", "password": "new-pw"}), "the other fields stay");
    assert_eq!(body("/v1/old/ao/new"), json!({"token": "t-1"}));
    let e = BaoConfig::from_settings("bao", &settings("kind: bao\naddress: https://x\ntoken_env: T\nkv_mounts: [kv]\nkv1_mounts: [kv]\n")).unwrap_err().to_string();
    assert!(e.contains("one of them"), "{e}");
}

#[test]
fn a_write_keeps_the_other_fields_and_checks_the_version() {
    let (addr, seen) = stand_in(|m, p, _, _| match (m, p) {
        ("GET", "/v1/kv/data/ao/db") => (200, r#"{"data":{"data":{"user":"ao","password":"old"},"metadata":{"version":4}}}"#.into()),
        ("POST", "/v1/kv/data/ao/db") => (200, r#"{"data":{"version":5}}"#.into()),
        ("GET", "/v1/kv/data/ao/new") => (404, r#"{"errors":[]}"#.into()),
        ("GET", "/v1/kv/metadata/ao/new") => (404, r#"{"errors":[]}"#.into()),
        ("POST", "/v1/kv/data/ao/new") => (200, "{}".into()),
        ("POST", "/v1/kv/data/ao/raced") => (400, r#"{"errors":["check-and-set parameter did not match the current version"]}"#.into()),
        _ => (404, r#"{"errors":[]}"#.into()),
    });
    let d = tempfile::tempdir().unwrap();
    let b = token_backend(&addr, d.path(), "");
    let put = |s: &str, v: &str| pollster::block_on(b.store(&r(s), Secret::from_vec(v.as_bytes().to_vec()), &ctx()));
    put("safe://bao/kv/ao/db#password", "new-pw").unwrap();
    put("safe://bao/kv/ao/new#token", "t-1").unwrap();
    let e = put("safe://bao/kv/ao/raced#x", "v-raced").unwrap_err().to_string();
    assert!(e.contains("check-and-set") && !e.contains("v-raced"), "{e}");
    assert!(put("safe://bao/kv/ao/db#password", "").is_err(), "an empty value is not stored");
    assert!(put("safe://bao/database/creds/ro", "x").is_err(), "a dynamic credential is not stored");
    let seen = seen.lock().unwrap();
    let body = |path: &str| seen.iter().find(|(m, p, _, _)| m == "POST" && p == path).map(|x| serde_json::from_str::<Value>(&x.3).unwrap()).unwrap();
    assert_eq!(body("/v1/kv/data/ao/db"), json!({"options": {"cas": 4}, "data": {"user": "ao", "password": "new-pw"}}));
    assert_eq!(body("/v1/kv/data/ao/new"), json!({"options": {"cas": 0}, "data": {"token": "t-1"}}));
}

#[test]
fn an_approle_login_is_a_session_of_its_own_and_is_ended() {
    let (addr, seen) = stand_in(|m, p, h, b| match (m, p) {
        ("POST", "/v1/auth/ao-approle/login") if b.contains("\"role_id\":\"r-1\"") && b.contains("\"secret_id\":\"s-1\"") => {
            (200, r#"{"auth":{"client_token":"t-login","accessor":"acc-7","lease_duration":1200,"renewable":true}}"#.into())
        }
        ("POST", "/v1/auth/ao-approle/login") => (400, r#"{"errors":["invalid role or secret ID"]}"#.into()),
        ("GET", "/v1/kv/data/x") if h.get("x-vault-token").map(String::as_str) == Some("t-login") => (200, r#"{"data":{"data":{"value":"v"},"metadata":{"version":1}}}"#.into()),
        ("POST", "/v1/auth/token/revoke-self") => (204, String::new()),
        _ => (403, r#"{"errors":["permission denied"]}"#.into()),
    });
    let d = tempfile::tempdir().unwrap();
    let sid = secret_file(d.path(), "sid", "s-1\n");
    let open = |role: &str| BaoBackend::open("bao", &settings(&format!("kind: bao\naddress: {addr}\napprole_mount: ao-approle\nrole_id: {role}\nsecret_id_file: {}\n", sid.display()))).unwrap();
    let b = open("r-1");
    assert!(b.session().is_none(), "no login before the first request");
    assert_eq!(pollster::block_on(b.get(&r("safe://bao/kv/x"), &ctx())).unwrap().expose(), b"v");
    let s = b.session().unwrap();
    assert_eq!((s.id.0.as_str(), s.method.as_str(), s.ttl.as_secs(), s.renewable), ("acc-7", "approle", 1200, true));
    pollster::block_on(b.end_session()).unwrap();
    assert!(b.session().is_none());
    drop(b);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.iter().filter(|(_, p, _, _)| p == "/v1/auth/ao-approle/login").count(), 1, "one login for the session");
        assert_eq!(seen.iter().filter(|(_, p, _, _)| p == "/v1/auth/token/revoke-self").count(), 1, "ended once, not again when dropped");
    }
    // a driver dropped with its session still open ends it
    let b2 = open("r-1");
    pollster::block_on(b2.get(&r("safe://bao/kv/x"), &ctx())).unwrap();
    drop(b2);
    assert_eq!(seen.lock().unwrap().iter().filter(|(_, p, _, _)| p == "/v1/auth/token/revoke-self").count(), 2);
    // a session left to the tracker is forgotten, not revoked
    let b3 = open("r-1");
    pollster::block_on(b3.get(&r("safe://bao/kv/x"), &ctx())).unwrap();
    b3.leave_session();
    assert!(b3.session().is_none());
    drop(b3);
    assert_eq!(seen.lock().unwrap().iter().filter(|(_, p, _, _)| p == "/v1/auth/token/revoke-self").count(), 2, "left: not revoked");
    // a wrong role: OpenBao's words, not the secret id
    let e = pollster::block_on(open("r-wrong").get(&r("safe://bao/kv/x"), &ctx())).err().unwrap().to_string();
    assert!(e.contains("AppRole login") && e.contains("invalid role or secret ID") && !e.contains("s-1"), "{e}");
}

#[test]
fn a_jwt_login_presents_the_token_to_its_role_and_is_a_session() {
    let (addr, seen) = stand_in(|m, p, h, b| match (m, p) {
        ("POST", "/v1/auth/oidc-idra/login") if b.contains("\"role\":\"ao-wfen\"") && b.contains("\"jwt\":\"eyJ.payload.sig\"") => {
            (200, r#"{"auth":{"client_token":"t-jwt","accessor":"acc-j","lease_duration":600,"renewable":false}}"#.into())
        }
        ("POST", "/v1/auth/oidc-idra/login") => (400, r#"{"errors":["error validating token: invalid audience (aud) claim"]}"#.into()),
        ("GET", "/v1/kv/data/x") if h.get("x-vault-token").map(String::as_str) == Some("t-jwt") => (200, r#"{"data":{"data":{"value":"v"},"metadata":{"version":1}}}"#.into()),
        ("POST", "/v1/auth/token/revoke-self") => (204, String::new()),
        _ => (403, r#"{"errors":["permission denied"]}"#.into()),
    });
    let d = tempfile::tempdir().unwrap();
    let open = |jwt: &str| {
        let f = secret_file(d.path(), "jwt", jwt);
        BaoBackend::open("bao", &settings(&format!("kind: bao\naddress: {addr}\nauth: jwt\njwt_mount: oidc-idra\njwt_role: ao-wfen\njwt_file: {}\n", f.display()))).unwrap()
    };
    let b = open("eyJ.payload.sig\n");
    assert_eq!(pollster::block_on(b.get(&r("safe://bao/kv/x"), &ctx())).unwrap().expose(), b"v");
    let s = b.session().unwrap();
    assert_eq!((s.id.0.as_str(), s.method.as_str(), s.ttl.as_secs()), ("acc-j", "jwt", 600));
    drop(b);
    assert_eq!(seen.lock().unwrap().iter().filter(|(_, p, _, _)| p == "/v1/auth/token/revoke-self").count(), 1, "the JWT login's token is AO's: ended");
    let e = pollster::block_on(open("eyJ.other.sig").get(&r("safe://bao/kv/x"), &ctx())).err().unwrap().to_string();
    assert!(e.contains("JWT login at auth/oidc-idra (role ao-wfen)") && e.contains("invalid audience") && !e.contains("eyJ.other"), "{e}");
}

#[test]
fn a_pod_logs_in_with_the_token_kubernetes_gave_it() {
    let (addr, seen) = stand_in(|m, p, h, b| match (m, p) {
        ("POST", "/v1/auth/k8s-prod/login") if b.contains("\"role\":\"ao-engine\"") && b.contains("\"jwt\":\"eyJ.pod.sig\"") => {
            (200, r#"{"auth":{"client_token":"t-pod","accessor":"acc-k","lease_duration":600,"renewable":true}}"#.into())
        }
        ("POST", "/v1/auth/k8s-prod/login") => (403, r#"{"errors":["service account name not authorized"]}"#.into()),
        ("GET", "/v1/kv/data/x") if h.get("x-vault-token").map(String::as_str) == Some("t-pod") => (200, r#"{"data":{"data":{"value":"v"},"metadata":{"version":1}}}"#.into()),
        ("POST", "/v1/auth/token/revoke-self") => (204, String::new()),
        _ => (403, r#"{"errors":["permission denied"]}"#.into()),
    });
    let d = tempfile::tempdir().unwrap();
    // as the kubelet writes it: readable for every account of the pod
    let f = d.path().join("token");
    let open = |token: &str| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(&f, token).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        BaoBackend::open("bao", &settings(&format!("kind: bao\naddress: {addr}\nauth: kubernetes\nkubernetes_mount: k8s-prod\nkubernetes_role: ao-engine\nkubernetes_token_file: {}\n", f.display()))).unwrap()
    };
    let b = open("eyJ.pod.sig");
    assert_eq!(pollster::block_on(b.get(&r("safe://bao/kv/x"), &ctx())).unwrap().expose(), b"v");
    assert_eq!(b.session().unwrap().method, "kubernetes");
    drop(b);
    assert_eq!(seen.lock().unwrap().iter().filter(|(_, p, _, _)| p == "/v1/auth/token/revoke-self").count(), 1, "the login's token is AO's: ended");
    let e = pollster::block_on(open("eyJ.other.sig").get(&r("safe://bao/kv/x"), &ctx())).err().unwrap().to_string();
    assert!(e.contains("Kubernetes login at auth/k8s-prod (role ao-engine)") && !e.contains("eyJ.other"), "{e}");
}

#[test]
fn a_dynamic_credential_is_leased_renewed_and_revoked() {
    let (addr, seen) = stand_in(|m, p, _, b| match (m, p) {
        ("GET", "/v1/database/creds/ao-ro") => (200, r#"{"lease_id":"database/creds/ao-ro/L1","lease_duration":60,"renewable":true,"data":{"username":"v-ao-ro-1","password":"dyn-pw-1"}}"#.into()),
        ("PUT", "/v1/sys/leases/renew") if b.contains("database/creds/ao-ro/L1") => (200, r#"{"lease_id":"database/creds/ao-ro/L1","lease_duration":90,"renewable":true}"#.into()),
        ("PUT", "/v1/sys/leases/renew") => (400, r#"{"errors":["lease not found"]}"#.into()),
        ("PUT", "/v1/sys/leases/revoke") => (204, String::new()),
        ("PUT", "/v1/auth/token/renew-accessor") => (200, r#"{"auth":{"lease_duration":600,"renewable":true}}"#.into()),
        ("PUT", "/v1/auth/token/revoke-accessor") => (400, r#"{"errors":["invalid accessor"]}"#.into()),
        _ => (404, r#"{"errors":[]}"#.into()),
    });
    let d = tempfile::tempdir().unwrap();
    let b = token_backend(&addr, d.path(), "");
    let whole = pollster::block_on(b.lease(&r("safe://bao/database/creds/ao-ro"), &ctx())).unwrap();
    assert_eq!((whole.id.0.as_str(), whole.ttl.as_secs(), whole.renewable), ("database/creds/ao-ro/L1", 60, true));
    assert_eq!(serde_json::from_slice::<Value>(whole.secret.expose()).unwrap(), json!({"username": "v-ao-ro-1", "password": "dyn-pw-1"}));
    let one = pollster::block_on(b.lease(&r("safe://bao/database/creds/ao-ro#password"), &ctx())).unwrap();
    assert_eq!(one.secret.expose(), b"dyn-pw-1");
    let again = pollster::block_on(b.renew(&one)).unwrap();
    assert_eq!((again.ttl.as_secs(), again.secret.expose()), (90, &b"dyn-pw-1"[..]));
    assert_eq!(pollster::block_on(b.renew_id(LeaseKind::Dynamic, &one.id)).unwrap().ttl.as_secs(), 90);
    assert!(matches!(pollster::block_on(b.renew_id(LeaseKind::Dynamic, &LeaseId("database/creds/ao-ro/gone".into()))), Err(SafeError::NotFound { .. })), "a lease OpenBao no longer has");
    pollster::block_on(b.revoke(&one)).unwrap();
    assert_eq!(pollster::block_on(b.renew_id(LeaseKind::Token, &LeaseId("acc-7".into()))).unwrap().ttl.as_secs(), 600);
    assert!(matches!(pollster::block_on(b.revoke_id(LeaseKind::Token, &LeaseId("acc-0".into()))), Err(SafeError::NotFound { .. })));
    // a field the role's credential has not: the account made is revoked, not left behind
    let before = seen.lock().unwrap().iter().filter(|(_, p, _, _)| p == "/v1/sys/leases/revoke").count();
    assert!(pollster::block_on(b.lease(&r("safe://bao/database/creds/ao-ro#nope"), &ctx())).is_err());
    assert_eq!(seen.lock().unwrap().iter().filter(|(_, p, _, _)| p == "/v1/sys/leases/revoke").count(), before + 1);
    // get refuses a dynamic credential; a probe leases and revokes at once
    assert!(matches!(pollster::block_on(b.get(&r("safe://bao/database/creds/ao-ro"), &ctx())), Err(SafeError::NotSupported { .. })));
    pollster::block_on(b.probe(&r("safe://bao/database/creds/ao-ro"), &ctx())).unwrap();
    assert_eq!(seen.lock().unwrap().iter().filter(|(_, p, _, _)| p == "/v1/sys/leases/revoke").count(), before + 2);
}

#[test]
fn a_sealed_or_refusing_server_is_a_clean_error_without_data() {
    let (addr, _) = stand_in(|_, p, _, _| match p {
        "/v1/sys/seal-status" => (200, r#"{"sealed":true}"#.into()),
        "/v1/kv/data/denied" => (403, r#"{"errors":["1 error occurred:\n\t* permission denied\n\n"],"data":{"password":"leak-me"}}"#.into()),
        "/v1/kv/data/garbage" => (200, "leak-me-too <html>".into()),
        _ => (503, r#"{"errors":["Vault is sealed"]}"#.into()),
    });
    let d = tempfile::tempdir().unwrap();
    let b = token_backend(&addr, d.path(), "");
    assert!(b.sealed().unwrap());
    let e = pollster::block_on(b.get(&r("safe://bao/kv/ao/db#password"), &ctx())).err().unwrap();
    assert!(matches!(e, SafeError::Backend { .. }));
    assert!(e.to_string().contains("OpenBao is sealed"), "{e}");
    assert_eq!(e.exit_code(), 1);
    let e = pollster::block_on(b.get(&r("safe://bao/kv/denied#password"), &ctx())).err().unwrap().to_string();
    assert!(e.contains("permission denied") && !e.contains("leak-me"), "{e}");
    let e = pollster::block_on(b.get(&r("safe://bao/kv/garbage#password"), &ctx())).err().unwrap().to_string();
    assert!(e.contains("no JSON") && !e.contains("leak-me-too"), "{e}");
    // nobody listens: the transport's error, by name
    let dead = token_backend("http://127.0.0.1:1", d.path(), "timeout: 2\n");
    assert!(matches!(pollster::block_on(dead.get(&r("safe://bao/kv/x#p"), &ctx())), Err(SafeError::Backend { .. })));
}

#[test]
fn a_ca_file_must_hold_a_certificate() {
    let d = tempfile::tempdir().unwrap();
    let ca = d.path().join("ca.pem");
    std::fs::write(&ca, "no pem\n").unwrap();
    let t = secret_file(d.path(), "token", "t");
    let e = BaoBackend::open("bao", &settings(&format!("kind: bao\naddress: https://127.0.0.1:1\nca_file: {}\ntoken_file: {}\n", ca.display(), t.display()))).err().unwrap().to_string();
    assert!(e.contains("no certificate"), "{e}");
}

#[test]
fn a_sealed_or_unreachable_member_is_passed_over_for_the_next() {
    let d = tempfile::tempdir().unwrap();
    // member 1 sealed (503), member 2 answers; a third address that nobody listens on
    let (sealed, _) = stand_in(|_, _, _, _| (503, r#"{"errors":["Vault is sealed"]}"#.into()));
    let (good, seen) = stand_in(|m, p, _, _| match (m, p) {
        ("GET", "/v1/kv/data/ao/app") => (200, r#"{"data":{"data":{"password":"pw-1"},"metadata":{"version":1}}}"#.into()),
        _ => (404, "{}".into()),
    });
    // a port nothing listens on: 1 — below 1024 no test can bind it, so it stays refused (a listener's freed port is handed to the next socket that asks)
    let dead = "http://127.0.0.1:1".to_string();
    let b = token_backend(&sealed, d.path(), &format!("fallback_addresses: [\"{dead}\", \"{good}\"]\n"));
    assert_eq!(b.config().fallbacks, vec![dead.clone(), good.clone()]);
    let v = pollster::block_on(b.get(&r("safe://bao/kv/ao/app#password"), &ctx())).unwrap();
    assert_eq!(v.expose(), b"pw-1");
    assert_eq!(b.current_member(), good, "the member that answered is asked first from now on");
    pollster::block_on(b.get(&r("safe://bao/kv/ao/app#password"), &ctx())).unwrap();
    assert_eq!(seen.lock().unwrap().len(), 2, "the second request went straight to the answering member");
    // every member sealed: the error says so and holds no data
    let (s2, _) = stand_in(|_, _, _, _| (503, r#"{"errors":["Vault is sealed"]}"#.into()));
    let all_sealed = token_backend(&sealed, d.path(), &format!("fallback_addresses: [{s2}]\n"));
    let e = pollster::block_on(all_sealed.get(&r("safe://bao/kv/ao/app#password"), &ctx())).err().unwrap().to_string();
    assert!(e.contains("sealed"), "{e}");
    // a fallback in clear text off the loopback is refused like the address
    let bad = BaoConfig::from_settings("bao", &settings("kind: bao\naddress: https://a:8200\nfallback_addresses: [\"http://b.example.net:8200\"]\ntoken_env: T\n")).unwrap_err().to_string();
    assert!(bad.contains("loopback only"), "{bad}");
}

/// A member that carries the request out and whose answer is lost: what makes
/// or changes something is not asked of the next member.
#[test]
fn a_request_whose_answer_was_lost_is_not_made_twice() {
    let d = tempfile::tempdir().unwrap();
    let kept = Arc::new(Mutex::new((1u64, "old-1".to_string())));
    let of = |kept: &Arc<Mutex<(u64, String)>>, lose: bool| {
        let kept = kept.clone();
        move |m: &str, p: &str, _: &BTreeMap<String, String>, body: &str| -> (u16, String) {
            let mut k = kept.lock().unwrap();
            match (m, p) {
                ("GET", "/v1/database/creds/ro") if lose => (0, String::new()),
                ("GET", "/v1/database/creds/ro") => (200, r#"{"lease_id":"database/creds/ro/2","lease_duration":60,"renewable":true,"data":{"username":"v-2","password":"p-2"}}"#.into()),
                ("GET", "/v1/kv/data/ao/app") => (200, format!(r#"{{"data":{{"data":{{"password":"{}"}},"metadata":{{"version":{}}}}}}}"#, k.1, k.0)),
                ("POST", "/v1/kv/data/ao/app") => {
                    let v: Value = serde_json::from_str(body).unwrap();
                    if v["options"]["cas"].as_u64() != Some(k.0) {
                        return (400, r#"{"errors":["check-and-set parameter did not match the current version"]}"#.into());
                    }
                    *k = (k.0 + 1, v["data"]["password"].as_str().unwrap().to_string());
                    (if lose { 0 } else { 200 }, "{}".into())
                }
                _ => (404, "{}".into()),
            }
        }
    };
    let (first, asked1) = stand_in(of(&kept, true));
    let (second, asked2) = stand_in(of(&kept, false));
    let b = token_backend(&first, d.path(), &format!("fallback_addresses: [{second}]\n"));
    // an account: the first member may have made one — a second is not made
    let e = pollster::block_on(b.lease(&r("safe://bao/database/creds/ro"), &ctx())).err().expect("no answer is no lease").to_string();
    assert!(e.contains("may have been carried out"), "{e}");
    assert_eq!((asked1.lock().unwrap().len(), asked2.lock().unwrap().len()), (1, 0), "the account is asked for once");
    // a write whose answer is lost: the secret says that it was made
    pollster::block_on(b.store(&r("safe://bao/kv/ao/app#password"), Secret::from_vec(b"new-2".to_vec()), &ctx())).unwrap();
    assert_eq!(*kept.lock().unwrap(), (2, "new-2".to_string()), "written once, and said so");
}

#[test]
fn a_signing_key_gives_its_public_key_and_signatures_only() {
    use safe_core::{KeyAlgorithm, KeyBackend, KeyRef, KeyVersion};
    let d = tempfile::tempdir().unwrap();
    let (addr, seen) = stand_in(|m, p, _, _| match (m, p) {
        ("GET", "/v1/transit/keys/web") => (200, r#"{"data":{"type":"ed25519","exportable":false,"latest_version":2,"min_decryption_version":1,"keys":{"1":{"creation_time":"2024-02-29T00:00:01.5Z","public_key":"x"},"2":{"creation_time":"1970-01-02T00:00:00Z","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}}}"#.into()),
        ("GET", "/v1/transit/keys/late") => (200, r#"{"data":{"type":"ecdsa-p256","latest_version":2,"keys":{"2":{"public_key":"-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n"}}}}"#.into()),
        ("GET", "/v1/transit/keys/kek") => (200, r#"{"data":{"type":"aes256-gcm96","latest_version":1,"keys":{"1":5}}}"#.into()),
        ("GET", _) => (404, r#"{"errors":[]}"#.into()),
        (_, "/v1/transit/sign/web") => (200, r#"{"data":{"signature":"vault:v2:c2lnbmVk"}}"#.into()),
        (_, "/v1/transit/sign/late") => (200, r#"{"data":{"signature":"vault:v1:c2lnbmVk"}}"#.into()),
        _ => (204, String::new()),
    });
    let b = token_backend(&addr, d.path(), "");
    let k = |s: &str| KeyRef::parse(&format!("safe://bao/transit/{s}")).unwrap();
    let s = pollster::block_on(b.state(&k("web"), &ctx())).unwrap();
    assert!(s.signs());
    assert_eq!(s.versions, [(KeyVersion(1), 1_709_164_801), (KeyVersion(2), 86_400)]);
    assert_eq!(s.public_key.unwrap(), "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PUBLIC KEY-----\n");
    assert_eq!(pollster::block_on(b.sign(&k("web"), b"text", &ctx())).unwrap(), (KeyVersion(2), b"signed".to_vec()));
    let e = pollster::block_on(b.sign(&k("late"), b"text", &ctx())).unwrap_err().to_string();
    assert!(e.contains("no signature of version 2"), "another version's signature: {e}");
    let e = pollster::block_on(b.sign(&k("kek"), b"text", &ctx())).unwrap_err().to_string();
    assert!(e.contains("is no signing key"), "{e}");
    assert!(!format!("{:?}", seen.lock().unwrap()).contains("sign/kek"), "not asked");
    assert!(matches!(pollster::block_on(b.create(&k("new"), KeyAlgorithm::EcP256, &ctx())), Err(SafeError::NotFound { .. })), "this stand-in makes nothing");
    let asked = format!("{:?}", seen.lock().unwrap());
    assert!(asked.contains("ecdsa-p256") && asked.contains("exportable"), "{asked}");
}

#[test]
fn a_transit_key_is_named_by_its_mount_and_is_never_made_twice() {
    use safe_core::{KeyBackend, KeyRef, KeyVersion};
    let d = tempfile::tempdir().unwrap();
    let (addr, seen) = stand_in(|m, p, _, _| match (m, p) {
        ("GET", "/v1/kek/acme/keys/r10y") => (200, r#"{"data":{"type":"aes256-gcm96","exportable":false,"latest_version":3,"min_decryption_version":2,"min_available_version":0,"keys":{"2":20,"3":30}}}"#.into()),
        ("GET", _) => (404, r#"{"errors":[]}"#.into()),
        (_, "/v1/kek/acme/datakey/plaintext/r10y") => (200, r#"{"data":{"plaintext":"dG9vIHNob3J0","ciphertext":"vault:v3:abc"}}"#.into()),
        _ => (204, String::new()),
    });
    let b = token_backend(&addr, d.path(), "");
    let k = |s: &str| KeyRef::parse(s).unwrap();
    for bad in ["safe://bao/kv/r10y", "safe://bao/kekx/r10y", "safe://bao/r10y"] {
        assert!(matches!(b.key_target(&k(bad)), Err(SafeError::InvalidRef { .. })), "{bad}");
    }
    let key = k("safe://bao/kek/acme/r10y");
    assert_eq!(b.key_target(&key).unwrap(), ("kek/acme", "r10y"));
    let s = pollster::block_on(b.state(&key, &ctx())).unwrap();
    assert_eq!((s.latest, s.oldest_usable, s.oldest_kept, s.versions.len()), (KeyVersion(3), KeyVersion(2), KeyVersion(1), 2));
    assert!(pollster::block_on(b.create(&key, safe_core::KeyAlgorithm::Aes256, &ctx())).unwrap_err().to_string().contains("exists already"));
    assert!(pollster::block_on(KeyBackend::destroy(&b, &key, KeyVersion(2), &ctx())).is_err(), "a version that unwraps is not destroyed");
    assert!(pollster::block_on(b.end_before(&key, KeyVersion(4), &ctx())).unwrap_err().to_string().contains("does not exist"));
    let e = match pollster::block_on(b.generate_dek(&key, &ctx())) { Err(e) => e.to_string(), Ok(_) => panic!("a short data key") };
    assert!(e.contains("no 256-bit data key") && !e.contains("dG9v"), "{e}");
    let asked = format!("{:?}", seen.lock().unwrap());
    assert!(!asked.contains("trim") && !asked.contains("/config") && !asked.contains("rotate"), "refused before anything was asked for: {asked}");
}
