//! The driver against a REAL KMIP server: PyKMIP's (`pykmip-server`), on the
//! loopback with a throwaway CA, mutual TLS (TLS 1.2, ECDHE-ECDSA-AES-GCM).
//! It runs when `AO_SAFE_PYKMIP_PYTHON` names a Python with PyKMIP; SKIP
//! otherwise (the gate hosts have it).

use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use safe_core::{AccessContext, AoPrincipal, Channel, KeyAlgorithm, KeyBackend, KeyRef, KeyVersion};
use safe_drv_kmip::KmipBackend;

/// The server in a process group of its own: pykmip-server forks its policy
/// monitor (multiprocessing), which a kill of the server alone leaves behind
/// — holding every descriptor the test inherited (a build lock among them).
/// The whole group goes.
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = Command::new("kill").args(["-KILL", "--", &format!("-{}", self.0.id())]).status();
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sh(dir: &Path, cmd: &str) {
    let ok = Command::new("sh").arg("-c").arg(cmd).current_dir(dir).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success();
    assert!(ok, "{cmd}");
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn pki(d: &Path) {
    for ca in ["ca", "other-ca"] {
        sh(d, &format!("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj '/CN=kmip test {ca}' -keyout {ca}.key -out {ca}.pem"));
    }
    sh(d, "printf 'subjectAltName=IP:127.0.0.1\\nextendedKeyUsage=serverAuth\\n' > s.ext && printf 'extendedKeyUsage=clientAuth\\n' > c.ext");
    sh(d, "openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj '/CN=127.0.0.1' -keyout server.key -out server.csr && openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile s.ext -out server.pem");
    for (n, ca) in [("client", "ca"), ("rogue", "other-ca")] {
        sh(d, &format!("openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj '/CN=ao-safe-{n}' -keyout {n}.key -out {n}.csr && openssl x509 -req -in {n}.csr -CA {ca}.pem -CAkey {ca}.key -CAcreateserial -days 2 -extfile c.ext -out {n}.pem && chmod 600 {n}.key"));
    }
}

fn start(python: &str, d: &Path, port: u16) -> Server {
    std::fs::create_dir_all(d.join("policies")).unwrap();
    let conf = format!(
        "[server]\nhostname=127.0.0.1\nport={port}\ncertificate_path={0}/server.pem\nkey_path={0}/server.key\nca_path={0}/ca.pem\nauth_suite=TLS1.2\npolicy_path={0}/policies\nenable_tls_client_auth=True\ntls_cipher_suites=TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256\nlogging_level=INFO\ndatabase_path={0}/kmip.db\n",
        d.display()
    );
    std::fs::write(d.join("server.conf"), conf).unwrap();
    let child = Command::new(python)
        .args(["-I", "-W", "ignore", "-c", "import sys; from kmip.services.server.server import main; sys.argv=['pykmip-server','-f',sys.argv[1],'-l',sys.argv[2]]; main()"])
        .arg(d.join("server.conf"))
        .arg(d.join("server.log"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let s = Server(child);
    let t = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(t.elapsed() < Duration::from_secs(30), "pykmip-server does not listen on {port}: {}", std::fs::read_to_string(d.join("server.log")).unwrap_or_default());
        std::thread::sleep(Duration::from_millis(200));
    }
    s
}

fn backend(d: &Path, port: u16, client: &str) -> KmipBackend {
    let y = format!("kind: kmip\naddress: 127.0.0.1:{port}\nca_file: {0}/ca.pem\nclient_cert_file: {0}/{client}.pem\nclient_key_file: {0}/{client}.key\ntimeout_seconds: '10'\n", d.display());
    KmipBackend::open("km", &serde_yaml::from_str(&y).unwrap()).unwrap()
}

#[test]
fn a_key_encryption_key_lives_in_pykmip_and_never_leaves_it() {
    let Ok(python) = std::env::var("AO_SAFE_PYKMIP_PYTHON") else {
        eprintln!("SKIP: AO_SAFE_PYKMIP_PYTHON names no Python with PyKMIP");
        return;
    };
    let d = tempfile::tempdir().unwrap();
    pki(d.path());
    let port = free_port();
    let _server = start(&python, d.path(), port);
    let b = backend(d.path(), port, "client");
    let ctx = AccessContext::new(AoPrincipal::service("prot"), Channel::Cli, "test");
    let k = KeyRef::parse("safe://km/kek/acme/files").unwrap();

    // made once, never twice; no signing key
    assert_eq!(pollster::block_on(b.create(&k, KeyAlgorithm::Aes256, &ctx)).unwrap(), KeyVersion(1));
    assert!(pollster::block_on(b.create(&k, KeyAlgorithm::Aes256, &ctx)).unwrap_err().to_string().contains("exists already"));
    let e = pollster::block_on(b.create(&KeyRef::parse("safe://km/sign/x").unwrap(), KeyAlgorithm::EcP256, &ctx)).unwrap_err().to_string();
    assert!(e.contains("key-encryption keys"), "{e}");
    let st = pollster::block_on(b.state(&k, &ctx)).unwrap();
    assert_eq!((st.latest, st.oldest_usable, st.oldest_kept, st.exportable), (KeyVersion(1), KeyVersion(1), KeyVersion(1), false));

    // a data key wrapped in the key manager and unwrapped there
    let (dek1, w1) = pollster::block_on(b.generate_dek(&k, &ctx)).unwrap();
    assert_eq!((w1.version, w1.envelope.provider.as_str(), w1.envelope.wrapped_dek.len()), (KeyVersion(1), "safe-kmip", 60));
    assert_eq!(pollster::block_on(b.unwrap(&w1, &ctx)).unwrap().expose().as_bytes(), dek1.expose().as_bytes());
    // the version is in the authenticated data: a wrapped key moved to another version does not open
    let mut moved = w1.clone();
    moved.envelope.wrapped_dek[20] ^= 1;
    assert!(pollster::block_on(b.unwrap(&moved, &ctx)).is_err(), "a changed ciphertext must not unwrap");

    // the overlap: both versions unwrap, new keys under the newest, a rewrap moves one
    assert_eq!(pollster::block_on(b.rotate(&k, &ctx)).unwrap(), KeyVersion(2));
    let (_, w2) = pollster::block_on(b.generate_dek(&k, &ctx)).unwrap();
    assert_eq!(w2.version, KeyVersion(2));
    assert!(pollster::block_on(b.unwrap(&w1, &ctx)).is_ok() && pollster::block_on(b.unwrap(&w2, &ctx)).is_ok());
    let r1 = pollster::block_on(b.rewrap(&w1, &ctx)).unwrap();
    assert_eq!(r1.version, KeyVersion(2));
    assert_eq!(pollster::block_on(b.unwrap(&r1, &ctx)).unwrap().expose().as_bytes(), dek1.expose().as_bytes());

    // ended: version 1 unwraps nothing (revoked in the key manager), version 2 does
    assert!(pollster::block_on(b.destroy(&k, KeyVersion(1), &ctx)).unwrap_err().to_string().contains("end it first"));
    pollster::block_on(b.end_before(&k, KeyVersion(2), &ctx)).unwrap();
    let e = pollster::block_on(b.unwrap(&w1, &ctx)).err().unwrap().to_string();
    assert!(e.contains("has ended"), "{e}");
    assert!(pollster::block_on(b.unwrap(&r1, &ctx)).is_ok());
    let st = pollster::block_on(b.state(&k, &ctx)).unwrap();
    assert_eq!((st.latest, st.oldest_usable, st.oldest_kept), (KeyVersion(2), KeyVersion(2), KeyVersion(1)));

    // destroyed: version 1 is gone for good; the newest is never destroyed
    assert!(pollster::block_on(b.destroy(&k, KeyVersion(2), &ctx)).is_err());
    pollster::block_on(b.destroy(&k, KeyVersion(1), &ctx)).unwrap();
    let e = pollster::block_on(b.unwrap(&w1, &ctx)).err().unwrap().to_string();
    assert!(e.contains("gone from the key manager"), "{e}");
    let st = pollster::block_on(b.state(&k, &ctx)).unwrap();
    assert_eq!((st.latest, st.oldest_kept), (KeyVersion(2), KeyVersion(2)));

    // a client certificate of another CA: no TLS session, a clean error
    let rogue = backend(d.path(), port, "rogue");
    let e = pollster::block_on(rogue.state(&k, &ctx)).err().unwrap().to_string();
    assert!(e.contains("the key manager 127.0.0.1"), "{e}");
    // an unknown key
    assert!(matches!(pollster::block_on(b.state(&KeyRef::parse("safe://km/kek/none").unwrap(), &ctx)), Err(safe_core::SafeError::NotFound { .. })));
}
