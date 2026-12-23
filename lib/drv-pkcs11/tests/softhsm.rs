//! THE DRIVER AGAINST SOFTHSM2: a token made for the test (softhsm2-util,
//! its own SOFTHSM2_CONF in a temporary directory), a key-encryption key
//! made, data keys wrapped and unwrapped, a rotation with its overlap, the
//! old version ended and destroyed; signing keys whose signatures openssl
//! checks with the public key the driver read. Runs where SoftHSM2 is there
//! (`AO_SAFE_SOFTHSM_MODULE`, else /usr/lib64/pkcs11/libsofthsm2.so;
//! `softhsm2-util` on PATH or `AO_SAFE_SOFTHSM_UTIL`) and says SKIP
//! elsewhere.

use std::path::PathBuf;
use std::process::Command;

use safe_core::{AccessContext, AoPrincipal, Channel, KeyAlgorithm, KeyBackend, KeyRef, KeyVersion};
use safe_drv_pkcs11::{P11Backend, P11Config};

fn tool() -> Option<(PathBuf, PathBuf)> {
    let module = std::env::var("AO_SAFE_SOFTHSM_MODULE").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/usr/lib64/pkcs11/libsofthsm2.so"));
    let util = std::env::var("AO_SAFE_SOFTHSM_UTIL").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("softhsm2-util"));
    let ok = module.exists() && Command::new(&util).arg("--version").output().is_ok_and(|o| o.status.success());
    ok.then_some((module, util))
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    pollster::block_on(f)
}

#[test]
fn keys_on_a_softhsm2_token() {
    let Some((module, util)) = tool() else {
        eprintln!("SKIP: no SoftHSM2 (AO_SAFE_SOFTHSM_MODULE, AO_SAFE_SOFTHSM_UTIL)");
        return;
    };
    let d = tempfile::tempdir().unwrap();
    let tokens = d.path().join("tokens");
    std::fs::create_dir_all(&tokens).unwrap();
    let conf = d.path().join("softhsm2.conf");
    std::fs::write(&conf, format!("directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n", tokens.display())).unwrap();
    // the module reads SOFTHSM2_CONF at C_Initialize, in this process
    std::env::set_var("SOFTHSM2_CONF", &conf);
    let pin = d.path().join("pin");
    std::fs::write(&pin, "471108\n").unwrap();
    let out = Command::new(&util).env("SOFTHSM2_CONF", &conf).arg("--module").arg(&module).args(["--init-token", "--free", "--label", "ao-test", "--pin", "471108", "--so-pin", "93512345"]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let cfg = P11Config { module, token: "ao-test".into(), pin_file: Some(pin.clone()), pin_env: None };
    let b = P11Backend::with_config("hsm", cfg.clone()).unwrap();
    let ctx = AccessContext::new(AoPrincipal::service("test"), Channel::Worker, "test");

    // a key-encryption key: made, never extractable
    let k = KeyRef::parse("safe://hsm/kek/acme/files").unwrap();
    assert!(matches!(run(b.state(&k, &ctx)), Err(safe_core::SafeError::NotFound { .. })));
    assert_eq!(run(b.create(&k, KeyAlgorithm::Aes256, &ctx)).unwrap(), KeyVersion(1));
    assert!(run(b.create(&k, KeyAlgorithm::Aes256, &ctx)).is_err(), "made once");
    let s = run(b.state(&k, &ctx)).unwrap();
    assert!(!s.exportable && !s.signs());
    // a data key wrapped and unwrapped on the token
    let (dek, w1) = run(b.generate_dek(&k, &ctx)).unwrap();
    assert_eq!(w1.version, KeyVersion(1));
    assert_eq!(run(b.unwrap(&w1, &ctx)).unwrap().expose().as_bytes(), dek.expose().as_bytes());
    let mut forged = w1.clone();
    forged.envelope.wrapped_dek[20] ^= 1;
    assert!(run(b.unwrap(&forged, &ctx)).is_err(), "a changed wrapped key does not unwrap");
    let mut other = w1.clone();
    other.kek = KeyRef::parse("safe://hsm/kek/acme/other").unwrap();
    assert!(run(b.unwrap(&other, &ctx)).is_err(), "bound to its key");
    // a rotation: the overlap, then the end, then the destruction
    assert_eq!(run(b.rotate(&k, &ctx)).unwrap(), KeyVersion(2));
    let (_, w2) = run(b.generate_dek(&k, &ctx)).unwrap();
    assert_eq!(w2.version, KeyVersion(2));
    assert!(run(b.unwrap(&w1, &ctx)).is_ok(), "the old version unwraps in the overlap");
    let w1b = run(b.rewrap(&w1, &ctx)).unwrap();
    assert_eq!(w1b.version, KeyVersion(2));
    assert_eq!(run(b.unwrap(&w1b, &ctx)).unwrap().expose().as_bytes(), dek.expose().as_bytes());
    assert!(run(b.destroy(&k, KeyVersion(1), &ctx)).is_err(), "not destroyed before it ended");
    run(b.end_before(&k, KeyVersion(2), &ctx)).unwrap();
    let s = run(b.state(&k, &ctx)).unwrap();
    assert_eq!((s.latest, s.oldest_usable, s.oldest_kept), (KeyVersion(2), KeyVersion(2), KeyVersion(1)));
    assert!(run(b.unwrap(&w1, &ctx)).is_err(), "an ended version unwraps nothing");
    assert!(run(b.destroy(&k, KeyVersion(2), &ctx)).is_err(), "the newest stays");
    run(b.destroy(&k, KeyVersion(1), &ctx)).unwrap();
    let s = run(b.state(&k, &ctx)).unwrap();
    assert_eq!(s.oldest_kept, KeyVersion(2));
    assert_eq!(s.versions.len(), 1);
    // a second session (another process would open its own) sees the same
    drop(b);
    let b = P11Backend::with_config("hsm", cfg).unwrap();
    assert_eq!(run(b.unwrap(&w2, &ctx)).unwrap().expose().as_bytes().len(), 32);

    // signing keys: openssl checks each signature with the public key read
    let ossl = Command::new("openssl").arg("version").output().is_ok_and(|o| o.status.success());
    let text = d.path().join("text");
    std::fs::write(&text, b"a text to sign").unwrap();
    for alg in [KeyAlgorithm::EcP256, KeyAlgorithm::EcP384, KeyAlgorithm::Rsa2048] {
        let sk = KeyRef::parse(&format!("safe://hsm/sign/{}", alg.as_str())).unwrap();
        run(b.create(&sk, alg, &ctx)).unwrap();
        let st = run(b.state(&sk, &ctx)).unwrap();
        assert!(st.signs() && !st.exportable, "{alg:?}");
        let pem = st.public_key.clone().expect("a public key");
        assert!(run(b.rotate(&sk, &ctx)).is_err(), "a signing key is not rotated");
        let (v, sig) = run(b.sign(&sk, b"a text to sign", &ctx)).unwrap();
        assert_eq!(v, KeyVersion(1));
        if ossl {
            let (pf, sf) = (d.path().join(format!("{}.pem", alg.as_str())), d.path().join(format!("{}.sig", alg.as_str())));
            std::fs::write(&pf, pem).unwrap();
            std::fs::write(&sf, &sig).unwrap();
            let h = if alg == KeyAlgorithm::EcP384 { "-sha384" } else { "-sha256" };
            let o = Command::new("openssl").args(["dgst", h, "-verify"]).arg(&pf).arg("-signature").arg(&sf).arg(&text).output().unwrap();
            assert!(o.status.success(), "{alg:?}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        }
    }
    assert!(run(b.create(&KeyRef::parse("safe://hsm/sign/ed").unwrap(), KeyAlgorithm::Ed25519, &ctx)).is_err());
    assert!(run(b.sign(&k, b"x", &ctx)).is_err(), "a key-encryption key signs nothing");
}
