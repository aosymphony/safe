//! THE DATA across a rotation, against a real OpenBao: a stream encrypted
//! under a data key stays readable through the overlap and after the old
//! version ended, while the old version itself unwraps nothing any more.
//!
//! Run by specs/test/e2e/openbao-keys-e2e.sh, which starts the OpenBao and
//! names it: AO_SAFE_LIVE_ADDR, AO_SAFE_LIVE_CA, AO_SAFE_LIVE_TOKEN_FILE,
//! AO_SAFE_LIVE_MOUNT. Without them it says so and passes.

use fndn_crypto::stream::{DataKey, DecryptReader, EncryptWriter};
use safe_core::config::BackendConfig;
use safe_core::{AccessContext, AoPrincipal, Channel, KeyBackend, KeyAlgorithm, KeyRef, KeyVersion};
use safe_keys::{Asked, Ledger};
use std::io::{Read, Write};

#[test]
fn what_is_encrypted_stays_readable_and_the_old_version_ends() {
    let v = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let (Some(addr), Some(ca), Some(token), Some(mount)) = (v("AO_SAFE_LIVE_ADDR"), v("AO_SAFE_LIVE_CA"), v("AO_SAFE_LIVE_TOKEN_FILE"), v("AO_SAFE_LIVE_MOUNT")) else {
        eprintln!("no live OpenBao named (AO_SAFE_LIVE_*) — skipped; specs/test/e2e/openbao-keys-e2e.sh starts one");
        return;
    };
    let cfg: BackendConfig = serde_yaml::from_str(&format!("kind: bao\naddress: {addr}\nca_file: {ca}\ntoken_file: {token}\nkey_mounts: [{mount}]\n")).unwrap();
    let b = safe_drv_bao::BaoBackend::open("bao", &cfg).unwrap();
    let b: &dyn KeyBackend = &b;
    let ctx = AccessContext::new(AoPrincipal::service("live-test"), Channel::Worker, "live test");
    let key = KeyRef::parse(&format!("safe://bao/{mount}/live-{}", std::process::id())).unwrap();
    let go = |f: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + '_>>| pollster::block_on(f);
    go(Box::pin(async {
        assert!(matches!(b.state(&key, &ctx).await, Err(safe_core::SafeError::NotFound { .. })), "a key that is not there");
        assert!(b.generate_dek(&key, &ctx).await.is_err(), "no key, no data key (never made on the way)");
        assert_eq!(b.create(&key, KeyAlgorithm::Aes256, &ctx).await.unwrap(), KeyVersion(1));
        assert!(b.create(&key, KeyAlgorithm::Aes256, &ctx).await.unwrap_err().to_string().contains("exists already"));
        let s = b.state(&key, &ctx).await.unwrap();
        assert!(!s.exportable && s.algorithm == "aes256-gcm96" && s.versions.len() == 1, "{s:?}");

        // encrypt a stream under a data key; its wrapped key in a file of its own
        let d = tempfile::tempdir().unwrap();
        let ledger = Ledger::of_data(d.path());
        let (dek, old) = b.generate_dek(&key, &ctx).await.unwrap();
        let data = DataKey::new(dek.expose().clone(), old.envelope.clone()).unwrap();
        let plain = vec![0x41u8; 200_000];
        let mut w = EncryptWriter::new(Vec::new(), &data, "live").unwrap();
        w.write_all(&plain).unwrap();
        let sealed = w.finish().unwrap();
        assert!(!sealed.windows(64).any(|x| x == &plain[..64]), "encrypted");
        drop((dek, data));
        let holder = d.path().join("data.key");
        safe_keys::write_holder(&holder, &old).unwrap();
        ledger.hold().unwrap().add_holder(&key, &holder).unwrap();
        // the data read back with whatever data key the file holds now
        async fn read(b: &dyn KeyBackend, holder: &std::path::Path, sealed: &[u8], ctx: &AccessContext) -> Vec<u8> {
            let dek = b.unwrap(&safe_keys::read_holder(holder).unwrap(), ctx).await.unwrap();
            let mut r = sealed;
            let (h, aad, _) = fndn_crypto::stream::read_header(&mut r).unwrap();
            let k = DataKey::new(dek.expose().clone(), h.envelope.clone()).unwrap();
            let mut out = Vec::new();
            DecryptReader::with_header(r, &h, aad, &k).unwrap().read_to_end(&mut out).unwrap();
            out
        }
        assert_eq!(read(b, &holder, &sealed, &ctx).await, plain);

        let r = safe_keys::rotate(&ledger, b, &key, 1000, KeyVersion(1), &Asked::default(), &ctx).await.unwrap();
        assert_eq!(r.to, KeyVersion(2));
        assert_eq!(read(b, &holder, &sealed, &ctx).await, plain, "in the overlap, under the old version");
        assert_eq!(b.generate_dek(&key, &ctx).await.unwrap().1.version, KeyVersion(2), "new data keys under the new version");
        let e = safe_keys::end(&ledger, b, &key, r.at + 1, false, false, &ctx).await.unwrap();
        assert_eq!((e.ended_before, e.rewrapped.len()), (None, 1), "the overlap runs: wrapped anew, nothing ended");
        assert!(b.unwrap(&old, &ctx).await.is_ok());
        assert!(b.destroy(&key, KeyVersion(1), &ctx).await.unwrap_err().to_string().contains("still unwraps"));

        let e = safe_keys::end(&ledger, b, &key, r.overlap_until, false, false, &ctx).await.unwrap();
        assert_eq!(e.ended_before, Some(KeyVersion(2)));
        let refused = match b.unwrap(&old, &ctx).await { Err(e) => e.to_string(), Ok(_) => panic!("the old version still unwraps") };
        assert!(refused.contains("too old") || refused.contains("version"), "{refused}");
        assert_eq!(read(b, &holder, &sealed, &ctx).await, plain, "readable after the old version ended; the data was never encrypted again");
        b.destroy(&key, KeyVersion(1), &ctx).await.unwrap();
        let s = b.state(&key, &ctx).await.unwrap();
        assert_eq!((s.oldest_kept, s.oldest_usable, s.latest), (KeyVersion(2), KeyVersion(2), KeyVersion(2)));
        assert_eq!(read(b, &holder, &sealed, &ctx).await, plain);
        println!("live: readable before, in and after the overlap; version 1 ended and destroyed");
    }));
}
