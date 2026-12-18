//! The life of a key against a backend in memory that does what transit
//! does: versions, a minimum that unwraps, wrapped keys that name theirs.

use std::sync::Mutex;

use async_trait::async_trait;
use safe_core::{AoPrincipal, Assurance, Channel, Dek, KeyCaps};

use super::*;

#[derive(Default)]
struct Mem {
    /// (latest, oldest usable), data keys by ciphertext number, lost answers
    s: Mutex<(u32, u32)>,
    deks: Mutex<Vec<[u8; 32]>>,
    lose_the_answer: Mutex<bool>,
}

fn fails(m: &str) -> SafeError {
    SafeError::Backend { backend: "mem".into(), message: m.into() }
}

impl Mem {
    fn new() -> Mem {
        let m = Mem::default();
        *m.s.lock().unwrap() = (1, 1);
        m
    }
    fn wrap(&self, kek: &KeyRef, n: usize) -> WrappedDek {
        let v = self.s.lock().unwrap().0;
        WrappedDek { kek: kek.clone(), version: KeyVersion(v), envelope: fndn_crypto::stream::KeyEnvelope { algorithm: "aes-256-gcm".into(), provider: "safe".into(), key_id: kek.canonical(), wrapped_dek: format!("v{v}:{n}").into_bytes() } }
    }
    fn number(&self, w: &WrappedDek) -> Result<usize> {
        if w.version.0 < self.s.lock().unwrap().1 {
            return Err(fails("ciphertext version is disallowed by policy (too old)"));
        }
        Ok(std::str::from_utf8(&w.envelope.wrapped_dek).unwrap().split(':').nth(1).unwrap().parse().unwrap())
    }
}

#[async_trait]
impl KeyBackend for Mem {
    fn id(&self) -> &str {
        "mem"
    }
    fn kind(&self) -> &str {
        "mem"
    }
    fn capabilities(&self) -> KeyCaps {
        KeyCaps::default()
    }
    async fn generate_dek(&self, kek: &KeyRef, _: &AccessContext) -> Result<(Dek, WrappedDek)> {
        let d = Dek::generate();
        let mut all = self.deks.lock().unwrap();
        all.push(*d.expose().as_bytes());
        Ok((d, self.wrap(kek, all.len() - 1)))
    }
    async fn unwrap(&self, w: &WrappedDek, _: &AccessContext) -> Result<Dek> {
        let n = self.number(w)?;
        Ok(Dek::from_key(fndn_crypto::SymmetricKey::from_bytes(self.deks.lock().unwrap()[n])))
    }
    async fn state(&self, _: &KeyRef, _: &AccessContext) -> Result<KeyState> {
        let (l, o) = *self.s.lock().unwrap();
        Ok(KeyState { latest: KeyVersion(l), oldest_usable: KeyVersion(o), oldest_kept: KeyVersion(1), algorithm: "x".into(), exportable: false, versions: vec![], public_key: None })
    }
    async fn rotate(&self, _: &KeyRef, _: &AccessContext) -> Result<KeyVersion> {
        let mut s = self.s.lock().unwrap();
        s.0 += 1;
        if std::mem::take(&mut *self.lose_the_answer.lock().unwrap()) {
            return Err(fails("timeout"));
        }
        Ok(KeyVersion(s.0))
    }
    async fn rewrap(&self, w: &WrappedDek, _: &AccessContext) -> Result<WrappedDek> {
        let n = self.number(w)?;
        Ok(self.wrap(&w.kek, n))
    }
    async fn end_before(&self, _: &KeyRef, first: KeyVersion, _: &AccessContext) -> Result<()> {
        self.s.lock().unwrap().1 = first.0;
        Ok(())
    }
}

fn key() -> KeyRef {
    KeyRef::parse("safe://mem/kek/lab/scratch").unwrap()
}

fn ctx() -> AccessContext {
    AccessContext::new(AoPrincipal::person("anna", Assurance::Aal1), Channel::Cli, "test")
}

fn go<T>(f: impl std::future::Future<Output = T>) -> T {
    pollster::block_on(f)
}

fn who() -> Asked {
    Asked { by: "anna".into(), approval: "ap-1".into(), ticket: String::new() }
}

#[test]
fn old_and_new_unwrap_in_the_overlap_and_the_old_one_ends_after_it() {
    // tests: rotate key, end key
    let (d, m, k, c) = (tempfile::tempdir().unwrap(), Mem::new(), key(), ctx());
    let l = Ledger::of_data(d.path());
    let (dek, old) = go(m.generate_dek(&k, &c)).unwrap();
    let f = d.path().join("data.key");
    write_holder(&f, &old).unwrap();
    l.hold().unwrap().add_holder(&k, &f).unwrap();

    let r = go(rotate(&l, &m, &k, 100, KeyVersion(1), &who(), &c)).unwrap();
    assert_eq!((r.from, r.to, r.stage, r.approval.as_str()), (KeyVersion(1), KeyVersion(2), Stage::Overlap, "ap-1"));
    assert_eq!(go(m.unwrap(&old, &c)).unwrap().expose().as_bytes(), dek.expose().as_bytes(), "the old version unwraps in the overlap");
    assert_eq!(go(m.generate_dek(&k, &c)).unwrap().1.version, KeyVersion(2), "new data keys under the new one");

    // within the overlap: the holder is wrapped anew, nothing ends
    let e = go(end(&l, &m, &k, r.overlap_until - 1, false, false, &c)).unwrap();
    assert_eq!((e.ended_before, e.rewrapped.len(), e.overlap_until), (None, 1, Some(r.overlap_until)));
    assert_eq!(read_holder(&f).unwrap().version, KeyVersion(2));
    assert!(go(m.unwrap(&old, &c)).is_ok());

    let e = go(end(&l, &m, &k, r.overlap_until, false, false, &c)).unwrap();
    assert_eq!(e.ended_before, Some(KeyVersion(2)));
    assert!(go(m.unwrap(&old, &c)).is_err(), "the old version ended");
    assert_eq!(go(m.unwrap(&read_holder(&f).unwrap(), &c)).unwrap().expose().as_bytes(), dek.expose().as_bytes(), "the data key is the same one: the data stays readable");
    assert_eq!(l.get(&k).unwrap().unwrap().rotations[0].stage, Stage::Ended);
    assert_eq!(go(end(&l, &m, &k, r.overlap_until + 1, false, false, &c)).unwrap().ended_before, None, "once");
}

#[test]
fn a_holder_that_cannot_be_wrapped_anew_keeps_the_old_version_alive() {
    let (d, m, k, c) = (tempfile::tempdir().unwrap(), Mem::new(), key(), ctx());
    let l = Ledger::of_data(d.path());
    let f = d.path().join("gone.key");
    l.hold().unwrap().add_holder(&k, &f).unwrap();
    let r = go(rotate(&l, &m, &k, 0, KeyVersion(1), &who(), &c)).unwrap();
    let e = go(end(&l, &m, &k, r.overlap_until, false, false, &c)).unwrap();
    assert_eq!((e.ended_before, e.blocked.len()), (None, 1));
    assert_eq!(m.s.lock().unwrap().1, 1, "nothing ended");
    // a file that is there and no wrapped key is never forgotten
    fs::write(&f, "{}").unwrap();
    assert_eq!(go(end(&l, &m, &k, r.overlap_until, true, false, &c)).unwrap().blocked.len(), 1);
    fs::remove_file(&f).unwrap();
    // the dry run says it and changes nothing
    let e = go(end(&l, &m, &k, r.overlap_until, true, true, &c)).unwrap();
    assert_eq!((e.ended_before, e.forgotten.len(), m.s.lock().unwrap().1), (Some(KeyVersion(2)), 1, 1));
    assert_eq!(l.get(&k).unwrap().unwrap().holders.len(), 1);
    assert_eq!(go(end(&l, &m, &k, r.overlap_until, true, false, &c)).unwrap().ended_before, Some(KeyVersion(2)));
    assert!(l.get(&k).unwrap().unwrap().holders.is_empty());
}

#[test]
fn a_rotation_whose_answer_was_lost_is_found_again_and_an_approval_holds_for_the_version_it_saw() {
    let (d, m, k, c) = (tempfile::tempdir().unwrap(), Mem::new(), key(), ctx());
    let l = Ledger::of_data(d.path());
    *m.lose_the_answer.lock().unwrap() = true;
    assert!(go(rotate(&l, &m, &k, 0, KeyVersion(1), &who(), &c)).is_err());
    assert_eq!(l.get(&k).unwrap().unwrap().rotations[0].stage, Stage::Asked);
    assert!(go(rotate(&l, &m, &k, 0, KeyVersion(1), &who(), &c)).unwrap_err().to_string().contains("nothing rotated"), "version 2 is the newest now");
    assert_eq!(go(end(&l, &m, &k, now() + 1, false, false, &c)).unwrap().ended_before, Some(KeyVersion(2)));
    // two rotations, the second one's overlap still running: only the first old version ends
    let a = go(rotate(&l, &m, &k, 10, KeyVersion(2), &who(), &c)).unwrap();
    go(rotate(&l, &m, &k, 1000, KeyVersion(3), &who(), &c)).unwrap();
    assert_eq!(go(end(&l, &m, &k, a.overlap_until, false, false, &c)).unwrap().ended_before, Some(KeyVersion(3)));
    assert_eq!(*m.s.lock().unwrap(), (4, 3));
}

#[test]
fn the_ledger_is_private_and_holds_no_key() {
    // tests: show key
    let (d, m, k, c) = (tempfile::tempdir().unwrap(), Mem::new(), key(), ctx());
    let l = Ledger::of_data(d.path());
    assert!(l.all().unwrap().is_empty() && l.get(&k).unwrap().is_none());
    go(end(&l, &m, &k, 0, false, true, &c)).unwrap();
    assert!(!l.dir().exists(), "a dry run makes no ledger");
    go(rotate(&l, &m, &k, 0, KeyVersion(1), &who(), &c)).unwrap();
    assert_eq!(fs::metadata(l.dir()).unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(l.path(&k)).unwrap().mode() & 0o777, 0o600);
    assert_eq!(l.all().unwrap().len(), 1);
}
