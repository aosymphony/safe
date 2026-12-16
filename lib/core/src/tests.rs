//! The traits through `dyn` (object safety), the defaults that refuse,
//! the registry, and a keys plane on fndn's primitives.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use crate::*;

fn ctx() -> AccessContext {
    AccessContext::new(AoPrincipal::service("ao-prot-worker"), Channel::Worker, "test").with_job("run-1", "prot.backup")
}

/// A static-only backend in memory.
struct Memory {
    values: BTreeMap<String, Vec<u8>>,
}

#[async_trait]
impl SecretBackend for Memory {
    fn id(&self) -> &str {
        "mem"
    }
    fn kind(&self) -> &str {
        "memory"
    }
    fn capabilities(&self) -> SecretCaps {
        SecretCaps { get: true, ..Default::default() }
    }
    async fn get(&self, r: &SecretRef, _ctx: &AccessContext) -> Result<Secret> {
        self.values
            .get(&r.canonical())
            .map(|v| Secret::from_vec(v.clone()))
            .ok_or_else(|| SafeError::NotFound { reference: r.canonical(), backend: "mem".into() })
    }
}

#[test]
fn a_backend_through_the_registry() {
    let mut reg = Registry::new();
    let mut values = BTreeMap::new();
    values.insert("safe://mem/a#p".to_string(), b"v1".to_vec());
    reg.add_secrets(Arc::new(Memory { values }));
    let r = SecretRef::parse("safe://mem/a#p").unwrap();
    let b = reg.secrets(&r).unwrap();
    assert_eq!(b.capabilities().names(), vec!["get"]);
    let s = pollster::block_on(b.get(&r, &ctx())).unwrap();
    assert_eq!(s.expose(), b"v1");
    pollster::block_on(b.probe(&r, &ctx())).unwrap();
    let missing = SecretRef::parse("safe://mem/b").unwrap();
    assert!(matches!(pollster::block_on(b.get(&missing, &ctx())), Err(SafeError::NotFound { .. })));
    assert!(matches!(reg.secrets(&SecretRef::parse("safe://other/x").unwrap()), Err(SafeError::UnknownBackend { .. })));
}

#[test]
fn what_a_driver_does_not_implement_is_refused_never_faked() {
    let b = Memory { values: BTreeMap::new() };
    let r = SecretRef::parse("safe://mem/db").unwrap();
    for e in [
        pollster::block_on(b.lease(&r, &ctx())).err().unwrap(),
        pollster::block_on(b.checkout(&r, &ctx())).err().unwrap(),
        pollster::block_on(b.store(&r, Secret::from_vec(b"x".to_vec()), &ctx())).err().unwrap(),
    ] {
        assert!(matches!(e, SafeError::NotSupported { .. }), "{e}");
        assert_eq!(e.exit_code(), 2);
    }
}

/// A keys plane in memory on fndn's AES-256-GCM: a KEK per (reference,
/// version) that never leaves the backend.
struct MemKeys {
    keks: Mutex<BTreeMap<(String, u32), fndn_crypto::SymmetricKey>>,
}

impl MemKeys {
    fn new() -> MemKeys {
        MemKeys { keks: Mutex::new(BTreeMap::new()) }
    }
    fn current(&self, kek: &KeyRef) -> u32 {
        let k = self.keks.lock().unwrap();
        k.keys().filter(|(r, _)| *r == kek.canonical()).map(|(_, v)| *v).max().unwrap_or(0)
    }
    fn wrap_with(&self, kek: &KeyRef, version: u32, dek: &Dek) -> WrappedDek {
        let mut keks = self.keks.lock().unwrap();
        let key = keks.entry((kek.canonical(), version)).or_insert_with(fndn_crypto::SymmetricKey::generate);
        let p = fndn_crypto::encrypt(dek.expose().as_bytes(), key, fndn_crypto::CipherAlgorithm::Aes256Gcm).unwrap();
        let mut wrapped = p.nonce.clone();
        wrapped.extend_from_slice(&p.ciphertext);
        WrappedDek {
            kek: kek.clone(),
            version: KeyVersion(version),
            envelope: fndn_crypto::stream::KeyEnvelope { algorithm: "aes-256-gcm".into(), provider: "memory".into(), key_id: format!("{kek}@{version}"), wrapped_dek: wrapped },
        }
    }
}

#[async_trait]
impl KeyBackend for MemKeys {
    fn id(&self) -> &str {
        "memk"
    }
    fn kind(&self) -> &str {
        "memory"
    }
    fn capabilities(&self) -> KeyCaps {
        KeyCaps { wrap: true, generate: true, rotate: true, destroy: true, versions: true, sign: false }
    }
    async fn generate_dek(&self, kek: &KeyRef, _ctx: &AccessContext) -> Result<(Dek, WrappedDek)> {
        let v = self.current(kek).max(1);
        let dek = Dek::generate();
        let w = self.wrap_with(kek, v, &dek);
        Ok((dek, w))
    }
    async fn unwrap(&self, w: &WrappedDek, _ctx: &AccessContext) -> Result<Dek> {
        let keks = self.keks.lock().unwrap();
        let key = keks.get(&(w.kek.canonical(), w.version.0)).ok_or_else(|| SafeError::Backend { backend: "memk".into(), message: format!("{} version {} is destroyed", w.kek, w.version.0) })?;
        let (nonce, ct) = w.envelope.wrapped_dek.split_at(12);
        let p = fndn_crypto::EncryptedPayload { algorithm: fndn_crypto::CipherAlgorithm::Aes256Gcm, nonce: nonce.to_vec(), ciphertext: ct.to_vec() };
        let plain = fndn_crypto::decrypt(&p, key).map_err(|e| SafeError::Backend { backend: "memk".into(), message: e.to_string() })?;
        let mut b = [0u8; 32];
        b.copy_from_slice(&plain);
        Ok(Dek::from_key(fndn_crypto::SymmetricKey::from_bytes(b)))
    }
    async fn current_version(&self, kek: &KeyRef, _ctx: &AccessContext) -> Result<KeyVersion> {
        Ok(KeyVersion(self.current(kek).max(1)))
    }
    async fn rotate(&self, kek: &KeyRef, _ctx: &AccessContext) -> Result<KeyVersion> {
        let v = self.current(kek).max(1) + 1;
        self.keks.lock().unwrap().insert((kek.canonical(), v), fndn_crypto::SymmetricKey::generate());
        Ok(KeyVersion(v))
    }
    async fn rewrap(&self, w: &WrappedDek, ctx: &AccessContext) -> Result<WrappedDek> {
        let dek = self.unwrap(w, ctx).await?;
        Ok(self.wrap_with(&w.kek, self.current(&w.kek), &dek))
    }
    async fn destroy(&self, kek: &KeyRef, version: KeyVersion, _ctx: &AccessContext) -> Result<()> {
        self.keks.lock().unwrap().remove(&(kek.canonical(), version.0));
        Ok(())
    }
}

#[test]
fn the_keys_plane_rotates_rewraps_and_shreds_through_dyn() {
    let mut reg = Registry::new();
    reg.add_keys(Arc::new(MemKeys::new()));
    let kek = KeyRef::parse("safe://memk/kek/acme/retention-10y").unwrap();
    let b: &Arc<dyn KeyBackend> = reg.keys(&kek).unwrap();
    let c = ctx();
    let (dek, w1) = pollster::block_on(b.generate_dek(&kek, &c)).unwrap();
    assert_eq!(w1.version, KeyVersion(1));
    let again = pollster::block_on(b.unwrap(&w1, &c)).unwrap();
    assert_eq!(again.expose().as_bytes(), dek.expose().as_bytes());
    // rotation: old packages keep working until rewrapped
    assert_eq!(pollster::block_on(b.rotate(&kek, &c)).unwrap(), KeyVersion(2));
    assert!(pollster::block_on(b.unwrap(&w1, &c)).is_ok());
    let w2 = pollster::block_on(b.rewrap(&w1, &c)).unwrap();
    assert_eq!(w2.version, KeyVersion(2));
    assert_ne!(w2.envelope.wrapped_dek, w1.envelope.wrapped_dek);
    // crypto-shredding: version 1 destroyed, the old wrapping is unreadable,
    // the rewrapped one is not
    pollster::block_on(b.destroy(&kek, KeyVersion(1), &c)).unwrap();
    assert!(pollster::block_on(b.unwrap(&w1, &c)).is_err());
    assert_eq!(pollster::block_on(b.unwrap(&w2, &c)).unwrap().expose().as_bytes(), dek.expose().as_bytes());
}

#[test]
fn errors_carry_the_fleet_exit_codes() {
    assert_eq!(SafeError::Denied { why: "x".into() }.exit_code(), 3);
    assert_eq!(SafeError::NotBuilt { backend: "b".into(), kind: "bao".into(), phase: "Phase 1".into() }.exit_code(), 2);
    assert_eq!(SafeError::Backend { backend: "b".into(), message: "down".into() }.exit_code(), 1);
    assert_eq!(SafeError::Denied { why: "x".into() }.outcome(), "denied");
}

#[test]
fn operations_parse_and_classify() {
    for o in Operation::ALL {
        assert_eq!(Operation::parse(o.as_str()), Some(*o));
    }
    assert_eq!(Operation::parse("generate_dek"), Some(Operation::GenerateDek));
    assert!(Operation::Get.releases_value() && !Operation::Probe.releases_value());
    assert!(Operation::Destroy.named_only() && Operation::Rotate.named_only() && Operation::Sign.named_only() && !Operation::Get.named_only());
    assert!(Operation::Sign.keys_plane() && !Operation::Sign.releases_value());
    for a in KeyAlgorithm::ALL {
        assert_eq!(KeyAlgorithm::parse(a.as_str()), Some(*a));
    }
    assert!(KeyAlgorithm::parse("ecdsa-p256") == Some(KeyAlgorithm::EcP256) && KeyAlgorithm::parse("chacha20").is_none() && !KeyAlgorithm::Aes256.signs());
}
