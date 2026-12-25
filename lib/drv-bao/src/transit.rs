//! THE KEYS PLANE: OpenBao's transit secrets engine.
//!
//! | reference | what |
//! |---|---|
//! | `safe://<id>/<transit mount>/<name>` | a key-encryption key (KEK) of the engine |
//!
//! The last segment of the path is the key's name, everything before it the
//! mount (`kek/acme/retention-10y` is the key `retention-10y` of the engine
//! at `kek/acme`: an engine per tenant is possible); the mount, or its first
//! segments, is one of the backend's `key_mounts` (default `transit` and
//! `kek`).
//!
//! A KEK NEVER LEAVES OPENBAO: it is made there not exportable and with no
//! plaintext backup; AO is given data keys, in the clear (into a zeroising
//! buffer) and wrapped. A wrapped data key names the version that wrapped it.
//!
//! THE VERSIONS: a rotation adds a version; new data keys are wrapped under
//! it while every version from `min_decryption_version` on still unwraps —
//! the overlap. [`KeyBackend::end_before`] raises that number: an ended
//! version unwraps nothing, its key material still kept by OpenBao, so its
//! operators can put it back. [`KeyBackend::destroy`] trims the material of
//! ended versions — for good.
//!
//! A SIGNING KEY (`ec-p256`, `ed25519`, `rsa-3072` …) is made the same way,
//! not exportable: OpenBao signs (`<mount>/sign/<name>`) and hands out the
//! public key and the signature.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::json;
use zeroize::{Zeroize, Zeroizing};

use safe_core::{AccessContext, Dek, KeyAlgorithm, KeyBackend, KeyCaps, KeyRef, KeyState, KeyVersion, Result, SafeError, WrappedDek};

use crate::{valid_segment_path, Answer, BaoBackend};

/// The provider's name in an envelope this driver wrapped.
pub const PROVIDER: &str = "safe";

/// OpenBao's name of a key type.
fn key_type(a: KeyAlgorithm) -> &'static str {
    match a {
        // a 96-bit nonce
        KeyAlgorithm::Aes256 => "aes256-gcm96",
        KeyAlgorithm::EcP256 => "ecdsa-p256",
        KeyAlgorithm::EcP384 => "ecdsa-p384",
        a => a.as_str(),
    }
}

/// A version's public key as PEM: OpenBao gives it so, but the bare 32 bytes
/// (base64) of an Ed25519 key — put here behind its SubjectPublicKeyInfo head.
fn public_pem(given: &str) -> Option<String> {
    if given.trim_start().starts_with("-----BEGIN PUBLIC KEY-----") {
        return Some(given.to_string());
    }
    let raw = STANDARD.decode(given.trim()).ok().filter(|r| r.len() == 32)?;
    let mut der = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    der.extend(raw);
    Some(format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode(der)))
}

/// Seconds since the epoch of a time OpenBao writes (`2030-01-02T03:04:05.6Z`, UTC); 0 = not read.
pub(crate) fn epoch(t: &str) -> u64 {
    let n = |r: std::ops::Range<usize>| t.get(r).and_then(|s| s.parse::<i64>().ok());
    let (Some(y), Some(m), Some(d), Some(h), Some(mi), Some(s)) = (n(0..4), n(5..7), n(8..10), n(11..13), n(14..16), n(17..19)) else { return 0 };
    // days from the civil date (Gregorian, years starting in March)
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = 365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + (153 * m + 2) / 5 + d - 1 - 719_468;
    u64::try_from(days * 86_400 + h * 3600 + mi * 60 + s).unwrap_or(0)
}

/// The version in a transit ciphertext (`vault:v3:…`).
fn version_of(ciphertext: &str) -> Option<KeyVersion> {
    let mut parts = ciphertext.splitn(3, ':');
    let (_, v) = (parts.next()?, parts.next()?);
    parts.next().filter(|b| !b.is_empty())?;
    v.strip_prefix('v')?.parse().ok().map(KeyVersion)
}

impl BaoBackend {
    /// The transit mount and the key's name of a KEK reference.
    pub(crate) fn key_target<'a>(&self, k: &'a KeyRef) -> Result<(&'a str, &'a str)> {
        let bad = |why: String| SafeError::InvalidRef { reference: k.canonical(), why };
        let (mount, name) = k.path().rsplit_once('/').ok_or_else(|| bad("a key of a bao backend is safe://<backend>/<transit mount>/<name>".into()))?;
        if !valid_segment_path(k.path()) {
            return Err(bad("a transit mount and a key name: letters, digits and - _ . separated by /".into()));
        }
        if !self.config().key_mounts.iter().any(|m| mount == m || mount.strip_prefix(m.as_str()).is_some_and(|r| r.starts_with('/'))) {
            return Err(bad(format!("`{mount}` is no transit mount this backend knows (key_mounts: {})", self.config().key_mounts.join(", "))));
        }
        Ok((mount, name))
    }

    /// One request on a KEK; 400 and above as an error that names the
    /// reference and OpenBao's own words. `None`: an answer without a body.
    fn key_call(&self, k: &KeyRef, method: &str, path: &str, body: Option<&str>, what: &str) -> Result<Option<Answer>> {
        let (status, bytes) = self.call(method, path, body)?;
        if status >= 400 {
            return Err(self.refused(status, &bytes, what, Some(k.reference())));
        }
        if bytes.is_empty() {
            return Ok(None);
        }
        self.parse(&bytes, what).map(Some)
    }

    fn wrapped(&self, kek: &KeyRef, ciphertext: &str) -> Result<WrappedDek> {
        let version = version_of(ciphertext).ok_or_else(|| self.err(format!("{}: the answer holds no transit ciphertext", kek.canonical())))?;
        Ok(WrappedDek {
            kek: kek.clone(),
            version,
            envelope: fndn_crypto::stream::KeyEnvelope { algorithm: fndn_crypto::stream::StreamCipher::Aes256Gcm.name().into(), provider: PROVIDER.into(), key_id: kek.canonical(), wrapped_dek: ciphertext.as_bytes().to_vec() },
        })
    }

    fn ciphertext_of<'a>(&self, w: &'a WrappedDek) -> Result<&'a str> {
        std::str::from_utf8(&w.envelope.wrapped_dek).ok().filter(|t| version_of(t).is_some()).ok_or_else(|| self.err(format!("{}: the wrapped key is no transit ciphertext", w.kek.canonical())))
    }

    /// The 32 bytes of a data key from an answer's base64 `plaintext`.
    fn dek_of(&self, a: &Answer, what: &str) -> Result<Dek> {
        let bad = || self.err(format!("{what}: the answer holds no 256-bit data key"));
        let raw = Zeroizing::new(STANDARD.decode(a.0["data"]["plaintext"].as_str().ok_or_else(bad)?).map_err(|_| bad())?);
        let mut k: [u8; 32] = raw.as_slice().try_into().map_err(|_| bad())?;
        let dek = Dek::from_key(fndn_crypto::SymmetricKey::from_bytes(k));
        k.zeroize();
        Ok(dek)
    }
}

#[async_trait]
impl KeyBackend for BaoBackend {
    fn id(&self) -> &str {
        safe_core::SecretBackend::id(self)
    }
    fn kind(&self) -> &str {
        "bao"
    }
    fn capabilities(&self) -> KeyCaps {
        KeyCaps { wrap: true, generate: true, rotate: true, destroy: true, versions: true, sign: true }
    }

    async fn generate_dek(&self, kek: &KeyRef, _ctx: &AccessContext) -> Result<(Dek, WrappedDek)> {
        let (mount, name) = self.key_target(kek)?;
        let what = format!("a data key under {}", kek.canonical());
        let a = self.key_call(kek, "POST", &format!("{mount}/datakey/plaintext/{name}"), Some(r#"{"bits":256}"#), &what)?.ok_or_else(|| self.err(format!("{what}: an empty answer")))?;
        let wrapped = self.wrapped(kek, a.0["data"]["ciphertext"].as_str().unwrap_or_default())?;
        Ok((self.dek_of(&a, &what)?, wrapped))
    }

    async fn unwrap(&self, w: &WrappedDek, _ctx: &AccessContext) -> Result<Dek> {
        let (mount, name) = self.key_target(&w.kek)?;
        let what = format!("unwrap a data key of {} version {}", w.kek.canonical(), w.version.0);
        let body = json!({ "ciphertext": self.ciphertext_of(w)? }).to_string();
        let a = self.key_call(&w.kek, "POST", &format!("{mount}/decrypt/{name}"), Some(&body), &what)?.ok_or_else(|| self.err(format!("{what}: an empty answer")))?;
        self.dek_of(&a, &what)
    }

    async fn current_version(&self, kek: &KeyRef, ctx: &AccessContext) -> Result<KeyVersion> {
        Ok(self.state(kek, ctx).await?.latest)
    }

    /// A new key, not exportable, without a plaintext backup and not
    /// deletable — OpenBao answers a create of an existing key as if it had
    /// made one, so it is looked for first.
    async fn create(&self, kek: &KeyRef, algorithm: KeyAlgorithm, ctx: &AccessContext) -> Result<KeyVersion> {
        let (mount, name) = self.key_target(kek)?;
        match self.state(kek, ctx).await {
            Ok(s) => return Err(self.err(format!("{} exists already (version {}) — nothing made", kek.canonical(), s.latest.0))),
            Err(SafeError::NotFound { .. }) => {}
            Err(e) => return Err(e),
        }
        let body = json!({ "type": key_type(algorithm), "exportable": false, "allow_plaintext_backup": false }).to_string();
        self.key_call(kek, "POST", &format!("{mount}/keys/{name}"), Some(&body), &format!("create {}", kek.canonical()))?;
        let made = self.state(kek, ctx).await?;
        if made.algorithm != key_type(algorithm) || made.exportable {
            return Err(self.err(format!("{}: asked for {}, not exportable; OpenBao made {}{}", kek.canonical(), key_type(algorithm), made.algorithm, if made.exportable { ", exportable" } else { "" })));
        }
        Ok(made.latest)
    }

    async fn sign(&self, key: &KeyRef, message: &[u8], ctx: &AccessContext) -> Result<(KeyVersion, Vec<u8>)> {
        let (mount, name) = self.key_target(key)?;
        let s = self.state(key, ctx).await?;
        let alg = KeyAlgorithm::parse(&s.algorithm).filter(|a| a.signs()).ok_or_else(|| self.err(format!("{} is no signing key ({})", key.canonical(), s.algorithm)))?;
        let what = format!("sign with {}", key.canonical());
        let body = json!({
            "input": STANDARD.encode(message), "key_version": s.latest.0, "marshaling_algorithm": "asn1", "signature_algorithm": "pkcs1v15",
            "hash_algorithm": if alg == KeyAlgorithm::EcP384 { "sha2-384" } else { "sha2-256" },
        })
        .to_string();
        let a = self.key_call(key, "POST", &format!("{mount}/sign/{name}"), Some(&body), &what)?.ok_or_else(|| self.err(format!("{what}: an empty answer")))?;
        let given = a.0["data"]["signature"].as_str().unwrap_or_default();
        let bytes = given.splitn(3, ':').nth(2).and_then(|b| STANDARD.decode(b).ok()).filter(|b| !b.is_empty());
        match (version_of(given), bytes) {
            (Some(v), Some(b)) if v == s.latest => Ok((v, b)),
            _ => Err(self.err(format!("{what}: the answer holds no signature of version {}", s.latest.0))),
        }
    }

    async fn state(&self, kek: &KeyRef, _ctx: &AccessContext) -> Result<KeyState> {
        let (mount, name) = self.key_target(kek)?;
        let what = format!("versions of {}", kek.canonical());
        let a = self.key_call(kek, "GET", &format!("{mount}/keys/{name}"), None, &what)?.ok_or_else(|| self.err(format!("{what}: an empty answer")))?;
        let d = &a.0["data"];
        let n = |k: &str| d[k].as_u64().and_then(|v| u32::try_from(v).ok());
        let mut versions: Vec<(KeyVersion, u64)> = d["keys"].as_object().map(|m| m.iter().filter_map(|(v, made)| Some((KeyVersion(v.parse().ok()?), made.as_u64().unwrap_or_else(|| epoch(made["creation_time"].as_str().unwrap_or_default()))))).collect()).unwrap_or_default();
        versions.sort();
        let latest = n("latest_version").filter(|v| *v > 0).ok_or_else(|| self.err(format!("{what}: the answer names no version")))?;
        Ok(KeyState {
            latest: KeyVersion(latest),
            public_key: d["keys"][latest.to_string().as_str()]["public_key"].as_str().and_then(public_pem),
            oldest_usable: KeyVersion(n("min_decryption_version").unwrap_or(1).max(1)),
            oldest_kept: KeyVersion(n("min_available_version").unwrap_or(1).max(1)),
            algorithm: d["type"].as_str().unwrap_or_default().to_string(),
            exportable: d["exportable"].as_bool().unwrap_or(false),
            versions,
        })
    }

    async fn rotate(&self, kek: &KeyRef, ctx: &AccessContext) -> Result<KeyVersion> {
        let (mount, name) = self.key_target(kek)?;
        self.key_call(kek, "POST", &format!("{mount}/keys/{name}/rotate"), Some("{}"), &format!("rotate {}", kek.canonical()))?;
        self.current_version(kek, ctx).await
    }

    async fn rewrap(&self, w: &WrappedDek, _ctx: &AccessContext) -> Result<WrappedDek> {
        let (mount, name) = self.key_target(&w.kek)?;
        let what = format!("rewrap a data key of {}", w.kek.canonical());
        let body = json!({ "ciphertext": self.ciphertext_of(w)? }).to_string();
        let a = self.key_call(&w.kek, "POST", &format!("{mount}/rewrap/{name}"), Some(&body), &what)?.ok_or_else(|| self.err(format!("{what}: an empty answer")))?;
        self.wrapped(&w.kek, a.0["data"]["ciphertext"].as_str().unwrap_or_default())
    }

    async fn end_before(&self, kek: &KeyRef, first: KeyVersion, ctx: &AccessContext) -> Result<()> {
        let (mount, name) = self.key_target(kek)?;
        let s = self.state(kek, ctx).await?;
        if first > s.latest {
            return Err(self.err(format!("{}: version {} does not exist (the newest is {}) — nothing ended", kek.canonical(), first.0, s.latest.0)));
        }
        if s.oldest_usable >= first {
            return Ok(());
        }
        // min_encryption_version 0: new data keys under the newest version only
        let body = json!({ "min_decryption_version": first.0, "min_encryption_version": 0 }).to_string();
        self.key_call(kek, "POST", &format!("{mount}/keys/{name}/config"), Some(&body), &format!("end the versions of {} before {}", kek.canonical(), first.0))?;
        // asked again: what OpenBao says, not what was sent
        let now = self.state(kek, ctx).await?.oldest_usable;
        if now < first {
            return Err(self.err(format!("{}: version {} still unwraps after it was ended", kek.canonical(), now.0)));
        }
        Ok(())
    }

    async fn destroy(&self, kek: &KeyRef, version: KeyVersion, ctx: &AccessContext) -> Result<()> {
        let (mount, name) = self.key_target(kek)?;
        let s = self.state(kek, ctx).await?;
        if version >= s.oldest_usable {
            return Err(self.err(format!("{}: version {} still unwraps — end it first; nothing destroyed", kek.canonical(), version.0)));
        }
        if s.oldest_kept > version {
            return Ok(());
        }
        // OpenBao trims only below an explicit minimum of both directions
        self.key_call(kek, "POST", &format!("{mount}/keys/{name}/config"), Some(&json!({ "min_encryption_version": s.latest.0 }).to_string()), &format!("configure {}", kek.canonical()))?;
        self.key_call(kek, "POST", &format!("{mount}/keys/{name}/trim"), Some(&json!({ "min_available_version": version.0 + 1 }).to_string()), &format!("destroy the versions of {} up to {}", kek.canonical(), version.0)).map(drop)
    }
}
