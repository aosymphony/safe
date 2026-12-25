//! # safe-drv-pkcs11 — the keys plane on a PKCS#11 token (an HSM)
//!
//! A backend of kind `pkcs11` is a token reached through its PKCS#11 module
//! (SoftHSM2 for development and tests; a Nitrokey HSM 2, a YubiHSM 2 or a
//! network HSM in an estate):
//!
//! ```yaml
//! backends:
//!   hsm:
//!     kind: pkcs11
//!     module: /usr/lib64/pkcs11/libsofthsm2.so
//!     token: ao-keys                         # the token's label
//!     pin_file: /etc/credstore/ao/hsm-pin    # or pin_env: AO_HSM_PIN
//! ```
//!
//! | reference | what |
//! |---|---|
//! | `safe://<id>/<name>` | a key on the token (`safe://hsm/kek/acme/files`): its versions are objects labelled `ao-safe:<name>`, `CKA_ID` `v<N>` |
//!
//! THE KEYS NEVER LEAVE THE TOKEN: a key-encryption key is an AES-256 secret
//! key made on the token (`CKA_TOKEN`, `CKA_SENSITIVE`, not
//! `CKA_EXTRACTABLE`); a data key is made by AO, wrapped with AES-GCM on the
//! token (`C_Encrypt`, a 96-bit IV, the reference and version as additional
//! data) and unwrapped there (`C_Decrypt`). A signing key is a key pair made
//! on the token (EC P-256, P-384, RSA 2048–4096), the private half sensitive
//! and not extractable; AO hashes, the token signs (ECDSA → DER, RSA
//! PKCS#1 v1.5 with SHA-256), the public half is read as PEM.
//!
//! THE VERSIONS: a rotation makes a new key object (`v<N+1>`); new data keys
//! are wrapped under the newest, every version that may still decrypt
//! (`CKA_DECRYPT` true) unwraps — the overlap. Ending the versions before
//! one sets their `CKA_DECRYPT` false (kept, reversible by the token's
//! owner); destroying them destroys the objects (`C_DestroyObject`) — for
//! good.
//!
//! The PIN is read from `pin_file` (its first line) or `pin_env`, handed to
//! the module and dropped — never printed, never kept. A user PIN whose
//! token flags say FINAL TRY or LOCKED is refused without a login.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use async_trait::async_trait;
use cryptoki::context::{CInitializeArgs, Pkcs11};
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use sha2::Digest;
use zeroize::{Zeroize, Zeroizing};

use safe_core::config::BackendConfig;
use safe_core::{AccessContext, Dek, KeyAlgorithm, KeyBackend, KeyCaps, KeyRef, KeyState, KeyVersion, Result, SafeError, WrappedDek};

/// The provider's name in an envelope this driver wrapped.
pub const PROVIDER: &str = "safe-pkcs11";
/// The label prefix of AO's objects on a token.
pub const LABEL: &str = "ao-safe:";
/// What the driver can do (its capabilities without opening the token).
pub const CAPS: KeyCaps = KeyCaps { wrap: true, generate: true, rotate: true, destroy: true, versions: true, sign: true };

const P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const IV: usize = 12;

/// The settings of a pkcs11 backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P11Config {
    pub module: PathBuf,
    pub token: String,
    pub pin_file: Option<PathBuf>,
    pub pin_env: Option<String>,
}

impl P11Config {
    pub fn from_settings(id: &str, c: &BackendConfig) -> Result<P11Config> {
        let bad = |why: &str| SafeError::Config { at: format!("backends.{id}"), why: why.into() };
        let module = c.setting("module").map(PathBuf::from).ok_or_else(|| bad("a pkcs11 backend names its module (module: /usr/lib64/pkcs11/libsofthsm2.so)"))?;
        let token = c.setting("token").map(str::to_string).filter(|t| !t.trim().is_empty()).ok_or_else(|| bad("a pkcs11 backend names its token's label (token: …)"))?;
        let pin_file = c.setting("pin_file").map(PathBuf::from);
        let pin_env = c.setting("pin_env").map(str::to_string);
        if pin_file.is_none() && pin_env.is_none() {
            return Err(bad("a pkcs11 backend names where its user PIN is (pin_file or pin_env)"));
        }
        Ok(P11Config { module, token, pin_file, pin_env })
    }

    fn pin(&self, id: &str) -> Result<Zeroizing<String>> {
        let at = || format!("backends.{id} PIN");
        let raw = match (&self.pin_file, &self.pin_env) {
            (Some(f), _) => Zeroizing::new(std::fs::read_to_string(f).map_err(|e| SafeError::io(f.display(), e))?),
            (None, Some(v)) => Zeroizing::new(std::env::var(v).map_err(|_| SafeError::Config { at: at(), why: format!("the variable {v} is not set") })?),
            (None, None) => return Err(SafeError::Config { at: at(), why: "no pin_file, no pin_env".into() }),
        };
        let pin = Zeroizing::new(raw.lines().next().unwrap_or("").trim_end().to_string());
        if pin.is_empty() {
            return Err(SafeError::Config { at: at(), why: "the PIN is empty".into() });
        }
        Ok(pin)
    }
}

fn context(module: &Path) -> std::result::Result<Pkcs11, String> {
    static CONTEXTS: OnceLock<Mutex<HashMap<PathBuf, Pkcs11>>> = OnceLock::new();
    let mut map = CONTEXTS.get_or_init(Default::default).lock().map_err(|_| "the PKCS#11 context lock is poisoned".to_string())?;
    if let Some(c) = map.get(module) {
        return Ok(c.clone());
    }
    if !module.exists() {
        return Err(format!("the PKCS#11 module {} is not there", module.display()));
    }
    let ctx = Pkcs11::new(module).map_err(|e| format!("the PKCS#11 module {} does not load: {e}", module.display()))?;
    ctx.initialize(CInitializeArgs::OsThreads).map_err(|e| format!("C_Initialize: {e}"))?;
    map.insert(module.to_path_buf(), ctx.clone());
    Ok(ctx)
}

/// One version of a key on the token.
struct Version {
    n: u32,
    handle: ObjectHandle,
    decrypts: bool,
}

/// A PKCS#11 token as a keys-plane backend.
pub struct P11Backend {
    id: String,
    cfg: P11Config,
    _ctx: Pkcs11,
    session: Mutex<Session>,
}

impl P11Backend {
    pub fn open(id: &str, c: &BackendConfig) -> Result<P11Backend> {
        P11Backend::with_config(id, P11Config::from_settings(id, c)?)
    }

    pub fn with_config(id: &str, cfg: P11Config) -> Result<P11Backend> {
        let fail = |m: String| SafeError::Backend { backend: id.to_string(), message: m };
        let ctx = context(&cfg.module).map_err(fail)?;
        let mut slot = None;
        for s in ctx.get_slots_with_initialized_token().map_err(|e| fail(format!("C_GetSlotList: {e}")))? {
            let info = ctx.get_token_info(s).map_err(|e| fail(format!("C_GetTokenInfo: {e}")))?;
            if info.label().trim() == cfg.token {
                if info.user_pin_locked() {
                    return Err(fail(format!("the user PIN of token \"{}\" is LOCKED — no login tried", cfg.token)));
                }
                if info.user_pin_final_try() {
                    return Err(fail(format!("the user PIN of token \"{}\" is on its FINAL TRY — no automatic login", cfg.token)));
                }
                slot = Some(s);
                break;
            }
        }
        let slot = slot.ok_or_else(|| fail(format!("no token labelled \"{}\" in {}", cfg.token, cfg.module.display())))?;
        let session = ctx.open_rw_session(slot).map_err(|e| fail(format!("C_OpenSession: {e}")))?;
        let pin = cfg.pin(id)?;
        let auth = AuthPin::new(pin.to_string());
        session.login(UserType::User, Some(&auth)).map_err(|e| fail(format!("the login to token \"{}\" was refused: {e}", cfg.token)))?;
        Ok(P11Backend { id: id.to_string(), cfg, _ctx: ctx, session: Mutex::new(session) })
    }

    pub fn config(&self) -> &P11Config {
        &self.cfg
    }

    fn err(&self, message: impl Into<String>) -> SafeError {
        SafeError::Backend { backend: self.id.clone(), message: message.into() }
    }

    fn label(&self, k: &KeyRef) -> Result<Vec<u8>> {
        let p = k.path();
        let ok = !p.is_empty() && p.len() <= 200 && p.split('/').all(|s| !s.is_empty() && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')));
        if !ok {
            return Err(SafeError::InvalidRef { reference: k.canonical(), why: "a key on a pkcs11 backend is safe://<backend>/<name> — letters, digits and - _ . separated by /".into() });
        }
        Ok(format!("{LABEL}{p}").into_bytes())
    }

    fn with<T>(&self, f: impl FnOnce(&Session) -> std::result::Result<T, String>) -> Result<T> {
        let s = self.session.lock().map_err(|_| self.err("the session lock is poisoned"))?;
        f(&s).map_err(|m| self.err(m))
    }

    /// The versions of a key of one class, oldest first.
    fn versions(&self, s: &Session, label: &[u8], class: ObjectClass) -> std::result::Result<Vec<Version>, String> {
        let found = s.find_objects(&[Attribute::Class(class), Attribute::Label(label.to_vec())]).map_err(|e| format!("C_FindObjects: {e}"))?;
        let mut out = Vec::new();
        for h in found {
            let attrs = s.get_attributes(h, &[AttributeType::Id, AttributeType::Decrypt]).map_err(|e| format!("C_GetAttributeValue: {e}"))?;
            let mut n = None;
            let mut decrypts = false;
            for a in attrs {
                match a {
                    Attribute::Id(id) => n = std::str::from_utf8(&id).ok().and_then(|t| t.strip_prefix('v')).and_then(|t| t.parse::<u32>().ok()),
                    Attribute::Decrypt(d) => decrypts = d,
                    _ => {}
                }
            }
            if let Some(n) = n {
                out.push(Version { n, handle: h, decrypts });
            }
        }
        out.sort_by_key(|v| v.n);
        Ok(out)
    }

    /// The secret-key versions, or the signing key's private object.
    fn kek_versions(&self, s: &Session, k: &KeyRef) -> Result<Vec<Version>> {
        let label = self.label(k)?;
        let v = self.versions(s, &label, ObjectClass::SECRET_KEY).map_err(|m| self.err(m))?;
        Ok(v)
    }

    fn aad(k: &KeyRef, v: u32) -> Vec<u8> {
        format!("{}#v{v}", k.canonical()).into_bytes()
    }

    fn wrap_under(&self, s: &Session, k: &KeyRef, v: &Version, dek: &Dek) -> std::result::Result<WrappedDek, String> {
        let mut iv = s.generate_random_vec(IV as u32).map_err(|e| format!("C_GenerateRandom: {e}"))?;
        let aad = Self::aad(k, v.n);
        let ct = {
            let params = GcmParams::new(&mut iv, &aad, 128.into()).map_err(|e| format!("GCM parameters: {e}"))?;
            s.encrypt(&Mechanism::AesGcm(params), v.handle, dek.expose().as_bytes()).map_err(|e| format!("C_Encrypt (AES-GCM) under {k} version {}: {e}", v.n))?
        };
        let mut wrapped = iv;
        wrapped.extend(ct);
        Ok(WrappedDek {
            kek: k.clone(),
            version: KeyVersion(v.n),
            envelope: fndn_crypto::stream::KeyEnvelope { algorithm: fndn_crypto::stream::StreamCipher::Aes256Gcm.name().into(), provider: PROVIDER.into(), key_id: k.canonical(), wrapped_dek: wrapped },
        })
    }

    fn public_pem(&self, s: &Session, label: &[u8], v: u32) -> std::result::Result<Option<String>, String> {
        let found = s.find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY), Attribute::Label(label.to_vec()), Attribute::Id(format!("v{v}").into_bytes())]).map_err(|e| format!("C_FindObjects: {e}"))?;
        let Some(h) = found.first() else { return Ok(None) };
        let attrs = s.get_attributes(*h, &[AttributeType::KeyType, AttributeType::EcParams, AttributeType::EcPoint, AttributeType::Modulus, AttributeType::PublicExponent]).map_err(|e| format!("C_GetAttributeValue: {e}"))?;
        let (mut params, mut point, mut modulus, mut exponent) = (None, None, None, None);
        for a in attrs {
            match a {
                Attribute::EcParams(p) => params = Some(p),
                Attribute::EcPoint(p) => point = Some(der::point_from(&p)),
                Attribute::Modulus(m) => modulus = Some(m),
                Attribute::PublicExponent(e) => exponent = Some(e),
                _ => {}
            }
        }
        let spki = match (params, point, modulus, exponent) {
            (Some(p), Some(q), _, _) => der::ec_spki(&p, &q),
            (_, _, Some(m), Some(e)) => der::rsa_spki(&m, &e),
            _ => return Ok(None),
        };
        Ok(Some(der::pem("PUBLIC KEY", &spki)))
    }

    /// The algorithm of a signing key from its private object.
    fn sign_alg(&self, s: &Session, h: ObjectHandle) -> std::result::Result<KeyAlgorithm, String> {
        let attrs = s.get_attributes(h, &[AttributeType::KeyType, AttributeType::EcParams, AttributeType::Modulus]).map_err(|e| format!("C_GetAttributeValue: {e}"))?;
        let mut kt = None;
        let mut params = None;
        let mut bits = 0usize;
        for a in attrs {
            match a {
                Attribute::KeyType(t) => kt = Some(t),
                Attribute::EcParams(p) => params = Some(p),
                Attribute::Modulus(m) => bits = m.len() * 8,
                _ => {}
            }
        }
        match (kt, params.as_deref()) {
            (Some(KeyType::EC), Some(P256)) => Ok(KeyAlgorithm::EcP256),
            (Some(KeyType::EC), Some(P384)) => Ok(KeyAlgorithm::EcP384),
            (Some(KeyType::RSA), _) if bits == 2048 => Ok(KeyAlgorithm::Rsa2048),
            (Some(KeyType::RSA), _) if bits == 3072 => Ok(KeyAlgorithm::Rsa3072),
            (Some(KeyType::RSA), _) if bits == 4096 => Ok(KeyAlgorithm::Rsa4096),
            _ => Err("a key pair of a kind this driver does not sign with".into()),
        }
    }

    fn not_found(&self, k: &KeyRef) -> SafeError {
        SafeError::NotFound { reference: k.canonical(), backend: self.id.clone() }
    }

    fn secret_template(label: &[u8], v: u32) -> Vec<Attribute> {
        vec![
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::AES),
            Attribute::ValueLen(32.into()),
            Attribute::Label(label.to_vec()),
            Attribute::Id(format!("v{v}").into_bytes()),
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Encrypt(true),
            Attribute::Decrypt(true),
            Attribute::Wrap(false),
            Attribute::Unwrap(false),
        ]
    }
}

#[async_trait]
impl KeyBackend for P11Backend {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> &str {
        "pkcs11"
    }
    fn capabilities(&self) -> KeyCaps {
        CAPS
    }

    async fn generate_dek(&self, kek: &KeyRef, _ctx: &AccessContext) -> Result<(Dek, WrappedDek)> {
        let s = self.session.lock().map_err(|_| self.err("the session lock is poisoned"))?;
        let vs = self.kek_versions(&s, kek)?;
        let latest = vs.last().ok_or_else(|| self.not_found(kek))?;
        let dek = Dek::generate();
        let w = self.wrap_under(&s, kek, latest, &dek).map_err(|m| self.err(m))?;
        Ok((dek, w))
    }

    async fn unwrap(&self, w: &WrappedDek, _ctx: &AccessContext) -> Result<Dek> {
        let k = &w.kek;
        if w.envelope.provider != PROVIDER || w.envelope.wrapped_dek.len() != IV + 32 + 16 {
            return Err(self.err(format!("{k}: the wrapped key is not one this driver wrapped")));
        }
        let s = self.session.lock().map_err(|_| self.err("the session lock is poisoned"))?;
        let vs = self.kek_versions(&s, k)?;
        let v = vs.iter().find(|v| v.n == w.version.0).ok_or_else(|| self.err(format!("{k}: version {} is gone from the token", w.version.0)))?;
        if !v.decrypts {
            return Err(self.err(format!("{k}: version {} has ended — it unwraps nothing", v.n)));
        }
        let mut iv = w.envelope.wrapped_dek[..IV].to_vec();
        let aad = Self::aad(k, v.n);
        let params = GcmParams::new(&mut iv, &aad, 128.into()).map_err(|e| self.err(format!("GCM parameters: {e}")))?;
        let mut raw = Zeroizing::new(s.decrypt(&Mechanism::AesGcm(params), v.handle, &w.envelope.wrapped_dek[IV..]).map_err(|e| self.err(format!("C_Decrypt (AES-GCM) under {k} version {}: {e}", v.n)))?);
        let mut key: [u8; 32] = raw.as_slice().try_into().map_err(|_| self.err(format!("{k}: the unwrapped key is no 256-bit key")))?;
        raw.zeroize();
        let dek = Dek::from_key(fndn_crypto::SymmetricKey::from_bytes(key));
        key.zeroize();
        Ok(dek)
    }

    async fn current_version(&self, kek: &KeyRef, ctx: &AccessContext) -> Result<KeyVersion> {
        Ok(self.state(kek, ctx).await?.latest)
    }

    async fn create(&self, k: &KeyRef, algorithm: KeyAlgorithm, ctx: &AccessContext) -> Result<KeyVersion> {
        match self.state(k, ctx).await {
            Ok(s) => return Err(self.err(format!("{k} exists already (version {}) — nothing made", s.latest.0))),
            Err(SafeError::NotFound { .. }) => {}
            Err(e) => return Err(e),
        }
        let label = self.label(k)?;
        let id = b"v1".to_vec();
        self.with(|s| {
            match algorithm {
                KeyAlgorithm::Aes256 => {
                    s.generate_key(&Mechanism::AesKeyGen, &Self::secret_template(&label, 1)).map_err(|e| format!("C_GenerateKey (AES-256): {e}"))?;
                }
                KeyAlgorithm::EcP256 | KeyAlgorithm::EcP384 | KeyAlgorithm::Rsa2048 | KeyAlgorithm::Rsa3072 | KeyAlgorithm::Rsa4096 => {
                    let common_pub = vec![Attribute::Token(true), Attribute::Label(label.clone()), Attribute::Id(id.clone()), Attribute::Verify(true)];
                    let private = vec![Attribute::Token(true), Attribute::Private(true), Attribute::Sensitive(true), Attribute::Extractable(false), Attribute::Sign(true), Attribute::Label(label.clone()), Attribute::Id(id.clone())];
                    let (mech, mut public) = match algorithm {
                        KeyAlgorithm::EcP256 => (Mechanism::EccKeyPairGen, vec![Attribute::EcParams(P256.to_vec())]),
                        KeyAlgorithm::EcP384 => (Mechanism::EccKeyPairGen, vec![Attribute::EcParams(P384.to_vec())]),
                        a => {
                            let bits: u64 = match a {
                                KeyAlgorithm::Rsa2048 => 2048,
                                KeyAlgorithm::Rsa3072 => 3072,
                                _ => 4096,
                            };
                            (Mechanism::RsaPkcsKeyPairGen, vec![Attribute::ModulusBits(bits.into()), Attribute::PublicExponent(vec![0x01, 0x00, 0x01])])
                        }
                    };
                    public.extend(common_pub);
                    s.generate_key_pair(&mech, &public, &private).map_err(|e| format!("C_GenerateKeyPair ({}): {e}", algorithm.as_str()))?;
                }
                KeyAlgorithm::Ed25519 => return Err("ed25519 keys are not made on a pkcs11 backend by this driver — ec-p256, ec-p384 or rsa-*".into()),
            }
            Ok(())
        })?;
        let made = self.state(k, ctx).await?;
        if made.exportable {
            return Err(self.err(format!("{k}: the token made the key extractable")));
        }
        Ok(made.latest)
    }

    async fn sign(&self, k: &KeyRef, message: &[u8], ctx: &AccessContext) -> Result<(KeyVersion, Vec<u8>)> {
        let st = self.state(k, ctx).await?;
        let alg = KeyAlgorithm::parse(&st.algorithm).filter(|a| a.signs()).ok_or_else(|| self.err(format!("{k} is no signing key ({})", st.algorithm)))?;
        let label = self.label(k)?;
        let v = st.latest.0;
        let sig = self.with(|s| {
            let found = s.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY), Attribute::Label(label.clone()), Attribute::Id(format!("v{v}").into_bytes())]).map_err(|e| format!("C_FindObjects: {e}"))?;
            let h = *found.first().ok_or("the private key is gone")?;
            match alg {
                KeyAlgorithm::EcP256 => s.sign(&Mechanism::Ecdsa, h, &sha2::Sha256::digest(message)).map(|rs| der::ecdsa_der(&rs)).map_err(|e| format!("C_Sign (ECDSA): {e}")),
                KeyAlgorithm::EcP384 => s.sign(&Mechanism::Ecdsa, h, &sha2::Sha384::digest(message)).map(|rs| der::ecdsa_der(&rs)).map_err(|e| format!("C_Sign (ECDSA): {e}")),
                _ => s.sign(&Mechanism::Sha256RsaPkcs, h, message).map_err(|e| format!("C_Sign (RSA PKCS#1 v1.5, SHA-256): {e}")),
            }
        })?;
        Ok((st.latest, sig))
    }

    async fn state(&self, k: &KeyRef, _ctx: &AccessContext) -> Result<KeyState> {
        let label = self.label(k)?;
        let s = self.session.lock().map_err(|_| self.err("the session lock is poisoned"))?;
        let secret = self.versions(&s, &label, ObjectClass::SECRET_KEY).map_err(|m| self.err(m))?;
        if let (Some(first), Some(last)) = (secret.first(), secret.last()) {
            let ext = s.get_attributes(last.handle, &[AttributeType::Extractable]).map_err(|e| self.err(format!("C_GetAttributeValue: {e}")))?;
            let exportable = ext.iter().any(|a| matches!(a, Attribute::Extractable(true)));
            return Ok(KeyState {
                latest: KeyVersion(last.n),
                oldest_usable: KeyVersion(secret.iter().find(|v| v.decrypts).map(|v| v.n).unwrap_or(last.n + 1)),
                oldest_kept: KeyVersion(first.n),
                algorithm: KeyAlgorithm::Aes256.as_str().into(),
                exportable,
                versions: secret.iter().map(|v| (KeyVersion(v.n), 0)).collect(),
                public_key: None,
            });
        }
        let private = self.versions(&s, &label, ObjectClass::PRIVATE_KEY).map_err(|m| self.err(m))?;
        let last = private.last().ok_or_else(|| self.not_found(k))?;
        let alg = self.sign_alg(&s, last.handle).map_err(|m| self.err(m))?;
        let ext = s.get_attributes(last.handle, &[AttributeType::Extractable]).map_err(|e| self.err(format!("C_GetAttributeValue: {e}")))?;
        Ok(KeyState {
            latest: KeyVersion(last.n),
            oldest_usable: KeyVersion(private.first().map(|v| v.n).unwrap_or(1)),
            oldest_kept: KeyVersion(private.first().map(|v| v.n).unwrap_or(1)),
            algorithm: alg.as_str().into(),
            exportable: ext.iter().any(|a| matches!(a, Attribute::Extractable(true))),
            versions: private.iter().map(|v| (KeyVersion(v.n), 0)).collect(),
            public_key: self.public_pem(&s, &label, last.n).map_err(|m| self.err(m))?,
        })
    }

    async fn rotate(&self, k: &KeyRef, ctx: &AccessContext) -> Result<KeyVersion> {
        let st = self.state(k, ctx).await?;
        if st.signs() {
            return Err(self.err(format!("{k} is a signing key — create another key and move to it; nothing rotated")));
        }
        let label = self.label(k)?;
        let next = st.latest.0 + 1;
        self.with(|s| s.generate_key(&Mechanism::AesKeyGen, &Self::secret_template(&label, next)).map(drop).map_err(|e| format!("C_GenerateKey (AES-256, version {next}): {e}")))?;
        Ok(KeyVersion(next))
    }

    async fn rewrap(&self, w: &WrappedDek, ctx: &AccessContext) -> Result<WrappedDek> {
        let dek = self.unwrap(w, ctx).await?;
        let s = self.session.lock().map_err(|_| self.err("the session lock is poisoned"))?;
        let vs = self.kek_versions(&s, &w.kek)?;
        let latest = vs.last().ok_or_else(|| self.not_found(&w.kek))?;
        self.wrap_under(&s, &w.kek, latest, &dek).map_err(|m| self.err(m))
    }

    async fn end_before(&self, k: &KeyRef, first: KeyVersion, _ctx: &AccessContext) -> Result<()> {
        let s = self.session.lock().map_err(|_| self.err("the session lock is poisoned"))?;
        let vs = self.kek_versions(&s, k)?;
        let latest = vs.last().ok_or_else(|| self.not_found(k))?.n;
        if first.0 > latest {
            return Err(self.err(format!("{k}: version {} does not exist (the newest is {latest}) — nothing ended", first.0)));
        }
        for v in vs.iter().filter(|v| v.n < first.0 && v.decrypts) {
            s.update_attributes(v.handle, &[Attribute::Decrypt(false), Attribute::Encrypt(false)]).map_err(|e| self.err(format!("{k}: version {} not ended (C_SetAttributeValue: {e})", v.n)))?;
        }
        // asked again: what the token says, not what was sent
        let now = self.kek_versions(&s, k)?;
        if let Some(v) = now.iter().find(|v| v.n < first.0 && v.decrypts) {
            return Err(self.err(format!("{k}: version {} still unwraps after it was ended", v.n)));
        }
        Ok(())
    }

    async fn destroy(&self, k: &KeyRef, version: KeyVersion, _ctx: &AccessContext) -> Result<()> {
        let s = self.session.lock().map_err(|_| self.err("the session lock is poisoned"))?;
        let vs = self.kek_versions(&s, k)?;
        if vs.is_empty() {
            return Err(self.not_found(k));
        }
        if let Some(v) = vs.iter().find(|v| v.n <= version.0 && v.decrypts) {
            return Err(self.err(format!("{k}: version {} still unwraps — end it first; nothing destroyed", v.n)));
        }
        if vs.last().is_some_and(|l| l.n <= version.0) {
            return Err(self.err(format!("{k}: version {} is the newest — a key keeps its newest version; nothing destroyed", version.0)));
        }
        for v in vs.iter().filter(|v| v.n <= version.0) {
            s.destroy_object(v.handle).map_err(|e| self.err(format!("{k}: version {} not destroyed (C_DestroyObject: {e})", v.n)))?;
        }
        Ok(())
    }
}

/// The DER the driver writes: a public key's SubjectPublicKeyInfo, an
/// ECDSA signature.
pub mod der {
    use base64::Engine;

    fn len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else if n < 0x100 {
            vec![0x81, n as u8]
        } else {
            vec![0x82, (n >> 8) as u8, n as u8]
        }
    }

    pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        v.extend(len(body.len()));
        v.extend_from_slice(body);
        v
    }

    /// A positive INTEGER of big-endian bytes.
    pub fn integer(be: &[u8]) -> Vec<u8> {
        let mut b: Vec<u8> = be.iter().copied().skip_while(|x| *x == 0).collect();
        if b.is_empty() || b[0] & 0x80 != 0 {
            b.insert(0, 0);
        }
        tlv(0x02, &b)
    }

    /// `r‖s` (PKCS#11 CKM_ECDSA) as the DER `Ecdsa-Sig-Value` openssl checks.
    pub fn ecdsa_der(rs: &[u8]) -> Vec<u8> {
        let (r, s) = rs.split_at(rs.len() / 2);
        let mut body = integer(r);
        body.extend(integer(s));
        tlv(0x30, &body)
    }

    /// The raw uncompressed point out of `CKA_EC_POINT` (a DER OCTET STRING,
    /// or the raw point from a module that skips the wrapping).
    pub fn point_from(ec_point: &[u8]) -> Vec<u8> {
        match ec_point {
            [0x04, l, rest @ ..] if *l as usize == rest.len() && *l < 0x80 => rest.to_vec(),
            [0x04, 0x81, l, rest @ ..] if *l as usize == rest.len() => rest.to_vec(),
            other => other.to_vec(),
        }
    }

    const EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    const RSA_ENCRYPTION: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];

    fn bit_string(b: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8];
        v.extend_from_slice(b);
        tlv(0x03, &v)
    }

    /// SubjectPublicKeyInfo of an EC key: the curve's OID (`CKA_EC_PARAMS`), the point.
    pub fn ec_spki(params: &[u8], point: &[u8]) -> Vec<u8> {
        let mut alg = EC_PUBLIC_KEY.to_vec();
        alg.extend_from_slice(params);
        let mut body = tlv(0x30, &alg);
        body.extend(bit_string(point));
        tlv(0x30, &body)
    }

    /// SubjectPublicKeyInfo of an RSA key.
    pub fn rsa_spki(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
        let mut key = integer(modulus);
        key.extend(integer(exponent));
        let mut body = tlv(0x30, RSA_ENCRYPTION);
        body.extend(bit_string(&tlv(0x30, &key)));
        tlv(0x30, &body)
    }

    pub fn pem(label: &str, der: &[u8]) -> String {
        let b = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<&str> = b.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_settings_name_module_token_and_where_the_pin_is() {
        let c: BackendConfig = serde_yaml::from_str("kind: pkcs11\nmodule: /usr/lib64/pkcs11/libsofthsm2.so\ntoken: ao-keys\npin_file: /etc/credstore/ao/hsm-pin\n").unwrap();
        let p = P11Config::from_settings("hsm", &c).unwrap();
        assert_eq!((p.token.as_str(), p.pin_file.as_deref()), ("ao-keys", Some(Path::new("/etc/credstore/ao/hsm-pin"))));
        for bad in ["kind: pkcs11\ntoken: t\npin_env: X\n", "kind: pkcs11\nmodule: /m.so\npin_env: X\n", "kind: pkcs11\nmodule: /m.so\ntoken: t\n"] {
            let c: BackendConfig = serde_yaml::from_str(bad).unwrap();
            assert!(P11Config::from_settings("hsm", &c).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_missing_module_is_a_clean_failure() {
        let cfg = P11Config { module: "/nonexistent/libnothing.so".into(), token: "t".into(), pin_file: None, pin_env: Some("X".into()) };
        let e = P11Backend::with_config("hsm", cfg).err().expect("no module");
        assert!(e.to_string().contains("is not there"), "{e}");
    }

    #[test]
    fn der_of_a_signature_and_of_public_keys() {
        let mut rs = vec![0u8; 64];
        rs[0] = 0x80; // r needs a leading zero
        rs[32] = 0x00; // s has leading zeros dropped
        rs[33] = 0x01;
        let d = der::ecdsa_der(&rs);
        assert_eq!(d[0], 0x30);
        assert_eq!(&d[2..5], &[0x02, 33, 0x00]);
        let spki = der::ec_spki(P256, &[4u8; 65]);
        assert_eq!(spki[0], 0x30);
        assert!(der::pem("PUBLIC KEY", &spki).starts_with("-----BEGIN PUBLIC KEY-----\nMFkw"), "a P-256 SPKI starts MFkw");
        let r = der::rsa_spki(&[0xc0; 256], &[1, 0, 1]);
        assert!(der::pem("PUBLIC KEY", &r).starts_with("-----BEGIN PUBLIC KEY-----\nMIIBIjAN"), "an RSA-2048 SPKI starts MIIBIjAN");
        assert_eq!(der::point_from(&[0x04, 3, 1, 2, 3]), vec![1, 2, 3]);
    }
}
