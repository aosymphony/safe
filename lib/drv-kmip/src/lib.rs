//! # safe-drv-kmip — the keys plane in a KMIP key manager
//!
//! A backend of kind `kmip` is a key manager that speaks KMIP 1.4 over
//! mutual TLS (port 5696): an enterprise key manager, the KMIP server of a
//! storage array's key management, or PyKMIP for development and tests.
//!
//! ```yaml
//! backends:
//!   km:
//!     kind: kmip
//!     address: kmip.example.net:5696
//!     ca_file: /etc/pki/ao/kmip-ca.pem             # the only trust anchor
//!     client_cert_file: /etc/pki/ao/kmip-client.pem
//!     client_key_file: /etc/pki/ao/kmip-client.key # 0600 or stricter
//!     server_name: kmip.example.net                # optional, default the host
//! ```
//!
//! | reference | what |
//! |---|---|
//! | `safe://<id>/<name>` | a key-encryption key (`safe://km/kek/acme/files`): each version a KMIP symmetric key with two names, `ao-safe:<name>` and `ao-safe:<name>#v<N>` |
//!
//! THE KEYS NEVER LEAVE THE KEY MANAGER: a key-encryption key is an AES-256
//! symmetric key made there (`Create`, usage mask Encrypt and Decrypt, no
//! Export) and activated; a data key is made by AO, wrapped with AES-GCM
//! there (`Encrypt`, a 96-bit IV, the reference and version as
//! authenticated additional data, a 128-bit tag) and unwrapped there
//! (`Decrypt`). The driver never calls `Get`: the key manager's operation
//! policy should refuse it to AO's client certificate as well.
//!
//! THE VERSIONS: a rotation makes and activates a new key (`#v<N+1>`); new
//! data keys are wrapped under the newest, every ACTIVE version unwraps — the
//! overlap. Ending the versions before one REVOKES them (reason: cessation of
//! operation — the key manager keeps them, deactivated, and decrypts nothing
//! with them); destroying them DESTROYS the objects — for good.
//!
//! Signing keys are not made on a kmip backend by this driver (OpenBao
//! transit or a PKCS#11 token sign).
//!
//! The client key is read from its file (0600 or stricter), handed to the
//! TLS stack and dropped; no key, no wrapped data key and no plain data key
//! is printed or kept by the driver.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fndn_tls::rustls;
use zeroize::{Zeroize, Zeroizing};

use safe_core::config::BackendConfig;
use safe_core::{AccessContext, Dek, KeyAlgorithm, KeyBackend, KeyCaps, KeyRef, KeyState, KeyVersion, Result, SafeError, WrappedDek};

pub mod ttlv;
use ttlv::{tag, T};

/// The provider's name in an envelope this driver wrapped.
pub const PROVIDER: &str = "safe-kmip";
/// The name prefix of AO's objects in a key manager.
pub const NAME: &str = "ao-safe:";
/// What the driver can do (its capabilities without a connection).
pub const CAPS: KeyCaps = KeyCaps { wrap: true, generate: true, rotate: true, destroy: true, versions: true, sign: false };

const IV: usize = 12;
const TAG: usize = 16;
/// The largest response the driver reads (a Locate of many versions fits).
const MAX_RESPONSE: usize = 1 << 20;

mod op {
    pub const CREATE: u32 = 0x01;
    pub const LOCATE: u32 = 0x08;
    pub const GET_ATTRIBUTES: u32 = 0x0B;
    pub const ACTIVATE: u32 = 0x12;
    pub const REVOKE: u32 = 0x13;
    pub const DESTROY: u32 = 0x14;
    pub const ENCRYPT: u32 = 0x1F;
    pub const DECRYPT: u32 = 0x20;
}

/// KMIP's object states.
mod state {
    pub const ACTIVE: u32 = 2;
    pub const DESTROYED: u32 = 5;
    pub const DESTROYED_COMPROMISED: u32 = 6;
}

const SYMMETRIC_KEY: u32 = 2;
const AES: u32 = 3;
const GCM: u32 = 9;
const USAGE_ENCRYPT: i32 = 0x04;
const USAGE_DECRYPT: i32 = 0x08;
const USAGE_EXPORT: i32 = 0x40;
const NAME_TEXT: u32 = 1;
const CESSATION_OF_OPERATION: u32 = 6;

/// The settings of a kmip backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmipConfig {
    pub host: String,
    pub port: u16,
    pub server_name: String,
    pub ca_file: PathBuf,
    pub client_cert_file: PathBuf,
    pub client_key_file: PathBuf,
    pub timeout: Duration,
}

impl KmipConfig {
    pub fn from_settings(id: &str, c: &BackendConfig) -> Result<KmipConfig> {
        let bad = |why: &str| SafeError::Config { at: format!("backends.{id}"), why: why.into() };
        let address = c.setting("address").map(str::trim).filter(|a| !a.is_empty()).ok_or_else(|| bad("a kmip backend names its key manager (address: host:5696)"))?;
        if address.contains("://") {
            return Err(bad("a kmip address is host:port (KMIP speaks TLS, no URL)"));
        }
        let (host, port) = match address.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && !p.contains(']') => (h.trim_matches(['[', ']']).to_string(), p.parse::<u16>().map_err(|_| bad("the port of a kmip address is a number"))?),
            _ => (address.trim_matches(['[', ']']).to_string(), 5696),
        };
        let file = |k: &str, what: &str| c.setting(k).map(PathBuf::from).ok_or_else(|| bad(&format!("a kmip backend names {what} ({k})")));
        let timeout = match c.setting("timeout_seconds") {
            Some(t) => Duration::from_secs(t.parse::<u64>().ok().filter(|s| *s > 0).ok_or_else(|| bad("timeout_seconds is a number of seconds above 0"))?),
            None => Duration::from_secs(15),
        };
        Ok(KmipConfig {
            server_name: c.setting("server_name").map(str::to_string).unwrap_or_else(|| host.clone()),
            host,
            port,
            ca_file: file("ca_file", "the CA that signed the key manager's certificate")?,
            client_cert_file: file("client_cert_file", "AO's client certificate")?,
            client_key_file: file("client_key_file", "the key of AO's client certificate")?,
            timeout,
        })
    }
}

/// A refusal of the key manager: its result reason and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: u32,
    pub message: String,
}

type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// One version of a key in the key manager.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Version {
    n: u32,
    uid: String,
    active: bool,
    mask: i32,
}

/// A KMIP key manager as a keys-plane backend.
pub struct KmipBackend {
    id: String,
    cfg: KmipConfig,
    tls: Arc<rustls::ClientConfig>,
    conn: Mutex<Option<Tls>>,
}

fn tls_config(id: &str, cfg: &KmipConfig) -> Result<rustls::ClientConfig> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let bad = |at: &std::path::Path, why: String| SafeError::Config { at: format!("backends.{id} {}", at.display()), why };
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&cfg.ca_file).map_err(|e| bad(&cfg.ca_file, e.to_string()))? {
        roots.add(c.map_err(|e| bad(&cfg.ca_file, e.to_string()))?).map_err(|e| bad(&cfg.ca_file, e.to_string()))?;
    }
    if roots.is_empty() {
        return Err(bad(&cfg.ca_file, "no certificate in it (PEM expected)".into()));
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cfg.client_cert_file)
        .map_err(|e| bad(&cfg.client_cert_file, e.to_string()))?
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| bad(&cfg.client_cert_file, e.to_string()))?;
    if chain.is_empty() {
        return Err(bad(&cfg.client_cert_file, "no certificate in it (PEM expected)".into()));
    }
    let pem = Zeroizing::new(safe_core::legacy::read_secret_file(&cfg.client_key_file).map_err(|e| bad(&cfg.client_key_file, e.to_string()))?);
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes()).map_err(|e| bad(&cfg.client_key_file, format!("no private key (PEM expected): {e}")))?;
    fndn_tls::client_builder_with_roots(roots).with_client_auth_cert(chain, key).map_err(|e| bad(&cfg.client_key_file, format!("the client certificate and its key do not fit: {e}")))
}

impl KmipBackend {
    pub fn open(id: &str, c: &BackendConfig) -> Result<KmipBackend> {
        KmipBackend::with_config(id, KmipConfig::from_settings(id, c)?)
    }

    pub fn with_config(id: &str, cfg: KmipConfig) -> Result<KmipBackend> {
        let tls = Arc::new(tls_config(id, &cfg)?);
        Ok(KmipBackend { id: id.to_string(), cfg, tls, conn: Mutex::new(None) })
    }

    pub fn config(&self) -> &KmipConfig {
        &self.cfg
    }

    fn err(&self, message: impl Into<String>) -> SafeError {
        SafeError::Backend { backend: self.id.clone(), message: message.into() }
    }

    fn connect(&self) -> std::result::Result<Tls, String> {
        let at = format!("{}:{}", self.cfg.host, self.cfg.port);
        let addr = at.to_socket_addrs().map_err(|e| format!("{at}: {e}"))?.next().ok_or_else(|| format!("{at}: no address"))?;
        let tcp = TcpStream::connect_timeout(&addr, self.cfg.timeout).map_err(|e| format!("{at}: {e}"))?;
        tcp.set_read_timeout(Some(self.cfg.timeout)).ok();
        tcp.set_write_timeout(Some(self.cfg.timeout)).ok();
        let name = rustls_pki_types::ServerName::try_from(self.cfg.server_name.clone()).map_err(|e| format!("server_name {}: {e}", self.cfg.server_name))?;
        let conn = rustls::ClientConnection::new(self.tls.clone(), name).map_err(|e| format!("TLS: {e}"))?;
        Ok(rustls::StreamOwned::new(conn, tcp))
    }

    fn exchange(tls: &mut Tls, request: &[u8]) -> std::result::Result<Vec<u8>, String> {
        tls.write_all(request).map_err(|e| format!("send: {e}"))?;
        tls.flush().map_err(|e| format!("send: {e}"))?;
        let mut head = [0u8; 8];
        tls.read_exact(&mut head).map_err(|e| format!("receive: {e}"))?;
        let n = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
        if n > MAX_RESPONSE {
            return Err(format!("a response of {n} bytes — more than the driver reads"));
        }
        let mut body = vec![0u8; n];
        tls.read_exact(&mut body).map_err(|e| format!("receive: {e}"))?;
        let mut all = head.to_vec();
        all.extend(body);
        Ok(all)
    }

    /// One operation: its response payload, or the key manager's refusal.
    fn call(&self, operation: u32, payload: Vec<T>) -> Result<std::result::Result<Vec<T>, Refusal>> {
        let mut request = Zeroizing::new(ttlv::request(operation, payload).encode());
        let mut g = self.conn.lock().map_err(|_| self.err("the connection lock is poisoned"))?;
        // a connection the key manager closed meanwhile is opened again, once
        let mut raw = None;
        for attempt in 0..2 {
            if g.is_none() {
                *g = Some(self.connect().map_err(|m| self.err(format!("the key manager {}:{}: {m}", self.cfg.host, self.cfg.port)))?);
            }
            match Self::exchange(g.as_mut().expect("connected above"), &request) {
                Ok(r) => {
                    raw = Some(r);
                    break;
                }
                Err(m) => {
                    *g = None;
                    if attempt == 1 {
                        return Err(self.err(format!("the key manager {}:{}: {m}", self.cfg.host, self.cfg.port)));
                    }
                }
            }
        }
        request.zeroize();
        let raw = Zeroizing::new(raw.unwrap_or_default());
        let msg = ttlv::decode(&raw).map_err(|m| self.err(format!("the key manager's answer: {m}")))?;
        ttlv::response(&msg).map_err(|m| self.err(format!("the key manager's answer: {m}")))
    }

    /// `call`, a refusal an error naming `what`.
    fn must(&self, operation: u32, payload: Vec<T>, what: &str) -> Result<Vec<T>> {
        self.call(operation, payload)?.map_err(|r| self.err(format!("{what}: refused by the key manager (reason {}): {}", r.reason, r.message)))
    }

    fn name(&self, k: &KeyRef) -> Result<String> {
        let p = k.path();
        let ok = !p.is_empty() && p.len() <= 200 && p.split('/').all(|s| !s.is_empty() && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')));
        if !ok {
            return Err(SafeError::InvalidRef { reference: k.canonical(), why: "a key on a kmip backend is safe://<backend>/<name> — letters, digits and - _ . separated by /".into() });
        }
        Ok(format!("{NAME}{p}"))
    }

    fn not_found(&self, k: &KeyRef) -> SafeError {
        SafeError::NotFound { reference: k.canonical(), backend: self.id.clone() }
    }

    /// The versions of a key, oldest first (destroyed ones are gone).
    fn versions(&self, k: &KeyRef) -> Result<Vec<Version>> {
        let name = self.name(k)?;
        let found = self.must(op::LOCATE, vec![ttlv::name_attribute(&name, None)], &format!("locate {k}"))?;
        let mut out = Vec::new();
        for uid in found.iter().filter(|t| t.tag == tag::UNIQUE_IDENTIFIER).filter_map(|t| t.as_text()) {
            let attrs = match self.call(op::GET_ATTRIBUTES, vec![T::text(tag::UNIQUE_IDENTIFIER, uid), T::text(tag::ATTRIBUTE_NAME, "Name"), T::text(tag::ATTRIBUTE_NAME, "State"), T::text(tag::ATTRIBUTE_NAME, "Cryptographic Usage Mask")])? {
                Ok(a) => a,
                // destroyed between the locate and now
                Err(_) => continue,
            };
            let (mut n, mut st, mut mask) = (None, 0u32, 0i32);
            for a in attrs.iter().filter(|t| t.tag == tag::ATTRIBUTE) {
                let (an, av) = (a.child(tag::ATTRIBUTE_NAME).and_then(T::as_text), a.child(tag::ATTRIBUTE_VALUE));
                match (an, av) {
                    (Some("Name"), Some(v)) => {
                        if let Some(rest) = v.child(tag::NAME_VALUE).and_then(T::as_text).and_then(|t| t.strip_prefix(&name)).and_then(|t| t.strip_prefix("#v")) {
                            n = rest.parse::<u32>().ok();
                        }
                    }
                    (Some("State"), Some(v)) => st = v.as_enum().unwrap_or(0),
                    (Some("Cryptographic Usage Mask"), Some(v)) => mask = v.as_int().unwrap_or(0),
                    _ => {}
                }
            }
            if let Some(n) = n.filter(|_| st != state::DESTROYED && st != state::DESTROYED_COMPROMISED) {
                out.push(Version { n, uid: uid.to_string(), active: st == state::ACTIVE, mask });
            }
        }
        out.sort_by_key(|v| v.n);
        Ok(out)
    }

    fn aad(k: &KeyRef, v: u32) -> Vec<u8> {
        format!("{}#v{v}", k.canonical()).into_bytes()
    }

    fn gcm() -> T {
        T::structure(tag::CRYPTOGRAPHIC_PARAMETERS, vec![T::enumeration(tag::BLOCK_CIPHER_MODE, GCM), T::enumeration(tag::CRYPTOGRAPHIC_ALGORITHM, AES), T::int(tag::TAG_LENGTH, TAG as i32)])
    }

    fn wrap_under(&self, k: &KeyRef, v: &Version, dek: &Dek) -> Result<WrappedDek> {
        let mut iv = [0u8; IV];
        fndn_tls::provider().secure_random.fill(&mut iv).map_err(|_| self.err("no random bytes for the IV"))?;
        let mut plain = Zeroizing::new(dek.expose().as_bytes().to_vec());
        let r = self.must(
            op::ENCRYPT,
            vec![T::text(tag::UNIQUE_IDENTIFIER, &v.uid), Self::gcm(), T::bytes(tag::DATA, std::mem::take(&mut *plain)), T::bytes(tag::IV_COUNTER_NONCE, iv.to_vec()), T::bytes(tag::AEAD_DATA, Self::aad(k, v.n))],
            &format!("encrypt (AES-GCM) under {k} version {}", v.n),
        )?;
        let ct = r.iter().find(|t| t.tag == tag::DATA).and_then(T::as_bytes).ok_or_else(|| self.err(format!("{k}: the key manager's answer holds no ciphertext")))?;
        let tg = r.iter().find(|t| t.tag == tag::AEAD_TAG).and_then(T::as_bytes).ok_or_else(|| self.err(format!("{k}: the key manager's answer holds no GCM tag")))?;
        if ct.len() != 32 || tg.len() != TAG {
            return Err(self.err(format!("{k}: the key manager wrapped {} bytes with a tag of {} — not AES-GCM of a 256-bit key", ct.len(), tg.len())));
        }
        let mut wrapped = iv.to_vec();
        wrapped.extend_from_slice(ct);
        wrapped.extend_from_slice(tg);
        Ok(WrappedDek {
            kek: k.clone(),
            version: KeyVersion(v.n),
            envelope: fndn_crypto::stream::KeyEnvelope { algorithm: fndn_crypto::stream::StreamCipher::Aes256Gcm.name().into(), provider: PROVIDER.into(), key_id: k.canonical(), wrapped_dek: wrapped },
        })
    }

    /// Make and activate version `n` of a key.
    fn make(&self, k: &KeyRef, name: &str, n: u32) -> Result<()> {
        let template = T::structure(
            tag::TEMPLATE_ATTRIBUTE,
            vec![
                ttlv::attribute("Cryptographic Algorithm", None, T::enumeration(tag::ATTRIBUTE_VALUE, AES)),
                ttlv::attribute("Cryptographic Length", None, T::int(tag::ATTRIBUTE_VALUE, 256)),
                ttlv::attribute("Cryptographic Usage Mask", None, T::int(tag::ATTRIBUTE_VALUE, USAGE_ENCRYPT | USAGE_DECRYPT)),
                ttlv::name_attribute(name, Some(0)),
                ttlv::name_attribute(&format!("{name}#v{n}"), Some(1)),
            ],
        );
        let made = self.must(op::CREATE, vec![T::enumeration(tag::OBJECT_TYPE, SYMMETRIC_KEY), template], &format!("create {k} version {n} (AES-256)"))?;
        let uid = made.iter().find(|t| t.tag == tag::UNIQUE_IDENTIFIER).and_then(T::as_text).ok_or_else(|| self.err(format!("create {k}: the answer names no object")))?.to_string();
        self.must(op::ACTIVATE, vec![T::text(tag::UNIQUE_IDENTIFIER, &uid)], &format!("activate {k} version {n}"))?;
        Ok(())
    }
}

#[async_trait]
impl KeyBackend for KmipBackend {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> &str {
        "kmip"
    }
    fn capabilities(&self) -> KeyCaps {
        CAPS
    }

    async fn generate_dek(&self, kek: &KeyRef, _ctx: &AccessContext) -> Result<(Dek, WrappedDek)> {
        let vs = self.versions(kek)?;
        let latest = vs.last().ok_or_else(|| self.not_found(kek))?;
        if !latest.active {
            return Err(self.err(format!("{kek}: its newest version {} is not active — nothing wrapped", latest.n)));
        }
        let dek = Dek::generate();
        let w = self.wrap_under(kek, latest, &dek)?;
        Ok((dek, w))
    }

    async fn unwrap(&self, w: &WrappedDek, _ctx: &AccessContext) -> Result<Dek> {
        let k = &w.kek;
        if w.envelope.provider != PROVIDER || w.envelope.wrapped_dek.len() != IV + 32 + TAG {
            return Err(self.err(format!("{k}: the wrapped key is not one this driver wrapped")));
        }
        let vs = self.versions(k)?;
        let v = vs.iter().find(|v| v.n == w.version.0).ok_or_else(|| self.err(format!("{k}: version {} is gone from the key manager", w.version.0)))?;
        if !v.active {
            return Err(self.err(format!("{k}: version {} has ended — it unwraps nothing", v.n)));
        }
        let b = &w.envelope.wrapped_dek;
        let r = self.must(
            op::DECRYPT,
            vec![T::text(tag::UNIQUE_IDENTIFIER, &v.uid), Self::gcm(), T::bytes(tag::DATA, b[IV..IV + 32].to_vec()), T::bytes(tag::IV_COUNTER_NONCE, b[..IV].to_vec()), T::bytes(tag::AEAD_DATA, Self::aad(k, v.n)), T::bytes(tag::AEAD_TAG, b[IV + 32..].to_vec())],
            &format!("decrypt (AES-GCM) under {k} version {}", v.n),
        )?;
        let raw = Zeroizing::new(r.iter().find(|t| t.tag == tag::DATA).and_then(T::as_bytes).map(<[u8]>::to_vec).ok_or_else(|| self.err(format!("{k}: the key manager's answer holds no key")))?);
        let mut key: [u8; 32] = raw.as_slice().try_into().map_err(|_| self.err(format!("{k}: the unwrapped key is no 256-bit key")))?;
        let dek = Dek::from_key(fndn_crypto::SymmetricKey::from_bytes(key));
        key.zeroize();
        Ok(dek)
    }

    async fn current_version(&self, kek: &KeyRef, ctx: &AccessContext) -> Result<KeyVersion> {
        Ok(self.state(kek, ctx).await?.latest)
    }

    async fn create(&self, k: &KeyRef, algorithm: KeyAlgorithm, ctx: &AccessContext) -> Result<KeyVersion> {
        if algorithm != KeyAlgorithm::Aes256 {
            return Err(SafeError::NotSupported { backend: self.id.clone(), kind: "kmip".into(), operation: "create".into(), detail: format!("{} — a kmip backend holds key-encryption keys (aes256-gcm96); signing keys are made in OpenBao transit or on a PKCS#11 token", algorithm.as_str()) });
        }
        if let Some(v) = self.versions(k)?.last() {
            return Err(self.err(format!("{k} exists already (version {}) — nothing made", v.n)));
        }
        let name = self.name(k)?;
        self.make(k, &name, 1)?;
        Ok(self.state(k, ctx).await?.latest)
    }

    async fn state(&self, k: &KeyRef, _ctx: &AccessContext) -> Result<KeyState> {
        let vs = self.versions(k)?;
        let (first, last) = (vs.first().ok_or_else(|| self.not_found(k))?, vs.last().ok_or_else(|| self.not_found(k))?);
        Ok(KeyState {
            latest: KeyVersion(last.n),
            oldest_usable: KeyVersion(vs.iter().find(|v| v.active).map(|v| v.n).unwrap_or(last.n + 1)),
            oldest_kept: KeyVersion(first.n),
            algorithm: KeyAlgorithm::Aes256.as_str().into(),
            exportable: vs.iter().any(|v| v.mask & USAGE_EXPORT != 0),
            versions: vs.iter().map(|v| (KeyVersion(v.n), 0)).collect(),
            public_key: None,
        })
    }

    async fn rotate(&self, k: &KeyRef, ctx: &AccessContext) -> Result<KeyVersion> {
        let st = self.state(k, ctx).await?;
        let name = self.name(k)?;
        let next = st.latest.0 + 1;
        self.make(k, &name, next)?;
        Ok(KeyVersion(next))
    }

    async fn rewrap(&self, w: &WrappedDek, ctx: &AccessContext) -> Result<WrappedDek> {
        let dek = self.unwrap(w, ctx).await?;
        let vs = self.versions(&w.kek)?;
        let latest = vs.last().ok_or_else(|| self.not_found(&w.kek))?;
        self.wrap_under(&w.kek, latest, &dek)
    }

    async fn end_before(&self, k: &KeyRef, first: KeyVersion, _ctx: &AccessContext) -> Result<()> {
        let vs = self.versions(k)?;
        let latest = vs.last().ok_or_else(|| self.not_found(k))?.n;
        if first.0 > latest {
            return Err(self.err(format!("{k}: version {} does not exist (the newest is {latest}) — nothing ended", first.0)));
        }
        for v in vs.iter().filter(|v| v.n < first.0 && v.active) {
            self.must(op::REVOKE, vec![T::text(tag::UNIQUE_IDENTIFIER, &v.uid), T::structure(tag::REVOCATION_REASON, vec![T::enumeration(tag::REVOCATION_REASON_CODE, CESSATION_OF_OPERATION)])], &format!("{k}: version {} not ended (revoke)", v.n))?;
        }
        // asked again: what the key manager says, not what was sent
        if let Some(v) = self.versions(k)?.iter().find(|v| v.n < first.0 && v.active) {
            return Err(self.err(format!("{k}: version {} is still active after it was ended", v.n)));
        }
        Ok(())
    }

    async fn destroy(&self, k: &KeyRef, version: KeyVersion, _ctx: &AccessContext) -> Result<()> {
        let vs = self.versions(k)?;
        if vs.is_empty() {
            return Err(self.not_found(k));
        }
        if let Some(v) = vs.iter().find(|v| v.n <= version.0 && v.active) {
            return Err(self.err(format!("{k}: version {} still unwraps — end it first; nothing destroyed", v.n)));
        }
        if vs.last().is_some_and(|l| l.n <= version.0) {
            return Err(self.err(format!("{k}: version {} is the newest — a key keeps its newest version; nothing destroyed", version.0)));
        }
        for v in vs.iter().filter(|v| v.n <= version.0) {
            self.must(op::DESTROY, vec![T::text(tag::UNIQUE_IDENTIFIER, &v.uid)], &format!("{k}: version {} not destroyed", v.n))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(y: &str) -> BackendConfig {
        serde_yaml::from_str(y).unwrap()
    }

    #[test]
    fn the_settings_name_the_key_manager_and_the_files_never_a_key() {
        let c = KmipConfig::from_settings("km", &settings("kind: kmip\naddress: kmip.example.net:5696\nca_file: /c\nclient_cert_file: /a\nclient_key_file: /k\n")).unwrap();
        assert_eq!((c.host.as_str(), c.port, c.server_name.as_str(), c.timeout.as_secs()), ("kmip.example.net", 5696, "kmip.example.net", 15));
        let c = KmipConfig::from_settings("km", &settings("kind: kmip\naddress: 127.0.0.1\nserver_name: km.lab\nca_file: /c\nclient_cert_file: /a\nclient_key_file: /k\ntimeout_seconds: '3'\n")).unwrap();
        assert_eq!((c.port, c.server_name.as_str(), c.timeout.as_secs()), (5696, "km.lab", 3));
        for (y, why) in [
            ("kind: kmip\n", "names its key manager"),
            ("kind: kmip\naddress: https://x:5696\nca_file: /c\nclient_cert_file: /a\nclient_key_file: /k\n", "no URL"),
            ("kind: kmip\naddress: x:port\nca_file: /c\nclient_cert_file: /a\nclient_key_file: /k\n", "is a number"),
            ("kind: kmip\naddress: x\nclient_cert_file: /a\nclient_key_file: /k\n", "ca_file"),
            ("kind: kmip\naddress: x\nca_file: /c\nclient_key_file: /k\n", "client_cert_file"),
            ("kind: kmip\naddress: x\nca_file: /c\nclient_cert_file: /a\n", "client_key_file"),
        ] {
            let e = KmipConfig::from_settings("km", &settings(y)).unwrap_err().to_string();
            assert!(e.contains(why), "{y}: {e}");
        }
    }

    #[test]
    fn a_missing_ca_file_is_a_clean_error() {
        let e = KmipBackend::open("km", &settings("kind: kmip\naddress: 127.0.0.1:1\nca_file: /nonexistent/ca.pem\nclient_cert_file: /a\nclient_key_file: /k\n")).err().unwrap().to_string();
        assert!(e.contains("/nonexistent/ca.pem"), "{e}");
    }
}
