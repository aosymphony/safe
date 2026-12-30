//! # safe-drv-bao — the OpenBao driver
//!
//! A backend of kind `bao` is an OpenBao server (or cluster) spoken to over
//! its HTTP API (`/v1/…`, the API HashiCorp Vault shares):
//!
//! | reference | what | operations |
//! |---|---|---|
//! | `safe://<id>/<kv mount>/<path>#<field>` | a field of a KV v2 secret | get · probe · store · list · versions |
//! | `safe://<id>/<database mount>/creds/<role>[#<field>]` | a DYNAMIC database account, made per request | lease · renew · revoke |
//! | `safe://<id>/<database mount>/static-creds/<role>[#<field>]` | a STATIC database or system account whose password OpenBao keeps and rotates | get · probe · rotate ([`BaoBackend::rotate_static`]) |
//! | `safe://<id>/<transit mount>/<name>` | a key-encryption key ([`transit`]) | create · wrap · rotate · rewrap · end · destroy |
//!
//! The first segment of a reference's path is the mount; which mounts are
//! KV v2 and which are database engines is the backend's setting
//! (`kv_mounts`, default `kv` and `secret`; `database_mounts`, default
//! `database`; `key_mounts`, default `transit` and `kek`).
//!
//! THE LOGIN: a token (`token_file` · `token_env` · `token_ref`), AppRole
//! (`role_id` or `role_id_file`, and `secret_id_file` · `secret_id_env` ·
//! `secret_id_ref`), a JWT (`auth: jwt` — `jwt_role`, `jwt_file` ·
//! `jwt_env` · `jwt_ref`, `jwt_mount` default `jwt`: a token of an OIDC
//! provider such as idra or Keycloak, OpenBao checks it against the
//! provider's keys), a pod's service account (`auth: kubernetes` —
//! `kubernetes_role`, `kubernetes_mount` default `kubernetes`,
//! `kubernetes_token_file` default [`POD_TOKEN`]: OpenBao asks the cluster
//! whose token it is) or a TLS client certificate (`auth: cert` —
//! `client_cert_file`, `client_key_file`, `cert_role` (optional),
//! `cert_mount` default `cert`: the certificate is presented in the TLS
//! handshake of every request, an https address only). A login of
//! AppRole, JWT, Kubernetes or certificate gives a token with a time to live:
//! that token is this driver's SESSION — a lease of its own, reported by
//! [`SecretBackend::session`] with its accessor and revoked by
//! [`SecretBackend::end_session`] (and when the driver is dropped). A
//! configured token is the operator's: the driver never renews or revokes it.
//!
//! A LEASE LIVES NO LONGER THAN THE LOGIN THAT TOOK IT: OpenBao revokes a
//! token's leases with the token. A consumer that holds a dynamic
//! credential holds the session too ([`SecretBackend::leave_session`]: the
//! tracker keeps the token's accessor as a lease of the same consumer),
//! and the token's maximum time to live bounds the credential's.
//!
//! THE MEMBERS: `address` is the server; `fallback_addresses` (a list) are
//! the other members of the same cluster. A request that cannot reach a
//! member, or that a member answers 503 (sealed, no leader), goes to the
//! next one; the driver stays with the member that answered. A login's
//! token is the cluster's, so it is valid at every member.
//!
//! THE TRANSPORT: `https://` with AO's TLS provider (fndn-tls: aws-lc-rs,
//! the hybrid post-quantum key exchange first); with `ca_file` ONLY the
//! certificates of that file are trusted (a private CA pins the server),
//! without it the public web roots. `http://` is accepted for a loopback
//! address only. `namespace` goes as `X-Vault-Namespace` on every request.
//!
//! NO VALUE IN AN ERROR: an error names the reference, the HTTP status and
//! OpenBao's own `errors` texts (cut) — never a response's data.

pub mod posture;
pub mod reach;
pub mod transit;

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use safe_core::config::BackendConfig;
use safe_core::{AccessContext, Lease, LeaseId, LeaseKind, LeaseTerm, Result, SafeError, Secret, SecretBackend, SecretCaps, SecretRef, SecretVersion, SessionLease};

/// Where a credential of the driver's own login is read from — never inline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// a file of mode 0600 or stricter (prvd's rule)
    File(PathBuf),
    /// a variable of the process environment
    Env(String),
}

impl Source {
    fn read(&self, id: &str, what: &str) -> Result<Zeroizing<String>> {
        let bad = |e: safe_core::legacy::LegacyError| SafeError::Backend { backend: id.to_string(), message: format!("{what}: {e}") };
        let s = match self {
            Source::File(p) => safe_core::legacy::read_secret_file(p).map_err(bad)?,
            Source::Env(n) => safe_core::legacy::read_env(n).map_err(bad)?,
        };
        let v = Zeroizing::new(s.trim().to_string());
        if v.is_empty() {
            return Err(SafeError::Backend { backend: id.to_string(), message: format!("{what}: empty") });
        }
        Ok(v)
    }
}

/// Where Kubernetes puts the token of a pod's service account.
pub const POD_TOKEN: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";

/// How the driver logs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    /// a token the operator configured — not AO's to renew or revoke
    Token(Source),
    /// AppRole: the role id (no secret) and the secret id
    AppRole { mount: String, role_id: RoleId, secret_id: Source },
    /// JWT/OIDC: a role of the jwt auth method and the token presented to it
    Jwt { mount: String, role: String, jwt: Source },
    /// Kubernetes: a role of the kubernetes auth method and the file of the
    /// pod's own token, read at every login (the kubelet renews it)
    Kubernetes { mount: String, role: String, file: PathBuf },
    /// a TLS client certificate (the agent presents it); `role` names one of
    /// the cert method's roles, none = any that matches
    Cert { mount: String, role: Option<String> },
}

impl Auth {
    /// The login method's word (a session lease names it).
    pub fn method(&self) -> &'static str {
        match self {
            Auth::Token(_) => "token",
            Auth::AppRole { .. } => "approle",
            Auth::Jwt { .. } => "jwt",
            Auth::Kubernetes { .. } => "kubernetes",
            Auth::Cert { .. } => "cert",
        }
    }
}

/// An AppRole's role id: inline (it is an identifier) or from a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleId {
    Inline(String),
    From(Source),
}

/// A `bao` backend's settings (`backends.yaml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaoConfig {
    /// `https://bao.example.net:8200` (no trailing slash)
    pub address: String,
    /// the cluster's other members, asked in this order when `address` cannot answer
    pub fallbacks: Vec<String>,
    pub namespace: Option<String>,
    pub ca_file: Option<PathBuf>,
    /// the TLS client certificate and its key (PEM) — `auth: cert`
    pub client_cert: Option<(PathBuf, PathBuf)>,
    pub auth: Auth,
    pub kv_mounts: Vec<String>,
    /// the KV mounts of version 1: one value per field, no versions, no check-and-set
    pub kv1_mounts: Vec<String>,
    pub database_mounts: Vec<String>,
    /// the transit engines (the keys plane); a mount below one counts too
    pub key_mounts: Vec<String>,
    pub timeout_secs: u64,
}

fn text(c: &BackendConfig, k: &str) -> Option<String> {
    c.settings.get(k).and_then(|v| match v {
        serde_yaml::Value::String(s) => Some(s.trim().to_string()),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
    .filter(|s| !s.is_empty())
}

fn names(c: &BackendConfig, k: &str, default: &[&str]) -> Vec<String> {
    match c.settings.get(k) {
        Some(serde_yaml::Value::Sequence(v)) => v.iter().filter_map(|x| x.as_str()).map(|s| s.trim().trim_matches('/').to_string()).filter(|s| !s.is_empty()).collect(),
        Some(serde_yaml::Value::String(s)) => s.split(',').map(|s| s.trim().trim_matches('/').to_string()).filter(|s| !s.is_empty()).collect(),
        _ => default.iter().map(|s| s.to_string()).collect(),
    }
}

/// The transit mounts of a backend's settings (`key_mounts`).
pub fn key_mounts(c: &BackendConfig) -> Vec<String> {
    names(c, "key_mounts", &["transit", "kek"])
}

/// `<base>_file`, `<base>_env`, `<base>_ref` (or `<base>` holding a
/// reference): the source of a login credential. A reference is of the
/// built-in backends only (`env:NAME`, `file:/path`): the vault's own
/// credential cannot be kept in the vault it opens.
fn source(id: &str, c: &BackendConfig, base: &str) -> Result<Option<Source>> {
    let bad = |why: String| SafeError::Config { at: format!("backends.{id}"), why };
    if let Some(p) = text(c, &format!("{base}_file")) {
        return Ok(Some(Source::File(PathBuf::from(p))));
    }
    if let Some(n) = text(c, &format!("{base}_env")) {
        return Ok(Some(Source::Env(n)));
    }
    let Some(r) = text(c, &format!("{base}_ref")).or_else(|| text(c, base)) else { return Ok(None) };
    let parsed = SecretRef::parse_any(&r).map_err(|_| bad(format!("`{base}` holds a value inline — name its source ({base}_file, {base}_env or {base}_ref: env:NAME | file:/path)")))?;
    match parsed.backend() {
        safe_core::reference::BACKEND_ENV => Ok(Some(Source::Env(parsed.path().to_string()))),
        safe_core::reference::BACKEND_PLAIN => Ok(Some(Source::File(parsed.file_path()))),
        other => Err(bad(format!("`{base}`: the login credential of a vault comes from env: or file: — not from the backend `{other}`"))),
    }
}

/// Is the host of an `http://` address the loopback?
fn loopback(address: &str) -> bool {
    let rest = address.strip_prefix("http://").unwrap_or(address);
    let hostport = rest.split('/').next().unwrap_or_default();
    let host = if let Some(h) = hostport.strip_prefix('[') { h.split(']').next().unwrap_or_default() } else { hostport.rsplit_once(':').map(|(h, _)| h).unwrap_or(hostport) };
    host == "localhost" || host == "::1" || host.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

impl BaoConfig {
    /// The settings of a configured backend; refused when they are
    /// incomplete, name a secret inline, or ask for clear text off the loopback.
    pub fn from_settings(id: &str, c: &BackendConfig) -> Result<BaoConfig> {
        let bad = |why: String| SafeError::Config { at: format!("backends.{id}"), why };
        let address = text(c, "address").ok_or_else(|| bad("a bao backend names its `address` (https://host:8200)".into()))?.trim_end_matches('/').to_string();
        let check = |a: &str, k: &str| -> Result<()> {
            if a.starts_with("http://") {
                if !loopback(a) {
                    return Err(bad(format!("{k} {a}: clear text is accepted for the loopback only — use https:// (and ca_file for a private CA)")));
                }
            } else if !a.starts_with("https://") {
                return Err(bad(format!("{k} {a}: https://host:port")));
            }
            Ok(())
        };
        check(&address, "address")?;
        let fallbacks: Vec<String> = names(c, "fallback_addresses", &[]).into_iter().map(|a| a.trim_end_matches('/').to_string()).filter(|a| *a != address).collect();
        for a in &fallbacks {
            check(a, "fallback_addresses:")?;
        }
        let token = source(id, c, "token")?;
        let secret_id = source(id, c, "secret_id")?;
        let role_id = match (text(c, "role_id"), source(id, c, "role_id")) {
            (Some(inline), _) if SecretRef::parse_any(&inline).is_err() => Some(RoleId::Inline(inline)),
            (_, Ok(Some(s))) => Some(RoleId::From(s)),
            (_, Err(e)) => return Err(e),
            _ => None,
        };
        let method = text(c, "auth").unwrap_or_else(|| if role_id.is_some() || secret_id.is_some() { "approle".into() } else { "token".into() });
        let auth = match method.as_str() {
            "token" => Auth::Token(token.ok_or_else(|| bad("token login: name the token's source (token_file, token_env or token_ref)".into()))?),
            "approle" => Auth::AppRole {
                mount: text(c, "approle_mount").unwrap_or_else(|| "approle".into()).trim_matches('/').to_string(),
                role_id: role_id.ok_or_else(|| bad("AppRole login: name the role (role_id or role_id_file)".into()))?,
                secret_id: secret_id.ok_or_else(|| bad("AppRole login: name the secret id's source (secret_id_file, secret_id_env or secret_id_ref)".into()))?,
            },
            "jwt" => Auth::Jwt {
                mount: text(c, "jwt_mount").unwrap_or_else(|| "jwt".into()).trim_matches('/').to_string(),
                role: text(c, "jwt_role").ok_or_else(|| bad("JWT login: name the role of the jwt auth method (jwt_role)".into()))?,
                jwt: source(id, c, "jwt")?.ok_or_else(|| bad("JWT login: name the token's source (jwt_file, jwt_env or jwt_ref)".into()))?,
            },
            "kubernetes" => Auth::Kubernetes {
                mount: text(c, "kubernetes_mount").unwrap_or_else(|| "kubernetes".into()).trim_matches('/').to_string(),
                role: text(c, "kubernetes_role").ok_or_else(|| bad("Kubernetes login: name the role of the kubernetes auth method (kubernetes_role)".into()))?,
                file: PathBuf::from(text(c, "kubernetes_token_file").unwrap_or_else(|| POD_TOKEN.into())),
            },
            "cert" => {
                if !address.starts_with("https://") || fallbacks.iter().any(|f| !f.starts_with("https://")) {
                    return Err(bad("certificate login: the certificate is presented in TLS — https:// addresses only".into()));
                }
                Auth::Cert { mount: text(c, "cert_mount").unwrap_or_else(|| "cert".into()).trim_matches('/').to_string(), role: text(c, "cert_role") }
            }
            other => return Err(bad(format!("auth `{other}`: token · approle · jwt · kubernetes · cert"))),
        };
        let client_cert = match (text(c, "client_cert_file"), text(c, "client_key_file")) {
            (Some(cert), Some(key)) => Some((PathBuf::from(cert), PathBuf::from(key))),
            (None, None) if matches!(auth, Auth::Cert { .. }) => return Err(bad("certificate login: name client_cert_file and client_key_file".into())),
            (None, None) => None,
            _ => return Err(bad("a client certificate is client_cert_file AND client_key_file".into())),
        };
        let kv1_mounts = names(c, "kv1_mounts", &[]);
        let mut kv_mounts = names(c, "kv_mounts", &["kv", "secret"]);
        if c.settings.contains_key("kv_mounts") {
            if let Some(m) = kv_mounts.iter().find(|m| kv1_mounts.contains(m)) {
                return Err(bad(format!("the mount `{m}` is named in kv_mounts (version 2) and in kv1_mounts (version 1) — it is one of them")));
            }
        } else {
            kv_mounts.retain(|m| !kv1_mounts.contains(m));
        }
        Ok(BaoConfig {
            address,
            fallbacks,
            namespace: text(c, "namespace").map(|n| n.trim_matches('/').to_string()).filter(|n| !n.is_empty()),
            ca_file: text(c, "ca_file").map(PathBuf::from),
            client_cert,
            auth,
            kv_mounts,
            kv1_mounts,
            database_mounts: names(c, "database_mounts", &["database"]),
            key_mounts: key_mounts(c),
            timeout_secs: text(c, "timeout").and_then(|t| t.parse().ok()).unwrap_or(15),
        })
    }
}

/// The driver's login at OpenBao.
struct Session {
    token: Zeroizing<String>,
    accessor: String,
    ttl: Duration,
    renewable: bool,
    at: Instant,
    /// obtained by this driver's own login (AppRole): AO's to renew and revoke
    ours: bool,
}

/// What a reference names in this backend.
#[derive(Debug, PartialEq, Eq)]
enum Target<'a> {
    Kv { mount: &'a str, path: &'a str },
    Dynamic { path: &'a str },
    /// a static role of a database engine: one account, its password kept
    /// (and rotated) by OpenBao
    Static { mount: &'a str, role: &'a str },
}

/// A static role's state after a rotation — never the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticRole {
    pub username: String,
    /// when OpenBao set the password last (RFC 3339)
    pub last_rotation: String,
    /// seconds until OpenBao's own next rotation (0: none planned)
    pub ttl: u64,
}

/// One OpenBao backend.
pub struct BaoBackend {
    id: String,
    cfg: BaoConfig,
    agent: ureq::Agent,
    session: Mutex<Option<Session>>,
    /// the member asked first: 0 = `address`, n = `fallbacks[n-1]` (the last one that answered)
    member: std::sync::atomic::AtomicUsize,
}

/// An HTTP agent for OpenBao: AO's TLS provider; `ca_file`'s certificates
/// as the ONLY roots when one is named, else the public web roots.
fn agent(id: &str, cfg: &BaoConfig) -> Result<ureq::Agent> {
    use rustls_pki_types::pem::PemObject;
    let roots = match &cfg.ca_file {
        Some(ca) => {
            let bad = |e: String| SafeError::Config { at: format!("backends.{id} ca_file {}", ca.display()), why: e };
            let mut certs: Vec<ureq::tls::Certificate<'static>> = Vec::new();
            for c in rustls_pki_types::CertificateDer::pem_file_iter(ca).map_err(|e| bad(e.to_string()))? {
                let c = c.map_err(|e| bad(e.to_string()))?;
                certs.push(ureq::tls::Certificate::from_der(c.as_ref()).to_owned());
            }
            if certs.is_empty() {
                return Err(bad("no certificate in it (PEM expected)".into()));
            }
            ureq::tls::RootCerts::Specific(std::sync::Arc::new(certs))
        }
        None => ureq::tls::RootCerts::WebPki,
    };
    let client = match &cfg.client_cert {
        Some((cert, key)) => {
            let bad = |what: &Path, e: String| SafeError::Config { at: format!("backends.{id} {}", what.display()), why: e };
            let mut chain: Vec<ureq::tls::Certificate<'static>> = Vec::new();
            for c in rustls_pki_types::CertificateDer::pem_file_iter(cert).map_err(|e| bad(cert, e.to_string()))? {
                let c = c.map_err(|e| bad(cert, e.to_string()))?;
                chain.push(ureq::tls::Certificate::from_der(c.as_ref()).to_owned());
            }
            if chain.is_empty() {
                return Err(bad(cert, "no certificate in it (PEM expected)".into()));
            }
            // the key file is read as a secret file (mode 0600 or stricter)
            let pem = safe_core::legacy::read_secret_file(key).map_err(|e| bad(key, e.to_string()))?;
            let pem = Zeroizing::new(pem);
            let k = ureq::tls::PrivateKey::from_pem(pem.as_bytes()).map_err(|e| bad(key, format!("no private key (PEM expected): {e}")))?;
            Some(ureq::tls::ClientCert::new_with_certs(&chain, k))
        }
        None => None,
    };
    let tls = ureq::tls::TlsConfig::builder().provider(ureq::tls::TlsProvider::Rustls).unversioned_rustls_crypto_provider(fndn_tls::provider()).root_certs(roots).client_cert(client).build();
    Ok(ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(cfg.timeout_secs.max(1))))
        .user_agent("ao-safe")
        .http_status_as_error(false)
        .tls_config(tls)
        .build()
        .new_agent())
}

/// Overwrite every string of a parsed answer (it may hold values).
fn scrub(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(scrub),
        Value::Object(o) => o.values_mut().for_each(scrub),
        _ => {}
    }
}

/// A parsed answer, scrubbed when dropped.
struct Answer(Value);

impl Drop for Answer {
    fn drop(&mut self) {
        scrub(&mut self.0);
    }
}

/// OpenBao's `errors` texts of an answer of 400 and above — its own words,
/// cut; never the data of an answer.
fn errors_of(body: &[u8]) -> String {
    let texts: Vec<String> = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("errors").and_then(Value::as_array).map(|a| a.iter().filter_map(|e| e.as_str().map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))).collect()))
        .unwrap_or_default();
    texts.join("; ").chars().take(240).collect()
}

/// Did the request surely not reach the member? (No connection, or a
/// handshake that ended before the request.)
fn never_sent(e: &ureq::Error) -> bool {
    use ureq::{Error as E, Timeout as T};
    match e {
        E::HostNotFound | E::ConnectionFailed | E::BadUri(_) | E::InvalidProxyUrl | E::Http(_) | E::Tls(_) | E::Pem(_) | E::Timeout(T::Resolve | T::Connect) => true,
        E::Io(i) if i.kind() == std::io::ErrorKind::ConnectionRefused => true,
        other => other.to_string().contains("invalid peer certificate"),
    }
}

/// A backend error's own words, without the backend's name in front.
fn said(e: &SafeError) -> String {
    match e {
        SafeError::Backend { message, .. } => message.clone(),
        e => e.to_string(),
    }
}

fn valid_segment_path(p: &str) -> bool {
    !p.is_empty() && !p.split('/').any(|s| s.is_empty() || s == "." || s == "..") && !p.contains(['?', '#', '%', ' '])
}

impl BaoBackend {
    /// Open the backend of the estate's configuration. Nothing is asked of
    /// OpenBao yet: the login happens with the first request.
    pub fn open(id: &str, c: &BackendConfig) -> Result<BaoBackend> {
        BaoBackend::with_config(id, BaoConfig::from_settings(id, c)?)
    }

    pub fn with_config(id: &str, cfg: BaoConfig) -> Result<BaoBackend> {
        let agent = agent(id, &cfg)?;
        Ok(BaoBackend { id: id.to_string(), cfg, agent, session: Mutex::new(None), member: std::sync::atomic::AtomicUsize::new(0) })
    }

    pub fn config(&self) -> &BaoConfig {
        &self.cfg
    }

    fn err(&self, message: impl Into<String>) -> SafeError {
        SafeError::Backend { backend: self.id.clone(), message: message.into() }
    }

    /// Is this KV mount of version 1?
    fn kv1(&self, mount: &str) -> bool {
        self.cfg.kv1_mounts.iter().any(|m| m == mount)
    }

    /// Every KV mount, of both versions.
    pub fn kv_all(&self) -> Vec<&str> {
        self.cfg.kv_mounts.iter().chain(&self.cfg.kv1_mounts).map(String::as_str).collect()
    }

    /// A KV mount of version 1 has no versions of its secrets.
    fn no_versions(&self, mount: &str) -> SafeError {
        SafeError::NotSupported { backend: self.id.clone(), kind: "bao".into(), operation: "versions".into(), detail: format!("`{mount}` is a KV mount of version 1: it keeps the last value only") }
    }

    /// What the reference names: a KV secret or a dynamic credential.
    fn target<'a>(&self, r: &'a SecretRef) -> Result<Target<'a>> {
        let bad = |why: String| SafeError::InvalidRef { reference: r.canonical(), why };
        let (mount, rest) = r.path().split_once('/').ok_or_else(|| bad("a bao reference is safe://<backend>/<mount>/<path>".into()))?;
        if !valid_segment_path(rest) {
            return Err(bad("the path below the mount: segments of letters, digits and - _ . separated by /".into()));
        }
        if self.cfg.database_mounts.iter().any(|m| m == mount) {
            return match rest.split_once('/') {
                Some(("creds", role)) if !role.contains('/') => Ok(Target::Dynamic { path: r.path() }),
                Some(("static-creds", role)) if !role.contains('/') => Ok(Target::Static { mount, role }),
                _ => Err(bad(format!("a credential of the database mount `{mount}` is {mount}/creds/<role> (dynamic) or {mount}/static-creds/<role> (a static role)"))),
            };
        }
        if self.cfg.kv_mounts.iter().any(|m| m == mount) || self.kv1(mount) {
            return Ok(Target::Kv { mount, path: rest });
        }
        Err(bad(format!("`{mount}` is no mount this backend knows (kv_mounts: {}; database_mounts: {})", self.kv_all().join(", "), self.cfg.database_mounts.join(", "))))
    }

    /// The members in the order they are asked: the one that answered last first.
    fn members(&self) -> Vec<&str> {
        let all: Vec<&str> = std::iter::once(self.cfg.address.as_str()).chain(self.cfg.fallbacks.iter().map(String::as_str)).collect();
        let first = self.member.load(std::sync::atomic::Ordering::Relaxed) % all.len();
        all[first..].iter().chain(all[..first].iter()).copied().collect()
    }

    /// The member that answers now (the address a request went to last).
    pub fn current_member(&self) -> String {
        self.members()[0].to_string()
    }

    /// May this request be sent a second time when nobody knows whether the
    /// first was carried out? A read, a login, a renewal and a revocation —
    /// not a write, a rotation, or the read that makes a database account.
    fn repeatable(&self, method: &str, path: &str) -> bool {
        if method == "GET" {
            return !path.split_once('/').is_some_and(|(m, rest)| rest.starts_with("creds/") && self.cfg.database_mounts.iter().any(|d| d == m));
        }
        path.starts_with("auth/") || path.starts_with("sys/leases/")
    }

    /// One request; the answer's status and body (the body in a zeroising
    /// buffer). A member that cannot be reached, or answers 503 (sealed, no
    /// leader), is passed over for the next one; the last answer counts. A
    /// request that reached a member and got no whole answer may have been
    /// carried out: only a repeatable one is asked of the next member.
    fn send(&self, method: &str, path: &str, body: Option<&str>, token: Option<&str>) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let members = self.members();
        let mut last = None;
        for (i, base) in members.iter().enumerate() {
            let more = i + 1 < members.len();
            match self.send_to(base, method, path, body, token) {
                Ok((503, _)) if more => {
                    last = Some(Err(self.err(format!("{method} {base}/v1/{}: 503", path.split('?').next().unwrap_or(path)))));
                    continue;
                }
                Err((sent, e)) if more && (!sent || self.repeatable(method, path)) => {
                    last = Some(Err(e));
                    continue;
                }
                Err((true, e)) if !self.repeatable(method, path) => return Err(self.err(format!("{} — no whole answer: it may have been carried out, and is not asked of another member", said(&e)))),
                answer => {
                    let answer = answer.map_err(|(_, e)| e);
                    if answer.is_ok() {
                        let all: Vec<&str> = std::iter::once(self.cfg.address.as_str()).chain(self.cfg.fallbacks.iter().map(String::as_str)).collect();
                        if let Some(n) = all.iter().position(|a| a == base) {
                            self.member.store(n, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    return answer;
                }
            }
        }
        last.unwrap_or_else(|| Err(self.err("no member to ask")))
    }

    /// [`Self::send`] to one member; an error says whether the request may
    /// have reached it.
    fn send_to(&self, base: &str, method: &str, path: &str, body: Option<&str>, token: Option<&str>) -> std::result::Result<(u16, Zeroizing<Vec<u8>>), (bool, SafeError)> {
        let url = format!("{base}/v1/{path}");
        let mut req = ureq::http::Request::builder().method(method).uri(&url).header("X-Vault-Request", "true");
        if let Some(ns) = &self.cfg.namespace {
            req = req.header("X-Vault-Namespace", ns);
        }
        if let Some(t) = token {
            req = req.header("X-Vault-Token", t);
        }
        // the URL is named without its query (a version number is no secret, but a path is enough)
        let at = format!("{method} {}", url.split('?').next().unwrap_or(&url));
        let answer = match body {
            Some(b) => req.header("Content-Type", "application/json").body(b).map_err(|e| (false, self.err(format!("{at}: {e}")))).map(|q| self.agent.run(q))?,
            None => req.body(()).map_err(|e| (false, self.err(format!("{at}: {e}")))).map(|q| self.agent.run(q))?,
        };
        let mut resp = answer.map_err(|e| (!never_sent(&e), self.err(format!("{at}: {e}"))))?;
        let status = resp.status().as_u16();
        let bytes = Zeroizing::new(resp.body_mut().with_config().limit(8 * 1024 * 1024).read_to_vec().map_err(|e| (true, self.err(format!("{at}: {e}"))))?);
        Ok((status, bytes))
    }

    /// An answer of 400 and above as an error: what was asked, the status,
    /// OpenBao's own words.
    fn refused(&self, status: u16, body: &[u8], what: &str, r: Option<&SecretRef>) -> SafeError {
        let said = errors_of(body);
        if status == 503 && said.to_ascii_lowercase().contains("sealed") {
            return self.err(format!("OpenBao is sealed — nothing was read ({what}); its key holders unseal it"));
        }
        match (status, r) {
            (404, Some(r)) => SafeError::NotFound { reference: r.canonical(), backend: self.id.clone() },
            (403, _) => self.err(format!("{what}: permission denied — the OpenBao policy of AO's login does not allow it{}", if said.is_empty() || said == "permission denied" { String::new() } else { format!(" ({said})") })),
            _ => self.err(format!("{what}: HTTP {status}{}", if said.is_empty() { String::new() } else { format!(" — {said}") })),
        }
    }

    fn parse(&self, body: &[u8], what: &str) -> Result<Answer> {
        serde_json::from_slice::<Value>(body).map(Answer).map_err(|e| self.err(format!("{what}: the answer is no JSON ({})", e.classify_word())))
    }

    /// Log in (once): the configured token, or an AppRole login.
    fn login(&self) -> Result<Session> {
        match &self.cfg.auth {
            Auth::Token(src) => Ok(Session { token: src.read(&self.id, "the token")?, accessor: String::new(), ttl: Duration::ZERO, renewable: false, at: Instant::now(), ours: false }),
            Auth::AppRole { mount, role_id, secret_id } => {
                let role = match role_id {
                    RoleId::Inline(r) => Zeroizing::new(r.clone()),
                    RoleId::From(s) => s.read(&self.id, "the role id")?,
                };
                let secret = secret_id.read(&self.id, "the secret id")?;
                let body = Zeroizing::new(json!({ "role_id": role.as_str(), "secret_id": secret.as_str() }).to_string());
                self.login_at(&format!("AppRole login at auth/{mount}"), &format!("auth/{mount}/login"), &body)
            }
            Auth::Jwt { mount, role, jwt } => {
                let token = jwt.read(&self.id, "the JWT")?;
                let body = Zeroizing::new(json!({ "role": role, "jwt": token.as_str() }).to_string());
                self.login_at(&format!("JWT login at auth/{mount} (role {role})"), &format!("auth/{mount}/login"), &body)
            }
            Auth::Kubernetes { mount, role, file } => {
                // not under the 0600 rule: the kubelet writes it into the pod's own mount, often 0644
                let text = Zeroizing::new(std::fs::read_to_string(file).map_err(|e| self.err(format!("the pod's token {}: {e}", file.display())))?);
                if text.trim().is_empty() {
                    return Err(self.err(format!("the pod's token {}: empty", file.display())));
                }
                let body = Zeroizing::new(json!({ "role": role, "jwt": text.trim() }).to_string());
                self.login_at(&format!("Kubernetes login at auth/{mount} (role {role})"), &format!("auth/{mount}/login"), &body)
            }
            Auth::Cert { mount, role } => {
                let body = Zeroizing::new(match role {
                    Some(r) => json!({ "name": r }).to_string(),
                    None => "{}".to_string(),
                });
                self.login_at(&format!("certificate login at auth/{mount}"), &format!("auth/{mount}/login"), &body)
            }
        }
    }

    /// A login that gives this driver a token of its own (AppRole, JWT,
    /// certificate): AO's to renew and revoke.
    fn login_at(&self, what: &str, path: &str, body: &str) -> Result<Session> {
        let (status, bytes) = self.send("POST", path, Some(body), None)?;
        if status >= 400 {
            return Err(self.refused(status, &bytes, what, None));
        }
        let a = self.parse(&bytes, what)?;
        let auth = &a.0["auth"];
        let token = auth["client_token"].as_str().filter(|t| !t.is_empty()).ok_or_else(|| self.err(format!("{what}: the answer holds no token")))?;
        Ok(Session {
            token: Zeroizing::new(token.to_string()),
            accessor: auth["accessor"].as_str().unwrap_or_default().to_string(),
            ttl: Duration::from_secs(auth["lease_duration"].as_u64().unwrap_or(0)),
            renewable: auth["renewable"].as_bool().unwrap_or(false),
            at: Instant::now(),
            ours: true,
        })
    }

    /// The token of the session, logging in when there is none and renewing
    /// AO's own token once two thirds of its time are gone (a new login
    /// when the renewal is refused).
    fn token(&self) -> Result<Zeroizing<String>> {
        let mut g = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let stale = g.as_ref().is_some_and(|s| s.ours && !s.ttl.is_zero() && s.at.elapsed() >= s.ttl.mul_f32(0.66));
        if stale {
            let current = g.as_ref().map(|s| s.token.clone()).unwrap_or_default();
            let renewed = self.send("POST", "auth/token/renew-self", Some("{}"), Some(current.as_str())).ok().filter(|(st, _)| *st < 400).and_then(|(_, b)| self.parse(&b, "renew-self").ok());
            match (renewed, g.as_mut()) {
                (Some(a), Some(s)) => {
                    s.ttl = Duration::from_secs(a.0["auth"]["lease_duration"].as_u64().unwrap_or(0));
                    s.renewable = a.0["auth"]["renewable"].as_bool().unwrap_or(false);
                    s.at = Instant::now();
                }
                _ => *g = None,
            }
        }
        if g.is_none() {
            *g = Some(self.login()?);
        }
        Ok(g.as_ref().map(|s| s.token.clone()).unwrap_or_default())
    }

    /// An authenticated request.
    fn call(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let token = self.token()?;
        self.send(method, path, body, Some(token.as_str()))
    }

    /// Is the server sealed? (`sys/seal-status`, asked without a token.)
    pub fn sealed(&self) -> Result<bool> {
        let (status, bytes) = self.send("GET", "sys/seal-status", None, None)?;
        if status >= 400 {
            return Err(self.refused(status, &bytes, "seal status", None));
        }
        Ok(self.parse(&bytes, "seal status")?.0["sealed"].as_bool().unwrap_or(true))
    }

    /// The data of a KV secret (`None`: no such secret, or its current
    /// version is deleted) and the version read (0: a mount of version 1,
    /// whose answer is given the shape of version 2).
    fn kv_read(&self, mount: &str, path: &str, version: Option<u64>, r: &SecretRef) -> Result<Option<(Answer, u64)>> {
        let v1 = self.kv1(mount);
        if v1 && version.is_some() {
            return Err(self.no_versions(mount));
        }
        let q = version.map(|v| format!("?version={v}")).unwrap_or_default();
        let what = format!("read {mount}/{path}");
        let at = if v1 { format!("{mount}/{path}") } else { format!("{mount}/data/{path}{q}") };
        let (status, bytes) = self.call("GET", &at, None)?;
        if status == 404 {
            return Ok(None);
        }
        if status >= 400 {
            return Err(self.refused(status, &bytes, &what, Some(r)));
        }
        let mut a = self.parse(&bytes, &what)?;
        if v1 {
            // moved, not copied: the answer is wiped where it is
            let mut outer = serde_json::Map::new();
            outer.insert("data".into(), a.0["data"].take());
            a.0["data"] = Value::Object(outer);
        }
        let v = a.0["data"]["metadata"]["version"].as_u64().unwrap_or(0);
        if !a.0["data"]["data"].is_object() {
            return Ok(None);
        }
        Ok(Some((a, v)))
    }

    fn field_of(&self, data: &Value, r: &SecretRef) -> Result<Secret> {
        let field = r.field().unwrap_or("value");
        match data.get(field) {
            Some(Value::String(s)) => Ok(Secret::from_vec(s.as_bytes().to_vec())),
            Some(Value::Null) | None => Err(SafeError::NotFound { reference: r.canonical(), backend: self.id.clone() }),
            // a number, a flag, a structure: its JSON text
            Some(other) => Ok(Secret::from_vec(serde_json::to_vec(other).unwrap_or_default())),
        }
    }

    /// One version of a KV v2 secret's field (`get` reads the current one).
    pub fn get_version(&self, r: &SecretRef, version: Option<u64>) -> Result<Secret> {
        match self.target(r)? {
            Target::Kv { mount, path } => {
                let (a, _) = self.kv_read(mount, path, version, r)?.ok_or_else(|| SafeError::NotFound { reference: r.canonical(), backend: self.id.clone() })?;
                self.field_of(&a.0["data"]["data"], r)
            }
            Target::Static { mount, role } => {
                if version.is_some() {
                    return Err(SafeError::NotSupported { backend: self.id.clone(), kind: "bao".into(), operation: "versions".into(), detail: "a static role has the current password only".into() });
                }
                let what = format!("read {mount}/static-creds/{role}");
                let (status, bytes) = self.call("GET", &format!("{mount}/static-creds/{role}"), None)?;
                if status >= 400 {
                    return Err(self.refused(status, &bytes, &what, Some(r)));
                }
                let a = self.parse(&bytes, &what)?;
                match r.field() {
                    Some(_) => self.field_of(&a.0["data"], r),
                    None => self.field_of(&a.0["data"], &SecretRef::parse(&format!("{}#password", r.canonical())).map_err(|_| self.err(format!("{what}: no password")))?),
                }
            }
            Target::Dynamic { .. } => Err(SafeError::NotSupported {
                backend: self.id.clone(),
                kind: "bao".into(),
                operation: "get".into(),
                detail: "a dynamic credential is leased: held by a consumer, renewed while it runs, revoked at its end".into(),
            }),
        }
    }

    /// The state of a static role (no password): who, when last set, when next.
    pub fn static_role(&self, r: &SecretRef) -> Result<StaticRole> {
        let Target::Static { mount, role } = self.target(r)? else {
            return Err(SafeError::InvalidRef { reference: r.canonical(), why: "a static role is <database mount>/static-creds/<role>".into() });
        };
        let what = format!("read {mount}/static-creds/{role}");
        let (status, bytes) = self.call("GET", &format!("{mount}/static-creds/{role}"), None)?;
        if status >= 400 {
            return Err(self.refused(status, &bytes, &what, Some(r)));
        }
        let a = self.parse(&bytes, &what)?;
        let d = &a.0["data"];
        Ok(StaticRole {
            username: d["username"].as_str().unwrap_or_default().to_string(),
            last_rotation: d["last_vault_rotation"].as_str().unwrap_or_default().to_string(),
            ttl: d["ttl"].as_u64().unwrap_or(0),
        })
    }

    /// ROTATE A STATIC ROLE NOW: OpenBao sets a new password at the database
    /// (`POST <mount>/rotate-role/<role>`) and keeps it; the answer is the
    /// role's state after it — `last_rotation` must have moved.
    pub fn rotate_static(&self, r: &SecretRef) -> Result<(StaticRole, StaticRole)> {
        let before = self.static_role(r)?;
        let Target::Static { mount, role } = self.target(r)? else { unreachable!("checked by static_role") };
        let what = format!("rotate {mount}/rotate-role/{role}");
        let (status, bytes) = match self.call("POST", &format!("{mount}/rotate-role/{role}"), Some("{}")) {
            Ok(a) => a,
            // no answer to the change — but the role says whether it was made
            Err(e) => {
                return match self.static_role(r) {
                    Ok(after) if after.last_rotation != before.last_rotation => Ok((before, after)),
                    _ => Err(e),
                }
            }
        };
        if status >= 400 {
            return Err(self.refused(status, &bytes, &what, Some(r)));
        }
        let after = self.static_role(r)?;
        if after.last_rotation == before.last_rotation {
            return Err(self.err(format!("{what}: OpenBao answered, but the role's last rotation is still {} — the password was not changed", before.last_rotation)));
        }
        Ok((before, after))
    }

    fn lease_term(&self, a: &Answer) -> LeaseTerm {
        LeaseTerm { ttl: Duration::from_secs(a.0["lease_duration"].as_u64().unwrap_or(0)), renewable: a.0["renewable"].as_bool().unwrap_or(false) }
    }
}

/// `classify()` of a serde_json error as a word (never the text: it can quote the input).
trait ClassifyWord {
    fn classify_word(&self) -> &'static str;
}

impl ClassifyWord for serde_json::Error {
    fn classify_word(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "i/o",
            serde_json::error::Category::Syntax => "syntax",
            serde_json::error::Category::Data => "data",
            serde_json::error::Category::Eof => "cut short",
        }
    }
}

#[async_trait]
impl SecretBackend for BaoBackend {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> &str {
        "bao"
    }
    fn capabilities(&self) -> SecretCaps {
        SecretCaps { get: true, dynamic: true, pam_checkout: false, store: true, list: true, versions: true }
    }

    async fn get(&self, r: &SecretRef, _ctx: &AccessContext) -> Result<Secret> {
        self.get_version(r, None)
    }

    /// Read and drop; a dynamic credential is leased and revoked at once.
    async fn probe(&self, r: &SecretRef, ctx: &AccessContext) -> Result<()> {
        if self.dynamic(r) {
            let l = self.lease(r, ctx).await?;
            return self.revoke_id(LeaseKind::Dynamic, &l.id).await;
        }
        self.get(r, ctx).await.map(drop)
    }

    /// Write one field of a KV v2 secret: the other fields of the current
    /// version are kept, the write is a new version, and it is refused when
    /// another writer came in between (check-and-set). A mount of version 1
    /// has neither: the value is replaced, the last writer's stays.
    async fn store(&self, r: &SecretRef, value: Secret, _ctx: &AccessContext) -> Result<()> {
        let Target::Kv { mount, path } = self.target(r)? else {
            return Err(SafeError::NotSupported { backend: self.id.clone(), kind: "bao".into(), operation: "store".into(), detail: "a database credential is made by OpenBao, not stored".into() });
        };
        let text = value.expose_str().ok_or_else(|| SafeError::Config { at: r.canonical(), why: "a KV value is text (UTF-8)".into() })?;
        if text.is_empty() {
            return Err(SafeError::Config { at: r.canonical(), why: "an empty value is not stored".into() });
        }
        let (mut data, version) = match self.kv_read(mount, path, None, r)? {
            Some((mut a, v)) => (Answer(a.0["data"]["data"].take()), v),
            None if self.kv1(mount) => (Answer(json!({})), 0),
            None => {
                // deleted or absent: the check-and-set number is the latest version's
                let latest = self.versions(r, _ctx).await.ok().and_then(|v| v.last().map(|s| s.version)).unwrap_or(0);
                (Answer(json!({})), latest)
            }
        };
        data.0[r.field().unwrap_or("value")] = Value::String(text.to_string());
        let mut doc = Answer(if self.kv1(mount) { data.0.take() } else { json!({ "options": { "cas": version }, "data": data.0.take() }) });
        let body = Zeroizing::new(doc.0.to_string());
        scrub(&mut doc.0);
        let what = format!("write {mount}/{path}");
        let (status, bytes) = match self.call("POST", &if self.kv1(mount) { format!("{mount}/{path}") } else { format!("{mount}/data/{path}") }, Some(body.as_str())) {
            Ok(a) => a,
            // no answer to the write — but the secret says whether it was made
            Err(e) => {
                return match self.get_version(r, None) {
                    Ok(now) if now.expose() == value.expose() => Ok(()),
                    _ => Err(e),
                }
            }
        };
        if status >= 400 {
            return Err(self.refused(status, &bytes, &what, None));
        }
        Ok(())
    }

    async fn list(&self, r: &SecretRef, _ctx: &AccessContext) -> Result<Vec<String>> {
        let (mount, path) = match r.path().split_once('/') {
            Some((m, p)) => (m, p.trim_end_matches('/')),
            None => (r.path(), ""),
        };
        if !self.kv_all().contains(&mount) {
            return Err(SafeError::InvalidRef { reference: r.canonical(), why: format!("names are listed below a KV mount ({})", self.kv_all().join(", ")) });
        }
        if !path.is_empty() && !valid_segment_path(path) {
            return Err(SafeError::InvalidRef { reference: r.canonical(), why: "the path below the mount: segments separated by /".into() });
        }
        let what = format!("list {mount}/{path}");
        let (status, bytes) = self.call("GET", &if self.kv1(mount) { format!("{mount}/{path}?list=true") } else { format!("{mount}/metadata/{path}?list=true") }, None)?;
        if status >= 400 {
            return Err(self.refused(status, &bytes, &what, Some(r)));
        }
        let a = self.parse(&bytes, &what)?;
        Ok(a.0["data"]["keys"].as_array().map(|k| k.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default())
    }

    async fn versions(&self, r: &SecretRef, _ctx: &AccessContext) -> Result<Vec<SecretVersion>> {
        let Target::Kv { mount, path } = self.target(r)? else {
            return Err(SafeError::NotSupported { backend: self.id.clone(), kind: "bao".into(), operation: "versions".into(), detail: "a database credential has leases or a current password, not versions".into() });
        };
        if self.kv1(mount) {
            return Err(self.no_versions(mount));
        }
        let what = format!("versions of {mount}/{path}");
        let (status, bytes) = self.call("GET", &format!("{mount}/metadata/{path}"), None)?;
        if status >= 400 {
            return Err(self.refused(status, &bytes, &what, Some(r)));
        }
        let a = self.parse(&bytes, &what)?;
        let current = a.0["data"]["current_version"].as_u64().unwrap_or(0);
        let mut out: Vec<SecretVersion> = a.0["data"]["versions"]
            .as_object()
            .map(|m| {
                m.iter()
                    .filter_map(|(n, v)| {
                        let version = n.parse::<u64>().ok()?;
                        Some(SecretVersion {
                            version,
                            created: v["created_time"].as_str().unwrap_or_default().to_string(),
                            deleted: v["deletion_time"].as_str().unwrap_or_default().to_string(),
                            destroyed: v["destroyed"].as_bool().unwrap_or(false),
                            current: version == current,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by_key(|v| v.version);
        Ok(out)
    }

    fn dynamic(&self, r: &SecretRef) -> bool {
        matches!(self.target(r), Ok(Target::Dynamic { .. }))
    }

    /// A dynamic database credential: with a field, that field (`username`,
    /// `password`); without, both as one JSON object — one lease, one account.
    async fn lease(&self, r: &SecretRef, _ctx: &AccessContext) -> Result<Lease> {
        let Target::Dynamic { path } = self.target(r)? else {
            return Err(SafeError::NotSupported { backend: self.id.clone(), kind: "bao".into(), operation: "lease".into(), detail: "a KV secret is static: get it".into() });
        };
        let what = format!("lease {path}");
        let (status, bytes) = self.call("GET", path, None)?;
        if status >= 400 {
            return Err(self.refused(status, &bytes, &what, Some(r)));
        }
        let a = self.parse(&bytes, &what)?;
        let id = a.0["lease_id"].as_str().filter(|i| !i.is_empty()).ok_or_else(|| self.err(format!("{what}: the answer names no lease")))?.to_string();
        let term = self.lease_term(&a);
        let secret = match r.field() {
            Some(_) => self.field_of(&a.0["data"], r),
            None => Ok(Secret::from_vec(serde_json::to_vec(&a.0["data"]).unwrap_or_default())),
        };
        let secret = match secret {
            Ok(s) => s,
            Err(e) => {
                // the account exists already: do not leave it behind
                let _ = self.revoke_id(LeaseKind::Dynamic, &LeaseId(id)).await;
                return Err(e);
            }
        };
        Ok(Lease { id: LeaseId(id), reference: r.clone(), secret, ttl: term.ttl, renewable: term.renewable })
    }

    async fn renew(&self, l: &Lease) -> Result<Lease> {
        let term = self.renew_id(LeaseKind::Dynamic, &l.id).await?;
        // OpenBao renews the lease of the same account: the value is the one held
        Ok(Lease { id: l.id.clone(), reference: l.reference.clone(), secret: Secret::from_vec(l.secret.expose().to_vec()), ttl: term.ttl, renewable: term.renewable })
    }

    async fn revoke(&self, l: &Lease) -> Result<()> {
        self.revoke_id(LeaseKind::Dynamic, &l.id).await
    }

    async fn renew_id(&self, kind: LeaseKind, id: &LeaseId) -> Result<LeaseTerm> {
        let (path, body, what) = match kind {
            LeaseKind::Dynamic => ("sys/leases/renew", json!({ "lease_id": id.0 }), "renew the lease"),
            LeaseKind::Token => ("auth/token/renew-accessor", json!({ "accessor": id.0 }), "renew the token"),
        };
        let (status, bytes) = self.call("PUT", path, Some(&body.to_string()))?;
        if status >= 400 {
            return Err(gone(self.refused(status, &bytes, what, None), &self.id, id));
        }
        let a = self.parse(&bytes, what)?;
        Ok(match kind {
            LeaseKind::Dynamic => self.lease_term(&a),
            LeaseKind::Token => LeaseTerm { ttl: Duration::from_secs(a.0["auth"]["lease_duration"].as_u64().unwrap_or(0)), renewable: a.0["auth"]["renewable"].as_bool().unwrap_or(false) },
        })
    }

    async fn revoke_id(&self, kind: LeaseKind, id: &LeaseId) -> Result<()> {
        let (path, body, what) = match kind {
            LeaseKind::Dynamic => ("sys/leases/revoke", json!({ "lease_id": id.0 }), "revoke the lease"),
            LeaseKind::Token => ("auth/token/revoke-accessor", json!({ "accessor": id.0 }), "revoke the token"),
        };
        let (status, bytes) = self.call("PUT", path, Some(&body.to_string()))?;
        if status >= 400 {
            return Err(gone(self.refused(status, &bytes, what, None), &self.id, id));
        }
        Ok(())
    }

    fn session(&self) -> Option<SessionLease> {
        let g = self.session.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().filter(|s| s.ours && !s.accessor.is_empty()).map(|s| SessionLease { id: LeaseId(s.accessor.clone()), method: self.cfg.auth.method().into(), ttl: s.ttl, renewable: s.renewable })
    }

    fn leave_session(&self) {
        // the token itself is dropped (zeroised) here: the tracker has its accessor
        self.session.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    async fn end_session(&self) -> Result<()> {
        let taken = self.session.lock().unwrap_or_else(|e| e.into_inner()).take();
        match taken {
            Some(s) if s.ours => {
                let (status, bytes) = self.send("POST", "auth/token/revoke-self", Some("{}"), Some(s.token.as_str()))?;
                if status >= 400 {
                    return Err(self.refused(status, &bytes, "revoke the login token", None));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// OpenBao's "no such lease / accessor" as `NotFound` (the tracker closes
/// its record: the backend ended the lease already).
fn gone(e: SafeError, backend: &str, id: &LeaseId) -> SafeError {
    let t = e.to_string().to_ascii_lowercase();
    if t.contains("lease not found") || t.contains("invalid accessor") || t.contains("invalid lease") {
        return SafeError::NotFound { reference: format!("lease {}", id.0), backend: backend.to_string() };
    }
    e
}

impl Drop for BaoBackend {
    /// A driver that goes away ends its own login (best effort): no token
    /// of AO outlives the process that obtained it.
    fn drop(&mut self) {
        let taken = self.session.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(s) = taken.filter(|s| s.ours) {
            let _ = self.send("POST", "auth/token/revoke-self", Some("{}"), Some(s.token.as_str()));
        }
    }
}

/// The path of a file as a `Source` (tests, tools).
pub fn file_source(p: &Path) -> Source {
    Source::File(p.to_path_buf())
}

#[cfg(test)]
mod tests;
