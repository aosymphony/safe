//! THE TWO PLANES (design §3.2): [`SecretBackend`] (get · lease/renew/revoke ·
//! checkout/checkin) and [`KeyBackend`] (generate a DEK · unwrap · rotate ·
//! rewrap · destroy). A driver implements what its product can and says so
//! in its capabilities; every other operation answers
//! [`SafeError::NotSupported`] by default — never a fake success.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;

use crate::context::AccessContext;
use crate::error::{Result, SafeError};
use crate::reference::{KeyRef, SecretRef};
use crate::secret::{Checkout, Dek, KeyAlgorithm, KeyState, KeyVersion, Lease, LeaseId, LeaseKind, LeaseTerm, Secret, SecretVersion, SessionLease, WrappedDek};

/// Every operation of both planes — the words of the policy's `operations`
/// and of the audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Operation {
    /// read a static credential and release it (to a worker)
    Get,
    /// read and drop at once: "can it be had?" (the command line's test)
    Probe,
    /// names and versions below a path — metadata, never a value
    List,
    /// write a value (the development driver only; vaults are written by their owners)
    Store,
    Lease,
    Renew,
    Revoke,
    Checkout,
    Checkin,
    /// make a key-encryption key in its backend
    CreateKey,
    GenerateDek,
    Unwrap,
    Rotate,
    Rewrap,
    Destroy,
    /// sign with a key that never leaves its backend
    Sign,
}

impl Operation {
    pub const ALL: &'static [Operation] = &[
        Operation::Get,
        Operation::Probe,
        Operation::List,
        Operation::Store,
        Operation::Lease,
        Operation::Renew,
        Operation::Revoke,
        Operation::Checkout,
        Operation::Checkin,
        Operation::CreateKey,
        Operation::GenerateDek,
        Operation::Unwrap,
        Operation::Rotate,
        Operation::Rewrap,
        Operation::Destroy,
        Operation::Sign,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Operation::Get => "get",
            Operation::Probe => "probe",
            Operation::List => "list",
            Operation::Store => "store",
            Operation::Lease => "lease",
            Operation::Renew => "renew",
            Operation::Revoke => "revoke",
            Operation::Checkout => "checkout",
            Operation::Checkin => "checkin",
            Operation::CreateKey => "create-key",
            Operation::GenerateDek => "generate-dek",
            Operation::Unwrap => "unwrap",
            Operation::Rotate => "rotate",
            Operation::Rewrap => "rewrap",
            Operation::Destroy => "destroy",
            Operation::Sign => "sign",
        }
    }

    pub fn parse(s: &str) -> Option<Operation> {
        let s = s.trim().replace('_', "-");
        Operation::ALL.iter().copied().find(|o| o.as_str() == s)
    }

    /// Does the operation hand a value (or a data key) to the caller?
    /// (A renewal does not: it extends a lease its holder already has.)
    pub fn releases_value(self) -> bool {
        matches!(self, Operation::Get | Operation::Lease | Operation::Checkout | Operation::GenerateDek | Operation::Unwrap)
    }

    /// Is it granted only by a rule that names it, never by default: it
    /// makes, changes or destroys key material, writes a value, or signs in
    /// the name of the key's owner?
    pub fn named_only(self) -> bool {
        matches!(self, Operation::CreateKey | Operation::Rotate | Operation::Destroy | Operation::Store | Operation::Sign)
    }

    /// The keys plane's operations.
    pub fn keys_plane(self) -> bool {
        matches!(self, Operation::CreateKey | Operation::GenerateDek | Operation::Unwrap | Operation::Rotate | Operation::Rewrap | Operation::Destroy | Operation::Sign)
    }
}

impl std::fmt::Display for Operation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a secrets-plane driver can do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct SecretCaps {
    pub get: bool,
    pub dynamic: bool,
    pub pam_checkout: bool,
    pub store: bool,
    /// names below a path (metadata only)
    pub list: bool,
    /// the versions of a secret (metadata only)
    pub versions: bool,
}

impl SecretCaps {
    pub fn names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        for (on, n) in [(self.get, "get"), (self.dynamic, "lease"), (self.pam_checkout, "checkout"), (self.store, "store"), (self.list, "list"), (self.versions, "versions")] {
            if on {
                v.push(n);
            }
        }
        v
    }
}

/// What a keys-plane driver can do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct KeyCaps {
    pub wrap: bool,
    pub generate: bool,
    pub rotate: bool,
    pub destroy: bool,
    pub versions: bool,
    pub sign: bool,
}

impl KeyCaps {
    pub fn names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        for (on, n) in [(self.wrap, "wrap"), (self.generate, "generate-dek"), (self.rotate, "rotate"), (self.destroy, "destroy"), (self.versions, "versions"), (self.sign, "sign")] {
            if on {
                v.push(n);
            }
        }
        v
    }
}

fn unsupported(id: &str, kind: &str, op: Operation) -> SafeError {
    SafeError::NotSupported { backend: id.to_string(), kind: kind.to_string(), operation: op.as_str().to_string(), detail: String::new() }
}

/// THE SECRETS PLANE.
#[async_trait]
pub trait SecretBackend: Send + Sync {
    /// The backend id of the estate's configuration (`bao`, `dev`).
    fn id(&self) -> &str;
    /// The driver kind (`file`, `env`, `vault-kv`, `bao`, …).
    fn kind(&self) -> &str;
    fn capabilities(&self) -> SecretCaps;

    async fn get(&self, r: &SecretRef, ctx: &AccessContext) -> Result<Secret>;

    /// Read and drop: can the value be had? Nothing leaves the driver.
    async fn probe(&self, r: &SecretRef, ctx: &AccessContext) -> Result<()> {
        self.get(r, ctx).await.map(drop)
    }

    async fn store(&self, r: &SecretRef, _value: Secret, _ctx: &AccessContext) -> Result<()> {
        let _ = r;
        Err(SafeError::NotSupported {
            backend: self.id().to_string(),
            kind: self.kind().to_string(),
            operation: "store".into(),
            detail: "the product behind this backend keeps its secrets; its owners write them, AO does not".into(),
        })
    }

    async fn lease(&self, _r: &SecretRef, _ctx: &AccessContext) -> Result<Lease> {
        Err(unsupported(self.id(), self.kind(), Operation::Lease))
    }
    async fn renew(&self, _l: &Lease) -> Result<Lease> {
        Err(unsupported(self.id(), self.kind(), Operation::Renew))
    }
    async fn revoke(&self, _l: &Lease) -> Result<()> {
        Err(unsupported(self.id(), self.kind(), Operation::Revoke))
    }

    /// Is the reference a DYNAMIC credential of this backend (made per
    /// request, with a lease) — had by [`SecretBackend::lease`], never by `get`?
    fn dynamic(&self, _r: &SecretRef) -> bool {
        false
    }

    /// Renew a lease by its id — what the lease tracker does for a consumer
    /// that still holds it. No value is involved.
    async fn renew_id(&self, _kind: LeaseKind, _id: &LeaseId) -> Result<LeaseTerm> {
        Err(unsupported(self.id(), self.kind(), Operation::Renew))
    }

    /// Revoke a lease by its id (the consumer ended, or an operator said so).
    async fn revoke_id(&self, _kind: LeaseKind, _id: &LeaseId) -> Result<()> {
        Err(unsupported(self.id(), self.kind(), Operation::Revoke))
    }

    /// THE SESSION of this driver with its backend, when it is a lease of
    /// its own (a login token with a time to live): its accessor, never the
    /// token. `None`: no login happened, or the credential is not AO's to
    /// end (a token an operator configured).
    fn session(&self) -> Option<SessionLease> {
        None
    }

    /// Leave the session open and forget it: its token was recorded as a
    /// lease of a consumer (the tracker renews and revokes it by its
    /// accessor) — because a lease lives no longer than the login that
    /// took it, a HELD lease needs its login held too.
    fn leave_session(&self) {}

    /// End the session: revoke the login token this driver obtained.
    async fn end_session(&self) -> Result<()> {
        Ok(())
    }

    /// The names directly below a path (a trailing `/` marks a folder) —
    /// metadata only.
    async fn list(&self, _r: &SecretRef, _ctx: &AccessContext) -> Result<Vec<String>> {
        Err(unsupported(self.id(), self.kind(), Operation::List))
    }

    /// The versions of a secret, oldest first — metadata only.
    async fn versions(&self, _r: &SecretRef, _ctx: &AccessContext) -> Result<Vec<SecretVersion>> {
        Err(unsupported(self.id(), self.kind(), Operation::List))
    }

    async fn checkout(&self, _r: &SecretRef, _ctx: &AccessContext) -> Result<Checkout> {
        Err(unsupported(self.id(), self.kind(), Operation::Checkout))
    }
    async fn checkin(&self, _c: Checkout) -> Result<()> {
        Err(unsupported(self.id(), self.kind(), Operation::Checkin))
    }
}

/// THE KEYS PLANE: a KEK never leaves its backend; AO holds data keys in
/// memory only and stores them wrapped.
#[async_trait]
pub trait KeyBackend: Send + Sync {
    fn id(&self) -> &str;
    fn kind(&self) -> &str;
    fn capabilities(&self) -> KeyCaps;

    async fn generate_dek(&self, kek: &KeyRef, ctx: &AccessContext) -> Result<(Dek, WrappedDek)>;
    async fn unwrap(&self, w: &WrappedDek, ctx: &AccessContext) -> Result<Dek>;

    /// The current version of a KEK (what `rotate` would succeed).
    async fn current_version(&self, kek: &KeyRef, _ctx: &AccessContext) -> Result<KeyVersion> {
        let _ = kek;
        Err(SafeError::NotSupported { backend: self.id().to_string(), kind: self.kind().to_string(), operation: "versions".into(), detail: String::new() })
    }
    /// Make a key: a KEK, or a key that signs; it never leaves the backend.
    /// An existing one is refused, never replaced.
    async fn create(&self, _key: &KeyRef, _algorithm: KeyAlgorithm, _ctx: &AccessContext) -> Result<KeyVersion> {
        Err(unsupported(self.id(), self.kind(), Operation::CreateKey))
    }
    /// The versions of a KEK and which of them still unwrap — metadata only.
    async fn state(&self, _kek: &KeyRef, _ctx: &AccessContext) -> Result<KeyState> {
        Err(SafeError::NotSupported { backend: self.id().to_string(), kind: self.kind().to_string(), operation: "versions".into(), detail: String::new() })
    }
    async fn rotate(&self, _kek: &KeyRef, _ctx: &AccessContext) -> Result<KeyVersion> {
        Err(unsupported(self.id(), self.kind(), Operation::Rotate))
    }
    async fn rewrap(&self, _w: &WrappedDek, _ctx: &AccessContext) -> Result<WrappedDek> {
        Err(unsupported(self.id(), self.kind(), Operation::Rewrap))
    }
    /// SIGN `message` with the newest version of a signing key; the signature
    /// as X.509 carries it (ECDSA: DER, SHA-256 for P-256 and SHA-384 for
    /// P-384; RSA: PKCS#1 v1.5 with SHA-256; Ed25519: the 64 bytes).
    async fn sign(&self, _key: &KeyRef, _message: &[u8], _ctx: &AccessContext) -> Result<(KeyVersion, Vec<u8>)> {
        Err(unsupported(self.id(), self.kind(), Operation::Sign))
    }
    /// END every version before `first`: they unwrap nothing any more and
    /// wrap nothing. Their key material stays in the backend (an operator of
    /// the backend can put them back) until [`KeyBackend::destroy`].
    async fn end_before(&self, _kek: &KeyRef, _first: KeyVersion, _ctx: &AccessContext) -> Result<()> {
        Err(unsupported(self.id(), self.kind(), Operation::Rotate))
    }
    /// DESTROY the key material of `version` and every one before it — for
    /// good. Only ended versions.
    async fn destroy(&self, _kek: &KeyRef, _version: KeyVersion, _ctx: &AccessContext) -> Result<()> {
        Err(unsupported(self.id(), self.kind(), Operation::Destroy))
    }
}

/// The drivers of one process, by backend id.
#[derive(Default, Clone)]
pub struct Registry {
    secrets: BTreeMap<String, Arc<dyn SecretBackend>>,
    keys: BTreeMap<String, Arc<dyn KeyBackend>>,
}

impl Registry {
    pub fn new() -> Registry {
        Registry::default()
    }

    pub fn add_secrets(&mut self, b: Arc<dyn SecretBackend>) {
        self.secrets.insert(b.id().to_string(), b);
    }

    pub fn add_keys(&mut self, b: Arc<dyn KeyBackend>) {
        self.keys.insert(b.id().to_string(), b);
    }

    /// The secrets driver of a reference's backend.
    pub fn secrets(&self, r: &SecretRef) -> Result<&Arc<dyn SecretBackend>> {
        self.secrets.get(r.backend()).ok_or_else(|| SafeError::UnknownBackend { backend: r.backend().to_string() })
    }

    /// The keys driver of a key reference's backend.
    pub fn keys(&self, k: &KeyRef) -> Result<&Arc<dyn KeyBackend>> {
        self.keys.get(k.backend()).ok_or_else(|| SafeError::UnknownBackend { backend: k.backend().to_string() })
    }

    pub fn secret_backends(&self) -> impl Iterator<Item = &Arc<dyn SecretBackend>> {
        self.secrets.values()
    }

    pub fn key_backends(&self) -> impl Iterator<Item = &Arc<dyn KeyBackend>> {
        self.keys.values()
    }
}
