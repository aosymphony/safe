//! THE MEMORY-SAFETY TYPES: a value in AO memory is held in a
//! `secrecy::SecretBox`, zeroised when dropped, and has NO `Debug`, NO
//! `Display`, NO `Clone` and NO serde implementation — it cannot reach a
//! log line, an error, a config file or a JSON answer by accident. The one
//! way to the bytes is [`Secret::expose`], named for what it does.
//!
//! ```compile_fail
//! let s = safe_core::Secret::from_vec(b"x".to_vec());
//! println!("{:?}", s); // no Debug
//! ```
//!
//! ```compile_fail
//! let s = safe_core::Secret::from_vec(b"x".to_vec());
//! println!("{}", s); // no Display
//! ```
//!
//! ```compile_fail
//! let s = safe_core::Secret::from_vec(b"x".to_vec());
//! let _ = s.clone(); // no Clone
//! ```
//!
//! ```compile_fail
//! fn ser<T: serde::Serialize>(_: &T) {}
//! ser(&safe_core::Secret::from_vec(b"x".to_vec())); // no Serialize
//! ```
//!
//! ```compile_fail
//! let d = safe_core::Dek::generate();
//! println!("{:?}", d); // a data key has no Debug either
//! ```

use secrecy::{ExposeSecret, SecretSlice};
use zeroize::Zeroizing;

use crate::reference::KeyRef;

/// A secret value (a password, a token, a private key's PEM).
pub struct Secret(SecretSlice<u8>);

impl Secret {
    /// Take the bytes; the vector moves into the box (no copy is left).
    pub fn from_vec(v: Vec<u8>) -> Secret {
        Secret(SecretSlice::from(v))
    }

    /// From bytes in a zeroising buffer (a child's output, a file read).
    pub fn from_zeroizing(v: Zeroizing<Vec<u8>>) -> Secret {
        Secret::from_vec(v.to_vec())
    }

    /// The bytes — to hand to a client library or a child's private file,
    /// never to print.
    pub fn expose(&self) -> &[u8] {
        self.0.expose_secret()
    }

    /// The value as text, if it is UTF-8.
    pub fn expose_str(&self) -> Option<&str> {
        std::str::from_utf8(self.expose()).ok()
    }

    pub fn len(&self) -> usize {
        self.expose().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The id of a lease (dynamic credential) or a checkout (PAM credential).
/// An id is no secret; it is audited.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct LeaseId(pub String);

/// A dynamic credential: the value, its lease, its time to live.
pub struct Lease {
    pub id: LeaseId,
    pub reference: crate::SecretRef,
    pub secret: Secret,
    pub ttl: std::time::Duration,
    pub renewable: bool,
}

/// What a lease is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeaseKind {
    /// a dynamic credential (a database account made for one consumer)
    Dynamic,
    /// a login token of a driver (AppRole): its id is the token's ACCESSOR
    Token,
}

impl LeaseKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LeaseKind::Dynamic => "dynamic",
            LeaseKind::Token => "token",
        }
    }
}

/// What a renewal granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseTerm {
    pub ttl: std::time::Duration,
    pub renewable: bool,
}

/// A driver's own login at its backend, as a lease: the token's accessor
/// (an id that can renew and revoke the token but is not the token).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLease {
    pub id: LeaseId,
    /// how the login was made (`approle`)
    pub method: String,
    pub ttl: std::time::Duration,
    pub renewable: bool,
}

/// One version of a secret in its backend — metadata, no value.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SecretVersion {
    pub version: u64,
    /// RFC 3339, as the backend says
    pub created: String,
    /// soft-deleted at (empty: not deleted)
    pub deleted: String,
    pub destroyed: bool,
    pub current: bool,
}

/// A PAM credential checked out: given back by `checkin` (the vault
/// rotates it then).
pub struct Checkout {
    pub id: LeaseId,
    pub reference: crate::SecretRef,
    pub secret: Secret,
}

/// The version of a key-encryption key in its backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub struct KeyVersion(pub u32);

/// What a key made in a backend is for: wrapping data keys, or signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// AES-256-GCM: a key-encryption key
    Aes256,
    EcP256,
    EcP384,
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
}

impl KeyAlgorithm {
    pub const ALL: &'static [KeyAlgorithm] = &[KeyAlgorithm::Aes256, KeyAlgorithm::EcP256, KeyAlgorithm::EcP384, KeyAlgorithm::Ed25519, KeyAlgorithm::Rsa2048, KeyAlgorithm::Rsa3072, KeyAlgorithm::Rsa4096];

    pub fn as_str(self) -> &'static str {
        match self {
            KeyAlgorithm::Aes256 => "aes-256",
            KeyAlgorithm::EcP256 => "ec-p256",
            KeyAlgorithm::EcP384 => "ec-p384",
            KeyAlgorithm::Ed25519 => "ed25519",
            KeyAlgorithm::Rsa2048 => "rsa-2048",
            KeyAlgorithm::Rsa3072 => "rsa-3072",
            KeyAlgorithm::Rsa4096 => "rsa-4096",
        }
    }

    /// From its word, or from a backend's (`ecdsa-p256`, `aes256-gcm96`).
    pub fn parse(s: &str) -> Option<KeyAlgorithm> {
        let w = match s.trim() {
            "aes256-gcm96" => "aes-256",
            "ecdsa-p256" => "ec-p256",
            "ecdsa-p384" => "ec-p384",
            w => w,
        };
        KeyAlgorithm::ALL.iter().copied().find(|a| a.as_str() == w)
    }

    /// Does it sign (and wrap nothing)?
    pub fn signs(self) -> bool {
        self != KeyAlgorithm::Aes256
    }
}

/// What a backend says of a key: its versions — metadata, never key material.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct KeyState {
    /// the version new data keys are wrapped under
    pub latest: KeyVersion,
    /// the oldest version that still unwraps
    pub oldest_usable: KeyVersion,
    /// the oldest version whose key material still exists
    pub oldest_kept: KeyVersion,
    /// the cipher (`aes256-gcm96`), or a signing key's algorithm (`ecdsa-p256`)
    pub algorithm: String,
    /// may the backend hand the key out?
    pub exportable: bool,
    /// every kept version and when it was made (seconds since the epoch; 0 = not said)
    pub versions: Vec<(KeyVersion, u64)>,
    /// a signing key's public key, its newest version (PEM, `PUBLIC KEY`)
    pub public_key: Option<String>,
}

impl KeyState {
    /// Does the key sign (and wrap nothing)?
    pub fn signs(&self) -> bool {
        KeyAlgorithm::parse(&self.algorithm).is_some_and(KeyAlgorithm::signs)
    }
}

/// A data encryption key in the clear: fndn's `SymmetricKey` (zeroised on
/// drop) — the keys plane uses fndn-crypto's primitives, no second stack.
/// No `Debug`, `Display`, `Clone` or serde.
pub struct Dek(fndn_crypto::SymmetricKey);

impl Dek {
    /// A fresh random 256-bit key (AES-256-GCM or XChaCha20-Poly1305).
    pub fn generate() -> Dek {
        Dek(fndn_crypto::SymmetricKey::generate())
    }

    pub fn from_key(k: fndn_crypto::SymmetricKey) -> Dek {
        Dek(k)
    }

    /// The key for fndn's stream format (`fndn_crypto::stream::DataKey`).
    pub fn expose(&self) -> &fndn_crypto::SymmetricKey {
        &self.0
    }
}

/// A data key WRAPPED by a KEK version: stored in package metadata beside
/// the data (design §5.1). Not secret: fndn's `KeyEnvelope` (the format
/// pkgm's PKGM-1 packages already carry) plus the KEK's reference and version.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WrappedDek {
    pub kek: KeyRef,
    pub version: KeyVersion,
    pub envelope: fndn_crypto::stream::KeyEnvelope,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_gives_its_bytes_only_by_expose() {
        let s = Secret::from_vec(b"hunter2".to_vec());
        assert_eq!(s.expose(), b"hunter2");
        assert_eq!(s.expose_str(), Some("hunter2"));
        assert_eq!(s.len(), 7);
        assert!(!s.is_empty());
        assert_eq!(Secret::from_vec(vec![0xff]).expose_str(), None);
    }

    #[test]
    fn a_wrapped_key_serialises_and_names_no_key_bytes() {
        let w = WrappedDek {
            kek: KeyRef::parse("safe://kmip/kek/acme/retention-10y").unwrap(),
            version: KeyVersion(3),
            envelope: fndn_crypto::stream::KeyEnvelope { algorithm: "aes-256-gcm".into(), provider: "kmip".into(), key_id: "kek-3".into(), wrapped_dek: vec![1, 2, 3] },
        };
        let j = serde_yaml::to_string(&w).unwrap();
        assert!(j.contains("safe://kmip/kek/acme/retention-10y") && j.contains("version: 3"), "{j}");
        let back: WrappedDek = serde_yaml::from_str(&j).unwrap();
        assert_eq!(back, w);
    }

    #[test]
    fn a_dek_is_fndns_key() {
        let a = Dek::generate();
        let b = Dek::generate();
        assert_ne!(a.expose().as_bytes(), b.expose().as_bytes());
    }
}
