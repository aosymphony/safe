//! THE ESTATE'S BACKENDS: `$AO_HOME/config/safe/backends.yaml` — which
//! product sits behind each backend id. One estate per customer, so the
//! design's per-tenant table (`[tenant.acme.safe.backends]`) is this file
//! of the customer's estate.
//!
//! ```yaml
//! backends:
//!   dev:                 # safe://dev/...
//!     kind: file         # development only: systemd-creds encrypted files
//!   bao:
//!     kind: bao          # OpenBao (safe-drv-bao)
//!     address: https://bao.aomation.net:8200
//!     ca_file: /etc/pki/ao/bao-ca.pem
//!     role_id_file: /etc/credstore/ao/bao-role-id
//!     secret_id_file: /etc/credstore/ao/bao-secret-id
//! ```
//!
//! Built in, never configured: `env` (`env:NAME`) and `plain`
//! (`file:/path`). An id not configured but naming one of prvd's `vault`
//! connections (`$AO_HOME/config/connections/vault/<id>.yaml`) is that
//! connection's KV v2 store (kind `vault-kv`): every `vault:` reference
//! keeps working, in either spelling.
//!
//! A backend's settings never hold a secret: a field named like one
//! (prvd's rule, kept in [`crate::legacy::is_secret_like`]) is refused unless it is a
//! reference (`<x>_file`, `<x>_env`, `<x>_ref`, or a value that parses as a
//! reference).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::error::{Result, SafeError};
use crate::reference::{SecretRef, RESERVED_BACKENDS};

/// Where a driver kind stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// built and usable in every build
    Built,
    /// built, development builds only (refused in a production build)
    DevOnly,
    /// planned: the phase that builds it
    Planned(&'static str),
}

/// THE DRIVER KINDS (design §4) and where each stands.
pub const KINDS: &[(&str, Status, &str)] = &[
    ("file", Status::DevOnly, "systemd-creds encrypted files (safe-drv-file)"),
    ("env", Status::Built, "a variable of the process environment — legacy env:NAME (prvd's rule)"),
    ("plain", Status::Built, "a file of mode 0600 — legacy file:/path (prvd's rule)"),
    ("vault-kv", Status::Built, "a prvd vault connection's KV v2 store — legacy vault: (aoex-prvd secret read)"),
    ("bao", Status::Built, "OpenBao (safe-drv-bao): KV v2 and dynamic database credentials over its HTTP API — token or AppRole login, namespaces, TLS against a named CA"),
    ("cyberark-ccp", Status::Planned("Phase 3: bank backends"), "CyberArk Central Credential Provider (safe-drv-cyberark-ccp)"),
    ("conjur", Status::Planned("Phase 3: bank backends"), "CyberArk Conjur / Secrets Manager (safe-drv-conjur)"),
    ("kmip", Status::Built, "KMIP key managers (safe-drv-kmip): the keys plane — key-encryption keys made in the key manager over mutual TLS, never leaving it"),
    ("pkcs11", Status::Built, "HSMs and tokens via PKCS#11 (safe-drv-pkcs11): the keys plane — key-encryption keys and signing keys made on the token, never leaving it"),
    ("azure", Status::Planned("later"), "Azure Key Vault (safe-drv-azure)"),
    ("aws", Status::Planned("later"), "AWS Secrets Manager and KMS (safe-drv-aws)"),
];

pub fn kind_status(kind: &str) -> Option<Status> {
    KINDS.iter().find(|(k, _, _)| *k == kind).map(|(_, s, _)| *s)
}

/// One configured backend.
#[derive(Debug, Clone, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct BackendConfig {
    pub kind: String,
    /// the driver's settings (an address, a mount, a directory) — never a secret
    #[serde(flatten)]
    pub settings: BTreeMap<String, serde_yaml::Value>,
}

impl BackendConfig {
    pub fn setting(&self, k: &str) -> Option<&str> {
        self.settings.get(k).and_then(|v| v.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackendsFile {
    #[serde(default)]
    pub backends: BTreeMap<String, BackendConfig>,
}

/// The estate's backends: the file, the built-in ones, the implied vault connections.
#[derive(Debug, Clone, Default)]
pub struct Backends {
    pub file: BackendsFile,
    /// where the file was read (or would be)
    pub path: PathBuf,
    /// `$AO_HOME` (prvd's connections are found below it)
    pub home: Option<PathBuf>,
    /// prvd's shared connections directory (`AO_CONNECTIONS_DIR` or `$AO_HOME/config/connections`)
    pub connections: Option<PathBuf>,
}

/// The resolved kind of a backend id and where it came from.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub id: String,
    pub kind: String,
    /// `configured` · `built-in` · `vault connection`
    pub origin: &'static str,
    pub config: Option<BackendConfig>,
}

impl Backends {
    /// Parse a backends file's text (`at` names it in errors).
    pub fn parse(text: &str, at: &Path) -> Result<BackendsFile> {
        let f: BackendsFile = if text.trim().is_empty() {
            BackendsFile::default()
        } else {
            serde_yaml::from_str(text).map_err(|e| SafeError::Config { at: at.display().to_string(), why: e.to_string() })?
        };
        for (id, b) in &f.backends {
            let bad = |why: String| SafeError::Config { at: format!("{} backends.{id}", at.display()), why };
            if !crate::reference::valid_backend_id(id) {
                return Err(bad("a backend id is letters, digits, - _ . (1–64)".into()));
            }
            if RESERVED_BACKENDS.contains(&id.as_str()) {
                return Err(bad(format!("`{id}` is built in (the legacy form) — choose another id")));
            }
            if kind_status(&b.kind).is_none() {
                return Err(bad(format!("unknown kind `{}` — {}", b.kind, KINDS.iter().map(|k| k.0).collect::<Vec<_>>().join(" · "))));
            }
            for (k, v) in &b.settings {
                let is_ref = v.as_str().is_some_and(|s| SecretRef::parse_any(s).is_ok());
                if crate::legacy::is_secret_like(k) && !is_ref {
                    return Err(bad(format!("`{k}` holds a secret inline — reference it ({k}_file, {k}_env, {k}_ref or a safe:// reference)")));
                }
            }
        }
        Ok(f)
    }

    /// Read `<dir>/backends.yaml` (absent: none configured).
    pub fn load(dir: &Path, home: Option<&Path>) -> Result<Backends> {
        let path = dir.join("backends.yaml");
        let file = match std::fs::read_to_string(&path) {
            Ok(t) => Backends::parse(&t, &path)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BackendsFile::default(),
            Err(e) => return Err(SafeError::io(path.display(), e)),
        };
        let connections = std::env::var_os("AO_CONNECTIONS_DIR")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.map(|h| h.join("config").join("connections")));
        Ok(Backends { file, path, home: home.map(Path::to_path_buf), connections })
    }

    /// A prvd vault connection named `id` exists (shared, or legacy-free).
    fn vault_connection(&self, id: &str) -> bool {
        let Some(c) = &self.connections else { return false };
        ["yaml", "yml"].iter().any(|e| c.join("vault").join(format!("{id}.{e}")).is_file())
    }

    /// The kind behind a backend id.
    pub fn resolve(&self, id: &str) -> Result<Resolved> {
        if let Some(b) = self.file.backends.get(id) {
            return Ok(Resolved { id: id.into(), kind: b.kind.clone(), origin: "configured", config: Some(b.clone()) });
        }
        if RESERVED_BACKENDS.contains(&id) {
            return Ok(Resolved { id: id.into(), kind: id.into(), origin: "built-in", config: None });
        }
        if self.vault_connection(id) {
            return Ok(Resolved { id: id.into(), kind: "vault-kv".into(), origin: "vault connection", config: None });
        }
        Err(SafeError::UnknownBackend { backend: id.to_string() })
    }

    /// Every backend id known here: configured, built in, the vault connections.
    pub fn all(&self) -> Vec<Resolved> {
        let mut out: Vec<Resolved> = self.file.backends.keys().filter_map(|id| self.resolve(id).ok()).collect();
        for id in RESERVED_BACKENDS {
            out.push(Resolved { id: (*id).into(), kind: (*id).into(), origin: "built-in", config: None });
        }
        if let Some(c) = &self.connections {
            if let Ok(rd) = std::fs::read_dir(c.join("vault")) {
                let mut names: Vec<String> = rd
                    .filter_map(|e| e.ok())
                    .filter_map(|e| {
                        let p = e.path();
                        let ext = p.extension()?.to_str()?;
                        (ext == "yaml" || ext == "yml").then(|| p.file_stem()?.to_str().map(str::to_string))?
                    })
                    .filter(|n| !self.file.backends.contains_key(n) && crate::reference::valid_backend_id(n) && !RESERVED_BACKENDS.contains(&n.as_str()))
                    .collect();
                names.sort();
                names.dedup();
                for n in names {
                    out.push(Resolved { id: n, kind: "vault-kv".into(), origin: "vault connection", config: None });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backends_file_parses_and_resolves() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("backends.yaml"), "backends:\n  dev:\n    kind: file\n  bao:\n    kind: bao\n    address: https://bao.aomation.net:8200\n    token_file: /etc/credstore/ao/bao-token\n").unwrap();
        let b = Backends::load(d.path(), None).unwrap();
        assert_eq!(b.resolve("dev").unwrap().kind, "file");
        let bao = b.resolve("bao").unwrap();
        assert_eq!((bao.kind.as_str(), bao.origin), ("bao", "configured"));
        assert_eq!(bao.config.unwrap().setting("address"), Some("https://bao.aomation.net:8200"));
        assert_eq!(b.resolve("env").unwrap().origin, "built-in");
        assert!(matches!(b.resolve("nope"), Err(SafeError::UnknownBackend { .. })));
        assert_eq!(b.all().len(), 4);
    }

    #[test]
    fn a_missing_file_is_no_backend_and_no_error() {
        let d = tempfile::tempdir().unwrap();
        let b = Backends::load(d.path(), None).unwrap();
        assert!(b.file.backends.is_empty());
        assert_eq!(b.resolve("plain").unwrap().kind, "plain");
    }

    #[test]
    fn bad_backends_are_refused() {
        let at = Path::new("backends.yaml");
        for (text, why) in [
            ("backends:\n  env:\n    kind: file\n", "built in"),
            ("backends:\n  x:\n    kind: magic\n", "unknown kind"),
            ("backends:\n  x:\n    kind: bao\n    token: s.abcdef\n", "inline"),
            ("backends:\n  x:\n    kind: bao\n    password: hunter2\n", "inline"),
            ("backends:\n  .x:\n    kind: bao\n", "backend id"),
            ("other: 1\n", "unknown field"),
        ] {
            let e = Backends::parse(text, at).unwrap_err().to_string();
            assert!(e.contains(why), "{text}: {e}");
            assert!(!e.contains("hunter2") && !e.contains("s.abcdef"), "{e}");
        }
        // a reference where a secret is named is fine
        Backends::parse("backends:\n  x:\n    kind: bao\n    token: safe://dev/bao/token\n    secret_id_file: /etc/credstore/ao/x\n", at).unwrap();
    }

    #[test]
    fn a_prvd_vault_connection_is_an_implied_backend() {
        let d = tempfile::tempdir().unwrap();
        let conns = d.path().join("config/connections/vault");
        std::fs::create_dir_all(&conns).unwrap();
        std::fs::write(conns.join("corp.yaml"), "address: https://vault.example.com\n").unwrap();
        let b = Backends::load(&d.path().join("config/safe"), Some(d.path())).unwrap();
        let r = b.resolve("corp").unwrap();
        assert_eq!((r.kind.as_str(), r.origin), ("vault-kv", "vault connection"));
        assert!(b.all().iter().any(|r| r.id == "corp"));
    }
}
