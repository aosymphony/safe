//! # safe-drv-prvd — the legacy references, wrapped
//!
//! The one-word references AO used before safe (prvd-conn's
//! `prvd_conn::Reference`: wfen credential files, disc probe credentials)
//! are resolved by prvd's own code behind the [`SecretBackend`] trait — no
//! second implementation:
//!
//! | kind | canonical reference | legacy form | resolved by |
//! |---|---|---|---|
//! | `env` | `safe://env/NAME` | `env:NAME` | `prvd_conn::SecretRef::Env` (a variable of the process environment) |
//! | `plain` | `safe://plain/run/s/db` | `file:/run/s/db` | `prvd_conn::read_secret_file` (mode 0600 or stricter, else refused) |
//! | `vault-kv` | `safe://<conn>/<path>#<field>` | `vault:<conn>/<path>#<field>` | `aoex-prvd secret read` — the value through a pipe, as wfen reads it |
//!
//! These are static credentials only (`get`); leases, checkouts and keys
//! are the real vault drivers' (Phase 1 on).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use async_trait::async_trait;
use zeroize::Zeroizing;

use safe_core::{AccessContext, Result, SafeError, Secret, SecretBackend, SecretCaps, SecretRef};

/// One legacy backend.
pub struct PrvdBackend {
    id: String,
    kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Env,
    Plain,
    VaultKv,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "env" => Some(Kind::Env),
            "plain" => Some(Kind::Plain),
            "vault-kv" => Some(Kind::VaultKv),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Env => "env",
            Kind::Plain => "plain",
            Kind::VaultKv => "vault-kv",
        }
    }
}

impl PrvdBackend {
    pub fn new(id: &str, kind: Kind) -> PrvdBackend {
        PrvdBackend { id: id.to_string(), kind }
    }

    fn err(&self, message: String) -> SafeError {
        SafeError::Backend { backend: self.id.clone(), message }
    }
}

fn conn_err(id: &str, r: &SecretRef, e: prvd_conn::ConnError) -> SafeError {
    match e {
        prvd_conn::ConnError::MissingEnv { .. } => SafeError::NotFound { reference: r.canonical(), backend: id.to_string() },
        other => SafeError::Backend { backend: id.to_string(), message: other.to_string() },
    }
}

/// `aoex-prvd`: `AO_PRVD_BIN`, else `AO_PLUGIN_DIR`, beside this binary,
/// `PATH` (wfen's lookup).
pub fn prvd_bin() -> std::result::Result<PathBuf, String> {
    if let Some(b) = std::env::var("AO_PRVD_BIN").ok().filter(|b| !b.trim().is_empty()) {
        let p = PathBuf::from(&b);
        return if p.is_file() { Ok(p) } else { Err(format!("AO_PRVD_BIN={b} is no file")) };
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = std::env::var_os("AO_PLUGIN_DIR").filter(|d| !d.is_empty()) {
        dirs.push(PathBuf::from(d));
    }
    if let Some(d) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        dirs.push(d);
    }
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    dirs.into_iter()
        .map(|d| d.join("aoex-prvd"))
        .find(|p| p.is_file())
        .ok_or_else(|| "no aoex-prvd (AO_PRVD_BIN, AO_PLUGIN_DIR, beside aoex-safe, PATH) — a vault: reference is read through prvd (aoex.sh install prvd)".to_string())
}

#[async_trait]
impl SecretBackend for PrvdBackend {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> &str {
        self.kind.as_str()
    }
    fn capabilities(&self) -> SecretCaps {
        SecretCaps { get: true, ..Default::default() }
    }
    async fn get(&self, r: &SecretRef, _ctx: &AccessContext) -> Result<Secret> {
        match self.kind {
            Kind::Env => {
                let s = prvd_conn::SecretRef::Env(r.path().to_string()).read().map_err(|e| conn_err(&self.id, r, e))?;
                Ok(Secret::from_vec(s.expose().as_bytes().to_vec()))
            }
            Kind::Plain => {
                let p = r.file_path();
                if !p.exists() {
                    return Err(SafeError::NotFound { reference: r.canonical(), backend: self.id.clone() });
                }
                let s = prvd_conn::read_secret_file(&p).map_err(|e| conn_err(&self.id, r, e))?;
                Ok(Secret::from_vec(s.expose().as_bytes().to_vec()))
            }
            Kind::VaultKv => {
                let field = r.field().ok_or_else(|| SafeError::InvalidRef { reference: r.canonical(), why: "a vault-kv reference names its field (#<field>)".into() })?;
                let legacy = format!("vault:{}/{}#{field}", r.backend(), r.path());
                let bin = prvd_bin().map_err(|e| self.err(e))?;
                let out = Command::new(&bin)
                    .args(["secret", "read", &legacy])
                    .env_remove("AO_OUTPUT")
                    .env_remove("AO_MODE")
                    .stdin(Stdio::null())
                    .output()
                    .map_err(|e| self.err(format!("{}: {e}", bin.display())))?;
                let value = Zeroizing::new(out.stdout);
                if !out.status.success() {
                    let e = String::from_utf8_lossy(&out.stderr);
                    let e = e.trim().trim_start_matches("aoex prvd: ");
                    return Err(self.err(format!("{legacy}: {}", if e.is_empty() { "aoex-prvd failed" } else { e })));
                }
                Ok(Secret::from_vec(value.to_vec()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use safe_core::{AoPrincipal, Channel};

    fn ctx() -> AccessContext {
        AccessContext::new(AoPrincipal::service("wfen"), Channel::Worker, "test")
    }

    #[test]
    fn env_references_through_prvd() {
        let name = format!("SAFE_DRV_PRVD_TEST_{}", std::process::id());
        std::env::set_var(&name, "v-env");
        let b = PrvdBackend::new("env", Kind::Env);
        let r = SecretRef::parse_any(&format!("env:{name}")).unwrap();
        assert_eq!(pollster::block_on(b.get(&r, &ctx())).unwrap().expose(), b"v-env");
        std::env::remove_var(&name);
        assert!(matches!(pollster::block_on(b.get(&r, &ctx())), Err(SafeError::NotFound { .. })));
    }

    #[test]
    fn plain_files_through_prvd_and_its_mode_rule() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("db");
        std::fs::write(&f, "v-file\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let b = PrvdBackend::new("plain", Kind::Plain);
        let r = SecretRef::parse_any(&format!("file:{}", f.display())).unwrap();
        assert_eq!(pollster::block_on(b.get(&r, &ctx())).unwrap().expose(), b"v-file");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = pollster::block_on(b.get(&r, &ctx())).err().unwrap().to_string();
        assert!(!e.contains("v-file"), "{e}");
        let missing = SecretRef::parse_any(&format!("file:{}/none", d.path().display())).unwrap();
        assert!(matches!(pollster::block_on(b.get(&missing, &ctx())), Err(SafeError::NotFound { .. })));
    }

    #[test]
    fn vault_references_go_through_aoex_prvd() {
        // a stand-in aoex-prvd: prints the value for the one reference it knows
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("aoex-prvd");
        std::fs::write(&bin, "#!/bin/sh\n[ \"$1 $2 $3\" = 'secret read vault:corp/app/db#password' ] && { printf 'v-vault'; exit 0; }\necho \"aoex prvd: vault/corp: $3 not found\" >&2; exit 1\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("AO_PRVD_BIN", &bin);
        let b = PrvdBackend::new("corp", Kind::VaultKv);
        let r = SecretRef::parse("safe://corp/app/db#password").unwrap();
        assert_eq!(pollster::block_on(b.get(&r, &ctx())).unwrap().expose(), b"v-vault");
        let e = pollster::block_on(b.get(&SecretRef::parse("safe://corp/app/x#password").unwrap(), &ctx())).err().unwrap().to_string();
        assert!(e.contains("not found"), "{e}");
        assert!(pollster::block_on(b.get(&SecretRef::parse("safe://corp/app/db").unwrap(), &ctx())).is_err());
        std::env::remove_var("AO_PRVD_BIN");
    }
}
