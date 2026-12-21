//! # safe-drv-prvd — the legacy references, wrapped
//!
//! The one-word references AO used before safe (prvd-conn's grammar: wfen
//! credential files, disc probe credentials) are resolved behind the
//! [`SecretBackend`] trait by prvd's rules — a file and a variable by
//! safe-core's `legacy` (the same rules, in open code), a vault field by
//! prvd's own binary (safe links no prvd crate):
//!
//! | kind | canonical reference | legacy form | resolved by |
//! |---|---|---|---|
//! | `env` | `safe://env/NAME` | `env:NAME` | `safe_core::legacy::read_env` (a variable of the process environment, prvd's rule) |
//! | `plain` | `safe://plain/run/s/db` | `file:/run/s/db` | `safe_core::legacy::read_secret_file` (mode 0600 or stricter, else refused — prvd's rule) |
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

fn legacy_err(id: &str, r: &SecretRef, e: safe_core::legacy::LegacyError) -> SafeError {
    match e {
        safe_core::legacy::LegacyError::Missing(_) => SafeError::NotFound { reference: r.canonical(), backend: id.to_string() },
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
                let s = safe_core::legacy::read_env(r.path()).map_err(|e| legacy_err(&self.id, r, e))?;
                Ok(Secret::from_vec(s.as_bytes().to_vec()))
            }
            Kind::Plain => {
                let p = r.file_path();
                if !p.exists() {
                    return Err(SafeError::NotFound { reference: r.canonical(), backend: self.id.clone() });
                }
                let s = safe_core::legacy::read_secret_file(&p).map_err(|e| legacy_err(&self.id, r, e))?;
                Ok(Secret::from_vec(s.as_bytes().to_vec()))
            }
            Kind::VaultKv => {
                let field = r.field().ok_or_else(|| SafeError::InvalidRef { reference: r.canonical(), why: "a vault-kv reference names its field (#<field>)".into() })?;
                let legacy = format!("vault:{}/{}#{field}", r.backend(), r.path());
                let bin = prvd_bin().map_err(|e| self.err(e))?;
                let out = Command::new(&bin)
                    .args(["read", "secret", "--secret", &legacy])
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

    /// MAKE A FILE THIS TEST WROTE RUNNABLE, without "Text file busy": a file
    /// written by this process is, for a moment, open for writing in every child
    /// another test's thread forks just then (the descriptor is closed at that
    /// child's exec, not at its fork) — and running a file someone holds open for
    /// writing is ETXTBSY. So the file that is run is a fresh copy a child process
    /// (`install`) writes and this process only renames into place: no process of
    /// this test ever holds the executable open for writing.
    fn make_executable(path: impl AsRef<std::path::Path>) {
        let path = path.as_ref();
        let mut fresh = path.as_os_str().to_owned();
        fresh.push(".fresh");
        let st = std::process::Command::new("install").args(["-m", "755"]).arg(path).arg(&fresh).status().expect("run install");
        assert!(st.success(), "install {} failed", path.display());
        std::fs::rename(&fresh, path).unwrap();
    }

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
        std::fs::write(&bin, "#!/bin/sh\n[ \"$1 $2 $3 $4\" = 'read secret --secret vault:corp/app/db#password' ] && { printf 'v-vault'; exit 0; }\necho \"aoex prvd: vault/corp: $4 not found\" >&2; exit 1\n").unwrap();
        {
            make_executable(&bin);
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
