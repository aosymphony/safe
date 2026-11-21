//! # safe-drv-file — the development driver (kind `file`)
//!
//! Secrets as files encrypted by `systemd-creds`: `safe://<id>/<path>#<field>`
//! is `<dir>/<path>/<field>.cred` (no field: `value.cred`), where `<dir>` is
//! the backend's `dir` setting, else `$AO_DATA/state/safe/file/<id>`.
//! Directories 0700, files 0600, written beside and renamed into place.
//!
//! - As a non-root user the credentials are encrypted with
//!   `systemd-creds --user` (the per-user key systemd derives from the host
//!   key and the user; decryptable by the same user on the same host only).
//!   As root with the host key (`--with-key=host`).
//! - TPM2 binding is not used: on ao01–ao03 `systemd-analyze has-tpm2`
//!   reports `partial` (no firmware and driver support), so TPM2-bound
//!   credentials are not available there; a file copied off the host is
//!   still unreadable (the host key stays behind).
//! - Each credential embeds its name, `safe-<sha256 of the canonical
//!   reference>`: a file moved to another reference's place is refused by
//!   `systemd-creds decrypt`.
//! - The value goes to `systemd-creds` on stdin and comes back on its
//!   stdout — never on argv, never in the environment.
//!
//! REFUSED IN PRODUCTION BUILDS: a release build (the profile `install
//! bin` builds with, `cargo build --release`) refuses to open the driver
//! ([`FileBackend::open`]): development keys never protect production
//! secrets. Debug builds — development and the gate fleet — use it.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use safe_core::{AccessContext, Result, SafeError, Secret, SecretBackend, SecretCaps, SecretRef};

/// Is this a production build? (A release build: `debug_assertions` off.)
pub const PRODUCTION_BUILD: bool = !cfg!(debug_assertions);

/// The development driver.
pub struct FileBackend {
    id: String,
    dir: PathBuf,
    tool: PathBuf,
    user_scope: bool,
}

/// The default directory of a backend: `$AO_DATA/state/safe/file/<id>`.
pub fn default_dir(ao_data: &Path, id: &str) -> PathBuf {
    ao_data.join("state").join("safe").join("file").join(id)
}

fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments and cannot fail.
    #[allow(unsafe_code)]
    unsafe {
        libc::geteuid() == 0
    }
}

impl FileBackend {
    /// Open the driver — refused in a production build.
    pub fn open(id: &str, dir: &Path) -> Result<FileBackend> {
        FileBackend::open_for(id, dir, PRODUCTION_BUILD)
    }

    /// [`FileBackend::open`] with the build kind given (tests).
    pub fn open_for(id: &str, dir: &Path, production: bool) -> Result<FileBackend> {
        if production {
            return Err(SafeError::Refused(format!(
                "{id}: the file driver (systemd-creds files) is for development only — this is a production build; configure a vault backend (kind bao, cyberark-ccp, conjur, kmip, pkcs11)"
            )));
        }
        let tool = std::env::var_os("SAFE_SYSTEMD_CREDS").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("systemd-creds"));
        Ok(FileBackend { id: id.to_string(), dir: dir.to_path_buf(), tool, user_scope: !is_root() })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The credential file of a reference.
    pub fn file_of(&self, r: &SecretRef) -> PathBuf {
        let mut p = self.dir.clone();
        for seg in r.path().split('/') {
            p.push(seg);
        }
        p.join(format!("{}.cred", r.field().unwrap_or("value")))
    }

    /// The name embedded in the credential.
    pub fn name_of(r: &SecretRef) -> String {
        let h = Sha256::digest(r.canonical().as_bytes());
        format!("safe-{}", h.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>())
    }

    fn command(&self, verb: &str, name: &str) -> Command {
        let mut c = Command::new(&self.tool);
        if self.user_scope {
            c.arg("--user");
        } else {
            c.arg("--with-key=host");
        }
        c.arg(verb).arg(format!("--name={name}"));
        c.env_remove("SYSTEMD_CREDENTIAL_SECRET");
        c
    }

    fn backend_err(&self, message: String) -> SafeError {
        SafeError::Backend { backend: self.id.clone(), message }
    }

    /// Is `systemd-creds` there and working for this user?
    pub fn check_tool(&self) -> Result<()> {
        let out = Command::new(&self.tool).arg("--version").stdin(Stdio::null()).output().map_err(|e| self.backend_err(format!("{}: {e} — the file driver needs systemd-creds (systemd ≥ 256 for --user)", self.tool.display())))?;
        if !out.status.success() {
            return Err(self.backend_err(format!("{} --version failed", self.tool.display())));
        }
        Ok(())
    }

    fn decrypt(&self, r: &SecretRef) -> Result<Secret> {
        let f = self.file_of(r);
        if !f.is_file() {
            return Err(SafeError::NotFound { reference: r.canonical(), backend: self.id.clone() });
        }
        let mut child = self
            .command("decrypt", &Self::name_of(r))
            .arg(&f)
            .arg("-")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| self.backend_err(format!("{}: {e}", self.tool.display())))?;
        let mut buf = Zeroizing::new(Vec::new());
        if let Some(mut o) = child.stdout.take() {
            o.read_to_end(&mut buf).map_err(|e| self.backend_err(e.to_string()))?;
        }
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut err);
        }
        let st = child.wait().map_err(|e| self.backend_err(e.to_string()))?;
        if !st.success() {
            // systemd-creds' stderr names the failure (a wrong name, a
            // foreign host key); it never echoes the plaintext
            return Err(self.backend_err(format!("{}: systemd-creds decrypt failed: {}", f.display(), err.trim())));
        }
        Ok(Secret::from_zeroizing(buf))
    }

    fn encrypt(&self, r: &SecretRef, value: &Secret) -> Result<()> {
        let f = self.file_of(r);
        let parent = f.parent().ok_or_else(|| self.backend_err("no directory".into()))?;
        // every directory from the backend's down: 0700
        std::fs::create_dir_all(parent).map_err(|e| SafeError::io(parent.display(), e))?;
        {
            use std::os::unix::fs::PermissionsExt;
            let mut d = parent.to_path_buf();
            loop {
                let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
                if d == self.dir || !d.pop() || !d.starts_with(&self.dir) {
                    break;
                }
            }
        }
        let tmp = f.with_extension(format!("cred.new.{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|e| SafeError::io(tmp.display(), e))?;
        }
        let mut child = self
            .command("encrypt", &Self::name_of(r))
            .arg("-")
            .arg(&tmp)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| self.backend_err(format!("{}: {e}", self.tool.display())))?;
        if let Some(mut i) = child.stdin.take() {
            i.write_all(value.expose()).map_err(|e| self.backend_err(e.to_string()))?;
        }
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut err);
        }
        let st = child.wait().map_err(|e| self.backend_err(e.to_string()))?;
        if !st.success() {
            let _ = std::fs::remove_file(&tmp);
            return Err(self.backend_err(format!("systemd-creds encrypt failed: {}", err.trim())));
        }
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(|e| SafeError::io(tmp.display(), e))?;
        }
        std::fs::rename(&tmp, &f).map_err(|e| SafeError::io(f.display(), e))
    }
}

#[async_trait]
impl SecretBackend for FileBackend {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> &str {
        "file"
    }
    fn capabilities(&self) -> SecretCaps {
        SecretCaps { get: true, store: true, ..Default::default() }
    }
    async fn get(&self, r: &SecretRef, _ctx: &AccessContext) -> Result<Secret> {
        self.decrypt(r)
    }
    async fn store(&self, r: &SecretRef, value: Secret, _ctx: &AccessContext) -> Result<()> {
        if value.is_empty() {
            return Err(SafeError::Config { at: r.canonical(), why: "an empty value is not stored".into() });
        }
        self.encrypt(r, &value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use safe_core::{AoPrincipal, Assurance, Channel};

    fn ctx() -> AccessContext {
        AccessContext::new(AoPrincipal::person("dev", Assurance::Aal1), Channel::Cli, "test")
    }

    fn usable(b: &FileBackend) -> bool {
        if b.check_tool().is_err() {
            eprintln!("systemd-creds is not available here — the round trip is skipped");
            return false;
        }
        // --user needs systemd's credential service (io.systemd.Credentials)
        let probe = SecretRef::parse("safe://dev/probe").unwrap();
        match b.encrypt(&probe, &Secret::from_vec(b"p".to_vec())) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("systemd-creds cannot encrypt here ({e}) — the round trip is skipped");
                false
            }
        }
    }

    #[test]
    fn a_production_build_refuses_the_driver() {
        let d = tempfile::tempdir().unwrap();
        let e = FileBackend::open_for("dev", d.path(), true).err().unwrap();
        assert!(matches!(e, SafeError::Refused(_)));
        assert!(e.to_string().contains("development only"), "{e}");
        assert_eq!(e.exit_code(), 3);
        // this test binary is a debug build: the driver opens
        const { assert!(!PRODUCTION_BUILD) };
        assert!(FileBackend::open("dev", d.path()).is_ok());
    }

    #[test]
    fn files_and_names_of_references() {
        let b = FileBackend::open_for("dev", Path::new("/x/dev"), false).unwrap();
        assert_eq!(b.file_of(&SecretRef::parse("safe://dev/app/db#password").unwrap()), PathBuf::from("/x/dev/app/db/password.cred"));
        assert_eq!(b.file_of(&SecretRef::parse("safe://dev/token").unwrap()), PathBuf::from("/x/dev/token/value.cred"));
        let n1 = FileBackend::name_of(&SecretRef::parse("safe://dev/a#p").unwrap());
        let n2 = FileBackend::name_of(&SecretRef::parse("safe://dev/b#p").unwrap());
        assert!(n1.starts_with("safe-") && n1.len() == 37 && n1 != n2);
    }

    #[test]
    fn store_get_round_trip_through_systemd_creds() {
        let d = tempfile::tempdir().unwrap();
        let b = FileBackend::open("dev", &d.path().join("dev")).unwrap();
        if !usable(&b) {
            return;
        }
        let r = SecretRef::parse("safe://dev/app/db#password").unwrap();
        pollster::block_on(b.store(&r, Secret::from_vec(b"correct horse".to_vec()), &ctx())).unwrap();
        let f = b.file_of(&r);
        let raw = std::fs::read(&f).unwrap();
        assert!(!raw.windows(13).any(|w| w == b"correct horse"), "the file holds the plaintext");
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(f.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(b.dir()).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let s = pollster::block_on(b.get(&r, &ctx())).unwrap();
        assert_eq!(s.expose(), b"correct horse");
        pollster::block_on(b.probe(&r, &ctx())).unwrap();
        // a credential moved to another reference's place is refused
        let other = SecretRef::parse("safe://dev/app/db#user").unwrap();
        std::fs::copy(&f, b.file_of(&other)).unwrap();
        let e = pollster::block_on(b.get(&other, &ctx())).err().unwrap();
        assert!(matches!(e, SafeError::Backend { .. }), "{e}");
        // missing
        let none = SecretRef::parse("safe://dev/nothing").unwrap();
        assert!(matches!(pollster::block_on(b.get(&none, &ctx())), Err(SafeError::NotFound { .. })));
        // empty values are refused, leases are not this driver's
        assert!(pollster::block_on(b.store(&r, Secret::from_vec(Vec::new()), &ctx())).is_err());
        assert!(matches!(pollster::block_on(b.lease(&r, &ctx())), Err(SafeError::NotSupported { .. })));
    }
}
