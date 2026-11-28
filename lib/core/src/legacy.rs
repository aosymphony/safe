//! THE LEGACY RULES, safe's own: how AO read a secret before safe — a
//! file of mode 0600 or stricter with one trailing newline dropped, a
//! variable of the process environment — and which setting names carry a
//! secret. They are the rules prvd's connections apply (`file:`, `env:`,
//! `<field>_file`, `<field>_env`); safe keeps them here, in its open code,
//! so the open family links no closed crate (the open/closed map,
//! op/ao `specs/catalogs/open-closed.yaml`). A connection's `vault:` read
//! stays prvd's — through the `aoex-prvd` binary ([`crate`] drivers).

use std::path::Path;

use zeroize::Zeroizing;

/// Why a legacy read gave no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyError {
    /// no such file / the variable is not set (or empty)
    Missing(String),
    /// a file others may read (its mode)
    Loose(String),
    /// anything else (not a file, unreadable, no UTF-8)
    Invalid(String),
}

impl std::fmt::Display for LegacyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LegacyError::Missing(m) | LegacyError::Loose(m) | LegacyError::Invalid(m) => f.write_str(m),
        }
    }
}

/// READ A SECRET FILE: a regular file, mode 0600 or stricter (a looser one
/// is refused), one trailing newline (and its `\r`) dropped.
pub fn read_secret_file(p: &Path) -> Result<Zeroizing<String>, LegacyError> {
    let m = std::fs::metadata(p).map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { LegacyError::Missing(format!("{}: {e}", p.display())) } else { LegacyError::Invalid(format!("{}: {e}", p.display())) })?;
    if !m.is_file() {
        return Err(LegacyError::Invalid(format!("{}: not a file", p.display())));
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = m.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(LegacyError::Loose(format!("{}: mode {mode:04o} — a secret file is readable by its owner only (chmod 600); refused", p.display())));
        }
    }
    let mut s = Zeroizing::new(std::fs::read_to_string(p).map_err(|e| LegacyError::Invalid(format!("{}: {e}", p.display())))?);
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
    Ok(s)
}

/// A variable of the process environment (set and not empty).
pub fn read_env(name: &str) -> Result<Zeroizing<String>, LegacyError> {
    std::env::var(name).ok().filter(|v| !v.is_empty()).map(Zeroizing::new).ok_or_else(|| LegacyError::Missing(format!("the environment variable {name} is not set")))
}

/// THE SECRET-LIKE NAMES: the fleet's one secret-name rule, whose semantics
/// safe owns (`fndn_prim::secret`): a key whose last segment is one of
/// [`SECRET_WORDS`], ends in `_<word>`, holds a secret word as whole
/// `_`-separated segments anywhere (`DB_PASSWORD_PROD`), or ends with password, passwd,
/// secret, passphrase or token carries a secret when it holds a value
/// inline; `<x>_file`, `<x>_env`, `<x>_ref` and `<x>_path` are references,
/// never secrets.
pub use fndn_prim::secret::SECRET_WORDS;

/// Is `key` (a setting, a field, an environment variable name) a secret
/// when it carries a value inline? (`fndn_prim::secret::is_secret_name`)
pub use fndn_prim::secret::is_secret_name as is_secret_like;

#[cfg(test)]
mod tests {
    use super::*;

    /// The rule this module had before it became the fleet's.
    mod legacy {
        /// THE SECRET-LIKE NAMES: a key whose last part is one of these (or ends in
        /// `_<one>`) carries a secret when it holds a value inline; `<x>_file`,
        /// `<x>_env` and `<x>_ref` are references, never secrets.
        pub const SECRET_WORDS: &[&str] = &[
            "password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "secret_key", "private_key", "passphrase", "client_secret", "hmac_secret", "x509cert", "mysapsso2",
        ];

        /// Is `key` (a setting, a field, an environment variable name) a secret
        /// when it carries a value inline?
        pub fn is_secret_like(key: &str) -> bool {
            let k = key.rsplit('.').next().unwrap_or(key).to_ascii_lowercase().replace('-', "_");
            if ["_file", "_env", "_ref"].iter().any(|s| k.len() > s.len() && k.ends_with(s)) {
                return false;
            }
            SECRET_WORDS.iter().any(|w| k == *w || k.ends_with(&format!("_{w}")))
        }
    }

    /// The old rule and the fleet's differ only by the expected divergences
    /// (fndn-prim fixtures/expected-divergences.tsv).
    #[test]
    fn the_secret_name_rule_differs_only_by_its_expected_divergences() {
        use fndn_prim::fixtures;
        let mut expected = vec![];
        for n in ["PGPASSWORD", "clientsecret", "authtoken", "access_key", "AWS_SECRET_ACCESS_KEY"] {
            expected.push((n, "AWS_SECRET_ACCESS_KEY, PGPASSWORD, clientsecret"));
        }
        for n in ["dbpasswd", "ssh_keypassphrase", "clientSecret", "accessToken", "_password_"] {
            expected.push((n, "dbpasswd, ssh_keypassphrase, clientSecret"));
        }
        expected.push(("DB_PASSWORD_PROD", "DB_PASSWORD_PROD is no secret"));
        fixtures::assert_divergences("secret-names", "op/safe lib/core legacy.rs is_secret_like", &fixtures::secret_names(), legacy::is_secret_like, is_secret_like, &expected);
    }
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_secret_file_is_private_and_loses_one_newline() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("s");
        std::fs::write(&f, "v\r\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret_file(&f).unwrap().as_str(), "v");
        std::fs::write(&f, "v\n\n").unwrap();
        assert_eq!(read_secret_file(&f).unwrap().as_str(), "v\n");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        let e = read_secret_file(&f).unwrap_err();
        assert!(matches!(e, LegacyError::Loose(_)) && e.to_string().contains("0640"), "{e}");
        assert!(matches!(read_secret_file(&d.path().join("none")).unwrap_err(), LegacyError::Missing(_)));
        assert!(matches!(read_secret_file(d.path()).unwrap_err(), LegacyError::Invalid(_)));
    }

    #[test]
    fn an_empty_variable_is_no_value() {
        let n = format!("SAFE_LEGACY_TEST_{}", std::process::id());
        std::env::set_var(&n, "");
        assert!(matches!(read_env(&n).unwrap_err(), LegacyError::Missing(_)));
        std::env::set_var(&n, "x");
        assert_eq!(read_env(&n).unwrap().as_str(), "x");
        std::env::remove_var(&n);
    }

    #[test]
    fn the_secret_like_names_are_prvds() {
        // the examples prvd-conn's own test names (lib/conn/src/tests.rs)
        for k in ["password", "db_password", "DB-PASSWORD", "api_key", "client_secret", "auth.token", "x509cert", "secret_key"] {
            assert!(is_secret_like(k), "{k}");
        }
        for k in ["password_file", "password_env", "password_ref", "user", "host", "key", "tokens_dir"] {
            assert!(!is_secret_like(k), "{k}");
        }
    }
}
