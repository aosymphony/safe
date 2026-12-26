//! THE REFERENCE: what AO configuration holds instead of a secret or a key.
//!
//! ```text
//! safe://<backend-id>/<path>[#<field>]
//!
//! safe://bao/kv/ao/storage/ontap-prod01#password
//! safe://cyberark/Safe-AO-Storage/ontap-prod01
//! safe://bao/database/creds/oracle-rman-prod      (dynamic)
//! safe://kmip/kek/tenant-acme/retention-10y       (a KEK: the keys plane)
//! ```
//!
//! THE LEGACY FORMS (prvd-conn's one-word references, in wfen credential
//! files and disc probe credentials) are accepted by [`SecretRef::parse_any`]
//! and mapped onto the same model — one syntax, three older spellings:
//!
//! | legacy | safe:// | backend kind |
//! |---|---|---|
//! | `env:NAME` | `safe://env/NAME` | `env` (built in) |
//! | `file:/run/s/db` | `safe://plain/run/s/db` | `plain` (built in: a 0600 file) |
//! | `vault:<conn>/<path>#<field>` | `safe://<conn>/<path>#<field>` | `vault-kv` (prvd's `vault` connection `<conn>`) |
//! | `vault:<path>#<field>` | `safe://default/<path>#<field>` | `vault-kv` (the connection `default`) |
//!
//! A reference names where a value is; it is never secret itself, so it
//! prints, logs and serialises freely ([`SecretRef::canonical`]).

use std::fmt;

use crate::SafeError;

/// The scheme of the canonical form.
pub const SCHEME: &str = "safe://";

/// The backend id the legacy `env:NAME` form maps to (built in).
pub const BACKEND_ENV: &str = "env";
/// The backend id the legacy `file:/path` form maps to (built in).
pub const BACKEND_PLAIN: &str = "plain";
/// The backend ids no estate may configure: the built-in legacy backends.
pub const RESERVED_BACKENDS: &[&str] = &[BACKEND_ENV, BACKEND_PLAIN];

/// The longest reference accepted (bytes).
pub const MAX_LEN: usize = 1024;
/// The longest backend id accepted.
pub const MAX_BACKEND_LEN: usize = 64;

/// How a reference was written: canonically, or in one of the legacy forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RefForm {
    /// `safe://…`
    Safe,
    /// `env:NAME`
    Env,
    /// `file:/path`
    File,
    /// `vault:<connection>/<path>#<field>`
    Vault,
}

impl RefForm {
    pub fn as_str(self) -> &'static str {
        match self {
            RefForm::Safe => "safe",
            RefForm::Env => "env",
            RefForm::File => "file",
            RefForm::Vault => "vault",
        }
    }
}

/// A reference to a secret (the secrets plane) or, as [`KeyRef`], to a key
/// (the keys plane).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecretRef {
    backend: String,
    path: String,
    field: Option<String>,
    form: RefForm,
}

fn invalid(input: &str, why: impl Into<String>) -> SafeError {
    // the input is a reference, never a value — but a value pasted where a
    // reference belongs must not be echoed: only its length is named when
    // it does not even start like a reference
    let shown = if input.starts_with(SCHEME) || ["env:", "file:", "vault:"].iter().any(|p| input.starts_with(p)) {
        input.chars().take(120).collect::<String>()
    } else {
        format!("<{} characters, not shown>", input.chars().count())
    };
    SafeError::InvalidRef { reference: shown, why: why.into() }
}

/// A backend id: letters, digits, `-`, `_`, `.`; not starting with `.`;
/// at most [`MAX_BACKEND_LEN`] — the same rule as a prvd connection name,
/// so every `vault:<connection>` maps.
pub fn valid_backend_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_BACKEND_LEN
        && !id.starts_with('.')
        && id != ".."
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// A character of a path segment: letters, digits and `- _ . @ + = , : ~`.
/// No `/` (the separator), `#` (the field), `?`, `%`, `*`, spaces or
/// control characters: a reference is never URL-encoded and never a pattern.
fn path_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '+' | '=' | ',' | ':' | '~')
}

fn valid_field(f: &str) -> bool {
    !f.is_empty() && f.len() <= 128 && f.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn check_path(input: &str, path: &str) -> Result<(), SafeError> {
    if path.is_empty() {
        return Err(invalid(input, "the path is empty — safe://<backend>/<path>[#<field>]"));
    }
    for seg in path.split('/') {
        if seg.is_empty() {
            return Err(invalid(input, "an empty path segment (`//`, or a `/` at the end)"));
        }
        if seg == "." || seg == ".." {
            return Err(invalid(input, "a `.` or `..` path segment"));
        }
        if let Some(c) = seg.chars().find(|c| !path_char(*c)) {
            return Err(invalid(input, format!("the character {c:?} in the path — letters, digits and - _ . @ + = , : ~ only")));
        }
    }
    Ok(())
}

impl SecretRef {
    /// Parse the canonical form `safe://<backend-id>/<path>[#<field>]`
    /// exactly: no surrounding white space, no query, no encoding.
    pub fn parse(input: &str) -> Result<SecretRef, SafeError> {
        if input.len() > MAX_LEN {
            return Err(invalid(input, format!("longer than {MAX_LEN} bytes")));
        }
        if input.trim() != input {
            return Err(invalid(input, "white space around the reference"));
        }
        let rest = input.strip_prefix(SCHEME).ok_or_else(|| invalid(input, "not safe://<backend>/<path>[#<field>]"))?;
        let (body, field) = match rest.split_once('#') {
            Some((b, f)) => {
                if f.contains('#') {
                    return Err(invalid(input, "more than one `#`"));
                }
                if !valid_field(f) {
                    return Err(invalid(input, "the field after `#` is letters, digits, - _ . (1–128)"));
                }
                (b, Some(f.to_string()))
            }
            None => (rest, None),
        };
        let (backend, path) = body.split_once('/').ok_or_else(|| invalid(input, "no path after the backend — safe://<backend>/<path>"))?;
        if !valid_backend_id(backend) {
            return Err(invalid(input, "the backend id is letters, digits, - _ . (1–64, not starting with `.`)"));
        }
        check_path(input, path)?;
        Ok(SecretRef { backend: backend.to_string(), path: path.to_string(), field, form: RefForm::Safe })
    }

    /// Parse the canonical form or one of the legacy forms (`env:` ·
    /// `file:` · `vault:`), mapped onto the canonical model (the module
    /// table). The legacy forms follow prvd-conn's grammar; a legacy
    /// reference whose parts the canonical model cannot carry (a file path
    /// with a space) is refused with the reason.
    pub fn parse_any(input: &str) -> Result<SecretRef, SafeError> {
        if input.starts_with(SCHEME) {
            return SecretRef::parse(input);
        }
        let s = input.trim();
        if s.len() > MAX_LEN {
            return Err(invalid(input, format!("longer than {MAX_LEN} bytes")));
        }
        let (scheme, rest) = s.split_once(':').ok_or_else(|| invalid(input, "no reference — safe://<backend>/<path>[#<field>] (or env:NAME · file:/path · vault:<connection>/<path>#<field>)"))?;
        match scheme {
            "env" => {
                if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || rest.starts_with(|c: char| c.is_ascii_digit()) {
                    return Err(invalid(input, "env:NAME — an environment variable name"));
                }
                Ok(SecretRef { backend: BACKEND_ENV.into(), path: rest.to_string(), field: None, form: RefForm::Env })
            }
            "file" => {
                let p = rest.strip_prefix('/').ok_or_else(|| invalid(input, "file:/path — the path is absolute"))?;
                let p = p.trim_end_matches('/');
                check_path(input, p)?;
                Ok(SecretRef { backend: BACKEND_PLAIN.into(), path: p.to_string(), field: None, form: RefForm::File })
            }
            "vault" => {
                let (left, field) = rest.trim().rsplit_once('#').ok_or_else(|| invalid(input, "vault:<connection>/<path>#<field>"))?;
                if field.is_empty() || left.is_empty() {
                    return Err(invalid(input, "vault:<connection>/<path>#<field>"));
                }
                // prvd's rule: a valid connection name before the first `/`
                // with a path after it, else the connection `default`
                let (conn, path) = match left.split_once('/') {
                    Some((c, p)) if valid_backend_id(c) && !p.is_empty() => (c.to_string(), p.trim_matches('/').to_string()),
                    _ => ("default".to_string(), left.trim_matches('/').to_string()),
                };
                if RESERVED_BACKENDS.contains(&conn.as_str()) {
                    return Err(invalid(input, format!("the vault connection `{conn}` has a reserved name (env, plain) — rename the connection")));
                }
                if !valid_field(field) {
                    return Err(invalid(input, "the field after `#` is letters, digits, - _ . (1–128)"));
                }
                check_path(input, &path)?;
                Ok(SecretRef { backend: conn, path, field: Some(field.to_string()), form: RefForm::Vault })
            }
            other => Err(invalid(input, format!("`{other}:` is no reference scheme — safe:// (or env: · file: · vault:)"))),
        }
    }

    /// The path of a `file:` reference as a configuration holds it (`file:/p`,
    /// also a relative one, which a caller takes from the configuration's own
    /// directory); `None` for any other value and for an empty path.
    pub fn file_written(written: &str) -> Option<&str> {
        written.strip_prefix("file:").filter(|p| !p.is_empty())
    }

    /// A reference AS A CONFIGURATION FIELD HOLDS IT, by the field's form:
    /// `file` (`<field>_file`: a path, relative to `base`, with or without
    /// `file:`), `env` (`<field>_env`: a variable name, with or without
    /// `env:`), else a reference as written (`<field>_ref`; fndn's
    /// key-provider spelling `keyfile:<path>` is a file).
    pub fn parse_written(written: &str, form: &str, base: &std::path::Path) -> Result<SecretRef, SafeError> {
        let v = written.trim();
        let input = match form {
            "file" => {
                let v = v.strip_prefix("file:").unwrap_or(v);
                let p = if std::path::Path::new(v).is_absolute() { std::path::PathBuf::from(v) } else { base.join(v) };
                format!("file:{}", p.display())
            }
            "env" => format!("env:{}", v.trim_start_matches("env:")),
            _ => match v.strip_prefix("keyfile:") {
                Some(p) => format!("file:{p}"),
                None => v.to_string(),
            },
        };
        SecretRef::parse_any(&input)
    }

    /// The backend id (`bao`, `cyberark`, `env`, …).
    pub fn backend(&self) -> &str {
        &self.backend
    }

    /// The path inside the backend, without leading or trailing `/`.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The field (`password`), if any.
    pub fn field(&self) -> Option<&str> {
        self.field.as_deref()
    }

    /// How it was written.
    pub fn form(&self) -> RefForm {
        self.form
    }

    /// The canonical form: `safe://<backend>/<path>[#<field>]`.
    pub fn canonical(&self) -> String {
        SecretRef::compose(&self.backend, &self.path, self.field.as_deref())
    }

    /// THE CANONICAL TEXT OF ITS PARTS: what a program that writes a reference
    /// into a configuration composes (the one place that spells it). The parts
    /// are not checked here: [`SecretRef::parse`] does, before a store is asked.
    pub fn compose(backend: &str, path: &str, field: Option<&str>) -> String {
        match field {
            Some(f) => format!("{SCHEME}{backend}/{path}#{f}"),
            None => format!("{SCHEME}{backend}/{path}"),
        }
    }

    /// As it was written: the legacy form for a legacy reference, else the
    /// canonical one.
    pub fn original(&self) -> String {
        match self.form {
            RefForm::Safe => self.canonical(),
            RefForm::Env => format!("env:{}", self.path),
            RefForm::File => format!("file:/{}", self.path),
            RefForm::Vault => format!("vault:{}/{}#{}", self.backend, self.path, self.field.as_deref().unwrap_or_default()),
        }
    }

    /// The path as an absolute file path (the `plain` backend).
    pub fn file_path(&self) -> std::path::PathBuf {
        std::path::PathBuf::from(format!("/{}", self.path))
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

impl std::str::FromStr for SecretRef {
    type Err = SafeError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        SecretRef::parse_any(s)
    }
}

impl serde::Serialize for SecretRef {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.canonical())
    }
}

impl<'de> serde::Deserialize<'de> for SecretRef {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        SecretRef::parse_any(&s).map_err(serde::de::Error::custom)
    }
}

/// A reference to a key (a KEK) of the keys plane: the canonical form only,
/// no field (`safe://kmip/kek/tenant-acme/retention-10y`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyRef(SecretRef);

impl KeyRef {
    pub fn parse(input: &str) -> Result<KeyRef, SafeError> {
        let r = SecretRef::parse(input)?;
        if r.field.is_some() {
            return Err(invalid(input, "a key reference has no #field"));
        }
        if RESERVED_BACKENDS.contains(&r.backend()) {
            return Err(invalid(input, "the legacy backends env and plain hold no keys"));
        }
        Ok(KeyRef(r))
    }

    pub fn backend(&self) -> &str {
        self.0.backend()
    }

    pub fn path(&self) -> &str {
        self.0.path()
    }

    pub fn canonical(&self) -> String {
        self.0.canonical()
    }

    /// The reference as a [`SecretRef`] (for policy matching and audit).
    pub fn reference(&self) -> &SecretRef {
        &self.0
    }
}

impl fmt::Display for KeyRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

impl serde::Serialize for KeyRef {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.canonical())
    }
}

impl<'de> serde::Deserialize<'de> for KeyRef {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        KeyRef::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> SecretRef {
        SecretRef::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn a_reference_is_spelled_in_one_place() {
        for r in ["safe://bao/kv/ao/x#password", "safe://bao/kv/ao/x"] {
            let p = SecretRef::parse(r).unwrap();
            assert_eq!(SecretRef::compose(p.backend(), p.path(), p.field()), r);
            assert_eq!(p.canonical(), r);
        }
        assert_eq!(SecretRef::file_written("file:/run/pw"), Some("/run/pw"));
        assert_eq!(SecretRef::file_written("file:pw"), Some("pw"), "relative: the caller's directory");
        for v in ["file:", "env:X", "/run/pw", "keyfile:/x"] {
            assert_eq!(SecretRef::file_written(v), None, "{v}");
        }
    }

    #[test]
    fn a_written_field_by_its_form() {
        let base = std::path::Path::new("/appl/ao/config/prvd");
        let w = |v: &str, form: &str| SecretRef::parse_written(v, form, base).unwrap_or_else(|e| panic!("{v} ({form}): {e}"));
        // <field>_file: a path, relative to the configuration's directory, with or without file:
        for v in ["ontap.pass", " ontap.pass ", "file:ontap.pass"] {
            assert_eq!(w(v, "file").original(), "file:/appl/ao/config/prvd/ontap.pass", "{v}");
        }
        for v in ["/etc/pki/key.pem", "file:/etc/pki/key.pem"] {
            assert_eq!(w(v, "file").file_path(), std::path::PathBuf::from("/etc/pki/key.pem"), "{v}");
        }
        // <field>_env: a variable name, with or without env:
        for v in ["DB_PASSWORD", "env:DB_PASSWORD", " DB_PASSWORD "] {
            assert_eq!(w(v, "env").original(), "env:DB_PASSWORD", "{v}");
        }
        // <field>_ref: as written; keyfile: is a file
        assert_eq!(w("keyfile:/appl/ao/config/secrets/a.key", "ref").original(), "file:/appl/ao/config/secrets/a.key");
        assert_eq!(w(" safe://bao/kv/ao/x#password", "ref").canonical(), "safe://bao/kv/ao/x#password");
        assert_eq!(w("vault:prod/db#password", "ref").form(), RefForm::Vault);
        // what is no reference stays refused
        assert!(SecretRef::parse_written("hunter2", "ref", base).is_err());
        assert!(SecretRef::parse_written("1BAD", "env", base).is_err());
    }

    #[test]
    fn the_design_examples() {
        let r = ok("safe://bao/kv/ao/storage/ontap-prod01#password");
        assert_eq!((r.backend(), r.path(), r.field()), ("bao", "kv/ao/storage/ontap-prod01", Some("password")));
        let r = ok("safe://cyberark/Safe-AO-Storage/ontap-prod01");
        assert_eq!((r.backend(), r.path(), r.field()), ("cyberark", "Safe-AO-Storage/ontap-prod01", None));
        let r = ok("safe://bao/database/creds/oracle-rman-prod");
        assert_eq!(r.path(), "database/creds/oracle-rman-prod");
        let k = KeyRef::parse("safe://kmip/kek/tenant-acme/retention-10y").unwrap();
        assert_eq!((k.backend(), k.path()), ("kmip", "kek/tenant-acme/retention-10y"));
    }

    #[test]
    fn canonical_round_trips() {
        for s in [
            "safe://bao/kv/ao/storage/ontap-prod01#password",
            "safe://cyberark/Safe-AO-Storage/ontap-prod01",
            "safe://a/b",
            "safe://my.backend_1-x/p@q/r+s=t,u:v~w#f.g-h_i",
        ] {
            let r = ok(s);
            assert_eq!(r.canonical(), s);
            assert_eq!(r.to_string(), s);
            assert_eq!(r.original(), s);
            assert_eq!(ok(&r.canonical()), r);
        }
    }

    #[test]
    fn malformed_canonical_references_are_refused() {
        let long = format!("safe://b/{}", "x".repeat(MAX_LEN));
        let long_backend = format!("safe://{}/p", "b".repeat(MAX_BACKEND_LEN + 1));
        for bad in [
            "",
            "safe://",
            "safe:///p",
            "safe://bao",
            "safe://bao/",
            "safe://bao/a/",
            "safe://bao//a",
            "safe://bao/a//b",
            "safe://bao/./a",
            "safe://bao/a/../b",
            "safe://bao/..",
            "safe://.hidden/a",
            "safe://ba o/a",
            "safe://bao/a b",
            "safe://bao/a%20b",
            "safe://bao/a?x=1",
            "safe://bao/a*",
            "safe://bao/a#",
            "safe://bao/a#b#c",
            "safe://bao/a#f g",
            "safe://bao/a#f/g",
            "safe://user@bao/a",
            "SAFE://bao/a",
            "safe:/bao/a",
            "safe:bao/a",
            " safe://bao/a",
            "safe://bao/a ",
            "safe://bao/a\n",
            "safe://bao/a\tb",
            "safe://bao/ä",
            "bao/a",
            long.as_str(),
            long_backend.as_str(),
        ] {
            assert!(SecretRef::parse(bad).is_err(), "accepted: {bad:?}");
        }
    }

    #[test]
    fn the_longest_backend_id_is_accepted() {
        let s = format!("safe://{}/p", "b".repeat(MAX_BACKEND_LEN));
        assert_eq!(ok(&s).backend().len(), MAX_BACKEND_LEN);
    }

    #[test]
    fn the_legacy_forms_map_onto_the_canonical_model() {
        let r = SecretRef::parse_any("env:DB_PASS").unwrap();
        assert_eq!((r.canonical().as_str(), r.form(), r.original().as_str()), ("safe://env/DB_PASS", RefForm::Env, "env:DB_PASS"));
        let r = SecretRef::parse_any("file:/run/s/db").unwrap();
        assert_eq!((r.canonical().as_str(), r.form()), ("safe://plain/run/s/db", RefForm::File));
        assert_eq!(r.file_path(), std::path::PathBuf::from("/run/s/db"));
        assert_eq!(r.original(), "file:/run/s/db");
        let r = SecretRef::parse_any("vault:dev/app/db#password").unwrap();
        assert_eq!((r.canonical().as_str(), r.form()), ("safe://dev/app/db#password", RefForm::Vault));
        assert_eq!(r.original(), "vault:dev/app/db#password");
        let r = SecretRef::parse_any("vault:app#token").unwrap();
        assert_eq!(r.canonical(), "safe://default/app#token");
        // the canonical form through parse_any is the canonical parse
        assert_eq!(SecretRef::parse_any("safe://bao/x#y").unwrap(), ok("safe://bao/x#y"));
    }

    #[test]
    fn malformed_legacy_references_are_refused() {
        for bad in [
            "DB_PASS",
            "env:",
            "env:1X",
            "env:A-B",
            "file:rel/p",
            "file:/",
            "file:/a b",
            "file:/a/../b",
            "keyfile:/x",
            "vault:x",
            "vault:dev/app",
            "vault:#x",
            "vault:dev/app#",
            "vault:dev/../x#f",
            "vault:env/x#f",
            "vault:plain/x#f",
            "hunter2",
        ] {
            assert!(SecretRef::parse_any(bad).is_err(), "accepted: {bad:?}");
        }
    }

    #[test]
    fn a_value_pasted_as_a_reference_is_not_echoed() {
        let e = SecretRef::parse_any("s3cr3t-P@ssw0rd").unwrap_err().to_string();
        assert!(!e.contains("s3cr3t"), "{e}");
        assert!(e.contains("15 characters"), "{e}");
    }

    #[test]
    fn key_references_take_no_field_and_no_legacy_backend() {
        assert!(KeyRef::parse("safe://kmip/kek/a#f").is_err());
        assert!(KeyRef::parse("safe://env/X").is_err());
        assert!(KeyRef::parse("env:X").is_err());
        assert_eq!(KeyRef::parse("safe://bao/transit/keys/t1").unwrap().to_string(), "safe://bao/transit/keys/t1");
    }

    #[test]
    fn serde_carries_the_canonical_form() {
        let r: SecretRef = serde_yaml::from_str("vault:dev/app/db#password").unwrap();
        assert_eq!(serde_yaml::to_string(&r).unwrap().trim(), "safe://dev/app/db#password");
        assert!(serde_yaml::from_str::<SecretRef>("hunter2").is_err());
        let k: KeyRef = serde_yaml::from_str("safe://kmip/kek/x").unwrap();
        assert_eq!(k.path(), "kek/x");
    }

    #[test]
    fn every_legacy_reference_prvd_accepts_maps_and_back() {
        // the grammar of the legacy forms is prvd-conn's (`Reference::parse`,
        // its own test names these): what it accepts maps here and writes
        // back the same, in its scheme; what it refuses is refused here
        // (written, prvd's own spelling of it: a vault: reference without a connection names `default`)
        for (s, target) in [
            ("env:DB_PASS", "env:DB_PASS"),
            ("env:_X1", "env:_X1"),
            ("file:/run/s/db", "file:/run/s/db"),
            ("file:/etc/credstore/pomerium/cookie-secret", "file:/etc/credstore/pomerium/cookie-secret"),
            ("vault:dev/app/db#password", "vault:dev/app/db#password"),
            ("vault:app#token", "vault:default/app#token"),
            ("vault:dev/a/b/c#f", "vault:dev/a/b/c#f"),
        ] {
            let r = SecretRef::parse_any(s).unwrap_or_else(|e| panic!("{s}: {e}"));
            assert_eq!(r.original(), target, "{s}");
            assert_eq!(r.form().as_str(), s.split(':').next().unwrap(), "{s}");
        }
        for s in ["DB_PASS", "env:1X", "env:A-B", "file:rel/p", "keyfile:/x", "vault:x"] {
            assert!(SecretRef::parse_any(s).is_err(), "{s}");
        }
    }
}
