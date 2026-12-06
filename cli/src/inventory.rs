//! THE SECRETS INVENTORY (`aoex safe list secrets` without a reference):
//! every secret AO knows of on this node and in the estate store, one row
//! each — METADATA ONLY.
//!
//! What it may do, and nothing more:
//!
//! * `stat` a secret file (its owner, its mode, when it changed) and list a
//!   directory's names — never open a secret file, never read, hash or
//!   measure a value;
//! * read the CONFIGURATION FILES that hold references (`identity.yaml`,
//!   the connection files, the wfen credential files, safe's
//!   `backends.yaml`, the estate store's note) and safe's own audit (for
//!   the last access) — the files whose content is a reference, never a
//!   secret (prvd-conn refuses an inline secret in a connection file, wfen
//!   one in a credential file);
//! * stat only what this account may stat: a root-held secret of a node
//!   service is listed as declared (`root-held (not readable by AO)`),
//!   never by sudo.
//!
//! THE CHECK of a row: `ok`; `too open` (a file mode wider than its
//! allowed one — 0600 unless the catalogue says otherwise — or a private
//! directory wider than 0700); `missing` (a required secret absent while
//! its root is there); `dangling reference` (a reference whose file is not
//! there, or that names no backend); `root-held (not readable by AO)`;
//! `not checked` (a reference to an environment variable this shell does
//! not hold, or to a vault — the inventory asks no backend).

use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{json, Value};

use safe_core::config::Backends;
use safe_core::{RefForm, SecretRef};

/// Where a catalogue entry's path starts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Root {
    /// `$AO_HOME`
    Home,
    /// `$AO_DATA`
    Data,
    /// the estate store (`$AO_DATA/cephfs/estate`, `AO_ESTATE_STORE`)
    Estate,
    /// an absolute path (a node service's, root-held)
    Abs,
}

/// One declared secret (or family of secrets: `<x>` stands for one path
/// segment — an account, a family, a name).
pub(crate) struct Entry {
    pub id: &'static str,
    pub kind: &'static str,
    pub family: &'static str,
    pub root: Root,
    pub path: &'static str,
    /// the widest mode allowed for the file (a directory: 0700)
    pub mode: u32,
    /// absent while its root is there = `missing`
    pub required: bool,
    /// the directory that holds it must be 0700 or narrower
    pub private_dir: bool,
    /// a node service's secret held by root — listed as declared
    pub root_held: bool,
}

const fn e(id: &'static str, kind: &'static str, family: &'static str, root: Root, path: &'static str) -> Entry {
    Entry { id, kind, family, root, path, mode: 0o600, required: false, private_dir: false, root_held: false }
}

const fn req(mut x: Entry) -> Entry {
    x.required = true;
    x
}

const fn private(mut x: Entry) -> Entry {
    x.private_dir = true;
    x
}

const fn mode(mut x: Entry, m: u32) -> Entry {
    x.mode = m;
    x
}

const fn root_held(mut x: Entry) -> Entry {
    x.root_held = true;
    x.mode = 0o700;
    x
}

/// THE CATALOGUE — where AO's secrets are (docs/md/secrets-today.md §1–§3,
/// op/ao specs/install/node-secrets.yaml's `kind: secret` entries), read
/// from the code that writes and reads them. A new secret file a family
/// reads is added here.
pub(crate) const CATALOGUE: &[Entry] = &[
    // §1 AO's own keys
    req(e("session-key", "ao-key", "user", Root::Data, "ao/session.key")),
    req(e("access-key", "ao-key", "clap", Root::Data, "ao/access.key")),
    e("ctpl-jwt-secret", "ao-key", "ctpl", Root::Data, "ctpl/jwt.secret"),
    e("estate-node-key", "ao-key", "vvft", Root::Estate, "node.key"),
    private(e("service-key", "service-key", "user", Root::Data, "ao/service/<name>.key")),
    e("client-ca-key", "tls-key", "cert", Root::Data, "ao/tls/client-ca.key"),
    e("fgui-tls-key", "tls-key", "fgui", Root::Data, "<family>/fgui/tls/self.key"),
    private(e("idp-client-secret", "idp-client", "user", Root::Home, "config/secrets/keycloak/<client>")),
    private(e("idp-secret", "idp-client", "user", Root::Home, "config/secrets/<name>")),
    // the families' platform credentials (node-secrets.yaml, kind secret)
    e("access-env", "platform-credential", "ao", Root::Home, "config/ao/access.env"),
    mode(e("licence", "platform-credential", "sdlc", Root::Home, "config/ao/licence.toml"), 0o640),
    e("ai-host-keys", "platform-credential", "fgui", Root::Home, "config/ai/keys.env"),
    e("ai-account-keys", "platform-credential", "fgui", Root::Home, "config/ai/users/<account>/keys.env"),
    e("wfen-api-keys", "platform-credential", "wfen", Root::Home, "config/wfen/api-keys.json"),
    e("wlen-ibm-key", "platform-credential", "wlen", Root::Home, "config/wlen/ibm.key"),
    e("migr-automic", "platform-credential", "migr", Root::Home, "config/migr/automic.env"),
    e("migr-db-env", "platform-credential", "migr", Root::Home, "config/migr/<name>-test.env"),
    e("ntfr-smtp", "platform-credential", "ntfr", Root::Home, "config/ntfr/smtp.secret"),
    e("moni-watch", "platform-credential", "moni", Root::Home, "config/moni/watch.env"),
    e("obsv-alert", "platform-credential", "obsv", Root::Home, "config/obsv/alert.env"),
    e("docs-confluence", "platform-credential", "docs", Root::Home, "config/docs/confluence.env"),
    e("docs-wikijs-key", "platform-credential", "docs", Root::Home, "config/docs/wikijs/api-key.txt"),
    e("docs-env", "platform-credential", "docs", Root::Home, "config/docs/docs.env"),
    e("disc-pass", "platform-credential", "disc", Root::Home, "config/disc/<name>.pass"),
    e("snap-pass", "platform-credential", "snap", Root::Home, "config/snap/<name>.pass"),
    e("uasm-env", "platform-credential", "uasm", Root::Home, "config/uasm/uasm.env"),
    e("vcft-credentials", "platform-credential", "vcft", Root::Home, "config/vcft/credentials/<name>"),
    e("vvft-credentials", "platform-credential", "vvft", Root::Home, "config/vvft/credentials/<name>"),
    e("vvft-estate-credentials", "platform-credential", "vvft", Root::Estate, "vvft/credentials/<name>"),
    e("openbao-logins", "platform-credential", "safe", Root::Home, "config/secrets/openbao/<name>-id"),
    e("openbao-backup-key", "platform-credential", "safe", Root::Home, "config/secrets/openbao-backup.key"),
    // safe's development store (backend kind file)
    e("safe-dev-store", "safe-store", "safe", Root::Data, "state/safe/file/<backend>/<name>"),
    // §3 the node services — root's
    root_held(e("keycloak-node", "node-service", "user", Root::Abs, "/root/keycloak")),
    root_held(e("keycloak-cluster", "node-service", "user", Root::Abs, "/root/kc-cluster")),
    root_held(e("apps-db", "node-service", "docs", Root::Abs, "/root/apps-db")),
    root_held(e("pomerium-credstore", "node-service", "fgui", Root::Abs, "/etc/credstore/pomerium")),
    root_held(e("rustfs-access-key", "node-service", "pkmg", Root::Abs, "/etc/rustfs/access-key")),
    root_held(e("rustfs-secret-key", "node-service", "pkmg", Root::Abs, "/etc/rustfs/secret-key")),
    root_held(e("openbao-shares", "node-service", "safe", Root::Abs, "/root/openbao-init")),
    root_held(e("openbao-operator", "node-service", "safe", Root::Abs, "/root/openbao")),
    root_held(e("openbao-tls", "node-service", "safe", Root::Abs, "/etc/openbao.d/tls")),
];

/// THE NODE-SECRET CATALOGUE'S SECRETS (op/ao specs/install/node-secrets.yaml,
/// read through its shared schema `fndn_prim::fleet::NodeSecrets`): every
/// `kind: secret` entry whose path the built-in list above does not already
/// hold joins the catalogue as a platform credential — so a secret file the
/// node catalogue gains is checked here without a release of safe. Found at
/// `$AO_AO_ROOT`, `$AO_HOME/ao`, or the fleet of `$AO_FLEET_ROOT`; none →
/// the built-in list alone. Read once per process.
pub(crate) fn node_catalogue(home: &Path) -> &'static [Entry] {
    static C: std::sync::OnceLock<Vec<Entry>> = std::sync::OnceLock::new();
    C.get_or_init(|| {
        let rel = fndn_prim::fleet::NodeSecrets::REL;
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(r) = std::env::var_os("AO_AO_ROOT").filter(|r| !r.is_empty()) {
            candidates.push(PathBuf::from(r).join(rel));
        }
        candidates.push(home.join("ao").join(rel));
        if let Some(f) = std::env::var_os("AO_FLEET_ROOT").filter(|f| !f.is_empty()) {
            candidates.push(PathBuf::from(f).join("op/ao").join(rel));
        }
        let Some(n) = candidates.iter().find_map(|c| fndn_prim::fleet::NodeSecrets::read(&fndn_prim::read::Source::Path(c.clone()), &fndn_prim::read::Opts::default()).ok().flatten()) else {
            return Vec::new();
        };
        node_entries(&n)
    })
}

/// The node catalogue's secrets the built-in list does not hold (by path).
pub(crate) fn node_entries(n: &fndn_prim::fleet::NodeSecrets) -> Vec<Entry> {
    let leak = |s: &str| -> &'static str { Box::leak(s.to_string().into_boxed_str()) };
    n.secrets()
        .filter(|x| !CATALOGUE.iter().any(|c| c.path == x.path))
        .map(|x| Entry {
            id: leak(&x.id),
            kind: "platform-credential",
            family: leak(&x.family),
            root: match x.root {
                fndn_prim::fleet::Root::Home => Root::Home,
                fndn_prim::fleet::Root::Data => Root::Data,
            },
            path: leak(&x.path),
            mode: x.mode_bits().unwrap_or(0o600),
            required: x.required,
            private_dir: false,
            root_held: false,
        })
        .collect()
}

/// The kinds, in the order the help names them.
pub(crate) const KINDS: &[&str] =
    &["ao-key", "service-key", "tls-key", "idp-client", "platform-credential", "connection-field", "wfen-credential", "safe-store", "node-service"];

/// The checks.
pub(crate) const CHECKS: &[&str] = &["ok", "too open", "missing", "dangling reference", "root-held (not readable by AO)", "not checked"];

/// One row — names, places and metadata; never a value.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct Row {
    pub name: String,
    pub kind: String,
    /// the path, or the reference as written (`client_secret_file → /…`)
    #[serde(rename = "where")]
    pub where_: String,
    /// plain · env · vault · bao · file · <the backend's kind>
    pub backend: String,
    /// `owner:mode` (`bs29:0600`); empty when it could not be stat-ed
    pub owner_mode: String,
    /// the mtime (RFC 3339), empty when unknown
    pub changed: String,
    pub used_by: String,
    pub check: String,
    /// the newest audit event of this reference (RFC 3339), empty = none recorded
    pub last_access: String,
    /// node · estate
    pub scope: String,
    /// why the check is what it is, where that is not obvious
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// too open, missing or dangling: the GUI's warning state
    pub warn: bool,
    /// a reference's file, resolved (folding a reference into its file's row)
    #[serde(skip)]
    pub target: String,
}

/// Where the inventory looks.
pub(crate) struct Places {
    pub home: PathBuf,
    pub data: PathBuf,
    /// the estate store, when the estate has one
    pub estate: Option<PathBuf>,
    /// safe's configuration (backends.yaml)
    pub config_dir: PathBuf,
}

impl Places {
    fn root(&self, r: Root) -> Option<PathBuf> {
        match r {
            Root::Home => Some(self.home.clone()),
            Root::Data => Some(self.data.clone()),
            Root::Estate => self.estate.clone(),
            Root::Abs => Some(PathBuf::from("/")),
        }
    }
}

/// THE ESTATE STORE as vvft finds it (op/vvft `estate::store`): the
/// setting `AO_ESTATE_STORE` (`none` = no store), else the store this node
/// was written into (`$AO_DATA/vvft/estate-store`), else the node's own tree
/// `$AO_DATA/estate`, else `$AO_DATA/cephfs/estate` — the first that is there.
pub(crate) fn estate_store(data: &Path, setting: Option<String>) -> Option<PathBuf> {
    let set = setting.map(|v| v.trim().to_string()).unwrap_or_default();
    if set == "none" {
        return None;
    }
    if !set.is_empty() {
        return Some(PathBuf::from(set));
    }
    if let Some(noted) = std::fs::read_to_string(data.join("vvft").join("estate-store")).ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()) {
        return Some(PathBuf::from(noted));
    }
    // the node's own tree (`aoex ao serve store` keeps it), else a shared file system's
    [data.join("estate"), data.join("cephfs").join("estate")].into_iter().find(|d| d.is_dir())
}

// ── stat, owner, mode ───────────────────────────────────────────────

/// What a stat said.
enum Stat {
    There { uid: u32, mode: u32, mtime: i64, dir: bool },
    Absent,
    /// not stat-able by this account (a directory on the way is closed)
    Closed,
}

fn stat(p: &Path) -> Stat {
    // metadata follows a symbolic link: a link to nowhere is absent
    match std::fs::metadata(p) {
        Ok(m) => Stat::There { uid: m.uid(), mode: m.mode() & 0o7777, mtime: m.mtime(), dir: m.is_dir() },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Stat::Absent,
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => Stat::Absent,
        Err(_) => Stat::Closed,
    }
}

struct Owners(HashMap<u32, String>);

impl Owners {
    fn name(&mut self, uid: u32) -> String {
        self.0
            .entry(uid)
            .or_insert_with(|| crate::ops::passwd_name(uid).unwrap_or_else(|| uid.to_string()))
            .clone()
    }
}

/// A mode with a bit beyond `allowed` is too open.
pub(crate) fn too_open(mode: u32, allowed: u32) -> bool {
    mode & 0o777 & !allowed != 0
}

// ── the catalogue's paths ───────────────────────────────────────────

/// Does `name` match one pattern segment (at most one `<x>` in it)?
/// Returns the placeholder's value (the literal segment: itself).
fn segment_match(seg: &str, name: &str) -> Option<String> {
    match (seg.find('<'), seg.find('>')) {
        (Some(a), Some(b)) if a < b => {
            let (pre, post) = (&seg[..a], &seg[b + 1..]);
            let mid = name.strip_prefix(pre)?.strip_suffix(post)?;
            (!mid.is_empty()).then(|| mid.to_string())
        }
        _ => (seg == name).then(|| name.to_string()),
    }
}

/// The files a pattern names under `root`: (path, the placeholders' values).
/// Directories are listed (names only); hidden names (a key written beside
/// and renamed) are left out.
fn expand(root: &Path, pattern: &str, want_dir: bool) -> Vec<(PathBuf, Vec<String>)> {
    let segs: Vec<&str> = pattern.trim_start_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    let mut at: Vec<(PathBuf, Vec<String>)> = vec![(root.to_path_buf(), vec![])];
    for (i, seg) in segs.iter().enumerate() {
        let last = i + 1 == segs.len();
        let mut next = Vec::new();
        for (dir, caps) in at {
            if !seg.contains('<') {
                next.push((dir.join(seg), caps));
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            let mut names: Vec<String> = rd.filter_map(|e| e.ok()).filter_map(|e| e.file_name().to_str().map(str::to_string)).filter(|n| !n.starts_with('.')).collect();
            names.sort();
            for n in names {
                if let Some(v) = segment_match(seg, &n) {
                    let p = dir.join(&n);
                    // a placeholder in the middle is a directory; the last one a file (or a directory when one is wanted)
                    let is_dir = p.is_dir();
                    if (!last && !is_dir) || (last && is_dir != want_dir) {
                        continue;
                    }
                    let mut c = caps.clone();
                    c.push(v);
                    next.push((p, c));
                }
            }
        }
        at = next;
    }
    at
}

// ── the rows ────────────────────────────────────────────────────────

struct Ctx<'a> {
    places: &'a Places,
    owners: Owners,
    /// canonical reference → the newest audit event
    accesses: HashMap<String, String>,
    backends: Option<Backends>,
    env: &'a dyn Fn(&str) -> Option<String>,
}

fn plain_ref(p: &Path) -> String {
    format!("{}plain/{}", safe_core::reference::SCHEME, p.display().to_string().trim_start_matches('/'))
}

impl Ctx<'_> {
    /// A file row's owner:mode, changed and check from one stat.
    fn file_facts(&mut self, p: &Path, allowed: u32, private_dir: bool) -> (String, String, Option<&'static str>, String) {
        match stat(p) {
            Stat::There { uid, mode, mtime, dir } => {
                let allowed = if dir { 0o700 } else { allowed };
                let om = format!("{}:{:04o}", self.owners.name(uid), mode);
                let mut check = None;
                let mut note = String::new();
                if too_open(mode, allowed) {
                    check = Some("too open");
                    note = format!("mode {mode:04o} is wider than {allowed:04o}");
                } else if private_dir {
                    if let Some(parent) = p.parent() {
                        if let Stat::There { mode: dm, .. } = stat(parent) {
                            if too_open(dm, 0o700) {
                                check = Some("too open");
                                note = format!("its directory {} is {dm:04o}, wider than 0700", parent.display());
                            }
                        }
                    }
                }
                (om, safe_audit::rfc3339(mtime), check.or(Some("ok")), note)
            }
            Stat::Absent => (String::new(), String::new(), None, String::new()),
            Stat::Closed => (String::new(), String::new(), Some("not checked"), "not stat-able by this account".into()),
        }
    }

    fn last_access(&self, canonical: &str) -> String {
        self.accesses.get(canonical).cloned().unwrap_or_default()
    }

    /// The kind of a backend id: plain · env · vault · bao · file · …
    fn backend_kind(&self, r: &SecretRef) -> Result<String, String> {
        match r.form() {
            RefForm::Env => return Ok("env".into()),
            RefForm::File => return Ok("plain".into()),
            RefForm::Vault => return Ok("vault".into()),
            RefForm::Safe => {}
        }
        if matches!(r.backend(), "env" | "plain") {
            return Ok(r.backend().into());
        }
        let Some(b) = &self.backends else { return Err(format!("the backend `{}` — no backends.yaml could be read", r.backend())) };
        match b.resolve(r.backend()) {
            Ok(x) if x.kind == "vault-kv" => Ok("vault".into()),
            Ok(x) => Ok(x.kind),
            Err(_) => Err(format!("no backend `{}` is configured", r.backend())),
        }
    }

    /// The row of one reference (as written in a configuration file). A
    /// relative file path is relative to `base` (the file it is written in).
    fn reference_row(&mut self, name: String, kind: &str, used_by: &str, written: &str, form: &str, base: &Path) -> Row {
        let mut row = Row {
            name,
            kind: kind.into(),
            where_: written.to_string(),
            backend: String::new(),
            owner_mode: String::new(),
            changed: String::new(),
            used_by: used_by.into(),
            check: String::new(),
            last_access: String::new(),
            // the configuration files that hold references are this node's
            scope: "node".into(),
            note: String::new(),
            warn: false,
            target: String::new(),
        };
        // a `<field>_file`'s value is a path, an `<field>_env`'s a variable name
        let input = match form {
            "file" => {
                let v = written.trim();
                let v = v.strip_prefix("file:").unwrap_or(v);
                let p = if Path::new(v).is_absolute() { PathBuf::from(v) } else { base.join(v) };
                format!("file:{}", p.display())
            }
            "env" => format!("env:{}", written.trim().trim_start_matches("env:")),
            _ => {
                let v = written.trim();
                // fndn's key-provider spelling of a file
                match v.strip_prefix("keyfile:") {
                    Some(p) => format!("file:{p}"),
                    None => v.to_string(),
                }
            }
        };
        let r = match SecretRef::parse_any(&input) {
            Ok(r) => r,
            Err(e) => {
                row.backend = "?".into();
                row.check = "dangling reference".into();
                row.note = format!("not a reference: {e}");
                row.warn = true;
                return row;
            }
        };
        row.last_access = self.last_access(&r.canonical());
        match self.backend_kind(&r) {
            Err(why) => {
                row.backend = r.backend().into();
                row.check = "dangling reference".into();
                row.note = why;
            }
            Ok(k) if k == "plain" => {
                row.backend = k;
                let p = r.file_path();
                row.target = p.display().to_string();
                let (om, changed, check, note) = self.file_facts(&p, 0o600, false);
                row.owner_mode = om;
                row.changed = changed;
                match check {
                    Some(c) => {
                        row.check = c.into();
                        row.note = note;
                    }
                    None => {
                        row.check = "dangling reference".into();
                        row.note = format!("{} is not there", p.display());
                    }
                }
                if row.last_access.is_empty() {
                    row.last_access = self.last_access(&plain_ref(&p));
                }
            }
            Ok(k) if k == "env" => {
                row.backend = k;
                if (self.env)(r.path()).is_some_and(|v| !v.is_empty()) {
                    row.check = "ok".into();
                    row.note = format!("{} is set in this environment", r.path());
                } else {
                    row.check = "not checked".into();
                    row.note = format!("{} is a variable of the services' environment, not set in this shell", r.path());
                }
            }
            Ok(k) => {
                row.backend = k;
                row.check = "not checked".into();
                row.note = format!("a reference into the store `{}` — the inventory asks no backend", r.backend());
            }
        }
        row.warn = is_warning(&row.check);
        row
    }
}

fn is_warning(check: &str) -> bool {
    matches!(check, "too open" | "missing" | "dangling reference")
}

/// The catalogue's rows.
fn catalogue_rows(cx: &mut Ctx) -> Vec<Row> {
    let mut rows = Vec::new();
    let node = node_catalogue(&cx.places.home);
    for en in CATALOGUE.iter().chain(node.iter()) {
        let Some(root) = cx.places.root(en.root) else { continue };
        let scope = if en.root == Root::Estate { "estate" } else { "node" };
        if en.root_held {
            let p = PathBuf::from(en.path);
            let (om, changed, note, check) = match stat(&p) {
                Stat::There { uid, mode, mtime, dir } => {
                    let allowed = if dir { 0o700 } else { 0o600 };
                    let open = too_open(mode, allowed);
                    let om = format!("{}:{:04o}", cx.owners.name(uid), mode);
                    let note = if open { format!("mode {mode:04o} is wider than {allowed:04o}") } else { String::new() };
                    (om, safe_audit::rfc3339(mtime), note, if open { "too open" } else { "root-held (not readable by AO)" })
                }
                Stat::Absent => (String::new(), String::new(), "not on this node".to_string(), "root-held (not readable by AO)"),
                Stat::Closed => (String::new(), String::new(), "a directory on the way is closed to this account".to_string(), "root-held (not readable by AO)"),
            };
            rows.push(Row {
                name: en.id.into(),
                kind: en.kind.into(),
                where_: en.path.into(),
                backend: "plain".into(),
                owner_mode: om,
                changed,
                used_by: en.family.into(),
                check: check.into(),
                last_access: String::new(),
                scope: scope.into(),
                note,
                warn: is_warning(check),
                target: String::new(),
            });
            continue;
        }
        let backend = if en.kind == "safe-store" { "file" } else { "plain" };
        let found = expand(&root, en.path, false);
        if !en.path.contains('<') {
            let p = root.join(en.path);
            let (om, changed, check, note) = cx.file_facts(&p, en.mode, en.private_dir);
            let (check, note) = match check {
                Some(c) => (c, note),
                // absent: required and its root there = missing; else not listed
                None if en.required && root.is_dir() => ("missing", format!("{} is not there", p.display())),
                None => continue,
            };
            let last_access = cx.last_access(&plain_ref(&p));
            rows.push(Row {
                name: en.id.into(),
                kind: en.kind.into(),
                where_: p.display().to_string(),
                backend: backend.into(),
                owner_mode: om,
                changed,
                used_by: en.family.into(),
                check: check.into(),
                last_access,
                scope: scope.into(),
                note,
                warn: is_warning(check),
                target: String::new(),
            });
            continue;
        }
        for (p, caps) in found {
            let (om, changed, check, note) = cx.file_facts(&p, en.mode, en.private_dir);
            let Some(check) = check else { continue };
            // the safe store's references are safe://<backend>/<path>
            let last_access = if en.kind == "safe-store" {
                let canon = format!("{}{}", safe_core::reference::SCHEME, caps.join("/"));
                cx.last_access(&canon)
            } else {
                cx.last_access(&plain_ref(&p))
            };
            rows.push(Row {
                name: format!("{}/{}", en.id, caps.join("/")),
                kind: en.kind.into(),
                where_: p.display().to_string(),
                backend: backend.into(),
                owner_mode: om,
                changed,
                used_by: en.family.into(),
                check: check.into(),
                last_access,
                scope: scope.into(),
                note,
                warn: is_warning(check),
                target: String::new(),
            });
        }
    }
    rows
}

/// The secret-like names: the fleet's one rule (fndn_prim::secret::is_secret_name,
/// prvd-conn's `is_secret_like` too) — a `<base>_file` or `<base>_env` counts
/// when its base is one; a `<base>_ref` always does. The inventory adds the
/// word `key` (a `tls_key_file`, an `ssh_key_env` is a key's reference too).
pub(crate) fn secret_like(base: &str) -> bool {
    let k = fndn_prim::secret::normalise_name(base);
    fndn_prim::secret::is_secret_name(&k) || k == "key" || k.ends_with("_key")
}

/// The reference fields of one YAML document: (dotted key, field form, value).
fn reference_fields(v: &serde_yaml::Value, at: &str, out: &mut Vec<(String, &'static str, String)>) {
    match v {
        serde_yaml::Value::Mapping(m) => {
            for (k, val) in m {
                let Some(k) = k.as_str() else { continue };
                let key = if at.is_empty() { k.to_string() } else { format!("{at}.{k}") };
                if let Some(s) = val.as_str() {
                    let lk = k.to_ascii_lowercase();
                    let form = if let Some(b) = lk.strip_suffix("_ref") {
                        (!b.is_empty()).then_some("ref")
                    } else if let Some(b) = lk.strip_suffix("_file") {
                        secret_like(b).then_some("file")
                    } else if let Some(b) = lk.strip_suffix("_env") {
                        secret_like(b).then_some("env")
                    } else {
                        None
                    };
                    if let (Some(f), false) = (form, s.trim().is_empty()) {
                        out.push((key, f, s.to_string()));
                    }
                } else {
                    reference_fields(val, &key, out);
                }
            }
        }
        serde_yaml::Value::Sequence(s) => {
            for (i, x) in s.iter().enumerate() {
                reference_fields(x, &format!("{at}[{i}]"), out);
            }
        }
        _ => {}
    }
}

fn yaml_of(p: &Path) -> Option<serde_yaml::Value> {
    serde_yaml::from_str(&std::fs::read_to_string(p).ok()?).ok()
}

/// The YAML files directly in `dir`, sorted.
fn yaml_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|r| r.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file() && matches!(p.extension().and_then(|e| e.to_str()), Some("yaml" | "yml"))).collect())
        .unwrap_or_default();
    v.sort();
    v
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).map(|r| r.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_dir()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn stem(p: &Path) -> String {
    p.file_stem().and_then(|s| s.to_str()).unwrap_or("?").to_string()
}

/// The rows of the configuration files that hold references: the
/// connection files (shared and per family), the wfen credentials, the
/// identity file.
fn reference_rows(cx: &mut Ctx) -> Vec<Row> {
    let home = cx.places.home.clone();
    let config = home.join("config");
    let mut rows = Vec::new();
    // the connection files: config/connections/<type>/<name>.yaml and config/<family>/connections/<type>/<name>.yaml
    let mut conn_dirs: Vec<(PathBuf, String)> = vec![(config.join("connections"), "prvd".into())];
    for fam in subdirs(&config) {
        let f = stem(&fam);
        if f != "connections" && fam.join("connections").is_dir() {
            conn_dirs.push((fam.join("connections"), f));
        }
    }
    for (dir, family) in conn_dirs {
        for ty in subdirs(&dir) {
            for file in yaml_files(&ty) {
                let Some(doc) = yaml_of(&file) else { continue };
                let mut fields = Vec::new();
                reference_fields(&doc, "", &mut fields);
                for (key, form, value) in fields {
                    let name = format!("{}/{}.{}", stem(&ty), stem(&file), key);
                    let base = file.parent().unwrap_or(&ty).to_path_buf();
                    let mut r = cx.reference_row(name, "connection-field", &family, &value, form, &base);
                    r.where_ = format!("{} {key} → {value}", file.display());
                    rows.push(r);
                }
            }
        }
    }
    // the wfen credentials: config/wfen/credentials/<name>.yaml, `ref:`
    for file in yaml_files(&config.join("wfen").join("credentials")) {
        let Some(doc) = yaml_of(&file) else { continue };
        let name = doc.get("name").and_then(|n| n.as_str()).map(str::to_string).unwrap_or_else(|| stem(&file));
        match doc.get("ref").and_then(|r| r.as_str()) {
            Some(value) => {
                let base = file.parent().unwrap_or(&config).to_path_buf();
                let mut r = cx.reference_row(name, "wfen-credential", "wfen", value, "ref", &base);
                r.where_ = format!("{} ref → {value}", file.display());
                rows.push(r);
            }
            None => rows.push(Row {
                name,
                kind: "wfen-credential".into(),
                where_: file.display().to_string(),
                backend: "?".into(),
                owner_mode: String::new(),
                changed: String::new(),
                used_by: "wfen".into(),
                check: "dangling reference".into(),
                last_access: String::new(),
                scope: "node".into(),
                note: "the credential names no `ref:`".into(),
                warn: true,
                target: String::new(),
            }),
        }
    }
    // the identity file: client_secret_file, admin_client_secret_file, …
    let identity = config.join("identity.yaml");
    if let Some(doc) = yaml_of(&identity) {
        let mut fields = Vec::new();
        reference_fields(&doc, "", &mut fields);
        for (key, form, value) in fields {
            let mut r = cx.reference_row(format!("identity.{key}"), "idp-client", "user", &value, form, &config);
            r.where_ = format!("{} {key} → {value}", identity.display());
            rows.push(r);
        }
    }
    rows
}

/// THE INVENTORY: the catalogue's rows, then the references' (a reference
/// whose file is a catalogue row already is folded into that row's note).
pub(crate) fn inventory(places: &Places, env: &dyn Fn(&str) -> Option<String>) -> (Vec<Row>, Vec<String>) {
    let mut notes = Vec::new();
    let mut accesses: HashMap<String, String> = HashMap::new();
    match safe_audit::read(&places.data) {
        Ok((events, breaks)) => {
            if !breaks.is_empty() {
                notes.push(format!("the audit's hash chain is broken at line(s) {breaks:?} — the last accesses may be incomplete"));
            }
            for ev in events {
                let slot = accesses.entry(ev.reference.clone()).or_default();
                if ev.ts > *slot {
                    *slot = ev.ts.clone();
                }
            }
        }
        Err(e) => notes.push(format!("the audit could not be read: {e}")),
    }
    let backends = Backends::load(&places.config_dir, Some(&places.home)).ok();
    let mut cx = Ctx { places, owners: Owners(HashMap::new()), accesses, backends, env };
    let mut rows = catalogue_rows(&mut cx);
    for r in reference_rows(&mut cx) {
        // a reference to a listed file: one row, the reference in its note
        if !r.target.is_empty() {
            if let Some(x) = rows.iter_mut().find(|x| x.scope == "node" && x.where_ == r.target) {
                let by = r.where_.rsplit_once(" → ").map(|(a, _)| a.to_string()).unwrap_or_default();
                x.note = if x.note.is_empty() { format!("referenced by {by}") } else { format!("{}; referenced by {by}", x.note) };
                continue;
            }
        }
        rows.push(r);
    }
    for (root, p) in [("AO_HOME", &places.home), ("AO_DATA", &places.data)] {
        if !p.is_dir() {
            notes.push(format!("{root} {} is not there", p.display()));
        }
    }
    (rows, notes)
}

/// The filters: `--kind`, `--check` (`too-open` = `too open`; `root-held`
/// = the root-held check), `--family`.
pub(crate) fn filter(rows: Vec<Row>, kind: Option<&str>, check: Option<&str>, family: Option<&str>) -> Vec<Row> {
    let norm = |c: &str| c.trim().to_ascii_lowercase().replace('-', " ");
    let check = check.map(norm).filter(|c| !c.is_empty());
    rows.into_iter()
        .filter(|r| kind.is_none_or(|k| k.is_empty() || r.kind == k))
        .filter(|r| family.is_none_or(|f| f.is_empty() || r.used_by == f))
        .filter(|r| {
            check.as_deref().is_none_or(|c| {
                let rc = norm(&r.check);
                rc == c || (c == "dangling" && rc == "dangling reference") || (c == "root held" && rc.starts_with("root held"))
            })
        })
        .collect()
}

/// Is a filter value one of the vocabulary? (an unknown one is a mistake, exit 2)
pub(crate) fn check_filters(kind: Option<&str>, check: Option<&str>) -> Result<(), String> {
    if let Some(k) = kind.filter(|k| !k.is_empty()) {
        if !KINDS.contains(&k) {
            return Err(format!("--kind {k}: one of {}", KINDS.join(" · ")));
        }
    }
    if let Some(c) = check.filter(|c| !c.is_empty()) {
        let n = c.trim().to_ascii_lowercase().replace('-', " ");
        let ok = CHECKS.iter().any(|x| x.replace('-', " ") == n) || n == "dangling" || n == "root held";
        if !ok {
            return Err(format!("--check {c}: one of ok · too-open · missing · dangling · root-held · not-checked"));
        }
    }
    Ok(())
}

fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: gethostname writes at most len bytes into the buffer.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return String::new();
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// The answer as JSON.
pub(crate) fn as_json(places: &Places, rows: &[Row], notes: &[String], total: usize) -> Value {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for r in rows {
        *counts.entry(r.check.as_str()).or_default() += 1;
    }
    json!({
        "node": hostname(),
        "home": places.home,
        "data": places.data,
        "estate_store": places.estate,
        "secrets": rows,
        "shown": rows.len(),
        "total": total,
        "counts": counts,
        "warnings": rows.iter().filter(|r| r.warn).count(),
        "notes": notes,
    })
}

/// The answer as a table.
pub(crate) fn print_table(rows: &[Row], notes: &[String], total: usize) {
    let cols = ["NAME", "KIND", "WHERE", "BACKEND", "OWNER:MODE", "CHANGED", "USED BY", "CHECK", "LAST ACCESS"];
    let cells: Vec<[String; 9]> = rows
        .iter()
        .map(|r| {
            [
                r.name.clone(),
                r.kind.clone(),
                r.where_.clone(),
                r.backend.clone(),
                if r.owner_mode.is_empty() { "—".into() } else { r.owner_mode.clone() },
                if r.changed.is_empty() { "—".into() } else { r.changed.clone() },
                r.used_by.clone(),
                r.check.clone(),
                if r.last_access.is_empty() { "—".into() } else { r.last_access.clone() },
            ]
        })
        .collect();
    let mut w: Vec<usize> = cols.iter().map(|c| c.chars().count()).collect();
    for c in &cells {
        for (i, x) in c.iter().enumerate() {
            w[i] = w[i].max(x.chars().count());
        }
    }
    let line = |c: &[String]| {
        let mut s = String::new();
        for (i, x) in c.iter().enumerate() {
            if i + 1 == c.len() {
                s.push_str(x);
            } else {
                s.push_str(&format!("{x:<width$}  ", width = w[i]));
            }
        }
        s
    };
    println!("{}", line(&cols.iter().map(|c| c.to_string()).collect::<Vec<_>>()));
    for c in &cells {
        println!("{}", line(c));
    }
    let warn = rows.iter().filter(|r| r.warn).count();
    println!("{} of {} secret(s){}", rows.len(), total, if warn > 0 { format!(" · {warn} to look at (too open, missing, dangling)") } else { String::new() });
    for n in notes {
        println!("note: {n}");
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn the_node_catalogue_adds_the_secrets_the_built_in_list_misses() {
        let n = fndn_prim::fleet::NodeSecrets::parse(
            "entries:\n- {id: keycloak-connection, family: user, path: config/connections/keycloak/<name>.yaml, kind: secret, mode: '0600'}\n- {id: wfen-credentials, family: wfen, path: config/wfen/credentials/<name>.yaml, kind: secret, mode: '0600'}\n- {id: access-env, family: ao, path: config/ao/access.env, kind: secret, mode: '0600'}\n- {id: ao-env, family: ao, path: config/ao.env, kind: config, mode: '0644'}\n",
        )
        .unwrap();
        let ids: Vec<&str> = node_entries(&n).iter().map(|e| e.id).collect();
        assert_eq!(ids, ["keycloak-connection", "wfen-credentials"], "the built-in access-env stays one row; a config file is no secret");
        // the real catalogue, when this checkout sits in a fleet
        let real = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3).map(|f| f.join("op/ao").join(fndn_prim::fleet::NodeSecrets::REL));
        if let Some(t) = real.and_then(|p| std::fs::read_to_string(p).ok()) {
            let ids: Vec<&str> = node_entries(&fndn_prim::fleet::NodeSecrets::parse(&t).unwrap()).iter().map(|e| e.id).collect();
            assert!(ids.contains(&"keycloak-connection") && ids.contains(&"wfen-credentials"), "{ids:?}");
        }
    }

    use super::*;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    fn put(p: &Path, mode: u32) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"SECRET-VALUE-NEVER-SHOWN").unwrap();
        fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
    }

    fn dir(p: &Path, mode: u32) {
        fs::create_dir_all(p).unwrap();
        fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
    }

    fn text(p: &Path, t: &str) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, t).unwrap();
    }

    /// A fake tree: every kind, every check state. Secret files are mode
    /// 0000 where they should be `ok` — the inventory must list them
    /// without opening them (an open would fail, the value never read).
    fn tree() -> (tempfile::TempDir, Places) {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("home");
        let data = d.path().join("data");
        let estate = d.path().join("estate");
        // ao-key: session ok (0000), access missing (required); ctpl too open
        put(&data.join("ao/session.key"), 0o000);
        put(&data.join("ctpl/jwt.secret"), 0o644);
        put(&estate.join("node.key"), 0o400);
        // service keys in a private directory; one hidden temp file left out
        dir(&data.join("ao/service"), 0o700);
        put(&data.join("ao/service/wfen.key"), 0o000);
        put(&data.join("ao/service/.review.key.tmp"), 0o600);
        // tls key
        put(&data.join("ao/tls/client-ca.key"), 0o600);
        put(&data.join("prot/fgui/tls/self.key"), 0o600);
        // idp client secrets: the keycloak directory too open (0755)
        dir(&home.join("config/secrets/keycloak"), 0o755);
        put(&home.join("config/secrets/keycloak/ao-fleet"), 0o600);
        // platform credentials: migr's test env matched by its pattern, licence 0640 allowed
        put(&home.join("config/migr/oracle-test.env"), 0o600);
        put(&home.join("config/ao/licence.toml"), 0o640);
        put(&home.join("config/disc/san01.pass"), 0o660);
        // safe's development store
        put(&data.join("state/safe/file/dev/app.cred"), 0o600);
        // a connection file with three references: a file that is there, a dangling file, an env
        put(&home.join("creds/ontap-prod.pw"), 0o000);
        text(
            &home.join("config/connections/ontap/prod.yaml"),
            &format!(
                "host: ontap.example\nuser: admin\npassword_file: {}\ntoken_file: missing.tok\napi_key_env: SAFE_INV_UNSET_X\nca_file: /etc/pki/ca.pem\n",
                home.join("creds/ontap-prod.pw").display()
            ),
        );
        // a family's own connection, a vault reference
        text(&home.join("config/prot/connections/vault/dev.yaml"), "address: https://vault.example\ntoken_ref: vault:dev/ao/token#value\n");
        // wfen credentials: an env set here, a safe:// to an unknown backend
        text(&home.join("config/wfen/credentials/db-loader.yaml"), "name: db-loader\nref: env:SAFE_INV_SET_X\n");
        text(&home.join("config/wfen/credentials/s3.yaml"), "name: s3\nref: safe://nosuch/kv/s3#key\n");
        // identity: the client secret file is the catalogue's keycloak row (folded)
        text(
            &home.join("config/identity.yaml"),
            &format!("providers:\n  - kind: keycloak\n    client_secret_file: {}\n", home.join("config/secrets/keycloak/ao-fleet").display()),
        );
        // safe's audit: one access of the session key's file
        let ev = safe_audit::Event {
            ts: "2026-11-20T10:00:00Z".into(),
            principal: "bs29".into(),
            assurance: "aal1".into(),
            channel: "cli".into(),
            reason: "test".into(),
            reference: plain_ref(&data.join("ao/session.key")),
            backend: "plain".into(),
            operation: "probe".into(),
            result: "ok".into(),
            ..Default::default()
        };
        safe_audit::emit(&data, ev).unwrap();
        let config_dir = home.join("config/safe");
        fs::create_dir_all(&config_dir).unwrap();
        let places = Places { home, data, estate: Some(estate), config_dir };
        (d, places)
    }

    fn env(k: &str) -> Option<String> {
        (k == "SAFE_INV_SET_X").then(|| "x".into())
    }

    fn row<'a>(rows: &'a [Row], name: &str) -> &'a Row {
        rows.iter().find(|r| r.name == name).unwrap_or_else(|| panic!("no row {name}: {:#?}", rows.iter().map(|r| &r.name).collect::<Vec<_>>()))
    }

    #[test]
    fn list_secrets_inventory_has_every_kind_and_every_check_state() {
        let (_d, p) = tree();
        let (rows, _notes) = inventory(&p, &env);
        assert_eq!(row(&rows, "session-key").check, "ok");
        assert!(row(&rows, "session-key").owner_mode.ends_with(":0000"));
        assert_eq!(row(&rows, "session-key").last_access, "2026-11-20T10:00:00Z");
        assert_eq!(row(&rows, "access-key").check, "missing");
        assert!(row(&rows, "access-key").warn);
        assert_eq!(row(&rows, "ctpl-jwt-secret").check, "too open");
        assert_eq!(row(&rows, "estate-node-key").scope, "estate");
        assert_eq!(row(&rows, "estate-node-key").check, "ok");
        assert_eq!(row(&rows, "service-key/wfen").kind, "service-key");
        assert!(!rows.iter().any(|r| r.name.contains("review")), "a hidden temp file is no secret");
        assert_eq!(row(&rows, "client-ca-key").kind, "tls-key");
        assert_eq!(row(&rows, "fgui-tls-key/prot").check, "ok");
        let kc = row(&rows, "idp-client-secret/ao-fleet");
        assert_eq!(kc.check, "too open", "its directory is 0755");
        assert!(kc.note.contains("referenced by"), "the identity reference folded in: {}", kc.note);
        assert!(!rows.iter().any(|r| r.name.starts_with("identity.")), "folded, not a second row");
        assert_eq!(row(&rows, "migr-db-env/oracle").check, "ok");
        assert_eq!(row(&rows, "licence").check, "ok", "0640 is the licence's allowed mode");
        assert_eq!(row(&rows, "disc-pass/san01").check, "too open");
        assert_eq!(row(&rows, "safe-dev-store/dev/app.cred").backend, "file");
        let pw = row(&rows, "ontap/prod.password_file");
        assert_eq!((pw.kind.as_str(), pw.backend.as_str(), pw.check.as_str(), pw.used_by.as_str()), ("connection-field", "plain", "ok", "prvd"));
        let tok = row(&rows, "ontap/prod.token_file");
        assert_eq!(tok.check, "dangling reference");
        assert!(tok.warn && tok.note.contains("missing.tok"));
        assert_eq!(row(&rows, "ontap/prod.api_key_env").check, "not checked");
        assert!(!rows.iter().any(|r| r.name == "ontap/prod.ca_file"), "a CA file is no secret");
        let v = row(&rows, "vault/dev.token_ref");
        assert_eq!((v.backend.as_str(), v.check.as_str(), v.used_by.as_str()), ("vault", "not checked", "prot"));
        assert_eq!(row(&rows, "db-loader").check, "ok");
        assert_eq!(row(&rows, "db-loader").backend, "env");
        let s3 = row(&rows, "s3");
        assert_eq!((s3.kind.as_str(), s3.check.as_str()), ("wfen-credential", "dangling reference"));
        let nodes: Vec<&Row> = rows.iter().filter(|r| r.kind == "node-service").collect();
        assert_eq!(nodes.len(), CATALOGUE.iter().filter(|e| e.root_held).count(), "every node service is listed as declared");
        for k in KINDS {
            assert!(rows.iter().any(|r| r.kind == *k), "kind {k} listed");
        }
        for c in ["ok", "too open", "missing", "dangling reference", "not checked"] {
            assert!(rows.iter().any(|r| r.check == c), "check {c} reached");
        }
    }

    #[test]
    fn list_secrets_inventory_carries_no_value() {
        let (_d, p) = tree();
        let (rows, notes) = inventory(&p, &env);
        let out = as_json(&p, &rows, &notes, rows.len()).to_string();
        assert!(!out.contains("SECRET-VALUE-NEVER-SHOWN"));
        // never a size: no row carries a length
        assert!(!out.contains("\"size\"") && !out.contains("\"len"));
    }

    /// THE INVENTORY NEVER OPENS A SECRET FILE: inotify reports every open
    /// of a watched file (IN_OPEN, IN_ACCESS); the secret files of the tree
    /// are watched, the inventory runs, and not one event may arrive. The
    /// configuration files that hold references are read and not watched.
    #[test]
    fn list_secrets_inventory_never_opens_a_secret_file() {
        let (_d, p) = tree();
        let secrets = [
            p.data.join("ao/session.key"),
            p.data.join("ctpl/jwt.secret"),
            p.data.join("ao/service/wfen.key"),
            p.data.join("ao/tls/client-ca.key"),
            p.data.join("prot/fgui/tls/self.key"),
            p.home.join("config/secrets/keycloak/ao-fleet"),
            p.home.join("creds/ontap-prod.pw"),
            p.home.join("config/migr/oracle-test.env"),
            p.home.join("config/ao/licence.toml"),
            p.home.join("config/disc/san01.pass"),
            p.data.join("state/safe/file/dev/app.cred"),
            p.estate.clone().unwrap().join("node.key"),
        ];
        // the DIRECTORIES that hold them are watched (a watch on a 0000 file
        // needs read permission): an event names the file it is about, and a
        // directory's own open (its listing) carries IN_ISDIR
        // SAFETY: inotify on paths of this test's own tree; the descriptor is closed at the end.
        #[allow(unsafe_code)]
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "inotify");
        let mut dirs: HashMap<i32, PathBuf> = HashMap::new();
        for s in &secrets {
            let parent = s.parent().unwrap().to_path_buf();
            let c = std::ffi::CString::new(parent.display().to_string()).unwrap();
            #[allow(unsafe_code)]
            let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), libc::IN_OPEN | libc::IN_ACCESS) };
            assert!(wd >= 0, "watch {}", parent.display());
            dirs.insert(wd, parent);
        }
        let (rows, _) = inventory(&p, &env);
        assert!(rows.len() >= secrets.len());
        let opened = opened_files(fd, &dirs, &secrets);
        // THE CONTROL: the watch sees an open — one of the files opened here, after the inventory
        let control = p.data.join("ao/tls/client-ca.key");
        drop(fs::File::open(&control).unwrap());
        let seen = opened_files(fd, &dirs, &secrets);
        #[allow(unsafe_code)]
        unsafe {
            libc::close(fd);
        }
        assert_eq!(seen, vec![control.display().to_string()], "the control open is seen");
        assert!(opened.is_empty(), "secret files were opened: {opened:?}");
    }

    /// The watched secret files an inotify descriptor reports opened or read.
    fn opened_files(fd: i32, dirs: &HashMap<i32, PathBuf>, secrets: &[PathBuf]) -> Vec<String> {
        let mut buf = vec![0u8; 65536];
        #[allow(unsafe_code)]
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        let mut opened = Vec::new();
        let mut i = 0usize;
        let head = std::mem::size_of::<libc::inotify_event>();
        while n > 0 && i + head <= n as usize {
            // SAFETY: the kernel wrote whole events into the buffer, read unaligned
            #[allow(unsafe_code)]
            let ev: libc::inotify_event = unsafe { std::ptr::read_unaligned(buf[i..].as_ptr().cast()) };
            let name_bytes = &buf[i + head..i + head + ev.len as usize];
            let name = String::from_utf8_lossy(name_bytes).trim_end_matches('\0').to_string();
            if ev.mask & libc::IN_ISDIR == 0 && !name.is_empty() {
                let file = dirs[&ev.wd].join(&name);
                if secrets.contains(&file) {
                    opened.push(file.display().to_string());
                }
            }
            i += head + ev.len as usize;
        }
        opened.dedup();
        opened
    }

    #[test]
    fn list_secrets_inventory_lists_a_mode_0000_file() {
        // as root a 0000 file opens; for anyone else an open fails — the row is there either way
        let (_d, p) = tree();
        let (rows, _) = inventory(&p, &env);
        let s = row(&rows, "service-key/wfen");
        assert_eq!(s.check, "ok");
        assert!(s.owner_mode.ends_with(":0000") && !s.changed.is_empty());
    }

    #[test]
    fn list_secrets_inventory_filters_and_their_vocabulary() {
        let (_d, p) = tree();
        let (rows, _) = inventory(&p, &env);
        let open = filter(rows.clone(), None, Some("too-open"), None);
        assert!(!open.is_empty() && open.iter().all(|r| r.check == "too open"));
        let dangling = filter(rows.clone(), None, Some("dangling"), None);
        assert!(dangling.iter().all(|r| r.check == "dangling reference") && dangling.len() >= 2);
        let held = filter(rows.clone(), None, Some("root-held"), None);
        assert!(held.iter().all(|r| r.kind == "node-service"));
        let wfen = filter(rows.clone(), Some("wfen-credential"), None, Some("wfen"));
        assert_eq!(wfen.len(), 2);
        assert!(check_filters(Some("nonsense"), None).is_err());
        assert!(check_filters(None, Some("sort of")).is_err());
        assert!(check_filters(Some("tls-key"), Some("not-checked")).is_ok());
    }

    #[test]
    fn list_secrets_inventory_of_an_absent_root_says_so() {
        let d = tempfile::tempdir().unwrap();
        let p = Places { home: d.path().join("nohome"), data: d.path().join("nodata"), estate: None, config_dir: d.path().join("nohome/config/safe") };
        let (rows, notes) = inventory(&p, &|_| None);
        assert!(rows.iter().all(|r| r.kind == "node-service"), "only the declared node services: {rows:#?}");
        assert!(notes.iter().any(|n| n.contains("AO_DATA")) && notes.iter().any(|n| n.contains("AO_HOME")));
    }

    #[test]
    fn the_estate_store_as_vvft_finds_it() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(estate_store(d.path(), Some("none".into())), None);
        assert_eq!(estate_store(d.path(), Some("/x/estate".into())), Some(PathBuf::from("/x/estate")));
        assert_eq!(estate_store(d.path(), None), None);
        fs::create_dir_all(d.path().join("cephfs/estate")).unwrap();
        assert_eq!(estate_store(d.path(), None), Some(d.path().join("cephfs/estate")));
    }

    #[test]
    fn segments_match_one_placeholder() {
        assert_eq!(segment_match("<name>.key", "wfen.key").as_deref(), Some("wfen"));
        assert_eq!(segment_match("<name>-test.env", "oracle-test.env").as_deref(), Some("oracle"));
        assert_eq!(segment_match("<name>.key", ".key"), None);
        assert_eq!(segment_match("tls", "tls").as_deref(), Some("tls"));
        assert!(too_open(0o644, 0o600) && !too_open(0o400, 0o600) && !too_open(0o640, 0o640) && too_open(0o755, 0o700));
    }
}
