//! `aoex safe move secrets` — AO's file secrets into the estate's secret
//! store (OpenBao: `safe://bao/kv/ao/…`), and the configuration that names
//! each file rewritten to name the reference.
//!
//! THE PLAN (no value is read for it): every kind of file secret AO and its
//! families keep ([secrets-today.md] §1–§2) is found below `$AO_HOME` and
//! `$AO_DATA`, and each one is
//!
//! - `move`  — its consumer reads a `safe://` reference of the store's kind:
//!   the value goes to the store, the referencing line is rewritten, the
//!   consumer itself is asked to read it, and the old file stays until a
//!   second pass (`--remove-old`) after that verification;
//! - `held`  — its consumer reads it by path only, or takes no reference of
//!   this store yet: it stays a file, and the line says which change of which
//!   family moves it;
//! - `stays` — it must not move: a TLS key the TLS stack reads from a file,
//!   the break-glass material that must work while the store is down;
//! - `moved` — its configuration names the store already.
//!
//! A RUN is recorded as a journal (`$AO_DATA/state/safe/moves/<id>.json`:
//! paths, lines, references — never a value); `--remove-old` and `--back`
//! work from the journals. `--back` puts every line back and, where the old
//! file was removed, writes it again from the store (0600).

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use safe_audit::Event;
use safe_core::{AccessContext, Channel, Operation, SafeError, Secret, SecretBackend, SecretRef};

use crate::ops::{audit, caller, driver, print_json, Env, R};

/// One kind of file secret, its consumer and whether that consumer reads a
/// reference of a store's kind.
pub(crate) struct Kind {
    pub(crate) name: &'static str,
    /// the family that reads it
    pub(crate) consumer: &'static str,
    /// the store kinds whose `safe://` reference the consumer resolves
    /// (empty: it reads the file by its path — held)
    pub(crate) reads: &'static [&'static str],
    /// what moves it, when it is held; why it stays, when it must
    pub(crate) note: &'static str,
    /// it must never move (the store must not be its only copy)
    pub(crate) stays: bool,
}

/// THE KINDS (secrets-today.md §1–§2), in the order they are listed.
pub(crate) const KINDS: &[Kind] = &[
    Kind {
        name: "wfen-credential",
        consumer: "wfen (the credential's ref:, resolved at a step's start)",
        reads: &["file", "env", "plain", "vault-kv", "bao"],
        note: "",
        stays: false,
    },
    Kind {
        name: "connection-secret",
        consumer: "prvd-conn (a connection's <field>_file)",
        reads: &[],
        note: "prvd-conn's <field>_ref takes keyfile: and vault-kv: (token) only — follow-up: safe:// in prvd-conn's _ref (resolved through safe)",
        stays: false,
    },
    Kind {
        name: "idp-client-secret",
        consumer: "op/user (identity.yaml client_secret_file, admin_client_secret_file)",
        reads: &[],
        note: "op/user resolves client_secret_ref as keyfile: only — follow-up: client_secret_ref: safe://bao/kv/ao/idp/… (secrets-today §4.2)",
        stays: false,
    },
    Kind {
        name: "service-key",
        consumer: "op/user (the engine acting as AO_WFEN_SERVICE_ACCOUNT)",
        reads: &[],
        note: "op/user reads $AO_DATA/ao/service/<name>.key by its path — follow-up: write and read it through safe (secrets-today §4.2)",
        stays: false,
    },
    Kind {
        name: "session-key",
        consumer: "every family's session and step-token check",
        reads: &[],
        note: "read by its path at every check — follow-up: loaded from the store at service start, rotation with the old key listed (secrets-today §4.2)",
        stays: false,
    },
    Kind {
        name: "platform-credentials",
        consumer: "vvft (a platform's <host>_<port>.env)",
        reads: &[],
        note: "vvft reads the KEY=value file by its path — follow-up: a reference per platform in vvft's registry",
        stays: false,
    },
    Kind {
        name: "ctpl-jwt-secret",
        consumer: "ctpl",
        reads: &[],
        note: "ctpl reads $AO_DATA/ctpl/jwt.secret or CTPL_JWT_SECRET — follow-up: safe://bao/kv/ao/ctpl#jwt",
        stays: false,
    },
    Kind {
        name: "tls-key",
        consumer: "the fgui daemon's TLS stack",
        reads: &[],
        note: "a TLS private key is read by the TLS stack from a file — it moves to FreeIPA/certmonger (design §6), not into a KV store",
        stays: true,
    },
    Kind {
        name: "break-glass",
        consumer: "op/user's break-glass login",
        reads: &[],
        note: "break-glass must work while the store is down — it stays offline and outside it (secrets-today §4.2)",
        stays: true,
    },
];

pub(crate) fn kind(name: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.name == name)
}

/// The tree a run looks at.
#[derive(Debug, Clone)]
pub(crate) struct Tree {
    pub(crate) home: PathBuf,
    pub(crate) data: PathBuf,
}

/// What a plan says about one secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Verdict {
    Move,
    Held,
    Stays,
    Moved,
}

/// One secret of the plan — paths, a line, a reference; never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Item {
    pub(crate) kind: String,
    /// the credential's, connection's, account's name
    pub(crate) name: String,
    /// the file that holds the value (absent for a `moved` one whose file is gone)
    pub(crate) source: Option<PathBuf>,
    /// the configuration file that names the source (none: read by path)
    pub(crate) config: Option<PathBuf>,
    /// the line (1-based) and its text before and after
    pub(crate) line: Option<usize>,
    pub(crate) old: Option<String>,
    pub(crate) new: Option<String>,
    /// where the value goes (or is)
    pub(crate) reference: String,
    pub(crate) verdict: Verdict,
    /// why held, why it stays
    pub(crate) why: String,
}

/// `--to`: the store's backend and the KV path below which AO's secrets go.
#[derive(Debug, Clone)]
pub(crate) struct Dest {
    pub(crate) backend: String,
    pub(crate) prefix: String,
}

impl Dest {
    pub(crate) fn parse(to: &str) -> R<Dest> {
        let r = SecretRef::parse(to)?;
        if r.field().is_some() {
            return Err(SafeError::InvalidRef { reference: r.canonical(), why: "--to names a path below which every secret goes, no #field".into() });
        }
        if !r.path().contains('/') {
            return Err(SafeError::InvalidRef { reference: r.canonical(), why: "--to is safe://<backend>/<kv mount>/<path> (safe://bao/kv/ao)".into() });
        }
        Ok(Dest { backend: r.backend().to_string(), prefix: r.path().to_string() })
    }

    fn reference(&self, rest: &str, field: &str) -> String {
        format!("safe://{}/{}/{}#{}", self.backend, self.prefix, rest, field)
    }

    fn is_ours(&self, value: &str) -> bool {
        value.starts_with(&format!("safe://{}/{}/", self.backend, self.prefix))
    }
}

fn yaml_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "yaml" || e == "yml")).collect())
        .unwrap_or_default();
    v.sort();
    v
}

fn files_with(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file() && p.extension().is_some_and(|e| e == ext)).collect())
        .unwrap_or_default();
    v.sort();
    v
}

/// `key: value` of a YAML line (top-level or indented), the value unquoted;
/// a comment after the value dropped.
fn key_value(line: &str) -> Option<(String, String)> {
    let t = line.trim_start();
    if t.starts_with('#') || t.starts_with('-') {
        return None;
    }
    let (k, v) = t.split_once(':')?;
    let k = k.trim();
    if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return None;
    }
    let mut v = v.trim();
    if !v.starts_with(['"', '\'']) {
        if let Some(i) = v.find(" #") {
            v = v[..i].trim_end();
        }
    }
    let v = v.trim_matches(|c| c == '"' || c == '\'');
    Some((k.to_string(), v.to_string()))
}

/// The line with its value replaced, its indentation and key kept.
fn with_value(line: &str, key_from: &str, key_to: &str, value: &str) -> String {
    let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
    let _ = key_from;
    format!("{indent}{key_to}: {value}")
}

fn name_of(p: &Path) -> String {
    p.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string()
}

fn segment_ok(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '+' | '=' | ',' | '~'))
}

/// THE PLAN: every file secret of the tree and what happens to it. Reads
/// configuration files and the secrets' metadata, never a secret's value.
/// `store_kind` is the kind of the destination's backend (`bao`).
pub(crate) fn plan(tree: &Tree, dest: &Dest, store_kind: &str, only: &[String]) -> Vec<Item> {
    let mut out = Vec::new();
    let want = |k: &str| only.is_empty() || only.iter().any(|o| o == k);
    let verdict = |k: &Kind| -> (Verdict, String) {
        if k.stays {
            (Verdict::Stays, k.note.to_string())
        } else if k.reads.contains(&store_kind) {
            (Verdict::Move, String::new())
        } else if k.reads.is_empty() {
            (Verdict::Held, k.note.to_string())
        } else {
            (Verdict::Held, format!("{} reads no reference of kind {store_kind} (it reads {})", k.consumer, k.reads.join(", ")))
        }
    };

    // wfen credentials: $AO_HOME/config/wfen/credentials/<name>.yaml, `ref: file:/path`
    if want("wfen-credential") {
        let k = kind("wfen-credential").expect("kind");
        for f in yaml_files(&tree.home.join("config/wfen/credentials")) {
            let name = name_of(&f);
            let Ok(text) = std::fs::read_to_string(&f) else { continue };
            for (i, line) in text.lines().enumerate() {
                let Some((key, value)) = key_value(line) else { continue };
                if key != "ref" || line.starts_with(char::is_whitespace) {
                    continue;
                }
                let reference = dest.reference(&format!("wfen/credentials/{name}"), "value");
                if dest.is_ours(&value) {
                    out.push(Item { kind: k.name.into(), name: name.clone(), source: None, config: Some(f.clone()), line: Some(i + 1), old: Some(line.to_string()), new: None, reference: value.clone(), verdict: Verdict::Moved, why: String::new() });
                    continue;
                }
                let source = match SecretRef::parse_any(&value) {
                    Ok(r) if r.backend() == safe_core::reference::BACKEND_PLAIN => r.file_path(),
                    _ => continue, // env:, vault:, another store: no file to move
                };
                let (mut v, mut why) = verdict(k);
                if !segment_ok(&name) {
                    (v, why) = (Verdict::Held, format!("the name `{name}` cannot be a path segment of a reference"));
                }
                out.push(Item {
                    kind: k.name.into(),
                    name: name.clone(),
                    source: Some(source),
                    config: Some(f.clone()),
                    line: Some(i + 1),
                    old: Some(line.to_string()),
                    new: Some(with_value(line, "ref", "ref", &reference)),
                    reference,
                    verdict: v,
                    why,
                });
            }
        }
    }

    // connections: $AO_HOME/config/connections/<type>/<name>.yaml and a family's own
    // ($AO_HOME/config/<family>/connections/<type>/<name>.yaml), `<field>_file: path`
    if want("connection-secret") {
        let k = kind("connection-secret").expect("kind");
        let mut roots = vec![tree.home.join("config/connections")];
        if let Ok(rd) = std::fs::read_dir(tree.home.join("config")) {
            let mut fams: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path().join("connections"))).filter(|p| p.is_dir()).collect();
            fams.sort();
            roots.extend(fams.into_iter().filter(|p| !p.ends_with("config/connections")));
        }
        for root in roots {
            let Ok(rd) = std::fs::read_dir(&root) else { continue };
            let mut types: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
            types.sort();
            for t in types {
                let ty = name_of(&t);
                for f in yaml_files(&t) {
                    let name = name_of(&f);
                    let Ok(text) = std::fs::read_to_string(&f) else { continue };
                    for (i, line) in text.lines().enumerate() {
                        let Some((key, value)) = key_value(line) else { continue };
                        let Some(field) = key.strip_suffix("_file") else { continue };
                        if !prvd_conn::is_secret_like(field) || value.is_empty() {
                            continue;
                        }
                        let p = PathBuf::from(&value);
                        let source = if p.is_absolute() { p } else { f.parent().unwrap_or(Path::new("/")).join(p) };
                        let reference = dest.reference(&format!("connections/{ty}/{name}"), field);
                        let (v, why) = verdict(k);
                        out.push(Item { kind: k.name.into(), name: format!("{ty}/{name}"), source: Some(source), config: Some(f.clone()), line: Some(i + 1), old: Some(line.to_string()), new: Some(with_value(line, &key, &format!("{field}_ref"), &reference)), reference, verdict: v, why });
                    }
                }
            }
        }
    }

    // identity provider client secrets: identity.yaml beside users.toml ($AO_DATA/ao) or in $AO_HOME/config
    if want("idp-client-secret") {
        let k = kind("idp-client-secret").expect("kind");
        for f in [tree.data.join("ao/identity.yaml"), tree.home.join("config/identity.yaml")] {
            let Ok(text) = std::fs::read_to_string(&f) else { continue };
            for (i, line) in text.lines().enumerate() {
                let Some((key, value)) = key_value(line) else { continue };
                if key != "client_secret_file" && key != "admin_client_secret_file" {
                    continue;
                }
                let field = key.trim_end_matches("_file");
                let client = PathBuf::from(&value).file_name().and_then(|s| s.to_str()).unwrap_or("client").to_string();
                let reference = dest.reference(&format!("idp/{}", if segment_ok(&client) { client.as_str() } else { "client" }), field);
                let (v, why) = verdict(k);
                out.push(Item { kind: k.name.into(), name: client, source: Some(PathBuf::from(&value)), config: Some(f.clone()), line: Some(i + 1), old: Some(line.to_string()), new: Some(with_value(line, &key, &format!("{field}_ref"), &reference)), reference, verdict: v, why });
            }
        }
    }

    // files read by their path: no configuration line names them
    let by_path = |out: &mut Vec<Item>, kname: &str, files: Vec<PathBuf>, rest: &dyn Fn(&Path) -> (String, String, String)| {
        if !want(kname) {
            return;
        }
        let k = kind(kname).expect("kind");
        for f in files {
            let (name, path, field) = rest(&f);
            let reference = dest.reference(&path, &field);
            let (v, why) = verdict(k);
            out.push(Item { kind: k.name.into(), name, source: Some(f), config: None, line: None, old: None, new: None, reference, verdict: v, why });
        }
    };
    by_path(&mut out, "service-key", files_with(&tree.data.join("ao/service"), "key"), &|f| (name_of(f), format!("service/{}", name_of(f)), "key".into()));
    let keys: Vec<PathBuf> = ["session.key", "access.key"].iter().map(|n| tree.data.join("ao").join(n)).filter(|p| p.is_file()).collect();
    by_path(&mut out, "session-key", keys, &|f| (name_of(f), format!("user/{}", name_of(f)), "key".into()));
    by_path(&mut out, "platform-credentials", files_with(&tree.home.join("config/vvft/credentials"), "env"), &|f| (name_of(f), format!("vvft/credentials/{}", name_of(f)), "env".into()));
    let jwt: Vec<PathBuf> = [tree.data.join("ctpl/jwt.secret")].into_iter().filter(|p| p.is_file()).collect();
    by_path(&mut out, "ctpl-jwt-secret", jwt, &|_| ("jwt".into(), "ctpl".into(), "jwt".into()));
    let mut tls: Vec<PathBuf> = [tree.data.join("ao/tls/client-ca.key")].into_iter().filter(|p| p.is_file()).collect();
    if let Ok(rd) = std::fs::read_dir(&tree.data) {
        let mut fams: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path().join("fgui/tls"))).filter(|p| p.is_dir()).collect();
        fams.sort();
        for d in fams {
            tls.extend(files_with(&d, "key"));
        }
    }
    by_path(&mut out, "tls-key", tls, &|f| (f.display().to_string(), String::new(), String::new()));
    let bg: Vec<PathBuf> = std::fs::read_dir(tree.data.join("ao"))
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("break-glass") || n.starts_with("break_glass"))).collect())
        .unwrap_or_default();
    by_path(&mut out, "break-glass", bg, &|f| (name_of(f), String::new(), String::new()));
    // the stays kinds name no reference
    for i in out.iter_mut().filter(|i| i.verdict == Verdict::Stays) {
        i.reference = String::new();
        i.new = None;
    }
    out
}

// ── the journal ─────────────────────────────────────────────────────

/// One entry of a run's journal: an item, and how far it went.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Entry {
    #[serde(flatten)]
    pub(crate) item: Item,
    /// `moved` (line rewritten, file kept) · `removed` (old file removed) · `back` · `failed`
    pub(crate) state: String,
    #[serde(default)]
    pub(crate) detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Journal {
    pub(crate) id: String,
    pub(crate) to: String,
    pub(crate) via: String,
    pub(crate) by: String,
    pub(crate) entries: Vec<Entry>,
}

fn journal_dir(env: &Env) -> PathBuf {
    env.ao_data.join("state/safe/moves")
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn save_journal(env: &Env, j: &Journal) -> R<()> {
    let p = journal_dir(env).join(format!("{}.json", j.id));
    write_private(&p, serde_json::to_string_pretty(j).unwrap_or_default().as_bytes()).map_err(|e| SafeError::io(p.display(), e))
}

fn journals(env: &Env) -> Vec<Journal> {
    let mut v: Vec<Journal> = files_with(&journal_dir(env), "json").iter().filter_map(|p| std::fs::read_to_string(p).ok()).filter_map(|t| serde_json::from_str(&t).ok()).collect();
    v.sort_by(|a, b| a.id.cmp(&b.id));
    v
}

/// Replace line `n` (1-based) of a file, when it still reads `expect`:
/// written beside and renamed, the file's mode kept.
fn rewrite_line(file: &Path, n: usize, expect: &str, with: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut lines: Vec<&str> = text.split('\n').collect();
    let at = n.checked_sub(1).filter(|i| *i < lines.len()).ok_or_else(|| format!("{}: no line {n}", file.display()))?;
    if lines[at] != expect {
        return Err(format!("{}:{n} changed since the plan — not rewritten", file.display()));
    }
    lines[at] = with;
    let mode = std::fs::metadata(file).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o600);
    let tmp = file.with_extension(format!("move.{}", std::process::id()));
    std::fs::write(&tmp, lines.join("\n")).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, file).map_err(|e| format!("{}: {e}", file.display()))
}

/// The consumer's own read of a moved item: `aoex wfen test credential
/// <name>` (AO_AOEX_BIN, else `aoex` on PATH).
fn consumer_check(item: &Item) -> Result<(), String> {
    if item.kind != "wfen-credential" {
        return Err(format!("no consumer check for {}", item.kind));
    }
    let bin = std::env::var("AO_AOEX_BIN").ok().filter(|b| !b.is_empty()).unwrap_or_else(|| "aoex".into());
    let out = Command::new(&bin).args(["wfen", "test", "credential", &item.name]).stdin(std::process::Stdio::null()).output().map_err(|e| format!("{bin} wfen test credential {}: {e}", item.name))?;
    if out.status.success() {
        Ok(())
    } else {
        let said: String = String::from_utf8_lossy(&out.stderr).lines().chain(String::from_utf8_lossy(&out.stdout).lines()).filter(|l| !l.trim().is_empty()).take(2).collect::<Vec<_>>().join(" / ");
        Err(format!("aoex wfen test credential {} exit {}: {}", item.name, out.status.code().unwrap_or(-1), said.chars().take(300).collect::<String>()))
    }
}

/// A secret file's value, as its consumer reads it (prvd's rule: mode 0600
/// or stricter, one trailing newline dropped).
fn read_source(p: &Path) -> Result<Secret, String> {
    let s = prvd_conn::read_secret_file(p).map_err(|e| e.to_string())?;
    Ok(Secret::from_vec(s.expose().as_bytes().to_vec()))
}

fn same(a: &Secret, b: &Secret) -> bool {
    a.expose() == b.expose()
}

/// Overwrite a file with zeros, then remove it.
fn remove_file(p: &Path) -> std::io::Result<()> {
    if let Ok(m) = std::fs::metadata(p) {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(p) {
            let _ = f.write_all(&vec![0u8; m.len() as usize]);
            let _ = f.sync_all();
        }
    }
    std::fs::remove_file(p)
}

/// A backend's driver, built for this process.
type Driver = Arc<dyn SecretBackend>;

/// How a run went.
#[derive(Default)]
struct Tally {
    done: usize,
    failed: usize,
    refused: bool,
}

pub(crate) struct Args {
    pub(crate) to: String,
    pub(crate) via: Option<String>,
    pub(crate) kinds: Vec<String>,
    pub(crate) home: Option<PathBuf>,
    pub(crate) data: Option<PathBuf>,
    pub(crate) verify: String,
    pub(crate) remove_old: bool,
    pub(crate) back: bool,
    pub(crate) dry: bool,
    pub(crate) json: bool,
    pub(crate) reason: String,
}

pub(crate) fn move_secrets(env: &Env, a: Args) -> R<u8> {
    // a usage error: exit 2 (the fleet's convention, as check access says it)
    let usage = |at: String, why: String| SafeError::InvalidRef { reference: at, why };
    if a.remove_old && a.back {
        return Err(usage("move secrets".into(), "--remove-old and --back are two different passes — one at a time".into()));
    }
    if !["consumer", "store"].contains(&a.verify.as_str()) {
        return Err(usage("--verify".into(), "consumer (the consumer reads it, the default) · store (the store reads it back)".into()));
    }
    for k in &a.kinds {
        if kind(k).is_none() {
            return Err(usage(format!("--kind {k}"), format!("one of {}", KINDS.iter().map(|k| k.name).collect::<Vec<_>>().join(" · "))));
        }
    }
    let dest = Dest::parse(&a.to)?;
    let backends = env.backends()?;
    let target = backends.resolve(&dest.backend)?;
    let via_id = a.via.clone().unwrap_or_else(|| dest.backend.clone());
    let via = backends.resolve(&via_id)?;
    if via.kind != target.kind {
        return Err(usage(format!("--via {via_id}"), format!("a backend of the destination's kind ({}) — {} is {}", target.kind, via_id, via.kind)));
    }
    let tree = Tree {
        home: a.home.clone().or_else(|| env.home.clone()).ok_or_else(|| usage("move secrets".into(), "AO_HOME is not set — or name the tree with --home".into()))?,
        data: a.data.clone().unwrap_or_else(|| env.ao_data.clone()),
    };
    let ctx = AccessContext::new(caller(), Channel::Cli, &a.reason);
    if a.back {
        return back(env, &a, &ctx);
    }
    if a.remove_old {
        return remove_old(env, &a, &ctx);
    }
    let items = plan(&tree, &dest, &target.kind, &a.kinds);
    let policy = env.policy()?;
    let id = safe_audit::now_rfc3339().replace([':', '-'], "").chars().take(15).collect::<String>() + &format!("-{}", std::process::id());
    let mut j = Journal { id: id.clone(), to: format!("safe://{}/{}", dest.backend, dest.prefix), via: via_id.clone(), by: ctx.principal.id(), entries: Vec::new() };
    let mut tally = Tally::default();
    let mut shown: Vec<Value> = Vec::new();
    let to_move = items.iter().filter(|i| i.verdict == Verdict::Move).count();
    let (writer, reader): (Option<Driver>, Option<Driver>) = if a.dry || to_move == 0 {
        (None, None)
    } else {
        let w = driver(env, &via)?;
        let r = if via_id == dest.backend { w.clone() } else { driver(env, &target)? };
        (Some(w), Some(r))
    };
    for item in &items {
        let mut v = serde_json::to_value(item).unwrap_or_default();
        if item.verdict != Verdict::Move {
            shown.push(v);
            continue;
        }
        let r = SecretRef::parse(&item.reference)?;
        // the write goes through --via: the same path, spelled with the writer's backend, so AO's
        // policy (and the manifest rendered from it) gives the store to the migration login only
        let wr = if via_id == dest.backend { r.clone() } else { SecretRef::parse(&item.reference.replacen(&format!("safe://{}/", dest.backend), &format!("safe://{via_id}/"), 1))? };
        let ev = Event::of(&wr, Operation::Store, &ctx);
        // AO's policy: the writer may store, the destination's reader probe
        let allowed = policy.decide(&wr, Operation::Store, &ctx).and_then(|s| policy.decide(&r, Operation::Probe, &ctx).map(|_| s));
        let allowed = match allowed {
            Ok(al) => al,
            Err(e) => {
                tally.refused = true;
                if !a.dry {
                    audit(env, ev.clone().result(e.outcome(), &e.to_string()))?;
                }
                v["result"] = json!("refused");
                v["detail"] = json!(format!("{e} — AO's policy needs store on {} and probe on {} for {}", wr.canonical(), item.reference, ctx.principal.id()));
                shown.push(v);
                continue;
            }
        };
        let source = item.source.clone().unwrap_or_default();
        // the source is checked as its consumer reads it (mode, readable) — the value dropped at once
        if let Err(e) = read_source(&source) {
            tally.failed += 1;
            v["result"] = json!("failed");
            v["detail"] = json!(format!("the source: {e}"));
            shown.push(v);
            continue;
        }
        if a.dry {
            v["result"] = json!("would move");
            v["detail"] = json!(format!("allowed by rule {}; verified by {}", allowed.rule, if a.verify == "consumer" { "the consumer" } else { "the store" }));
            shown.push(v);
            continue;
        }
        let (w, rd) = (writer.as_ref().expect("writer"), reader.as_ref().expect("reader"));
        let outcome: Result<String, String> = (|| {
            let value = read_source(&source)?;
            // stored unless the store holds it already (a rerun writes no new version)
            let have = pollster::block_on(w.get(&wr, &ctx)).ok();
            if !have.as_ref().is_some_and(|h| same(h, &value)) {
                pollster::block_on(w.store(&wr, Secret::from_vec(value.expose().to_vec()), &ctx)).map_err(|e| format!("the store: {e}"))?;
            }
            // read back as the daemons log in (the destination's login), compared in memory
            let back = pollster::block_on(rd.get(&r, &ctx)).map_err(|e| format!("stored, but the destination's login cannot read it: {e} — its OpenBao policy (openbao-init.sh policies)"))?;
            if !same(&back, &value) {
                return Err("stored, but the read-back differs".into());
            }
            drop(value);
            drop(back);
            let (Some(cfg), Some(n), Some(old), Some(new)) = (&item.config, item.line, &item.old, &item.new) else {
                return Ok("stored (no configuration names it)".into());
            };
            rewrite_line(cfg, n, old, new)?;
            if a.verify == "consumer" {
                if let Err(e) = consumer_check(item) {
                    let undo = rewrite_line(cfg, n, new, old).map(|_| "the line is put back".to_string()).unwrap_or_else(|u| format!("PUT THE LINE BACK BY HAND: {u}"));
                    return Err(format!("the consumer cannot read it: {e} — {undo}"));
                }
                Ok(format!("stored, read back, {} rewritten, the consumer reads it", cfg.display()))
            } else {
                Ok(format!("stored, read back, {} rewritten (the consumer not asked: --verify store)", cfg.display()))
            }
        })();
        match outcome {
            Ok(d) => {
                tally.done += 1;
                audit(env, ev.result("ok", &format!("move secrets {id}: {} {} → stored, rule {}", item.kind, source.display(), allowed.rule)))?;
                v["result"] = json!("moved");
                v["detail"] = json!(d.clone());
                j.entries.push(Entry { item: item.clone(), state: "moved".into(), detail: d });
            }
            Err(e) => {
                tally.failed += 1;
                audit(env, ev.result("failed", &format!("move secrets {id}: {} {}: {e}", item.kind, source.display())))?;
                v["result"] = json!("failed");
                v["detail"] = json!(e.clone());
                j.entries.push(Entry { item: item.clone(), state: "failed".into(), detail: e });
            }
        }
        shown.push(v);
    }
    for d in [&writer, &reader].into_iter().flatten() {
        crate::leases::end_session(env, d, &ctx);
    }
    if !j.entries.is_empty() {
        save_journal(env, &j)?;
    }
    report(&a, &items, &shown, &j, &tally, &dest, &via_id);
    Ok(if tally.failed > 0 { 1 } else if tally.refused { 3 } else { 0 })
}

fn report(a: &Args, items: &[Item], shown: &[Value], j: &Journal, t: &Tally, dest: &Dest, via: &str) {
    let count = |v: Verdict| items.iter().filter(|i| i.verdict == v).count();
    if a.json {
        print_json(&json!({ "dry_run": a.dry, "to": format!("safe://{}/{}", dest.backend, dest.prefix), "via": via, "journal": if j.entries.is_empty() { Value::Null } else { json!(j.id) },
            "counts": { "move": count(Verdict::Move), "held": count(Verdict::Held), "stays": count(Verdict::Stays), "moved": count(Verdict::Moved), "done": t.done, "failed": t.failed }, "items": shown }));
        return;
    }
    if a.dry {
        eprintln!("aoex safe move secrets: DRY RUN: nothing changed — {} to move, {} held, {} stay outside, {} moved already", count(Verdict::Move), count(Verdict::Held), count(Verdict::Stays), count(Verdict::Moved));
    }
    for v in shown {
        let verdict = v["verdict"].as_str().unwrap_or_default();
        let word = v["result"].as_str().unwrap_or(verdict);
        let src = v["source"].as_str().unwrap_or("");
        println!("{word:<10} {:<20} {}", v["kind"].as_str().unwrap_or_default(), if src.is_empty() { v["name"].as_str().unwrap_or_default() } else { src });
        if verdict == "move" {
            println!("{:<10} value → {}{}", "", v["reference"].as_str().unwrap_or_default(), if via != dest.backend { format!(" (written through {via})") } else { String::new() });
            if let (Some(c), Some(n)) = (v["config"].as_str(), v["line"].as_u64()) {
                println!("{:<10} {c}:{n}", "");
                println!("{:<10}   - {}", "", v["old"].as_str().unwrap_or_default().trim());
                println!("{:<10}   + {}", "", v["new"].as_str().unwrap_or_default().trim());
            }
        } else if verdict == "moved" {
            println!("{:<10} {} names {}", "", v["config"].as_str().unwrap_or_default(), v["reference"].as_str().unwrap_or_default());
        }
        let why = v["why"].as_str().unwrap_or_default();
        if !why.is_empty() {
            println!("{:<10} {why}", "");
        }
        if let Some(d) = v["detail"].as_str() {
            println!("{:<10} {d}", "");
        }
    }
    if !a.dry {
        println!("{} moved, {} failed{}; the old files stay until `aoex safe move secrets --remove-old` (after the consumers ran with the references); `--back` reverses", t.done, t.failed, if j.entries.is_empty() { String::new() } else { format!(" — journal {}", j.id) });
    }
    println!("break-glass material stays outside the store: it must work while the store is down");
}

/// THE SECOND PASS: the old file of every moved item removed — when its line
/// still names the reference and the store holds exactly the file's value.
fn remove_old(env: &Env, a: &Args, ctx: &AccessContext) -> R<u8> {
    let backends = env.backends()?;
    let mut out: Vec<Value> = Vec::new();
    let (mut done, mut failed) = (0, 0);
    let mut drivers: BTreeMap<String, Arc<dyn SecretBackend>> = BTreeMap::new();
    for mut j in journals(env) {
        let mut changed = false;
        for e in j.entries.iter_mut().filter(|e| e.state == "moved") {
            let Some(src) = e.item.source.clone() else { continue };
            let mut v = json!({ "kind": e.item.kind, "source": src, "reference": e.item.reference, "journal": j.id });
            let line_ok = match (&e.item.config, e.item.line, &e.item.new) {
                (Some(c), Some(n), Some(new)) => std::fs::read_to_string(c).ok().and_then(|t| t.split('\n').nth(n - 1).map(|l| l == new)).unwrap_or(false),
                _ => true,
            };
            if !line_ok {
                failed += 1;
                v["result"] = json!("kept");
                v["detail"] = json!("its configuration line does not name the reference any more — the file is kept");
                out.push(v);
                continue;
            }
            if !src.exists() {
                e.state = "removed".into();
                changed = true;
                continue;
            }
            let r = SecretRef::parse(&e.item.reference)?;
            if a.dry {
                v["result"] = json!("would remove");
                v["detail"] = json!("after the store's value is compared with the file");
                out.push(v);
                continue;
            }
            let d = match drivers.get(r.backend()) {
                Some(d) => d.clone(),
                None => {
                    let d = driver(env, &backends.resolve(r.backend())?)?;
                    drivers.insert(r.backend().to_string(), d.clone());
                    d
                }
            };
            let res: Result<(), String> = (|| {
                env.policy().map_err(|e| e.to_string())?.decide(&r, Operation::Probe, ctx).map_err(|e| e.to_string())?;
                let file = read_source(&src)?;
                let stored = pollster::block_on(d.get(&r, ctx)).map_err(|e| e.to_string())?;
                if !same(&file, &stored) {
                    return Err("the file differs from the store's value (changed since the move?) — kept".into());
                }
                remove_file(&src).map_err(|e| format!("{}: {e}", src.display()))
            })();
            match res {
                Ok(()) => {
                    done += 1;
                    e.state = "removed".into();
                    changed = true;
                    audit(env, Event::of(&r, Operation::Probe, ctx).result("ok", &format!("move secrets {}: the old file {} removed (equal to the store's value)", j.id, src.display())))?;
                    v["result"] = json!("removed");
                }
                Err(m) => {
                    failed += 1;
                    v["result"] = json!("kept");
                    v["detail"] = json!(m);
                }
            }
            out.push(v);
        }
        if changed && !a.dry {
            save_journal(env, &j)?;
        }
    }
    for d in drivers.values() {
        crate::leases::end_session(env, d, ctx);
    }
    pass_report(a, "remove-old", &out, done, failed);
    Ok(if failed > 0 { 1 } else { 0 })
}

/// BACK: every line of every journal put back; an old file that was removed
/// written again from the store (0600).
fn back(env: &Env, a: &Args, ctx: &AccessContext) -> R<u8> {
    let backends = env.backends()?;
    let mut out: Vec<Value> = Vec::new();
    let (mut done, mut failed) = (0, 0);
    let mut drivers: BTreeMap<String, Arc<dyn SecretBackend>> = BTreeMap::new();
    let mut all = journals(env);
    all.reverse(); // the newest run first
    for mut j in all {
        let mut changed = false;
        for e in j.entries.iter_mut().filter(|e| e.state == "moved" || e.state == "removed") {
            let mut v = json!({ "kind": e.item.kind, "source": e.item.source, "reference": e.item.reference, "journal": j.id });
            let src = e.item.source.clone().unwrap_or_default();
            if a.dry {
                v["result"] = json!("would put back");
                v["detail"] = json!(format!("{}{}", e.item.config.as_ref().map(|c| format!("{}:{} → {}", c.display(), e.item.line.unwrap_or(0), e.item.old.as_deref().unwrap_or("").trim())).unwrap_or_default(), if src.exists() { String::new() } else { format!("; {} written again from the store", src.display()) }));
                out.push(v);
                continue;
            }
            let r = SecretRef::parse(&e.item.reference)?;
            let res: Result<String, String> = (|| {
                let mut said = Vec::new();
                if !src.exists() {
                    let d = match drivers.get(r.backend()) {
                        Some(d) => d.clone(),
                        None => {
                            let d = driver(env, &backends.resolve(r.backend()).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                            drivers.insert(r.backend().to_string(), d.clone());
                            d
                        }
                    };
                    env.policy().map_err(|e| e.to_string())?.decide(&r, Operation::Probe, ctx).map_err(|e| e.to_string())?;
                    let value = pollster::block_on(d.get(&r, ctx)).map_err(|e| format!("the old file is gone and the store cannot give it: {e}"))?;
                    let mut bytes = Zeroizing::new(value.expose().to_vec());
                    bytes.push(b'\n');
                    write_private(&src, &bytes).map_err(|e| format!("{}: {e}", src.display()))?;
                    said.push(format!("{} written again from the store (0600)", src.display()));
                }
                if let (Some(c), Some(n), Some(old), Some(new)) = (&e.item.config, e.item.line, &e.item.old, &e.item.new) {
                    rewrite_line(c, n, new, old)?;
                    said.push(format!("{c}:{n} names the file again", c = c.display()));
                }
                Ok(said.join("; "))
            })();
            match res {
                Ok(d) => {
                    done += 1;
                    e.state = "back".into();
                    changed = true;
                    audit(env, Event::of(&r, Operation::Probe, ctx).result("ok", &format!("move secrets {} back: {d}", j.id)))?;
                    v["result"] = json!("back");
                    v["detail"] = json!(d);
                }
                Err(m) => {
                    failed += 1;
                    v["result"] = json!("failed");
                    v["detail"] = json!(m);
                }
            }
            out.push(v);
        }
        if changed {
            save_journal(env, &j)?;
        }
    }
    for d in drivers.values() {
        crate::leases::end_session(env, d, ctx);
    }
    pass_report(a, "back", &out, done, failed);
    if !a.dry && done > 0 {
        println!("the values stay in the store too (a new move finds them there); delete them in OpenBao when no longer wanted");
    }
    Ok(if failed > 0 { 1 } else { 0 })
}

fn pass_report(a: &Args, pass: &str, out: &[Value], done: usize, failed: usize) {
    if a.json {
        print_json(&json!({ "dry_run": a.dry, "pass": pass, "done": done, "failed": failed, "items": out }));
        return;
    }
    if a.dry {
        eprintln!("aoex safe move secrets --{pass}: DRY RUN: nothing changed — {} item(s)", out.len());
    }
    for v in out {
        println!("{:<14} {:<20} {} ({})", v["result"].as_str().unwrap_or_default(), v["kind"].as_str().unwrap_or_default(), v["source"].as_str().unwrap_or_default(), v["reference"].as_str().unwrap_or_default());
        if let Some(d) = v["detail"].as_str() {
            println!("{:<14} {d}", "");
        }
    }
    if out.is_empty() {
        println!("nothing to do: no journal has an item for --{pass}");
    } else if !a.dry {
        println!("{done} done, {failed} failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn put(p: &Path, text: &str, mode: u32) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn tree() -> (tempfile::TempDir, Tree) {
        let d = tempfile::tempdir().unwrap();
        let t = Tree { home: d.path().join("appl"), data: d.path().join("data") };
        let h = &t.home;
        put(&h.join("config/secrets/db-loader"), "v-loader\n", 0o600);
        put(&h.join("config/wfen/credentials/db-loader.yaml"), &format!("name: db-loader\ndescription: the loader\nref: file:{}   # the file\n", h.join("config/secrets/db-loader").display()), 0o640);
        put(&h.join("config/wfen/credentials/token.yaml"), "name: token\nref: env:SOME_TOKEN\n", 0o640);
        put(&h.join("config/wfen/credentials/done.yaml"), "name: done\nref: safe://bao/kv/ao/wfen/credentials/done#value\n", 0o640);
        put(&h.join("config/connections/s3/archive.yaml"), "endpoint: https://s3\nsecret_key_file: /etc/s3/secret\nuser: u\n", 0o640);
        put(&h.join("config/prot/connections/ssh/host1.yaml"), "host: h\npassword_file: pw\nknown_hosts_file: /etc/ssh/kh\n", 0o640);
        put(&t.data.join("ao/identity.yaml"), "providers:\n  kc:\n    client_secret_file: /app/config/secrets/keycloak/ao-fleet\n", 0o640);
        put(&t.data.join("ao/service/wfen.key"), "k\n", 0o600);
        put(&t.data.join("ao/session.key"), "k\n", 0o600);
        put(&t.data.join("ao/access.key"), "k\n", 0o600);
        put(&t.data.join("ao/tls/client-ca.key"), "k\n", 0o600);
        put(&t.data.join("ao/break-glass.toml"), "k\n", 0o600);
        put(&h.join("config/vvft/credentials/pve1_8006.env"), "USER=x\n", 0o600);
        put(&t.data.join("ctpl/jwt.secret"), "k\n", 0o600);
        (d, t)
    }

    fn dest() -> Dest {
        Dest::parse("safe://bao/kv/ao").unwrap()
    }

    #[test]
    fn move_secrets_plans_what_a_consumer_reads_and_holds_the_rest_with_its_follow_up() {
        let (_d, t) = tree();
        let p = plan(&t, &dest(), "bao", &[]);
        let by = |k: &str| p.iter().filter(|i| i.kind == k).collect::<Vec<_>>();
        // a wfen credential of a file: moved, its line rewritten, the comment gone with the old value
        let w = by("wfen-credential");
        let mv = w.iter().find(|i| i.name == "db-loader").unwrap();
        assert_eq!(mv.verdict, Verdict::Move);
        assert_eq!(mv.reference, "safe://bao/kv/ao/wfen/credentials/db-loader#value");
        assert_eq!(mv.line, Some(3));
        assert_eq!(mv.new.as_deref(), Some("ref: safe://bao/kv/ao/wfen/credentials/db-loader#value"));
        assert!(mv.source.as_ref().unwrap().ends_with("config/secrets/db-loader"));
        // env: has no file; one that names the store already is `moved`
        assert!(w.iter().all(|i| i.name != "token"));
        assert_eq!(w.iter().find(|i| i.name == "done").unwrap().verdict, Verdict::Moved);
        // connections: both roots, only secret-like _file fields; relative to the connection's directory
        let c = by("connection-secret");
        assert_eq!(c.len(), 2, "{c:?}");
        assert!(c.iter().all(|i| i.verdict == Verdict::Held && i.why.contains("prvd-conn")));
        let pw = c.iter().find(|i| i.name == "ssh/host1").unwrap();
        assert!(pw.source.as_ref().unwrap().ends_with("config/prot/connections/ssh/pw"));
        assert_eq!(pw.new.as_deref(), Some("password_ref: safe://bao/kv/ao/connections/ssh/host1#password"));
        // the rest: held with the family that moves it, or stays
        assert_eq!(by("idp-client-secret")[0].verdict, Verdict::Held);
        assert_eq!(by("idp-client-secret")[0].reference, "safe://bao/kv/ao/idp/ao-fleet#client_secret");
        assert_eq!(by("service-key")[0].reference, "safe://bao/kv/ao/service/wfen#key");
        assert_eq!(by("session-key").len(), 2);
        assert_eq!(by("platform-credentials")[0].verdict, Verdict::Held);
        assert_eq!(by("ctpl-jwt-secret")[0].verdict, Verdict::Held);
        for k in ["tls-key", "break-glass"] {
            let s = by(k);
            assert_eq!(s.len(), 1, "{k}");
            assert_eq!(s[0].verdict, Verdict::Stays);
            assert!(s[0].reference.is_empty(), "a kind that stays names no reference");
        }
        // only the kinds asked for
        let only = plan(&t, &dest(), "bao", &["service-key".into()]);
        assert!(only.iter().all(|i| i.kind == "service-key") && !only.is_empty());
    }

    #[test]
    fn move_secrets_holds_even_a_movable_kind_its_consumer_cannot_read_from_the_store() {
        let (_d, t) = tree();
        let p = plan(&t, &dest(), "conjur", &["wfen-credential".into()]);
        let i = p.iter().find(|i| i.name == "db-loader").unwrap();
        assert_eq!(i.verdict, Verdict::Held);
        assert!(i.why.contains("no reference of kind conjur"), "{}", i.why);
    }

    #[test]
    fn the_destination_is_a_path_without_a_field() {
        assert!(Dest::parse("safe://bao/kv/ao#x").is_err());
        assert!(Dest::parse("safe://bao/kv").is_err());
        assert!(Dest::parse("bao/kv/ao").is_err());
        let d = Dest::parse("safe://bao/kv/team/ao").unwrap();
        assert_eq!(d.reference("x/y", "f"), "safe://bao/kv/team/ao/x/y#f");
        assert!(d.is_ours("safe://bao/kv/team/ao/x#f") && !d.is_ours("safe://bao/kv/other#f"));
    }

    #[test]
    fn move_secrets_rewrites_a_line_only_as_planned_and_keeps_the_mode() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("c.yaml");
        put(&f, "name: a\nref: file:/x\n", 0o640);
        assert!(rewrite_line(&f, 2, "ref: file:/other", "ref: safe://bao/kv/ao/a#value").unwrap_err().contains("changed since the plan"));
        rewrite_line(&f, 2, "ref: file:/x", "ref: safe://bao/kv/ao/a#value").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "name: a\nref: safe://bao/kv/ao/a#value\n");
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o640);
        rewrite_line(&f, 2, "ref: safe://bao/kv/ao/a#value", "ref: file:/x").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "name: a\nref: file:/x\n");
    }

    #[test]
    fn yaml_lines_are_read_without_their_comments() {
        assert_eq!(key_value("ref: file:/x   # note"), Some(("ref".into(), "file:/x".into())));
        assert_eq!(key_value("  password_file: \"/a b\""), Some(("password_file".into(), "/a b".into())));
        assert_eq!(key_value("# ref: file:/x"), None);
        assert_eq!(key_value("- item"), None);
        assert_eq!(with_value("    password_file: pw", "password_file", "password_ref", "safe://b/p#f"), "    password_ref: safe://b/p#f");
    }
}
