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
    /// moved only when named (`--kind <name>`): without it, held with this why
    pub(crate) opt_in: &'static str,
}

/// THE KINDS (secrets-today.md §1–§2), in the order they are listed.
pub(crate) const KINDS: &[Kind] = &[
    Kind {
        name: "wfen-credential",
        consumer: "wfen (the credential's ref:, resolved at a step's start)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "connection-secret",
        consumer: "prvd-conn (a connection's <field>_ref: safe://…, read through safe's resolver)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "idp-client-secret",
        consumer: "op/usrm (identity.yaml client_secret_ref / admin_client_secret_ref: safe://…)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "service-key",
        consumer: "op/usrm (the engine acting as AO_WFEN_ENGINE_SERVICE_ACCOUNT: service/<name>.key.ref)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "session-key",
        consumer: "every family's session check (session.key.ref — loaded at start)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "access-key",
        consumer: "every family's step-token check (access.key.ref — loaded at each process's start)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: ACCESS_KEY_COST,
    },
    Kind {
        name: "platform-credentials",
        consumer: "vvft (a platform's <host>_<port>.env: <KEY>_ref=safe://…, read through safe's resolver)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "ctpl-jwt-secret",
        consumer: "ctpl (jwt.secret.ref, loaded at the server's start)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "ai-key",
        consumer: "guip (the AI providers' keys.env: <VAR>_ref=safe://…, read through safe's resolver at each use, kept five minutes) and the docs translator (aoex docu translate: the same line of the host's keys.env)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "docu-secret",
        consumer: "docu (the wiki sync: confluence.env <KEY>_ref=safe://…, wikijs/api-key.txt.ref) and hlth's token probe, through safe's resolver",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "provider-credential",
        consumer: "prot (an ONTAP cluster's account: config/prot/ontap/<cluster>.password.ref) and a family's provider recipes (config/<family>/providers/<provider>/<name>.password.ref: vvft's ontap-sim), through safe's resolver",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "estate-node-key",
        consumer: "vvft and the guip daemons (the estate store's node.key.ref — loaded once per process, a peer's call signed with it)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "arti-read-token",
        consumer: "vvft (the node's arti read token: config/arti/read-token.ref, read at each fetch of an arti: source); the dnf repository files keep their own copy (root's, arti-node.sh dnf)",
        reads: READS_SAFE,
        note: "",
        stays: false,
        opt_in: "",
    },
    Kind {
        name: "openbao-login",
        consumer: "safe's bao driver (the node's AppRole role and secret ids)",
        reads: &[],
        note: "the store's own login: it must stand before anything can be read from the store — rotated by the OpenBao kit (openbao-init.sh approle --destroy-old, openbao-node.sh approle)",
        stays: true,
        opt_in: "",
    },
    Kind {
        name: "backup-key",
        consumer: "openbao-snapshot.sh (the key the store's snapshots are encrypted with)",
        reads: &[],
        note: "a restore needs it while the store is gone — kept on the node (0600) and offline with the break-glass material",
        stays: true,
        opt_in: "",
    },
    Kind {
        name: "tls-key",
        consumer: "the guip daemon's TLS stack",
        reads: &[],
        note: "a TLS private key is read by the TLS stack from a file — it moves to FreeIPA/certmonger (design §6), not into a KV store",
        stays: true,
        opt_in: "",
    },
    Kind {
        name: "break-glass",
        consumer: "op/usrm's break-glass login",
        reads: &[],
        note: "break-glass must work while the store is down — it stays offline and outside it (secrets-today §4.2)",
        stays: true,
        opt_in: "",
    },
];

/// The store kinds a consumer reaches through safe's resolver: every kind
/// safe resolves a static secret of.
const READS_SAFE: &[&str] = &["file", "env", "plain", "vault-kv", "bao"];

/// THE ACCESS KEY'S COST: every aoex process that checks a step token loads
/// it — moved, each one logs in to the store and writes an audit line.
const ACCESS_KEY_COST: &str = "moved only with --kind access-key: every aoex process that checks a step token (the dispatcher, each family command) would then log in to the store and write a line of safe's audit to load it";

/// A binary key: stored base64 (the reference file says `encoding: base64`).
pub(crate) fn binary(kind: &str) -> bool {
    kind == "session-key" || kind == "access-key"
}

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
        SecretRef::compose(&self.backend, &format!("{}/{rest}", self.prefix), Some(field))
    }

    fn is_ours(&self, value: &str) -> bool {
        value.strip_prefix(&self.shown()).is_some_and(|rest| rest.starts_with('/'))
    }

    /// The destination as `--to` names it.
    fn shown(&self) -> String {
        SecretRef::compose(&self.backend, &self.prefix, None)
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

/// The keys of a vvft credentials file whose value is a secret (the others —
/// TOKEN_ID, USER, URL, CA_FILE … — name, they do not authenticate).
const ENV_SECRET_KEYS: &[&str] = &["PASSWORD", "TOKEN"];

/// `KEY=value` of an env line (`export ` and quotes allowed), or `KEY_ref: value`.
fn env_line(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let t = t.strip_prefix("export ").unwrap_or(t);
    let (k, v) = match t.split_once(':') {
        Some((k, v)) if k.trim().ends_with("_ref") && !k.contains('=') => (k, v),
        _ => t.split_once('=')?,
    };
    let k = k.trim();
    if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let v = v.trim();
    let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\''))).unwrap_or(v);
    Some((k.to_string(), v.to_string()))
}

/// An item whose value is on its configuration line itself (a vvft
/// credentials file): the line is the value's only place — rewriting it
/// takes the value out of the file, putting it back needs the store's.
fn in_line(item: &Item) -> bool {
    IN_LINE_KINDS.contains(&item.kind.as_str()) && item.source.is_some() && item.source == item.config
}

/// The kinds whose value can stand on a `KEY=value` line of an env file
/// (the line rewritten to `KEY_ref=safe://…`).
const IN_LINE_KINDS: &[&str] = &["platform-credentials", "ai-key", "docu-secret"];

/// The kinds whose consumer reads the reference through safe's resolver at
/// each use, with no command of its own to ask: the move asks the resolver
/// for that family, as the consumer does, and compares what it hands over.
const RESOLVER_READ: &[(&str, &str)] = &[("ai-key", "guip"), ("docu-secret", "docu"), ("estate-node-key", "vvft"), ("arti-read-token", "vvft")];

/// The family that reads a provider credential: `config/<family>/…` of its
/// file (prot's own ONTAP files, vvft's provider recipes).
fn provider_family(item: &Item, tree: &Tree) -> String {
    let f = item.source.as_deref().or(item.config.as_deref()).unwrap_or(Path::new(""));
    f.strip_prefix(tree.home.join("config")).ok().and_then(|r| r.components().next()).map(|c| c.as_os_str().to_string_lossy().to_string()).unwrap_or_else(|| "prot".into())
}

/// The key of an in-line item (`PASSWORD` of `pve1_8006/PASSWORD`).
fn line_key(item: &Item) -> &str {
    item.name.rsplit('/').next().unwrap_or_default()
}

/// The value on an in-line item's line, as vvft reads it: the file the
/// account's alone (0600), the line still its key's.
fn line_value(item: &Item) -> Result<Secret, String> {
    let f = item.source.as_deref().ok_or("no file")?;
    let read = fndn_prim::secret::read_secret_bytes(f).map_err(|e| format!("{}: {e}", f.display()))?;
    let text = read.text().ok_or_else(|| format!("{}: not UTF-8 text", f.display()))?;
    let n = item.line.unwrap_or(0);
    let line = text.split('\n').nth(n.saturating_sub(1)).unwrap_or("");
    match env_line(line) {
        Some((k, v)) if k == line_key(item) && !v.is_empty() => Ok(Secret::from_vec(v.into_bytes())),
        _ => Err(format!("{}:{n} is no longer the line of {} — changed since the plan", f.display(), line_key(item))),
    }
}

/// The value of an item as its consumer reads it.
fn item_value(item: &Item) -> Result<Secret, String> {
    if in_line(item) {
        return line_value(item);
    }
    read_source(&item.kind, item.source.as_deref().unwrap_or(Path::new("")))
}

/// An in-line item's line rewritten: `with` in place of the line `n`, when
/// that line is still `KEY=…` (`want`: of this value).
fn rewrite_in_line(item: &Item, with: &str, want: Option<&Secret>) -> Result<(), String> {
    let file = item.config.as_deref().ok_or("no file")?;
    let n = item.line.unwrap_or(0);
    let text = Zeroizing::new(std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?);
    let mut lines: Vec<&str> = text.split('\n').collect();
    let at = n.checked_sub(1).filter(|i| *i < lines.len()).ok_or_else(|| format!("{}: no line {n}", file.display()))?;
    match (env_line(lines[at]), want) {
        (Some((k, v)), Some(w)) if k == line_key(item) && v.as_bytes() == w.expose() => {}
        (Some((k, _)), None) if k == line_key(item) => {}
        _ => return Err(format!("{}:{n} changed since the plan — not rewritten", file.display())),
    }
    lines[at] = with;
    replace_kept(file, lines.join("\n").as_bytes())
}

/// An in-line item put back: its reference line becomes `KEY=<the value>` again.
fn undo_in_line(item: &Item, value: &Secret) -> Result<(), String> {
    let file = item.config.as_deref().ok_or("no file")?;
    let n = item.line.unwrap_or(0);
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    let at = n.checked_sub(1).filter(|i| *i < lines.len()).ok_or_else(|| format!("{}: no line {n}", file.display()))?;
    if Some(lines[at].as_str()) != item.new.as_deref() {
        return Err(format!("{}:{n} does not name the reference any more — not put back", file.display()));
    }
    let v = std::str::from_utf8(value.expose()).map_err(|_| "the store's value is no text".to_string())?;
    lines[at] = format!("{}={v}", line_key(item));
    let joined = Zeroizing::new(lines.join("\n"));
    drop(lines);
    replace_kept(file, joined.as_bytes())
}

/// What names a key's reference file (command-spec's safe_ref, which the
/// consumers read): `<key path>.ref`.
const REF_SUFFIX: &str = ".ref";

pub(crate) fn ref_file(key: &Path) -> PathBuf {
    let mut s = key.as_os_str().to_owned();
    s.push(REF_SUFFIX);
    PathBuf::from(s)
}

/// The `ref:` a reference file names (none: no such file, or no `ref:`).
pub(crate) fn ref_of(rf: &Path) -> Option<String> {
    let text = std::fs::read_to_string(rf).ok()?;
    text.lines().filter(|l| !l.starts_with(char::is_whitespace)).filter_map(key_value).find(|(k, _)| k == "ref").map(|(_, v)| v)
}

/// Does the reference file name its key file as the fallback?
fn falls_back_to_file(rf: &Path) -> bool {
    std::fs::read_to_string(rf).ok().is_some_and(|t| t.lines().filter_map(key_value).any(|(k, v)| k == "fallback" && v == "file"))
}

fn name_of(p: &Path) -> String {
    p.file_stem().and_then(|s| s.to_str()).unwrap_or_default().to_string()
}

fn segment_ok(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '+' | '=' | ',' | '~'))
}

/// Every regular file of a directory, sorted.
fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn name_of_file(p: &Path) -> String {
    p.file_name().and_then(|s| s.to_str()).unwrap_or_default().to_string()
}

/// Every `<field>_ref: file:<path>` of a YAML line (a plain or a flow
/// mapping's, the value quoted or not): (field, path, the byte range of
/// `file:<path>` in the line — what the store's reference replaces).
fn file_refs(line: &str) -> Vec<(String, String, usize, usize)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = line[from..].find("_ref:") {
        let at = from + at;
        from = at + "_ref:".len();
        let field_start = line[..at].rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).map_or(0, |i| i + 1);
        let field = &line[field_start..at];
        let rest = &line[from..];
        let lead = rest.len() - rest.trim_start().len();
        let rest = rest.trim_start();
        let (quote, body) = match rest.chars().next() {
            Some(q @ ('\'' | '"')) => (Some(q), &rest[1..]),
            _ => (None, rest),
        };
        let len = body.find(|c: char| Some(c) == quote || (quote.is_none() && (c == ',' || c == '}' || c == '#' || c.is_whitespace()))).unwrap_or(body.len());
        let Some(path) = SecretRef::file_written(&body[..len]) else { continue };
        if field.is_empty() {
            continue;
        }
        let start = from + lead + usize::from(quote.is_some());
        out.push((field.to_string(), path.to_string(), start, start + len));
    }
    out
}

/// A file of the plan, read. One that is not there holds nothing; one that
/// cannot be read may hold secrets, and is in the plan as held.
fn read_or_held(out: &mut Vec<Item>, k: &Kind, name: &str, f: &Path) -> Option<String> {
    match std::fs::read_to_string(f) {
        Ok(t) => Some(t),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                out.push(Item { kind: k.name.into(), name: name.into(), source: None, config: Some(f.to_path_buf()), line: None, old: None, new: None, reference: String::new(), verdict: Verdict::Held, why: format!("{} cannot be read ({e}): what it holds is not known", f.display()) });
            }
            None
        }
    }
}

/// THE SECRET LINES OF AN ENV FILE (`KEY=value`; `secret` says which keys
/// hold one): each an in-line item `<name>/<KEY>` whose line becomes
/// `KEY_ref=<prefix>#KEY`; a `KEY_ref=` line naming the destination is
/// `moved`. The plan names the line by its key only, never its value.
#[allow(clippy::too_many_arguments)]
fn env_items(out: &mut Vec<Item>, k: &Kind, f: &Path, rest: &str, name: &str, secret: &dyn Fn(&str) -> bool, dest: &Dest, verdict: &dyn Fn(&Kind, &str) -> (Verdict, String)) {
    let Some(text) = read_or_held(out, k, name, f) else { return };
    for (i, line) in text.split('\n').enumerate() {
        let Some((key, value)) = env_line(line) else { continue };
        if let Some(field) = key.strip_suffix("_ref") {
            if dest.is_ours(&value) {
                out.push(Item { kind: k.name.into(), name: format!("{name}/{field}"), source: None, config: Some(f.to_path_buf()), line: Some(i + 1), old: Some(line.to_string()), new: None, reference: value.clone(), verdict: Verdict::Moved, why: String::new() });
            }
            continue;
        }
        if !secret(&key) || value.is_empty() {
            continue;
        }
        let reference = dest.reference(rest, &key);
        let (mut v, mut why) = verdict(k, &key);
        if !rest.split('/').all(segment_ok) {
            (v, why) = (Verdict::Held, format!("the name `{rest}` cannot be a path of a reference"));
        }
        out.push(Item { kind: k.name.into(), name: format!("{name}/{key}"), source: Some(f.to_path_buf()), config: Some(f.to_path_buf()), line: Some(i + 1), old: Some(format!("{key}=<the value>")), new: Some(format!("{key}_ref={reference}")), reference, verdict: v, why });
    }
}

/// THE PLAN: every file secret of the tree and what happens to it. Reads
/// configuration files and the secrets' metadata, never a secret's value.
/// `store_kind` is the kind of the destination's backend (`bao`).
pub(crate) fn plan(tree: &Tree, dest: &Dest, store_kind: &str, only: &[String]) -> Vec<Item> {
    let mut out = Vec::new();
    let want = |k: &str| only.is_empty() || only.iter().any(|o| o == k);
    let verdict = |k: &Kind| -> (Verdict, String) {
        if !k.opt_in.is_empty() && !only.iter().any(|o| o == k.name) {
            (Verdict::Held, k.opt_in.to_string())
        } else if k.stays {
            (Verdict::Stays, k.note.to_string())
        } else if k.reads.contains(&store_kind) {
            // named on purpose: the plan says what it costs
            (Verdict::Move, if k.opt_in.is_empty() { String::new() } else { format!("named on purpose — {}", k.opt_in.trim_start_matches("moved only with --kind access-key: ")) })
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
            let Some(text) = read_or_held(&mut out, k, &name, &f) else { continue };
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
                    let Some(text) = read_or_held(&mut out, k, &format!("{ty}/{name}"), &f) else { continue };
                    for (i, line) in text.lines().enumerate() {
                        let Some((key, value)) = key_value(line) else { continue };
                        if key.ends_with("_ref") && dest.is_ours(&value) {
                            out.push(Item { kind: k.name.into(), name: format!("{ty}/{name}"), source: None, config: Some(f.clone()), line: Some(i + 1), old: Some(line.to_string()), new: None, reference: value.clone(), verdict: Verdict::Moved, why: String::new() });
                            continue;
                        }
                        // THE REFERENCE FORM OF A FILE (`<field>_ref: file:/path`, ClouDNS's acme
                        // connection; also inside a flow mapping `cloudns: { auth_password_ref: 'file:/p' }`):
                        // the file moves, the line names the store instead. One per line moves (a line is
                        // rewritten whole); two on one line are held — one per line, then they move.
                        let refs = file_refs(line);
                        if !refs.is_empty() {
                            for (field, path, start, end) in &refs {
                                let p = PathBuf::from(path);
                                let source = if p.is_absolute() { p } else { f.parent().unwrap_or(Path::new("/")).join(p) };
                                let reference = dest.reference(&format!("connections/{ty}/{name}"), field);
                                let (mut v, mut why) = verdict(k);
                                if refs.len() > 1 {
                                    (v, why) = (Verdict::Held, format!("{} file references on one line: write each on its own line, then they move", refs.len()));
                                }
                                let new = format!("{}{}{}", &line[..*start], reference, &line[*end..]);
                                out.push(Item { kind: k.name.into(), name: format!("{ty}/{name}"), source: Some(source), config: Some(f.clone()), line: Some(i + 1), old: Some(line.to_string()), new: Some(new), reference, verdict: v, why });
                            }
                            continue;
                        }
                        let Some(field) = key.strip_suffix("_file") else { continue };
                        if !safe_core::legacy::is_secret_like(field) || value.is_empty() {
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
            let Some(text) = read_or_held(&mut out, k, "identity.yaml", &f) else { continue };
            // the provider a line belongs to: the last `name:` of a list item (`- name: kc`), or the mapping key above it
            let mut provider = String::new();
            for (i, line) in text.lines().enumerate() {
                let t = line.trim_start();
                if let Some(rest) = t.strip_prefix("- ") {
                    if let Some(("name", v)) = key_value(rest).as_ref().map(|(k, v)| (k.as_str(), v.clone())) {
                        provider = v;
                    }
                } else if let Some((k, v)) = key_value(line) {
                    if k == "name" || (v.is_empty() && line.starts_with("  ") && !line.starts_with("    ") && k != "providers") {
                        provider = if k == "name" { v } else { k };
                    }
                }
                let Some((key, value)) = key_value(line) else { continue };
                if (key == "client_secret_ref" || key == "admin_client_secret_ref") && dest.is_ours(&value) {
                    let name = if provider.is_empty() { "client".to_string() } else { provider.clone() };
                    out.push(Item { kind: k.name.into(), name, source: None, config: Some(f.clone()), line: Some(i + 1), old: Some(line.to_string()), new: None, reference: value.clone(), verdict: Verdict::Moved, why: String::new() });
                    continue;
                }
                if key != "client_secret_file" && key != "admin_client_secret_file" {
                    continue;
                }
                let field = key.trim_end_matches("_file");
                let client = PathBuf::from(&value).file_name().and_then(|s| s.to_str()).unwrap_or("client").to_string();
                let reference = dest.reference(&format!("idp/{}", if segment_ok(&client) { client.as_str() } else { "client" }), field);
                let (v, why) = verdict(k);
                let name = if provider.is_empty() { client } else { provider.clone() };
                out.push(Item { kind: k.name.into(), name, source: Some(PathBuf::from(&value)), config: Some(f.clone()), line: Some(i + 1), old: Some(line.to_string()), new: Some(with_value(line, &key, &format!("{field}_ref"), &reference)), reference, verdict: v, why });
            }
        }
    }

    // files read by their path: the reference file beside each (`<file>.ref`) names the store
    let by_path = |out: &mut Vec<Item>, kname: &str, files: Vec<PathBuf>, rest: &dyn Fn(&Path) -> (String, String, String)| {
        if !want(kname) {
            return;
        }
        let k = kind(kname).expect("kind");
        for f in files {
            let (name, path, field) = rest(&f);
            if k.stays {
                let (v, why) = verdict(k);
                out.push(Item { kind: k.name.into(), name, source: Some(f), config: None, line: None, old: None, new: None, reference: String::new(), verdict: v, why });
                continue;
            }
            let rf = ref_file(&f);
            if let Some(named) = ref_of(&rf) {
                // named by its reference file already: in the store (this one, or another)
                out.push(Item { kind: k.name.into(), name, source: f.is_file().then_some(f.clone()), config: Some(rf), line: Some(1), old: None, new: None, reference: named, verdict: Verdict::Moved, why: String::new() });
                continue;
            }
            if !f.is_file() {
                continue;
            }
            let reference = dest.reference(&path, &field);
            let (mut v, mut why) = verdict(k);
            if !segment_ok(&name.replace('/', "@")) {
                (v, why) = (Verdict::Held, format!("the name `{name}` cannot be a path segment of a reference"));
            }
            let new = if binary(kname) { format!("ref: {reference}\nencoding: base64") } else { format!("ref: {reference}") };
            out.push(Item { kind: k.name.into(), name, source: Some(f), config: Some(rf), line: Some(1), old: None, new: Some(new), reference, verdict: v, why });
        }
    };
    // a key file, or only its reference file (the old file removed): both name the key
    let keys_in = |dir: &Path| -> Vec<PathBuf> {
        let mut v = files_with(dir, "key");
        for r in files_with(dir, "ref") {
            let k = PathBuf::from(r.to_string_lossy().trim_end_matches(REF_SUFFIX));
            if k.extension().is_some_and(|e| e == "key") && !v.contains(&k) {
                v.push(k);
            }
        }
        v.sort();
        v
    };
    let present = |p: PathBuf| -> Option<PathBuf> { (p.is_file() || ref_file(&p).is_file()).then_some(p) };
    by_path(&mut out, "service-key", keys_in(&tree.data.join("ao/service")), &|f| (name_of(f).replacen('@', "/", 1), format!("service/{}", name_of(f)), "key".into()));
    let session: Vec<PathBuf> = present(tree.data.join("ao/session.key")).into_iter().collect();
    by_path(&mut out, "session-key", session, &|f| (name_of(f), format!("user/{}", name_of(f)), "key".into()));
    let access: Vec<PathBuf> = present(tree.data.join("ao/access.key")).into_iter().collect();
    by_path(&mut out, "access-key", access, &|f| (name_of(f), format!("user/{}", name_of(f)), "key".into()));
    // vvft's platform credentials: each secret line of a <host>_<port>.env (PASSWORD, TOKEN) — the
    // single node's ($AO_HOME/config/vvft/credentials) and the estate store's (<estate store>/vvft/credentials)
    let estate = crate::inventory::estate_store(&tree.data, std::env::var("AO_ESTATE_STORE").ok());
    if want("platform-credentials") {
        let k = kind("platform-credentials").expect("kind");
        for dir in std::iter::once(tree.home.join("config/vvft/credentials")).chain(estate.iter().map(|e| e.join("vvft/credentials"))) {
            for f in files_with(&dir, "env") {
                let name = name_of(&f);
                let Some(text) = read_or_held(&mut out, k, &name, &f) else { continue };
                for (i, line) in text.split('\n').enumerate() {
                    let Some((key, value)) = env_line(line) else { continue };
                    if let Some(field) = key.strip_suffix("_ref") {
                        if dest.is_ours(&value) {
                            out.push(Item { kind: k.name.into(), name: format!("{name}/{field}"), source: None, config: Some(f.clone()), line: Some(i + 1), old: Some(line.to_string()), new: None, reference: value.clone(), verdict: Verdict::Moved, why: String::new() });
                        }
                        continue;
                    }
                    if !ENV_SECRET_KEYS.contains(&key.as_str()) || value.is_empty() {
                        continue;
                    }
                    let reference = dest.reference(&format!("vvft/credentials/{name}"), &key);
                    let (mut v, mut why) = verdict(k);
                    if !segment_ok(&name) {
                        (v, why) = (Verdict::Held, format!("the name `{name}` cannot be a path segment of a reference"));
                    }
                    // the line as planned names its key only: a value is never in a plan or a journal
                    out.push(Item { kind: k.name.into(), name: format!("{name}/{key}"), source: Some(f.clone()), config: Some(f.clone()), line: Some(i + 1), old: Some(format!("{key}=<the value>")), new: Some(format!("{key}_ref={reference}")), reference, verdict: v, why });
                }
            }
        }
    }
    // the AI providers' keys: the host's ($AO_HOME/config/ai/keys.env) and each account's own
    // ($AO_HOME/config/ai/users/<account>/keys.env) — every key line (… _API_KEY, … _TOKEN)
    if want("ai-key") {
        let k = kind("ai-key").expect("kind");
        let mut files: Vec<(String, PathBuf)> = vec![("host".into(), tree.home.join("config/ai/keys.env"))];
        if let Ok(rd) = std::fs::read_dir(tree.home.join("config/ai/users")) {
            let mut acc: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.join("keys.env").is_file()).collect();
            acc.sort();
            files.extend(acc.into_iter().map(|d| (format!("users/{}", d.file_name().and_then(|n| n.to_str()).unwrap_or_default()), d.join("keys.env"))));
        }
        for (owner, f) in files {
            // the host's Anthropic key has a second reader, the docs translator (aoex docu translate,
            // engine claude): it reads the line's reference through safe's resolver as guip does
            env_items(&mut out, k, &f, &format!("ai/{owner}"), &owner, &|key| safe_core::legacy::is_secret_like(key) || key.ends_with("_KEY"), dest, &|k, _| verdict(k));
        }
    }
    // the docs tooling's wiki targets: confluence.env's secret lines, the Wiki.js API key file;
    // docu.env is the tooling's shell settings — a secret line in it is held
    if want("docu-secret") {
        let k = kind("docu-secret").expect("kind");
        let docs = tree.home.join("config/docu");
        env_items(&mut out, k, &docs.join("confluence.env"), "docu/confluence", "confluence", &|key| safe_core::legacy::is_secret_like(key), dest, &|k, _| verdict(k));
        let held = |_: &Kind, _: &str| (Verdict::Held, "docu.env is the docs tooling's shell settings (aoex.sh reads it as settings): a secret in it has no reader of a reference — a wiki target's secret belongs in confluence.env or wikijs/api-key.txt".to_string());
        env_items(&mut out, k, &docs.join("docu.env"), "docu/settings", "docu.env", &|key| safe_core::legacy::is_secret_like(key), dest, &held);
    }
    let wikijs: Vec<PathBuf> = present(tree.home.join("config/docu/wikijs/api-key.txt")).into_iter().collect();
    by_path(&mut out, "docu-secret", wikijs, &|_| ("wikijs/api-key".into(), "docu/wikijs".into(), "api-key".into()));
    // provider credentials read by their path: prot's ONTAP accounts ($AO_HOME/config/prot/ontap/<cluster>.password)
    // and a family's provider recipes ($AO_HOME/config/<family>/providers/<provider>/<name>.password)
    let passwords_in = |dir: &Path| -> Vec<PathBuf> {
        let mut v = files_with(dir, "password");
        for r in files_with(dir, "ref") {
            let k = PathBuf::from(r.to_string_lossy().trim_end_matches(REF_SUFFIX));
            if k.extension().is_some_and(|e| e == "password") && !v.contains(&k) {
                v.push(k);
            }
        }
        v.sort();
        v
    };
    let mut providers: Vec<(String, PathBuf)> = passwords_in(&tree.home.join("config/prot/ontap")).into_iter().map(|f| (format!("prot/ontap/{}", name_of(&f)), f)).collect();
    if let Ok(rd) = std::fs::read_dir(tree.home.join("config")) {
        let mut fams: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.join("providers").is_dir()).collect();
        fams.sort();
        for fam in fams {
            let Ok(rd) = std::fs::read_dir(fam.join("providers")) else { continue };
            let mut ps: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
            ps.sort();
            for pd in ps {
                for f in passwords_in(&pd) {
                    providers.push((format!("{}/providers/{}/{}", name_of_file(&fam), name_of_file(&pd), name_of(&f)), f));
                }
            }
        }
    }
    let named: std::collections::BTreeMap<PathBuf, String> = providers.iter().map(|(n, f)| (f.clone(), n.clone())).collect();
    by_path(&mut out, "provider-credential", providers.into_iter().map(|(_, f)| f).collect(), &|f| {
        let n = named.get(f).cloned().unwrap_or_else(|| name_of(f));
        (n.clone(), n, "password".into())
    });
    // the estate's node key (the estate store's)
    let node_key: Vec<PathBuf> = estate.iter().flat_map(|e| present(e.join("node.key"))).collect();
    by_path(&mut out, "estate-node-key", node_key, &|_| ("node.key".into(), "estate".into(), "node-key".into()));
    // the node's arti read token (arti-node.sh token)
    let arti: Vec<PathBuf> = present(tree.home.join("config/arti/read-token")).into_iter().collect();
    by_path(&mut out, "arti-read-token", arti, &|_| ("read-token".into(), "arti".into(), "read-token".into()));
    let jwt: Vec<PathBuf> = present(tree.data.join("ctpl/jwt.secret")).into_iter().collect();
    by_path(&mut out, "ctpl-jwt-secret", jwt, &|_| ("jwt".into(), "ctpl".into(), "jwt".into()));
    let mut tls: Vec<PathBuf> = [tree.data.join("ao/tls/client-ca.key")].into_iter().filter(|p| p.is_file()).collect();
    if let Ok(rd) = std::fs::read_dir(&tree.data) {
        let mut fams: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path().join("guip/tls"))).filter(|p| p.is_dir()).collect();
        fams.sort();
        for d in fams {
            tls.extend(files_with(&d, "key"));
        }
    }
    by_path(&mut out, "tls-key", tls, &|f| (f.display().to_string(), String::new(), String::new()));
    // the store's own logins (openbao-node.sh approle writes them) and the snapshots' key: they stay
    let logins: Vec<PathBuf> = files_in(&tree.home.join("config/secrets/openbao")).into_iter().filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with("-id"))).collect();
    by_path(&mut out, "openbao-login", logins, &|f| (name_of_file(f), String::new(), String::new()));
    let backup: Vec<PathBuf> = [tree.home.join("config/secrets/openbao-backup.key")].into_iter().filter(|p| p.is_file()).collect();
    by_path(&mut out, "backup-key", backup, &|f| (name_of_file(f), String::new(), String::new()));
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
    /// `moving` (begun: its process died when it stays so) · `moved` (line rewritten, file kept) · `removed` (old file removed) · `back` · `failed`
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

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)?;
    sync_dir_of(path)
}

/// The directory of a file renamed into it, synced: the rename survives a loss of power.
fn sync_dir_of(path: &Path) -> std::io::Result<()> {
    match path.parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(d) => fndn_prim::durable::sync_dir(d),
        None => Ok(()),
    }
}

fn save_journal(env: &Env, j: &Journal) -> R<()> {
    let p = journal_dir(env).join(format!("{}.json", j.id));
    write_private(&p, serde_json::to_string_pretty(j).unwrap_or_default().as_bytes()).map_err(|e| SafeError::io(p.display(), e))
}

/// Every journal; one that cannot be read stops both passes: what it moved would be left out unsaid.
fn journals(env: &Env) -> R<Vec<Journal>> {
    let mut v: Vec<Journal> = Vec::new();
    for p in files_with(&journal_dir(env), "json") {
        let t = std::fs::read_to_string(&p).map_err(|e| SafeError::io(p.display(), e))?;
        v.push(serde_json::from_str(&t).map_err(|e| SafeError::Io { at: p.display().to_string(), message: format!("no journal of a move: {e}") })?);
    }
    v.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(v)
}

/// Replace line `n` (1-based) of a file, when it still reads `expect`:
/// written beside and renamed, the file's mode kept.
fn rewrite_line(file: &Path, n: usize, expect: &str, with: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut lines: Vec<&str> = text.split('\n').collect();
    let at = n.checked_sub(1).filter(|i| *i < lines.len()).ok_or_else(|| format!("{}: no line {n}", file.display()))?;
    if lines[at] != expect {
        return Err(format!("{}:{n} changed since the plan — not rewritten", file.display()));
    }
    lines[at] = with;
    replace_kept(file, lines.join("\n").as_bytes())
}

/// A file replaced whole, written beside and renamed: its mode AND ITS OWNER
/// stay — a service whose file belongs to the account that ran the move
/// reads it no more. An owner that cannot be kept replaces nothing.
fn replace_kept(file: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let was = std::fs::metadata(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let tmp = file.with_extension(format!("move.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let put = || -> std::io::Result<()> {
        write_private(&tmp, bytes)?;
        let is = std::fs::metadata(&tmp)?;
        if (is.uid(), is.gid()) != (was.uid(), was.gid()) {
            std::os::unix::fs::chown(&tmp, Some(was.uid()), Some(was.gid()))?;
        }
        // after the owner: a change of the owner may take bits of the mode
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(was.permissions().mode() & 0o7777))?;
        std::fs::rename(&tmp, file)?;
        sync_dir_of(file)
    };
    put().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("{}: {e} — left as it was", file.display())
    })
}

/// THE REFERENCE FILE WRITTEN (a key read by its path): created 0600, never
/// over one that is there (it changed since the plan).
fn write_ref_file(rf: &Path, text: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(rf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!("{}: there since the plan — not written", rf.display())
        } else {
            format!("{}: {e}", rf.display())
        }
    })?;
    f.write_all(format!("{text}\n").as_bytes()).and_then(|()| f.sync_all()).and_then(|()| sync_dir_of(rf)).map_err(|e| format!("{}: {e}", rf.display()))
}

/// The reference file removed — only while it still reads what the move wrote.
fn remove_ref_file(rf: &Path, text: &str) -> Result<(), String> {
    let now = std::fs::read_to_string(rf).map_err(|e| format!("{}: {e}", rf.display()))?;
    if now.trim_end() != text.trim_end() {
        return Err(format!("{}: changed since the move — not removed", rf.display()));
    }
    std::fs::remove_file(rf).map_err(|e| format!("{}: {e}", rf.display()))
}

/// THE ITEM'S CONFIGURATION CHANGED: its one line rewritten, or (a key
/// read by its path) its reference file written.
fn apply(item: &Item) -> Result<(), String> {
    if in_line(item) {
        return rewrite_in_line(item, item.new.as_deref().unwrap_or_default(), None);
    }
    match (&item.config, item.line, &item.old, &item.new) {
        (Some(c), Some(n), Some(old), Some(new)) => rewrite_line(c, n, old, new),
        (Some(rf), _, None, Some(new)) => write_ref_file(rf, new),
        _ => Ok(()),
    }
}

/// … and put back (an in-line item with its value: `value`).
fn undo(item: &Item, value: Option<&Secret>) -> Result<(), String> {
    if in_line(item) {
        return match value {
            Some(v) => undo_in_line(item, v),
            None => Err("its value is needed to put its line back".into()),
        };
    }
    match (&item.config, item.line, &item.old, &item.new) {
        (Some(c), Some(n), Some(old), Some(new)) => rewrite_line(c, n, new, old),
        (Some(rf), _, None, Some(new)) => remove_ref_file(rf, new),
        _ => Ok(()),
    }
}

/// Does the item's configuration still read as before the move? (A move that
/// died before it came to it.)
fn never_applied(item: &Item) -> bool {
    match (&item.config, item.line, &item.old, &item.new) {
        (Some(c), Some(n), _, Some(new)) if in_line(item) => std::fs::read_to_string(c).ok().and_then(|t| t.split('\n').nth(n - 1).map(|l| l != new && env_line(l).is_some_and(|(k, _)| k == line_key(item)))).unwrap_or(false),
        (Some(c), Some(n), Some(old), Some(_)) => std::fs::read_to_string(c).ok().and_then(|t| t.split('\n').nth(n - 1).map(|l| l == old)).unwrap_or(false),
        (Some(rf), _, None, Some(_)) => !rf.exists(),
        _ => true,
    }
}

/// Does the item's configuration still name the reference (as the move left it)?
fn still_named(item: &Item) -> bool {
    match (&item.config, item.line, &item.old, &item.new) {
        (Some(c), Some(n), Some(_), Some(new)) => std::fs::read_to_string(c).ok().and_then(|t| t.split('\n').nth(n - 1).map(|l| l == new)).unwrap_or(false),
        (Some(rf), _, None, Some(new)) => std::fs::read_to_string(rf).is_ok_and(|t| t.trim_end() == new.trim_end()),
        _ => true,
    }
}

/// A key's FINGERPRINT as command-spec's safe_ref computes it (sha256 over
/// a fixed label and the key, 16 hex digits): the consumer's load and the
/// file compared without showing either.
pub(crate) fn fingerprint(key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"ao-key-fingerprint\0");
    h.update(key);
    h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// What the consumer would hold of a value (the fingerprinted bytes): a
/// binary key decoded, ctpl's secret without its blanks.
pub(crate) fn consumed(kind: &str, stored: &Secret) -> Vec<u8> {
    use base64::Engine as _;
    if binary(kind) {
        return std::str::from_utf8(stored.expose()).ok().and_then(|t| base64::engine::general_purpose::STANDARD.decode(t.trim()).ok()).unwrap_or_default();
    }
    if kind == "ctpl-jwt-secret" {
        return stored.expose().iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
    }
    stored.expose().to_vec()
}

fn aoex_bin() -> String {
    std::env::var("AO_AOEX_BIN").ok().filter(|b| !b.is_empty()).unwrap_or_else(|| "aoex".into())
}

/// The family whose own connections hold a connection file
/// (`$AO_HOME/config/<family>/connections/…`), none for the shared ones.
fn family_of(cfg: &Path, tree: &Tree) -> Option<String> {
    let rel = cfg.strip_prefix(tree.home.join("config")).ok()?;
    let mut parts = rel.components().map(|c| c.as_os_str().to_string_lossy().to_string());
    let first = parts.next()?;
    (first != "connections" && parts.next().as_deref() == Some("connections")).then_some(first)
}

/// The vvft platform whose credentials a file is: the platform `aoex vvft
/// list platforms` names with that file.
fn vvft_platform_of(item: &Item, tree: &Tree) -> Result<String, String> {
    let file = item.source.as_deref().or(item.config.as_deref()).ok_or("no file")?;
    let out = Command::new(aoex_bin())
        .args(["vvft", "list", "platforms", "--output", "json"])
        .env("AO_HOME", &tree.home)
        .env("AO_DATA", &tree.data)
        .env_remove("AO_OUTPUT")
        .env_remove("AO_MODE")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("aoex vvft list platforms: {e}"))?;
    let v: Value = serde_json::from_slice(&out.stdout).map_err(|_| format!("aoex vvft list platforms exit {}: its answer is no JSON", out.status.code().unwrap_or(-1)))?;
    v["platforms"]
        .as_array()
        .and_then(|ps| ps.iter().find(|p| p["credentials"].as_str().is_some_and(|c| Path::new(c) == file)))
        .and_then(|p| p["uri"].as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("no platform of vvft's registry names {} as its credentials", file.display()))
}

/// THE CONSUMER'S OWN READ of a moved item, run as the consumer runs
/// (`AO_AOEX_BIN`, else `aoex` on PATH; the tree's AO_HOME and AO_DATA):
///
/// | kind | the consumer's command | passes when |
/// |---|---|---|
/// | wfen-credential | `aoex wfen test credential <name>` | exit 0 |
/// | connection-secret | `aoex prvd [--family F] check connection --connection <type>/<name>` | exit 0 |
/// | idp-client-secret | `aoex usrm check identity --provider <name>` | exit 0 |
/// | service-key | `aoex usrm check service-account --service-account <name>` | exit 0 |
/// | session-key | `aoex usrm check keys --output json` | the key's fingerprint is the file's |
/// | ctpl-jwt-secret | `aoex ctpl check jwt-secret --output json` | the fingerprint is the file's |
/// | platform-credentials | `aoex vvft verify platform --platform <the platform list platforms names with the file>` | exit 0 (vvft resolved the reference and reached the platform) |
pub(crate) fn consumer_check(item: &Item, tree: &Tree, want: &str) -> Result<(), String> {
    if let Some((_, family)) = RESOLVER_READ.iter().find(|(k, _)| *k == item.kind) {
        return resolver_check(item, tree, family, want);
    }
    if item.kind == "provider-credential" {
        return resolver_check(item, tree, &provider_family(item, tree), want);
    }
    // an ACME connection (config/connections/acme/<name>.yaml) is cert's, not prvd's: cert reads
    // its `<field>_ref` through safe's resolver at each order
    if item.kind == "connection-secret" && item.name.starts_with("acme/") {
        return resolver_check(item, tree, "cert", want);
    }
    let name = item.name.as_str();
    let args: Vec<String> = match item.kind.as_str() {
        "wfen-credential" => vec!["wfen".into(), "test".into(), "credential".into(), name.into()],
        "connection-secret" => {
            let mut a = vec!["prvd".to_string()];
            if let Some(f) = item.config.as_deref().and_then(|c| family_of(c, tree)) {
                a.extend(["--family".into(), f]);
            }
            a.extend(["check".into(), "connection".into(), "--connection".into(), name.into()]);
            a
        }
        "idp-client-secret" => vec!["usrm".into(), "check".into(), "identity".into(), "--provider".into(), name.into()],
        "service-key" => vec!["usrm".into(), "check".into(), "service-account".into(), "--service-account".into(), name.into()],
        "session-key" | "access-key" => vec!["usrm".into(), "check".into(), "keys".into(), "--output".into(), "json".into()],
        "ctpl-jwt-secret" => vec!["ctpl".into(), "check".into(), "jwt-secret".into(), "--output".into(), "json".into()],
        "platform-credentials" => vec!["vvft".into(), "verify".into(), "platform".into(), "--platform".into(), vvft_platform_of(item, tree)?],
        k => return Err(format!("no consumer check for {k}")),
    };
    let bin = aoex_bin();
    let shown = format!("aoex {}", args.join(" "));
    let out = Command::new(&bin)
        .args(&args)
        .env("AO_HOME", &tree.home)
        .env("AO_DATA", &tree.data)
        .env_remove("AO_OUTPUT")
        .env_remove("AO_MODE")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{shown}: {bin}: {e}"))?;
    let said = || -> String {
        let s: String = String::from_utf8_lossy(&out.stderr).lines().chain(String::from_utf8_lossy(&out.stdout).lines()).filter(|l| !l.trim().is_empty()).take(2).collect::<Vec<_>>().join(" / ");
        s.chars().take(300).collect()
    };
    if !out.status.success() {
        return Err(format!("{shown} exit {}: {}", out.status.code().unwrap_or(-1), said()));
    }
    if want.is_empty() {
        return Ok(());
    }
    // the consumer's fingerprint of the key it loaded
    let v: Value = serde_json::from_slice(&out.stdout).map_err(|e| format!("{shown}: its answer is no JSON: {e}"))?;
    let got = if binary(&item.kind) {
        v["keys"].as_array().and_then(|ks| ks.iter().find(|k| k["key"] == json!(name))).cloned().unwrap_or_default()
    } else {
        v
    };
    match got["fingerprint"].as_str() {
        Some(f) if f == want => Ok(()),
        Some(f) => Err(format!("{shown}: the consumer loaded another key (fingerprint {f}, the file's {want})")),
        None => Err(format!("{shown}: the consumer has no key: {}", got["refused"].as_str().unwrap_or("no fingerprint in its answer"))),
    }
}

/// THE RESOLVER'S READ FOR A FAMILY (a consumer that reads its reference
/// at each use, through safe's resolver, with no command of its own):
/// `aoex-safe resolve ref --reference <reference> --family <family>`, this binary, run
/// as the consumer runs it; passes when what it hands over has the value's
/// fingerprint.
fn resolver_check(item: &Item, tree: &Tree, family: &str, want: &str) -> Result<(), String> {
    let bin = std::env::current_exe().map_err(|e| format!("this program: {e}"))?;
    let shown = format!("aoex safe resolve ref --reference {} --family {family}", item.reference);
    let out = Command::new(&bin)
        .args(["resolve", "ref", "--reference", &item.reference, "--family", family, "--reason", "move secrets: the consumer's read"])
        .env("AO_HOME", &tree.home)
        .env("AO_DATA", &tree.data)
        .env(command_spec::safe_ref::RESOLVING_ENV, "1")
        .env_remove("AO_OUTPUT")
        .env_remove("AO_MODE")
        .env_remove("AO_DRY_RUN")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{shown}: {e}"))?;
    let value = Zeroizing::new(out.stdout);
    if !out.status.success() {
        let e: String = String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect();
        return Err(format!("{shown} exit {}: {e}", out.status.code().unwrap_or(-1)));
    }
    let got = fingerprint(&value);
    if got != want {
        return Err(format!("{shown}: the resolver handed over another value (fingerprint {got}, the file's {want})"));
    }
    Ok(())
}

/// A secret file's value, as its consumer reads it: prvd's rule (mode 0600
/// or stricter, one trailing newline dropped); a binary key whole (0600),
/// base64 — as the store keeps it.
fn read_source(kind: &str, p: &Path) -> Result<Secret, String> {
    if binary(kind) {
        use base64::Engine as _;
        // every byte: a key may end with one that is a line end in a text
        let k = fndn_prim::secret::read_secret_bytes(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if k.len() < 32 {
            return Err(format!("{}: {} bytes — a key has at least 32", p.display(), k.len()));
        }
        return Ok(Secret::from_vec(base64::engine::general_purpose::STANDARD.encode(k.expose()).into_bytes()));
    }
    let s = fndn_prim::secret::read_secret_file(p).map_err(|e| format!("{}: {e}", p.display()))?;
    s.text().map(|t| Secret::from_vec(t.as_bytes().to_vec())).ok_or_else(|| format!("{}: not UTF-8 text", p.display()))
}

/// The bytes a removed file is written again with, as its family writes
/// it: a binary key decoded; a service account's key and ctpl's secret as
/// they are (op/usrm and ctpl write no newline); a secret file a person
/// wrote with its newline.
fn file_bytes(kind: &str, stored: &Secret) -> Result<Zeroizing<Vec<u8>>, String> {
    if binary(kind) {
        let k = consumed(kind, stored);
        if k.is_empty() {
            return Err("the store's value is no base64 key".into());
        }
        return Ok(Zeroizing::new(k));
    }
    let mut b = Zeroizing::new(stored.expose().to_vec());
    if !matches!(kind, "service-key" | "ctpl-jwt-secret") {
        b.push(b'\n');
    }
    Ok(b)
}

fn same(a: &Secret, b: &Secret) -> bool {
    a.expose() == b.expose()
}

/// How long the read-back waits for the member it asks to hold what was just stored.
pub(crate) const READ_BACK_WAIT: std::time::Duration = std::time::Duration::from_secs(8);

/// The read-back through the destination's own login, compared in memory. The write went to the
/// store's active member; the login of a node asks its own member first, and a standby that answers
/// reads applies the write a moment later — "not found" (or the value of before) right after a store is
/// that moment, not a refusal. It is asked again until `wait` is over; the last answer is the error.
pub(crate) fn read_back(rd: &dyn SecretBackend, r: &SecretRef, ctx: &AccessContext, value: &Secret, wait: std::time::Duration) -> Result<(), String> {
    let started = std::time::Instant::now();
    let mut pause = std::time::Duration::from_millis(100);
    loop {
        let err = match pollster::block_on(rd.get(r, ctx)) {
            Ok(back) if same(&back, value) => return Ok(()),
            Ok(_) => "stored, but the read-back differs".to_string(),
            Err(e) => format!("stored, but the destination's login cannot read it: {e} — its OpenBao policy (openbao-init.sh policies)"),
        };
        if started.elapsed() + pause > wait {
            return Err(err);
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(std::time::Duration::from_secs(1));
    }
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
    /// what AO's policy has no rule for: (principal, operation, reference)
    missing: Vec<(String, String, String)>,
}

/// THE RULES AO'S POLICY LACKS, as the text an administrator adds to
/// `policy.yaml`: one rule per principal and reference with the operations
/// refused there, each reference whole (its backend, path and field) — the
/// smallest rule that lets the move through, no pattern. This command adds
/// none. Empty: nothing is missing.
pub(crate) fn missing_rules(missing: &[(String, String, String)]) -> String {
    let mut by: std::collections::BTreeMap<(&str, &str), Vec<&str>> = std::collections::BTreeMap::new();
    for (who, op, reference) in missing {
        let ops = by.entry((who.as_str(), reference.as_str())).or_default();
        if !ops.contains(&op.as_str()) {
            ops.push(op);
        }
    }
    let quoted = |t: &str| format!("\"{}\"", t.replace('\\', "\\\\").replace('"', "\\\""));
    by.iter().map(|((who, reference), ops)| format!("  - refs: {}\n    principals: [{}]\n    operations: [{}]\n    note: \"aoex safe move secrets\"\n", quoted(reference), quoted(who), ops.join(", "))).collect()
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
    /// a value the store holds already at a reference is replaced (a new version)
    pub(crate) replace: bool,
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
        return Err(usage("--confirm-by".into(), "consumer (the consumer reads it, the default) · store (the store reads it back)".into()));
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
    let mut j = Journal { id: id.clone(), to: dest.shown(), via: via_id.clone(), by: ctx.principal.id(), entries: Vec::new() };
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
        let wr = if via_id == dest.backend { r.clone() } else { SecretRef::parse(&SecretRef::compose(&via_id, r.path(), r.field()))? };
        let ev = Event::of(&wr, Operation::Store, &ctx);
        // AO's policy: the writer may store, the destination's reader probe
        let (store, probe) = (policy.decide(&wr, Operation::Store, &ctx), policy.decide(&r, Operation::Probe, &ctx));
        // a refusal because no rule is there at all (not a rule's requirement that fails): the rule to add
        for (d, op, at) in [(&store, Operation::Store, &wr), (&probe, Operation::Probe, &r)] {
            if d.as_ref().is_err_and(|e| e.to_string().contains("rule allows ")) {
                tally.missing.push((ctx.principal.id(), op.to_string(), at.canonical()));
            }
        }
        let allowed = match store.and_then(|s| probe.map(|_| s)) {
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
        if let Err(e) = item_value(item) {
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
        // THE JOURNAL FIRST: a process that dies in the middle leaves an entry `moving`, which
        // --back and --remove-old know
        j.entries.push(Entry { item: item.clone(), state: "moving".into(), detail: String::new() });
        save_journal(env, &j)?;
        let outcome: Result<String, String> = (|| {
            let value = item_value(item)?;
            // what the consumer must load: the file's key, by its fingerprint
            let want = if matches!(item.kind.as_str(), "session-key" | "access-key" | "ctpl-jwt-secret") || RESOLVER_READ.iter().any(|(k, _)| *k == item.kind) { fingerprint(&consumed(&item.kind, &value)) } else { String::new() };
            // stored unless the store holds it already (a rerun writes no new version); ANOTHER value
            // there (another node's secret of the same name, an older one) is not overwritten unless
            // --replace says so
            let have = match pollster::block_on(w.get(&wr, &ctx)) {
                Ok(h) => Some(h),
                Err(SafeError::NotFound { .. }) => None,
                // asked to replace whatever is there: it need not be read
                Err(_) if a.replace => None,
                Err(e) => return Err(format!("what the store holds at {} cannot be read: {e} — nothing written (--replace writes without looking)", item.reference)),
            };
            if have.as_ref().is_some_and(|h| !same(h, &value)) && !a.replace {
                return Err(format!(
                    "the store holds another value at {} — another node's secret of the same name, or an older one: not overwritten (this node's secrets to their own path: --to safe://{}/{}/nodes/<node>; a secret changed in its file on purpose: --replace)",
                    item.reference, dest.backend, dest.prefix
                ));
            }
            if !have.as_ref().is_some_and(|h| same(h, &value)) {
                pollster::block_on(w.store(&wr, Secret::from_vec(value.expose().to_vec()), &ctx)).map_err(|e| format!("the store: {e}"))?;
            }
            // read back as the daemons log in (the destination's login), compared in memory
            read_back(rd.as_ref(), &r, &ctx, &value, READ_BACK_WAIT)?;
            // a value on its line itself stays at hand: a failed check puts the line back with it
            let kept = if in_line(item) { Some(value) } else { drop(value); None };
            let (Some(cfg), Some(_)) = (&item.config, &item.new) else {
                return Ok("stored (no configuration names it)".into());
            };
            if in_line(item) {
                rewrite_in_line(item, item.new.as_deref().unwrap_or_default(), kept.as_ref())?;
            } else {
                apply(item)?;
            }
            let what = if item.old.is_none() { "written" } else { "rewritten" };
            if a.verify == "consumer" {
                if let Err(e) = consumer_check(item, &tree, &want) {
                    let undone = undo(item, kept.as_ref()).map(|_| "the configuration is put back".to_string()).unwrap_or_else(|u| format!("PUT IT BACK BY HAND: {u}"));
                    return Err(format!("the consumer cannot read it: {e} — {undone}"));
                }
                Ok(format!("stored, read back, {} {what}, the consumer reads it", cfg.display()))
            } else {
                Ok(format!("stored, read back, {} {what} (the consumer not asked: --confirm-by store)", cfg.display()))
            }
        })();
        let mut line = ("ok", format!("move secrets {id}: {} {} → stored, rule {}", item.kind, source.display(), allowed.rule));
        match outcome {
            Ok(d) => {
                tally.done += 1;
                v["result"] = json!("moved");
                v["detail"] = json!(d.clone());
                ended(&mut j, "moved", d);
                save_journal(env, &j)?;
            }
            Err(e) => {
                tally.failed += 1;
                line = ("failed", format!("move secrets {id}: {} {}: {e}", item.kind, source.display()));
                v["result"] = json!("failed");
                v["detail"] = json!(e.clone());
                ended(&mut j, "failed", e);
                save_journal(env, &j)?;
            }
        }
        // after the journal: a line that cannot be written stops the run, and leaves nothing unknown
        audit(env, ev.result(line.0, &line.1))?;
        shown.push(v);
    }
    for d in [&writer, &reader].into_iter().flatten() {
        crate::leases::end_session(env, d, &ctx);
    }
    report(&a, &items, &shown, &j, &tally, &dest, &via_id);
    Ok(if tally.failed > 0 { 1 } else if tally.refused { 3 } else { 0 })
}

/// The newest entry's end.
fn ended(j: &mut Journal, state: &str, detail: String) {
    if let Some(e) = j.entries.last_mut() {
        e.state = state.into();
        e.detail = detail;
    }
}

fn report(a: &Args, items: &[Item], shown: &[Value], j: &Journal, t: &Tally, dest: &Dest, via: &str) {
    let count = |v: Verdict| items.iter().filter(|i| i.verdict == v).count();
    let rules = missing_rules(&t.missing);
    if a.json {
        print_json(&json!({ "dry_run": a.dry, "to": dest.shown(), "via": via, "journal": if j.entries.is_empty() { Value::Null } else { json!(j.id) }, "missing_rules": rules,
            "counts": { "move": count(Verdict::Move), "held": count(Verdict::Held), "stays": count(Verdict::Stays), "moved": count(Verdict::Moved), "done": t.done, "failed": t.failed }, "items": shown }));
        return;
    }
    if a.dry {
        eprintln!("aoex safe move secrets: DRY RUN: nothing changed — {} to move, {} held, {} stay outside, {} moved already", count(Verdict::Move), count(Verdict::Held), count(Verdict::Stays), count(Verdict::Moved));
    }
    if items.iter().any(|i| i.kind == "access-key" && i.verdict == Verdict::Move) {
        eprintln!("aoex safe move secrets: WARNING: the access key moves — every aoex process that checks a step token (the dispatcher, each family command) will log in to the store and write a line of safe's audit to load it; a store that cannot answer leaves those checks without a key (moves.md §1)");
    }
    for v in shown {
        let verdict = v["verdict"].as_str().unwrap_or_default();
        let word = v["result"].as_str().unwrap_or(verdict);
        let src = v["source"].as_str().unwrap_or("");
        println!("{word:<10} {:<20} {}", v["kind"].as_str().unwrap_or_default(), if src.is_empty() { v["name"].as_str().unwrap_or_default() } else { src });
        if verdict == "move" {
            println!("{:<10} value → {}{}", "", v["reference"].as_str().unwrap_or_default(), if via != dest.backend { format!(" (written through {via})") } else { String::new() });
            match (v["config"].as_str(), v["line"].as_u64(), v["old"].as_str()) {
                (Some(c), Some(n), Some(old)) => {
                    println!("{:<10} {c}:{n}", "");
                    println!("{:<10}   - {}", "", old.trim());
                    println!("{:<10}   + {}", "", v["new"].as_str().unwrap_or_default().trim());
                }
                (Some(c), _, None) => {
                    println!("{:<10} {c} (new, 0600)", "");
                    for l in v["new"].as_str().unwrap_or_default().lines() {
                        println!("{:<10}   + {}", "", l.trim());
                    }
                }
                _ => {}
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
        println!("{} moved, {} failed{}; the old files stay until `aoex safe move secrets --remove-old true` (after the consumers ran with the references); `--back true` reverses", t.done, t.failed, if j.entries.is_empty() { String::new() } else { format!(" — journal {}", j.id) });
    }
    println!("break-glass material stays outside the store: it must work while the store is down");
    if !rules.is_empty() {
        println!("AO's policy has no rule for {} access(es) this move needs. An administrator adds these rules under `policy:` of policy.yaml in safe's configuration directory — this command added none:", t.missing.len());
        print!("{rules}");
    }
}

/// THE SECOND PASS: the old file of every moved item removed — when its line
/// still names the reference and the store holds exactly the file's value.
fn remove_old(env: &Env, a: &Args, ctx: &AccessContext) -> R<u8> {
    let backends = env.backends()?;
    let mut out: Vec<Value> = Vec::new();
    let (mut done, mut failed) = (0, 0);
    let mut drivers: BTreeMap<String, Arc<dyn SecretBackend>> = BTreeMap::new();
    for mut j in journals(env)? {
        let mut changed = false;
        let mut stop: Option<SafeError> = None;
        for e in j.entries.iter_mut().filter(|e| (e.state == "moved" || e.state == "moving" && !never_applied(&e.item)) && (a.kinds.is_empty() || a.kinds.contains(&e.item.kind))) {
            let Some(src) = e.item.source.clone() else { continue };
            let mut v = json!({ "kind": e.item.kind, "source": src, "reference": e.item.reference, "journal": j.id });
            if !still_named(&e.item) {
                failed += 1;
                v["result"] = json!("kept");
                v["detail"] = json!("its configuration line does not name the reference any more — the file is kept");
                out.push(v);
                continue;
            }
            // a value on its line left its file with the line: the file keeps its other lines
            if in_line(&e.item) {
                if !a.dry {
                    e.state = "removed".into();
                    changed = true;
                }
                done += usize::from(!a.dry);
                v["result"] = json!(if a.dry { "would remove" } else { "removed" });
                v["detail"] = json!(format!("the value left {} when its line was rewritten — the file stays with its other lines", src.display()));
                out.push(v);
                continue;
            }
            if !src.exists() {
                e.state = "removed".into();
                changed = true;
                continue;
            }
            // a reference file that names the file as its fallback keeps it
            if e.item.old.is_none() && e.item.config.as_deref().is_some_and(falls_back_to_file) {
                v["result"] = json!("kept");
                v["detail"] = json!("its reference file names the file as its fallback (fallback: file)");
                out.push(v);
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
                let file = read_source(&e.item.kind, &src)?;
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
                    stop = audit(env, Event::of(&r, Operation::Probe, ctx).result("ok", &format!("move secrets {}: the old file {} removed (equal to the store's value)", j.id, src.display()))).err();
                    v["result"] = json!("removed");
                }
                Err(m) => {
                    failed += 1;
                    v["result"] = json!("kept");
                    v["detail"] = json!(m);
                }
            }
            out.push(v);
            if stop.is_some() {
                break;
            }
        }
        if changed && !a.dry {
            save_journal(env, &j)?;
        }
        // no change without its audit line: the run stops, the journal knows what was done
        if let Some(e) = stop {
            return Err(e);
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
    let mut all = journals(env)?;
    all.reverse(); // the newest run first
    for mut j in all {
        let mut changed = false;
        let mut stop: Option<SafeError> = None;
        for e in j.entries.iter_mut().filter(|e| matches!(e.state.as_str(), "moved" | "removed" | "moving") && (a.kinds.is_empty() || a.kinds.contains(&e.item.kind))) {
            let mut v = json!({ "kind": e.item.kind, "source": e.item.source, "reference": e.item.reference, "journal": j.id });
            let src = e.item.source.clone().unwrap_or_default();
            // a run that died before its configuration (or after it was put back): nothing to put back
            if never_applied(&e.item) && (in_line(&e.item) || src.exists()) {
                if !a.dry {
                    e.state = "back".into();
                    changed = true;
                }
                v["result"] = json!("unchanged");
                v["detail"] = json!("a run was interrupted: its configuration names the old place already");
                out.push(v);
                continue;
            }
            if a.dry {
                v["result"] = json!("would put back");
                let config = match (&e.item.config, &e.item.old) {
                    (Some(c), Some(old)) => format!("{}:{} → {}", c.display(), e.item.line.unwrap_or(0), old.trim()),
                    (Some(c), None) => format!("{} removed", c.display()),
                    _ => String::new(),
                };
                v["detail"] = json!(if in_line(&e.item) { format!("{}:{} names its value again (from the store)", src.display(), e.item.line.unwrap_or(0)) } else { format!("{config}{}", if src.exists() { String::new() } else { format!("; {} written again from the store", src.display()) }) });
                out.push(v);
                continue;
            }
            let r = SecretRef::parse(&e.item.reference)?;
            let res: Result<String, String> = (|| {
                let mut said = Vec::new();
                if in_line(&e.item) {
                    // the line again with its value — from the store
                    let d = match drivers.get(r.backend()) {
                        Some(d) => d.clone(),
                        None => {
                            let d = driver(env, &backends.resolve(r.backend()).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                            drivers.insert(r.backend().to_string(), d.clone());
                            d
                        }
                    };
                    env.policy().map_err(|e| e.to_string())?.decide(&r, Operation::Probe, ctx).map_err(|e| e.to_string())?;
                    let value = pollster::block_on(d.get(&r, ctx)).map_err(|e| format!("its line needs the store's value: {e}"))?;
                    undo(&e.item, Some(&value))?;
                    return Ok(format!("{}:{} names its value again (from the store)", src.display(), e.item.line.unwrap_or(0)));
                }
                // a rotation gave the reference file another reference: the store's value here is the
                // OLD secret, and the way back would write it and then fail
                if !still_named(&e.item) {
                    return Err("its configuration does not name the reference any more (rotated or changed since the move) — nothing written".into());
                }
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
                    let bytes = file_bytes(&e.item.kind, &value)?;
                    write_private(&src, &bytes).map_err(|e| format!("{}: {e}", src.display()))?;
                    said.push(format!("{} written again from the store (0600)", src.display()));
                }
                if let Some(c) = &e.item.config {
                    undo(&e.item, None)?;
                    said.push(match (e.item.line, &e.item.old) {
                        (Some(n), Some(_)) => format!("{}:{n} names the file again", c.display()),
                        _ => format!("{} removed: the file is read again", c.display()),
                    });
                }
                Ok(said.join("; "))
            })();
            match res {
                Ok(d) => {
                    done += 1;
                    e.state = "back".into();
                    changed = true;
                    stop = audit(env, Event::of(&r, Operation::Probe, ctx).result("ok", &format!("move secrets {} back: {d}", j.id))).err();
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
            if stop.is_some() {
                break;
            }
        }
        if changed {
            save_journal(env, &j)?;
        }
        if let Some(e) = stop {
            return Err(e);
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

    /// A member that lags: the first `late` reads answer as before the store.
    struct Lagging {
        late: std::sync::atomic::AtomicUsize,
        before: Option<Vec<u8>>,
        value: Vec<u8>,
    }

    // the trait's `get` as async-trait spells it (the cli has no async-trait of its own)
    impl SecretBackend for Lagging {
        fn id(&self) -> &str {
            "bao"
        }
        fn kind(&self) -> &str {
            "bao"
        }
        fn capabilities(&self) -> safe_core::SecretCaps {
            safe_core::SecretCaps { get: true, ..Default::default() }
        }
        fn get<'a, 'b, 'c, 'f>(&'a self, r: &'b SecretRef, _ctx: &'c AccessContext) -> std::pin::Pin<Box<dyn std::future::Future<Output = safe_core::Result<Secret>> + Send + 'f>>
        where
            'a: 'f,
            'b: 'f,
            'c: 'f,
            Self: 'f,
        {
            use std::sync::atomic::Ordering;
            let answer = if self.late.load(Ordering::SeqCst) > 0 {
                self.late.fetch_sub(1, Ordering::SeqCst);
                match &self.before {
                    Some(v) => Ok(Secret::from_vec(v.clone())),
                    None => Err(SafeError::NotFound { reference: r.canonical(), backend: "bao".into() }),
                }
            } else {
                Ok(Secret::from_vec(self.value.clone()))
            };
            Box::pin(async move { answer })
        }
    }

    #[test]
    fn the_read_back_waits_for_a_member_that_lags() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        let r = SecretRef::parse("safe://bao/kv/ao/nodes/ao02/vvft/credentials/h_1#TOKEN").unwrap();
        let ctx = AccessContext::new(caller(), Channel::Cli, "unit");
        let value = Secret::from_vec(b"new".to_vec());
        // not found twice (the standby has not applied the write), then there
        let lag = Lagging { late: AtomicUsize::new(2), before: None, value: b"new".to_vec() };
        read_back(&lag, &r, &ctx, &value, Duration::from_secs(5)).unwrap();
        assert_eq!(lag.late.load(Ordering::SeqCst), 0);
        // the value of before once (a --replace), then the new one
        let old = Lagging { late: AtomicUsize::new(1), before: Some(b"old".to_vec()), value: b"new".to_vec() };
        read_back(&old, &r, &ctx, &value, Duration::from_secs(5)).unwrap();
        // never there: the error of the last answer, after the wait and not before
        let never = Lagging { late: AtomicUsize::new(usize::MAX), before: None, value: b"new".to_vec() };
        let t = std::time::Instant::now();
        let e = read_back(&never, &r, &ctx, &value, Duration::from_millis(400)).unwrap_err();
        assert!(e.contains("cannot read it") && e.contains("openbao-init.sh policies"), "{e}");
        assert!(t.elapsed() >= Duration::from_millis(300) && t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        // another value for good: said as a difference
        let other = Lagging { late: AtomicUsize::new(usize::MAX), before: Some(b"old".to_vec()), value: b"new".to_vec() };
        assert_eq!(read_back(&other, &r, &ctx, &value, Duration::from_millis(150)).unwrap_err(), "stored, but the read-back differs");
    }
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
        put(&t.data.join("ao/identity.yaml"), "providers:\n  - name: kc\n    kind: keycloak\n    client_secret_file: /app/config/secrets/keycloak/ao-fleet\n", 0o640);
        put(&t.data.join("ao/service/wfen.key"), "k\n", 0o600);
        put(&t.data.join("ao/service/prot@runner.key"), "k\n", 0o600);
        put(&t.data.join("ao/service/gone.key.ref"), "ref: safe://bao/kv/ao/service/gone#key\n", 0o600);
        put(&t.data.join("ao/session.key"), &"k".repeat(32), 0o600);
        put(&t.data.join("ao/access.key"), &"k".repeat(32), 0o600);
        put(&t.data.join("ao/tls/client-ca.key"), "k\n", 0o600);
        put(&t.data.join("ao/break-glass.toml"), "k\n", 0o600);
        put(&h.join("config/vvft/credentials/pve1_8006.env"), "USER=x\nexport PASSWORD=\"pw-1\"\nTOKEN_ref=safe://bao/kv/ao/vvft/credentials/pve1_8006#TOKEN\n", 0o600);
        put(&t.data.join("cephfs/estate/vvft/credentials/vc1_443.env"), "USER=administrator@vsphere.local\nPASSWORD=pw-2\n", 0o600);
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
        assert!(c.iter().all(|i| i.verdict == Verdict::Move), "prvd-conn reads safe:// in a _ref");
        let pw = c.iter().find(|i| i.name == "ssh/host1").unwrap();
        assert!(pw.source.as_ref().unwrap().ends_with("config/prot/connections/ssh/pw"));
        assert_eq!(pw.new.as_deref(), Some("password_ref: safe://bao/kv/ao/connections/ssh/host1#password"));
        assert_eq!(family_of(pw.config.as_ref().unwrap(), &t).as_deref(), Some("prot"));
        assert_eq!(family_of(c.iter().find(|i| i.name == "s3/archive").unwrap().config.as_ref().unwrap(), &t), None);
        // the identity provider's secret: by the provider's name, its line rewritten
        let idp = by("idp-client-secret");
        assert_eq!((idp[0].verdict.clone(), idp[0].name.as_str()), (Verdict::Move, "kc"));
        assert_eq!(idp[0].reference, "safe://bao/kv/ao/idp/ao-fleet#client_secret");
        assert_eq!(idp[0].new.as_deref(), Some("    client_secret_ref: safe://bao/kv/ao/idp/ao-fleet#client_secret"));
        // keys read by their path: a reference file beside each
        let sk = by("service-key");
        let w = sk.iter().find(|i| i.name == "wfen").unwrap();
        assert_eq!((w.verdict.clone(), w.reference.as_str()), (Verdict::Move, "safe://bao/kv/ao/service/wfen#key"));
        assert!(w.config.as_ref().unwrap().ends_with("ao/service/wfen.key.ref") && w.old.is_none());
        assert_eq!(w.new.as_deref(), Some("ref: safe://bao/kv/ao/service/wfen#key"));
        assert_eq!(sk.iter().find(|i| i.name == "prot/runner").unwrap().reference, "safe://bao/kv/ao/service/prot@runner#key", "a family-local account");
        let gone = sk.iter().find(|i| i.name == "gone").unwrap();
        assert_eq!((gone.verdict.clone(), gone.source.is_none()), (Verdict::Moved, true), "only its reference file left: moved");
        let keys = by("session-key");
        assert_eq!(keys.len(), 1);
        assert!(keys[0].verdict == Verdict::Move && keys[0].new.as_deref().unwrap().ends_with("\nencoding: base64"));
        // the access key: held unless named (every token check would log in to the store)
        let ak = by("access-key");
        assert_eq!((ak.len(), ak[0].verdict.clone()), (1, Verdict::Held));
        assert!(ak[0].why.contains("--kind access-key") && ak[0].why.contains("log in to the store"), "{}", ak[0].why);
        let named = plan(&t, &dest(), "bao", &["access-key".into()]);
        assert_eq!(named.len(), 1);
        assert_eq!((named[0].verdict.clone(), named[0].reference.as_str()), (Verdict::Move, "safe://bao/kv/ao/user/access#key"));
        assert!(named[0].why.contains("named on purpose"), "{}", named[0].why);
        assert_eq!(by("ctpl-jwt-secret")[0].verdict, Verdict::Move);
        // vvft's platform credentials: each secret line moves (the line names its key, never its value),
        // a reference line is moved already; the single node's and the estate store's files
        let vv = by("platform-credentials");
        assert_eq!(vv.len(), 3, "{vv:?}");
        let pw = vv.iter().find(|i| i.name == "pve1_8006/PASSWORD").unwrap();
        assert_eq!((pw.verdict.clone(), pw.line, pw.old.as_deref(), pw.new.as_deref()), (Verdict::Move, Some(2), Some("PASSWORD=<the value>"), Some("PASSWORD_ref=safe://bao/kv/ao/vvft/credentials/pve1_8006#PASSWORD")));
        assert!(in_line(pw) && line_value(pw).unwrap().expose() == b"pw-1");
        assert_eq!(vv.iter().find(|i| i.name == "pve1_8006/TOKEN").unwrap().verdict, Verdict::Moved);
        let est = vv.iter().find(|i| i.name == "vc1_443/PASSWORD").unwrap();
        assert!(est.source.as_ref().unwrap().ends_with("cephfs/estate/vvft/credentials/vc1_443.env") && est.verdict == Verdict::Move);
        assert!(vv.iter().all(|i| !i.name.ends_with("/USER")), "a user names, it does not authenticate");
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
    fn the_files_read_by_path_of_prot_vvft_arti_the_estate_and_a_file_reference_of_a_connection_move() {
        let (_d, t) = tree();
        let h = &t.home;
        put(&h.join("config/vvft/providers/ontap-sim/admin.password"), "pw\n", 0o600);
        put(&h.join("config/vvft/providers/ontap-sim/aoprot.password"), "pw\n", 0o600);
        put(&h.join("config/vvft/providers/ontap-sim/settings.env"), "SIM_NAME=ontap-sim\n", 0o600);
        put(&h.join("config/prot/ontap/c1.example.com.password"), "pw\n", 0o600);
        put(&h.join("config/prot/ontap/c2.password.ref"), "ref: safe://bao/kv/ao/prot/ontap/c2#password\n", 0o600);
        put(&t.data.join("cephfs/estate/node.key"), &"a".repeat(64), 0o600);
        put(&h.join("config/arti/read-token"), "tok\n", 0o600);
        put(&h.join("config/connections/acme/cloudns.yaml"), "provider: cloudns\nauth_id: '123'\nauth_password_ref: file:/app/config/secrets/cert/cloudns-password\nempty_ref: file:\n", 0o640);
        let p = plan(&t, &dest(), "bao", &[]);
        let one = |k: &str, n: &str| p.iter().find(|i| i.kind == k && i.name == n).unwrap_or_else(|| panic!("{k} {n}: {p:#?}")).clone();
        let a = one("provider-credential", "vvft/providers/ontap-sim/admin");
        assert_eq!((a.verdict.clone(), a.reference.as_str()), (Verdict::Move, "safe://bao/kv/ao/vvft/providers/ontap-sim/admin#password"));
        assert!(a.config.as_ref().unwrap().ends_with("admin.password.ref"));
        assert_eq!(a.new.as_deref(), Some("ref: safe://bao/kv/ao/vvft/providers/ontap-sim/admin#password"));
        assert_eq!(one("provider-credential", "prot/ontap/c1.example.com").reference, "safe://bao/kv/ao/prot/ontap/c1.example.com#password");
        assert_eq!(one("provider-credential", "prot/ontap/c2").verdict, Verdict::Moved, "only its reference file: moved");
        assert!(!p.iter().any(|i| i.kind == "provider-credential" && i.name.contains("settings")), "settings.env is no credential");
        let k = one("estate-node-key", "node.key");
        assert_eq!((k.verdict, k.reference.as_str()), (Verdict::Move, "safe://bao/kv/ao/estate#node-key"));
        assert_eq!(one("arti-read-token", "read-token").reference, "safe://bao/kv/ao/arti#read-token");
        let c = one("connection-secret", "acme/cloudns");
        assert_eq!(c.verdict, Verdict::Move);
        assert_eq!(c.source.as_deref(), Some(Path::new("/app/config/secrets/cert/cloudns-password")));
        assert_eq!(c.old.as_deref(), Some("auth_password_ref: file:/app/config/secrets/cert/cloudns-password"));
        assert_eq!(c.new.as_deref(), Some("auth_password_ref: safe://bao/kv/ao/connections/acme/cloudns#auth_password"));
        assert_eq!(p.iter().filter(|i| i.name == "acme/cloudns").count(), 1, "an empty file: reference names nothing");
        // a flow mapping's reference: only its value replaced, the quotes kept
        assert_eq!(file_refs("  cloudns: { auth_id_ref: 'env:A', auth_password_ref: 'file:/x/pw' }"), vec![("auth_password".to_string(), "/x/pw".to_string(), 55, 65)]);
        let flow = "  cloudns: { auth_id_ref: 'env:A', auth_password_ref: 'file:/x/pw' }";
        let (_, _, from, to) = file_refs(flow).remove(0);
        assert_eq!(format!("{}{}{}", &flow[..from], "safe://bao/kv/ao/connections/acme/x#auth_password", &flow[to..]), "  cloudns: { auth_id_ref: 'env:A', auth_password_ref: 'safe://bao/kv/ao/connections/acme/x#auth_password' }");
        assert_eq!(file_refs("a_ref: file:/p # c").len(), 1);
        assert_eq!(file_refs("a_ref: file:pw")[0].1, "pw", "relative: from the configuration's directory");
        assert_eq!(file_refs("a_ref: file:/p, b_ref: file:/q").len(), 2);
        assert!(file_refs("a_ref: env:X").is_empty() && file_refs("a_ref: file:").is_empty() && file_refs("_ref: file:/p").is_empty());
        // the consumers: the resolver as the family that reads each
        assert_eq!(provider_family(&a, &t), "vvft");
        assert_eq!(provider_family(&one("provider-credential", "prot/ontap/c1.example.com"), &t), "prot");
        assert!(RESOLVER_READ.contains(&("estate-node-key", "vvft")) && RESOLVER_READ.contains(&("arti-read-token", "vvft")));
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
    fn a_reference_file_is_written_once_and_removed_only_as_written() {
        let d = tempfile::tempdir().unwrap();
        let key = d.path().join("session.key");
        let item = Item {
            kind: "session-key".into(),
            name: "session".into(),
            source: Some(key.clone()),
            config: Some(ref_file(&key)),
            line: Some(1),
            old: None,
            new: Some("ref: safe://bao/kv/ao/user/session#key\nencoding: base64".into()),
            reference: "safe://bao/kv/ao/user/session#key".into(),
            verdict: Verdict::Move,
            why: String::new(),
        };
        apply(&item).unwrap();
        let rf = ref_file(&key);
        assert_eq!(std::fs::read_to_string(&rf).unwrap(), "ref: safe://bao/kv/ao/user/session#key\nencoding: base64\n");
        assert_eq!(std::fs::metadata(&rf).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(ref_of(&rf).as_deref(), Some("safe://bao/kv/ao/user/session#key"));
        assert!(still_named(&item));
        assert!(apply(&item).unwrap_err().contains("there since the plan"));
        assert!(!falls_back_to_file(&rf));
        // changed by hand: not removed
        put(&rf, "ref: safe://bao/kv/ao/user/session#key\nfallback: file\n", 0o600);
        assert!(falls_back_to_file(&rf) && !still_named(&item));
        assert!(undo(&item, None).unwrap_err().contains("changed since the move"));
        put(&rf, "ref: safe://bao/kv/ao/user/session#key\nencoding: base64\n", 0o600);
        undo(&item, None).unwrap();
        assert!(!rf.exists());
    }

    #[test]
    fn a_binary_key_travels_base64_and_comes_back_whole() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("access.key");
        let raw: Vec<u8> = (0u8..32).map(|b| b.wrapping_mul(37) ^ 0xa5).collect();
        std::fs::write(&f, &raw).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let v = read_source("session-key", &f).unwrap();
        assert!(std::str::from_utf8(v.expose()).is_ok(), "stored as text");
        assert_eq!(consumed("session-key", &v), raw);
        assert_eq!(&*file_bytes("session-key", &v).unwrap(), &raw[..]);
        assert_eq!(fingerprint(&consumed("session-key", &v)).len(), 16);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_source("session-key", &f).err().unwrap().contains("chmod 600"));
        // a key whose last byte is a line end keeps it
        let mut nl = raw.clone();
        nl[31] = b'\n';
        std::fs::write(&f, &nl).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(consumed("session-key", &read_source("session-key", &f).unwrap()), nl);
        // a link is not followed: neither a key nor a text secret is read through one
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        for k in ["session-key", "wfen-credential"] {
            assert!(read_source(k, &link).err().unwrap().contains("symlink"), "{k}");
        }
        // a text secret: one newline dropped, written back with it; ctpl's without blanks
        let t = d.path().join("jwt.secret");
        put(&t, &format!("{}\n", "ab".repeat(32)), 0o600);
        let v = read_source("ctpl-jwt-secret", &t).unwrap();
        assert_eq!(v.expose(), "ab".repeat(32).as_bytes());
        assert_eq!(&*file_bytes("ctpl-jwt-secret", &v).unwrap(), "ab".repeat(32).as_bytes(), "as ctpl writes it");
        assert_eq!(&*file_bytes("wfen-credential", &v).unwrap(), format!("{}\n", "ab".repeat(32)).as_bytes());
        assert_eq!(fingerprint(b"a"), fingerprint(b"a"));
        assert_ne!(fingerprint(b"a"), fingerprint(b"b"));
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

    // tests: move secrets
    #[test]
    fn a_file_that_cannot_be_read_is_held_in_the_plan() {
        let (_d, t) = tree();
        let f = t.home.join("config/vvft/credentials/pve9_8006.env");
        // no UTF-8 text: it is there, it may hold a password, and it does not read
        std::fs::write(&f, b"PASSWORD=\xff\xfe\n").unwrap();
        let items = plan(&t, &dest(), "bao", &["platform-credentials".to_string()]);
        let held: Vec<&Item> = items.iter().filter(|i| i.config.as_deref() == Some(f.as_path())).collect();
        assert_eq!(held.len(), 1, "{items:?}");
        assert!(held[0].verdict == Verdict::Held && held[0].why.contains("cannot be read"), "{:?}", held[0]);
    }

    #[test]
    fn a_value_on_its_line_is_rewritten_and_put_back_only_as_planned() {
        let (_d, t) = tree();
        let p = plan(&t, &dest(), "bao", &["platform-credentials".into()]);
        let pw = p.iter().find(|i| i.name == "pve1_8006/PASSWORD").unwrap().clone();
        let f = pw.config.clone().unwrap();
        let value = line_value(&pw).unwrap();
        // rewritten only while the line holds the value that was stored
        assert!(rewrite_in_line(&pw, pw.new.as_deref().unwrap(), Some(&Secret::from_vec(b"other".to_vec()))).unwrap_err().contains("changed since the plan"));
        rewrite_in_line(&pw, pw.new.as_deref().unwrap(), Some(&value)).unwrap();
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.contains("PASSWORD_ref=safe://bao/kv/ao/vvft/credentials/pve1_8006#PASSWORD") && !text.contains("pw-1"), "{text}");
        assert!(still_named(&pw));
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        // back: the line again with the store's value; without one it is not put back
        assert!(undo(&pw, None).is_err());
        undo(&pw, Some(&value)).unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "USER=x\nPASSWORD=pw-1\nTOKEN_ref=safe://bao/kv/ao/vvft/credentials/pve1_8006#TOKEN\n");
        assert!(undo(&pw, Some(&value)).unwrap_err().contains("does not name the reference"));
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
