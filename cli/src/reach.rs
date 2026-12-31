//! `trace secret`: WHERE A FOUND SECRET LEADS — what a cloud security
//! platform shows as the path from an exposed key to what it opens, on AO's
//! own data. A secret found in a file (a finding of `scan secrets`) is
//! traced to what it opens:
//!
//! * a PRIVATE KEY → the accounts whose `authorized_keys` hold its public
//!   key (this node's accounts; and a list of fingerprints per node a
//!   setting names, so the estate is matched without ssh), and the
//!   certificates whose public key it is;
//! * ANY VALUE → the secrets of the estate's store that hold the same
//!   value, with what AO's inventory says uses them;
//! * an OPENBAO TOKEN → with `--lookup true` what the store says of it:
//!   its policies, its time to live.
//!
//! NEVER THE VALUE. A found value is read into a buffer that is wiped when
//! dropped and leaves it only as a fingerprint: a private key as the
//! fingerprint of its PUBLIC key, any value as a keyed hash (HMAC-SHA-256)
//! under a key drawn for this run and dropped with it — the store's values
//! are hashed with the same key inside the driver (`safe_drv_bao::reach`)
//! and wiped there. The keyed hashes are compared and dropped: they are
//! not printed, not logged, not kept. A found token is sent nowhere unless
//! `--lookup true` says so, and then only to the configured backend.
//!
//! THREE RESULTS per source: a `lead` (what the secret opens), `unknown`
//! with the reason (what could not be read or compared — never "no
//! match"), `none` (the source was read and does not hold it). Nothing in
//! here says a secret leads nowhere: a kind without a trace is `unknown —
//! no trace for this kind`.
//!
//! `--output findings` is THE READERS' FORM (docs/md/reach.md §6), in the
//! shape of `check store --output findings`; secm is not edited here.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use safe_audit::Event;
use safe_core::config::Resolved;
use safe_core::{AccessContext, Channel, Operation, Secret, SecretBackend, SecretRef};
use safe_drv_bao::reach::Lookup;
use safe_drv_bao::BaoBackend;
use safe_policy::Policy;

use crate::ops::{audit, caller, print_json, Env, R};
use crate::posture::{slug, Settings};
use crate::reach_keys::{self, Public};

/// The form of the readers' document; a change of a field's meaning is a new number.
pub(crate) const SCHEMA: &str = "safe-secret-reach/1";

/// The settings `trace secret` reads (specs/configs/settings.yaml).
pub(crate) const SETTINGS: &[&str] = &["safe.reach.accounts-file", "safe.reach.ssh-fingerprints-file", "safe.reach.certificates", "safe.reach.max-secrets", "safe.reach.min-length"];

/// A keyed hash of this run.
type Tag = [u8; 32];

// ── the settings ────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Limits {
    pub accounts_file: PathBuf,
    /// `None`: off
    pub fingerprints_file: Option<PathBuf>,
    /// files and directories of certificates; empty: off
    pub certificates: Vec<PathBuf>,
    pub max_secrets: usize,
    pub min_length: usize,
}

/// The limits of a run: the settings, `--certs` in place of
/// `safe.reach.certificates` where it is given.
pub(crate) fn limits(s: &Settings, data: &Path, certs: &str) -> Result<Limits, String> {
    let number = |key: &str, low: usize, high: usize| -> Result<usize, String> {
        let v = s.get(key);
        v.parse::<usize>().ok().filter(|n| (low..=high).contains(n)).ok_or_else(|| format!("{key}: `{v}` is no number from {low} to {high}"))
    };
    let places = |v: &str| -> Vec<PathBuf> {
        match v.trim() {
            "" | "off" => Vec::new(),
            "ao" => vec![data.join("ao/tls")],
            list => list.split(':').filter(|p| !p.trim().is_empty()).map(|p| PathBuf::from(p.trim())).collect(),
        }
    };
    let list = s.get("safe.reach.ssh-fingerprints-file");
    Ok(Limits {
        accounts_file: PathBuf::from(s.get("safe.reach.accounts-file")),
        fingerprints_file: (!list.is_empty() && list != "off").then(|| PathBuf::from(list)),
        certificates: if certs.trim().is_empty() { places(s.get("safe.reach.certificates")) } else { places(certs) },
        max_secrets: number("safe.reach.max-secrets", 1, 100_000)?,
        min_length: number("safe.reach.min-length", 4, 256)?,
    })
}

// ── a result ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    /// what the secret opens
    Lead,
    /// not read or not compared: the reason is named
    Unknown,
    /// the source was read and does not hold it
    NoLead,
}

impl Status {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Status::Lead => "lead",
            Status::Unknown => "unknown",
            Status::NoLead => "none",
        }
    }
}

/// One answer of one source about one found secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Step {
    /// ssh · certificate · store · token · kind
    pub source: &'static str,
    pub status: Status,
    /// critical · high for a lead; empty otherwise
    pub severity: &'static str,
    pub what: String,
    /// where what it opens is: a file, a reference — never a value
    pub place: String,
    /// what a finding's id names it by
    pub subject: String,
    /// the store that answered (empty: a source of the node)
    pub backend: String,
    /// the AO command that fixes it (empty: none owns it)
    pub fix_command: String,
    pub fix_note: String,
}

impl Step {
    fn lead(source: &'static str, severity: &'static str, subject: impl Into<String>, what: impl Into<String>, place: impl Into<String>, fix_note: impl Into<String>) -> Step {
        Step { source, status: Status::Lead, severity, what: what.into(), place: place.into(), subject: subject.into(), backend: String::new(), fix_command: String::new(), fix_note: fix_note.into() }
    }
    fn unknown(source: &'static str, subject: impl Into<String>, why: impl Into<String>) -> Step {
        Step { source, status: Status::Unknown, severity: "", what: why.into(), place: String::new(), subject: subject.into(), backend: String::new(), fix_command: String::new(), fix_note: String::new() }
    }
    fn none(source: &'static str, what: impl Into<String>) -> Step {
        Step { source, status: Status::NoLead, severity: "", what: what.into(), place: String::new(), subject: String::new(), backend: String::new(), fix_command: String::new(), fix_note: String::new() }
    }
    fn at(mut self, backend: &str) -> Step {
        self.backend = backend.to_string();
        self
    }
}

/// One found secret and where it leads — no value in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Trace {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub key: String,
    pub length: usize,
    /// private-key · openbao-token · token · value
    pub kind: &'static str,
    /// a private key: its key type and the fingerprint of its public key
    pub algorithm: String,
    pub fingerprint: String,
    /// a private key: the SHA-256 of its SubjectPublicKeyInfo
    pub key_hash: String,
    pub steps: Vec<Step>,
}

impl Trace {
    fn count(&self, s: Status) -> usize {
        self.steps.iter().filter(|x| x.status == s).count()
    }
}

// ── the sources ─────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthKey {
    pub node: String,
    pub account: String,
    pub file: String,
    pub line: usize,
    pub fingerprint: String,
}

/// The public keys that open accounts: this node's `authorized_keys`, and
/// the estate's list of fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct SshSource {
    pub node: String,
    pub keys: Vec<AuthKey>,
    /// accounts whose files were read (or have none)
    pub accounts: usize,
    /// accounts whose files this account may not read
    pub unread: Vec<String>,
    /// the accounts file itself was not read
    pub failed: Option<String>,
    /// the estate's list: its keys, or why it was not read; `None`: off
    pub listed: Option<Result<Vec<AuthKey>, String>>,
}

impl SshSource {
    fn whole(&self) -> bool {
        self.failed.is_none() && self.unread.is_empty() && !matches!(self.listed, Some(Err(_)))
    }
}

/// THE ESTATE'S LIST of fingerprints: one record per line, `<node>
/// <account> <fingerprint>` (`SHA256:…` as `ssh-keygen -lf` prints it);
/// `#` starts a comment. A line that is none of it makes the list
/// unread — a list read in part proves nothing.
pub(crate) fn fingerprint_list(text: &str, file: &str) -> Result<Vec<AuthKey>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line.split('#').next().unwrap_or_default().trim();
        if l.is_empty() {
            continue;
        }
        let w: Vec<&str> = l.split_whitespace().collect();
        match w.as_slice() {
            [node, account, fp] if fp.starts_with("SHA256:") && fp.len() == 50 => out.push(AuthKey { node: node.to_string(), account: account.to_string(), file: file.to_string(), line: i + 1, fingerprint: fp.to_string() }),
            _ => return Err(format!("{file} line {}: not `<node> <account> SHA256:<fingerprint>`", i + 1)),
        }
    }
    Ok(out)
}

/// Read this node's accounts (the accounts file, `passwd` form) and each
/// one's `~/.ssh/authorized_keys` and `authorized_keys2`.
pub(crate) fn read_ssh(l: &Limits, node: &str) -> SshSource {
    let mut s = SshSource { node: node.to_string(), ..SshSource::default() };
    match std::fs::read_to_string(&l.accounts_file) {
        Err(e) => s.failed = Some(format!("{}: {}", l.accounts_file.display(), e.kind())),
        Ok(text) => {
            let mut homes: Vec<(String, String)> = Vec::new();
            for line in text.lines() {
                let f: Vec<&str> = line.split(':').collect();
                if line.starts_with('#') || f.len() < 6 || f[0].is_empty() || f[5].is_empty() || f[5] == "/" {
                    continue;
                }
                homes.push((f[0].to_string(), f[5].to_string()));
            }
            for (account, home) in homes {
                let mut denied = false;
                for name in ["authorized_keys", "authorized_keys2"] {
                    let p = Path::new(&home).join(".ssh").join(name);
                    match std::fs::read_to_string(&p) {
                        Ok(text) => {
                            for (line, _, fingerprint) in reach_keys::authorized_keys(&text) {
                                s.keys.push(AuthKey { node: node.to_string(), account: account.clone(), file: p.display().to_string(), line, fingerprint });
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(_) => denied = true,
                    }
                }
                if denied {
                    s.unread.push(account);
                } else {
                    s.accounts += 1;
                }
            }
        }
    }
    s.listed = l.fingerprints_file.as_ref().map(|p| {
        let file = p.display().to_string();
        std::fs::read_to_string(p).map_err(|e| format!("{file}: {}", e.kind())).and_then(|t| fingerprint_list(&t, &file))
    });
    s
}

/// The certificates of the places named.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct CertSource {
    /// (file, the certificate)
    pub certs: Vec<(String, reach_keys::Certificate)>,
    pub files: usize,
    pub unread: Vec<String>,
    /// no place is named
    pub off: bool,
}

fn cert_files(p: &Path, depth: usize, out: &mut Vec<PathBuf>, unread: &mut Vec<String>) {
    let md = match std::fs::metadata(p) {
        Ok(m) => m,
        Err(e) => return unread.push(format!("{}: {}", p.display(), e.kind())),
    };
    if md.is_file() {
        if md.len() <= 1_000_000 {
            out.push(p.to_path_buf());
        }
    } else if md.is_dir() && depth < 6 {
        match std::fs::read_dir(p) {
            Err(e) => unread.push(format!("{}: {}", p.display(), e.kind())),
            Ok(rd) => {
                let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok()).filter(|e| e.file_type().is_ok_and(|t| !t.is_symlink())).map(|e| e.path()).collect();
                entries.sort();
                for e in entries {
                    cert_files(&e, depth + 1, out, unread);
                }
            }
        }
    }
}

/// Read the certificates (PEM `CERTIFICATE` blocks) of the files and
/// directories named. A key file beside them is not opened as a text: a
/// file this account may not read is counted only where it could hold a
/// certificate (`.pem`, `.crt`, `.cer`, `.cert`).
pub(crate) fn read_certs(places: &[PathBuf]) -> CertSource {
    let mut s = CertSource { off: places.is_empty(), ..CertSource::default() };
    let mut files = Vec::new();
    for p in places {
        cert_files(p, 0, &mut files, &mut s.unread);
    }
    for f in files {
        let named = f.extension().is_some_and(|x| ["pem", "crt", "cer", "cert"].contains(&x.to_string_lossy().as_ref()));
        match std::fs::read(&f) {
            Err(e) if named => s.unread.push(format!("{}: {}", f.display(), e.kind())),
            Err(_) => {}
            Ok(bytes) => {
                let text = Zeroizing::new(String::from_utf8_lossy(&bytes).to_string());
                let found = reach_keys::certificates(&text);
                if !found.is_empty() {
                    s.files += 1;
                }
                s.certs.extend(found.into_iter().map(|c| (f.display().to_string(), c)));
            }
        }
    }
    s
}

/// The secrets of one store, as keyed hashes of this run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct StoreSource {
    pub backend: String,
    /// AO's policy refuses the compare with this store: nothing was asked
    pub refused: Option<String>,
    /// (the reference with its field, the keyed hash of its value)
    pub hashes: Vec<(String, Tag)>,
    /// secrets read and hashed
    pub read: usize,
    /// names AO's policy does not let this account list
    pub hidden: usize,
    /// secrets and fields AO's policy does not let this account probe
    pub no_probe: usize,
    /// what the store itself refused or could not answer, with its reason
    pub denied: Vec<String>,
    /// more secrets than safe.reach.max-secrets
    pub beyond: bool,
}

impl StoreSource {
    fn unknowns(&self) -> usize {
        self.hidden + self.no_probe + self.denied.len() + usize::from(self.beyond)
    }
    fn whole(&self) -> bool {
        self.refused.is_none() && self.unknowns() == 0
    }
}

// ── the matching ────────────────────────────────────────────────────

const FIX_SSH: &str = "the key's line is taken out of the file and the account gets a new key pair; the private key is kept in safe and the configuration holds its reference";
const FIX_CERT: &str = "the certificate's owner has it issued anew over a new key and the old one revoked (family cert); the key is kept in safe";
const FIX_TOKEN: &str = "the store's owners revoke the token; what used it gets a login of its own (AppRole, JWT, certificate)";

/// The accounts a public key opens.
pub(crate) fn ssh_steps(fingerprint: &str, s: &SshSource) -> Vec<Step> {
    let mut out = Vec::new();
    let lead = |k: &AuthKey, how: String| {
        Step::lead("ssh", if k.account == "root" { "critical" } else { "high" }, format!("{}-{}", k.node, k.account), format!("opens the account {} on the node {} ({how})", k.account, k.node), k.file.clone(), FIX_SSH)
    };
    for k in s.keys.iter().filter(|k| k.fingerprint == fingerprint) {
        out.push(lead(k, format!("{} line {}", k.file, k.line)));
    }
    let mut listed = 0;
    match &s.listed {
        Some(Ok(keys)) => {
            listed = keys.len();
            for k in keys.iter().filter(|k| k.fingerprint == fingerprint) {
                // the node's own file already said it
                if !out.iter().any(|x| x.subject == format!("{}-{}", k.node, k.account)) {
                    out.push(lead(k, format!("by the estate's list of fingerprints, {} line {}", k.file, k.line)));
                }
            }
        }
        Some(Err(why)) => out.push(Step::unknown("ssh", "list", format!("the estate's list of fingerprints was not read: {why}"))),
        None => {}
    }
    if let Some(why) = &s.failed {
        out.push(Step::unknown("ssh", "accounts", format!("the accounts of the node {} were not read: {why}", s.node)));
    }
    if !s.unread.is_empty() {
        let names: Vec<&str> = s.unread.iter().take(5).map(String::as_str).collect();
        let more = if s.unread.len() > names.len() { ", …" } else { "" };
        out.push(Step::unknown("ssh", "closed-accounts", format!("{} account(s) of the node {} whose authorized_keys this account may not read ({}{more}): not compared", s.unread.len(), s.node, names.join(", "))));
    }
    if !out.iter().any(|x| x.status == Status::Lead) {
        let list = if s.listed.is_some() { format!(" and {listed} listed fingerprint(s)") } else { String::new() };
        out.push(Step::none("ssh", format!("{} key(s) of {} account(s) on the node {}{list} read: none is this key", s.keys.len(), s.accounts, s.node)));
    }
    out
}

/// The certificates a public key is the key of.
pub(crate) fn cert_steps(key_hash: Option<&str>, s: &CertSource) -> Vec<Step> {
    let Some(hash) = key_hash else {
        return vec![Step::unknown("certificate", "kind", "this kind of key has no certificate form here: not compared with certificates")];
    };
    if s.off {
        return vec![Step::unknown("certificate", "off", "no place of certificates is named (safe.reach.certificates is off and no --certs): not compared")];
    }
    let mut out: Vec<Step> = s
        .certs
        .iter()
        .filter(|(_, c)| c.spki_sha256 == hash)
        .map(|(file, c)| {
            let name = if c.subject.is_empty() { "without a common name".to_string() } else { c.subject.clone() };
            Step::lead("certificate", "high", slug(&format!("{name}-{file}")), format!("is the key of the certificate {name} ({file})"), file.clone(), FIX_CERT)
        })
        .collect();
    if !s.unread.is_empty() {
        out.push(Step::unknown("certificate", "places", format!("{} place(s) of certificates not read ({})", s.unread.len(), s.unread.iter().take(3).cloned().collect::<Vec<_>>().join("; "))));
    }
    if !out.iter().any(|x| x.status == Status::Lead) {
        out.push(Step::none("certificate", format!("{} certificate(s) in {} file(s) read: none holds this key", s.certs.len(), s.files)));
    }
    out
}

/// The secrets of the stores that hold the same value. `tag`: the keyed
/// hash of the found value, or why it is not compared.
pub(crate) fn store_steps(tag: &Result<Tag, String>, stores: &[StoreSource], consumers: &dyn Fn(&str) -> Vec<String>) -> Vec<Step> {
    let tag = match tag {
        Ok(t) => t,
        Err(why) => return vec![Step::unknown("store", "value", format!("not compared with the store: {why}"))],
    };
    if stores.is_empty() {
        return vec![Step::unknown("store", "none", "no OpenBao backend is configured (backends.yaml, kind bao): not compared with a store")];
    }
    let mut out = Vec::new();
    for s in stores {
        if let Some(why) = &s.refused {
            out.push(Step::unknown("store", s.backend.clone(), format!("the store {} was not asked: {why}", s.backend)).at(&s.backend));
            continue;
        }
        let mut hit = false;
        for (reference, _) in s.hashes.iter().filter(|(_, t)| t == tag) {
            hit = true;
            let users = consumers(reference);
            let used = if users.is_empty() { "no consumer in AO's inventory of this node".to_string() } else { format!("used by {}", users.join(", ")) };
            let whole = reference.split('#').next().unwrap_or(reference);
            let mut step = Step::lead("store", "high", slug(reference.trim_start_matches("safe://")), format!("is the value of {reference} — {used}"), reference.clone(), "a secret AO owns in the store, and the account of a static role, gets a new value by the command; any other is written anew by its owner — and the file gets the reference in place of the value");
            step.fix_command = format!("aoex safe rotate secret --secret {whole}");
            out.push(step.at(&s.backend));
        }
        if s.unknowns() > 0 {
            let mut parts = Vec::new();
            if s.hidden > 0 {
                parts.push(format!("{} AO's policy does not let this account `list`", s.hidden));
            }
            if s.no_probe > 0 {
                parts.push(format!("{} AO's policy does not let this account `probe`", s.no_probe));
            }
            if !s.denied.is_empty() {
                parts.push(format!("{} the store did not answer ({})", s.denied.len(), s.denied[0]));
            }
            if s.beyond {
                parts.push("the rest beyond safe.reach.max-secrets".to_string());
            }
            out.push(Step::unknown("store", s.backend.clone(), format!("secret(s) of the store {} not compared: {}", s.backend, parts.join("; "))).at(&s.backend));
        }
        if !hit {
            out.push(Step::none("store", format!("{} secret(s) of the store {} compared by keyed hash: none holds this value", s.read, s.backend)).at(&s.backend));
        }
    }
    out
}

fn ttl_words(seconds: u64) -> String {
    match seconds {
        0 => "it never ends".to_string(),
        s if s >= 172_800 => format!("{} day(s) left", s / 86_400),
        s if s >= 7200 => format!("{} hour(s) left", s / 3600),
        s => format!("{s} second(s) left"),
    }
}

/// What a store says of a found token.
pub(crate) fn token_step(backend: &str, l: &Lookup) -> Step {
    let step = match l {
        Lookup::Alive(f) => {
            let name = if f.display_name.is_empty() { String::new() } else { format!(", display name `{}`", f.display_name) };
            Step::lead(
                "token",
                if f.root() { "critical" } else { "high" },
                backend.to_string(),
                format!("is a live token of the store {backend}: policies {}; {}{name}", if f.policies.is_empty() { "none".to_string() } else { f.policies.join(", ") }, ttl_words(f.ttl)),
                format!("safe://{backend}"),
                FIX_TOKEN,
            )
        }
        Lookup::NotAlive => Step::none("token", format!("the store {backend} refuses the token: revoked, expired, or of another store")),
        Lookup::Failed(why) => Step::unknown("token", backend.to_string(), format!("the store {backend} gave no answer about the token: {why}")),
    };
    step.at(backend)
}

/// A token by its shape, and no `--lookup true`.
const NOT_ASKED: &str = "an OpenBao or Vault token by its shape: not asked of a store — `--lookup true` asks the configured backend, and only it";

// ── the forms ───────────────────────────────────────────────────────

fn fix_json(s: &Step) -> Value {
    let mut f = serde_json::Map::new();
    if !s.fix_command.is_empty() {
        f.insert("family".into(), json!("safe"));
        f.insert("command".into(), json!(s.fix_command));
        f.insert("dry_run".into(), json!(format!("{} --dry-run true", s.fix_command)));
    }
    if !s.fix_note.is_empty() {
        f.insert("note".into(), json!(s.fix_note));
    }
    Value::Object(f)
}

/// `--output json`: every found secret with every step.
pub(crate) fn as_json(path: &str, node: &str, settings: &BTreeMap<String, String>, traces: &[Trace]) -> Value {
    json!({
        "path": path, "node": node, "settings": settings,
        "secrets": traces.len(),
        "leads": traces.iter().map(|t| t.count(Status::Lead)).sum::<usize>(),
        "unknown": traces.iter().map(|t| t.count(Status::Unknown)).sum::<usize>(),
        "traces": traces.iter().map(|t| json!({
            "file": t.file, "line": t.line, "rule": t.rule, "key": t.key, "length": t.length, "kind": t.kind,
            "algorithm": t.algorithm, "fingerprint": t.fingerprint, "key_hash": t.key_hash,
            "steps": t.steps.iter().map(|s| json!({ "source": s.source, "status": s.status.as_str(), "severity": s.severity, "what": s.what, "place": s.place, "fix": fix_json(s) })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

/// The part of a finding's id that names the found secret:
/// `<node>.<file>.<key>` — the same three words secm's
/// `secret-not-in-safe.<node>.<file>.<key>` ends with; a second finding of
/// the same key in the same file carries its line.
fn id_of(node: &str, t: &Trace, traces: &[Trace]) -> String {
    let twice = traces.iter().filter(|o| o.file == t.file && o.key == t.key).count() > 1;
    format!("{}.{}.{}{}", slug(node), slug(&t.file), slug(&t.key), if twice { format!(".l{}", t.line) } else { String::new() })
}

/// `--output findings`: THE READERS' DOCUMENT (docs/md/reach.md §6).
///
/// `state` is `read` when the path was scanned, else `unknown` with the
/// `reason`. `value` holds one finding per lead (kind `reach`) and one per
/// unknown (kind `unread`), in secm's fields; `read` names the sources read
/// whole: only a finding of a source named there is fixed when it is no
/// longer in `value`.
pub(crate) fn as_findings(node: &str, traces: &[Trace], whole: &[String], read_at: &str, unread: Option<&str>) -> Value {
    let mut value = Vec::new();
    for t in traces {
        let id = id_of(node, t, traces);
        for s in t.steps.iter().filter(|s| s.status != Status::NoLead) {
            let lead = s.status == Status::Lead;
            let source = format!("reach@{}/{}", if s.backend.is_empty() { node } else { s.backend.as_str() }, s.source);
            let mut fix = fix_json(s);
            if !lead {
                fix = json!({ "note": "an account that may read the source runs `aoex safe trace secret` (docs/md/reach.md §5)" });
            }
            value.push(json!({
                "id": format!("secret-reach.{id}.{}-{}", s.source, if lead { slug(&s.subject) } else { format!("unread-{}", slug(&s.subject)) }),
                "kind": if lead { "reach" } else { "unread" },
                "severity": if lead { s.severity } else { "unknown" },
                "node": node,
                "what": format!("{}:{} {} {}: {}{}", t.file, t.line, t.rule, t.key, if lead { "" } else { "not read: " }, s.what),
                "place": if s.place.is_empty() { format!("{}:{}", t.file, t.line) } else { s.place.clone() },
                "source": source,
                "fix": fix,
            }));
        }
    }
    json!({
        "schema": SCHEMA,
        "state": if unread.is_none() { "read" } else { "unknown" },
        "reason": unread.unwrap_or_default(),
        "read_at": read_at,
        "read": whole,
        "value": value,
    })
}

/// `--output text`.
pub(crate) fn as_text(path: &str, files: usize, traces: &[Trace]) -> String {
    let mut out = String::new();
    for t in traces {
        let size = if t.length > 0 { format!(" ({} characters)", t.length) } else { String::new() };
        let key = if t.fingerprint.is_empty() { String::new() } else { format!(" {} {}", t.algorithm, t.fingerprint) };
        out.push_str(&format!("{}:{} {}: {}{size} — {}{key}\n", t.file, t.line, t.rule, t.key, t.kind));
        for s in &t.steps {
            let word = match s.status {
                Status::Lead => "LEAD",
                Status::Unknown => "UNKNOWN",
                Status::NoLead => "none",
            };
            out.push_str(&format!("  {word:<8} {:<9} {:<12} {}\n", s.severity, s.source, s.what));
            if s.status == Status::Lead {
                match (s.fix_command.is_empty(), s.fix_note.is_empty()) {
                    (false, _) => out.push_str(&format!("  {:<31} fix: {} — {}\n", "", s.fix_command, s.fix_note)),
                    (true, false) => out.push_str(&format!("  {:<31} fix: {}\n", "", s.fix_note)),
                    (true, true) => {}
                }
            }
        }
    }
    out.push_str(&summary(path, files, traces));
    out.push('\n');
    out
}

fn summary(path: &str, files: usize, traces: &[Trace]) -> String {
    format!(
        "{files} file(s) under {path}, {} secret(s) traced: {} lead(s), {} unknown",
        traces.len(),
        traces.iter().map(|t| t.count(Status::Lead)).sum::<usize>(),
        traces.iter().map(|t| t.count(Status::Unknown)).sum::<usize>()
    )
}

// ── the run ─────────────────────────────────────────────────────────

/// Lines trimmed, empty ones dropped, joined by `\n`: a value compares the
/// same indented in a YAML block, with a line end after it, or as stored.
fn normal(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    match std::str::from_utf8(bytes) {
        Ok(t) => Zeroizing::new(t.lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n").into_bytes()),
        Err(_) => Zeroizing::new(bytes.to_vec()),
    }
}

/// THE KEYED HASH of a run: HMAC-SHA-256 under 32 random bytes drawn here
/// and dropped with the closure — a hash says nothing after the run.
fn run_hash() -> Result<impl Fn(&[u8]) -> Tag, String> {
    let mut k = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(&mut k[..]).map_err(|_| "no random bytes for the key of this run".to_string())?;
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &k[..]);
    Ok(move |bytes: &[u8]| {
        let mut out = [0u8; 32];
        out.copy_from_slice(aws_lc_rs::hmac::sign(&key, &normal(bytes)).as_ref());
        out
    })
}

/// What was found, with its value — which has no `Debug` and leaves this
/// struct only through the keyed hash and the public-key derivation.
struct Found {
    file: String,
    line: usize,
    rule: String,
    key: String,
    length: usize,
    kind: &'static str,
    value: Option<Secret>,
    public: Option<Result<Public, String>>,
}

/// The found secrets of a path: the findings of `scan secrets`, each with
/// its value read back into a wiped buffer.
fn found(root: &Path, all_files: bool, key: &str, line: usize) -> (usize, Vec<Found>) {
    let (files, findings) = crate::scan::scan(root, all_files);
    let base = if root.is_file() { root.parent().unwrap_or(Path::new("")) } else { root };
    let mut out: Vec<Found> = Vec::new();
    let mut texts: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    for f in findings {
        if (!key.is_empty() && f.key != key) || (line != 0 && f.line != line) {
            continue;
        }
        let text = texts.entry(f.file.clone()).or_insert_with(|| Zeroizing::new(std::fs::read(base.join(&f.file)).map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default()));
        let mut one = Found { file: f.file.clone(), line: f.line, rule: f.rule.to_string(), key: f.key.clone(), length: f.length, kind: "value", value: None, public: None };
        if f.rule == "private-key" {
            one.kind = "private-key";
            match reach_keys::pem_blocks(text).into_iter().find(|p| p.line == f.line && p.label.ends_with("PRIVATE KEY")) {
                Some(pem) => {
                    one.public = Some(reach_keys::public_of(&pem));
                    one.value = Some(Secret::from_vec(pem.text.as_bytes().to_vec()));
                }
                None => one.public = Some(Err("the key block has no end in this file: not read".into())),
            }
        } else if let Some(v) = text.lines().nth(f.line - 1).and_then(|l| crate::scan::hit_value(l, f.rule, &f.key)) {
            one.kind = if crate::scan::store_token_shape(&v) {
                "openbao-token"
            } else if f.rule == "token" {
                "token"
            } else {
                "value"
            };
            one.value = Some(Secret::from_vec(v.as_bytes().to_vec()));
        }
        // one value on one line found by two rules is one secret
        let same = out.iter().any(|o| o.file == one.file && o.line == one.line && matches!((&o.value, &one.value), (Some(a), Some(b)) if a.expose() == b.expose()));
        if !same {
            out.push(one);
        }
    }
    (files, out)
}

pub(crate) fn node_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: gethostname writes at most `buf.len()` bytes into `buf`
    #[allow(unsafe_code)]
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    let name = if rc == 0 { String::from_utf8_lossy(&buf[..end]).to_string() } else { String::new() };
    let short = name.split('.').next().unwrap_or_default().to_string();
    if short.is_empty() {
        "node".into()
    } else {
        short
    }
}

/// Read one store: every secret AO's policy lets this account `list` and
/// `probe`, each hashed inside the driver. One line of the audit per
/// secret read, one for the store.
fn read_store(env: &Env, b: &Resolved, driver: &Arc<BaoBackend>, policy: &Policy, ctx: &AccessContext, hash: &dyn Fn(&[u8]) -> Tag, max: usize) -> R<StoreSource> {
    let mut s = StoreSource { backend: b.id.clone(), ..StoreSource::default() };
    let gate = SecretRef::parse(&format!("safe://{}/sys/reach", b.id))?;
    let ev = Event::of(&gate, Operation::Probe, ctx);
    let rule = match policy.decide(&gate, Operation::Probe, ctx) {
        Ok(a) => a.rule,
        Err(e) => {
            audit(env, ev.result(e.outcome(), &e.to_string()))?;
            s.refused = Some(e.to_string());
            return Ok(s);
        }
    };
    let mut dirs: Vec<String> = driver.kv_all().into_iter().rev().map(str::to_string).collect();
    'walk: while let Some(dir) = dirs.pop() {
        let Ok(at) = SecretRef::parse(&format!("safe://{}/{dir}", b.id)) else {
            s.hidden += 1;
            continue;
        };
        let names = match pollster::block_on(driver.list(&at, ctx)) {
            Ok(n) => n,
            Err(safe_core::SafeError::NotFound { .. }) => Vec::new(),
            Err(e) => {
                s.denied.push(e.to_string());
                continue;
            }
        };
        for name in names {
            if let Some(folder) = name.strip_suffix('/') {
                dirs.push(format!("{dir}/{folder}"));
                continue;
            }
            let Ok(r) = SecretRef::parse(&format!("safe://{}/{dir}/{name}", b.id)) else {
                s.hidden += 1;
                continue;
            };
            if policy.decide(&r, Operation::List, ctx).is_err() {
                s.hidden += 1;
                continue;
            }
            if s.read >= max {
                s.beyond = true;
                break 'walk;
            }
            let ev = Event::of(&r, Operation::Probe, ctx);
            let rule = match policy.decide(&r, Operation::Probe, ctx) {
                Ok(a) => a.rule,
                Err(_) => {
                    s.no_probe += 1;
                    continue;
                }
            };
            match driver.hashed_fields(&r, hash) {
                Ok(fields) => {
                    s.read += 1;
                    for (field, tag) in fields {
                        let reference = format!("{}#{field}", r.canonical());
                        match SecretRef::parse(&reference) {
                            Ok(fr) if policy.decide(&fr, Operation::Probe, ctx).is_ok() => s.hashes.push((reference, tag)),
                            _ => s.no_probe += 1,
                        }
                    }
                    audit(env, ev.result("ok", &format!("rule {rule} — trace secret: read, hashed under the key of this run and dropped — not shown, not kept")))?;
                }
                Err(e) => {
                    audit(env, ev.result(e.outcome(), &e.to_string()))?;
                    s.denied.push(e.to_string());
                }
            }
        }
    }
    audit(env, ev.result("ok", &format!("rule {rule} — trace secret: {} secret(s) compared by keyed hash, {} not compared", s.read, s.unknowns())))?;
    Ok(s)
}

/// What AO's inventory of this node says uses a reference.
fn consumers_of(env: &Env, reference: &str) -> Vec<String> {
    let home = env.home.clone().unwrap_or_else(|| fndn_prim::place::ao_home(&|k| std::env::var(k).ok()));
    let estate = crate::inventory::estate_store(&env.ao_data, std::env::var("AO_ESTATE_STORE").ok());
    let places = crate::inventory::Places { home, data: env.ao_data.clone(), estate, config_dir: env.config_dir.clone() };
    let (rows, _) = crate::inventory::inventory(&places, &|k| std::env::var(k).ok());
    let whole = reference.split('#').next().unwrap_or(reference);
    let mut out: Vec<String> = rows.iter().filter(|r| r.where_.contains(reference) || r.where_.ends_with(whole)).map(|r| format!("{} ({})", r.used_by, r.name)).collect();
    out.sort();
    out.dedup();
    out
}

pub(crate) struct Args<'a> {
    pub path: &'a str,
    pub key: &'a str,
    pub line: usize,
    pub all_files: bool,
    pub backend: &'a str,
    pub certs: &'a str,
    pub lookup: bool,
    pub output: &'a str,
}

/// `aoex safe trace secret`.
pub(crate) fn trace_secret(env: &Env, a: Args) -> R<u8> {
    let usage = |m: String| -> R<u8> {
        eprintln!("aoex safe: trace secret: {m}");
        Ok(2)
    };
    let root = PathBuf::from(a.path);
    if a.path.trim().is_empty() || !root.exists() {
        return usage(format!("--path {}: no such file or directory", a.path));
    }
    let home = env.home.clone().unwrap_or_else(|| fndn_prim::place::ao_home(&|k| std::env::var(k).ok()));
    let settings = Settings::load(&home, &|k| std::env::var(k).ok());
    let l = match limits(&settings, &env.ao_data, a.certs) {
        Ok(l) => l,
        Err(m) => return usage(m),
    };
    let backends = env.backends()?;
    let stores: Vec<Resolved> = match a.backend.trim() {
        "" => backends.all().into_iter().filter(|b| b.kind == "bao").collect(),
        id => {
            let b = backends.resolve(id)?;
            if b.kind != "bao" {
                return usage(format!("--backend {id} is of kind {}: a found value is compared with an OpenBao backend (kind bao)", b.kind));
            }
            vec![b]
        }
    };
    let hash = match run_hash() {
        Ok(h) => h,
        Err(m) => {
            eprintln!("aoex safe: trace secret: {m}");
            return Ok(1);
        }
    };
    let node = node_name();
    let (files, secrets) = found(&root, a.all_files, a.key, a.line);
    let ctx = AccessContext::new(caller(), Channel::Cli, "trace secret");
    let policy = env.policy()?;

    // each source is read once, and only when a found secret asks for it
    let keys = secrets.iter().any(|f| matches!(f.public, Some(Ok(_))));
    let ssh = keys.then(|| read_ssh(&l, &node));
    let certs = keys.then(|| read_certs(&l.certificates));
    let values = secrets.iter().any(|f| f.value.as_ref().is_some_and(|v| normal(v.expose()).len() >= l.min_length));
    let tokens = a.lookup && secrets.iter().any(|f| f.kind == "openbao-token");
    let mut drivers: Vec<(Resolved, Arc<BaoBackend>)> = Vec::new();
    if values || tokens {
        for b in &stores {
            let cfg = b.config.as_ref().ok_or_else(|| safe_core::SafeError::Config { at: format!("backends.{}", b.id), why: "a bao backend is configured (address, login)".into() })?;
            drivers.push((b.clone(), Arc::new(BaoBackend::open(&b.id, cfg)?)));
        }
    }
    let mut read: Vec<StoreSource> = Vec::new();
    if values {
        for (b, d) in &drivers {
            read.push(read_store(env, b, d, &policy, &ctx, &hash, l.max_secrets)?);
        }
    }

    let users: std::cell::RefCell<BTreeMap<String, Vec<String>>> = std::cell::RefCell::new(BTreeMap::new());
    let consumers = |reference: &str| users.borrow_mut().entry(reference.to_string()).or_insert_with(|| consumers_of(env, reference)).clone();
    let mut traces = Vec::new();
    for f in &secrets {
        let mut t = Trace { file: f.file.clone(), line: f.line, rule: f.rule.clone(), key: f.key.clone(), length: f.length, kind: f.kind, algorithm: String::new(), fingerprint: String::new(), key_hash: String::new(), steps: Vec::new() };
        match &f.public {
            Some(Ok(p)) => {
                t.algorithm = p.algorithm.clone();
                t.fingerprint = p.ssh_fingerprint();
                t.key_hash = p.spki_sha256().unwrap_or_default();
                t.steps.extend(ssh_steps(&t.fingerprint, ssh.as_ref().expect("read for a key")));
                t.steps.extend(cert_steps(p.spki_sha256().as_deref(), certs.as_ref().expect("read for a key")));
            }
            Some(Err(why)) => t.steps.push(Step::unknown("kind", "key", format!("no public key of this private key: {why} — not compared with accounts or certificates"))),
            None => {}
        }
        let tag: Result<Tag, String> = match &f.value {
            None => Err("the value could not be read back from its line".into()),
            Some(v) if normal(v.expose()).len() < l.min_length => Err(format!("the value is shorter than safe.reach.min-length ({}): a compare would be a guess at the store", l.min_length)),
            Some(v) => Ok(hash(v.expose())),
        };
        t.steps.extend(store_steps(&tag, &read, &consumers));
        match (f.kind, a.lookup, &f.value) {
            ("openbao-token", true, Some(v)) => {
                if drivers.is_empty() {
                    t.steps.push(Step::unknown("token", "none", "no OpenBao backend is configured (backends.yaml, kind bao): the token was sent nowhere"));
                }
                for (b, d) in &drivers {
                    let gate = SecretRef::parse(&format!("safe://{}/sys/reach", b.id))?;
                    let ev = Event::of(&gate, Operation::Probe, &ctx);
                    match policy.decide(&gate, Operation::Probe, &ctx) {
                        Err(e) => {
                            audit(env, ev.result(e.outcome(), &e.to_string()))?;
                            t.steps.push(Step::unknown("token", b.id.clone(), format!("the store {} was not asked about the token: {e}", b.id)).at(&b.id));
                        }
                        Ok(rule) => {
                            let answer = d.lookup_found_token(v);
                            let said = match &answer {
                                Lookup::Alive(_) => "alive",
                                Lookup::NotAlive => "not alive here",
                                Lookup::Failed(_) => "no answer",
                            };
                            audit(env, ev.result("ok", &format!("rule {} — trace secret: a token found in {} line {} asked of this store (lookup-self): {said} — the token not shown, not kept", rule.rule, f.file, f.line)))?;
                            t.steps.push(token_step(&b.id, &answer));
                        }
                    }
                }
            }
            ("openbao-token", _, _) => t.steps.push(Step::unknown("token", "lookup", NOT_ASKED)),
            ("token", _, _) => t.steps.push(Step::unknown("kind", "token", format!("no trace for this kind ({}): what it opens is known to its issuer only", f.key))),
            ("value", _, _) => t.steps.push(Step::unknown("kind", "value", "no trace for this kind beyond the compare with the store: what a password or key of an application opens is known to that application only")),
            _ => {}
        }
        // THE AUDIT: one line per traced secret — the file, never the value
        let abs = std::fs::canonicalize(if root.is_file() { root.clone() } else { root.join(&f.file) }).unwrap_or_else(|_| root.join(&f.file));
        let clean: String = abs.display().to_string().chars().map(|c| if c.is_ascii_alphanumeric() || "/-_.@+=,:~".contains(c) { c } else { '_' }).collect();
        if let Ok(r) = SecretRef::parse_any(&format!("file:{clean}")) {
            audit(
                env,
                Event::of(&r, Operation::Probe, &ctx).result("ok", &format!("trace secret: {} at line {} ({}): {} lead(s), {} unknown — fingerprints and keyed hashes only, the value not shown, not kept", f.rule, f.line, f.kind, t.count(Status::Lead), t.count(Status::Unknown))),
            )?;
        }
        traces.push(t);
    }
    for (_, d) in &drivers {
        let as_secret: Arc<dyn SecretBackend> = d.clone();
        crate::leases::end_session(env, &as_secret, &ctx);
    }

    match a.output {
        "json" => {
            let shown: BTreeMap<String, String> = SETTINGS.iter().map(|k| (k.to_string(), settings.get(k).to_string())).collect();
            print_json(&as_json(&root.display().to_string(), &node, &shown, &traces));
        }
        "findings" => {
            let mut whole = Vec::new();
            if ssh.as_ref().is_some_and(SshSource::whole) {
                whole.push(format!("reach@{node}/ssh"));
            }
            if certs.as_ref().is_some_and(|c| !c.off && c.unread.is_empty()) {
                whole.push(format!("reach@{node}/certificate"));
            }
            whole.extend(read.iter().filter(|s| s.whole()).map(|s| format!("reach@{}/store", s.backend)));
            print_json(&as_findings(&node, &traces, &whole, &safe_audit::now_rfc3339(), None));
        }
        _ => print!("{}", as_text(&root.display().to_string(), files, &traces)),
    }
    Ok(exit_code(&traces, &read))
}

/// The exit code: 3 a store AO's policy refuses, 1 a lead, 0 otherwise (an
/// `unknown` is named, and is no failure of the command).
pub(crate) fn exit_code(traces: &[Trace], stores: &[StoreSource]) -> u8 {
    if stores.iter().any(|s| s.refused.is_some()) {
        3
    } else if traces.iter().any(|t| t.count(Status::Lead) > 0) {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use safe_drv_bao::reach::TokenFacts;

    const FP: &str = "SHA256:JekvRGSFg+GS9aCT6h82Jzrg5PtVn+DUvqyUkyZ59qc";
    const OTHER: &str = "SHA256:SrYH/i6gRLO+c662OFiq6YSla1Qd9o8SzE13Edd6IrQ";

    fn key(account: &str, fp: &str) -> AuthKey {
        AuthKey { node: "ao01".into(), account: account.into(), file: format!("/home/{account}/.ssh/authorized_keys"), line: 2, fingerprint: fp.into() }
    }

    fn ssh() -> SshSource {
        SshSource { node: "ao01".into(), keys: vec![key("root", FP), key("svc", OTHER), key("ops", FP)], accounts: 3, ..SshSource::default() }
    }

    fn trace(steps: Vec<Step>) -> Trace {
        Trace { file: "conf/app.yaml".into(), line: 3, rule: "secret-key".into(), key: "password".into(), length: 21, kind: "value", algorithm: String::new(), fingerprint: String::new(), key_hash: String::new(), steps }
    }

    fn settings(values: &[(&str, &str)]) -> Settings {
        let v: Vec<(String, String)> = values.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Settings::load(Path::new("/nonexistent"), &move |k| v.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()))
    }

    // tests: trace secret
    #[test]
    fn a_key_opens_the_accounts_whose_authorized_keys_hold_it_root_is_critical() {
        let s = ssh_steps(FP, &ssh());
        assert_eq!(s.len(), 2, "{s:?}");
        assert_eq!((s[0].status, s[0].severity, s[0].what.as_str()), (Status::Lead, "critical", "opens the account root on the node ao01 (/home/root/.ssh/authorized_keys line 2)"));
        assert_eq!((s[1].severity, s[1].subject.as_str(), s[1].place.as_str()), ("high", "ao01-ops", "/home/ops/.ssh/authorized_keys"));
        // no account holds it: `none`, with what was read
        let s = ssh_steps("SHA256:nobody", &ssh());
        assert_eq!((s.len(), s[0].status, s[0].what.as_str()), (1, Status::NoLead, "3 key(s) of 3 account(s) on the node ao01 read: none is this key"));
    }

    // tests: trace secret
    #[test]
    fn what_was_not_read_is_unknown_with_the_reason_beside_what_was() {
        let mut src = ssh();
        src.unread = vec!["alice".into(), "bob".into()];
        src.listed = Some(Err("/etc/ao/fp line 4: not `<node> <account> SHA256:<fingerprint>`".into()));
        let s = ssh_steps("SHA256:nobody", &src);
        let words: Vec<(Status, &str)> = s.iter().map(|x| (x.status, x.subject.as_str())).collect();
        assert_eq!(words, [(Status::Unknown, "list"), (Status::Unknown, "closed-accounts"), (Status::NoLead, "")]);
        assert!(s[1].what.contains("2 account(s) of the node ao01 whose authorized_keys this account may not read (alice, bob)"), "{}", s[1].what);
        assert!(!src.whole());
        src.failed = Some("/etc/passwd: permission denied".into());
        assert!(ssh_steps(FP, &src).iter().any(|x| x.status == Status::Unknown && x.what.contains("the accounts of the node ao01 were not read")));
    }

    // tests: trace secret
    #[test]
    fn the_estates_list_matches_other_nodes_without_ssh() {
        let list = fingerprint_list(&format!("# the estate's keys\nao02 root {FP}\nao03 backup {OTHER}  # the backup account\n\nao01 root {FP}\n"), "/etc/ao/fp").unwrap();
        assert_eq!(list.len(), 3);
        let mut src = ssh();
        src.listed = Some(Ok(list));
        let s = ssh_steps(FP, &src);
        let leads: Vec<&str> = s.iter().filter(|x| x.status == Status::Lead).map(|x| x.subject.as_str()).collect();
        assert_eq!(leads, ["ao01-root", "ao01-ops", "ao02-root"], "the node's own file is not said twice");
        assert!(s[2].what.contains("opens the account root on the node ao02 (by the estate's list of fingerprints, /etc/ao/fp line 2)"), "{}", s[2].what);
        assert!(fingerprint_list("ao02 root\n", "f").unwrap_err().contains("f line 1"));
        assert!(fingerprint_list("ao02 root MD5:aa:bb\n", "f").is_err());
        assert!(ssh_steps("SHA256:nobody", &src).last().unwrap().what.contains("and 3 listed fingerprint(s) read"));
    }

    // tests: trace secret
    #[test]
    fn a_key_is_the_key_of_the_certificates_that_hold_its_public_key() {
        let c = |subject: &str, hash: &str| reach_keys::Certificate { subject: subject.into(), spki_sha256: hash.into() };
        let src = CertSource { certs: vec![("/dat/ao/tls/gui.crt".into(), c("gui.example.net", "aa11")), ("/dat/ao/tls/ca.crt".into(), c("", "bb22"))], files: 2, ..CertSource::default() };
        let s = cert_steps(Some("aa11"), &src);
        assert_eq!((s.len(), s[0].status, s[0].severity, s[0].what.as_str()), (1, Status::Lead, "high", "is the key of the certificate gui.example.net (/dat/ao/tls/gui.crt)"));
        assert!(cert_steps(Some("bb22"), &src)[0].what.contains("the certificate without a common name"));
        let s = cert_steps(Some("cc33"), &src);
        assert_eq!((s[0].status, s[0].what.as_str()), (Status::NoLead, "2 certificate(s) in 2 file(s) read: none holds this key"));
        // off, a key without a certificate form, a place not read: unknown
        assert_eq!(cert_steps(Some("aa11"), &CertSource { off: true, ..CertSource::default() })[0].status, Status::Unknown);
        assert_eq!(cert_steps(None, &src)[0].status, Status::Unknown);
        let mut part = src.clone();
        part.unread.push("/etc/pki/private: permission denied".into());
        let s = cert_steps(Some("cc33"), &part);
        assert_eq!((s[0].status, s[1].status), (Status::Unknown, Status::NoLead));
    }

    // tests: trace secret
    #[test]
    fn a_value_is_matched_by_the_keyed_hash_of_one_run_only() {
        let h1 = run_hash().unwrap();
        let h2 = run_hash().unwrap();
        assert_eq!(h1(b"Zq8-v4lue-of-this-run"), h1(b"  Zq8-v4lue-of-this-run\n"), "the same value, trimmed, in one run");
        assert_ne!(h1(b"Zq8-v4lue-of-this-run"), h2(b"Zq8-v4lue-of-this-run"), "another run, another key: a hash says nothing after its run");
        assert_ne!(h1(b"Zq8-v4lue-of-this-run"), h1(b"Zq8-v4lue-of-this-ruN"));
        assert_eq!(h1(b"-----BEGIN X-----\n    AAAA\n    BBBB\n-----END X-----\n"), h1(b"-----BEGIN X-----\nAAAA\nBBBB\n-----END X-----"), "a key block indented in a YAML file is the block as stored");
        let store = StoreSource { backend: "bao".into(), hashes: vec![("safe://bao/kv/ao/app/db#password".into(), h1(b"Zq8-v4lue-of-this-run")), ("safe://bao/kv/ao/app/db#username".into(), h1(b"svc-ao"))], read: 1, ..StoreSource::default() };
        let users = |r: &str| if r.ends_with("#password") { vec!["prvd (db-prod.password)".to_string()] } else { Vec::new() };
        let s = store_steps(&Ok(h1(b"Zq8-v4lue-of-this-run")), std::slice::from_ref(&store), &users);
        assert_eq!((s.len(), s[0].status, s[0].severity), (1, Status::Lead, "high"));
        assert_eq!(s[0].what, "is the value of safe://bao/kv/ao/app/db#password — used by prvd (db-prod.password)");
        assert_eq!((s[0].place.as_str(), s[0].fix_command.as_str()), ("safe://bao/kv/ao/app/db#password", "aoex safe rotate secret --secret safe://bao/kv/ao/app/db"));
        let s = store_steps(&Ok(h1(b"svc-ao")), std::slice::from_ref(&store), &users);
        assert!(s[0].what.ends_with("no consumer in AO's inventory of this node"), "{}", s[0].what);
        let s = store_steps(&Ok(h1(b"something else")), std::slice::from_ref(&store), &users);
        assert_eq!((s.len(), s[0].status, s[0].what.as_str()), (1, Status::NoLead, "1 secret(s) of the store bao compared by keyed hash: none holds this value"));
    }

    // tests: trace secret
    #[test]
    fn a_secret_the_account_may_not_read_is_unknown_never_no_match() {
        let h = run_hash().unwrap();
        let tag = Ok(h(b"Zq8-v4lue-of-this-run"));
        let none = |_: &str| Vec::new();
        let part = StoreSource { backend: "bao".into(), read: 2, hidden: 1, no_probe: 3, denied: vec!["bao: read kv/closed/x: permission denied".into()], beyond: true, ..StoreSource::default() };
        assert!(!part.whole());
        let s = store_steps(&tag, std::slice::from_ref(&part), &none);
        assert_eq!((s[0].status, s[1].status), (Status::Unknown, Status::NoLead));
        assert_eq!(
            s[0].what,
            "secret(s) of the store bao not compared: 1 AO's policy does not let this account `list`; 3 AO's policy does not let this account `probe`; 1 the store did not answer (bao: read kv/closed/x: permission denied); the rest beyond safe.reach.max-secrets"
        );
        // a store AO's policy refuses, no store at all, a value too short: unknown, each with its reason
        let refused = StoreSource { backend: "closed".into(), refused: Some("refused by policy: no rule allows probe".into()), ..StoreSource::default() };
        let s = store_steps(&tag, std::slice::from_ref(&refused), &none);
        assert_eq!((s.len(), s[0].status), (1, Status::Unknown));
        assert!(s[0].what.starts_with("the store closed was not asked: refused by policy"));
        assert_eq!(exit_code(&[], std::slice::from_ref(&refused)), 3);
        assert!(store_steps(&tag, &[], &none)[0].what.contains("no OpenBao backend is configured"));
        let s = store_steps(&Err("the value is shorter than safe.reach.min-length (8): a compare would be a guess at the store".into()), &[part], &none);
        assert_eq!((s.len(), s[0].status), (1, Status::Unknown));
    }

    // tests: trace secret
    #[test]
    fn a_found_token_is_what_the_store_says_of_it_and_a_root_token_is_critical() {
        let alive = Lookup::Alive(TokenFacts { display_name: "token-ci".into(), policies: vec!["ao".into(), "default".into()], ttl: 3540, ..TokenFacts::default() });
        let s = token_step("bao", &alive);
        assert_eq!((s.status, s.severity, s.what.as_str()), (Status::Lead, "high", "is a live token of the store bao: policies ao, default; 3540 second(s) left, display name `token-ci`"));
        let root = token_step("bao", &Lookup::Alive(TokenFacts { policies: vec!["root".into()], ..TokenFacts::default() }));
        assert_eq!((root.severity, root.what.as_str()), ("critical", "is a live token of the store bao: policies root; it never ends"));
        assert_eq!(token_step("bao", &Lookup::NotAlive).status, Status::NoLead);
        let f = token_step("bao", &Lookup::Failed("OpenBao is sealed".into()));
        assert_eq!((f.status, f.what.as_str()), (Status::Unknown, "the store bao gave no answer about the token: OpenBao is sealed"));
        assert_eq!((ttl_words(200_000), ttl_words(10_000)), ("2 day(s) left".to_string(), "2 hour(s) left".to_string()));
    }

    // tests: trace secret
    #[test]
    fn the_readers_document_holds_leads_and_unknowns_in_secms_fields() {
        let h = run_hash().unwrap();
        let store = StoreSource { backend: "bao".into(), hashes: vec![("safe://bao/kv/ao/app/db#password".into(), h(b"Zq8-v4lue-of-this-run"))], read: 4, hidden: 1, ..StoreSource::default() };
        let mut steps = store_steps(&Ok(h(b"Zq8-v4lue-of-this-run")), &[store], &|_| Vec::new());
        steps.push(Step::unknown("kind", "value", "no trace for this kind beyond the compare with the store"));
        let mut key = trace(ssh_steps(FP, &ssh()));
        (key.file, key.line, key.rule, key.key, key.kind) = ("keys/id".into(), 1, "private-key".into(), "PEM block".into(), "private-key");
        let traces = [trace(steps), key];
        let doc = as_findings("ao01", &traces, &["reach@ao01/ssh".to_string()], "2026-12-23T00:00:00Z", None);
        assert_eq!((doc["schema"].as_str(), doc["state"].as_str(), doc["reason"].as_str(), doc["read_at"].as_str()), (Some(SCHEMA), Some("read"), Some(""), Some("2026-12-23T00:00:00Z")));
        assert_eq!(doc["read"], json!(["reach@ao01/ssh"]));
        let ids: Vec<&str> = doc["value"].as_array().unwrap().iter().map(|f| f["id"].as_str().unwrap()).collect();
        assert_eq!(
            ids,
            [
                "secret-reach.ao01.conf-app-yaml.password.store-bao-kv-ao-app-db-password",
                "secret-reach.ao01.conf-app-yaml.password.store-unread-bao",
                "secret-reach.ao01.conf-app-yaml.password.kind-unread-value",
                "secret-reach.ao01.keys-id.pem-block.ssh-ao01-root",
                "secret-reach.ao01.keys-id.pem-block.ssh-ao01-ops",
            ]
        );
        let v = &doc["value"];
        assert_eq!((v[0]["kind"].as_str(), v[0]["severity"].as_str(), v[0]["node"].as_str(), v[0]["place"].as_str(), v[0]["source"].as_str()), (Some("reach"), Some("high"), Some("ao01"), Some("safe://bao/kv/ao/app/db#password"), Some("reach@bao/store")));
        assert_eq!(v[0]["what"].as_str(), Some("conf/app.yaml:3 secret-key password: is the value of safe://bao/kv/ao/app/db#password — no consumer in AO's inventory of this node"));
        assert_eq!((v[0]["fix"]["family"].as_str(), v[0]["fix"]["command"].as_str(), v[0]["fix"]["dry_run"].as_str()), (Some("safe"), Some("aoex safe rotate secret --secret safe://bao/kv/ao/app/db"), Some("aoex safe rotate secret --secret safe://bao/kv/ao/app/db --dry-run true")));
        assert_eq!((v[1]["kind"].as_str(), v[1]["severity"].as_str(), v[1]["source"].as_str(), v[1]["place"].as_str()), (Some("unread"), Some("unknown"), Some("reach@bao/store"), Some("conf/app.yaml:3")));
        assert!(v[1]["what"].as_str().unwrap().starts_with("conf/app.yaml:3 secret-key password: not read: secret(s) of the store bao not compared"));
        assert_eq!((v[3]["severity"].as_str(), v[3]["source"].as_str(), v[3]["fix"]["command"].is_null()), (Some("critical"), Some("reach@ao01/ssh"), true));
        // every field of a finding is one of secm's; a `none` step is no finding
        for f in v.as_array().unwrap() {
            let mut keys: Vec<&str> = f.as_object().unwrap().keys().map(String::as_str).collect();
            keys.sort();
            assert_eq!(keys, ["fix", "id", "kind", "node", "place", "severity", "source", "what"]);
        }
        // the same key twice in one file: the line tells them apart
        let twice = [trace(vec![Step::unknown("kind", "value", "x")]), Trace { line: 9, ..trace(vec![Step::unknown("kind", "value", "x")]) }];
        let doc = as_findings("ao01", &twice, &[], "t", None);
        assert_eq!((doc["value"][0]["id"].as_str(), doc["value"][1]["id"].as_str()), (Some("secret-reach.ao01.conf-app-yaml.password.l3.kind-unread-value"), Some("secret-reach.ao01.conf-app-yaml.password.l9.kind-unread-value")));
        let unread = as_findings("ao01", &[], &[], "t", Some("the path was not read"));
        assert_eq!((unread["state"].as_str(), unread["reason"].as_str(), unread["value"].as_array().map(Vec::len)), (Some("unknown"), Some("the path was not read"), Some(0)));
    }

    // tests: trace secret
    #[test]
    fn the_text_and_the_json_name_every_step_and_never_say_a_secret_leads_nowhere() {
        let mut key = trace(ssh_steps(FP, &ssh()));
        (key.rule, key.key, key.kind, key.length) = ("private-key".into(), "PEM block".into(), "private-key", 0);
        (key.algorithm, key.fingerprint) = ("ssh-ed25519".into(), FP.into());
        let lone = trace(vec![Step::unknown("store", "none", "no OpenBao backend is configured (backends.yaml, kind bao): not compared with a store"), Step::unknown("kind", "value", "no trace for this kind beyond the compare with the store")]);
        let traces = [key, lone];
        let t = as_text("/srv/tree", 4, &traces);
        assert!(t.starts_with(&format!("conf/app.yaml:3 private-key: PEM block — private-key ssh-ed25519 {FP}\n")), "{t}");
        assert!(t.contains("  LEAD     critical  ssh          opens the account root on the node ao01") && t.contains("fix: the key's line is taken out of the file"), "{t}");
        assert!(t.contains("conf/app.yaml:3 secret-key: password (21 characters) — value\n") && t.contains("  UNKNOWN            kind         no trace for this kind"), "{t}");
        assert!(t.ends_with("4 file(s) under /srv/tree, 2 secret(s) traced: 2 lead(s), 2 unknown\n"), "{t}");
        assert!(!t.to_lowercase().contains("nowhere"), "{t}");
        let j = as_json("/srv/tree", "ao01", &BTreeMap::new(), &traces);
        assert_eq!((j["secrets"].as_u64(), j["leads"].as_u64(), j["unknown"].as_u64()), (Some(2), Some(2), Some(2)));
        assert_eq!((j["traces"][0]["fingerprint"].as_str(), j["traces"][0]["steps"][0]["status"].as_str(), j["traces"][1]["steps"][1]["status"].as_str()), (Some(FP), Some("lead"), Some("unknown")));
        assert_eq!((exit_code(&traces, &[]), exit_code(&traces[1..], &[])), (1, 0), "a lead is exit 1; unknowns alone are named and are no failure");
    }

    // tests: trace secret
    #[test]
    fn the_settings_come_from_the_catalogue_and_a_bad_one_is_refused_with_its_key() {
        let l = limits(&settings(&[]), Path::new("/dat"), "").unwrap();
        assert_eq!(l, Limits { accounts_file: "/etc/passwd".into(), fingerprints_file: None, certificates: vec!["/dat/ao/tls".into()], max_secrets: 500, min_length: 8 });
        let l = limits(&settings(&[("AO_SAFE_REACH_CERTIFICATES", "/etc/pki/tls/certs:/srv/certs"), ("AO_SAFE_REACH_SSH_FINGERPRINTS_FILE", "/etc/ao/fp"), ("AO_SAFE_REACH_MAX_SECRETS", "20")]), Path::new("/dat"), "").unwrap();
        assert_eq!((l.certificates.len(), l.fingerprints_file, l.max_secrets), (2, Some("/etc/ao/fp".into()), 20));
        // --certs takes the setting's place; off is off
        assert_eq!(limits(&settings(&[]), Path::new("/dat"), "/tmp/one.crt").unwrap().certificates, vec![PathBuf::from("/tmp/one.crt")]);
        assert!(limits(&settings(&[("AO_SAFE_REACH_CERTIFICATES", "off")]), Path::new("/dat"), "").unwrap().certificates.is_empty());
        assert_eq!(limits(&settings(&[("AO_SAFE_REACH_MAX_SECRETS", "0")]), Path::new("/dat"), "").unwrap_err(), "safe.reach.max-secrets: `0` is no number from 1 to 100000");
        assert!(limits(&settings(&[("AO_SAFE_REACH_MIN_LENGTH", "2")]), Path::new("/dat"), "").unwrap_err().starts_with("safe.reach.min-length: `2`"));
        // every setting the command reads stands in the catalogue
        let c: serde_yaml::Value = serde_yaml::from_str(crate::posture::CATALOGUE).unwrap();
        let keys: Vec<&str> = c["settings"].as_sequence().unwrap().iter().filter_map(|s| s["key"].as_str()).collect();
        for k in SETTINGS {
            assert!(keys.contains(k), "{k} in the catalogue");
        }
    }

    // tests: trace secret
    #[test]
    fn the_commands_messages_stand_in_the_catalogue_with_the_texts_it_prints() {
        let c: serde_yaml::Value = serde_yaml::from_str(include_str!("../../specs/msgs/messages.yaml")).unwrap();
        let text = |n: u64| c["messages"][serde_yaml::Value::from(n)]["text"].as_str().unwrap_or_else(|| panic!("message {n}")).to_string();
        let traces = [trace(vec![Step::unknown("kind", "value", "x")])];
        assert_eq!(summary("/srv/tree", 4, &traces), text(1321).replace("{files}", "4").replace("{path}", "/srv/tree").replace("{secrets}", "1").replace("{leads}", "0").replace("{unknown}", "1"));
        assert_eq!("--path /x: no such file or directory", text(1322).replace("{path}", "/x"));
        assert_eq!("--backend env is of kind env: a found value is compared with an OpenBao backend (kind bao)", text(1323).replace("{backend}", "env").replace("{kind}", "env"));
        assert_eq!(limits(&settings(&[("AO_SAFE_REACH_MAX_SECRETS", "many")]), Path::new("/dat"), "").unwrap_err(), text(1324).replace("{setting}", "safe.reach.max-secrets").replace("{value}", "many").replace("{low}", "1").replace("{high}", "100000"));
        assert_eq!(store_steps(&Ok([0; 32]), &[], &|_| Vec::new())[0].what, text(1325));
        assert_eq!(NOT_ASKED, text(1326));
        assert_eq!(token_step("bao", &Lookup::NotAlive).what, text(1327).replace("{backend}", "bao"));
    }

    // tests: trace secret
    #[test]
    fn a_found_value_reaches_no_form_of_the_output() {
        // a tree of this test: a literal that is also "in the store", a token, a key block
        let d = tempfile::tempdir().unwrap();
        let value = "Zq8-v4lue-of-this-run";
        let token = format!("hvs.{}", "Tk9".repeat(10));
        std::fs::create_dir_all(d.path().join("conf")).unwrap();
        std::fs::write(d.path().join("conf/app.yaml"), format!("db:\n  password: {value}\nbao_token: {token}\n")).unwrap();
        let (files, secrets) = found(d.path(), false, "", 0);
        assert_eq!((files, secrets.len()), (1, 2));
        assert_eq!((secrets[0].kind, secrets[1].kind, secrets[1].rule.as_str()), ("value", "openbao-token", "token"), "the token under a secret name is one secret");
        assert_eq!(secrets[0].value.as_ref().map(|v| v.expose().to_vec()), Some(value.as_bytes().to_vec()), "read back, into the protected type");
        let h = run_hash().unwrap();
        let store = StoreSource { backend: "bao".into(), hashes: vec![("safe://bao/kv/ao/app/db#password".into(), h(value.as_bytes()))], read: 1, ..StoreSource::default() };
        let traces: Vec<Trace> = secrets
            .iter()
            .map(|f| {
                let mut t = trace(store_steps(&Ok(h(f.value.as_ref().unwrap().expose())), std::slice::from_ref(&store), &|_| Vec::new()));
                (t.file, t.line, t.rule, t.key, t.length, t.kind) = (f.file.clone(), f.line, f.rule.clone(), f.key.clone(), f.length, f.kind);
                t
            })
            .collect();
        assert_eq!(traces[0].count(Status::Lead), 1);
        let tag_hex = reach_keys::hex(&h(value.as_bytes()));
        let shown = format!("{}{}{}{:?}", as_text("p", files, &traces), as_json("p", "n", &BTreeMap::new(), &traces), as_findings("n", &traces, &[], "t", None), traces);
        for secret in [value, token.as_str(), tag_hex.as_str()] {
            assert!(!shown.contains(secret), "{secret} in:\n{shown}");
        }
        // --key and --line choose among the findings
        assert_eq!(found(d.path(), false, "password", 0).1.len(), 1);
        assert_eq!(found(d.path(), false, "", 3).1.len(), 1);
        assert_eq!(found(d.path(), false, "nothing", 0).1.len(), 0);
    }

    // tests: trace secret
    #[test]
    fn the_accounts_and_the_certificates_of_a_tree_are_read_and_what_is_closed_is_named() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let home = |n: &str| d.path().join("home").join(n);
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB4Lehd/H3Dd+7nccoZ+AV/tVk9TZVmjysydtqXXjW/g ops@node\n";
        for n in ["ops", "svc", "shut"] {
            std::fs::create_dir_all(home(n).join(".ssh")).unwrap();
        }
        std::fs::write(home("ops").join(".ssh/authorized_keys"), format!("# keys\n{line}")).unwrap();
        std::fs::write(home("shut").join(".ssh/authorized_keys"), line).unwrap();
        std::fs::write(d.path().join("passwd"), format!("# accounts\nops:x:1000:1000::{}:/bin/bash\nsvc:x:1001:1001::{}:/sbin/nologin\nshut:x:1002:1002::{}:/bin/bash\nnohome:x:1003:1003:::/bin/false\nroot:x:0:0::/:/bin/sh\n", home("ops").display(), home("svc").display(), home("shut").display())).unwrap();
        std::fs::set_permissions(home("shut").join(".ssh"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let l = Limits { accounts_file: d.path().join("passwd"), fingerprints_file: Some(d.path().join("no-such-list")), certificates: Vec::new(), max_secrets: 5, min_length: 8 };
        let s = read_ssh(&l, "ao01");
        // root reads through a closed directory: the test's claim holds for an ordinary account
        // SAFETY: geteuid has no failure and no state
        #[allow(unsafe_code)]
        let root = unsafe { libc::geteuid() } == 0;
        std::fs::set_permissions(home("shut").join(".ssh"), std::fs::Permissions::from_mode(0o700)).unwrap();
        if !root {
            assert_eq!((s.keys.len(), s.accounts, s.unread.clone()), (1, 2, vec!["shut".to_string()]));
            assert!(!s.whole());
        }
        assert_eq!((s.keys[0].account.as_str(), s.keys[0].line, s.keys[0].fingerprint.as_str()), ("ops", 2, FP));
        assert!(matches!(&s.listed, Some(Err(why)) if why.contains("no-such-list")));
        let gone = read_ssh(&Limits { accounts_file: d.path().join("no-passwd"), fingerprints_file: None, ..l.clone() }, "ao01");
        assert!(gone.failed.is_some() && gone.listed.is_none());
        // certificates: a place that is not there is named; none named is off
        let c = read_certs(&[d.path().join("no-certs")]);
        assert_eq!((c.off, c.certs.len(), c.unread.len()), (false, 0, 1));
        assert!(read_certs(&[]).off);
    }
}
