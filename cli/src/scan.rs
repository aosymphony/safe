//! `scan secrets`: secret-looking values in files — a checkout, a
//! configuration tree, any path a customer names. AO's rule (configuration
//! holds references, never values) as a command: the rules of the fleet
//! gate check-secret-values (op/ao), the secret-name rule of the fleet
//! (`fndn_prim::is_secret_name`). Never the value: a finding names the
//! file, the line, the rule, the key and the value's length.
//!
//! THE RULES, per line:
//! - `secret-key`: a key whose name says secret holds a literal value (not
//!   empty, a boolean, a short number, a reference, an interpolation, a
//!   path, a placeholder, a word that names something, a description);
//! - `private-key`: a PEM private key block;
//! - `token`: a well-known token shape (AWS key id, GitHub, Slack,
//!   Vault/OpenBao, Google API key, a JSON Web Token);
//! - `url-password`: a URL with a password in it.
//!
//! `--output findings` is THE READERS' DOCUMENT (`safe-secret-scan/1`, as
//! `check store` and `trace secret` write theirs): the findings in secm's
//! fields, one per file, rule and key (its lines in the place — a line
//! that moves is the same finding), under the source `scan@<source>`.
//! The source counts as read whole only when no file was left out (too
//! large, unreadable): only then a later document fixes what it no longer
//! names. A pipeline step writes it for a repository and secm reads it
//! (`aoex secm import findings --format safe`).
//!
//! Test fixtures (`specs/test/`, `tests/`, `fixtures/`) get the
//! high-confidence rules only (private-key, token). A reviewed line passes
//! with `# safe-scan: allow <why>` (or `// safe-scan: allow …`) on it.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::{json, Value};

use crate::ops::{print_json, Env, R};

const EXTS: &[&str] = &["yaml", "yml", "toml", "json", "env", "conf", "ini", "properties", "cfg"];
const SKIP_DIRS: &[&str] = &["target", "node_modules", ".git", ".svelte-kit", "dist", "build", "vendor", "__pycache__", ".cargo"];
const SKIP_FILES: &[&str] = &["Cargo.lock", "package-lock.json", "bun.lock", "bun.lockb", "yarn.lock", "pnpm-lock.yaml", "poetry.lock"];
const MAX_BYTES: u64 = 2_000_000;

/// One finding — never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Finding {
    pub file: String,
    pub line: usize,
    pub rule: &'static str,
    pub key: String,
    /// the value's length in characters (0: a PEM block)
    pub length: usize,
}

struct Rx {
    reference: Regex,
    interp: Regex,
    placeholder: Regex,
    pem: Regex,
    tokens: Vec<(&'static str, Regex)>,
    url_pw: Regex,
    allow: Regex,
    block_open: Regex,
    pair: Regex,
    word: Regex,
    camel: Regex,
    split: Regex,
    num: Regex,
}

fn rx() -> &'static Rx {
    static R: OnceLock<Rx> = OnceLock::new();
    R.get_or_init(|| {
        let r = |s: &str| Regex::new(s).expect("a scan rule compiles");
        Rx {
            reference: r(r"^(safe://|env:|file:|vault:|keyfile:|vault-kv:|vault-transit:)"),
            interp: r(r"(\$\{[^}]*\}|\$\(|\$[A-Za-z_][A-Za-z0-9_]*|%[sd]\b|\{\{.*\}\}|%\([^)]*\)s|^<[^>]*>$|^\{[A-Za-z_][A-Za-z0-9_]*\}$)"),
            placeholder: r(r"(?i)^(changeme|change-me|change_me|example|examples?|dummy|placeholder|redacted|secret|password|token|none|null|nil|unset|todo|tbd|xxx+|x+|\*+|\.\.\.|…|<redacted>|\[redacted\]|your[-_ ].*|my[-_ ].*|example[-_.].*|.*[-_.]example|dummy[-_.].*|fake[-_.].*|test[-_.]?(password|secret|token)?|s3cr3t|hunter2)$"),
            pem: r(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
            tokens: vec![
                ("aws access key id", r(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
                ("github token", r(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
                ("slack token", r(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
                ("vault token", r(r"\bhv[sbr]\.[A-Za-z0-9_-]{20,}\b")),
                ("google api key", r(r"\bAIza[0-9A-Za-z_-]{35}\b")),
                ("json web token", r(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
            ],
            url_pw: r(r#"(?i)\b[a-z][a-z0-9+.-]*://([^/\s:@'"]+):([^@\s/'"]+)@[^\s'"]+"#),
            allow: r(r"(#|//)\s*safe-scan:\s*allow\b"),
            block_open: r(r":\s*[|>][+-]?\d*[+-]?\s*(?:#.*)?$"),
            pair: r(r#"(?:^|[\s{,\[])(?:export\s+)?(?:"([A-Za-z][A-Za-z0-9_.\-]*)"|'([A-Za-z][A-Za-z0-9_.\-]*)'|([A-Za-z][A-Za-z0-9_.\-]*))\s*(?::(?:\s|$)|=)\s*(.*)$"#),
            word: r(r"^[^\W\d_]+(?:[- ][^\W\d_]+)*$"),
            camel: r(r"[A-Z].*[a-z].*[A-Z]"),
            split: r(r"\s+#|\s+//|,\s*|\s+[}\]]"),
            num: r(r"^(-?\d{1,6}|-?\d+\.\d+)$"),
        }
    })
}

/// The value at the start of `rest`: a quoted string, or up to a comment,
/// `,` or `}` (flow style).
fn first_value(rest: &str) -> String {
    let rest = rest.trim();
    let Some(q) = rest.chars().next() else { return String::new() };
    if q == '"' || q == '\'' {
        let mut out = String::new();
        let mut it = rest[1..].chars();
        while let Some(c) = it.next() {
            if c == '\\' && q == '"' {
                if let Some(n) = it.next() {
                    out.push(n);
                    continue;
                }
            }
            if c == q {
                break;
            }
            out.push(c);
        }
        return out;
    }
    let v = match rx().split.find(rest) {
        Some(m) => rest[..m.start()].trim(),
        None => rest.trim(),
    };
    if v.contains("${") {
        v.to_string()
    } else {
        v.trim_end_matches(['}', ']']).trim().to_string()
    }
}

fn benign(value: &str) -> bool {
    let v = value.trim();
    let r = rx();
    if ["", "~", "null", "Null", "NULL", "\"\"", "''", "|", ">", "|-", ">-", "[]", "{}"].contains(&v) {
        return true;
    }
    if ["true", "false", "yes", "no", "on", "off"].contains(&v.to_lowercase().as_str()) {
        return true;
    }
    if r.num.is_match(v) || v.starts_with('{') || v.starts_with('[') {
        return true;
    }
    if r.reference.is_match(v) || r.interp.is_match(v) || r.placeholder.is_match(v) {
        return true;
    }
    if v.starts_with('/') || v.starts_with("./") || v.starts_with("../") || v.starts_with("~/") {
        return true;
    }
    if v.chars().count() <= 32 && r.word.is_match(v) && !r.camel.is_match(v) {
        return true;
    }
    v.split_whitespace().count() >= 3
}

fn secret_key(key: &str) -> bool {
    let k = key.rsplit('.').next().unwrap_or(key).to_lowercase().replace('-', "_");
    if ["_file", "_env", "_ref"].iter().any(|s| k.len() > s.len() && k.ends_with(s)) {
        return false;
    }
    fndn_prim::is_secret_name(&k)
}

/// The findings of one text: (line, rule, key, length). A fixture gets the
/// high-confidence rules only.
pub(crate) fn scan_text(text: &str, fixture: bool) -> Vec<(usize, &'static str, String, usize)> {
    let r = rx();
    let mut out = Vec::new();
    let mut block: Option<usize> = None;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let indent = line.len() - line.trim_start().len();
        let in_block = block.is_some_and(|b| line.trim().is_empty() || indent > b);
        if !in_block {
            block = if r.block_open.is_match(line) { Some(indent) } else { None };
        }
        if r.allow.is_match(line) {
            continue;
        }
        if r.pem.is_match(line) {
            out.push((n, "private-key", "PEM block".to_string(), 0));
            continue;
        }
        if let Some((name, m)) = r.tokens.iter().find_map(|(name, t)| t.find(line).map(|m| (*name, m))) {
            out.push((n, "token", name.to_string(), m.as_str().chars().count()));
        }
        if fixture {
            continue;
        }
        for c in r.url_pw.captures_iter(line) {
            let pw = &c[2];
            if !benign(pw) && !pw.starts_with('$') {
                out.push((n, "url-password", format!("{}:…@", &c[1]), pw.chars().count()));
            }
        }
        let stripped = line.trim_start();
        if stripped.starts_with('#') || stripped.starts_with("//") || stripped.starts_with(';') {
            continue;
        }
        let mut rest: &str = line;
        let mut seen: Vec<String> = Vec::new();
        while let Some(c) = r.pair.captures(rest) {
            let km = c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)).expect("one key group matches");
            let key = km.as_str().to_string();
            let tail_m = c.get(4).expect("the tail group");
            let tail = tail_m.as_str();
            let value = first_value(tail);
            let before = rest[..km.start()].trim_matches(|ch: char| matches!(ch, ' ' | '\t' | '-' | '"' | '\''));
            let prose = in_block && !(before.is_empty() || before == "export");
            if !seen.contains(&key) && !prose && secret_key(&key) && !benign(&value) {
                out.push((n, "secret-key", key.clone(), value.chars().count()));
                seen.push(key);
            }
            match tail.find(',') {
                Some(nx) if line.contains('{') => rest = &rest[tail_m.start() + nx..],
                _ => break,
            }
        }
    }
    out
}

fn is_fixture(rel: &Path) -> bool {
    let parts: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect();
    (parts.len() >= 2 && parts[0] == "specs" && parts[1] == "test") || parts.iter().any(|p| p == "tests" || p == "fixtures")
}

fn wanted(p: &Path, all: bool) -> bool {
    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if SKIP_FILES.contains(&name.as_str()) {
        return false;
    }
    all || name.starts_with(".env") || name.ends_with(".env") || p.extension().is_some_and(|x| EXTS.contains(&x.to_string_lossy().as_ref()))
}

fn walk(dir: &Path, all: bool, out: &mut Vec<PathBuf>, unread: &mut Vec<(PathBuf, String)>) {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            unread.push((dir.to_path_buf(), e.to_string()));
            return;
        }
    };
    let mut entries = Vec::new();
    for e in rd {
        match e {
            Ok(e) => entries.push(e),
            Err(e) => unread.push((dir.to_path_buf(), e.to_string())),
        }
    }
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let ft = match e.file_type() {
            Ok(ft) => ft,
            Err(e) => {
                unread.push((p, e.to_string()));
                continue;
            }
        };
        if ft.is_symlink() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) && !name.starts_with(".git") {
                walk(&p, all, out, unread);
            }
        } else if ft.is_file() && wanted(&p, all) {
            out.push(p);
        }
    }
}

/// The files a scan reads under `root` (a file: itself).
pub(crate) fn files(root: &Path, all: bool) -> Vec<PathBuf> {
    files_and_unread(root, all).0
}

/// [`files`], and what could not be listed, with the reason.
fn files_and_unread(root: &Path, all: bool) -> (Vec<PathBuf>, Vec<(PathBuf, String)>) {
    let (mut out, mut unread) = (Vec::new(), Vec::new());
    if root.is_file() {
        out.push(root.to_path_buf());
    } else {
        walk(root, all, &mut out, &mut unread);
    }
    (out, unread)
}

/// The readers' document of `scan secrets`.
pub(crate) const SCHEMA: &str = "safe-secret-scan/1";

/// Scan a path: (files read, findings).
pub(crate) fn scan(root: &Path, all: bool) -> (usize, Vec<Finding>) {
    let (n, found, _) = scan_all(root, all);
    (n, found)
}

fn too_large() -> String {
    format!("larger than {MAX_BYTES} bytes")
}

/// Scan a path: (files read, findings, the files left out with the reason).
pub(crate) fn scan_all(root: &Path, all: bool) -> (usize, Vec<Finding>, Vec<String>) {
    let mut n = 0;
    let mut found = Vec::new();
    let mut left = Vec::new();
    let base = if root.is_file() { root.parent().unwrap_or(Path::new("")) } else { root };
    let (listed, unread) = files_and_unread(root, all);
    for (p, why) in unread {
        let shown = p.strip_prefix(base).ok().filter(|s| !s.as_os_str().is_empty()).unwrap_or(&p).display().to_string();
        left.push(format!("{shown}: {why}"));
    }
    for p in listed {
        let shown = p.strip_prefix(base).unwrap_or(&p).display().to_string();
        let md = match std::fs::metadata(&p) {
            Ok(md) => md,
            Err(e) => {
                left.push(format!("{shown}: {e}"));
                continue;
            }
        };
        if md.len() > MAX_BYTES {
            left.push(format!("{shown}: {}", too_large()));
            continue;
        }
        let bytes = match std::fs::read(&p) {
            Ok(b) => b,
            Err(e) => {
                left.push(format!("{shown}: {e}"));
                continue;
            }
        };
        if bytes.iter().take(8192).any(|b| *b == 0) {
            continue; // binary
        }
        let text = String::from_utf8_lossy(&bytes);
        n += 1;
        let rel = p.strip_prefix(base).unwrap_or(&p).to_path_buf();
        for (line, rule, key, length) in scan_text(&text, is_fixture(&rel)) {
            found.push(Finding { file: rel.display().to_string(), line, rule, key, length });
        }
    }
    (n, found, left)
}

/// A source's name: lower-case letters, digits and `-`, 32 at most.
pub(crate) fn source_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= 32 && !name.starts_with('-') && !name.ends_with('-') && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The source's name of a path: its last part in the form of a name
/// (None: the path gives none — `/`, `..`).
pub(crate) fn source_of(root: &Path) -> Option<String> {
    let last = root.canonicalize().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))?;
    let name: String = crate::posture::slug(&last).trim_matches('-').chars().take(32).collect();
    let name = name.trim_matches('-').to_string();
    source_ok(&name).then_some(name)
}

/// `--output findings`: THE READERS' DOCUMENT (docs/md/references.md,
/// "The readers' document").
///
/// One finding per file, rule and key, in secm's fields; its id is
/// `secret-in-code.<source>.<file>.<rule>-<key>` and names no line. The
/// source `scan@<source>` is in `read` only when no file was left out; a
/// file left out is `secret-scan-unread.<source>` (unknown).
pub(crate) fn as_findings(source: &str, found: &[Finding], left: &[String], read_at: &str) -> Value {
    use crate::posture::slug;
    let src = format!("scan@{source}");
    // (file, rule, key) → the lines and the longest value
    let mut by: std::collections::BTreeMap<(String, &'static str, String), (Vec<usize>, usize)> = std::collections::BTreeMap::new();
    for f in found {
        let e = by.entry((f.file.clone(), f.rule, f.key.clone())).or_default();
        e.0.push(f.line);
        e.1 = e.1.max(f.length);
    }
    let mut value = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for ((file, rule, key), (lines, length)) in by {
        let said = lines.iter().map(usize::to_string).collect::<Vec<_>>().join(", ");
        let size = if length > 0 { format!(" ({length} characters)") } else { String::new() };
        let mut id = format!("secret-in-code.{source}.{}.{}", slug(&file).trim_matches('-'), slug(&format!("{rule}-{key}")).trim_matches('-'));
        id.truncate(380);
        // two keys that differ only in what a slug drops: the second says its line
        if !ids.insert(id.clone()) {
            id = format!("{id}-l{}", lines[0]);
            ids.insert(id.clone());
        }
        value.push(json!({
            "id": id,
            "kind": "secret",
            "severity": if rule == "secret-key" { "high" } else { "critical" },
            "node": "estate",
            "what": format!("a secret value stands in {file} of {source}: {rule} {key}{size} — configuration holds references, never values"),
            "place": format!("{source}: {file}: line {said}"),
            "source": src,
            "fix": {
                "family": "safe", "command": "aoex safe set secret", "dry_run": "",
                "note": format!("keep the value in safe and write its reference (safe://<backend>/<path>#<field>, env:, file:) into {file}; a value that was committed is in the history: rotate it at its issuer; a reviewed fake is marked `# safe-scan: allow <why>`"),
            },
        }));
    }
    if !left.is_empty() {
        let shown = left.iter().take(3).cloned().collect::<Vec<_>>().join("; ");
        let more = if left.len() > 3 { format!(" (+{} more)", left.len() - 3) } else { String::new() };
        value.push(json!({
            "id": format!("secret-scan-unread.{source}"), "kind": "unread", "severity": "unknown", "node": "estate",
            "what": format!("{} file(s) of {source} were not scanned for secret values: {shown}{more}", left.len()),
            "place": source, "source": src,
            "fix": { "note": "the account that scans must read every file; a file above the size limit is scanned by hand or left out of the checkout" },
        }));
    }
    json!({
        "schema": SCHEMA,
        "state": "read",
        "reason": "",
        "read_at": read_at,
        "read": if left.is_empty() { vec![src.clone()] } else { Vec::<String>::new() },
        "value": value,
    })
}

pub(crate) fn scan_secrets(_env: &Env, path: &str, all_files: bool, source: &str, output: &str) -> R<u8> {
    let root = PathBuf::from(path);
    if path.trim().is_empty() || !root.exists() {
        eprintln!("aoex safe: scan secrets: --path {path}: no such file or directory");
        return Ok(2);
    }
    let json = output == "json";
    let (n, found, left) = scan_all(&root, all_files);
    if output == "findings" {
        let source = match source.trim() {
            "" => match source_of(&root) {
                Some(s) => s,
                None => {
                    eprintln!("aoex safe: scan secrets: --path {path} gives no name for the readers' document — name it with --source");
                    return Ok(2);
                }
            },
            s if source_ok(s) => s.to_string(),
            s => {
                eprintln!("aoex safe: scan secrets: --source {s}: not a name (lower-case letters, digits and `-`, 32 at most)");
                return Ok(2);
            }
        };
        print_json(&as_findings(&source, &found, &left, &safe_audit::now_rfc3339()));
    } else if json {
        print_json(&json!({ "path": root.display().to_string(), "all_files": all_files, "files": n, "findings": found, "left_out": left }));
    } else {
        for f in &found {
            let size = if f.length > 0 { format!(" ({} characters)", f.length) } else { String::new() };
            println!("FINDING {}:{} {}: {}{size} — reference it (safe://<backend>/<path>#<field>, env:, file:, vault:) or mark a reviewed fake `# safe-scan: allow <why>`", f.file, f.line, f.rule, f.key);
        }
        println!("{n} file(s) under {}, {} finding(s){}", root.display(), found.len(), if left.is_empty() { String::new() } else { format!(", {} left out", left.len()) });
    }
    // THE READERS' DOCUMENT CARRIES WHAT WAS LEFT OUT ITSELF; here it is said, and a file or a
    // folder that could not be read is no clean scan (one above the size limit is only named)
    let mut unread = 0;
    if output != "findings" {
        for l in &left {
            eprintln!("aoex safe: scan secrets: not scanned: {l}");
        }
        unread = left.iter().filter(|l| !l.ends_with(&too_large())).count();
    }
    Ok(if found.is_empty() && unread == 0 { 0 } else { 1 })
}

/// THE VALUE OF ONE FINDING, for `trace secret` (crate::reach) — read back
/// from the finding's line by the rule that found it, into a buffer that is
/// wiped when dropped. It is hashed and dropped by its one caller; nothing
/// here prints it. `None`: the line no longer holds what the finding named.
/// (A `private-key` finding is a block of lines: crate::reach_keys reads it.)
pub(crate) fn hit_value(line: &str, rule: &str, key: &str) -> Option<zeroize::Zeroizing<String>> {
    let r = rx();
    let found = match rule {
        "token" => r.tokens.iter().find(|(name, _)| *name == key).and_then(|(_, t)| t.find(line)).map(|m| m.as_str().to_string()),
        "url-password" => r.url_pw.captures_iter(line).find(|c| format!("{}:…@", &c[1]) == key).map(|c| c[2].to_string()),
        "secret-key" => {
            let mut rest: &str = line;
            let mut got = None;
            while let Some(c) = r.pair.captures(rest) {
                let km = c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3))?;
                let tail_m = c.get(4)?;
                if km.as_str() == key {
                    got = Some(first_value(tail_m.as_str()));
                    break;
                }
                match tail_m.as_str().find(',') {
                    Some(nx) if line.contains('{') => rest = &rest[tail_m.start() + nx..],
                    _ => break,
                }
            }
            got
        }
        _ => None,
    };
    found.filter(|v| !v.is_empty()).map(zeroize::Zeroizing::new)
}

/// Is the text an OpenBao or Vault token by its shape (the `vault token` rule)?
pub(crate) fn store_token_shape(text: &str) -> bool {
    rx().tokens.iter().any(|(name, t)| *name == "vault token" && t.find(text).is_some_and(|m| m.as_str() == text))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fleet gate's own self-test (op/ao gate/check-secret-values.py
    /// --self-test): the same lines, the same verdicts.
    #[test]
    fn the_gate_self_test_holds() {
        // tests: scan secrets
        let bad = [
            "password: hunter3x",
            "db_password = \"Tr0ub4dor&3\"",
            "  client_secret: 'a1b2c3d4e5'",
            "API_KEY=sk_live_abcdef123456",
            "token: abcdef0123456789abcdef",
            "conn: { user: ao, password: P4ssw0rd! }",
            "url: postgres://ao:Sup3rS3cret@db:5432/ao",
            "key: AKIAABCDEFGHIJKLMNOP",
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----",
            "auth: hvs.CAESIJ0123456789abcdefghijkl",
            "script: |\n  password=hunter3x\n  run",
        ];
        let good = [
            "password: ''",
            "password:",
            "password_file: /etc/credstore/ao/db",
            "token_env: VAULT_TOKEN",
            "client_secret_ref: safe://bao/kv/ao/idp#secret",
            "password: safe://bao/kv/ao/pg#password",
            "password: vault:corp/app/db#password",
            "password: ${DB_PASSWORD}",
            "password: \"{{ db_password }}\"",
            "token: true",
            "pwd: 0",
            "secret: <your secret>",
            "password: changeme",
            "password: required",
            "token: bearer",
            "help: \"the password of the account, read from a file\"",
            "# password: hunter3x",
            "password: hunter3x  # safe-scan: allow a fake for the negative test",
            "url: postgres://ao:${PG_PASSWORD}@db/ao",
            "url: https://user@example.com/x",
            "passwords: [a]",
            "tokenizer: words",
            "\"password\": {",
            "chars_per_token: 2.3",
            "export AO_X_SECRET=\"$(cat x.pw)\"",
            "\"password\": \"contraseña\"",
            "\"password\": \"密码\"",
            "SOURCE_PASSWORD: {required: true, description: the source credential}",
            "printf '{\"master_password\": \"%s\"}' \"$pw\"",
            "help: |-\n  (secret_reference, E400) before anything connects. Empty\n  = no password: --key, else the SSH agent\ntype: string",
        ];
        for l in bad {
            assert!(!scan_text(l, false).is_empty(), "missed: {l}");
        }
        for l in good {
            assert_eq!(scan_text(l, false), vec![], "false finding: {l}");
        }
        assert!(scan_text("HOOK_SECRET: 'scenario-hmac-secret'", true).is_empty(), "a fixture's fake passes");
        assert!(!scan_text(&format!("t: ghp_{}", "a".repeat(36)), true).is_empty(), "a fixture's token does not");
    }

    // tests: trace secret
    #[test]
    fn the_value_of_a_finding_is_read_back_by_the_rule_that_found_it() {
        let got = |line: &str| -> Vec<(String, String)> { scan_text(line, false).into_iter().map(|(_, rule, key, _)| (rule.to_string(), hit_value(line, rule, &key).map(|v| v.to_string()).unwrap_or_default())).collect() };
        assert_eq!(got("  client_secret: 'a1b2c3d4e5'"), [("secret-key".to_string(), "a1b2c3d4e5".to_string())]);
        assert_eq!(got("conn: { user: ao, password: P4ssw0rd! }"), [("secret-key".to_string(), "P4ssw0rd!".to_string())]);
        assert_eq!(got("url: postgres://ao:Sup3rS3cret@db:5432/ao"), [("url-password".to_string(), "Sup3rS3cret".to_string())]);
        let token = format!("hvs.{}", "Ab1".repeat(10));
        let both = got(&format!("auth_token: {token}"));
        assert_eq!(both, [("token".to_string(), token.clone()), ("secret-key".to_string(), token.clone())], "a token under a secret name is found by both rules, with one value");
        assert!(store_token_shape(&token) && !store_token_shape("hunter3x") && !store_token_shape(&format!("x {token}")));
        assert_eq!(hit_value("password: other", "secret-key", "token").map(|v| v.to_string()), None, "a line that no longer holds the key");
        assert_eq!(hit_value("-----BEGIN PRIVATE KEY-----", "private-key", "PEM block").map(|v| v.to_string()), None);
    }

    #[test]
    fn a_finding_names_file_line_rule_key_and_length_never_the_value() {
        // tests: scan secrets
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::create_dir_all(root.join("conf")).unwrap();
        std::fs::create_dir_all(root.join("target")).unwrap();
        std::fs::create_dir_all(root.join("specs/test")).unwrap();
        std::fs::write(root.join("conf/app.yaml"), "name: shop\ndb:\n  password: Zq8-v4lue-of-this-run\n  password_file: /etc/x\n").unwrap();
        std::fs::write(root.join("conf/.env"), "API_TOKEN=abc123def456ghi\n").unwrap();
        std::fs::write(root.join("conf/run.sh"), "password=Zq8-v4lue-in-a-script\n").unwrap();
        std::fs::write(root.join("target/x.yaml"), "password: Zq8-v4lue-built\n").unwrap();
        std::fs::write(root.join("specs/test/case.yaml"), "password: Zq8-fake\n").unwrap();
        let (n, f) = scan(root, false);
        assert_eq!(n, 3, "app.yaml, .env, the fixture — not the script, not target/");
        assert_eq!(f.len(), 2, "{f:?}");
        assert_eq!((f[0].file.as_str(), f[0].line, f[0].rule, f[0].key.as_str(), f[0].length), ("conf/.env", 1, "secret-key", "API_TOKEN", 15));
        assert_eq!((f[1].file.as_str(), f[1].line, f[1].key.as_str(), f[1].length), ("conf/app.yaml", 3, "password", 21));
        let (n, f) = scan(root, true);
        assert_eq!((n, f.len()), (4, 3), "every text file: the script too");
        let shown = serde_json::to_string(&f).unwrap();
        assert!(!shown.contains("Zq8"), "never the value: {shown}");
        let (_, one) = scan(&root.join("conf/app.yaml"), false);
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].file, "app.yaml");
    }

    #[test]
    fn the_readers_document_holds_one_finding_per_file_rule_and_key_in_secms_fields() {
        // tests: scan secrets
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("Shop_API");
        std::fs::create_dir_all(root.join("conf")).unwrap();
        std::fs::write(root.join("conf/app.yaml"), "a:\n  password: Zq8-v4lue-of-this-run\nb:\n  password: Zq8-v4lue-two\nurl: https://bob:Zq8pw0rdXy@db.example/x\n").unwrap();
        std::fs::write(root.join("conf/id.conf"), "-----BEGIN PRIVATE KEY-----\n").unwrap();
        let (n, found, left) = scan_all(&root, false);
        assert_eq!((n, found.len(), left.len()), (2, 4, 0), "{found:?}");
        assert_eq!(source_of(&root).as_deref(), Some("shop-api"));
        let doc = as_findings("shop-api", &found, &left, "2026-12-25T00:00:00Z");
        assert_eq!((doc["schema"].as_str(), doc["state"].as_str(), doc["reason"].as_str(), doc["read_at"].as_str()), (Some(SCHEMA), Some("read"), Some(""), Some("2026-12-25T00:00:00Z")));
        assert_eq!(doc["read"], json!(["scan@shop-api"]));
        let v = doc["value"].as_array().unwrap();
        assert_eq!(v.iter().map(|f| f["id"].as_str().unwrap()).collect::<Vec<_>>(), ["secret-in-code.shop-api.conf-app-yaml.secret-key-password", "secret-in-code.shop-api.conf-app-yaml.url-password-bob", "secret-in-code.shop-api.conf-id-conf.private-key-pem-block"]);
        let p = &v[0];
        assert_eq!((p["kind"].as_str(), p["severity"].as_str(), p["node"].as_str(), p["place"].as_str(), p["source"].as_str()), (Some("secret"), Some("high"), Some("estate"), Some("shop-api: conf/app.yaml: line 2, 4"), Some("scan@shop-api")));
        assert_eq!((p["fix"]["family"].as_str(), p["fix"]["command"].as_str()), (Some("safe"), Some("aoex safe set secret")));
        assert_eq!(v[2]["severity"], "critical");
        assert!(v.iter().all(|f| f.as_object().unwrap().len() == 8), "exactly secm's eight fields");
        let shown = doc.to_string();
        assert!(!shown.contains("Zq8"), "never the value: {shown}");
        // a file left out: the source is not read whole, and the document says which
        let part = as_findings("shop-api", &found, &["big.json: larger than 2000000 bytes".to_string()], "t");
        assert_eq!(part["read"], json!([]));
        let u = part["value"].as_array().unwrap().last().unwrap();
        assert_eq!((u["id"].as_str(), u["kind"].as_str(), u["severity"].as_str()), (Some("secret-scan-unread.shop-api"), Some("unread"), Some("unknown")));
        assert!(u["what"].as_str().unwrap().contains("big.json: larger than"));
        // clean: read whole, nothing found — a reader fixes what an earlier document named
        let clean = as_findings("shop-api", &[], &[], "t");
        assert_eq!((clean["read"].clone(), clean["value"].as_array().map(Vec::len)), (json!(["scan@shop-api"]), Some(0)));
        assert!(source_ok("shop-api") && !source_ok("Shop") && !source_ok("-x") && !source_ok("") && !source_ok(&"x".repeat(33)));
        assert_eq!(source_of(Path::new("/")), None);
    }
}
