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
//! Test fixtures (`specs/test/`, `tests/`, `fixtures/`) get the
//! high-confidence rules only (private-key, token). A reviewed line passes
//! with `# safe-scan: allow <why>` (or `// safe-scan: allow …`) on it.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::json;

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

fn walk(dir: &Path, all: bool, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) && !name.starts_with(".git") {
                walk(&p, all, out);
            }
        } else if ft.is_file() && wanted(&p, all) {
            out.push(p);
        }
    }
}

/// The files a scan reads under `root` (a file: itself).
pub(crate) fn files(root: &Path, all: bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if root.is_file() {
        out.push(root.to_path_buf());
    } else {
        walk(root, all, &mut out);
    }
    out
}

/// Scan a path: (files read, findings).
pub(crate) fn scan(root: &Path, all: bool) -> (usize, Vec<Finding>) {
    let mut n = 0;
    let mut found = Vec::new();
    let base = if root.is_file() { root.parent().unwrap_or(Path::new("")) } else { root };
    for p in files(root, all) {
        let Ok(md) = std::fs::metadata(&p) else { continue };
        if md.len() > MAX_BYTES {
            continue;
        }
        let Ok(bytes) = std::fs::read(&p) else { continue };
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
    (n, found)
}

pub(crate) fn scan_secrets(_env: &Env, path: &str, all_files: bool, json: bool) -> R<u8> {
    let root = PathBuf::from(path);
    if path.trim().is_empty() || !root.exists() {
        eprintln!("aoex safe: scan secrets: --path {path}: no such file or directory");
        return Ok(2);
    }
    let (n, found) = scan(&root, all_files);
    if json {
        print_json(&json!({ "path": root.display().to_string(), "all_files": all_files, "files": n, "findings": found }));
    } else {
        for f in &found {
            let size = if f.length > 0 { format!(" ({} characters)", f.length) } else { String::new() };
            println!("FINDING {}:{} {}: {}{size} — reference it (safe://<backend>/<path>#<field>, env:, file:, vault:) or mark a reviewed fake `# safe-scan: allow <why>`", f.file, f.line, f.rule, f.key);
        }
        println!("{n} file(s) under {}, {} finding(s)", root.display(), found.len());
    }
    Ok(if found.is_empty() { 0 } else { 1 })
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
}
