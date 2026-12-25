//! THE POSTURE OF AN OPENBAO, READ AS CHECKS: what a security platform
//! reports about a secret store and a key service — no audit device, a
//! root token alive, TLS off, a policy that is too broad, a key that may
//! leave, a key or a secret not rotated within a set age, old key versions
//! never ended.
//!
//! READS ONLY, AND METADATA ONLY: `sys/seal-status`, `sys/audit`,
//! `sys/config/state/sanitized`, `auth/token/lookup-self`,
//! `auth/token/accessors` with `auth/token/lookup-accessor`,
//! `sys/policies/acl`, `<transit>/keys`, `<kv>/metadata`. Never
//! `<kv>/data/…`: the age of a secret is the `created_time` of its current
//! version in the store's own version metadata. The token of AO's own
//! login never leaves the driver (`lookup-self` answers with it; only the
//! policies are taken from the answer).
//!
//! THREE RESULTS, NEVER TWO: `ok`, `finding`, and `unknown` with the
//! reason. A check whose answer OpenBao refuses to AO's login (403), does
//! not know (an HTTP error) or does not give in the form expected is
//! `unknown` — never `ok`.
//!
//! THE JUDGES ARE PURE: each takes the JSON OpenBao answered and gives its
//! checks, so every rule is tested on recorded answers (the tests below);
//! [`collect`] asks and hands each answer to its judge.

use serde_json::{json, Value};

use crate::BaoBackend;

/// The result of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Finding,
    Unknown,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Finding => "finding",
            Status::Unknown => "unknown",
        }
    }
}

/// What part of the store a check belongs to: a group is read whole when
/// none of its checks is `unknown`.
pub const GROUPS: &[&str] = &["backend", "access", "keys", "secrets"];

/// One check of one subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// the rule (`store-audit-off`, `key-not-rotated`, …)
    pub rule: &'static str,
    /// backend | access | keys | secrets
    pub group: &'static str,
    pub status: Status,
    /// critical | high | medium | low for a finding; `unknown` for an
    /// unknown; empty for ok
    pub severity: &'static str,
    /// what the check is about, as a path below the backend (`kv/ao/app/db`,
    /// `kek/ao-files`, `policy/ops`); empty = the backend itself
    pub subject: String,
    /// the sentence: what is wrong, what was read, or why it was not read
    pub what: String,
    /// the AO command that fixes it, with its reference filled in by the
    /// caller (`rotate key`, `end key`, `rotate secret`); empty = none
    pub fix_command: &'static str,
    /// who fixes it and how, when no AO command does
    pub fix_note: String,
}

impl Check {
    fn ok(rule: &'static str, group: &'static str, subject: &str, what: impl Into<String>) -> Check {
        Check { rule, group, status: Status::Ok, severity: "", subject: subject.into(), what: what.into(), fix_command: "", fix_note: String::new() }
    }
    fn finding(rule: &'static str, group: &'static str, severity: &'static str, subject: &str, what: impl Into<String>, fix_note: impl Into<String>) -> Check {
        Check { rule, group, status: Status::Finding, severity, subject: subject.into(), what: what.into(), fix_command: "", fix_note: fix_note.into() }
    }
    fn unknown(rule: &'static str, group: &'static str, subject: &str, why: impl Into<String>) -> Check {
        Check { rule, group, status: Status::Unknown, severity: "unknown", subject: subject.into(), what: format!("not read: {}", why.into()), fix_command: "", fix_note: String::new() }
    }
    fn with_command(mut self, command: &'static str) -> Check {
        self.fix_command = command;
        self
    }
}

/// What the estate expects of the seal (`safe.posture.seal`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seal {
    /// the kind is reported, never a finding
    Any,
    /// a Shamir seal (key shares held by people) is a finding
    Auto,
}

/// The limits of one reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// seconds since the epoch
    pub now: u64,
    /// the oldest current version of a secret, in seconds (`None`: not checked)
    pub secret_max_age: Option<u64>,
    /// the oldest newest version of a key, in seconds (`None`: not checked)
    pub key_max_age: Option<u64>,
    /// so long after a rotation the older versions may still unwrap, in
    /// seconds (`None`: not checked)
    pub key_overlap_max: Option<u64>,
    pub seal: Seal,
    /// the most secrets whose metadata is read per KV mount
    pub max_secrets: usize,
    /// the most token accessors looked up
    pub max_accessors: usize,
    /// the groups read ([`GROUPS`])
    pub groups: Vec<String>,
}

impl Options {
    fn reads(&self, group: &str) -> bool {
        self.groups.iter().any(|g| g == group)
    }
}

/// What one backend answered.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// OpenBao's version, as `sys/seal-status` names it (empty: not read)
    pub version: String,
    /// the seal's kind (`shamir`, `pkcs11`, `awskms`, `transit`, …; empty: not read)
    pub seal: String,
    pub checks: Vec<Check>,
    /// the subjects judged and found in order, per group — they are not
    /// rows: `(group, what was counted, how many)`
    pub fine: Vec<(&'static str, &'static str, usize)>,
    /// the groups that were asked for and read (a group switched off by
    /// its setting is not among them)
    pub read: Vec<&'static str>,
}

/// One answer of OpenBao to a read.
#[derive(Debug, Clone, PartialEq)]
pub enum Reading {
    Got(Value),
    /// 404: nothing there
    Missing,
    /// 403: the OpenBao policy of AO's login does not allow it
    Denied,
    /// anything else, in words (no response data)
    Failed(String),
}

const DAY: u64 = 86_400;

fn days(seconds: u64) -> u64 {
    seconds / DAY
}

fn age_words(seconds: u64) -> String {
    format!("{} day(s)", days(seconds))
}

fn date(rfc3339: &str) -> &str {
    rfc3339.get(..10).unwrap_or(rfc3339)
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().is_some_and(|n| n != 0),
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
        _ => false,
    }
}

// ── the judges: one answer in, its checks out ───────────────────────

/// `sys/seal-status`: sealed, and the seal's kind. Returns the checks, the
/// kind and the version.
pub fn judge_seal(v: &Value, expect: Seal) -> (Vec<Check>, String, String) {
    let version = v["version"].as_str().unwrap_or_default().to_string();
    let Some(sealed) = v["sealed"].as_bool() else {
        return (vec![Check::unknown("store-seal", "backend", "", "the seal status names no `sealed`")], String::new(), version);
    };
    let kind = v["type"].as_str().unwrap_or_default().to_string();
    let mut out = Vec::new();
    if sealed {
        out.push(Check::finding("store-sealed", "backend", "high", "", "OpenBao is sealed: no secret and no key can be used", "its key holders unseal it (or its auto-unseal key service is reachable again)"));
    }
    out.push(match (kind.as_str(), expect) {
        ("", _) => Check::unknown("store-seal", "backend", "", "the seal status names no seal `type`"),
        ("shamir", Seal::Auto) => Check::finding(
            "store-seal",
            "backend",
            "medium",
            "",
            "the seal is Shamir: the unseal key is split into shares held by people — this estate expects an auto-unseal seal (safe.posture.seal = auto)",
            "the store's owners migrate the seal to an HSM (pkcs11) or a key service; or set safe.posture.seal = any",
        ),
        ("shamir", Seal::Any) => Check::ok("store-seal", "backend", "", "seal shamir: the unseal key is split into shares held by people"),
        (k, _) => Check::ok("store-seal", "backend", "", format!("seal {k}: auto-unseal by a key outside OpenBao{}", if v["recovery_seal"].as_bool() == Some(true) { " (recovery keys)" } else { "" })),
    });
    (out, kind, version)
}

/// `sys/audit`: the audit devices that are enabled.
pub fn judge_audit(v: &Value) -> Check {
    // the devices stand under `data` and, as OpenBao answers, at the top too
    let devices: Vec<(String, String)> = match v["data"].as_object() {
        Some(m) => m.iter().map(|(path, d)| (path.clone(), d["type"].as_str().unwrap_or_default().to_string())).collect(),
        None => match v.as_object() {
            Some(m) => m.iter().filter(|(_, d)| d.is_object() && d["type"].is_string()).map(|(path, d)| (path.clone(), d["type"].as_str().unwrap_or_default().to_string())).collect(),
            None => return Check::unknown("store-audit-off", "backend", "", "the answer of sys/audit is no list of devices"),
        },
    };
    if devices.is_empty() {
        return Check::finding(
            "store-audit-off",
            "backend",
            "high",
            "",
            "no audit device is enabled: OpenBao records no request — who read which secret cannot be answered",
            "the store's owners enable one (`bao audit enable file file_path=…`, or syslog, socket); AO's own audit covers AO's accesses only",
        );
    }
    Check::ok("store-audit-off", "backend", "", format!("{} audit device(s): {}", devices.len(), devices.iter().map(|(p, t)| format!("{p} ({t})")).collect::<Vec<_>>().join(", ")))
}

/// The addresses AO asks: clear text is a finding (the configuration
/// accepts it for the loopback only).
pub fn judge_addresses(addresses: &[&str]) -> Check {
    let clear: Vec<&str> = addresses.iter().copied().filter(|a| a.starts_with("http://")).collect();
    if clear.is_empty() {
        return Check::ok("store-tls-off", "backend", "", format!("AO asks over TLS: {}", addresses.join(", ")));
    }
    Check::finding(
        "store-tls-off",
        "backend",
        "medium",
        "",
        format!("AO asks in clear text ({}): the login and every secret cross the loopback unencrypted, readable by the node's root and anything that can listen there", clear.join(", ")),
        "the store's owners give the listener a certificate; `address: https://…` and `ca_file` in backends.yaml",
    )
}

/// `sys/config/state/sanitized`: a listener with TLS switched off.
pub fn judge_listeners(v: &Value) -> Check {
    let Some(listeners) = v["data"]["listeners"].as_array().or_else(|| v["listeners"].as_array()) else {
        return Check::unknown("store-listener-tls-off", "backend", "", "the configuration answered names no listeners");
    };
    let open: Vec<String> = listeners
        .iter()
        .filter(|l| l["type"].as_str().unwrap_or("tcp") == "tcp" && truthy(&l["config"]["tls_disable"]))
        .map(|l| l["config"]["address"].as_str().unwrap_or("?").to_string())
        .collect();
    if open.is_empty() {
        return Check::ok("store-listener-tls-off", "backend", "", format!("{} listener(s), none with TLS switched off", listeners.len()));
    }
    let off_loopback = open.iter().any(|a| !(a.starts_with("127.") || a.starts_with("localhost") || a.starts_with("[::1]")));
    Check::finding(
        "store-listener-tls-off",
        "backend",
        if off_loopback { "high" } else { "medium" },
        "",
        format!("{} listener(s) with TLS switched off (tls_disable): {}", open.len(), open.join(", ")),
        "the store's owners give the listener a certificate and key (tls_cert_file, tls_key_file) and remove tls_disable",
    )
}

/// The policies of AO's own login (`auth/token/lookup-self`).
pub fn judge_own_login(policies: &[String]) -> Check {
    if policies.iter().any(|p| p == "root") {
        return Check::finding(
            "store-login-root",
            "access",
            "critical",
            "",
            "AO logs in with a root token: every path of OpenBao is open to AO, and to whoever reads AO's token",
            "the store's owners create AO's policies (`aoex safe render manifest`) and an AppRole, JWT or certificate login bound to them; the root token is revoked",
        );
    }
    Check::ok("store-login-root", "access", "", format!("AO's login holds the policies {}", if policies.is_empty() { "(none)".to_string() } else { policies.join(", ") }))
}

/// The tokens looked up by their accessors (`auth/token/lookup-accessor`,
/// one answer per accessor): a root token that is alive. `listed` is how
/// many accessors OpenBao named; `lookups` are the answers read.
pub fn judge_root_tokens(lookups: &[Value], listed: usize) -> Check {
    let roots: Vec<String> = lookups
        .iter()
        .filter(|l| l["data"]["policies"].as_array().is_some_and(|p| p.iter().any(|x| x.as_str() == Some("root"))))
        .map(|l| {
            let d = &l["data"];
            let made = d["creation_time"].as_u64().map(|t| format!("made {}", date(&rfc3339(t)))).unwrap_or_else(|| "made at an unknown time".into());
            let end = match d["expire_time"].as_str() {
                Some(t) if !t.is_empty() => format!("ends {}", date(t)),
                _ => "never ends".into(),
            };
            format!("`{}` ({made}, {end})", d["display_name"].as_str().unwrap_or("?"))
        })
        .collect();
    if !roots.is_empty() {
        return Check::finding(
            "store-root-token",
            "access",
            "high",
            "",
            format!("{} root token(s) alive: {}", roots.len(), roots.join(", ")),
            "the store's owners revoke it (`bao token revoke -accessor <accessor>`); a root token is made for one task (`bao operator generate-root`) and revoked after it",
        );
    }
    if lookups.len() < listed {
        return Check::unknown("store-root-token", "access", "", format!("{} of {listed} tokens looked at, none of them a root token — the others were not read", lookups.len()));
    }
    Check::ok("store-root-token", "access", "", format!("{listed} token(s) alive, none a root token"))
}

/// RFC 3339 of an epoch — only the date is shown, computed here (no
/// dependency of the driver on a time crate).
fn rfc3339(secs: u64) -> String {
    let days = (secs / DAY) as i64;
    // civil date from days (Gregorian, years starting in March)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let rest = secs % DAY;
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// One path of a policy and what it grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub path: String,
    pub capabilities: Vec<String>,
}

/// The paths of a policy text: OpenBao's HCL (`path "…" { capabilities =
/// […] }`, the older `policy = "write"`) or its JSON form.
pub fn policy_grants(text: &str) -> Vec<Grant> {
    let t = text.trim();
    if t.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(t) {
            let caps = |b: &Value| -> Vec<String> {
                let mut c: Vec<String> = b["capabilities"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
                c.extend(legacy(b["policy"].as_str().unwrap_or_default()));
                c
            };
            let mut out = Vec::new();
            match &v["path"] {
                Value::Object(m) => out.extend(m.iter().map(|(p, b)| Grant { path: p.clone(), capabilities: caps(b) })),
                Value::Array(a) => {
                    for o in a.iter().filter_map(Value::as_object) {
                        out.extend(o.iter().map(|(p, b)| Grant { path: p.clone(), capabilities: caps(b) }));
                    }
                }
                _ => {}
            }
            return out;
        }
    }
    // HCL: comments off (outside a string), then every `path "<p>" { … }`
    let mut clean = String::new();
    for line in t.lines() {
        let mut quoted = false;
        let mut prev = ' ';
        let mut cut = line.len();
        for (i, c) in line.char_indices() {
            match c {
                '"' if prev != '\\' => quoted = !quoted,
                '#' if !quoted => {
                    cut = i;
                    break;
                }
                '/' if !quoted && line[i..].starts_with("//") => {
                    cut = i;
                    break;
                }
                _ => {}
            }
            prev = c;
        }
        clean.push_str(&line[..cut]);
        clean.push('\n');
    }
    let mut out = Vec::new();
    let mut rest = clean.as_str();
    while let Some(at) = find_word(rest, "path") {
        rest = &rest[at + 4..];
        let after = rest.trim_start();
        let Some(body) = after.strip_prefix('"') else { continue };
        let Some(end) = body.find('"') else { break };
        let path = &body[..end];
        let tail = &body[end + 1..];
        let Some(open) = tail.find('{') else { break };
        if !tail[..open].trim().is_empty() {
            continue;
        }
        let Some(close) = tail[open..].find('}') else { break };
        let block = &tail[open + 1..open + close];
        let mut capabilities = Vec::new();
        if let Some(c) = find_word(block, "capabilities") {
            if let (Some(a), Some(z)) = (block[c..].find('['), block[c..].find(']')) {
                if a < z {
                    capabilities.extend(block[c + a + 1..c + z].split(',').map(|x| x.trim().trim_matches('"').to_string()).filter(|x| !x.is_empty()));
                }
            }
        }
        if let Some(p) = find_word(block, "policy") {
            let word = block[p + 6..].trim_start().trim_start_matches('=').trim_start();
            if let Some(w) = word.strip_prefix('"').and_then(|w| w.split('"').next()) {
                capabilities.extend(legacy(w));
            }
        }
        out.push(Grant { path: path.to_string(), capabilities });
        rest = &tail[open + close..];
    }
    out
}

/// `word` as a whole word of `text` (not the tail of a longer name).
fn find_word(text: &str, word: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = text[from..].find(word) {
        let at = from + i;
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        let part = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !part(before) && !part(after) {
            return Some(at);
        }
        from = at + word.len();
    }
    None
}

/// The capabilities of the older `policy = "<word>"` form.
fn legacy(word: &str) -> Vec<String> {
    let caps: &[&str] = match word {
        "read" => &["read", "list"],
        "write" => &["create", "read", "update", "delete", "list"],
        "sudo" => &["create", "read", "update", "delete", "list", "sudo"],
        "deny" => &["deny"],
        _ => &[],
    };
    caps.iter().map(|c| c.to_string()).collect()
}

/// How broad a granted path is: `Some((severity, words))`, or `None`.
///
/// - every path (`*`, `+/*`): critical with a changing capability or
///   `sudo`, high with reading alone (every secret of every mount);
/// - a whole mount (`<one segment>/*`, `<one segment>*`) with a changing
///   capability or `sudo`: high for OpenBao's own mounts `sys`, `auth` and
///   `identity`, medium for any other;
/// - `cubbyhole/` is each token's own store and is left out; `deny` grants
///   nothing.
fn breadth(g: &Grant) -> Option<(&'static str, String)> {
    let has = |c: &str| g.capabilities.iter().any(|x| x == c);
    if has("deny") || g.capabilities.is_empty() {
        return None;
    }
    let changes = ["create", "update", "patch", "delete", "sudo", "root"].iter().any(|c| has(c));
    let path = g.path.trim_start_matches('/');
    let caps = g.capabilities.join(", ");
    if path == "*" || path == "+/*" {
        return Some((if changes { "critical" } else { "high" }, format!("every path (`{}`: {caps})", g.path)));
    }
    let prefix = path.strip_suffix('*')?;
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() || prefix.contains('/') || prefix == "cubbyhole" || !changes {
        return None;
    }
    let system = matches!(prefix, "sys" | "auth" | "identity");
    Some((if system { "high" } else { "medium" }, format!("the whole of `{prefix}/` (`{}`: {caps})", g.path)))
}

fn rank(severity: &str) -> usize {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        _ => 3,
    }
}

/// One ACL policy (`sys/policies/acl/<name>`): `None` when nothing in it
/// is too broad.
pub fn judge_policy(name: &str, v: &Value) -> Option<Check> {
    let subject = format!("policy/{name}");
    let Some(text) = v["data"]["policy"].as_str().or_else(|| v["data"]["rules"].as_str()).or_else(|| v["policy"].as_str()).or_else(|| v["rules"].as_str()) else {
        return Some(Check::unknown("policy-too-broad", "access", &subject, "the answer holds no policy text"));
    };
    let mut broad: Vec<(&'static str, String)> = policy_grants(text).iter().filter_map(breadth).collect();
    if broad.is_empty() {
        return None;
    }
    broad.sort_by_key(|(s, _)| rank(s));
    let severity = broad[0].0;
    let shown: Vec<&str> = broad.iter().take(3).map(|(_, w)| w.as_str()).collect();
    let more = if broad.len() > 3 { format!(" and {} more", broad.len() - 3) } else { String::new() };
    Some(Check::finding(
        "policy-too-broad",
        "access",
        severity,
        &subject,
        format!("the policy `{name}` grants {}{more}", shown.join("; ")),
        "the store's owners narrow the policy to the paths its holders use (`aoex safe render manifest` names what AO needs)",
    ))
}

/// One transit key (`<mount>/keys/<name>`): its findings; empty = in order.
pub fn judge_key(mount: &str, name: &str, v: &Value, o: &Options) -> Vec<Check> {
    let subject = format!("{mount}/{name}");
    let d = &v["data"];
    let Some(latest) = d["latest_version"].as_u64().filter(|n| *n > 0) else {
        return vec![Check::unknown("key-not-rotated", "keys", &subject, "the answer names no latest version")];
    };
    let mut out = Vec::new();
    let made = match &d["keys"][latest.to_string().as_str()] {
        Value::Number(n) => n.as_u64().unwrap_or(0),
        k => crate::transit::epoch(k["creation_time"].as_str().unwrap_or_default()),
    };
    let age = o.now.saturating_sub(made);
    if made == 0 {
        if o.key_max_age.is_some() || o.key_overlap_max.is_some() {
            out.push(Check::unknown("key-not-rotated", "keys", &subject, format!("the answer names no creation time of version {latest}")));
        }
    } else {
        if let Some(max) = o.key_max_age.filter(|max| age > *max) {
            let auto = d["auto_rotate_period"].as_u64().unwrap_or(0);
            out.push(
                Check::finding(
                    "key-not-rotated",
                    "keys",
                    "medium",
                    &subject,
                    format!(
                        "version {latest}, the newest, was made {} ago (limit {}){}",
                        age_words(age),
                        age_words(max),
                        if auto > 0 { format!(" — OpenBao's own rotation is set to every {}", age_words(auto)) } else { String::new() }
                    ),
                    "a new version; the old one unwraps for the overlap",
                )
                .with_command("rotate key"),
            );
        }
        let oldest_usable = d["min_decryption_version"].as_u64().unwrap_or(1).max(1);
        if let Some(max) = o.key_overlap_max.filter(|max| latest > oldest_usable && age > *max) {
            out.push(
                Check::finding(
                    "key-old-versions-open",
                    "keys",
                    "medium",
                    &subject,
                    format!(
                        "version(s) {} still unwrap {} after version {latest} was made (limit {}): a rotation that was never ended",
                        if latest - 1 == oldest_usable { oldest_usable.to_string() } else { format!("{oldest_usable} to {}", latest - 1) },
                        age_words(age),
                        age_words(max)
                    ),
                    "what the old versions wrapped is wrapped anew, then they are ended",
                )
                .with_command("end key"),
            );
        }
    }
    let owners = "the store's owners change the key's configuration (`bao write <mount>/keys/<name>/config …`); an exportable key cannot be made unexportable — a new key replaces it";
    if truthy(&d["exportable"]) {
        out.push(Check::finding("key-exportable", "keys", "high", &subject, "the key is exportable: OpenBao hands its key material to whoever may read `export/…`", owners));
    }
    if truthy(&d["allow_plaintext_backup"]) {
        out.push(Check::finding("key-plaintext-backup", "keys", "high", &subject, "a plain-text backup of the key is allowed: its key material can leave OpenBao", owners));
    }
    if truthy(&d["deletion_allowed"]) {
        out.push(Check::finding("key-deletion-allowed", "keys", "medium", &subject, "the key may be deleted: everything it wrapped is lost with one request", "the store's owners set deletion_allowed=false (`bao write <mount>/keys/<name>/config deletion_allowed=false`)"));
    }
    out
}

/// One KV v2 secret (`<mount>/metadata/<path>`): `None` when its current
/// version is within the age (or it has none).
pub fn judge_secret(mount: &str, path: &str, v: &Value, o: &Options) -> Option<Check> {
    let max = o.secret_max_age?;
    let subject = format!("{mount}/{path}");
    let d = &v["data"];
    let Some(current) = d["current_version"].as_u64() else {
        return Some(Check::unknown("secret-not-rotated", "secrets", &subject, "the metadata names no current version"));
    };
    if current == 0 {
        return None;
    }
    let version = &d["versions"][current.to_string().as_str()];
    if truthy(&version["destroyed"]) || version["deletion_time"].as_str().is_some_and(|t| !t.is_empty()) {
        return None; // deleted: there is no value to rotate
    }
    let written = version["created_time"].as_str().or_else(|| d["updated_time"].as_str()).unwrap_or_default();
    let at = crate::transit::epoch(written);
    if at == 0 {
        return Some(Check::unknown("secret-not-rotated", "secrets", &subject, format!("the metadata names no time of version {current}")));
    }
    let age = o.now.saturating_sub(at);
    if age <= max {
        return None;
    }
    Some(
        Check::finding(
            "secret-not-rotated",
            "secrets",
            "medium",
            &subject,
            format!("version {current}, the current one, was written {} ({} ago, limit {})", date(written), age_words(age), age_words(max)),
            "a secret AO owns in the store, and the account of a static role, gets a new value by the command; any other is written anew by its owner",
        )
        .with_command("rotate secret"),
    )
}

// ── the reads ───────────────────────────────────────────────────────

impl BaoBackend {
    /// One authenticated read of metadata.
    fn posture_read(&self, method: &str, path: &str, body: Option<&str>) -> Reading {
        match self.call(method, path, body) {
            Err(e) => Reading::Failed(e.to_string()),
            Ok((404, _)) => Reading::Missing,
            Ok((403, _)) => Reading::Denied,
            Ok((status, bytes)) if status >= 400 => {
                let said = crate::errors_of(&bytes);
                Reading::Failed(format!("HTTP {status}{}", if said.is_empty() { String::new() } else { format!(" — {said}") }))
            }
            Ok((_, bytes)) if bytes.is_empty() => Reading::Got(Value::Null),
            Ok((_, bytes)) => match self.parse(&bytes, path) {
                Ok(a) => Reading::Got(a.0.clone()),
                Err(e) => Reading::Failed(e.to_string()),
            },
        }
    }

    /// The names OpenBao lists at `path` (`?list=true`).
    fn posture_list(&self, path: &str) -> Result<Vec<String>, Reading> {
        match self.posture_read("GET", &format!("{path}?list=true"), None) {
            Reading::Got(v) => Ok(v["data"]["keys"].as_array().map(|k| k.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()),
            Reading::Missing => Ok(Vec::new()),
            other => Err(other),
        }
    }

    /// The policies of AO's own token. The answer names the token itself:
    /// only the policies leave this function, the answer is wiped.
    fn own_policies(&self) -> Result<Vec<String>, Reading> {
        match self.call("GET", "auth/token/lookup-self", None) {
            Err(e) => Err(Reading::Failed(e.to_string())),
            Ok((403, _)) => Err(Reading::Denied),
            Ok((status, _)) if status >= 400 => Err(Reading::Failed(format!("HTTP {status}"))),
            Ok((_, bytes)) => match self.parse(&bytes, "lookup-self") {
                Ok(a) => Ok(a.0["data"]["policies"].as_array().map(|p| p.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()),
                Err(e) => Err(Reading::Failed(e.to_string())),
            },
        }
    }
}

/// Why a reading is no answer, in words for an `unknown`.
fn why(r: &Reading, path: &str, needs: &str) -> String {
    match r {
        Reading::Denied => format!("permission denied on {path} — the OpenBao policy of AO's login does not allow it ({needs})"),
        Reading::Missing => format!("{path}: OpenBao has no such path"),
        Reading::Failed(m) => m.clone(),
        Reading::Got(_) => format!("{path}: an answer in no known form"),
    }
}

/// READ THE POSTURE of one OpenBao: every group of `o.groups`, each answer
/// to its judge. `allowed` is AO's own policy: may the caller see the name
/// below the backend (`kv/ao/app/db`, `kek/ao-files`)? A name it refuses
/// is counted, never shown.
pub fn collect(b: &BaoBackend, o: &Options, allowed: &dyn Fn(&str) -> bool) -> Report {
    let mut rep = Report::default();
    // ── the backend ──
    if o.reads("backend") {
        rep.read.push("backend");
        match b.send("GET", "sys/seal-status", None, None) {
            Ok((status, bytes)) if status < 400 => match b.parse(&bytes, "seal status") {
                Ok(a) => {
                    let (checks, kind, version) = judge_seal(&a.0, o.seal);
                    rep.checks.extend(checks);
                    rep.seal = kind;
                    rep.version = version;
                }
                Err(e) => rep.checks.push(Check::unknown("store-seal", "backend", "", e.to_string())),
            },
            Ok((status, _)) => rep.checks.push(Check::unknown("store-seal", "backend", "", format!("sys/seal-status: HTTP {status}"))),
            Err(e) => rep.checks.push(Check::unknown("store-seal", "backend", "", e.to_string())),
        }
        let cfg = b.config();
        let addresses: Vec<&str> = std::iter::once(cfg.address.as_str()).chain(cfg.fallbacks.iter().map(String::as_str)).collect();
        rep.checks.push(judge_addresses(&addresses));
        rep.checks.push(match b.posture_read("GET", "sys/config/state/sanitized", None) {
            Reading::Got(v) => judge_listeners(&v),
            r => Check::unknown("store-listener-tls-off", "backend", "", why(&r, "sys/config/state/sanitized", "read, sudo")),
        });
        rep.checks.push(match b.posture_read("GET", "sys/audit", None) {
            Reading::Got(v) => judge_audit(&v),
            r => Check::unknown("store-audit-off", "backend", "", why(&r, "sys/audit", "read, sudo")),
        });
    }
    // ── access: AO's own login, root tokens, the policies ──
    if o.reads("access") {
        rep.read.push("access");
        rep.checks.push(match b.own_policies() {
            Ok(p) => judge_own_login(&p),
            Err(r) => Check::unknown("store-login-root", "access", "", why(&r, "auth/token/lookup-self", "read; OpenBao's default policy grants it")),
        });
        rep.checks.push(match b.posture_list("auth/token/accessors") {
            Err(r) => Check::unknown("store-root-token", "access", "", why(&r, "auth/token/accessors", "list, sudo; and update on auth/token/lookup-accessor")),
            Ok(accessors) => {
                let mut lookups = Vec::new();
                let mut refused = None;
                for a in accessors.iter().take(o.max_accessors) {
                    match b.posture_read("POST", "auth/token/lookup-accessor", Some(&json!({ "accessor": a }).to_string())) {
                        Reading::Got(v) => lookups.push(v),
                        // a token that ended between the list and the lookup
                        Reading::Missing | Reading::Failed(_) => lookups.push(Value::Null),
                        r @ Reading::Denied => {
                            refused = Some(r);
                            break;
                        }
                    }
                }
                match refused {
                    Some(r) => Check::unknown("store-root-token", "access", "", why(&r, "auth/token/lookup-accessor", "update")),
                    None => judge_root_tokens(&lookups, accessors.len()),
                }
            }
        });
        match b.posture_list("sys/policies/acl") {
            Err(r) => rep.checks.push(Check::unknown("policy-too-broad", "access", "", why(&r, "sys/policies/acl", "list; and read on sys/policies/acl/*"))),
            Ok(names) => {
                let mut fine = 0;
                // `root` has no text: its holders are the root-token check's
                for name in names.iter().filter(|n| n.as_str() != "root") {
                    let path = format!("sys/policies/acl/{name}");
                    match b.posture_read("GET", &path, None) {
                        Reading::Got(v) => match judge_policy(name, &v) {
                            Some(c) => rep.checks.push(c),
                            None => fine += 1,
                        },
                        r => rep.checks.push(Check::unknown("policy-too-broad", "access", &format!("policy/{name}"), why(&r, &path, "read"))),
                    }
                }
                rep.fine.push(("access", "policies without a too broad path", fine));
            }
        }
    }
    // ── the keys of the transit mounts ──
    if o.reads("keys") {
        rep.read.push("keys");
        let (mut fine, mut hidden) = (0, 0);
        for mount in &b.config().key_mounts {
            match b.posture_list(&format!("{mount}/keys")) {
                Err(r) => rep.checks.push(Check::unknown("key-not-rotated", "keys", mount, why(&r, &format!("{mount}/keys"), "list; and read on its keys"))),
                Ok(names) => {
                    for name in names {
                        if !allowed(&format!("{mount}/{name}")) {
                            hidden += 1;
                            continue;
                        }
                        let path = format!("{mount}/keys/{name}");
                        match b.posture_read("GET", &path, None) {
                            Reading::Got(v) => {
                                let checks = judge_key(mount, &name, &v, o);
                                if checks.is_empty() {
                                    fine += 1;
                                }
                                rep.checks.extend(checks);
                            }
                            r => rep.checks.push(Check::unknown("key-not-rotated", "keys", &format!("{mount}/{name}"), why(&r, &path, "read"))),
                        }
                    }
                }
            }
        }
        if hidden > 0 {
            rep.checks.push(Check::unknown("key-not-rotated", "keys", "", format!("{hidden} key(s) not judged — AO's policy does not allow `list` on them for this account")));
        }
        rep.fine.push(("keys", "key(s) in order", fine));
    }
    // ── the secrets of the KV v2 mounts: version metadata only ──
    if o.reads("secrets") && o.secret_max_age.is_some() {
        rep.read.push("secrets");
        let (mut fine, mut hidden) = (0, 0);
        for mount in &b.config().kv_mounts {
            let mut folders = vec![String::new()];
            let mut read = 0usize;
            'mount: while let Some(folder) = folders.pop() {
                let at = format!("{mount}/metadata/{}", folder.trim_end_matches('/'));
                let names = match b.posture_list(at.trim_end_matches('/')) {
                    Ok(n) => n,
                    Err(r) => {
                        rep.checks.push(Check::unknown("secret-not-rotated", "secrets", &format!("{mount}/{folder}"), why(&r, &at, "list")));
                        continue;
                    }
                };
                for name in names {
                    let below = format!("{folder}{name}");
                    if name.ends_with('/') {
                        folders.push(below);
                        continue;
                    }
                    if read >= o.max_secrets {
                        rep.checks.push(Check::unknown("secret-not-rotated", "secrets", mount, format!("the first {} secrets of the mount were judged, the others not (safe.posture.max-secrets)", o.max_secrets)));
                        break 'mount;
                    }
                    read += 1;
                    if !allowed(&format!("{mount}/{below}")) {
                        hidden += 1;
                        continue;
                    }
                    let path = format!("{mount}/metadata/{below}");
                    match b.posture_read("GET", &path, None) {
                        Reading::Got(v) => match judge_secret(mount, &below, &v, o) {
                            Some(c) => rep.checks.push(c),
                            None => fine += 1,
                        },
                        // gone between the list and the read
                        Reading::Missing => {}
                        r => rep.checks.push(Check::unknown("secret-not-rotated", "secrets", &format!("{mount}/{below}"), why(&r, &path, "read"))),
                    }
                }
            }
        }
        if hidden > 0 {
            rep.checks.push(Check::unknown("secret-not-rotated", "secrets", "", format!("{hidden} secret(s) not judged — AO's policy does not allow `list` on them for this account")));
        }
        rep.fine.push(("secrets", "secret(s) within the age", fine));
    }
    rep
}

#[cfg(test)]
mod tests {
    //! EVERY RULE ON RECORDED ANSWERS: the JSON below is what OpenBao's HTTP
    //! API answers to the path named (shapes of OpenBao 2.x; a field the
    //! rule does not read is left out).
    use super::*;

    // 2026-12-23T00:00:00Z
    const NOW: u64 = 1_797_984_000;

    fn opts() -> Options {
        Options { now: NOW, secret_max_age: Some(180 * DAY), key_max_age: Some(365 * DAY), key_overlap_max: Some(30 * DAY), seal: Seal::Any, max_secrets: 100, max_accessors: 100, groups: GROUPS.iter().map(|g| g.to_string()).collect() }
    }

    fn v(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    // tests: check store
    #[test]
    fn the_seal_is_reported_and_judged_only_when_the_estate_expects_auto_unseal() {
        // GET sys/seal-status
        let shamir = v(r#"{"type":"shamir","initialized":true,"sealed":false,"t":3,"n":5,"progress":0,"version":"2.7.3","recovery_seal":false,"storage_type":"raft"}"#);
        let (c, kind, version) = judge_seal(&shamir, Seal::Any);
        assert_eq!((c.len(), c[0].status, kind.as_str(), version.as_str()), (1, Status::Ok, "shamir", "2.7.3"));
        assert!(c[0].what.contains("shares held by people"));
        let (c, _, _) = judge_seal(&shamir, Seal::Auto);
        assert_eq!((c[0].status, c[0].severity, c[0].rule), (Status::Finding, "medium", "store-seal"));
        let hsm = v(r#"{"type":"pkcs11","initialized":true,"sealed":false,"version":"2.7.3","recovery_seal":true}"#);
        let (c, kind, _) = judge_seal(&hsm, Seal::Auto);
        assert_eq!((c[0].status, kind.as_str()), (Status::Ok, "pkcs11"));
        assert!(c[0].what.contains("auto-unseal") && c[0].what.contains("recovery keys"));
    }

    // tests: check store
    #[test]
    fn a_sealed_store_is_a_finding_and_an_answer_without_its_fields_is_unknown() {
        let (c, _, _) = judge_seal(&v(r#"{"type":"shamir","sealed":true,"version":"2.7.3"}"#), Seal::Any);
        assert_eq!((c[0].rule, c[0].status, c[0].severity), ("store-sealed", Status::Finding, "high"));
        assert_eq!(c[1].rule, "store-seal");
        let (c, _, _) = judge_seal(&v(r#"{"errors":[]}"#), Seal::Any);
        assert_eq!((c.len(), c[0].status, c[0].severity), (1, Status::Unknown, "unknown"));
        let (c, _, _) = judge_seal(&v(r#"{"sealed":false}"#), Seal::Any);
        assert_eq!(c[0].status, Status::Unknown, "no seal type is not `fine`");
    }

    // tests: check store
    #[test]
    fn no_audit_device_is_a_finding_and_a_device_is_named() {
        // GET sys/audit, nothing enabled
        let none = v(r#"{"request_id":"r1","lease_id":"","renewable":false,"lease_duration":0,"data":{},"wrap_info":null,"warnings":null,"auth":null}"#);
        let c = judge_audit(&none);
        assert_eq!((c.rule, c.status, c.severity, c.group), ("store-audit-off", Status::Finding, "high", "backend"));
        // GET sys/audit, a file device
        let file = v(r#"{"file/":{"type":"file","description":"","options":{"file_path":"/var/log/openbao/audit.log"},"local":false,"path":"file/"},"request_id":"r2","lease_id":"","renewable":false,"lease_duration":0,"data":{"file/":{"type":"file","description":"","options":{"file_path":"/var/log/openbao/audit.log"},"local":false,"path":"file/"}},"wrap_info":null,"warnings":null,"auth":null}"#);
        let c = judge_audit(&file);
        assert_eq!(c.status, Status::Ok);
        assert_eq!(c.what, "1 audit device(s): file/ (file)");
        // the older form: the devices at the top only
        let top = v(r#"{"syslog/":{"type":"syslog","options":{}}}"#);
        assert_eq!(judge_audit(&top).what, "1 audit device(s): syslog/ (syslog)");
        assert_eq!(judge_audit(&v("[]")).status, Status::Unknown);
    }

    // tests: check store
    #[test]
    fn clear_text_to_the_store_is_a_finding() {
        assert_eq!(judge_addresses(&["https://bao1:8200", "https://bao2:8200"]).status, Status::Ok);
        let c = judge_addresses(&["https://bao1:8200", "http://127.0.0.1:8200"]);
        assert_eq!((c.rule, c.status, c.severity), ("store-tls-off", Status::Finding, "medium"));
        assert!(c.what.contains("http://127.0.0.1:8200") && !c.what.contains("bao1"));
    }

    // tests: check store
    #[test]
    fn a_listener_without_tls_is_a_finding() {
        // GET sys/config/state/sanitized
        let off = v(r#"{"data":{"api_addr":"http://10.0.0.5:8200","listeners":[{"type":"tcp","config":{"address":"0.0.0.0:8200","tls_disable":true}},{"type":"tcp","config":{"address":"127.0.0.1:8201","tls_cert_file":"/etc/openbao/tls.crt"}}],"storage":{"type":"raft"}}}"#);
        let c = judge_listeners(&off);
        assert_eq!((c.rule, c.status, c.severity), ("store-listener-tls-off", Status::Finding, "high"));
        assert!(c.what.contains("0.0.0.0:8200") && !c.what.contains("8201"));
        // the loopback only, and tls_disable written as a string
        let local = v(r#"{"data":{"listeners":[{"type":"tcp","config":{"address":"127.0.0.1:8200","tls_disable":"true"}}]}}"#);
        assert_eq!(judge_listeners(&local).severity, "medium");
        let on = v(r#"{"data":{"listeners":[{"type":"tcp","config":{"address":"0.0.0.0:8200","tls_disable":false}}]}}"#);
        assert_eq!(judge_listeners(&on).status, Status::Ok);
        assert_eq!(judge_listeners(&v(r#"{"data":{}}"#)).status, Status::Unknown);
    }

    // tests: check store
    #[test]
    fn a_root_token_alive_is_a_finding_and_tokens_not_looked_at_are_unknown() {
        // POST auth/token/lookup-accessor, one answer per accessor
        let root = v(r#"{"data":{"accessor":"8609694a","creation_time":1764547200,"creation_ttl":0,"display_name":"root","entity_id":"","expire_time":null,"explicit_max_ttl":0,"id":"","meta":null,"num_uses":0,"orphan":true,"path":"auth/token/root","policies":["root"],"ttl":0,"type":"service"}}"#);
        let svc = v(r#"{"data":{"accessor":"1d2e3f","creation_time":1797000000,"display_name":"approle","expire_time":"2026-12-24T10:00:00Z","id":"","path":"auth/approle/login","policies":["ao-wfen","default"],"ttl":3000,"type":"service"}}"#);
        let c = judge_root_tokens(&[svc.clone(), root], 2);
        assert_eq!((c.rule, c.status, c.severity, c.group), ("store-root-token", Status::Finding, "high", "access"));
        assert!(c.what.contains("1 root token(s) alive") && c.what.contains("`root`") && c.what.contains("made 2025-12-01") && c.what.contains("never ends"), "{}", c.what);
        assert!(!c.what.contains("8609694a"), "no accessor in a finding");
        assert_eq!(judge_root_tokens(std::slice::from_ref(&svc), 1).status, Status::Ok);
        let part = judge_root_tokens(&[svc], 5);
        assert_eq!(part.status, Status::Unknown);
        assert!(part.what.contains("1 of 5"));
    }

    // tests: check store
    #[test]
    fn ao_logging_in_as_root_is_critical() {
        let c = judge_own_login(&["root".to_string()]);
        assert_eq!((c.rule, c.status, c.severity), ("store-login-root", Status::Finding, "critical"));
        let c = judge_own_login(&["default".to_string(), "ao-wfen".to_string()]);
        assert_eq!(c.status, Status::Ok);
        assert!(c.what.contains("default, ao-wfen"));
    }

    // tests: check store
    #[test]
    fn a_policy_text_is_read_in_hcl_and_json() {
        let hcl = r#"
# AO's reader
path "kv/data/ao/*" {
  capabilities = ["read", "list"]   # names and values
}
// the older form
path "sys/*" { policy = "sudo" }
path "kv/metadata/ao/#odd" { capabilities = ["list"] }
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
"#;
        let g = policy_grants(hcl);
        assert_eq!(g.len(), 4);
        assert_eq!((g[0].path.as_str(), g[0].capabilities.join(",")), ("kv/data/ao/*", "read,list".to_string()));
        assert_eq!((g[1].path.as_str(), g[1].capabilities.contains(&"sudo".to_string())), ("sys/*", true));
        assert_eq!(g[2].path, "kv/metadata/ao/#odd", "a # inside a string is no comment");
        let json = r#"{"path":{"*":{"capabilities":["read","list"]},"kv/*":{"policy":"write"}}}"#;
        let g = policy_grants(json);
        assert_eq!(g.len(), 2);
        assert!(g.iter().any(|x| x.path == "kv/*" && x.capabilities.contains(&"delete".to_string())));
    }

    // tests: check store
    #[test]
    fn too_broad_policies_are_findings_by_their_breadth() {
        // GET sys/policies/acl/<name>
        let pol = |text: &str| json!({ "data": { "name": "p", "policy": text } });
        let c = judge_policy("admin", &pol(r#"path "*" { capabilities = ["create","read","update","delete","list","sudo"] }"#)).unwrap();
        assert_eq!((c.rule, c.severity, c.subject.as_str(), c.group), ("policy-too-broad", "critical", "policy/admin", "access"));
        let c = judge_policy("reader", &pol(r#"path "*" { capabilities = ["read","list"] }"#)).unwrap();
        assert_eq!(c.severity, "high", "reading every path reads every secret");
        let c = judge_policy("ops", &pol("path \"kv/data/ao/*\" { capabilities = [\"read\"] }\npath \"sys/*\" { capabilities = [\"update\"] }\npath \"kv/*\" { capabilities = [\"create\",\"update\"] }")).unwrap();
        assert_eq!(c.severity, "high", "the worst path gives the severity");
        assert!(c.what.contains("the whole of `sys/`") && c.what.contains("the whole of `kv/`"));
        let c = judge_policy("mount", &pol(r#"path "kv/*" { capabilities = ["delete"] }"#)).unwrap();
        assert_eq!(c.severity, "medium");
        // narrow paths, a whole mount read only, deny, each token's cubbyhole: in order
        let fine = "path \"kv/data/ao/*\" { capabilities = [\"create\",\"update\",\"read\"] }\npath \"kv/*\" { capabilities = [\"read\",\"list\"] }\npath \"sys/*\" { capabilities = [\"deny\"] }\npath \"cubbyhole/*\" { capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\"] }\npath \"sys/tools/hash/*\" { capabilities = [\"update\"] }";
        assert_eq!(judge_policy("default", &pol(fine)), None);
        // the older answer names the text `rules`
        assert!(judge_policy("old", &json!({ "rules": "path \"*\" { policy = \"write\" }" })).is_some());
        let c = judge_policy("odd", &json!({ "data": {} })).unwrap();
        assert_eq!(c.status, Status::Unknown);
    }

    // tests: check store
    #[test]
    fn a_key_whose_newest_version_is_too_old_is_a_finding() {
        // GET kek/keys/ao-files: a symmetric key names each version's epoch
        let old = json!({ "data": { "type": "aes256-gcm96", "exportable": false, "allow_plaintext_backup": false, "deletion_allowed": false, "latest_version": 1, "min_decryption_version": 1, "min_encryption_version": 0, "auto_rotate_period": 0, "keys": { "1": NOW - 400 * DAY } } });
        let c = judge_key("kek", "ao-files", &old, &opts());
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].rule, c[0].status, c[0].severity, c[0].subject.as_str(), c[0].fix_command), ("key-not-rotated", Status::Finding, "medium", "kek/ao-files", "rotate key"));
        assert!(c[0].what.contains("400 day(s)") && c[0].what.contains("limit 365 day(s)"));
        let young = json!({ "data": { "type": "aes256-gcm96", "latest_version": 1, "min_decryption_version": 1, "keys": { "1": NOW - 10 * DAY } } });
        assert!(judge_key("kek", "ao-files", &young, &opts()).is_empty());
        // a signing key names its versions as objects with a creation time
        let signing = v(r#"{"data":{"type":"ed25519","latest_version":1,"min_decryption_version":1,"keys":{"1":{"creation_time":"2024-01-02T03:04:05.123456Z","name":"ed25519","public_key":"AAAA"}}}}"#);
        assert_eq!(judge_key("transit", "release", &signing, &opts())[0].rule, "key-not-rotated");
        // the check switched off
        let off = Options { key_max_age: None, ..opts() };
        assert!(judge_key("kek", "ao-files", &old, &off).is_empty());
    }

    // tests: check store
    #[test]
    fn old_versions_that_still_unwrap_after_the_overlap_are_a_finding() {
        let open = json!({ "data": { "type": "aes256-gcm96", "latest_version": 3, "min_decryption_version": 1, "keys": { "1": NOW - 300 * DAY, "2": NOW - 200 * DAY, "3": NOW - 60 * DAY } } });
        let c = judge_key("kek", "ao-db", &open, &opts());
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].rule, c[0].fix_command), ("key-old-versions-open", "end key"));
        assert!(c[0].what.contains("version(s) 1 to 2 still unwrap 60 day(s) after version 3"), "{}", c[0].what);
        // within the overlap, and ended
        let overlap = json!({ "data": { "latest_version": 2, "min_decryption_version": 1, "keys": { "1": NOW - 300 * DAY, "2": NOW - 5 * DAY } } });
        assert!(judge_key("kek", "ao-db", &overlap, &opts()).is_empty());
        let ended = json!({ "data": { "latest_version": 3, "min_decryption_version": 3, "keys": { "3": NOW - 60 * DAY } } });
        assert!(judge_key("kek", "ao-db", &ended, &opts()).is_empty());
    }

    // tests: check store
    #[test]
    fn a_key_that_may_leave_or_be_deleted_is_a_finding() {
        let loose = json!({ "data": { "type": "aes256-gcm96", "exportable": true, "allow_plaintext_backup": true, "deletion_allowed": true, "latest_version": 1, "min_decryption_version": 1, "keys": { "1": NOW - DAY } } });
        let c = judge_key("transit", "legacy", &loose, &opts());
        let rules: Vec<(&str, &str)> = c.iter().map(|x| (x.rule, x.severity)).collect();
        assert_eq!(rules, [("key-exportable", "high"), ("key-plaintext-backup", "high"), ("key-deletion-allowed", "medium")]);
        // an answer without a version, or without the time the age needs: unknown
        assert_eq!(judge_key("kek", "x", &json!({ "data": {} }), &opts())[0].status, Status::Unknown);
        assert_eq!(judge_key("kek", "x", &json!({ "data": { "latest_version": 1, "keys": {} } }), &opts())[0].status, Status::Unknown);
    }

    // tests: check store
    #[test]
    fn a_secret_whose_current_version_is_too_old_is_a_finding_from_its_metadata() {
        // GET kv/metadata/ao/app/db
        let old = v(r#"{"data":{"cas_required":false,"created_time":"2025-03-01T08:00:00.1Z","current_version":2,"custom_metadata":null,"delete_version_after":"0s","max_versions":0,"oldest_version":0,"updated_time":"2026-01-01T00:00:00.5Z","versions":{"1":{"created_time":"2025-03-01T08:00:00.1Z","deletion_time":"","destroyed":false},"2":{"created_time":"2026-01-01T00:00:00.5Z","deletion_time":"","destroyed":false}}}}"#);
        let c = judge_secret("kv", "ao/app/db", &old, &opts()).unwrap();
        assert_eq!((c.rule, c.status, c.severity, c.subject.as_str(), c.group, c.fix_command), ("secret-not-rotated", Status::Finding, "medium", "kv/ao/app/db", "secrets", "rotate secret"));
        assert!(c.what.contains("version 2") && c.what.contains("written 2026-01-01") && c.what.contains("356 day(s)") && c.what.contains("limit 180 day(s)"), "{}", c.what);
        let young = v(r#"{"data":{"current_version":1,"versions":{"1":{"created_time":"2026-12-01T00:00:00Z","deletion_time":"","destroyed":false}}}}"#);
        assert_eq!(judge_secret("kv", "ao/app/api", &young, &opts()), None);
        // a deleted current version holds no value to rotate
        let deleted = v(r#"{"data":{"current_version":1,"versions":{"1":{"created_time":"2024-01-01T00:00:00Z","deletion_time":"2024-06-01T00:00:00Z","destroyed":false}}}}"#);
        assert_eq!(judge_secret("kv", "ao/gone", &deleted, &opts()), None);
        // no time, no version: unknown, never fine
        let odd = v(r#"{"data":{"current_version":1,"versions":{"1":{}}}}"#);
        assert_eq!(judge_secret("kv", "ao/odd", &odd, &opts()).unwrap().status, Status::Unknown);
        assert_eq!(judge_secret("kv", "ao/odd", &v(r#"{"data":{}}"#), &opts()).unwrap().status, Status::Unknown);
        // the check switched off
        assert_eq!(judge_secret("kv", "ao/app/db", &old, &Options { secret_max_age: None, ..opts() }), None);
    }

    // tests: check store
    #[test]
    fn a_refused_read_says_which_capability_is_missing() {
        let w = why(&Reading::Denied, "sys/audit", "read, sudo");
        assert!(w.contains("permission denied on sys/audit") && w.contains("read, sudo"));
        let c = Check::unknown("store-audit-off", "backend", "", w);
        assert_eq!((c.status, c.severity), (Status::Unknown, "unknown"));
        assert!(c.what.starts_with("not read: "));
        assert_eq!(rfc3339(1_764_547_200), "2025-12-01T00:00:00Z");
        assert_eq!(rfc3339(NOW), "2026-12-23T00:00:00Z");
    }
}
