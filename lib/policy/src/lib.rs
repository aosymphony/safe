//! # safe-policy — AO's layer of the two-layer access check (design §7)
//!
//! A request succeeds only if AO's policy allows it AND the backend's own
//! ACLs do; this crate is the first layer. The rules are the estate's,
//! `$AO_HOME/config/safe/policy.yaml`:
//!
//! ```yaml
//! policy:
//!   - refs: "safe://bao/database/creds/oracle-*"
//!     principals: ["svc:ao-prot-worker"]
//!     require: { job_kind: ["prot.backup", "prot.restore"] }
//!
//!   - refs: "safe://kmip/kek/*"
//!     operations: [destroy]
//!     require: { assurance: aal3, approval: dual, ticket: true }
//! ```
//!
//! THE DECISION (fail closed):
//!
//! 1. A value is RELEASED only to a worker: `get`, `lease`, `renew`,
//!    `checkout`, `generate-dek` and `unwrap` on the command line or in the
//!    GUI are refused whatever the rules say — a user who starts a restore
//!    never sees the database password.
//! 2. A rule MATCHES a request when its `refs` pattern matches the
//!    reference (canonical form; `*` matches any run of characters, `/`
//!    included), its `principals` (absent: anyone) include the principal
//!    (`svc:<name>` for a service account, patterns allowed), and its
//!    `operations` include the operation. Absent `operations` means every
//!    operation that neither changes nor destroys: `rotate`, `destroy` and
//!    `store` are allowed only by a rule that names them.
//! 3. A matching rule ALLOWS when every `require` holds: `job_kind` (the
//!    job's kind is one of them; no job, no match), `assurance` (at least),
//!    `approval: dual` (four eyes: an approver other than the principal),
//!    `ticket: true` (a change or incident reference).
//! 4. A rule with `break_glass: true` matches only a break-glass request,
//!    and a break-glass request matches only such rules; its allowance
//!    says `review: true` — the audit marks it, the tenant's security
//!    contact is alerted.
//! 5. No rule allows: refused, with the reasons of the rules that matched
//!    but whose requirements failed (or "no rule names …").

use std::path::Path;

use safe_core::{AccessContext, Assurance, Channel, Operation, SafeError, SecretRef};

/// What a rule requires beyond matching.
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Require {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub job_kind: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance: Option<Assurance>,
    /// `none` (default) or `dual`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<Approval>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ticket: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Approval {
    None,
    Dual,
}

/// One rule.
#[derive(Debug, Clone, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// a reference pattern (`safe://bao/database/creds/oracle-*`)
    pub refs: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<Operation>,
    #[serde(default)]
    pub require: Require,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub break_glass: bool,
    /// why the rule exists (shown with a decision)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub policy: Vec<Rule>,
}

/// An allowance.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Allowed {
    /// the rule's index (1-based, as written)
    pub rule: usize,
    /// a break-glass allowance: reviewed afterwards
    pub review: bool,
}

/// `*` matches any run of characters (`/` included); every other character itself.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] != '*' && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl Rule {
    fn operation_matches(&self, op: Operation) -> bool {
        if self.operations.is_empty() {
            !op.destructive()
        } else {
            self.operations.contains(&op)
        }
    }

    fn principal_matches(&self, ctx: &AccessContext) -> bool {
        self.principals.is_empty() || self.principals.iter().any(|p| glob(p, &ctx.principal.id()))
    }

    /// The requirements that fail, in words (empty: all hold).
    fn failing(&self, ctx: &AccessContext) -> Vec<String> {
        let mut why = Vec::new();
        let r = &self.require;
        if !r.job_kind.is_empty() {
            match &ctx.job {
                None => why.push(format!("a job of kind {} (the request names no job)", r.job_kind.join(" | "))),
                Some(j) if !r.job_kind.iter().any(|k| glob(k, &j.kind)) => why.push(format!("a job of kind {} (the job is {})", r.job_kind.join(" | "), j.kind)),
                Some(_) => {}
            }
        }
        if let Some(a) = r.assurance {
            if ctx.principal.assurance < a {
                why.push(format!("assurance {} (the principal has {})", a.as_str(), ctx.principal.assurance.as_str()));
            }
        }
        if r.approval == Some(Approval::Dual) && ctx.independent_approvers().is_empty() {
            why.push("four-eyes approval by another account (none given)".to_string());
        }
        if r.ticket && ctx.ticket.as_deref().is_none_or(|t| t.trim().is_empty()) {
            why.push("a ticket reference (none given)".to_string());
        }
        why
    }
}

impl Policy {
    /// Parse a policy file's text; every `refs` pattern must at least
    /// start like a reference of a backend (`safe://<backend>/`).
    pub fn parse(text: &str, at: &Path) -> Result<Policy, SafeError> {
        let p: Policy = if text.trim().is_empty() {
            Policy::default()
        } else {
            serde_yaml::from_str(text).map_err(|e| SafeError::Config { at: at.display().to_string(), why: e.to_string() })?
        };
        for (i, r) in p.policy.iter().enumerate() {
            let bad = |why: String| SafeError::Config { at: format!("{} rule {}", at.display(), i + 1), why };
            let rest = r.refs.strip_prefix(safe_core::reference::SCHEME).ok_or_else(|| bad(format!("refs `{}` is no safe:// pattern", r.refs)))?;
            let backend = rest.split('/').next().unwrap_or_default();
            if !(backend == "*" || safe_core::reference::valid_backend_id(backend)) || !rest.contains('/') {
                return Err(bad(format!("refs `{}`: safe://<backend>/<path pattern>", r.refs)));
            }
            if r.principals.iter().any(|p| p.trim().is_empty()) {
                return Err(bad("an empty principal".into()));
            }
        }
        Ok(p)
    }

    /// Read `<dir>/policy.yaml`; absent: no rule (everything refused).
    pub fn load(dir: &Path) -> Result<Policy, SafeError> {
        let path = dir.join("policy.yaml");
        match std::fs::read_to_string(&path) {
            Ok(t) => Policy::parse(&t, &path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Policy::default()),
            Err(e) => Err(SafeError::io(path.display(), e)),
        }
    }

    /// THE DECISION (the module text).
    pub fn decide(&self, r: &SecretRef, op: Operation, ctx: &AccessContext) -> Result<Allowed, SafeError> {
        if op.releases_value() && ctx.channel != Channel::Worker {
            return Err(SafeError::Denied {
                why: format!("{op} hands the value over — released only to a worker executing a job, never to the {} (probe it instead)", if ctx.channel == Channel::Gui { "GUI" } else { "command line" }),
            });
        }
        let reference = r.canonical();
        let mut reasons = Vec::new();
        for (i, rule) in self.policy.iter().enumerate() {
            if rule.break_glass != ctx.break_glass || !glob(&rule.refs, &reference) || !rule.principal_matches(ctx) || !rule.operation_matches(op) {
                continue;
            }
            let failing = rule.failing(ctx);
            if failing.is_empty() {
                return Ok(Allowed { rule: i + 1, review: rule.break_glass });
            }
            reasons.push(format!("rule {} requires {}", i + 1, failing.join(", ")));
        }
        Err(SafeError::Denied {
            why: if reasons.is_empty() {
                format!("no {}rule allows {} {op} on {reference}", if ctx.break_glass { "break-glass " } else { "" }, ctx.principal.id())
            } else {
                reasons.join("; ")
            },
        })
    }
}

#[cfg(test)]
mod tests;
