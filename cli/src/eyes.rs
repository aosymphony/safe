//! FOUR EYES for a change on a production system: ao-user is asked
//! (`aoex-usrm authorize … --four-eyes true`, found as the router finds it)
//! whether ANOTHER account approved exactly this change. The approval binds
//! the change's own facts (the key, the version it starts from, the
//! overlap), is used once, and is asked for with
//! `aoex usrm request approval --for "<the change>"`.
//!
//! Fail closed: no ao-user to ask, or an estate without accounts, is a
//! refusal — nobody is there who could be the second pair of eyes. A lab
//! says `production: false` at its backend.

use command_spec::access::{ask, authorize_argv, authorize_bin, Needs};
use safe_core::config::Resolved;
use safe_core::SafeError;

/// Is the backend a production system? `production: false` in its settings
/// says no; anything else, and nothing said, is yes.
pub(crate) fn production(b: &Resolved) -> bool {
    b.config.as_ref().and_then(|c| c.settings.get("production")).and_then(serde_yaml::Value::as_bool).unwrap_or(true)
}

/// One change, as an approval binds it.
pub(crate) struct Change {
    pub command: [&'static str; 2],
    pub facts: Vec<(String, String)>,
}

impl Change {
    /// The command line an approval is requested for.
    pub(crate) fn line(&self) -> String {
        let mut f = self.facts.clone();
        f.sort();
        format!("aoex safe {}{}", self.command.join(" "), f.iter().map(|(k, v)| format!(" --{k}={v}")).collect::<String>())
    }

    pub(crate) fn how(&self) -> String {
        format!("another account approves it: aoex usrm request approval --for \"{}\", then --changes-approval <id>", self.line())
    }

    /// The approval, checked and used: `Ok` the approver as the audit names
    /// it (`approval ap-…`).
    pub(crate) fn approved(&self, approval: &str) -> Result<String, SafeError> {
        let no = |why: String| SafeError::Denied { why: format!("a change on a production system needs four eyes — {why}; {}", self.how()) };
        let approval = approval.trim();
        if approval.is_empty() {
            return Err(no("no approval given".into()));
        }
        let bin = authorize_bin(&|k| std::env::var(k).ok()).ok_or_else(|| no("no aoex-usrm to ask".into()))?;
        let command: Vec<String> = self.command.iter().map(|v| v.to_string()).collect();
        let needs = Needs { permission: "change".into(), four_eyes: true, grade: Some("change".into()) };
        let a = ask(&bin, &authorize_argv("safe", &command, &self.facts, &needs, Some(approval))).map_err(no)?;
        if !a.allowed {
            return Err(no(if a.reason.is_empty() { "refused".into() } else { a.reason }));
        }
        if a.via == "open-estate" {
            return Err(no("this estate has no accounts, so nobody else approved it (a lab's backend says `production: false`)".into()));
        }
        Ok(format!("approval {approval}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_is_named_by_its_sorted_facts_and_a_backend_is_production_unless_it_says_no() {
        // tests: create key, rotate key
        let c = Change { command: ["rotate", "key"], facts: vec![("overlap-seconds".into(), "60".into()), ("key".into(), "safe://bao/kek/a/r".into()), ("from-version".into(), "1".into())] };
        assert_eq!(c.line(), "aoex safe rotate key --from-version=1 --key=safe://bao/kek/a/r --overlap-seconds=60");
        let e = c.approved("  ").unwrap_err().to_string();
        assert!(e.contains("four eyes") && e.contains(&c.line()) && e.contains("--changes-approval"), "{e}");
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("backends.yaml"), "backends:\n  a: { kind: bao, address: 'https://a:8200' }\n  b: { kind: bao, address: 'https://b:8200', production: false }\n  c: { kind: bao, address: 'https://c:8200', production: 'no' }\n").unwrap();
        let b = safe_core::config::Backends::load(d.path(), None).unwrap();
        let p = |id: &str| production(&b.resolve(id).unwrap());
        assert!(p("a") && !p("b") && p("c"), "only a plain false makes a lab");
    }
}
