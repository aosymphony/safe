use super::*;
use safe_core::{AoPrincipal, Assurance, Channel};

/// The design's two example rules, plus a break-glass rule and a dev rule.
const POLICY: &str = r#"
policy:
  - refs: "safe://bao/database/creds/oracle-*"
    principals: ["svc:ao-prot-worker"]
    require: { job_kind: ["prot.backup", "prot.restore"] }

  - refs: "safe://kmip/kek/*"
    operations: [destroy]
    require: { assurance: aal3, approval: dual, ticket: true }

  - refs: "safe://bao/kv/ao/*"
    principals: ["svc:ao-*"]
    break_glass: true
    note: break-glass access to AO's own secrets

  - refs: "safe://dev/*"
    principals: ["anna"]
    operations: [probe, store]
"#;

fn policy() -> Policy {
    Policy::parse(POLICY, Path::new("policy.yaml")).unwrap()
}

fn r(s: &str) -> SecretRef {
    SecretRef::parse_any(s).unwrap()
}

fn worker() -> AccessContext {
    AccessContext::new(AoPrincipal::service("ao-prot-worker"), Channel::Worker, "nightly backup ora-prod01")
}

fn denied(res: Result<Allowed, SafeError>) -> String {
    match res {
        Err(SafeError::Denied { why }) => why,
        other => panic!("not denied: {other:?}"),
    }
}

#[test]
fn the_glob() {
    assert!(glob("safe://bao/database/creds/oracle-*", "safe://bao/database/creds/oracle-rman-prod"));
    assert!(glob("safe://kmip/kek/*", "safe://kmip/kek/tenant-acme/retention-10y"));
    assert!(glob("*", ""));
    assert!(glob("a*b*c", "aXXbYYc"));
    assert!(glob("svc:ao-*", "svc:ao-prot-worker"));
    assert!(!glob("safe://bao/database/creds/oracle-*", "safe://bao/database/creds/pg-x"));
    assert!(!glob("safe://bao/x", "safe://bao/xy"));
    assert!(!glob("a*b", "acb-c"));
}

#[test]
fn a_worker_in_a_backup_job_gets_its_dynamic_credential() {
    let p = policy();
    let ctx = worker().with_job("run-17", "prot.backup");
    for op in [Operation::Lease, Operation::Renew, Operation::Revoke, Operation::Get] {
        assert_eq!(p.decide(&r("safe://bao/database/creds/oracle-rman-prod"), op, &ctx).unwrap(), Allowed { rule: 1, review: false }, "{op}");
    }
    assert!(p.decide(&r("safe://bao/database/creds/oracle-rman-prod"), Operation::Lease, &worker().with_job("r", "prot.restore")).is_ok());
}

#[test]
fn the_wrong_principal_is_refused() {
    let p = policy();
    let ctx = AccessContext::new(AoPrincipal::service("ao-migr-worker"), Channel::Worker, "x").with_job("run-1", "prot.backup");
    let why = denied(p.decide(&r("safe://bao/database/creds/oracle-rman-prod"), Operation::Lease, &ctx));
    assert!(why.contains("no rule allows svc:ao-migr-worker lease"), "{why}");
    // a person of the same name is not the service account
    let ctx = AccessContext::new(AoPrincipal::person("ao-prot-worker", Assurance::Aal3), Channel::Worker, "x").with_job("run-1", "prot.backup");
    assert!(p.decide(&r("safe://bao/database/creds/oracle-rman-prod"), Operation::Lease, &ctx).is_err());
}

#[test]
fn the_wrong_job_kind_or_no_job_is_refused_with_the_reason() {
    let p = policy();
    let why = denied(p.decide(&r("safe://bao/database/creds/oracle-x"), Operation::Lease, &worker().with_job("run-2", "migr.copy")));
    assert!(why.contains("rule 1 requires a job of kind prot.backup | prot.restore (the job is migr.copy)"), "{why}");
    let why = denied(p.decide(&r("safe://bao/database/creds/oracle-x"), Operation::Lease, &worker()));
    assert!(why.contains("the request names no job"), "{why}");
}

#[test]
fn a_value_is_never_released_to_the_command_line_or_the_gui() {
    let p = policy();
    for ch in [Channel::Cli, Channel::Gui] {
        let mut ctx = worker().with_job("run-17", "prot.backup");
        ctx.channel = ch;
        for op in [Operation::Get, Operation::Lease, Operation::Checkout, Operation::Unwrap, Operation::GenerateDek] {
            let why = denied(p.decide(&r("safe://bao/database/creds/oracle-rman-prod"), op, &ctx));
            assert!(why.contains("released only to a worker"), "{why}");
        }
    }
}

#[test]
fn destroy_needs_aal3_four_eyes_and_a_ticket() {
    let p = policy();
    let kek = r("safe://kmip/kek/tenant-acme/retention-10y");
    let anna = |a| AccessContext::new(AoPrincipal::person("anna", a), Channel::Cli, "end of retention");
    let why = denied(p.decide(&kek, Operation::Destroy, &anna(Assurance::Aal2)));
    assert!(why.contains("assurance aal3 (the principal has aal2)") && why.contains("four-eyes") && why.contains("ticket"), "{why}");
    // approving one's own request does not count
    let why = denied(p.decide(&kek, Operation::Destroy, &anna(Assurance::Aal3).with_approver("anna").with_ticket("CHG-1")));
    assert!(why.contains("four-eyes") && !why.contains("ticket") && !why.contains("assurance"), "{why}");
    let ok = p.decide(&kek, Operation::Destroy, &anna(Assurance::Aal3).with_approver("ben").with_ticket("CHG-1")).unwrap();
    assert_eq!(ok, Allowed { rule: 2, review: false });
    // the destroy rule allows nothing else: unwrap/rotate need their own rule
    assert!(p.decide(&kek, Operation::Rotate, &anna(Assurance::Aal3).with_approver("ben").with_ticket("CHG-1")).is_err());
}

#[test]
fn destructive_operations_are_never_allowed_by_default() {
    let p = Policy::parse("policy:\n  - refs: \"safe://bao/*\"\n", Path::new("p")).unwrap();
    let ctx = worker();
    assert!(p.decide(&r("safe://bao/x"), Operation::Get, &ctx).is_ok());
    assert!(p.decide(&r("safe://bao/x"), Operation::Probe, &ctx).is_ok());
    for op in [Operation::Rotate, Operation::Destroy, Operation::Store] {
        assert!(p.decide(&r("safe://bao/x"), op, &ctx).is_err(), "{op}");
    }
}

#[test]
fn break_glass_is_its_own_path_and_always_reviewed() {
    let p = policy();
    let mut ctx = AccessContext::new(AoPrincipal::service("ao-fgui"), Channel::Worker, "outage INC-9");
    assert!(p.decide(&r("safe://bao/kv/ao/pg#password"), Operation::Get, &ctx).is_err());
    ctx.break_glass = true;
    assert_eq!(p.decide(&r("safe://bao/kv/ao/pg#password"), Operation::Get, &ctx).unwrap(), Allowed { rule: 3, review: true });
    // a break-glass request does not ride on an ordinary rule
    let mut w = worker().with_job("run-17", "prot.backup");
    w.break_glass = true;
    let why = denied(p.decide(&r("safe://bao/database/creds/oracle-x"), Operation::Lease, &w));
    assert!(why.contains("no break-glass rule"), "{why}");
}

#[test]
fn legacy_references_are_matched_in_their_canonical_form() {
    let p = Policy::parse("policy:\n  - refs: \"safe://env/DB_*\"\n    principals: [\"svc:wfen\"]\n", Path::new("p")).unwrap();
    let ctx = AccessContext::new(AoPrincipal::service("wfen"), Channel::Worker, "step");
    assert!(p.decide(&r("env:DB_PASS"), Operation::Get, &ctx).is_ok());
    assert!(p.decide(&r("env:OTHER"), Operation::Get, &ctx).is_err());
}

#[test]
fn no_policy_refuses_everything() {
    let d = std::env::temp_dir().join(format!("safe-policy-none-{}", std::process::id()));
    let p = Policy::load(&d).unwrap();
    assert!(p.policy.is_empty());
    assert!(denied(p.decide(&r("safe://dev/x"), Operation::Probe, &worker())).contains("no rule"));
}

#[test]
fn the_cli_may_probe_and_store_where_a_rule_names_it() {
    let p = policy();
    let anna = AccessContext::new(AoPrincipal::person("anna", Assurance::Aal1), Channel::Cli, "dev");
    assert!(p.decide(&r("safe://dev/app/db#password"), Operation::Probe, &anna).is_ok());
    assert!(p.decide(&r("safe://dev/app/db#password"), Operation::Store, &anna).is_ok());
    assert!(p.decide(&r("safe://dev/app/db#password"), Operation::Get, &anna).is_err());
}

#[test]
fn bad_policies_are_refused() {
    for (text, why) in [
        ("policy:\n  - refs: \"bao/*\"\n", "no safe:// pattern"),
        ("policy:\n  - refs: \"safe://bao\"\n", "safe://<backend>/"),
        ("policy:\n  - refs: \"safe://.x/*\"\n", "safe://<backend>/"),
        ("policy:\n  - refs: \"safe://b/*\"\n    operations: [explode]\n", "unknown variant"),
        ("policy:\n  - refs: \"safe://b/*\"\n    require: { approval: triple }\n", "unknown variant"),
        ("policy:\n  - refs: \"safe://b/*\"\n    require: { aal: 3 }\n", "unknown field"),
        ("policy:\n  - refs: \"safe://b/*\"\n    principals: [\"\"]\n", "empty principal"),
        ("rules: []\n", "unknown field"),
    ] {
        let e = Policy::parse(text, Path::new("policy.yaml")).unwrap_err().to_string();
        assert!(e.contains(why), "{text}: {e}");
    }
    assert!(Policy::parse("policy:\n  - refs: \"safe://*/x/*\"\n", Path::new("p")).is_ok());
}
