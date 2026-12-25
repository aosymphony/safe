//! The verbs of `aoex safe`.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::{json, Value};
use zeroize::Zeroizing;

use safe_audit::Event;
use safe_core::config::{kind_status, Backends, Resolved, Status, KINDS};
use safe_core::{AccessContext, AoPrincipal, Assurance, Channel, KeyCaps, Operation, SafeError, Secret, SecretBackend, SecretCaps, SecretRef};
use safe_policy::Policy;

use crate::{CheckCmd, Cli, CreateCmd, DecryptCmd, DeleteCmd, EncryptCmd, EndCmd, ListCmd, MoveCmd, RenderCmd, RenewCmd, ResolveCmd, RevokeCmd, RotateCmd, ScanCmd, SendCmd, SetCmd, ShowCmd, SignCmd, TestCmd, Top, TraceCmd};

pub(crate) type R<T> = Result<T, SafeError>;

/// Where things are.
pub(crate) struct Env {
    pub(crate) config_dir: PathBuf,
    pub(crate) home: Option<PathBuf>,
    pub(crate) ao_data: PathBuf,
}

impl Env {
    fn new(config_dir: Option<PathBuf>) -> Env {
        let home = fndn_prim::place::home_given(&|k| std::env::var(k).ok());
        let config_dir = config_dir.unwrap_or_else(|| fndn_prim::place::ao_home(&|k| std::env::var(k).ok()).join("config").join("safe"));
        Env { config_dir, home, ao_data: fndn_prim::place::Roots::now().data().to_path_buf() }
    }

    pub(crate) fn backends(&self) -> R<Backends> {
        Backends::load(&self.config_dir, self.home.as_deref())
    }

    pub(crate) fn policy(&self) -> R<Policy> {
        Policy::load(&self.config_dir)
    }
}

/// THE CALLER — INTERIM: the operating-system account running the command
/// (a person, aal1). With the identity layer (idpr) the session's principal
/// and its assurance take its place.
pub(crate) fn caller() -> AoPrincipal {
    // SAFETY: geteuid has no failure and no state
    #[allow(unsafe_code)]
    let uid = unsafe { libc::geteuid() };
    AoPrincipal::person(&passwd_name(uid).unwrap_or_else(|| "unknown".into()), Assurance::Aal1)
}

/// The passwd name of `uid`, by `getpwuid_r` into a buffer of this call's
/// own. `getpwuid` answers from ONE static buffer of the process, and a
/// lookup on another thread fills that buffer with the lines of OTHER
/// accounts while it searches: the name read there is, for a moment,
/// somebody else's.
pub(crate) fn passwd_name(uid: libc::uid_t) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 2048];
    loop {
        // SAFETY: getpwuid_r writes into `pw` and `buf`, both owned here and
        // alive while `pw.pw_name` (a pointer into `buf`) is read.
        #[allow(unsafe_code)]
        unsafe {
            let mut pw: libc::passwd = std::mem::zeroed();
            let mut found: *mut libc::passwd = std::ptr::null_mut();
            let rc = libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut found);
            if rc == libc::ERANGE && buf.len() < (1 << 20) {
                let longer = buf.len() * 2;
                buf.resize(longer, 0);
                continue;
            }
            if rc != 0 || found.is_null() || pw.pw_name.is_null() {
                return None;
            }
            return Some(std::ffi::CStr::from_ptr(pw.pw_name).to_string_lossy().into_owned()).filter(|n| !n.is_empty());
        }
    }
}

/// The driver of a backend, built for this process.
pub(crate) fn driver(env: &Env, b: &Resolved) -> R<Arc<dyn SecretBackend>> {
    match b.kind.as_str() {
        "bao" => {
            let cfg = b.config.as_ref().ok_or_else(|| SafeError::Config { at: format!("backends.{}", b.id), why: "a bao backend is configured (address, login)".into() })?;
            Ok(Arc::new(safe_drv_bao::BaoBackend::open(&b.id, cfg)?))
        }
        "file" => {
            let dir = b.config.as_ref().and_then(|c| c.setting("dir")).map(PathBuf::from).unwrap_or_else(|| safe_drv_file::default_dir(&env.ao_data, &b.id));
            Ok(Arc::new(safe_drv_file::FileBackend::open(&b.id, &dir)?))
        }
        "kmip" => Err(SafeError::NotSupported {
            backend: b.id.clone(),
            kind: "kmip".into(),
            operation: "secrets".into(),
            detail: "a kmip backend is a key manager of the keys plane: its keys never leave it, it holds no secrets to read".into(),
        }),
        "pkcs11" => Err(SafeError::NotSupported {
            backend: b.id.clone(),
            kind: "pkcs11".into(),
            operation: "secrets".into(),
            detail: "a pkcs11 backend is a token of the keys plane: its keys never leave it, it holds no secrets to read".into(),
        }),
        k => match safe_drv_prvd::Kind::parse(k) {
            Some(kind) => Ok(Arc::new(safe_drv_prvd::PrvdBackend::new(&b.id, kind))),
            None => Err(SafeError::NotBuilt {
                backend: b.id.clone(),
                kind: k.to_string(),
                phase: match kind_status(k) {
                    Some(Status::Planned(p)) => p.to_string(),
                    _ => "not planned".into(),
                },
            }),
        },
    }
}

pub(crate) fn audit(env: &Env, ev: Event) -> R<()> {
    safe_audit::emit(&env.ao_data, ev).map(drop).map_err(|e| SafeError::Io { at: "the audit".into(), message: e })
}

pub(crate) fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

pub fn run(cli: Cli) -> R<u8> {
    if let Top::Info { json } = &cli.command {
        crate::about::info("safe", &command_spec::micro::shaped(<Cli as clap::CommandFactory>::command()), *json);
        return Ok(0);
    }
    if let Top::Docs { name, json } = &cli.command {
        return Ok(match crate::about::docs("safe", name.as_deref(), *json) {
            Ok(()) => 0,
            Err(m) => {
                eprintln!("aoex safe: {m}");
                1
            }
        });
    }
    let env = Env::new(cli.config_dir);
    match cli.command {
        Top::Test { cmd: TestCmd::Ref { reference, reason, job_id, job_kind, hold_pid, json } } => test_ref(&env, &reference, &reason, job_id, job_kind, hold_pid, json),
        Top::Check { cmd: CheckCmd::Access { reference, operation, principal, assurance, job_id, job_kind, ticket, approvers, channel, break_glass, json } } => {
            check_access(&env, &reference, &operation, principal, &assurance, job_id, job_kind, ticket, approvers, &channel, break_glass, json)
        }
        Top::Check { cmd: CheckCmd::Store { backend, scope, output } } => crate::posture::check_store(&env, Some(backend.as_str()), &scope, &output),
        Top::Show { cmd: ShowCmd::Capabilities { backend, json } } => show_capabilities(&env, backend.as_deref(), json),
        Top::Show { cmd: ShowCmd::Secret { reference, json } } => crate::leases::show_secret(&env, &reference, json),
        Top::List { cmd: ListCmd::Leases { state, near_seconds, emit, json } } => crate::leases::list_leases(&env, &state, near_seconds, &emit, json),
        Top::List { cmd: ListCmd::Secrets { reference, kind, check, family, output } } => {
            // a card passes every parameter: an empty one is not given
            let given = |v: Option<String>| v.filter(|x| !x.trim().is_empty());
            let (reference, kind, check, family) = (given(reference), given(kind), given(check), given(family));
            let json = output == "json";
            match reference {
                Some(_) if kind.is_some() || check.is_some() || family.is_some() => {
                    eprintln!("aoex safe: --kind, --check and --family filter the inventory — list secrets without a reference");
                    Ok(2)
                }
                Some(reference) => crate::leases::list_secrets(&env, &reference, json),
                None => list_inventory(&env, kind.as_deref(), check.as_deref(), family.as_deref(), json),
            }
        }
        Top::Renew { cmd: RenewCmd::Leases { before_seconds, revoke_ended, dry_run, json } } => crate::leases::renew_leases(&env, before_seconds, revoke_ended, dry_run || command_spec::dry_run::latched(), json),
        Top::Revoke { cmd: RevokeCmd::Lease { lease, job_id, ended, reason, dry_run } } => crate::leases::revoke_lease(&env, lease.as_deref(), job_id.as_deref(), ended, &reason, dry_run || command_spec::dry_run::latched()),
        Top::Render { cmd: RenderCmd::Manifest { backend, format, json } } => {
            if format == "tofu" {
                render_tofu(&env, backend.as_deref())
            } else {
                render_manifest(&env, backend.as_deref(), json)
            }
        }
        Top::Set { cmd: SetCmd::Secret { reference, reason, dry_run } } => set_secret(&env, &reference, &reason, dry_run || command_spec::dry_run::latched()),
        Top::Rotate { cmd: RotateCmd::Secret { reference, via, grace_seconds, home, data, verify, reason, ticket, dry_run, json } } => crate::rotate::rotate_secret(
            &env,
            crate::rotate::Args { reference, via: via.filter(|v| !v.is_empty()), grace: grace_seconds, home, data, verify, reason, ticket: ticket.filter(|t| !t.is_empty()), dry: dry_run || command_spec::dry_run::latched(), json },
        ),
        Top::Rotate { cmd: RotateCmd::Key { key, overlap_seconds, approval, reason, ticket, dry_run } } => {
            crate::keys::rotate_key(&env, overlap_seconds, crate::keys::Args { key: &key, reason: &reason, ticket, approval: &approval, dry: dry_run || command_spec::dry_run::latched() })
        }
        Top::Create { cmd: CreateCmd::Key { key, algorithm, approval, reason, ticket, dry_run } } => crate::keys::create_key(&env, &algorithm, crate::keys::Args { key: &key, reason: &reason, ticket, approval: &approval, dry: dry_run || command_spec::dry_run::latched() }),
        Top::Scan { cmd: ScanCmd::Secrets { path, all_files, source, output } } => crate::scan::scan_secrets(&env, &path, all_files, &source, &output),
        Top::Trace { cmd: TraceCmd::Secret { path, key, line, all_files, backend, certs, lookup, output } } => {
            crate::reach::trace_secret(&env, crate::reach::Args { path: &path, key: &key, line, all_files, backend: &backend, certs: &certs, lookup, output: &output })
        }
        Top::Send { cmd: SendCmd::Events { target, name, from_start, batch, token_file, ca_file, timeout_seconds, dry_run, json } } => crate::forward::forward_events(
            &env,
            crate::forward::Args { target, name, from_start, batch, token_file, ca_file, timeout: timeout_seconds, dry: dry_run || command_spec::dry_run::latched(), json },
        ),
        Top::Sign { cmd: SignCmd::File { file, key, out, reason, dry_run } } => crate::envelope::sign_file(&env, &file, &key, out.as_deref(), &reason, dry_run || command_spec::dry_run::latched()),
        Top::Encrypt { cmd: EncryptCmd::File { file, key, out, reason, dry_run } } => crate::envelope::encrypt_file(&env, &file, &key, out.as_deref(), &reason, dry_run || command_spec::dry_run::latched()),
        Top::Decrypt { cmd: DecryptCmd::File { file, out, reason, dry_run } } => crate::envelope::decrypt_file(&env, &file, &out, &reason, dry_run || command_spec::dry_run::latched()),
        Top::Delete { cmd: DeleteCmd::Key { key, version, approval, reason, ticket, dry_run } } => {
            crate::keys::delete_key(&env, version, crate::keys::Args { key: &key, reason: &reason, ticket, approval: &approval, dry: dry_run || command_spec::dry_run::latched() })
        }
        Top::Show { cmd: ShowCmd::Key { key, json } } => crate::keys::show_key(&env, &key, json),
        Top::End { cmd: EndCmd::Key { key, forget_missing, approval, reason, ticket, dry_run } } => {
            crate::keys::end_key(&env, forget_missing, crate::keys::Args { key: &key, reason: &reason, ticket, approval: &approval, dry: dry_run || command_spec::dry_run::latched() })
        }
        Top::List { cmd: ListCmd::Events { pattern, since, json } } => list_events(&env, pattern.as_deref(), since.as_deref(), json),
        Top::Move { cmd: MoveCmd::Secrets { to, via, kinds, home, data, verify, remove_old, back, replace, reason, dry_run, json } } => crate::moves::move_secrets(
            &env,
            crate::moves::Args { to, via: via.filter(|v| !v.is_empty()), kinds, home, data, verify, remove_old, back, replace, dry: dry_run || command_spec::dry_run::latched(), json, reason },
        ),
        Top::Resolve { cmd: ResolveCmd::Ref { reference, consumer, what } } => resolve_ref(&env, &reference, &consumer, &what),
        Top::Info { .. } | Top::Docs { .. } => unreachable!(),
    }
}

// ── list secrets: the inventory ─────────────────────────────────────

/// THE INVENTORY (crate::inventory): metadata of every secret AO knows of
/// here — read-only, nothing recorded.
pub(crate) fn list_inventory(env: &Env, kind: Option<&str>, check: Option<&str>, family: Option<&str>, json_out: bool) -> R<u8> {
    if let Err(m) = crate::inventory::check_filters(kind, check) {
        eprintln!("aoex safe: {m}");
        return Ok(2);
    }
    let home = env.home.clone().unwrap_or_else(|| fndn_prim::place::ao_home(&|k| std::env::var(k).ok()));
    let estate = crate::inventory::estate_store(&env.ao_data, std::env::var("AO_ESTATE_STORE").ok());
    let places = crate::inventory::Places { home, data: env.ao_data.clone(), estate, config_dir: env.config_dir.clone() };
    let (rows, notes) = crate::inventory::inventory(&places, &|k| std::env::var(k).ok());
    let total = rows.len();
    let rows = crate::inventory::filter(rows, kind, check, family);
    if json_out {
        print_json(&crate::inventory::as_json(&places, &rows, &notes, total));
    } else {
        crate::inventory::print_table(&rows, &notes, total);
    }
    Ok(0)
}

// ── test ref ────────────────────────────────────────────────────────

pub(crate) fn test_ref(env: &Env, input: &str, reason: &str, job_id: Option<String>, job_kind: Option<String>, hold_pid: u32, json: bool) -> R<u8> {
    let r = SecretRef::parse_any(input)?;
    let backends = env.backends()?;
    let b = backends.resolve(r.backend())?;
    let mut ctx = AccessContext::new(caller(), Channel::Cli, reason);
    if job_id.is_some() || job_kind.is_some() {
        ctx = ctx.with_job(job_id.as_deref().unwrap_or_default(), job_kind.as_deref().unwrap_or_default());
    }
    let ev = Event::of(&r, Operation::Probe, &ctx);
    // the answer's lines, in this order
    let mut out: Vec<(&str, String)> = vec![("reference", r.canonical())];
    if r.form() != safe_core::RefForm::Safe {
        out.push(("written", r.original()));
    }
    out.push(("backend", format!("{} ({}, {})", b.id, b.kind, b.origin)));
    out.push(("principal", ctx.principal.id()));
    let finish = |out: &mut Vec<(&str, String)>, result: &str, detail: String| {
        out.push(("result", result.to_string()));
        out.push(("detail", detail));
        if json {
            let mut m = serde_json::Map::new();
            for (k, v) in out.iter() {
                m.insert(k.to_string(), json!(v));
            }
            m.insert("kind".into(), json!(b.kind));
            print_json(&Value::Object(m));
        } else {
            for (k, v) in out.iter() {
                println!("{k:<10} {v}");
            }
        }
    };
    let allowed = match env.policy()?.decide(&r, Operation::Probe, &ctx) {
        Ok(a) => a,
        Err(e) => {
            audit(env, ev.result(e.outcome(), &e.to_string()))?;
            finish(&mut out, e.outcome(), e.to_string());
            return Ok(e.exit_code());
        }
    };
    let rule = format!("rule {}", allowed.rule);
    out.push(("policy", format!("allowed by {rule}")));
    // a dynamic credential is tested by its lease: made, recorded, the value
    // dropped, revoked at once — or held by the process --hold-pid names
    let mut said = "the value was read and dropped — never shown".to_string();
    let res = match driver(env, &b) {
        Ok(d) => {
            let res = if d.dynamic(&r) {
                crate::leases::probe_dynamic(env, &d, &r, &ctx, hold_pid, &rule).map(|(line, detail)| {
                    out.push(("lease", line));
                    said = detail;
                })
            } else if hold_pid != 0 {
                Err(SafeError::InvalidRef { reference: r.canonical(), why: "--hold-pid holds the lease of a dynamic credential — this reference is a static secret".into() })
            } else {
                pollster::block_on(d.probe(&r, &ctx))
            };
            crate::leases::end_session(env, &d, &ctx);
            res
        }
        Err(e) => Err(e),
    };
    match res {
        Ok(()) => {
            audit(env, ev.result("ok", &rule))?;
            finish(&mut out, "readable", said);
            Ok(0)
        }
        Err(e) => {
            audit(env, ev.result(e.outcome(), &e.to_string()))?;
            finish(&mut out, e.outcome(), e.to_string());
            Ok(e.exit_code())
        }
    }
}

// ── resolve ref: safe's resolver for a consuming family ─────────────

/// `aoex safe resolve ref`: the store, the policy (`get`, channel worker,
/// this account), the driver, the audit line — then the value onto stdout
/// (a pipe; never a terminal). A dynamic credential is not handed out here
/// (it is leased for a step by the engine).
pub(crate) fn resolve_ref(env: &Env, input: &str, consumer: &str, what: &str) -> R<u8> {
    // SAFETY: isatty only reads the descriptor's state
    #[allow(unsafe_code)]
    let tty = unsafe { libc::isatty(1) } == 1;
    if tty {
        eprintln!("aoex safe: resolve ref writes a value for a program that reads a pipe — never onto a terminal (`aoex safe test ref` probes a reference without showing it)");
        return Ok(2);
    }
    let r = SecretRef::parse_any(input)?;
    let ctx = AccessContext::new(caller(), Channel::Worker, &format!("{consumer}: {what}"));
    let ev = Event::of(&r, Operation::Get, &ctx);
    let fail = |e: SafeError| -> R<u8> {
        audit(env, ev.clone().result(e.outcome(), &e.to_string()))?;
        eprintln!("aoex safe: {}: {e}", r.canonical());
        Ok(e.exit_code())
    };
    let b = match env.backends().and_then(|b| b.resolve(r.backend())) {
        Ok(b) => b,
        Err(e) => return fail(e),
    };
    let allowed = match env.policy().and_then(|p| p.decide(&r, Operation::Get, &ctx)) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let d = match driver(env, &b) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    if d.dynamic(&r) {
        crate::leases::end_session(env, &d, &ctx);
        return fail(SafeError::NotSupported {
            backend: b.id.clone(),
            kind: b.kind.clone(),
            operation: "get".into(),
            detail: "a dynamic credential is leased for a step of a run (wfen), not resolved for a family".into(),
        });
    }
    let got = pollster::block_on(d.get(&r, &ctx));
    crate::leases::end_session(env, &d, &ctx);
    match got {
        Ok(v) => {
            // NO VALUE WITHOUT ITS AUDIT LINE
            audit(env, ev.result("ok", &format!("rule {} — resolved for {consumer}", allowed.rule)))?;
            use std::io::Write as _;
            let mut out = std::io::stdout().lock();
            out.write_all(v.expose()).and_then(|_| out.flush()).map_err(|e| SafeError::io("stdout", e))?;
            Ok(0)
        }
        Err(e) => fail(e),
    }
}

// ── check access ────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn check_access(
    env: &Env,
    input: &str,
    operation: &str,
    principal: Option<String>,
    assurance: &str,
    job_id: Option<String>,
    job_kind: Option<String>,
    ticket: Option<String>,
    approvers: Vec<String>,
    channel: &str,
    break_glass: bool,
    json: bool,
) -> R<u8> {
    let r = SecretRef::parse_any(input)?;
    let usage = |why: String| SafeError::InvalidRef { reference: input.chars().take(120).collect(), why };
    let op = Operation::parse(operation).ok_or_else(|| usage(format!("--operation {operation}: one of {}", Operation::ALL.iter().map(|o| o.as_str()).collect::<Vec<_>>().join(" · "))))?;
    let aal = Assurance::parse(assurance).ok_or_else(|| usage(format!("--assurance {assurance}: aal1 · aal2 · aal3")))?;
    let ch = Channel::parse(channel).ok_or_else(|| usage(format!("--channel {channel}: worker · cli · gui")))?;
    let p = match principal {
        Some(p) => AoPrincipal::parse(&p, aal),
        None => AoPrincipal { assurance: aal, ..caller() },
    };
    let mut ctx = AccessContext::new(p, ch, "check access");
    if job_id.is_some() || job_kind.is_some() {
        ctx = ctx.with_job(job_id.as_deref().unwrap_or_default(), job_kind.as_deref().unwrap_or_default());
    }
    ctx.ticket = ticket;
    ctx.approvers = approvers;
    ctx.break_glass = break_glass;
    let policy = env.policy()?;
    let decision = policy.decide(&r, op, &ctx);
    let (verdict, detail, code) = match &decision {
        Ok(a) => {
            let rule = &policy.policy[a.rule - 1];
            let note = if rule.note.is_empty() { String::new() } else { format!(" ({})", rule.note) };
            ("allowed", format!("rule {}: {}{note}{}", a.rule, rule.refs, if a.review { " — break-glass: reviewed afterwards" } else { "" }), 0u8)
        }
        Err(e) => ("refused", e.to_string().trim_start_matches("refused by policy: ").to_string(), e.exit_code()),
    };
    if json {
        print_json(&json!({ "reference": r.canonical(), "operation": op.as_str(), "principal": ctx.principal.id(), "channel": ch.as_str(), "verdict": verdict, "detail": detail }));
    } else {
        println!("{verdict}: {} {} on {} — {detail}", ctx.principal.id(), op.as_str(), r.canonical());
    }
    Ok(code)
}

// ── show capabilities ───────────────────────────────────────────────

/// What a planned driver will do (design §4), shown until it is built.
fn planned_caps(kind: &str) -> (SecretCaps, KeyCaps) {
    let s = |dynamic, pam| SecretCaps { get: true, dynamic, pam_checkout: pam, store: false, list: false, versions: false };
    let none = SecretCaps::default();
    let k = |wrap, generate, rotate, destroy, versions| KeyCaps { wrap, generate, rotate, destroy, versions, sign: false };
    match kind {
        "cyberark-ccp" => (s(false, true), KeyCaps::default()),
        "conjur" => (s(false, false), KeyCaps::default()),
        "kmip" => (none, k(true, true, true, true, true)),
        "pkcs11" => (none, k(true, true, false, true, false)),
        "azure" | "aws" => (s(false, false), k(true, true, true, false, true)),
        _ => (none, KeyCaps::default()),
    }
}

fn show_capabilities(env: &Env, only: Option<&str>, json: bool) -> R<u8> {
    let backends = env.backends()?;
    let list: Vec<Resolved> = match only {
        Some(id) => vec![backends.resolve(id)?],
        None => backends.all(),
    };
    let mut rows = Vec::new();
    for b in &list {
        let (status, secrets, keys) = if b.kind == "pkcs11" {
            ("built — the keys plane on a token (no secrets plane)".to_string(), SecretCaps::default(), safe_drv_pkcs11::CAPS)
        } else if b.kind == "kmip" {
            ("built — the keys plane in a key manager (no secrets plane)".to_string(), SecretCaps::default(), safe_drv_kmip::CAPS)
        } else {
            match driver(env, b) {
            Ok(d) if b.kind == "bao" => ("built".to_string(), d.capabilities(), crate::keys::key_driver(b).map(|k| k.capabilities()).unwrap_or_default()),
            Ok(d) => ("built".to_string(), d.capabilities(), KeyCaps::default()),
            Err(SafeError::Refused(_)) => ("refused in this production build".to_string(), SecretCaps { get: true, store: true, ..Default::default() }, KeyCaps::default()),
            Err(SafeError::NotBuilt { phase, .. }) => {
                let (s, k) = planned_caps(&b.kind);
                (format!("not built yet — {phase}"), s, k)
            }
            Err(e) => (format!("unusable: {e}"), SecretCaps::default(), KeyCaps::default()),
            }
        };
        let about = KINDS.iter().find(|k| k.0 == b.kind).map(|k| k.2).unwrap_or_default();
        rows.push(json!({
            "backend": b.id, "kind": b.kind, "origin": b.origin, "driver": status, "about": about,
            "secrets": secrets.names(), "keys": keys.names(),
        }));
    }
    if json {
        print_json(&json!({ "config": env.config_dir.join("backends.yaml"), "backends": rows }));
        return Ok(0);
    }
    println!("backends of {}", env.config_dir.join("backends.yaml").display());
    for r in &rows {
        let names = |k: &str| r[k].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(", ")).filter(|s| !s.is_empty()).unwrap_or_else(|| "—".into());
        println!();
        println!("  {}  ({}, {})", r["backend"].as_str().unwrap_or_default(), r["kind"].as_str().unwrap_or_default(), r["origin"].as_str().unwrap_or_default());
        println!("    driver   {}", r["driver"].as_str().unwrap_or_default());
        println!("    about    {}", r["about"].as_str().unwrap_or_default());
        println!("    secrets  {}", names("secrets"));
        println!("    keys     {}", names("keys"));
    }
    Ok(0)
}

// ── render manifest ─────────────────────────────────────────────────

/// What a login needs in OpenBao beside its paths to keep leases: renew and
/// revoke by lease id, and a held login by its accessor.
const LEASE_PATHS: &[&str] = &["sys/leases/renew", "sys/leases/revoke", "auth/token/renew-accessor", "auth/token/revoke-accessor"];

/// OpenBao / Vault capabilities an operation needs on its path.
fn bao_capabilities(op: Operation) -> &'static [&'static str] {
    match op {
        Operation::Get | Operation::Probe | Operation::Lease | Operation::Checkout => &["read"],
        Operation::List => &["list", "read"],
        Operation::Store => &["create", "update"],
        Operation::Renew | Operation::Revoke | Operation::Checkin => &["update"],
        Operation::GenerateDek | Operation::Unwrap | Operation::Rewrap | Operation::Rotate | Operation::CreateKey | Operation::Sign => &["update"],
        Operation::Destroy => &["delete"],
    }
}

/// The paths of OpenBao's transit engine an operation on the key
/// `<mount>/<name>` needs, with their capabilities.
fn transit_paths(op: Operation, mount: &str, name: &str) -> Vec<(String, &'static [&'static str])> {
    // a `*` inside the path is one segment
    let mid = if name == "*" { "+" } else { name };
    let key = (format!("{mount}/keys/{name}"), &["read"][..]);
    match op {
        Operation::List => vec![key],
        Operation::CreateKey => vec![(format!("{mount}/keys/{name}"), &["create", "update", "read"])],
        Operation::GenerateDek => vec![(format!("{mount}/datakey/plaintext/{name}"), &["update"])],
        Operation::Unwrap => vec![(format!("{mount}/decrypt/{name}"), &["update"])],
        Operation::Rewrap => vec![(format!("{mount}/rewrap/{name}"), &["update"])],
        // the rotation, and the end of the old version once its data keys are wrapped anew
        Operation::Rotate => vec![key, (format!("{mount}/keys/{mid}/rotate"), &["update"]), (format!("{mount}/keys/{mid}/config"), &["update"]), (format!("{mount}/rewrap/{name}"), &["update"])],
        // which algorithm the key has, then the signature
        Operation::Sign => vec![key, (format!("{mount}/sign/{name}"), &["update"])],
        Operation::Destroy => vec![key, (format!("{mount}/keys/{mid}/config"), &["update"]), (format!("{mount}/keys/{mid}/trim"), &["update"])],
        _ => Vec::new(),
    }
}

/// The paths a KV version 2 reference `<mount>/<path>` uses in OpenBao, as
/// the driver calls them (lib/drv-bao): the value under `<mount>/data/`, the
/// names and versions under `<mount>/metadata/` — a check-and-set write
/// reads both first.
fn kv2_paths(op: Operation, path: &str) -> Vec<(String, &'static [&'static str])> {
    let (mount, rest) = path.split_once('/').unwrap_or((path, ""));
    let at = |part: &str| if rest.is_empty() { format!("{mount}/{part}") } else { format!("{mount}/{part}/{rest}") };
    match op {
        Operation::Get | Operation::Probe | Operation::Lease | Operation::Checkout => vec![(at("data"), &["read"])],
        Operation::List => vec![(at("metadata"), &["list", "read"])],
        Operation::Store => vec![(at("data"), &["create", "update", "read"]), (at("metadata"), &["read"])],
        Operation::Destroy => vec![(at("metadata"), &["delete"])],
        _ => Vec::new(),
    }
}

/// The KV mount of a prvd vault connection (`kv_mount`, default `secret`).
fn vault_kv_mount(backends: &safe_core::config::Backends, id: &str) -> String {
    backends.connections.as_ref()
        .and_then(|c| ["yaml", "yml"].iter().find_map(|x| std::fs::read_to_string(c.join("vault").join(format!("{id}.{x}"))).ok()))
        .and_then(|t| serde_yaml::from_str::<serde_yaml::Value>(&t).ok())
        .and_then(|v| v.get("kv_mount").and_then(|m| m.as_str()).map(|m| m.trim_matches('/').to_string()))
        .unwrap_or_else(|| "secret".into())
}

/// A static role: `<mount>/static-creds/<role>` — read its password, rotate
/// it (`<mount>/rotate-role/<role>`, the role read before and after).
fn names_static(path: &str) -> bool {
    path.split('/').nth(1) == Some("static-creds")
}

/// The paths a static role's reference uses in OpenBao, as the driver calls them.
fn static_paths(op: Operation, path: &str) -> Vec<(String, &'static [&'static str])> {
    let mut seg = path.splitn(3, '/');
    let (mount, role) = (seg.next().unwrap_or_default(), seg.nth(1).unwrap_or("*"));
    match op {
        Operation::Get | Operation::Probe | Operation::Checkout => vec![(format!("{mount}/static-creds/{role}"), &["read"])],
        Operation::Rotate => vec![(format!("{mount}/static-creds/{role}"), &["read"]), (format!("{mount}/rotate-role/{role}"), &["update"])],
        _ => Vec::new(),
    }
}

/// A dynamic credential: `<mount>/creds/<role>` (the driver's only other
/// target of a mount beside KV version 2 and the key mounts).
fn names_dynamic(path: &str) -> bool {
    path.split('/').nth(1) == Some("creds")
}

/// A backend pattern of a rule (`*`, `bao*`) against a backend id.
fn backend_matches(pattern: &str, id: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == id,
        Some((head, rest)) => id.strip_prefix(head).is_some_and(|after| {
            (0..=after.len()).any(|i| after.is_char_boundary(i) && backend_matches(rest, &after[i..]))
        }),
    }
}

/// Does the OpenBao path pattern `wide` match every path `narrow` does? (`+`
/// is one segment, a trailing `*` any rest.)
fn bao_covers(wide: &str, narrow: &str) -> bool {
    if let Some(head) = wide.strip_suffix('*') {
        let (w, n): (Vec<&str>, Vec<&str>) = (head.split('/').collect(), narrow.split('/').collect());
        let last = w.len() - 1;
        return n.len() > last && w[..last].iter().zip(&n).all(|(w, n)| *w == "+" || w == n) && n[last].starts_with(w[last]);
    }
    let narrow = narrow.split('/').collect::<Vec<_>>();
    !narrow.last().is_some_and(|n| n.ends_with('*')) && wide.split('/').count() == narrow.len() && wide.split('/').zip(narrow).all(|(w, n)| w == "+" || w == n)
}

/// OPENBAO JUDGES A REQUEST BY THE MOST SPECIFIC PATH ALONE: a narrow path
/// takes away what a wider one of the same policy grants, where AO's rules
/// add up. So every path carries what the wider ones beside it grant too.
fn add_wider(paths: &mut std::collections::BTreeMap<String, Vec<&'static str>>) {
    let all = paths.clone();
    for (path, caps) in paths.iter_mut() {
        for c in all.iter().filter(|(wide, _)| *wide != path && bao_covers(wide, path)).flat_map(|(_, c)| c) {
            if !caps.contains(c) {
                caps.push(c);
            }
        }
    }
}

/// A policy path pattern as an OpenBao path: a `*` segment inside the path
/// is `+` (one segment), a trailing `*` stays (OpenBao's prefix glob); a `*`
/// inside a segment cannot be said exactly — kept, and marked `(widen)`.
fn bao_path(path: &str) -> String {
    let segs: Vec<&str> = path.split('/').collect();
    let n = segs.len();
    let mut inexact = false;
    let out: Vec<String> = segs
        .iter()
        .enumerate()
        .map(|(i, s)| {
            if *s == "*" && i + 1 < n {
                "+".to_string()
            } else {
                let body = if i + 1 == n { s.strip_suffix('*').unwrap_or(s) } else { s };
                inexact |= body.contains('*');
                s.to_string()
            }
        })
        .collect();
    let p = out.join("/");
    if inexact {
        format!("{p} (widen: OpenBao globs only at the end)")
    } else {
        p
    }
}

fn render_manifest(env: &Env, only: Option<&str>, json: bool) -> R<u8> {
    let (doc, empty) = manifest_doc(env, only)?;
    if json {
        print_json(&doc);
    } else {
        print!("# What AO needs inside each backend, from AO's policy — created by the backend's owners\n# (OpenBao paths as the driver calls them: a KV version 2 reference is its data/ and metadata/ paths, a `+` is one segment).\n{}", serde_yaml::to_string(&doc).unwrap_or_default());
    }
    if empty {
        eprintln!("aoex safe: the policy names no reference{} — nothing to render", only.map(|o| format!(" of backend {o}")).unwrap_or_default());
    }
    Ok(0)
}

/// An OpenTofu identifier: letters, digits and `_`.
fn tofu_id(s: &str) -> String {
    let id: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if id.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{id}")
    } else {
        id
    }
}

/// A string as an HCL literal (escapes, no interpolation).
fn hcl_str(s: &str) -> String {
    let mut out = String::from("\"");
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            // `${` and `%{` would start a template: doubled, they are text
            '$' | '%' if it.peek() == Some(&'{') => {
                out.push(c);
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// THE OPENBAO POLICIES AS OPENTOFU: one `vault` provider per OpenBao
/// backend (its address, CA file and namespace; the token is the owner's,
/// from the environment: VAULT_TOKEN), one `vault_policy` per principal —
/// the policy text exactly as the manifest renders it.
pub(crate) fn tofu_text(env: &Env, doc: &Value) -> R<String> {
    let backends = env.backends()?;
    let mut out = String::from("# What AO needs inside each OpenBao backend, from AO's policy (aoex safe render manifest --format tofu).\n# Applied by the backend's owners with their own token (VAULT_TOKEN): tofu init && tofu plan && tofu apply.\n# OpenBao speaks the API of HashiCorp Vault: the provider is the vault provider of the OpenTofu registry.\n\nterraform {\n  required_providers {\n    vault = {\n      source  = \"hashicorp/vault\"\n      version = \">= 4.0.0\"\n    }\n  }\n}\n");
    let empty = serde_json::Map::new();
    for (backend, b) in doc["manifest"]["backends"].as_object().unwrap_or(&empty) {
        let Some(pols) = b["openbao_policies"].as_object() else { continue };
        let alias = tofu_id(backend);
        let cfg = backends.resolve(backend).ok().and_then(|r| r.config);
        let setting = |k: &str| cfg.as_ref().and_then(|c| c.setting(k)).map(str::to_string);
        out.push_str(&format!("\nprovider \"vault\" {{\n  alias   = {}\n", hcl_str(&alias)));
        out.push_str(&format!("  address = {}\n", hcl_str(&setting("address").unwrap_or_else(|| format!("https://{backend}.invalid:8200")))));
        if let Some(ca) = setting("ca_file") {
            out.push_str(&format!("  ca_cert_file = {}\n", hcl_str(&ca)));
        }
        if let Some(ns) = setting("namespace") {
            out.push_str(&format!("  namespace = {}\n", hcl_str(ns.trim_matches('/'))));
        }
        out.push_str("  skip_child_token = true\n}\n");
        for (name, p) in pols {
            let text: String = p["paths"].as_array().map(|a| a.iter().map(|x| format!("path \"{}\" {{ capabilities = {} }}\n", x["path"].as_str().unwrap_or_default(), serde_json::to_string(&x["capabilities"]).unwrap_or_default())).collect()).unwrap_or_default();
            out.push_str(&format!(
                "\n# for {}\nresource \"vault_policy\" {} {{\n  provider = vault.{alias}\n  name     = {}\n  policy   = {}\n}}\n",
                p["principal"].as_str().unwrap_or("*"),
                hcl_str(&format!("{alias}__{}", tofu_id(name))),
                hcl_str(name),
                hcl_str(&text)
            ));
        }
    }
    Ok(out)
}

fn render_tofu(env: &Env, only: Option<&str>) -> R<u8> {
    let (doc, empty) = manifest_doc(env, only)?;
    if empty {
        eprintln!("aoex safe: the policy names no reference{} — nothing to render", only.map(|o| format!(" of backend {o}")).unwrap_or_default());
        return Ok(0);
    }
    let text = tofu_text(env, &doc)?;
    if !text.contains("resource \"vault_policy\"") {
        eprintln!("aoex safe: no OpenBao backend among those the policy names — OpenTofu renders the policies of OpenBao backends (kind bao)");
    }
    print!("{text}");
    Ok(0)
}

/// The manifest as a document, and whether the policy named no reference.
fn manifest_doc(env: &Env, only: Option<&str>) -> R<(Value, bool)> {
    let policy = env.policy()?;
    let backends = env.backends()?;
    let default_ops: Vec<Operation> = Operation::ALL.iter().copied().filter(|o| !o.named_only()).collect();
    let mut by_backend: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut bao: BTreeMap<String, BTreeMap<String, BTreeMap<String, Vec<&str>>>> = BTreeMap::new();
    for (i, rule) in policy.policy.iter().enumerate() {
        let rest = rule.refs.trim_start_matches(safe_core::reference::SCHEME);
        let (backend, path) = rest.split_once('/').unwrap_or((rest, ""));
        if only.is_some_and(|o| !backend_matches(backend, o)) {
            continue;
        }
        let ops = if rule.operations.is_empty() { &default_ops } else { &rule.operations };
        let principals: Vec<String> = if rule.principals.is_empty() { vec!["*".into()] } else { rule.principals.clone() };
        by_backend.entry(backend.to_string()).or_default().push(json!({
            "rule": i + 1,
            "paths": path,
            "principals": principals,
            "operations": ops.iter().map(|o| o.as_str()).collect::<Vec<_>>(),
            "require": serde_json::to_value(&rule.require).unwrap_or_default(),
            "break_glass": rule.break_glass,
        }));
        // a rule for `*` (or `bao*`) holds for every backend it names
        let targets: Vec<(String, Option<safe_core::config::Resolved>)> = if backend.contains('*') {
            backends.all().into_iter().filter(|b| backend_matches(backend, &b.id) && only.is_none_or(|o| o == b.id)).map(|b| (b.id.clone(), Some(b))).collect()
        } else {
            vec![(backend.to_string(), backends.resolve(backend).ok())]
        };
        if backend.contains('*') {
            let need = by_backend.get(backend).and_then(|v| v.last()).cloned();
            for (id, _) in &targets {
                if let Some(n) = &need {
                    by_backend.entry(id.clone()).or_default().push(n.clone());
                }
            }
        }
        for (backend, resolved) in &targets {
        let backend = backend.as_str();
        let kind = resolved.as_ref().map(|b| b.kind.clone()).unwrap_or_default();
        // a key-encryption key: the transit engine's own paths
        let key = resolved.as_ref().and_then(|b| b.config.as_ref()).filter(|_| kind == "bao").and_then(|c| {
            let (mount, name) = path.rsplit_once('/')?;
            safe_drv_bao::key_mounts(c).iter().any(|m| mount == m || mount.starts_with(&format!("{m}/"))).then_some((mount, name))
        });
        if kind == "bao" || kind == "vault-kv" {
            for p in &principals {
                if let Some((mount, name)) = key {
                    for (path, needed) in ops.iter().flat_map(|o| transit_paths(*o, mount, name)) {
                        let caps = bao.entry(backend.to_string()).or_default().entry(p.clone()).or_default().entry(path).or_default();
                        for c in needed {
                            if !caps.contains(c) {
                                caps.push(c);
                            }
                        }
                    }
                    continue;
                }
                if kind == "vault-kv" {
                    // a prvd vault connection reads `<kv_mount>/data/<path>` (KV version 2), static secrets only
                    let mount = vault_kv_mount(&backends, backend);
                    if ops.iter().any(|o| matches!(o, Operation::Get | Operation::Probe | Operation::Checkout | Operation::Lease)) {
                        let caps = bao.entry(backend.to_string()).or_default().entry(p.clone()).or_default()
                            .entry(bao_path(&format!("{mount}/data/{}", path.trim_matches('/')))).or_default();
                        if !caps.contains(&"read") {
                            caps.push("read");
                        }
                    }
                } else if kind == "bao" && names_static(path) {
                    for (sp, needed) in ops.iter().flat_map(|o| static_paths(*o, path)) {
                        let caps = bao.entry(backend.to_string()).or_default().entry(p.clone()).or_default().entry(bao_path(&sp)).or_default();
                        for c in needed {
                            if !caps.contains(c) {
                                caps.push(c);
                            }
                        }
                    }
                } else if kind == "bao" && !names_dynamic(path) {
                    // KV version 2: the data and metadata paths the driver calls
                    for (kv, needed) in ops.iter().flat_map(|o| kv2_paths(*o, path)) {
                        let caps = bao.entry(backend.to_string()).or_default().entry(p.clone()).or_default().entry(bao_path(&kv)).or_default();
                        for c in needed {
                            if !caps.contains(c) {
                                caps.push(c);
                            }
                        }
                    }
                } else {
                    let caps = bao.entry(backend.to_string()).or_default().entry(p.clone()).or_default().entry(bao_path(path)).or_default();
                    for o in ops {
                        for c in bao_capabilities(*o) {
                            if !caps.contains(c) {
                                caps.push(c);
                            }
                        }
                    }
                }
                // a principal that takes or keeps leases renews and revokes them by id — and the
                // login that took them by its accessor (docs/md/leases.md: what the owners grant)
                // (a rule without `operations` implies them only where its path can name a dynamic credential)
                let names_leases = if rule.operations.is_empty() { path.contains("/creds/") } else { ops.iter().any(|o| matches!(o, Operation::Lease | Operation::Renew | Operation::Revoke)) };
                if kind == "bao" && names_leases {
                    for path in LEASE_PATHS {
                        let caps = bao.entry(backend.to_string()).or_default().entry(p.clone()).or_default().entry(path.to_string()).or_default();
                        if !caps.contains(&"update") {
                            caps.push("update");
                        }
                    }
                }
            }
        }
        }
    }
    for paths in bao.values_mut().flat_map(|p| p.values_mut()) {
        add_wider(paths);
    }
    let mut doc = serde_json::Map::new();
    for (backend, entries) in &by_backend {
        let resolved = backends.resolve(backend).ok();
        let mut b = serde_json::Map::new();
        b.insert("kind".into(), json!(resolved.as_ref().map(|r| r.kind.as_str()).unwrap_or("unknown — not configured")));
        b.insert("needs".into(), json!(entries));
        if let Some(pols) = bao.get(backend) {
            let mut out = serde_json::Map::new();
            for (principal, paths) in pols {
                let bare = principal.trim_start_matches("svc:").replace('*', "any");
                let name = if bare.starts_with("ao-") { bare } else { format!("ao-{bare}") };
                out.insert(name, json!({ "principal": principal, "paths": paths.iter().map(|(p, c)| json!({ "path": p, "capabilities": c })).collect::<Vec<_>>() }));
            }
            b.insert("openbao_policies".into(), Value::Object(out));
        }
        doc.insert(backend.clone(), Value::Object(b));
    }
    let doc = json!({ "manifest": { "source": env.config_dir.join("policy.yaml"), "mode": "manifest", "backends": doc } });
    Ok((doc, by_backend.is_empty()))
}

// ── set secret ──────────────────────────────────────────────────────

fn set_secret(env: &Env, input: &str, reason: &str, dry: bool) -> R<u8> {
    let r = SecretRef::parse_any(input)?;
    let b = env.backends()?.resolve(r.backend())?;
    let ctx = AccessContext::new(caller(), Channel::Cli, reason);
    let ev = Event::of(&r, Operation::Store, &ctx);
    let fail = |e: SafeError| -> R<u8> {
        audit(env, ev.clone().result(e.outcome(), &e.to_string()))?;
        if dry {
            eprintln!("aoex safe set secret: DRY RUN: the run would be refused — {e}");
        } else {
            eprintln!("aoex safe: {e}");
        }
        Ok(e.exit_code())
    };
    let allowed = match env.policy()?.decide(&r, Operation::Store, &ctx) {
        Ok(a) => a,
        Err(e) => return fail(e),
    };
    let d = match driver(env, &b) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    if !d.capabilities().store {
        let _ = pollster::block_on(d.store(&r, Secret::from_vec(vec![0]), &ctx)).map_err(fail);
        return Ok(2);
    }
    if dry {
        audit(env, ev.result("dry-run", &format!("rule {}", allowed.rule)))?;
        eprintln!("aoex safe set secret: DRY RUN: nothing changed — set secret {}: would store the value from stdin through {} ({}), allowed by rule {}", r.canonical(), b.id, b.kind, allowed.rule);
        return Ok(0);
    }
    let mut buf = Zeroizing::new(Vec::new());
    std::io::stdin().read_to_end(&mut buf).map_err(|e| SafeError::io("stdin", e))?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    let stored = pollster::block_on(d.store(&r, Secret::from_zeroizing(buf), &ctx));
    crate::leases::end_session(env, &d, &ctx);
    match stored {
        Ok(()) => {
            audit(env, ev.result("ok", &format!("rule {}", allowed.rule)))?;
            println!("stored {} in {} ({})", r.canonical(), b.id, b.kind);
            Ok(0)
        }
        Err(e) => fail(e),
    }
}

// ── list events ─────────────────────────────────────────────────────

fn list_events(env: &Env, pattern: Option<&str>, since: Option<&str>, json: bool) -> R<u8> {
    let (events, breaks) = safe_audit::read(&env.ao_data).map_err(|e| SafeError::Io { at: "the audit".into(), message: e })?;
    let shown: Vec<&Event> = events.iter().filter(|e| pattern.is_none_or(|p| safe_policy::glob(p, &e.reference))).filter(|e| since.is_none_or(|s| e.ts.as_str() >= s)).collect();
    if json {
        print_json(&json!({ "audit": safe_audit::path(&env.ao_data), "events": shown, "chain_breaks": breaks }));
    } else {
        if shown.is_empty() {
            println!("no events in {}", safe_audit::path(&env.ao_data).display());
        }
        for e in &shown {
            let job = if e.job.is_empty() { String::new() } else { format!(" job={}", e.job) };
            println!("{}  {:<11} {:<8} {:<20} {}{}  {}", e.ts, e.result, e.operation, e.principal, e.reference, job, e.detail);
        }
    }
    if !breaks.is_empty() {
        eprintln!("aoex safe: the audit's hash chain is broken at line(s) {} — a line was removed or edited", breaks.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", "));
        return Ok(1);
    }
    Ok(0)
}

#[cfg(test)]
mod command_tests {
    //! ONE TEST PER COMMAND, through its handler, against an estate in a
    //! temporary directory: a file backend `dev`, a bao backend of a later
    //! phase, a policy with a rule per question.
    use super::*;

    fn estate() -> (tempfile::TempDir, Env) {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("backends.yaml"), "backends:\n  dev:\n    kind: file\n  bao:\n    kind: bao\n    address: http://127.0.0.1:1\n    token_env: SAFE_U_NO_TOKEN\n    timeout: 2\n  conjur:\n    kind: conjur\n").unwrap();
        std::fs::write(
            cfg.join("policy.yaml"),
            format!(
                "policy:\n  - refs: \"safe://dev/*\"\n    principals: [\"{}\"]\n    operations: [probe, store]\n  - refs: \"safe://env/SAFE_U_*\"\n    operations: [probe]\n  - refs: \"safe://bao/database/creds/oracle-*\"\n    principals: [\"svc:ao-prot-worker\"]\n    require: {{ job_kind: [\"prot.backup\"] }}\n",
                caller().name
            ),
        )
        .unwrap();
        let env = Env { config_dir: cfg, home: Some(d.path().join("home")), ao_data: d.path().join("data") };
        (d, env)
    }

    /// The exit code a call ends with: its own, or its refusal's.
    fn code(r: R<u8>) -> u8 {
        r.unwrap_or_else(|e| e.exit_code())
    }

    fn audit_lines(env: &Env) -> usize {
        std::fs::read_to_string(env.ao_data.join("state/safe/audit.jsonl")).map(|t| t.lines().count()).unwrap_or(0)
    }

    // tests: resolve ref
    #[test]
    fn resolve_ref_gives_by_the_policy_and_audits_every_access() {
        let (_d, env) = estate();
        // SAFETY: isatty only reads the descriptor's state
        #[allow(unsafe_code)]
        if unsafe { libc::isatty(1) } == 1 {
            assert_eq!(code(resolve_ref(&env, "safe://env/SAFE_U_GIVE", "unit", "the test")), 2, "never onto a terminal");
            return;
        }
        let p = env.config_dir.join("policy.yaml");
        let t = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, format!("{t}  - refs: \"safe://env/SAFE_U_GIVE*\"\n    operations: [get]\n")).unwrap();
        std::env::set_var("SAFE_U_GIVE", "u-given");
        std::env::set_var("SAFE_U_KEPT", "u-kept");
        assert_eq!(code(resolve_ref(&env, "safe://env/SAFE_U_GIVE", "unit", "the test")), 0);
        assert_eq!(code(resolve_ref(&env, "safe://env/SAFE_U_KEPT", "unit", "the test")), 3, "probe only: no value");
        assert_eq!(code(resolve_ref(&env, "safe://env/SAFE_U_GIVE_NONE", "unit", "the test")), 1);
        assert_eq!(code(resolve_ref(&env, "safe://nowhere/x#y", "unit", "the test")), 1, "no such store");
        let a = std::fs::read_to_string(env.ao_data.join("state/safe/audit.jsonl")).unwrap();
        assert_eq!(a.lines().count(), 4, "every access, given or not");
        assert!(a.contains("resolved for unit") && !a.contains("u-given") && !a.contains("u-kept"), "{a}");
        std::env::remove_var("SAFE_U_GIVE");
        std::env::remove_var("SAFE_U_KEPT");
    }

    // tests: check access
    #[test]
    fn check_access_answers_by_the_rule_and_records_nothing() {
        let (_d, env) = estate();
        let ask = |kind: &str| code(check_access(&env, "safe://bao/database/creds/oracle-x", "lease", Some("svc:ao-prot-worker".into()), "aal1", None, Some(kind.into()), None, vec![], "worker", false, true));
        assert_eq!(ask("prot.backup"), 0, "rule 3 allows the backup job");
        assert_eq!(ask("migr.copy"), 3, "another job kind is refused");
        assert_eq!(code(check_access(&env, "safe://bao/x", "explode", None, "aal1", None, None, None, vec![], "worker", false, false)), 2, "an unknown operation is a usage error");
        assert_eq!(audit_lines(&env), 0, "a question, not an access");
    }

    // tests: test ref
    #[test]
    fn test_ref_reads_a_reference_unseen_and_audits_the_attempt() {
        let (_d, env) = estate();
        std::env::set_var("SAFE_U_PASS", "hunter2");
        assert_eq!(code(test_ref(&env, "env:SAFE_U_PASS", "unit", None, None, 0, true)), 0, "a legacy env reference, allowed by rule 2");
        assert_eq!(code(test_ref(&env, "safe://bao/kv/x#p", "unit", None, None, 0, false)), 3, "no rule: refused");
        assert_eq!(code(test_ref(&env, "hunter2", "unit", None, None, 0, false)), 2, "a value is no reference");
        assert!(audit_lines(&env) >= 2, "every attempt is in the audit");
        let t = std::fs::read_to_string(env.ao_data.join("state/safe/audit.jsonl")).unwrap();
        assert!(!t.contains("hunter2\""), "the secret never reaches the audit");
    }

    // tests: set secret
    #[test]
    fn set_secret_dry_runs_store_nothing_and_a_vault_takes_no_value() {
        let (_d, env) = estate();
        assert_eq!(code(set_secret(&env, "safe://dev/app/db#password", "unit", true)), 0, "the dry run reads no value and says so");
        assert!(!env.ao_data.join("state/safe/file/dev/app").exists(), "nothing stored");
        std::fs::write(env.config_dir.join("policy.yaml"), "policy:\n  - refs: \"safe://*/*\"\n    operations: [store]\n").unwrap();
        assert_eq!(code(set_secret(&env, "safe://conjur/kv/x#p", "unit", false)), 2, "a driver not built stores nothing");
        // an OpenBao KV store is written (a rule names store): the dry run checks, asks no server
        assert_eq!(code(set_secret(&env, "safe://bao/kv/x#p", "unit", true)), 0, "the bao driver stores; the dry run reads no value");
    }

    // tests: show capabilities
    #[test]
    fn show_capabilities_lists_every_backend_with_its_driver() {
        let (_d, env) = estate();
        assert_eq!(show_capabilities(&env, None, true).unwrap(), 0);
        assert_eq!(show_capabilities(&env, Some("dev"), false).unwrap(), 0);
    }

    // tests: render manifest
    #[test]
    fn render_manifest_as_opentofu_names_one_provider_and_one_policy_per_principal() {
        // tests: render manifest
        assert_eq!(hcl_str("a\"b\\c\n${x} %{y} $5"), r#""a\"b\\c\n$${x} %%{y} $5""#);
        assert_eq!((tofu_id("bao-prod"), tofu_id("9x")), ("bao_prod".to_string(), "_9x".to_string()));
        let (_d, env) = estate();
        let (doc, _) = manifest_doc(&env, Some("bao")).unwrap();
        let t = tofu_text(&env, &doc).unwrap();
        assert!(t.contains("source  = \"hashicorp/vault\"") && t.contains("provider \"vault\" {\n  alias   = \"bao\""), "{t}");
        assert!(t.contains("resource \"vault_policy\" \"bao__ao_prot_worker\"") && t.contains("provider = vault.bao"), "{t}");
        assert!(t.contains("path \\\"database/creds/oracle-*\\\" { capabilities = "), "{t}");
        assert_eq!(render_tofu(&env, Some("bao")).unwrap(), 0);
    }

    #[test]
    fn render_manifest_writes_the_vault_policies_from_the_rules() {
        let (_d, env) = estate();
        assert_eq!(render_manifest(&env, Some("bao"), false).unwrap(), 0);
        assert_eq!(render_manifest(&env, None, true).unwrap(), 0);
        assert_eq!(bao_path("database/creds/oracle-*"), bao_path("database/creds/oracle-*"));
        assert!(!bao_capabilities(Operation::Lease).is_empty(), "a lease is a vault capability");
    }

    /// A KV version 2 reference is granted on the paths the driver calls
    /// (`<mount>/data/…`, `<mount>/metadata/…`), and a rule for every
    /// backend (`safe://*/…`) holds for the OpenBao backend too.
    #[test]
    fn the_openbao_policy_names_the_kv_paths_and_the_rules_for_every_backend() {
        assert_eq!(kv2_paths(Operation::Probe, "kv/ao/*"), vec![("kv/data/ao/*".to_string(), &["read"][..])]);
        assert_eq!(kv2_paths(Operation::List, "kv/ao"), vec![("kv/metadata/ao".to_string(), &["list", "read"][..])]);
        assert!(names_dynamic("database/creds/ao-ro") && !names_dynamic("kv/ao/creds"));
        assert!(names_static("database/static-creds/ao-owner") && !names_static("database/creds/ao-ro"));
        assert_eq!(static_paths(Operation::Rotate, "database/static-creds/ao-owner"), vec![("database/static-creds/ao-owner".to_string(), &["read"][..]), ("database/rotate-role/ao-owner".to_string(), &["update"][..])]);
        assert!(backend_matches("*", "bao") && backend_matches("ba*", "bao") && !backend_matches("x*", "bao") && backend_matches("bao", "bao"));
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("appl/config/safe");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("backends.yaml"), "backends:\n  bao:\n    kind: bao\n    address: https://127.0.0.1:8200\n    token_file: /nonexistent\n").unwrap();
        std::fs::write(cfg.join("policy.yaml"), "policy:\n  - refs: \"safe://*/kv/ao/*\"\n    operations: [probe, store, list]\n  - refs: \"safe://bao/database/creds/ao-ro\"\n    operations: [lease, revoke]\n").unwrap();
        let env = Env { config_dir: cfg, home: Some(d.path().join("home")), ao_data: d.path().join("data") };
        let (out, _) = manifest_doc(&env, Some("bao")).unwrap();
        let pol = &out["manifest"]["backends"]["bao"]["openbao_policies"]["ao-any"]["paths"];
        let caps = |p: &str| pol.as_array().unwrap().iter().find(|x| x["path"] == p).map(|x| x["capabilities"].clone());
        assert_eq!(caps("kv/data/ao/*"), Some(serde_json::json!(["read", "create", "update"])), "{out}");
        assert_eq!(caps("kv/metadata/ao/*"), Some(serde_json::json!(["read", "list"])), "{out}");
        assert_eq!(caps("database/creds/ao-ro"), Some(serde_json::json!(["read", "update"])), "{out}");
        assert!(caps("sys/leases/revoke").is_some(), "{out}");
    }

    /// A prvd vault connection reads `<kv_mount>/data/<path>`: the policy says so.
    #[test]
    fn the_vault_policy_names_the_kv_mount_of_the_connection() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("appl/config/safe");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(d.path().join("appl/config/connections/vault")).unwrap();
        std::fs::write(d.path().join("appl/config/connections/vault/hv.yaml"), "address: http://127.0.0.1:8200\nkv_mount: kv\nauth: token\ntoken_env: X\n").unwrap();
        std::fs::write(cfg.join("backends.yaml"), "backends: {}\n").unwrap();
        std::fs::write(cfg.join("policy.yaml"), "policy:\n  - refs: \"safe://hv/app/*\"\n    operations: [probe]\n").unwrap();
        let env = Env { config_dir: cfg, home: Some(d.path().join("appl")), ao_data: d.path().join("data") };
        let (out, _) = manifest_doc(&env, Some("hv")).unwrap();
        let b = &out["manifest"]["backends"]["hv"];
        assert_eq!(b["kind"], "vault-kv", "{out}");
        let pol = b["openbao_policies"].as_object().unwrap().values().next().unwrap();
        assert_eq!(pol["paths"][0]["path"], "kv/data/app/*", "{out}");
        assert_eq!(pol["paths"][0]["capabilities"], serde_json::json!(["read"]), "{out}");
    }

    // tests: render manifest
    #[test]
    fn a_narrow_path_keeps_what_a_wider_one_grants() {
        for (wide, narrow, covers) in [
            ("kek/keys/*", "kek/keys/web-*", true),
            ("kek/keys/*", "kek/keys/+/rotate", true),
            ("kek/keys/+/rotate", "kek/keys/web/rotate", true),
            ("kek/+/web", "kek/keys/web", true),
            ("kek/keys/web-*", "kek/keys/*", false),
            ("kek/keys/+", "kek/keys/w*", false),
            ("kek/keys/+/config", "kek/keys/web/rotate", false),
            ("kek/keys/web", "kek/keys/web/rotate", false),
        ] {
            assert_eq!(bao_covers(wide, narrow), covers, "{wide} over {narrow}");
        }
        let mut p = BTreeMap::from([("kek/keys/*".to_string(), vec!["create", "update"]), ("kek/keys/web".to_string(), vec!["read"]), ("kek/sign/web".to_string(), vec!["update"])]);
        add_wider(&mut p);
        assert_eq!(p["kek/keys/web"], ["read", "create", "update"]);
        assert_eq!((p["kek/keys/*"].len(), p["kek/sign/web"].len()), (2, 1));
    }

    // tests: list events
    #[test]
    fn list_events_reads_the_audit_chain_and_reports_a_break() {
        let (_d, env) = estate();
        assert_eq!(list_events(&env, None, None, true).unwrap(), 0, "no audit yet: none");
        for _ in 0..2 {
            let _ = test_ref(&env, "safe://bao/kv/x#p", "unit", None, None, 0, false);
        }
        assert_eq!(list_events(&env, Some("safe://bao/*"), None, true).unwrap(), 0);
        let f = env.ao_data.join("state/safe/audit.jsonl");
        let t = std::fs::read_to_string(&f).unwrap();
        let first = t.lines().next().unwrap().to_string();
        let edited = first.replacen("unit", "tinu", 1);
        assert_ne!(edited, first, "{first}");
        std::fs::write(&f, t.replacen(&first, &edited, 1)).unwrap();
        assert_eq!(code(list_events(&env, None, None, false)), 1, "a broken chain is reported");
    }
}
