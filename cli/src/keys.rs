//! THE KEYS PLANE on the command line: create key · show key · rotate key ·
//! end key. A key-encryption key or a signing key lives in its backend
//! (OpenBao's transit engine); nothing here reads, prints or writes key
//! material but a signing key's public half.

use std::sync::Arc;

use serde_json::json;

use safe_audit::Event;
use safe_core::config::Resolved;
use safe_core::{AccessContext, Channel, KeyAlgorithm, KeyBackend, KeyRef, KeyVersion, Operation, SafeError};
use safe_keys::{Asked, Ledger, Stage};

use crate::eyes::{production, Change};
use crate::key_nodes;
use crate::ops::{audit, caller, print_json, Env, R};

/// The keys-plane driver of a backend.
pub(crate) fn key_driver(b: &Resolved) -> R<Arc<dyn KeyBackend>> {
    match (b.kind.as_str(), &b.config) {
        ("bao", Some(cfg)) => Ok(Arc::new(safe_drv_bao::BaoBackend::open(&b.id, cfg)?)),
        ("pkcs11", Some(cfg)) => Ok(Arc::new(safe_drv_pkcs11::P11Backend::open(&b.id, cfg)?)),
        ("kmip", Some(cfg)) => Ok(Arc::new(safe_drv_kmip::KmipBackend::open(&b.id, cfg)?)),
        _ => Err(SafeError::NotBuilt { backend: b.id.clone(), kind: b.kind.clone(), phase: "no keys plane for this kind — keys live in a configured `bao` backend (OpenBao's transit engine), a `pkcs11` backend (a token) or a `kmip` backend (a key manager)".into() }),
    }
}

pub(crate) struct Args<'a> {
    pub key: &'a str,
    pub reason: &'a str,
    pub ticket: Option<String>,
    pub approval: &'a str,
    pub dry: bool,
}

/// What a change has passed before it touches the backend.
struct Passed {
    ctx: AccessContext,
    rule: usize,
    /// the approver as the audit names it; empty: none needed
    approver: String,
    /// a dry run: the approval the run will need
    needs: Option<String>,
}

/// AO's POLICY, then FOUR EYES: needed on a production backend (when
/// `guarded`) and wherever the policy's rule says `approval: dual`. The
/// policy is asked first — an approval is not used up by a run the policy
/// refuses.
fn pass(env: &Env, b: &Resolved, k: &KeyRef, op: Operation, change: &Change, guarded: bool, a: &Args) -> R<Passed> {
    let mut ctx = AccessContext::new(caller(), Channel::Cli, a.reason);
    ctx.ticket = a.ticket.clone().filter(|t| !t.trim().is_empty());
    let policy = env.policy()?;
    let alone = policy.decide(k.reference(), op, &ctx);
    if !(guarded && production(b)) {
        if let Ok(x) = &alone {
            return Ok(Passed { ctx, rule: x.rule, approver: String::new(), needs: None });
        }
    }
    let with = policy.decide(k.reference(), op, &ctx.clone().with_approver("another account"))?;
    if a.dry && a.approval.trim().is_empty() {
        return Ok(Passed { ctx, rule: with.rule, approver: String::new(), needs: Some(change.how()) });
    }
    if a.dry {
        // an approval is used once: a dry run leaves it
        return Ok(Passed { ctx, rule: with.rule, approver: String::new(), needs: Some(format!("the approval {} is checked and used by the run", a.approval)) });
    }
    let approver = change.approved(a.approval)?;
    Ok(Passed { ctx: ctx.with_approver(&approver), rule: with.rule, approver, needs: None })
}

fn refused(env: &Env, k: &KeyRef, op: Operation, a: &Args, e: SafeError) -> R<u8> {
    let mut ctx = AccessContext::new(caller(), Channel::Cli, a.reason);
    ctx.ticket = a.ticket.clone();
    audit(env, Event::of(k.reference(), op, &ctx).result(if a.dry { "dry-run" } else { e.outcome() }, &e.to_string()))?;
    if a.dry {
        eprintln!("aoex safe: DRY RUN: the run would be refused — {e}");
    } else {
        eprintln!("aoex safe: {e}");
    }
    Ok(e.exit_code())
}

fn versions(n: u64) -> String {
    if n == 0 {
        "-".into()
    } else {
        safe_audit::rfc3339(n as i64)
    }
}

// ── create key ──────────────────────────────────────────────────────

pub(crate) fn create_key(env: &Env, algorithm: &str, a: Args) -> R<u8> {
    let k = KeyRef::parse(a.key)?;
    let alg = KeyAlgorithm::parse(algorithm).ok_or_else(|| SafeError::InvalidRef { reference: k.canonical(), why: format!("no key algorithm `{algorithm}`") })?;
    let b = env.backends()?.resolve(k.backend())?;
    let op = Operation::CreateKey;
    let change = Change { command: ["create", "key"], facts: vec![("key".into(), k.canonical()), ("algorithm".into(), alg.as_str().into())] };
    let p = match pass(env, &b, &k, op, &change, false, &a) {
        Ok(p) => p,
        Err(e) => return refused(env, &k, op, &a, e),
    };
    let d = match key_driver(&b) {
        Ok(d) => d,
        Err(e) => return refused(env, &k, op, &a, e),
    };
    if a.dry {
        return match pollster::block_on(d.state(&k, &p.ctx)) {
            Err(SafeError::NotFound { .. }) => {
                audit(env, Event::of(k.reference(), op, &p.ctx).result("dry-run", &format!("rule {}", p.rule)))?;
                println!("aoex safe: DRY RUN: nothing changed — create key {k}: a new {} key would be made in {} ({}), never exportable; allowed by rule {}", alg.as_str(), b.id, b.kind, p.rule);
                if let Some(n) = p.needs {
                    println!("  four eyes {n}");
                }
                Ok(0)
            }
            Ok(s) => refused(env, &k, op, &a, SafeError::Backend { backend: b.id.clone(), message: format!("{k} exists already (version {})", s.latest.0) }),
            Err(e) => refused(env, &k, op, &a, e),
        };
    }
    match pollster::block_on(d.create(&k, alg, &p.ctx)) {
        Ok(v) => {
            audit(env, Event::of(k.reference(), op, &p.ctx).result("ok", &format!("rule {} — {} version {}", p.rule, alg.as_str(), v.0)))?;
            println!("created {k}: version {} in {} ({}), {}, not exportable", v.0, b.id, b.kind, alg.as_str());
            Ok(0)
        }
        Err(e) => refused(env, &k, op, &a, e),
    }
}

// ── show key ────────────────────────────────────────────────────────

pub(crate) fn show_key(env: &Env, key: &str, json_out: bool) -> R<u8> {
    let k = KeyRef::parse(key)?;
    let b = env.backends()?.resolve(k.backend())?;
    let ctx = AccessContext::new(caller(), Channel::Cli, "show key");
    let ev = Event::of(k.reference(), Operation::List, &ctx);
    let got = env.policy()?.decide(k.reference(), Operation::List, &ctx).and_then(|r| key_driver(&b).and_then(|d| pollster::block_on(d.state(&k, &ctx))).map(|s| (r.rule, s)));
    let (rule, s) = match got {
        Ok(x) => x,
        Err(e) => {
            audit(env, ev.result(e.outcome(), &e.to_string()))?;
            return Err(e);
        }
    };
    audit(env, ev.result("ok", &format!("rule {rule}")))?;
    let rec = Ledger::of_data(&env.ao_data).get(&k)?;
    let word = |v: KeyVersion| {
        if v == s.latest {
            "in use"
        } else if v >= s.oldest_usable && s.signs() {
            "checks signatures"
        } else if v >= s.oldest_usable {
            "unwraps (overlap)"
        } else {
            "ended"
        }
    };
    let holders = rec.as_ref().map(|r| r.holders.len()).unwrap_or(0);
    if json_out {
        print_json(&json!({
            "key": k, "backend": b.id, "production": production(&b), "algorithm": s.algorithm, "signs": s.signs(), "public_key": s.public_key, "exportable": s.exportable,
            "latest": s.latest, "oldest_usable": s.oldest_usable, "oldest_kept": s.oldest_kept,
            "versions": s.versions.iter().map(|(v, made)| json!({"version": v, "made": made, "state": word(*v)})).collect::<Vec<_>>(),
            "rotations": rec.as_ref().map(|r| json!(r.rotations)).unwrap_or_else(|| json!([])),
            "node": crate::reach::node_name(),
            "wrapped": rec.as_ref().map(|r| key_nodes::holders_here(&k, r.holders.iter())).unwrap_or_default(),
            "holders": rec.as_ref().map(|r| json!(r.holders)).unwrap_or_else(|| json!([])),
        }));
        return Ok(0);
    }
    println!("{k}");
    println!("  backend     {} ({}){}", b.id, b.kind, if production(&b) { ", production" } else { "" });
    println!("  algorithm   {}{}", s.algorithm, if s.exportable { " — EXPORTABLE: its backend hands it out" } else { ", never leaves its backend" });
    for (v, made) in &s.versions {
        println!("  version {:<3} {}  {}", v.0, versions(*made), word(*v));
    }
    if s.signs() {
        for (i, l) in s.public_key.iter().flat_map(|p| p.trim_end().lines()).enumerate() {
            println!("  {}{l}", if i == 0 { "public key  " } else { "            " });
        }
    } else {
        println!("  holders     {holders} wrapped data key(s) known on this node");
    }
    for r in rec.iter().flat_map(|r| r.rotations.iter()) {
        println!("  rotation    {} → {}  {}  {}, the old one unwraps until {}{}", r.from.0, r.to.0, versions(r.at), r.stage.as_str(), versions(r.overlap_until), if r.approval.is_empty() { String::new() } else { format!(" ({})", r.approval) });
    }
    Ok(0)
}

// ── rotate key ──────────────────────────────────────────────────────

pub(crate) fn rotate_key(env: &Env, overlap: u64, a: Args) -> R<u8> {
    let k = KeyRef::parse(a.key)?;
    let b = env.backends()?.resolve(k.backend())?;
    let op = Operation::Rotate;
    // the policy before the backend is asked anything
    let mut ctx = AccessContext::new(caller(), Channel::Cli, a.reason);
    ctx.ticket = a.ticket.clone().filter(|t| !t.trim().is_empty());
    let looked = env.policy()?.decide(k.reference(), op, &ctx.clone().with_approver("another account")).and_then(|_| key_driver(&b)).and_then(|d| pollster::block_on(d.state(&k, &ctx)).map(|s| (d, s)));
    let (d, s) = match looked {
        Ok(x) => x,
        Err(e) => return refused(env, &k, op, &a, e),
    };
    if s.signs() {
        // a signature and a certificate belong to one version: no overlap to run
        return refused(env, &k, op, &a, SafeError::Backend { backend: b.id.clone(), message: format!("{k} is a signing key ({}): what it signed and its certificates name one key — create another key and move to it; nothing rotated", s.algorithm) });
    }
    let change = Change { command: ["rotate", "key"], facts: vec![("key".into(), k.canonical()), ("from-version".into(), s.latest.0.to_string()), ("overlap-seconds".into(), overlap.to_string())] };
    let p = match pass(env, &b, &k, op, &change, true, &a) {
        Ok(p) => p,
        Err(e) => return refused(env, &k, op, &a, e),
    };
    let until = versions(safe_keys::now().saturating_add(overlap));
    if a.dry {
        audit(env, Event::of(k.reference(), op, &p.ctx).result("dry-run", &format!("rule {}", p.rule)))?;
        println!("aoex safe: DRY RUN: nothing changed — rotate key {k}");
        println!("  backend   {} ({}){}", b.id, b.kind, if production(&b) { ", production" } else { ", not a production system" });
        println!("  policy    allowed by rule {}", p.rule);
        println!("  would     make version {} in {}: new data keys under it; version {} unwraps until {until}, then `aoex safe end key` ends it", s.latest.0 + 1, b.id, s.latest.0);
        println!("  data      not encrypted again: `end key` wraps the data keys of this node's holders anew");
        println!("  four eyes {}", p.needs.unwrap_or_else(|| "not needed".into()));
        return Ok(0);
    }
    let who = Asked { by: p.ctx.principal.id(), approval: p.approver.clone(), ticket: p.ctx.ticket.clone().unwrap_or_default() };
    match pollster::block_on(safe_keys::rotate(&Ledger::of_data(&env.ao_data), d.as_ref(), &k, overlap, s.latest, &who, &p.ctx)) {
        Ok(r) => {
            audit(env, Event::of(k.reference(), op, &p.ctx).result("ok", &format!("rule {} — version {} → {}, overlap until {}", p.rule, r.from.0, r.to.0, versions(r.overlap_until))))?;
            println!("rotated {k}: version {} is in use; version {} unwraps until {} — then `aoex safe end key --key {k}`{}", r.to.0, r.from.0, versions(r.overlap_until), if r.approval.is_empty() { String::new() } else { format!(" ({})", r.approval) });
            Ok(0)
        }
        Err(e) => refused(env, &k, op, &a, e),
    }
}

// ── end key ─────────────────────────────────────────────────────────

/// `end key <REF>`, or without a reference every key of this node's ledger.
pub(crate) fn end_key(env: &Env, forget_missing: bool, a: Args) -> R<u8> {
    if !a.key.trim().is_empty() {
        return end_one(env, &KeyRef::parse(a.key)?, forget_missing, &a, true);
    }
    let all = Ledger::of_data(&env.ao_data).all()?;
    if all.is_empty() {
        println!("end key: no key was rotated or is used on this node — nothing to do");
        return Ok(0);
    }
    let mut worst = 0;
    for r in all {
        worst = worst.max(end_one(env, &r.key, forget_missing, &a, false)?);
    }
    Ok(worst)
}

fn end_one(env: &Env, k: &KeyRef, forget_missing: bool, a: &Args, named: bool) -> R<u8> {
    let op = Operation::Rotate;
    let b = env.backends()?.resolve(k.backend())?;
    let ledger = Ledger::of_data(&env.ao_data);
    let at = safe_keys::now();
    let rec = ledger.get(k)?;
    let due = rec.as_ref().and_then(|r| r.due(at));
    // THE APPROVAL OF THE ROTATION COVERS ITS END: the overlap was part of
    // what was approved. One that carries none needs its own here.
    let covered: Option<String> = rec.as_ref().and_then(|r| {
        let open: Vec<_> = r.rotations.iter().filter(|x| x.stage == Stage::Overlap && due.is_some_and(|d| x.to <= d)).collect();
        (!open.is_empty() && open.iter().all(|x| !x.approval.is_empty())).then(|| open.iter().map(|x| x.approval.as_str()).collect::<Vec<_>>().join(", "))
    });
    let passed = match (&covered, due) {
        (Some(by), _) => {
            let mut ctx = AccessContext::new(caller(), Channel::Cli, a.reason).with_approver(by);
            // the rotation's ticket stands for its end too
            ctx.ticket = a.ticket.clone().filter(|t| !t.trim().is_empty()).or_else(|| rec.as_ref().and_then(|r| r.rotations.last()).map(|x| x.ticket.clone()).filter(|t| !t.is_empty()));
            env.policy()?.decide(k.reference(), op, &ctx).map(|x| Passed { ctx, rule: x.rule, approver: by.clone(), needs: None })
        }
        (None, d) => {
            let change = Change { command: ["end", "key"], facts: vec![("key".into(), k.canonical()), ("before-version".into(), d.map(|v| v.0).unwrap_or(0).to_string())] };
            // wrapping holders anew while nothing ends changes no key: not guarded
            pass(env, &b, k, op, &change, d.is_some(), a)
        }
    };
    let p = match passed {
        Ok(p) => p,
        Err(e) => return refused(env, k, op, a, e),
    };
    let nodes = match other_nodes(env) {
        Ok(n) => n,
        Err(e) => return refused(env, k, op, a, SafeError::Backend { backend: b.id.clone(), message: e }),
    };
    let done = key_driver(&b).and_then(|d| pollster::block_on(safe_keys::end_unless(&ledger, d.as_ref(), k, at, forget_missing, a.dry, &|first| key_nodes::against(&key_nodes::ask_all(&nodes, k), &|v| v < first, true), &p.ctx)));
    let r = match done {
        Ok(r) => r,
        Err(e) => return refused(env, k, op, a, e),
    };
    let dry = if a.dry { "aoex safe: DRY RUN: nothing changed — " } else { "" };
    let (wrapped, ended) = if a.dry { ("would be wrapped anew", "would end") } else { ("wrapped anew", "ended") };
    println!("{dry}end key {k}: {} data key(s) {wrapped}, {} under the newest version already{}", r.rewrapped.len(), r.current.len(), if r.forgotten.is_empty() { String::new() } else { format!(", {} of files that are gone forgotten", r.forgotten.len()) });
    for (f, why) in &r.blocked {
        eprintln!("aoex safe: {}: its data key is not wrapped anew — {why}", f.display());
    }
    let detail = match (r.ended_before, r.overlap_until) {
        (Some(v), _) => {
            println!("  the versions before {} {ended}: they unwrap nothing{}", v.0, if a.dry { "" } else { " any more" });
            println!("  {}", asked(&nodes));
            if let Some(n) = p.needs {
                println!("  four eyes {n}");
            }
            format!("versions before {} ended", v.0)
        }
        (None, _) if !r.blocked.is_empty() => {
            eprintln!("aoex safe: end key {k}: nothing ended — {} holder(s) would lose their data (`--forget-missing true` forgets a file that is gone for good)", r.blocked.len());
            "nothing ended: holders left".into()
        }
        (None, _) if !r.elsewhere.is_empty() => {
            for l in &r.elsewhere {
                eprintln!("aoex safe: {l}");
            }
            eprintln!("aoex safe: end key {k}: nothing ended — {} reason(s) on other nodes", r.elsewhere.len());
            "nothing ended: other nodes hold the old version, or did not answer".into()
        }
        (None, Some(u)) => {
            println!("  nothing ended: the overlap runs until {}", versions(u));
            "nothing ended: the overlap runs".into()
        }
        (None, None) => {
            println!("  nothing to end: no rotation of this node is open");
            "nothing to end".into()
        }
    };
    audit(env, Event::of(k.reference(), op, &p.ctx).result(if a.dry { "dry-run" } else { "ok" }, &format!("rule {} — {detail}; {} wrapped anew", p.rule, r.rewrapped.len())))?;
    Ok(if !r.blocked.is_empty() || !r.elsewhere.is_empty() || (named && r.ended_before.is_none() && r.overlap_until.is_some()) { 1 } else { 0 })
}

/// The nodes to be asked before a version goes (`safe.keys.nodes`).
fn other_nodes(env: &Env) -> Result<Vec<String>, String> {
    let home = env.home.clone().unwrap_or_else(|| fndn_prim::place::ao_home(&|k| std::env::var(k).ok()));
    let s = crate::posture::Settings::load(&home, &|k| std::env::var(k).ok());
    key_nodes::others(s.get(key_nodes::NODES), &crate::reach::node_name())
}

/// Which nodes were asked, or what this node's ledger cannot say.
fn asked(nodes: &[String]) -> String {
    if nodes.is_empty() {
        format!("other nodes: not asked ({} names none) — each knows the holders it wrote itself (`aoex safe show key` there): data wrapped on another node under a version that goes is lost", key_nodes::NODES)
    } else {
        format!("other nodes: asked, and nothing stands against it: {}", nodes.join(", "))
    }
}

// ── delete key: crypto-shredding ────────────────────────────────────

/// The standing legal holds over a file: the first `legal-holds.json` in
/// the file's directory or above it (prot's chain record, pkcm's format),
/// its holds that were not released, one line each.
pub(crate) fn standing_holds(file: &std::path::Path) -> Vec<String> {
    let mut dir = file.parent();
    while let Some(d) = dir {
        let rec = d.join("legal-holds.json");
        let text = match std::fs::read_to_string(&rec) {
            Ok(t) => Some(t),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => None,
            // one that cannot be read holds as one that does not parse
            Err(e) => return vec![format!("{}: unreadable ({e}) — taken as a hold", rec.display())],
        };
        if let Some(text) = text {
            let v: serde_json::Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                // a record that does not parse holds everything: fail closed
                Err(e) => return vec![format!("{}: unreadable ({e}) — taken as a hold", rec.display())],
            };
            return v["holds"]
                .as_array()
                .map(|hs| {
                    hs.iter()
                        .filter(|h| h.get("released_at").is_none_or(|r| r.is_null()))
                        .map(|h| format!("{} {} (case {}, placed by {})", rec.display(), h["id"].as_str().unwrap_or("?"), h["case_id"].as_str().unwrap_or("?"), h["placed_by"].as_str().unwrap_or("?")))
                        .collect()
                })
                .unwrap_or_default();
        }
        dir = d.parent();
    }
    Vec::new()
}

/// CRYPTO-SHREDDING (design §5.3): the versions of a key-encryption key up to
/// `version` destroyed in the backend, for good — every data key wrapped
/// under them, and so every file it encrypted, unreadable. A ticket, four
/// eyes on a production backend, AO's policy for `destroy` (a rule may ask
/// for assurance aal3), no legal hold over a file that loses its data, the
/// list of those files in the audit.
pub(crate) fn delete_key(env: &Env, version: u32, a: Args) -> R<u8> {
    let k = KeyRef::parse(a.key)?;
    let b = env.backends()?.resolve(k.backend())?;
    let op = Operation::Destroy;
    if a.ticket.as_deref().is_none_or(|t| t.trim().is_empty()) {
        return refused(env, &k, op, &a, SafeError::Denied { why: "a key version is destroyed for good: name the change (--ticket)".into() });
    }
    if k.path().split('/').any(|s| s == "legal-hold") {
        return refused(env, &k, op, &a, SafeError::Denied { why: format!("{k} is a legal-hold key: what it protects is held — nothing of it is destroyed") });
    }
    if version == 0 {
        return refused(env, &k, op, &a, SafeError::InvalidRef { reference: k.canonical(), why: "--version: the newest version to destroy, 1 or more".into() });
    }
    let mut ctx = AccessContext::new(caller(), Channel::Cli, a.reason);
    ctx.ticket = a.ticket.clone();
    let looked = env.policy()?.decide(k.reference(), op, &ctx.clone().with_approver("another account")).and_then(|_| key_driver(&b)).and_then(|d| pollster::block_on(d.state(&k, &ctx)).map(|s| (d, s)));
    let (d, s) = match looked {
        Ok(x) => x,
        Err(e) => return refused(env, &k, op, &a, e),
    };
    let fail = |m: String| SafeError::Backend { backend: b.id.clone(), message: m };
    if s.signs() {
        return refused(env, &k, op, &a, fail(format!("{k} is a signing key: it encrypts nothing — nothing to shred")));
    }
    if version >= s.latest.0 {
        return refused(env, &k, op, &a, fail(format!("{k}: version {version} is the newest or does not exist (the newest is {}) — a key keeps its newest version; nothing destroyed", s.latest.0)));
    }
    if version < s.oldest_kept.0 {
        println!("delete key {k}: the versions up to {version} are destroyed already (the oldest kept is {}) — nothing to do", s.oldest_kept.0);
        return Ok(0);
    }
    if version >= s.oldest_usable.0 {
        return refused(env, &k, op, &a, fail(format!("{k}: version {version} still unwraps — `aoex safe end key --key {k}` ends it first; nothing destroyed")));
    }
    // the files of this node that hold a data key wrapped under a version
    // that goes: they become unreadable
    let ledger = Ledger::of_data(&env.ao_data);
    let rec = ledger.get(&k)?;
    let mut affected: Vec<std::path::PathBuf> = Vec::new();
    let mut holds: Vec<String> = Vec::new();
    let mut unread: Vec<String> = Vec::new();
    for f in rec.iter().flat_map(|r| r.holders.iter()) {
        match safe_keys::read_holder(f) {
            Ok(w) if w.kek == k && w.version.0 <= version => {
                holds.extend(standing_holds(f));
                affected.push(f.clone());
            }
            Ok(_) => {}
            Err(e) => unread.push(e.to_string()),
        }
    }
    if !unread.is_empty() {
        // what it holds, and whether it is held, nobody knows: a share that is not mounted is no file that is gone
        return refused(env, &k, op, &a, SafeError::Denied { why: format!("{} holder(s) of {k} on this node cannot be read — what they hold, and whether a legal hold stands over it, is not known: {} — nothing destroyed (`aoex safe end key --key {k} --forget-missing true` forgets a file that is gone for good)", unread.len(), unread.join("; ")) });
    }
    if !holds.is_empty() {
        return refused(env, &k, op, &a, SafeError::Denied { why: format!("{} file(s) that would become unreadable are under legal hold: {} — nothing destroyed", affected.len(), holds.join("; ")) });
    }
    // … and the files of the other nodes: known, readable and under no hold
    let nodes = match other_nodes(env) {
        Ok(n) => n,
        Err(e) => return refused(env, &k, op, &a, fail(e)),
    };
    let answers = key_nodes::ask_all(&nodes, &k);
    let against = key_nodes::against(&answers, &|v| v.0 <= version, false);
    if !against.is_empty() {
        return refused(env, &k, op, &a, SafeError::Denied { why: format!("{} — nothing destroyed", against.join("; ")) });
    }
    let far: Vec<String> = answers.iter().flat_map(|(n, a)| a.iter().flatten().filter(|h| h.version.is_some_and(|v| v.0 <= version)).map(move |h| format!("{n}:{}", h.file.display()))).collect();
    let change = Change { command: ["delete", "key"], facts: vec![("key".into(), k.canonical()), ("version".into(), version.to_string()), ("ticket".into(), a.ticket.clone().unwrap_or_default())] };
    let p = match pass(env, &b, &k, op, &change, true, &a) {
        Ok(p) => p,
        Err(e) => return refused(env, &k, op, &a, e),
    };
    let listed = if affected.is_empty() { "no file of this node".to_string() } else { affected.iter().map(|f| f.display().to_string()).collect::<Vec<_>>().join(", ") } + &if far.is_empty() { String::new() } else { format!("; on other nodes: {}", far.join(", ")) };
    if a.dry {
        audit(env, Event::of(k.reference(), op, &p.ctx).result("dry-run", &format!("rule {} — versions {}–{version}; unreadable: {listed}", p.rule, s.oldest_kept.0)))?;
        println!("aoex safe: DRY RUN: nothing changed — delete key {k}");
        println!("  backend    {} ({}){}", b.id, b.kind, if production(&b) { ", production" } else { ", not a production system" });
        println!("  policy     allowed by rule {}", p.rule);
        println!("  would      destroy versions {}–{version} for good; version {} and later stay", s.oldest_kept.0, version + 1);
        println!("  unreadable {} file(s): {listed}", affected.len() + far.len());
        println!("  {}", asked(&nodes));
        println!("  legal hold none over them");
        println!("  four eyes  {}", p.needs.unwrap_or_else(|| "not needed".into()));
        return Ok(0);
    }
    match pollster::block_on(d.destroy(&k, KeyVersion(version), &p.ctx)) {
        Ok(()) => {
            let held = ledger.hold()?;
            for f in &affected {
                held.remove_holder(&k, f)?;
            }
            drop(held);
            let approval = if p.approver.is_empty() { String::new() } else { format!(" ({})", p.approver) };
            audit(env, Event::of(k.reference(), op, &p.ctx).result("ok", &format!("rule {} — versions {}–{version} destroyed{approval}; unreadable: {listed}", p.rule, s.oldest_kept.0)))?;
            println!("deleted {k} versions {}–{version}: destroyed for good{approval}; {} file(s) unreadable{}", s.oldest_kept.0, affected.len() + far.len(), if affected.is_empty() && far.is_empty() { String::new() } else { format!(": {listed}") });
            Ok(0)
        }
        Err(e) => refused(env, &k, op, &a, e),
    }
}

#[cfg(test)]
mod shred_tests {
    use super::*;

    #[test]
    fn delete_key_finds_a_standing_hold_above_a_file_and_not_a_released_one() {
        // tests: delete key
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("chain/pkg-7/data.enc.key");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        assert!(standing_holds(&f).is_empty() || !d.path().starts_with("/"), "no record: no hold");
        let rec = d.path().join("chain/legal-holds.json");
        std::fs::write(&rec, r#"{"holds":[{"id":"hold-1","case_id":"C-1","reason":"r","placed_by":"anna","placed_at":"t"},{"id":"hold-2","case_id":"C-2","reason":"r","placed_by":"ben","placed_at":"t","released_by":"carl","released_at":"t2"}]}"#).unwrap();
        let h = standing_holds(&f);
        assert_eq!(h.len(), 1, "{h:?}");
        assert!(h[0].contains("hold-1 (case C-1, placed by anna)"), "{h:?}");
        std::fs::write(&rec, "not json").unwrap();
        assert!(standing_holds(&f)[0].contains("taken as a hold"), "an unreadable record holds: fail closed");
        // … and one that cannot be opened at all (here a directory in its place)
        std::fs::remove_file(&rec).unwrap();
        std::fs::create_dir(&rec).unwrap();
        assert!(standing_holds(&f).first().is_some_and(|h| h.contains("taken as a hold")), "a record that cannot be read is no missing record");
    }
}
