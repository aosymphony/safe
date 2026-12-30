//! `aoex safe rotate secret` — a new value for a secret AO owns, after it
//! moved into the store: a key AO made itself and reads through a reference
//! file (`session.key.ref`, `access.key.ref`, `jwt.secret.ref`).
//!
//! THE ROTATION (no value is shown, none written to a file):
//!
//! 1. the reference file that names the reference is found (the tree's
//!    `$AO_DATA/ao/session.key.ref`, `access.key.ref`, `ctpl/jwt.secret.ref`);
//!    it must not name the key file as its fallback, and the old key file
//!    must be gone (`move secrets --remove-old`): either would keep the old
//!    key beside the new one;
//! 2. a new key (32 random bytes; base64 for the session and access keys,
//!    hex for ctpl's secret) is stored through `--via` at a NEW path — the
//!    old path with `-<UTC stamp>` — and read back with the destination's
//!    login (the daemons');
//! 3. the reference file rewritten (0600, beside and renamed): `ref:` the new
//!    reference, the old one under `previous:` with `until:` now +
//!    `--grace-seconds` — the tokens it signed verify until then; previous
//!    keys whose time is up are dropped;
//! 4. the consumer asked (`aoex usrm check keys`, `aoex ctpl check
//!    jwt-secret`): a new process loads the new key by its fingerprint; a
//!    failure puts the reference file back.
//!
//! The services that loaded the old key at their start keep it until they
//! are restarted (the output says which). Every other kind is refused with
//! the way it IS rotated: a service key by op/usrm (into its file, then
//! moved again), a credential of another system (identity provider,
//! connection, platform, AI provider, wiki) at that system first, then its
//! new value stored; the store's own login by the OpenBao kit.
//!
//! A STATIC ROLE of OpenBao's database engine (`<database mount>/
//! static-creds/<role>`) is rotated by OpenBao itself: `rotate-role`, then
//! the role read again — its last rotation must have moved ([`rotate_static`]).

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use safe_audit::Event;
use safe_core::{AccessContext, Channel, Operation, SafeError, Secret, SecretRef};

use crate::moves::{self, Dest, Item, Tree, Verdict};
use crate::ops::{audit, caller, driver, print_json, Env, R};

pub(crate) struct Args {
    pub(crate) reference: String,
    pub(crate) via: Option<String>,
    pub(crate) grace: u64,
    pub(crate) home: Option<PathBuf>,
    pub(crate) data: Option<PathBuf>,
    pub(crate) verify: String,
    pub(crate) reason: String,
    pub(crate) ticket: Option<String>,
    pub(crate) dry: bool,
    pub(crate) json: bool,
}

/// THE KEYS SAFE ROTATES: kind, the key file below `$AO_DATA`, the name the
/// consumer's check gives it.
const OWNED: &[(&str, &str, &str)] = &[("session-key", "ao/session.key", "session"), ("access-key", "ao/access.key", "access"), ("ctpl-jwt-secret", "ctpl/jwt.secret", "jwt")];

/// WHAT RESTARTS after a rotation: who loaded the old key.
fn restart_note(kind: &str) -> &'static str {
    match kind {
        "session-key" => "the AO services of this node loaded the old session key at their start and sign with it until restarted (the GUI daemons, the account plane, the engines): restart them; sessions signed with the old key verify until the time above",
        "access-key" => "every aoex process loads the access key at its start: new processes use the new key at once; step tokens signed with the old one verify until the time above",
        _ => "ctpl loaded its secret at its start: restart ao-ctpl; ctpl checks its tokens with the current secret only — sessions it signed before end at that restart",
    }
}

/// HOW A SECRET SAFE DOES NOT ROTATE IS ROTATED (kind → the way).
fn not_ours(kind: &str, item: &Item) -> String {
    match kind {
        "service-key" => format!(
            "a service key is op/usrm's: `aoex usrm rotate service-account {}` writes the new key into its file and takes the reference file away (the engine reads the file meanwhile), then `aoex safe move secrets --kind service-key --via <writer> --replace true` moves it again",
            item.name
        ),
        "idp-client-secret" => "an identity provider's client secret is made by the identity provider: a new secret for the client there (Keycloak: the client's Credentials → Regenerate, or kcadm), then `aoex safe set secret --secret <reference> --backend <writer>` with the new value on stdin, then `aoex usrm check identity`".into(),
        "estate-node-key" => "the estate's node key signs the nodes' calls to each other: a new key (32 random bytes as hex) by `aoex safe set secret --secret <reference> --backend <writer>` on stdin, then the GUI daemons of EVERY node restarted (each loaded the old key at its start) — between the first and the last restart the nodes' calls are refused".into(),
        "arti-read-token" => "arti's node read token: `arti-node.sh token --rotate` issues the new one and revokes the old, then `aoex safe set secret --secret <reference> --backend <writer>` with it on stdin (the dnf repository files take it from the kit's dnf step)".into(),
        "connection-secret" | "platform-credentials" | "wfen-credential" | "ai-key" | "docu-secret" | "provider-credential" => {
            "a credential of another system: change it at that system first, then `aoex safe set secret --secret <reference> --backend <writer>` with the new value on stdin; its consumer reads it at its next use".into()
        }
        _ => "this kind is not rotated by safe".into(),
    }
}

/// `-<YYYYMMDD>T<HHMMSS>Z` at the end of a path: a rotation's stamp.
fn strip_stamp(path: &str) -> &str {
    let b = path.as_bytes();
    if b.len() > 17 && b[b.len() - 17] == b'-' && b[b.len() - 8] == b'T' && b[b.len() - 1] == b'Z' {
        let digits = |r: std::ops::Range<usize>| r.into_iter().all(|i| b[i].is_ascii_digit());
        let n = b.len();
        if digits(n - 16..n - 8) && digits(n - 7..n - 1) {
            return &path[..n - 17];
        }
    }
    path
}

/// The new reference: the old path without its stamp, a new stamp, the same field.
pub(crate) fn next_reference(old: &SecretRef, stamp: &str) -> String {
    let field = old.field().map(|f| format!("#{f}")).unwrap_or_default();
    format!("safe://{}/{}-{stamp}{field}", old.backend(), strip_stamp(old.path()))
}

/// `YYYYMMDDTHHMMSSZ` of now (from safe's audit clock).
fn stamp() -> String {
    let t = safe_audit::now_rfc3339();
    let d: String = t.chars().filter(|c| c.is_ascii_digit()).take(14).collect();
    format!("{}T{}Z", &d[..8.min(d.len())], &d[8.min(d.len())..])
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A new key's text as the store keeps it: 32 random bytes — base64 for a
/// binary key, hex for ctpl's secret.
fn new_key(kind: &str) -> Result<Zeroizing<String>, String> {
    use std::io::Read as _;
    let mut b = Zeroizing::new([0u8; 32]);
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b[..])).map_err(|e| format!("/dev/urandom: {e}"))?;
    if moves::binary(kind) {
        use base64::Engine as _;
        return Ok(Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&b[..])));
    }
    Ok(Zeroizing::new(b.iter().map(|x| format!("{x:02x}")).collect()))
}

/// THE REFERENCE FILE AFTER THE ROTATION: the new `ref:`, the encoding and
/// fallback kept, the old reference first under `previous:`, the previous
/// keys still in their time after it.
pub(crate) fn rotated_ref_file(kr: &command_spec::safe_ref::KeyRef, new: &str, until: u64, now: u64) -> String {
    let mut s = format!("ref: {new}\n");
    if kr.encoding == command_spec::safe_ref::Encoding::Base64 {
        s.push_str("encoding: base64\n");
    }
    if kr.fallback == command_spec::safe_ref::Fallback::File {
        s.push_str("fallback: file\n");
    }
    s.push_str("previous:\n");
    s.push_str(&format!("  - ref: {}\n    until: {until}\n", kr.reference));
    for p in kr.previous.iter().filter(|p| p.until > now && p.reference != kr.reference) {
        s.push_str(&format!("  - ref: {}\n    until: {}\n", p.reference, p.until));
    }
    s
}

fn canonical(r: &str) -> String {
    SecretRef::parse(r).map(|r| r.canonical()).unwrap_or_else(|_| r.trim().to_string())
}

/// Write a reference file again: beside, 0600, renamed over it.
fn replace_ref_file(rf: &Path, text: &str) -> Result<(), String> {
    moves::write_private(rf, text.as_bytes()).map_err(|e| format!("{}: {e}", rf.display()))
}

pub(crate) fn rotate_secret(env: &Env, a: Args) -> R<u8> {
    let usage = |at: String, why: String| SafeError::InvalidRef { reference: at, why };
    if !["consumer", "store"].contains(&a.verify.as_str()) {
        return Err(usage("--confirm-by".into(), "consumer (the consumer loads the new key, the default) · store (the read-back only)".into()));
    }
    if a.grace == 0 {
        return Err(usage("--grace-seconds".into(), "at least 1: the tokens the old key signed need a time to end in".into()));
    }
    let old = SecretRef::parse(&a.reference)?;
    if is_static_role(&old) {
        return rotate_static(env, &old, &a);
    }
    let tree = Tree {
        home: a.home.clone().or_else(|| env.home.clone()).ok_or_else(|| usage("rotate secret".into(), "AO_HOME is not set — or name the tree with --home".into()))?,
        data: a.data.clone().unwrap_or_else(|| env.ao_data.clone()),
    };
    let want = old.canonical();

    // 1. who names it: a key safe rotates, or another kind (the way it is rotated)
    let owned = OWNED.iter().map(|(k, rel, name)| (*k, tree.data.join(rel), *name)).find(|(_, key, _)| moves::ref_of(&moves::ref_file(key)).is_some_and(|r| canonical(&r) == want));
    let Some((kind, key, name)) = owned else {
        let mut segs = old.path().splitn(3, '/');
        let prefix = [segs.next(), segs.next()].into_iter().flatten().collect::<Vec<_>>().join("/");
        let dest = Dest { backend: old.backend().to_string(), prefix };
        let backends = env.backends()?;
        let store_kind = backends.resolve(old.backend()).map(|b| b.kind).unwrap_or_else(|_| "bao".into());
        let found = moves::plan(&tree, &dest, &store_kind, &[]).into_iter().find(|i| i.verdict == Verdict::Moved && canonical(&i.reference) == want);
        return match found {
            Some(i) => {
                eprintln!("aoex safe rotate secret: {want} is a {} ({}) — not rotated by safe: {}", i.kind, i.config.as_deref().map(|c| c.display().to_string()).unwrap_or_default(), not_ours(&i.kind, &i));
                Ok(2)
            }
            None => {
                eprintln!("aoex safe rotate secret: no configuration below {} or {} names {want} (safe rotates the session key, the access key and ctpl's secret once they moved; the store's own login is rotated by the OpenBao kit: openbao-init.sh approle --node <member> --destroy-old)", tree.home.display(), tree.data.display());
                Ok(1)
            }
        };
    };
    let rf = moves::ref_file(&key);
    // ONE ROTATION OF A KEY AT A TIME, from the reading of its reference file to the writing
    let _turn = if a.dry { None } else { Some(fndn_prim::durable::StoreLock::of_file(&rf).map_err(|e| SafeError::io(rf.display(), e))?) };
    if moves::ref_of(&rf).is_none_or(|r| canonical(&r) != want) {
        return Err(usage(rf.display().to_string(), format!("does not name {want} any more: another rotation ended just now — nothing changed")));
    }
    let kr = match command_spec::safe_ref::read_ref_file(&key) {
        Some(Ok(k)) => k,
        Some(Err(e)) => return Err(usage(rf.display().to_string(), e)),
        None => return Err(usage(rf.display().to_string(), "gone since it was read".into())),
    };
    if kr.fallback == command_spec::safe_ref::Fallback::File {
        return Err(usage(rf.display().to_string(), "names the key file as its fallback (`fallback: file`): the file holds the old key — take the line out (and remove the file) first".into()));
    }
    if key.exists() {
        return Err(usage(key.display().to_string(), "the old key file is still there — `aoex safe move secrets --remove-old true` first (it would hold the old key beside the new one, and --back would put the old one back)".into()));
    }

    // 2. the new reference, the policy, the logins
    let new_ref = next_reference(&old, &stamp());
    let new_r = SecretRef::parse(&new_ref)?;
    let backends = env.backends()?;
    let target = backends.resolve(old.backend())?;
    let via_id = a.via.clone().unwrap_or_else(|| old.backend().to_string());
    let via = backends.resolve(&via_id)?;
    if via.kind != target.kind {
        return Err(usage(format!("--via {via_id}"), format!("a backend of the destination's kind ({}) — {via_id} is {}", target.kind, via.kind)));
    }
    let wr = if via_id == old.backend() { new_r.clone() } else { SecretRef::parse(&new_ref.replacen(&format!("safe://{}/", old.backend()), &format!("safe://{via_id}/"), 1))? };
    let mut ctx = AccessContext::new(caller(), Channel::Cli, &a.reason);
    ctx.ticket = a.ticket.clone();
    let ev = Event::of(&wr, Operation::Store, &ctx);
    let policy = env.policy()?;
    let allowed = match policy.decide(&wr, Operation::Store, &ctx).and_then(|s| policy.decide(&new_r, Operation::Probe, &ctx).map(|_| s)) {
        Ok(al) => al,
        Err(e) => {
            if !a.dry {
                audit(env, ev.clone().result(e.outcome(), &e.to_string()))?;
            }
            eprintln!("aoex safe rotate secret: refused — {e} (AO's policy needs store on {} and probe on {new_ref} for {})", wr.canonical(), ctx.principal.id());
            return Ok(e.exit_code());
        }
    };
    let t = now();
    let until = t + a.grace;
    let new_text = rotated_ref_file(&kr, &new_ref, until, t);
    let old_text = std::fs::read_to_string(&rf).map_err(|e| SafeError::io(rf.display(), e))?;
    let mut out = json!({ "dry_run": a.dry, "kind": kind, "reference": want, "new_reference": new_ref, "reference_file": rf, "via": via_id, "backend": old.backend(), "previous_until": until, "rule": allowed.rule });
    if a.dry {
        out["result"] = json!("would rotate");
        return Ok(show(&a, &out, &old_text, &new_text, kind));
    }

    // 3. stored, read back, the reference file rewritten, the consumer asked
    let w = driver(env, &via)?;
    let rd = if via_id == old.backend() { w.clone() } else { driver(env, &target)? };
    let outcome: Result<String, String> = (|| {
        let value = new_key(kind)?;
        let secret = Secret::from_vec(value.as_bytes().to_vec());
        if pollster::block_on(w.get(&wr, &ctx)).is_ok() {
            return Err(format!("{new_ref} holds a value already — not overwritten (a second rotation within the same second?)"));
        }
        pollster::block_on(w.store(&wr, Secret::from_vec(value.as_bytes().to_vec()), &ctx)).map_err(|e| format!("the store: {e}"))?;
        // as the move reads back: a standby member applies the write a moment later
        moves::read_back(rd.as_ref(), &new_r, &ctx, &secret, moves::READ_BACK_WAIT)?;
        let fp = moves::fingerprint(&moves::consumed(kind, &secret));
        drop((secret, value));
        replace_ref_file(&rf, &new_text)?;
        if a.verify == "consumer" {
            let item = Item { kind: kind.into(), name: name.into(), source: None, config: Some(rf.clone()), line: Some(1), old: None, new: Some(new_text.clone()), reference: new_ref.clone(), verdict: Verdict::Moved, why: String::new() };
            if let Err(e) = moves::consumer_check(&item, &tree, &fp) {
                let undone = replace_ref_file(&rf, &old_text).map(|_| "the reference file is put back".to_string()).unwrap_or_else(|u| format!("PUT IT BACK BY HAND: {u}"));
                return Err(format!("the consumer does not load the new key: {e} — {undone} (the new value stays unused at {new_ref})"));
            }
            Ok(format!("stored, read back, {} rewritten, the consumer loads the new key ({fp})", rf.display()))
        } else {
            Ok(format!("stored, read back, {} rewritten (the consumer not asked: --confirm-by store)", rf.display()))
        }
    })();
    for d in [&w, &rd] {
        crate::leases::end_session(env, d, &ctx);
    }
    match outcome {
        Ok(d) => {
            audit(env, ev.result("ok", &format!("rotate secret: {kind} {want} → {new_ref}, the old one verifies until {until}, rule {}", allowed.rule)))?;
            out["result"] = json!("rotated");
            out["detail"] = json!(d);
            Ok(show(&a, &out, &old_text, &new_text, kind))
        }
        Err(e) => {
            audit(env, ev.result("failed", &format!("rotate secret: {kind} {want}: {e}")))?;
            out["result"] = json!("failed");
            out["detail"] = json!(e);
            show(&a, &out, &old_text, &new_text, kind);
            Ok(1)
        }
    }
}

/// `<mount>/static-creds/<role>`: a static role of OpenBao's database engine.
fn is_static_role(r: &SecretRef) -> bool {
    let p: Vec<&str> = r.path().split('/').collect();
    p.len() == 3 && p[1] == "static-creds" && !p[2].is_empty()
}

/// THE ROTATION OF A STATIC ROLE: a database or system account whose
/// password OpenBao keeps. OpenBao sets a new password at the database and
/// keeps it (`rotate-role`); its consumers read it by the same reference at
/// their next use — nothing is written on this node, no value is shown. The
/// role's last rotation must have moved, or the rotation failed. AO's policy
/// decides `rotate` on the reference. On a schedule: the assignment of
/// `rotate secret` to `safe-rotate-daily` in the schedule map (taken
/// switched off).
fn rotate_static(env: &Env, old: &SecretRef, a: &Args) -> R<u8> {
    let want = old.canonical();
    let backends = env.backends()?;
    let b = backends.resolve(old.backend())?;
    if b.kind != "bao" {
        return Err(SafeError::InvalidRef { reference: want, why: format!("a static role is OpenBao's (`<database mount>/static-creds/<role>`) — {} is a {} backend", b.id, b.kind) });
    }
    let cfg = b.config.as_ref().ok_or_else(|| SafeError::Config { at: format!("backends.{}", b.id), why: "a bao backend is configured (address, login)".into() })?;
    let bao = safe_drv_bao::BaoBackend::open(&b.id, cfg)?;
    let mut ctx = AccessContext::new(caller(), Channel::Cli, &a.reason);
    ctx.ticket = a.ticket.clone();
    let ev = Event::of(old, Operation::Rotate, &ctx);
    let policy = env.policy()?;
    let allowed = match policy.decide(old, Operation::Rotate, &ctx) {
        Ok(al) => al,
        Err(e) => {
            if !a.dry {
                audit(env, ev.clone().result(e.outcome(), &e.to_string()))?;
            }
            eprintln!("aoex safe rotate secret: refused — {e} (AO's policy needs rotate on {want} for {})", ctx.principal.id());
            return Ok(e.exit_code());
        }
    };
    let mut out = json!({ "dry_run": a.dry, "kind": "static-role", "reference": want, "backend": old.backend(), "rule": allowed.rule });
    let result = if a.dry {
        bao.static_role(old).map(|s| {
            out["result"] = json!("would rotate");
            out["username"] = json!(s.username);
            out["last_rotation"] = json!(s.last_rotation);
        })
    } else {
        bao.rotate_static(old).map(|(before, after)| {
            out["result"] = json!("rotated");
            out["username"] = json!(after.username);
            out["previous_rotation"] = json!(before.last_rotation);
            out["last_rotation"] = json!(after.last_rotation);
            out["next_rotation_in_seconds"] = json!(after.ttl);
        })
    };
    let sess: std::sync::Arc<dyn safe_core::SecretBackend> = std::sync::Arc::new(bao);
    crate::leases::end_session(env, &sess, &ctx);
    if let Err(e) = result {
        if !a.dry {
            audit(env, ev.result("failed", &format!("rotate secret: static role {want}: {e}")))?;
        }
        eprintln!("aoex safe rotate secret: {want}: {e}");
        return Ok(e.exit_code());
    }
    if !a.dry {
        audit(env, ev.result("ok", &format!("rotate secret: static role {want} (account {}) — a new password set by OpenBao at {}, rule {}", out["username"].as_str().unwrap_or_default(), out["last_rotation"].as_str().unwrap_or_default(), allowed.rule)))?;
    }
    if a.json {
        print_json(&out);
        return Ok(0);
    }
    if a.dry {
        eprintln!("aoex safe rotate secret: DRY RUN: nothing rotated");
    }
    println!("{:<12} static role {want} (account {})", out["result"].as_str().unwrap_or_default(), out["username"].as_str().unwrap_or_default());
    if a.dry {
        println!("{:<12} its password was set last at {}; OpenBao would set a new one at the database and keep it", "", out["last_rotation"].as_str().unwrap_or_default());
    } else {
        println!("{:<12} a new password set by OpenBao at the database: {} (before: {})", "", out["last_rotation"].as_str().unwrap_or_default(), out["previous_rotation"].as_str().unwrap_or_default());
        println!("{:<12} its consumers read the new password by the same reference at their next use; a connection open with the old one stays open until it ends", "");
    }
    println!("{:<12} allowed by rule {}", "", allowed.rule);
    Ok(0)
}

fn show(a: &Args, out: &Value, old_text: &str, new_text: &str, kind: &str) -> u8 {
    let rotated = out["result"] != json!("failed");
    if a.json {
        let mut o = out.clone();
        o["restart"] = json!(restart_note(kind));
        print_json(&o);
        return if rotated { 0 } else { 1 };
    }
    if a.dry {
        eprintln!("aoex safe rotate secret: DRY RUN: nothing stored or written");
    }
    println!("{:<12} {kind} {}", out["result"].as_str().unwrap_or_default(), out["reference"].as_str().unwrap_or_default());
    println!("{:<12} a new key (32 random bytes) → {}{}", "", out["new_reference"].as_str().unwrap_or_default(), if out["via"] != out["backend"] { format!(" (written through {})", out["via"].as_str().unwrap_or_default()) } else { String::new() });
    println!("{:<12} {} (0600)", "", out["reference_file"].as_str().unwrap_or_default());
    for l in old_text.lines() {
        println!("{:<12}   - {l}", "");
    }
    for l in new_text.lines() {
        println!("{:<12}   + {l}", "");
    }
    println!("{:<12} the old key verifies until {} (epoch seconds, --grace-seconds); allowed by rule {}", "", out["previous_until"], out["rule"].as_str().unwrap_or_default());
    if let Some(d) = out["detail"].as_str() {
        println!("{:<12} {d}", "");
    }
    if rotated {
        println!("{:<12} {}", "", restart_note(kind));
    }
    if rotated {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // tests: rotate secret
    #[test]
    fn a_static_role_is_named_by_its_static_creds_path() {
        let s = |x: &str| is_static_role(&SecretRef::parse(x).unwrap());
        assert!(s("safe://bao/database/static-creds/app-owner"));
        assert!(s("safe://bao/db-prod/static-creds/app-owner#password"));
        assert!(!s("safe://bao/database/creds/app"));
        assert!(!s("safe://bao/kv/ao/user/session#key"));
        assert!(!s("safe://bao/database/static-creds/a/b"));
    }

    #[test]
    fn a_rotation_names_a_new_path_and_keeps_the_old_one_as_previous() {
        let r = SecretRef::parse("safe://bao/kv/ao/user/session#key").unwrap();
        assert_eq!(next_reference(&r, "20261127T101500Z"), "safe://bao/kv/ao/user/session-20261127T101500Z#key");
        // a second rotation replaces the stamp, it does not pile them up
        let r2 = SecretRef::parse("safe://bao/kv/ao/user/session-20261127T101500Z#key").unwrap();
        assert_eq!(next_reference(&r2, "20261201T080000Z"), "safe://bao/kv/ao/user/session-20261201T080000Z#key");
        // a name that only looks a little like a stamp keeps it
        assert_eq!(strip_stamp("kv/ao/x-2026T1Z"), "kv/ao/x-2026T1Z");
        let s = stamp();
        assert_eq!((s.len(), &s[8..9], &s[15..]), (16, "T", "Z"), "{s}");

        let kr: command_spec::safe_ref::KeyRef = serde_yaml::from_str("ref: safe://bao/kv/ao/user/session#key\nencoding: base64\nprevious:\n  - ref: safe://bao/kv/ao/user/session-old#key\n    until: 100\n  - ref: safe://bao/kv/ao/user/session-live#key\n    until: 5000\n").unwrap();
        let t = rotated_ref_file(&kr, "safe://bao/kv/ao/user/session-20261127T101500Z#key", 9000, 1000);
        assert_eq!(
            t,
            "ref: safe://bao/kv/ao/user/session-20261127T101500Z#key\nencoding: base64\nprevious:\n  - ref: safe://bao/kv/ao/user/session#key\n    until: 9000\n  - ref: safe://bao/kv/ao/user/session-live#key\n    until: 5000\n"
        );
        // what it writes is what the consumers read (command-spec's KeyRef)
        let back: command_spec::safe_ref::KeyRef = serde_yaml::from_str(&t).unwrap();
        assert_eq!((back.reference.as_str(), back.previous.len(), back.previous[0].until), ("safe://bao/kv/ao/user/session-20261127T101500Z#key", 2, 9000));
        assert_eq!(back.encoding, command_spec::safe_ref::Encoding::Base64);
    }

    // tests: rotate secret
    #[test]
    fn a_new_key_is_32_random_bytes_in_the_form_its_consumer_reads() {
        use base64::Engine as _;
        let a = new_key("session-key").unwrap();
        let b = new_key("session-key").unwrap();
        assert_ne!(*a, *b);
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(a.as_bytes()).unwrap().len(), 32);
        let j = new_key("ctpl-jwt-secret").unwrap();
        assert!(j.len() == 64 && j.chars().all(|c| c.is_ascii_hexdigit()), "{}", *j);
    }
}
