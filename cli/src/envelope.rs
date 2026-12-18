//! THE KEYS PLANE AT WORK on files: encrypt file · decrypt file · sign file. The
//! data key is made and opened by the key's backend; it lives in this
//! process only and is never printed or written unwrapped.
//!
//! AO's policy hands a data key to a WORKER EXECUTING A JOB, never to the
//! command line: as a step of a run (`AO_RUN_ID`) the command is that worker,
//! its run and job kind (`safe.encrypt-file`, `safe.decrypt-file`) judged and
//! recorded; typed by hand it is refused by the policy. A signature is no
//! secret: `sign file` runs in both, by a rule that names `sign`.

use std::path::Path;

use safe_audit::Event;
use safe_core::{AccessContext, Channel, KeyRef, Operation, SafeError};
use sha2::{Digest, Sha256};
use safe_envelope::key_file;
use safe_keys::Ledger;

use crate::keys::key_driver;
use crate::ops::{audit, caller, Env, R};

/// What the work says: to the caller, and (or empty) to the audit.
type Said = (String, String);

/// The policy, the backend, the work — and one line in the audit, however it
/// ended.
fn with_key(env: &Env, kind: &str, k: &KeyRef, op: Operation, reason: &str, dry: bool, work: impl FnOnce(&dyn safe_core::KeyBackend, &AccessContext) -> R<Said>) -> R<u8> {
    let ctx = match std::env::var("AO_RUN_ID").ok().filter(|r| !r.trim().is_empty()) {
        Some(run) => AccessContext::new(caller(), Channel::Worker, reason).with_job(&run, kind),
        None => AccessContext::new(caller(), Channel::Cli, reason),
    };
    let done = env.policy()?.decide(k.reference(), op, &ctx).and_then(|rule| {
        let b = env.backends()?.resolve(k.backend())?;
        work(key_driver(&b)?.as_ref(), &ctx).map(|said| (rule.rule, said))
    });
    match done {
        Ok((rule, (said, detail))) => {
            let detail = if detail.is_empty() { format!("rule {rule}") } else { format!("rule {rule} — {detail}") };
            audit(env, Event::of(k.reference(), op, &ctx).result(if dry { "dry-run" } else { "ok" }, &detail))?;
            println!("{said}");
            Ok(0)
        }
        Err(e) => {
            audit(env, Event::of(k.reference(), op, &ctx).result(if dry { "dry-run" } else { e.outcome() }, &e.to_string()))?;
            eprintln!("aoex safe: {}{e}", if dry { "DRY RUN: the run would be refused — " } else { "" });
            Ok(e.exit_code())
        }
    }
}

pub(crate) fn encrypt_file(env: &Env, file: &Path, key: &str, out: Option<&Path>, reason: &str, dry: bool) -> R<u8> {
    let k = KeyRef::parse(key)?;
    let out = out.map(Path::to_path_buf).unwrap_or_else(|| {
        let mut n = file.as_os_str().to_owned();
        n.push(".enc");
        n.into()
    });
    with_key(env, "safe.encrypt-file", &k, Operation::GenerateDek, reason, dry, |d, ctx| {
        safe_envelope::may_seal(file, &out)?;
        if dry {
            let s = pollster::block_on(d.state(&k, ctx))?;
            return Ok((format!("aoex safe: DRY RUN: nothing changed — encrypt file {}: would be encrypted into {} under a new data key of {k} (version {}), its wrapped form in {}", file.display(), out.display(), s.latest.0, key_file(&out).display()), String::new()));
        }
        let (dek, wrapped) = pollster::block_on(d.generate_dek(&k, ctx))?;
        let ledger = Ledger::of_data(&env.ao_data);
        let n = safe_envelope::seal(file, &out, &dek, &wrapped, |holder| ledger.hold()?.add_holder(&k, holder)).inspect_err(|_| {
            // the key file is gone again: the ledger does not wait for it
            let _ = ledger.hold().and_then(|l| l.remove_holder(&k, &key_file(&out)));
        })?;
        Ok((format!("encrypted {}: {n} bytes into {} under {k} version {}; its key file {} belongs to it; the plain file stays", file.display(), out.display(), wrapped.version.0, key_file(&out).display()), String::new()))
    })
}

pub(crate) fn decrypt_file(env: &Env, file: &Path, out: &Path, reason: &str, dry: bool) -> R<u8> {
    let sealed = safe_envelope::open(file)?;
    let k = sealed.wrapped.kek.clone();
    with_key(env, "safe.decrypt-file", &k, Operation::Unwrap, reason, dry, |d, ctx| {
        if out.symlink_metadata().is_ok() {
            return Err(SafeError::io(out.display(), "is there already — nothing is replaced"));
        }
        let from = if sealed.from_key_file { key_file(file).display().to_string() } else { format!("the header of {} (its key file is not there)", file.display()) };
        let version = sealed.wrapped.version.0;
        if dry {
            let s = pollster::block_on(d.state(&k, ctx))?;
            if version < s.oldest_usable.0 {
                return Err(SafeError::Backend { backend: k.backend().to_string(), message: format!("version {version} of {k} has ended — the data key in {from} opens no more") });
            }
            return Ok((format!("aoex safe: DRY RUN: nothing changed — decrypt file {}: would be decrypted into {} with the data key of {k} version {version} in {from}", file.display(), out.display()), String::new()));
        }
        let dek = pollster::block_on(d.unwrap(&sealed.wrapped, ctx))?;
        let n = sealed.unseal(out, &dek)?;
        Ok((format!("decrypted {}: {n} bytes into {} (data key of {k} version {version}, from {from})", file.display(), out.display()), String::new()))
    })
}

/// The largest file signed: the backend is sent the whole of it.
const SIGN_MAX: u64 = 16 * 1024 * 1024;

pub(crate) fn sign_file(env: &Env, file: &Path, key: &str, out: Option<&Path>, reason: &str, dry: bool) -> R<u8> {
    let k = KeyRef::parse(key)?;
    let out = out.filter(|o| !o.as_os_str().is_empty()).map(Path::to_path_buf).unwrap_or_else(|| {
        let mut n = file.as_os_str().to_owned();
        n.push(".sig");
        n.into()
    });
    with_key(env, "safe.sign-file", &k, Operation::Sign, reason, dry, |d, ctx| {
        let size = std::fs::metadata(file).map_err(|e| SafeError::io(file.display(), e))?.len();
        if size > SIGN_MAX {
            return Err(SafeError::io(file.display(), format!("{size} bytes — at most {SIGN_MAX} are signed")));
        }
        if out.symlink_metadata().is_ok() {
            return Err(SafeError::io(out.display(), "is there already — nothing is replaced"));
        }
        let text = std::fs::read(file).map_err(|e| SafeError::io(file.display(), e))?;
        let sum: String = Sha256::digest(&text).iter().map(|b| format!("{b:02x}")).collect();
        if dry {
            let s = pollster::block_on(d.state(&k, ctx))?;
            if !s.signs() {
                return Err(SafeError::Backend { backend: k.backend().to_string(), message: format!("{k} is no signing key ({})", s.algorithm) });
            }
            return Ok((format!("aoex safe: DRY RUN: nothing changed — sign file {}: would be signed with {k} version {} ({}), the signature in {}", file.display(), s.latest.0, s.algorithm, out.display()), format!("sha256 {sum}")));
        }
        let (version, signature) = pollster::block_on(d.sign(&k, &text, ctx))?;
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&out).map_err(|e| SafeError::io(out.display(), e))?;
            f.write_all(&signature).and_then(|()| f.sync_all()).map_err(|e| {
                let _ = std::fs::remove_file(&out);
                SafeError::io(out.display(), e)
            })?;
        }
        Ok((format!("signed {}: {} bytes into {} with {k} version {}", file.display(), signature.len(), out.display(), version.0), format!("version {}, sha256 {sum}", version.0)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // tests: sign file
    #[test]
    fn a_signature_needs_a_rule_that_names_it_and_replaces_nothing() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("backends.yaml"), "backends:\n  bao:\n    kind: bao\n    address: http://127.0.0.1:1\n    token_env: SAFE_U_NO_TOKEN\n    timeout: 2\n").unwrap();
        let policy = |ops: &str| std::fs::write(cfg.join("policy.yaml"), format!("policy:\n  - refs: \"safe://bao/transit/*\"\n{ops}")).unwrap();
        let env = Env { config_dir: cfg.clone(), home: Some(d.path().join("home")), ao_data: d.path().join("data") };
        let file = d.path().join("text");
        std::fs::write(&file, "text").unwrap();
        let go = |dry| sign_file(&env, &file, "safe://bao/transit/web", None, "unit", dry).unwrap_or_else(|e| e.exit_code());
        policy("");
        assert_eq!((go(true), go(false)), (3, 3), "a rule without operations grants no signature");
        policy("    operations: [sign]\n");
        assert_eq!(go(false), 1, "allowed; the backend is not there");
        assert!(!d.path().join("text.sig").exists());
        std::fs::write(d.path().join("text.sig"), "mine").unwrap();
        assert_eq!(go(false), 1);
        assert_eq!(std::fs::read_to_string(d.path().join("text.sig")).unwrap(), "mine");
        std::fs::File::create(&file).unwrap().set_len(SIGN_MAX + 1).unwrap();
        std::fs::remove_file(d.path().join("text.sig")).unwrap();
        assert_eq!(go(false), 1);
        let said = std::fs::read_to_string(env.ao_data.join("state/safe/audit.jsonl")).unwrap();
        assert!(said.contains("is there already") && said.contains("at most 16777216 are signed") && said.lines().count() == 5, "{said}");
    }

    // tests: encrypt file, decrypt file
    #[test]
    fn what_the_policy_refuses_writes_nothing_and_is_recorded() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("backends.yaml"), "backends:\n  bao:\n    kind: bao\n    address: http://127.0.0.1:1\n    token_env: SAFE_U_NO_TOKEN\n    timeout: 2\n").unwrap();
        std::fs::write(cfg.join("policy.yaml"), "policy:\n  - refs: \"safe://bao/kek/*\"\n    operations: [list]\n").unwrap();
        let env = Env { config_dir: cfg, home: Some(d.path().join("home")), ao_data: d.path().join("data") };
        let lines = || std::fs::read_to_string(env.ao_data.join("state/safe/audit.jsonl")).map(|t| t.lines().count()).unwrap_or(0);
        let code = |r: R<u8>| r.unwrap_or_else(|e| e.exit_code());
        let files = d.path().join("files");
        std::fs::create_dir(&files).unwrap();
        let plain = files.join("plain");
        std::fs::write(&plain, "text").unwrap();
        for dry in [true, false] {
            assert_eq!(code(encrypt_file(&env, &plain, "safe://bao/kek/acme/files", None, "unit", dry)), 3);
        }
        assert_eq!(lines(), 2, "every attempt is recorded");
        // no encrypted file: told before a key is asked for
        assert_eq!(code(decrypt_file(&env, &plain, &files.join("back"), "unit", false)), 1);
        assert_eq!(lines(), 2);
        assert_eq!(std::fs::read_dir(&files).unwrap().count(), 1, "nothing but the plain file");
        assert_eq!(std::fs::read_to_string(&plain).unwrap(), "text");
    }
}
