//! ENVELOPE ENCRYPTION on the command line: encrypt file · decrypt file. The
//! data key is made and opened by the key's backend; it lives in this
//! process only and is never printed or written unwrapped.
//!
//! AO's policy hands a data key to a WORKER EXECUTING A JOB, never to the
//! command line: as a step of a run (`AO_RUN_ID`) the command is that worker,
//! its run and job kind (`safe.encrypt-file`, `safe.decrypt-file`) judged and
//! recorded; typed by hand it is refused by the policy.

use std::path::Path;

use safe_audit::Event;
use safe_core::{AccessContext, Channel, KeyRef, Operation, SafeError};
use safe_envelope::key_file;
use safe_keys::Ledger;

use crate::keys::key_driver;
use crate::ops::{audit, caller, Env, R};

/// The policy, the backend, the work — and one line in the audit, however it
/// ended.
fn with_key(env: &Env, kind: &str, k: &KeyRef, op: Operation, reason: &str, dry: bool, work: impl FnOnce(&dyn safe_core::KeyBackend, &AccessContext) -> R<String>) -> R<u8> {
    let ctx = match std::env::var("AO_RUN_ID").ok().filter(|r| !r.trim().is_empty()) {
        Some(run) => AccessContext::new(caller(), Channel::Worker, reason).with_job(&run, kind),
        None => AccessContext::new(caller(), Channel::Cli, reason),
    };
    let done = env.policy()?.decide(k.reference(), op, &ctx).and_then(|rule| {
        let b = env.backends()?.resolve(k.backend())?;
        work(key_driver(&b)?.as_ref(), &ctx).map(|said| (rule.rule, said))
    });
    match done {
        Ok((rule, said)) => {
            audit(env, Event::of(k.reference(), op, &ctx).result(if dry { "dry-run" } else { "ok" }, &format!("rule {rule}")))?;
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
            return Ok(format!("aoex safe: DRY RUN: nothing changed — encrypt file {}: would be encrypted into {} under a new data key of {k} (version {}), its wrapped form in {}", file.display(), out.display(), s.latest.0, key_file(&out).display()));
        }
        let (dek, wrapped) = pollster::block_on(d.generate_dek(&k, ctx))?;
        let ledger = Ledger::of_data(&env.ao_data);
        let n = safe_envelope::seal(file, &out, &dek, &wrapped, |holder| ledger.hold()?.add_holder(&k, holder)).inspect_err(|_| {
            // the key file is gone again: the ledger does not wait for it
            let _ = ledger.hold().and_then(|l| l.remove_holder(&k, &key_file(&out)));
        })?;
        Ok(format!("encrypted {}: {n} bytes into {} under {k} version {}; its key file {} belongs to it; the plain file stays", file.display(), out.display(), wrapped.version.0, key_file(&out).display()))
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
            return Ok(format!("aoex safe: DRY RUN: nothing changed — decrypt file {}: would be decrypted into {} with the data key of {k} version {version} in {from}", file.display(), out.display()));
        }
        let dek = pollster::block_on(d.unwrap(&sealed.wrapped, ctx))?;
        let n = sealed.unseal(out, &dek)?;
        Ok(format!("decrypted {}: {n} bytes into {} (data key of {k} version {version}, from {from})", file.display(), out.display()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
