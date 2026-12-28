//! NO SECRET ON DISK, NOT EVEN IN A CORE DUMP (design §3.3): a worker that
//! will hold a value calls [`harden_process`] first — `RLIMIT_CORE` 0 (no
//! core file) and `PR_SET_DUMPABLE` 0 (no core, no ptrace attach by the same
//! user, `/proc/<pid>/mem` closed to others). Both last for the process. A
//! program it starts inherits the core limit alone: every `execve` makes the
//! process dumpable again, so a program that holds a value calls this itself.
//! `/proc/<pid>` of a hardened process belongs to root: a program asks the
//! kernel for its account (`geteuid`), never the owner of `/proc/self`.

#![allow(unsafe_code)]

use crate::error::{Result, SafeError};

/// What [`process_state`] reads back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hardening {
    /// the soft and hard core-size limits
    pub core_soft: u64,
    pub core_hard: u64,
    /// `prctl(PR_GET_DUMPABLE)`
    pub dumpable: bool,
}

impl Hardening {
    pub fn hardened(&self) -> bool {
        self.core_soft == 0 && self.core_hard == 0 && !self.dumpable
    }
}

/// Set `RLIMIT_CORE` to 0 (soft and hard) and `PR_SET_DUMPABLE` to 0.
#[cfg(target_os = "linux")]
pub fn harden_process() -> Result<()> {
    let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: setrlimit reads a valid rlimit struct; no memory is retained.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
        return Err(SafeError::io("setrlimit(RLIMIT_CORE, 0)", std::io::Error::last_os_error()));
    }
    // SAFETY: prctl with PR_SET_DUMPABLE takes integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) } != 0 {
        return Err(SafeError::io("prctl(PR_SET_DUMPABLE, 0)", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn harden_process() -> Result<()> {
    Err(SafeError::Refused("process hardening (RLIMIT_CORE, PR_SET_DUMPABLE) is built for Linux only".into()))
}

/// The process's state, read back.
#[cfg(target_os = "linux")]
pub fn process_state() -> Result<Hardening> {
    let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: getrlimit writes into the valid struct passed.
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut r) } != 0 {
        return Err(SafeError::io("getrlimit(RLIMIT_CORE)", std::io::Error::last_os_error()));
    }
    // SAFETY: PR_GET_DUMPABLE takes no pointer.
    let d = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
    if d < 0 {
        return Err(SafeError::io("prctl(PR_GET_DUMPABLE)", std::io::Error::last_os_error()));
    }
    Ok(Hardening { core_soft: r.rlim_cur, core_hard: r.rlim_max, dumpable: d != 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run in a child process (the test binary again, this one test): the
    /// hardening would otherwise make the whole test harness non-dumpable.
    #[test]
    fn hardening_takes_effect_in_a_child() {
        if std::env::var_os("SAFE_HARDEN_CHILD").is_some() {
            let before = process_state().unwrap();
            harden_process().unwrap();
            let after = process_state().unwrap();
            assert!(after.hardened(), "{after:?}");
            // idempotent
            harden_process().unwrap();
            println!("HARDENED before={before:?} after={after:?}");
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let out = std::process::Command::new(exe)
            .args(["--exact", "hardening::tests::hardening_takes_effect_in_a_child", "--nocapture", "--test-threads=1"])
            .env("SAFE_HARDEN_CHILD", "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains("HARDENED"), "{text}\n{}", String::from_utf8_lossy(&out.stderr));
    }
}
