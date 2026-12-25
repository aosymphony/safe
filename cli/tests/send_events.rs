//! `aoex safe send events` through the binary to a syslog TCP receiver of
//! this test: the audit's lines as RFC 5424 messages with octet counting, a
//! cursor that goes on after them (nothing new the second time), an audit
//! rewritten before the cursor refused (exit 1), and the whole audit sent
//! again with `--from-start`, the broken line marked.

use std::io::Read;
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;

use safe_core::{AccessContext, AoPrincipal, Channel, Operation, SecretRef};

fn send(dir: &Path, args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_aoex-safe"))
        .args(["send", "events"])
        .args(args)
        .env("HOME", dir)
        .env("AO_HOME", dir.join("appl"))
        .env("AO_DATA", dir.join("data"))
        .env("AO_RUN_ID", "run-send-1")
        .env_remove("AO_SAFE_CONFIG_DIR")
        .output()
        .unwrap();
    (o.status.code().unwrap_or(-1), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

/// The messages of one octet-counted stream: `<len> <msg>` …
fn frames(mut s: &str) -> Vec<String> {
    let mut out = Vec::new();
    while let Some((n, rest)) = s.split_once(' ') {
        let n: usize = n.parse().expect("an octet count");
        out.push(rest[..n].to_string());
        s = &rest[n..];
    }
    out
}

#[test]
fn send_events_to_syslog_over_tcp_with_a_cursor() {
    let d = tempfile::tempdir().unwrap();
    let data = d.path().join("data");
    for i in 0..3 {
        let ctx = AccessContext::new(AoPrincipal::service("ao-prot-worker"), Channel::Worker, "nightly").with_job(&format!("run-{i}"), "prot.backup");
        let ev = safe_audit::Event::of(&SecretRef::parse("safe://bao/kv/app#password").unwrap(), Operation::Get, &ctx).result("ok", "rule 1");
        safe_audit::emit(&data, ev).unwrap();
    }
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = format!("syslog+tcp://127.0.0.1:{}", l.local_addr().unwrap().port());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut s = String::new();
            c.unwrap().read_to_string(&mut s).unwrap();
            if tx.send(s).is_err() {
                break;
            }
        }
    });
    let got = || frames(&rx.recv_timeout(std::time::Duration::from_secs(10)).expect("a connection"));

    let (rc, out) = send(d.path(), &["--target", &target]);
    assert_eq!(rc, 0, "{out}");
    let m = got();
    assert_eq!(m.len(), 3, "{m:?}");
    assert!(m.iter().all(|x| x.starts_with('<') && x.contains(">1 ") && x.contains("run-")), "{m:?}");

    let (rc, out) = send(d.path(), &["--target", &target]);
    assert_eq!(rc, 0, "{out}");
    assert!(out.contains("nothing new"), "{out}");

    // the first line rewritten: the cursor's line is the same, the chain is not
    let audit = safe_audit::path(&data);
    let t = std::fs::read_to_string(&audit).unwrap();
    std::fs::write(&audit, t.replacen("run-0", "run-X", 1)).unwrap();
    let (rc, out) = send(d.path(), &["--target", &target]);
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains("rewritten") && out.contains("--from-start"), "{out}");

    let (rc, out) = send(d.path(), &["--target", &target, "--from-start", "true"]);
    assert_eq!(rc, 1, "a broken chain is forwarded and reported: {out}");
    let m = got();
    assert_eq!(m.len(), 3, "{m:?}");
    assert!(m[1].contains("\"chain_break\":true") && m[0].contains("\"chain_break\":false"), "{m:?}");
}
