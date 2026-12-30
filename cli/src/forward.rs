//! `send events`: the family's audit to a SIEM — syslog (UDP, TCP), an
//! HTTP endpoint, an OpenTelemetry collector (OTLP/HTTP logs). What is sent
//! and the cursor are `safe_audit::forward`'s; the sockets are here.

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::time::Duration;

use safe_audit::forward::{self as fwd, Cursor, Line};
use serde_json::json;

use crate::ops::{print_json, Env, R};

pub(crate) struct Args {
    pub target: String,
    pub name: String,
    pub from_start: bool,
    pub batch: usize,
    pub token_file: String,
    pub ca_file: String,
    pub timeout: u64,
    pub dry: bool,
    pub json: bool,
}

/// A receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    SyslogUdp { host: String, port: u16 },
    SyslogTcp { host: String, port: u16 },
    /// an HTTP endpoint: one JSON document per batch
    Http { url: String },
    /// an OTLP/HTTP collector: the logs request as JSON
    Otlp { url: String },
}

fn host_port(rest: &str, default_port: Option<u16>) -> Result<(String, u16, String), String> {
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, String::new()),
    };
    if authority.contains('@') {
        return Err("a user in the receiver's address — put a token into --token-file".into());
    }
    let (host, port) = if let Some(h) = authority.strip_prefix('[') {
        let (h, p) = h.split_once(']').ok_or("an IPv6 address without its ]")?;
        (h.to_string(), p.strip_prefix(':').map(str::to_string))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p.to_string())),
            None => (authority.to_string(), None),
        }
    };
    if host.is_empty() {
        return Err("no host".into());
    }
    let port = match port {
        Some(p) => p.parse::<u16>().map_err(|_| format!("the port {p} is no port"))?,
        None => default_port.ok_or("no port (syslog+udp://HOST:PORT)")?,
    };
    Ok((host, port, path))
}

impl Target {
    pub(crate) fn parse(t: &str) -> Result<Target, String> {
        let t = t.trim();
        if t.contains('?') || t.contains('#') {
            return Err("a query or a fragment in the receiver's address".into());
        }
        let (scheme, rest) = t.split_once("://").ok_or("no scheme — syslog+udp://, syslog+tcp://, http(s)://, otlp+http(s)://")?;
        match scheme {
            "syslog+udp" | "syslog+tcp" => {
                let (host, port, path) = host_port(rest, None)?;
                if !path.is_empty() && path != "/" {
                    return Err("a path in a syslog address".into());
                }
                Ok(if scheme == "syslog+udp" { Target::SyslogUdp { host, port } } else { Target::SyslogTcp { host, port } })
            }
            "http" | "https" => {
                host_port(rest, Some(if scheme == "https" { 443 } else { 80 }))?;
                Ok(Target::Http { url: t.to_string() })
            }
            "otlp+http" | "otlp+https" => {
                let inner = &scheme[5..];
                let (_, _, path) = host_port(rest, Some(4318))?;
                let base = format!("{inner}://{}", rest.trim_end_matches('/'));
                let url = if path.is_empty() || path == "/" { format!("{}/v1/logs", base.trim_end_matches('/')) } else { base };
                Ok(Target::Otlp { url })
            }
            other => Err(format!("the scheme {other} — syslog+udp, syslog+tcp, http, https, otlp+http, otlp+https")),
        }
    }

    /// The cursor's default name: scheme, host and port.
    pub(crate) fn default_name(&self) -> String {
        let clean = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect::<String>();
        match self {
            Target::SyslogUdp { host, port } => clean(&format!("syslog-udp-{host}-{port}")),
            Target::SyslogTcp { host, port } => clean(&format!("syslog-tcp-{host}-{port}")),
            Target::Http { url } | Target::Otlp { url } => {
                let kind = if matches!(self, Target::Otlp { .. }) { "otlp" } else { "http" };
                let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
                let auth = rest.split('/').next().unwrap_or(rest);
                clean(&format!("{kind}-{}", auth.replace(':', "-")))
            }
        }
    }

    pub(crate) fn shown(&self) -> String {
        match self {
            Target::SyslogUdp { host, port } => format!("syslog+udp://{host}:{port}"),
            Target::SyslogTcp { host, port } => format!("syslog+tcp://{host}:{port}"),
            Target::Http { url } => url.clone(),
            Target::Otlp { url } => format!("otlp+{url}"),
        }
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map(|h| h.trim().to_string()).unwrap_or_default()
}

fn agent(ca_file: &str, timeout: u64) -> Result<ureq::Agent, String> {
    use rustls_pki_types::pem::PemObject;
    let roots = if ca_file.is_empty() {
        ureq::tls::RootCerts::WebPki
    } else {
        let mut certs: Vec<ureq::tls::Certificate<'static>> = Vec::new();
        for c in rustls_pki_types::CertificateDer::pem_file_iter(ca_file).map_err(|e| format!("--ca-file {ca_file}: {e}"))? {
            let c = c.map_err(|e| format!("--ca-file {ca_file}: {e}"))?;
            certs.push(ureq::tls::Certificate::from_der(c.as_ref()).to_owned());
        }
        if certs.is_empty() {
            return Err(format!("--ca-file {ca_file}: no certificate in it (PEM expected)"));
        }
        ureq::tls::RootCerts::Specific(std::sync::Arc::new(certs))
    };
    let tls = ureq::tls::TlsConfig::builder().provider(ureq::tls::TlsProvider::Rustls).unversioned_rustls_crypto_provider(fndn_tls::provider()).root_certs(roots).build();
    Ok(ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(timeout.max(1)))).user_agent("ao-safe").http_status_as_error(false).tls_config(tls).build().new_agent())
}

fn authorization(token_file: &str) -> Result<Option<String>, String> {
    if token_file.is_empty() {
        return Ok(None);
    }
    let t = std::fs::read_to_string(token_file).map_err(|e| format!("--token-file {token_file}: {e}"))?;
    let t = t.trim();
    if t.is_empty() || t.contains('\n') {
        return Err(format!("--token-file {token_file}: one line expected"));
    }
    Ok(Some(if t.contains(' ') { t.to_string() } else { format!("Bearer {t}") }))
}

/// Send one batch; Err names what failed (never the token).
fn send(target: &Target, batch: &[Line], host: &str, audit: &Path, agent: Option<&ureq::Agent>, auth: Option<&str>, timeout: u64) -> Result<(), String> {
    let to = Some(Duration::from_secs(timeout.max(1)));
    match target {
        Target::SyslogUdp { host: h, port } => {
            let addr = (h.as_str(), *port).to_socket_addrs().map_err(|e| format!("{h}: {e}"))?.next().ok_or(format!("{h}: no address"))?;
            let s = UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).map_err(|e| e.to_string())?;
            for l in batch {
                s.send_to(fwd::syslog_message(l, host).as_bytes(), addr).map_err(|e| format!("line {}: {e}", l.number))?;
            }
            Ok(())
        }
        Target::SyslogTcp { host: h, port } => {
            let addr = (h.as_str(), *port).to_socket_addrs().map_err(|e| format!("{h}: {e}"))?.next().ok_or(format!("{h}: no address"))?;
            let mut s = TcpStream::connect_timeout(&addr, to.unwrap()).map_err(|e| format!("{addr}: {e}"))?;
            s.set_write_timeout(to).map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            for l in batch {
                let m = fwd::syslog_message(l, host);
                // RFC 6587 octet counting
                buf.extend_from_slice(format!("{} {m}", m.len()).as_bytes());
            }
            s.write_all(&buf).map_err(|e| format!("{addr}: {e}"))?;
            s.flush().map_err(|e| e.to_string())
        }
        Target::Http { url } | Target::Otlp { url } => {
            let body = if matches!(target, Target::Otlp { .. }) { fwd::otlp_logs(batch, host) } else { fwd::http_batch(batch, host, audit) };
            let agent = agent.ok_or("no HTTP agent")?;
            let mut req = agent.post(url.as_str()).header("Content-Type", "application/json");
            if let Some(a) = auth {
                req = req.header("Authorization", a);
            }
            let resp = req.send(body.to_string().as_bytes()).map_err(|e| format!("{url}: {e}"))?;
            let status = resp.status().as_u16();
            if (200..300).contains(&status) {
                Ok(())
            } else {
                Err(format!("{url}: the receiver answered {status}"))
            }
        }
    }
}

pub(crate) fn forward_events(env: &Env, a: Args) -> R<u8> {
    let usage = |m: String| {
        eprintln!("aoex safe: send events: {m}");
        Ok(2)
    };
    let target = match Target::parse(&a.target) {
        Ok(t) => t,
        Err(m) => return usage(format!("--target {}: {m}", a.target)),
    };
    let name = if a.name.trim().is_empty() { target.default_name() } else { a.name.trim().to_string() };
    if !fwd::valid_name(&name) {
        return usage(format!("--name {name}: letters, digits, - _ . (not leading), at most 64"));
    }
    if a.batch == 0 || a.batch > 5000 {
        return usage(format!("--batch {}: 1–5000", a.batch));
    }
    let auth = match authorization(&a.token_file) {
        Ok(x) => x,
        Err(m) => return usage(m),
    };
    if auth.is_some() && matches!(target, Target::SyslogUdp { .. } | Target::SyslogTcp { .. }) {
        return usage("--token-file is for an HTTP or OTLP receiver".into());
    }
    let audit = safe_audit::path(&env.ao_data);
    // ONE SENDER PER RECEIVER, from the reading of its cursor to the writing: a second one waits,
    // and goes on from where this one ended
    let _turn = if a.dry {
        None
    } else {
        let at = fwd::cursor_dir(&env.ao_data).join(&name);
        Some(fndn_prim::durable::StoreLock::of_file(&at).map_err(|e| safe_core::SafeError::io(at.display(), e))?)
    };
    let text = match std::fs::read_to_string(&audit) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            eprintln!("aoex safe: send events: {}: {e}", audit.display());
            return Ok(1);
        }
    };
    let all = fwd::lines(&text);
    let cursor = if a.from_start { None } else { fwd::read_cursor(&env.ao_data, &name).map_err(|m| safe_core::SafeError::Io { at: "the forward cursor".into(), message: m })? };
    let pending = match fwd::pending(&all, cursor.as_ref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("aoex safe: send events: {e}; nothing forwarded — `--from-start` sends the audit again from its first line");
            return Ok(1);
        }
    };
    let breaks: Vec<usize> = pending.iter().filter(|l| l.chain_break).map(|l| l.number).collect();
    let after = cursor.as_ref().map(|c| c.line).unwrap_or(0);
    // a line forwarded before, rewritten since: the chain breaks behind the cursor
    let behind: Vec<usize> = all.iter().filter(|l| l.number <= after && l.chain_break).map(|l| l.number).collect();
    let head = all.last().map(|l| l.link.clone()).unwrap_or_default();
    let range = match (pending.first(), pending.last()) {
        (Some(f), Some(l)) => format!("lines {}–{}", f.number, l.number),
        _ => "nothing new".into(),
    };
    let report = |forwarded: usize, sent_to: usize, error: Option<&str>| {
        json!({
            "target": target.shown(),
            "name": name,
            "audit": audit.display().to_string(),
            "dry_run": a.dry,
            "after_line": after,
            "pending": pending.len(),
            "forwarded": forwarded,
            "to_line": sent_to,
            "chain_head": head,
            "chain_breaks": breaks,
            "chain_breaks_forwarded_before": behind,
            "error": error,
        })
    };
    if a.dry {
        if a.json {
            print_json(&report(0, after, None));
        } else {
            println!("DRY RUN: nothing changed — send events: {} event(s) ({range}) to {} (cursor {name}, after line {after}); chain head {head}{}", pending.len(), target.shown(), if breaks.is_empty() { String::new() } else { format!("; chain broken at line(s) {breaks:?}") });
        }
        return Ok(0);
    }
    let host = hostname();
    let agent = match &target {
        Target::Http { .. } | Target::Otlp { .. } => match agent(&a.ca_file, a.timeout) {
            Ok(x) => Some(x),
            Err(m) => return usage(m),
        },
        _ => None,
    };
    let mut forwarded = 0usize;
    let mut last = after;
    let mut failure: Option<String> = None;
    for batch in pending.chunks(a.batch) {
        match send(&target, batch, &host, &audit, agent.as_ref(), auth.as_deref(), a.timeout) {
            Ok(()) => {
                forwarded += batch.len();
                let l = batch.last().expect("a chunk is never empty");
                last = l.number;
                let c = Cursor { target: target.shown(), line: l.number, link: l.link.clone(), at: safe_audit::now_rfc3339(), breaks: fwd::breaks_upto(&all, l.number) };
                if let Err(m) = fwd::write_cursor(&env.ao_data, &name, &c) {
                    failure = Some(format!("the cursor: {m}"));
                    break;
                }
            }
            Err(m) => {
                failure = Some(m);
                break;
            }
        }
    }
    if a.json {
        print_json(&report(forwarded, last, failure.as_deref()));
    } else if pending.is_empty() {
        println!("nothing new to forward to {} (cursor {name} at line {after}); chain head {head}", target.shown());
    } else {
        println!("forwarded {forwarded} of {} event(s) ({range}) to {}; cursor {name} at line {last}; chain head {head}", pending.len(), target.shown());
    }
    if let Some(m) = failure {
        eprintln!("aoex safe: send events: {m} — forwarded up to line {last}; the next forward goes on from there");
        return Ok(1);
    }
    let joined = |v: &[usize]| v.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", ");
    if !breaks.is_empty() {
        eprintln!("aoex safe: send events: the audit's hash chain is broken at line(s) {} — forwarded, each marked chain_break", joined(&breaks));
    }
    if !behind.is_empty() {
        eprintln!("aoex safe: send events: the audit's hash chain is broken at line(s) {}, forwarded before — a line was edited or removed after it was forwarded; the receiver holds the line as it was", joined(&behind));
    }
    Ok(if breaks.is_empty() && behind.is_empty() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;

    fn env() -> (tempfile::TempDir, Env) {
        let d = tempfile::tempdir().unwrap();
        let env = Env { config_dir: d.path().join("cfg"), home: None, ao_data: d.path().join("data") };
        (d, env)
    }

    fn events(env: &Env, n: usize) {
        use safe_core::{AccessContext, AoPrincipal, Channel, Operation, SecretRef};
        for i in 0..n {
            let ctx = AccessContext::new(AoPrincipal::service("ao-wfen"), Channel::Worker, "step").with_job(&format!("run-{i}"), "wfen.step");
            safe_audit::emit(&env.ao_data, safe_audit::Event::of(&SecretRef::parse("safe://bao/kv/app#password").unwrap(), Operation::Get, &ctx).result("ok", "rule 1")).unwrap();
        }
    }

    fn args(target: &str) -> Args {
        Args { target: target.into(), name: String::new(), from_start: false, batch: 2, token_file: String::new(), ca_file: String::new(), timeout: 5, dry: false, json: true }
    }

    #[test]
    fn the_receivers_parse_and_name_their_cursor() {
        assert_eq!(Target::parse("syslog+udp://127.0.0.1:514").unwrap(), Target::SyslogUdp { host: "127.0.0.1".into(), port: 514 });
        assert_eq!(Target::parse("syslog+tcp://[::1]:6514").unwrap(), Target::SyslogTcp { host: "::1".into(), port: 6514 });
        assert_eq!(Target::parse("otlp+http://obsv:4318").unwrap(), Target::Otlp { url: "http://obsv:4318/v1/logs".into() });
        assert_eq!(Target::parse("otlp+https://obsv:4318/custom/logs").unwrap(), Target::Otlp { url: "https://obsv:4318/custom/logs".into() });
        assert_eq!(Target::parse("https://siem.example/hec").unwrap(), Target::Http { url: "https://siem.example/hec".into() });
        for bad in ["siem:514", "syslog+udp://h", "syslog+udp://h:x", "ftp://h:1", "https://u:p@h/x", "https://h/x?token=1", "syslog+tcp://h:1/p"] {
            assert!(Target::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(Target::parse("otlp+http://obsv:4318").unwrap().default_name(), "otlp-obsv-4318");
        assert_eq!(Target::parse("syslog+udp://127.0.0.1:514").unwrap().default_name(), "syslog-udp-127.0.0.1-514");
    }

    #[test]
    fn udp_syslog_gets_every_line_once_and_the_cursor_goes_on() {
        // tests: send events
        let (_d, env) = env();
        events(&env, 3);
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let t = format!("syslog+udp://127.0.0.1:{}", rx.local_addr().unwrap().port());
        assert_eq!(forward_events(&env, args(&t)).unwrap(), 0);
        let mut got = Vec::new();
        let mut buf = [0u8; 8192];
        for _ in 0..3 {
            let n = rx.recv(&mut buf).unwrap();
            got.push(String::from_utf8_lossy(&buf[..n]).to_string());
        }
        assert!(got.iter().all(|m| m.starts_with("<86>1 ") && m.contains("ao-safe")), "{got:?}");
        assert!(got[2].contains("\"line\":3"));
        // nothing new: nothing sent
        assert_eq!(forward_events(&env, args(&t)).unwrap(), 0);
        events(&env, 1);
        assert_eq!(forward_events(&env, args(&t)).unwrap(), 0);
        let n = rx.recv(&mut buf).unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("\"line\":4"));
        // the last forwarded line rewritten: refused until --from-start
        let f = safe_audit::path(&env.ao_data);
        let mut text = std::fs::read_to_string(&f).unwrap();
        let at = text.rfind("run-0").unwrap();
        text.replace_range(at..at + 5, "run-Z");
        std::fs::write(&f, &text).unwrap();
        assert_eq!(forward_events(&env, args(&t)).unwrap(), 1);
        let mut a = args(&t);
        a.from_start = true;
        assert_eq!(forward_events(&env, a).unwrap(), 0, "the last line rewritten breaks no link after it");
        for _ in 0..4 {
            rx.recv(&mut buf).unwrap();
        }
        // a line before the cursor rewritten: the chain breaks behind it — reported
        std::fs::write(&f, text.replacen("run-1", "run-Y", 1)).unwrap();
        assert_eq!(forward_events(&env, args(&t)).unwrap(), 1, "the chain is broken behind the cursor");
    }

    // tests: send events
    #[test]
    fn a_second_sender_waits_and_goes_on_where_the_first_ended() {
        let (_d, env) = env();
        events(&env, 3);
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_nonblocking(true).unwrap();
        let t = format!("syslog+udp://127.0.0.1:{}", rx.local_addr().unwrap().port());
        // what the first one leaves, made once under another name
        let mut first = args(&t);
        first.name = "first".into();
        assert_eq!(forward_events(&env, first).unwrap(), 0);
        let mut buf = [0u8; 8192];
        while rx.recv(&mut buf).is_ok() {}
        // the first is at work: this test holds its lock
        let turn = fndn_prim::durable::StoreLock::of_file(&fwd::cursor_dir(&env.ao_data).join("siem")).unwrap();
        let (tx, ended) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut second = args(&t);
                second.name = "siem".into();
                tx.send(forward_events(&env, second).unwrap()).unwrap();
            });
            // one that does not wait has ended long before
            let early = ended.recv_timeout(Duration::from_secs(1));
            let c = fwd::read_cursor(&env.ao_data, "first").unwrap().unwrap();
            fwd::write_cursor(&env.ao_data, "siem", &c).unwrap();
            drop(turn);
            assert!(early.is_err(), "the second sender did not wait");
            assert_eq!(ended.recv().unwrap(), 0);
        });
        assert!(rx.recv(&mut buf).is_err(), "an event was sent twice");
    }

    #[test]
    fn tcp_syslog_is_octet_counted() {
        let (_d, env) = env();
        events(&env, 2);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let t = format!("syslog+tcp://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut all = String::new();
            s.read_to_string(&mut all).unwrap();
            all
        });
        let mut a = args(&t);
        a.batch = 10;
        assert_eq!(forward_events(&env, a).unwrap(), 0);
        let all = h.join().unwrap();
        let (len, rest) = all.split_once(' ').unwrap();
        let len: usize = len.parse().unwrap();
        assert!(rest[..len].starts_with("<86>1 ") && rest[len..].split_once(' ').unwrap().1.starts_with("<86>1 "), "{all}");
    }

    /// A one-shot HTTP receiver: answers `status` to each of `n` requests, returns the bodies and headers.
    fn http_receiver(n: usize, status: u16) -> (u16, std::thread::JoinHandle<Vec<(String, String)>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let mut out = Vec::new();
            for _ in 0..n {
                let (s, _) = l.accept().unwrap();
                let mut r = BufReader::new(s);
                let mut head = String::new();
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    r.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                    head.push_str(&line);
                }
                let mut body = vec![0u8; len];
                r.read_exact(&mut body).unwrap();
                let mut s = r.into_inner();
                write!(s, "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                out.push((head, String::from_utf8(body).unwrap()));
            }
            out
        });
        (port, h)
    }

    #[test]
    fn otlp_and_http_receivers_get_batches_with_the_chain_head() {
        // tests: send events
        let (d, env) = env();
        events(&env, 3);
        let (port, h) = http_receiver(2, 200);
        let tok = d.path().join("tok");
        std::fs::write(&tok, "s3cr3t-token\n").unwrap();
        let mut a = args(&format!("otlp+http://127.0.0.1:{port}"));
        a.token_file = tok.display().to_string();
        assert_eq!(forward_events(&env, a).unwrap(), 0);
        let got = h.join().unwrap();
        assert_eq!(got.len(), 2, "3 events in batches of 2");
        assert!(got[0].0.starts_with("POST /v1/logs ") && got[0].0.contains("Bearer s3cr3t-token"), "{}", got[0].0);
        let v: serde_json::Value = serde_json::from_str(&got[1].1).unwrap();
        assert_eq!(v["resourceLogs"][0]["scopeLogs"][0]["logRecords"].as_array().unwrap().len(), 1);
        // an HTTP receiver that refuses: exit 1, the cursor stays
        events(&env, 1);
        let (port, h) = http_receiver(1, 503);
        let mut a = args(&format!("http://127.0.0.1:{port}/audit"));
        a.name = "siem".into();
        a.from_start = true;
        assert_eq!(forward_events(&env, a).unwrap(), 1);
        h.join().unwrap();
        assert_eq!(fwd::read_cursor(&env.ao_data, "siem").unwrap(), None);
        let (port, h) = http_receiver(1, 200);
        let mut a = args(&format!("http://127.0.0.1:{port}/audit"));
        a.name = "siem".into();
        a.batch = 100;
        assert_eq!(forward_events(&env, a).unwrap(), 0);
        let got = h.join().unwrap();
        let v: serde_json::Value = serde_json::from_str(&got[0].1).unwrap();
        assert_eq!((v["from_line"].as_u64(), v["to_line"].as_u64(), v["chain_whole"].as_bool()), (Some(1), Some(4), Some(true)));
        assert_eq!(fwd::read_cursor(&env.ao_data, "siem").unwrap().unwrap().line, 4);
    }

    #[test]
    fn a_dry_run_sends_nothing_and_moves_no_cursor_and_usage_is_refused() {
        let (_d, env) = env();
        events(&env, 2);
        let mut a = args("syslog+udp://127.0.0.1:9");
        a.dry = true;
        assert_eq!(forward_events(&env, a).unwrap(), 0);
        assert!(!fwd::cursor_dir(&env.ao_data).exists());
        assert_eq!(forward_events(&env, args("ftp://x:1")).unwrap(), 2);
        let mut a = args("syslog+udp://127.0.0.1:9");
        a.name = "../x".into();
        assert_eq!(forward_events(&env, a).unwrap(), 2);
        let mut a = args("syslog+udp://127.0.0.1:9");
        a.batch = 0;
        assert_eq!(forward_events(&env, a).unwrap(), 2);
    }
}
