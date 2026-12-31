//! # Forwarding the audit to a SIEM — the lines, their chain, the cursor
//!
//! `aoex safe send events` sends the family's audit
//! (`$AO_DATA/state/safe/audit.jsonl`) to a receiver: syslog (RFC 5424 over
//! UDP or TCP), an HTTP endpoint (one JSON document per batch) or an
//! OpenTelemetry collector (OTLP/HTTP logs, JSON) — obsv's collector first.
//! This module is what is sent and from where on; the sockets are the
//! command's.
//!
//! - EVERY LINE CARRIES ITS PLACE IN THE CHAIN: its line number, the link of
//!   the line before (`prev`, as written) and its own link (the SHA-256 the
//!   next line names). A receiver that keeps the last link it got checks the
//!   next batch against it — a line removed or rewritten between two
//!   forwards shows as a gap; a batch names the chain's head after it.
//! - A BROKEN LINE IS FORWARDED, MARKED (`chain_break`): the SIEM is the
//!   place an edited audit must show up, never a place it is hidden from.
//! - THE CURSOR (`$AO_DATA/state/safe/forward/<name>.json`): the last line
//!   forwarded and its link. The next forward starts after it — after it
//!   checked that the line is still there with the same link; a rewritten
//!   audit is refused until `--from-start`.
//! - Never a value: the audit holds none (the [`crate::Event`] has no field
//!   for one).

use std::path::{Path, PathBuf};

use fndn_prim::journal::Chain;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::Event;

/// One line of the audit, ready to forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// its line number in the file (1-based)
    pub number: usize,
    /// the line as written
    pub text: String,
    /// its own link: what the next line's `prev` must be
    pub link: String,
    /// the event (None: the line does not parse)
    pub event: Option<Event>,
    /// its `prev` is not the link of the line before, or it does not parse
    pub chain_break: bool,
}

/// Where a forward to one receiver stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Cursor {
    /// the receiver, as shown (no user, no query)
    pub target: String,
    /// the last line forwarded (0: none yet)
    pub line: usize,
    /// that line's link
    pub link: String,
    /// lines up to it whose chain was broken when they were forwarded (a
    /// line rewritten before the cursor breaks the chain at the next line)
    #[serde(default)]
    pub breaks: usize,
    /// when it was forwarded (RFC 3339)
    pub at: String,
}

/// The link a line makes (the SHA-256 the next line names as `prev`).
pub fn link_of(line: &str) -> String {
    Chain::SAFE.link_of(line)
}

/// Every non-empty line of an audit's text with its link and whether the
/// chain holds at it.
pub fn lines(text: &str) -> Vec<Line> {
    let mut out = Vec::new();
    let mut prev_link: Option<String> = None;
    for (i, l) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        let event = serde_json::from_str::<Event>(l).ok();
        let want = prev_link.clone().unwrap_or_else(|| Chain::SAFE.genesis_link());
        let chain_break = event.as_ref().is_none_or(|e| e.prev != want);
        let link = link_of(l);
        prev_link = Some(link.clone());
        out.push(Line { number: i + 1, text: l.to_string(), link, event, chain_break });
    }
    out
}

/// Why a forward cannot go on from its cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorError {
    /// the cursor's line is gone (the audit is shorter)
    Gone { line: usize, lines: usize },
    /// the cursor's line is there with another link (rewritten)
    Rewritten { line: usize },
}

impl std::fmt::Display for CursorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CursorError::Gone { line, lines } => write!(f, "the audit has {lines} line(s), the last forwarded was line {line} — lines were removed"),
            CursorError::Rewritten { line } => write!(f, "line {line}, forwarded already, is not the line that was forwarded — the audit was rewritten"),
        }
    }
}

/// The lines after the cursor — after checking that the cursor's line is
/// still the one forwarded.
pub fn pending<'a>(all: &'a [Line], cursor: Option<&Cursor>) -> Result<&'a [Line], CursorError> {
    let Some(c) = cursor.filter(|c| c.line > 0) else { return Ok(all) };
    let Some(pos) = all.iter().position(|l| l.number == c.line) else {
        return Err(CursorError::Gone { line: c.line, lines: all.last().map(|l| l.number).unwrap_or(0) });
    };
    if all[pos].link != c.link {
        return Err(CursorError::Rewritten { line: c.line });
    }
    if breaks_upto(all, c.line) > c.breaks {
        let first = all[..=pos].iter().find(|l| l.chain_break).map_or(c.line, |l| l.number);
        return Err(CursorError::Rewritten { line: first });
    }
    Ok(&all[pos + 1..])
}

/// How many lines up to `line` (its number, inclusive) break the chain.
pub fn breaks_upto(all: &[Line], line: usize) -> usize {
    all.iter().take_while(|l| l.number <= line).filter(|l| l.chain_break).count()
}

/// Where the cursors are.
pub fn cursor_dir(ao_data: &Path) -> PathBuf {
    ao_data.join("state").join("safe").join("forward")
}

/// A cursor's name: letters, digits, `-`, `_` and `.` (not leading).
pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && !n.starts_with('.') && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// The cursor of a receiver (None: never forwarded).
pub fn read_cursor(ao_data: &Path, name: &str) -> Result<Option<Cursor>, String> {
    let p = cursor_dir(ao_data).join(format!("{name}.json"));
    match std::fs::read_to_string(&p) {
        Ok(t) => serde_json::from_str(&t).map(Some).map_err(|e| format!("{}: {e}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// Write a cursor (atomically: a temporary file renamed).
pub fn write_cursor(ao_data: &Path, name: &str, c: &Cursor) -> Result<(), String> {
    let d = cursor_dir(ao_data);
    std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    let p = d.join(format!("{name}.json"));
    let tmp = d.join(format!(".{name}.json.{}", std::process::id()));
    let text = serde_json::to_string_pretty(c).map_err(|e| e.to_string())?;
    let mut f = std::fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::io::Write::write_all(&mut f, format!("{text}\n").as_bytes()).and_then(|()| f.sync_all()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))
}

/// The severity of an event, as syslog numbers it: warning for what a SIEM
/// should look at (refused, denied, failed, the left lease, a broken line),
/// notice for a change, info for the rest.
pub fn severity(l: &Line) -> u8 {
    if l.chain_break {
        return 4;
    }
    match l.event.as_ref().map(|e| e.result.as_str()).unwrap_or("") {
        "denied" | "refused" | "failed" | "unrevoked" | "invalid" => 4,
        _ if l.event.as_ref().is_some_and(|e| e.break_glass) => 4,
        "ok" if l.event.as_ref().is_some_and(|e| !matches!(e.operation.as_str(), "probe" | "list" | "versions" | "get")) => 5,
        _ => 6,
    }
}

/// The JSON a receiver gets for one line: the event, its place in the chain.
pub fn line_json(l: &Line) -> Value {
    json!({
        "line": l.number,
        "link": l.link,
        "chain_break": l.chain_break,
        "event": l.event.as_ref().map(|e| serde_json::to_value(e).unwrap_or(Value::Null)).unwrap_or(Value::Null),
    })
}

/// RFC 5424: one syslog message per line — facility authpriv (10), the
/// severity of [`severity`], APP-NAME `ao-safe`, MSGID `audit`, no
/// structured data, the MSG the line's JSON.
pub fn syslog_message(l: &Line, host: &str) -> String {
    let pri = 10 * 8 + u32::from(severity(l));
    let ts = l.event.as_ref().map(|e| e.ts.as_str()).filter(|t| !t.is_empty()).unwrap_or("-");
    let host = if host.is_empty() { "-" } else { host };
    format!("<{pri}>1 {ts} {host} ao-safe {} audit - {}", std::process::id(), line_json(l))
}

/// One HTTP batch: the lines, the chain's head after them, whether the
/// chain held across them.
pub fn http_batch(batch: &[Line], host: &str, audit: &Path) -> Value {
    json!({
        "source": "ao-safe",
        "host": host,
        "audit": audit.display().to_string(),
        "from_line": batch.first().map(|l| l.number).unwrap_or(0),
        "to_line": batch.last().map(|l| l.number).unwrap_or(0),
        "chain_head": batch.last().map(|l| l.link.clone()).unwrap_or_default(),
        "chain_whole": batch.iter().all(|l| !l.chain_break),
        "events": batch.iter().map(line_json).collect::<Vec<_>>(),
    })
}

fn attr(key: &str, v: impl Into<Value>) -> Value {
    let v: Value = v.into();
    let value = match v {
        Value::Bool(b) => json!({ "boolValue": b }),
        Value::Number(n) => json!({ "intValue": n.to_string() }),
        other => json!({ "stringValue": other.as_str().map(str::to_string).unwrap_or_else(|| other.to_string()) }),
    };
    json!({ "key": key, "value": value })
}

/// One OTLP/HTTP logs request (JSON encoding of
/// `ExportLogsServiceRequest`): resource `service.name` ao-safe, scope
/// `ao.safe.audit`, a log record per line — its time the event's, its body
/// the event's JSON, its attributes the fields a SIEM filters by and the
/// line's place in the chain.
pub fn otlp_logs(batch: &[Line], host: &str) -> Value {
    let records: Vec<Value> = batch
        .iter()
        .map(|l| {
            let sev = severity(l);
            let (num, text) = match sev {
                4 => (13, "WARN"),
                5 => (10, "INFO"),
                _ => (9, "INFO"),
            };
            let nanos = l.event.as_ref().and_then(|e| fndn_prim::time::parse_rfc3339(&e.ts).ok()).map(|s| (s as i128 * 1_000_000_000).to_string()).unwrap_or_else(|| "0".into());
            let mut attrs = vec![attr("ao.safe.line", l.number as u64), attr("ao.safe.link", l.link.clone()), attr("ao.safe.chain_break", l.chain_break)];
            if let Some(e) = &l.event {
                attrs.push(attr("ao.safe.prev", e.prev.clone()));
                for (k, v) in [("reference", &e.reference), ("operation", &e.operation), ("result", &e.result), ("principal", &e.principal), ("backend", &e.backend), ("channel", &e.channel), ("job", &e.job), ("ticket", &e.ticket), ("tenant", &e.tenant)] {
                    if !v.is_empty() {
                        attrs.push(attr(&format!("ao.safe.{k}"), v.clone()));
                    }
                }
                if e.break_glass {
                    attrs.push(attr("ao.safe.break_glass", true));
                }
            }
            json!({
                "timeUnixNano": nanos,
                "severityNumber": num,
                "severityText": text,
                "body": { "stringValue": l.event.as_ref().map(|e| serde_json::to_string(e).unwrap_or_default()).unwrap_or_else(|| l.text.clone()) },
                "attributes": attrs,
            })
        })
        .collect();
    json!({
        "resourceLogs": [{
            "resource": { "attributes": [attr("service.name", "ao-safe"), attr("host.name", host.to_string())] },
            "scopeLogs": [{ "scope": { "name": "ao.safe.audit" }, "logRecords": records }],
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use safe_core::{AccessContext, AoPrincipal, Channel, Operation, SecretRef};

    fn audit(n: usize) -> (tempfile::TempDir, String) {
        let d = tempfile::tempdir().unwrap();
        for i in 0..n {
            let ctx = AccessContext::new(AoPrincipal::service("ao-prot-worker"), Channel::Worker, "nightly").with_job(&format!("run-{i}"), "prot.backup");
            let op = if i == 1 { Operation::Store } else { Operation::Get };
            let ev = Event::of(&SecretRef::parse("safe://bao/kv/app#password").unwrap(), op, &ctx).result(if i == 2 { "denied" } else { "ok" }, "rule 1");
            crate::emit(d.path(), ev).unwrap();
        }
        let t = std::fs::read_to_string(crate::path(d.path())).unwrap();
        (d, t)
    }

    #[test]
    fn every_line_knows_its_link_and_the_chain_holds() {
        let (_d, t) = audit(3);
        let ls = lines(&t);
        assert_eq!(ls.len(), 3);
        assert!(ls.iter().all(|l| !l.chain_break));
        assert_eq!(ls[1].event.as_ref().unwrap().prev, ls[0].link);
        assert_eq!(ls[2].event.as_ref().unwrap().prev, ls[1].link);
        assert_eq!(ls.iter().map(|l| l.number).collect::<Vec<_>>(), vec![1, 2, 3]);
    }

    #[test]
    fn an_edited_line_is_kept_and_marked() {
        let (_d, t) = audit(3);
        let edited = t.replacen("nightly", "nightlz", 1);
        let ls = lines(&edited);
        assert_eq!(ls.len(), 3, "never dropped");
        assert_eq!(ls.iter().map(|l| l.chain_break).collect::<Vec<_>>(), vec![false, true, false], "the line after the edited one breaks");
        assert_eq!(severity(&ls[1]), 4);
    }

    #[test]
    fn the_cursor_goes_on_after_its_line_and_refuses_a_rewritten_audit() {
        let (d, t) = audit(4);
        let ls = lines(&t);
        assert_eq!(pending(&ls, None).unwrap().len(), 4);
        let c = Cursor { target: "syslog+udp://127.0.0.1:514".into(), line: 2, link: ls[1].link.clone(), at: String::new(), breaks: 0 };
        write_cursor(d.path(), "siem", &c).unwrap();
        let back = read_cursor(d.path(), "siem").unwrap().unwrap();
        assert_eq!(back, c);
        assert_eq!(pending(&ls, Some(&back)).unwrap().iter().map(|l| l.number).collect::<Vec<_>>(), vec![3, 4]);
        // the same line number with another text: rewritten
        let rewritten = lines(&t.replacen("run-1", "run-X", 1));
        assert_eq!(pending(&rewritten, Some(&back)), Err(CursorError::Rewritten { line: 2 }));
        // a line before the cursor rewritten: the cursor's line is the same, the chain breaks at it
        let first: Vec<&str> = t.lines().collect();
        let earlier = lines(&format!("{}\n{}\n", first[0].replacen("run-0", "run-X", 1), first[1..].join("\n")));
        assert_eq!(earlier[1].link, ls[1].link);
        assert_eq!(pending(&earlier, Some(&back)), Err(CursorError::Rewritten { line: 2 }));
        // a break that was there when the lines were forwarded does not stop the next forward
        let known = Cursor { breaks: breaks_upto(&earlier, 2), ..back.clone() };
        assert_eq!(pending(&earlier, Some(&known)).unwrap().len(), 2);
        // the audit cut short
        let short = lines(t.lines().next().unwrap());
        assert_eq!(pending(&short, Some(&back)), Err(CursorError::Gone { line: 2, lines: 1 }));
        assert_eq!(read_cursor(d.path(), "other").unwrap(), None);
        assert!(valid_name("obsv-otlp") && !valid_name("../x") && !valid_name(".x") && !valid_name(""));
    }

    #[test]
    fn syslog_http_and_otlp_carry_the_event_and_its_place_in_the_chain() {
        let (d, t) = audit(3);
        let ls = lines(&t);
        let m = syslog_message(&ls[2], "ao01");
        assert!(m.starts_with("<84>1 "), "authpriv.warning for a denied access: {m}");
        assert!(m.contains(" ao01 ao-safe ") && m.contains(" audit - {"), "{m}");
        assert_eq!(severity(&ls[0]), 6, "a read: info");
        assert_eq!(severity(&ls[1]), 5, "a store: notice");
        let msg: Value = serde_json::from_str(m.split_once(" audit - ").unwrap().1).unwrap();
        assert_eq!(msg["line"], 3);
        assert_eq!(msg["event"]["prev"], ls[1].link);
        assert_eq!(msg["event"]["reference"], "safe://bao/kv/app#password");
        let b = http_batch(&ls[1..], "ao01", &crate::path(d.path()));
        assert_eq!((b["from_line"].as_u64(), b["to_line"].as_u64()), (Some(2), Some(3)));
        assert_eq!(b["chain_head"], ls[2].link);
        assert_eq!(b["chain_whole"], true);
        let o = otlp_logs(&ls, "ao01");
        let recs = &o["resourceLogs"][0]["scopeLogs"][0]["logRecords"];
        assert_eq!(recs.as_array().unwrap().len(), 3);
        assert_eq!(recs[2]["severityText"], "WARN");
        assert!(recs[0]["timeUnixNano"].as_str().unwrap().len() >= 19);
        let attrs = recs[1]["attributes"].as_array().unwrap();
        let get = |k: &str| attrs.iter().find(|a| a["key"] == k).map(|a| a["value"].clone());
        assert_eq!(get("ao.safe.line"), Some(json!({"intValue": "2"})));
        assert_eq!(get("ao.safe.prev"), Some(json!({"stringValue": ls[0].link})));
        assert_eq!(get("ao.safe.operation"), Some(json!({"stringValue": "store"})));
        assert_eq!(o["resourceLogs"][0]["resource"]["attributes"][0]["value"]["stringValue"], "ao-safe");
    }
}
