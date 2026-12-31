//! THE OTHER NODES a key version is asked about before it goes: each node
//! has its own ledger of the files that hold data keys, so `end key` and
//! `delete key` ask every node of `safe.keys.nodes` for its own — `aoex safe
//! show key --output json` there, over ssh (a key, never a password). A node
//! that does not answer, or answers without its holders, holds the version:
//! what it has is not known.

use std::path::{Path, PathBuf};

use safe_core::{KeyRef, KeyVersion};
use serde::{Deserialize, Serialize};

pub(crate) const NODES: &str = "safe.keys.nodes";

/// A file that holds a data key of the key asked for.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Holder {
    pub file: PathBuf,
    /// the version its data key is wrapped under; none: `unread` says why
    #[serde(default)]
    pub version: Option<KeyVersion>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unread: String,
    /// the legal holds that stand over it
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holds: Vec<String>,
}

/// The holders of `k` among the files of this node's ledger.
pub(crate) fn holders_here<'a>(k: &KeyRef, files: impl Iterator<Item = &'a PathBuf>) -> Vec<Holder> {
    files
        .map(|f| {
            let (version, unread) = match safe_keys::read_holder(f) {
                Ok(w) if w.kek == *k => (Some(w.version), String::new()),
                Ok(w) => (None, format!("it holds a data key of {}", w.kek)),
                Err(e) => (None, e.to_string()),
            };
            Holder { file: f.clone(), version, unread, holds: crate::keys::standing_holds(f) }
        })
        .collect()
}

/// What `show key --output json` says of this node.
#[derive(Deserialize)]
struct Shown {
    key: String,
    node: Option<String>,
    wrapped: Option<Vec<Holder>>,
}

fn short(n: &str) -> &str {
    n.split('.').next().unwrap_or(n)
}

/// THE NODES of the setting without this one: the same list may stand on
/// every node. A word that is no node name is an error, never skipped.
pub(crate) fn others(list: &str, me: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for n in list.split([',', ' ']).map(str::trim).filter(|n| !n.is_empty()) {
        if !n.starts_with(|c: char| c.is_ascii_alphanumeric()) || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
            return Err(format!("{NODES}: `{n}` is no node name"));
        }
        if !short(n).eq_ignore_ascii_case(short(me)) && !out.iter().any(|o| o == n) {
            out.push(n.to_string());
        }
    }
    Ok(out)
}

/// What a node's answer says; it must be the answer of `node`, for `k`.
fn holders_in(answer: &str, node: &str, k: &KeyRef) -> Result<Vec<Holder>, String> {
    let at = answer.find("{\n").or_else(|| answer.find('{')).ok_or("it gave no answer (is safe installed there?)")?;
    let s: Shown = serde_json::Deserializer::from_str(&answer[at..]).into_iter().next().ok_or("it gave no answer")?.map_err(|e| format!("its answer does not read: {e}"))?;
    match (&s.node, s.wrapped) {
        (Some(n), Some(w)) if short(n).eq_ignore_ascii_case(short(node)) && s.key == k.canonical() => Ok(w),
        (Some(n), Some(_)) => Err(format!("the answer is of the node `{n}` for {}", s.key)),
        _ => Err("its answer does not name its holders with their versions — the family safe there is older".into()),
    }
}

/// ASKS one node (`ssh`: the program, or a stand-in).
fn ask(ssh: &Path, node: &str, k: &KeyRef) -> Result<Vec<Holder>, String> {
    // the far side's shell reads the words: the reference is one of them
    let key = format!("'{}'", k.canonical().replace('\'', r"'\''"));
    let o = std::process::Command::new(ssh)
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=8", node, "aoex", "safe", "show", "key", "--key", &key, "--output", "json"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("{}: {e}", ssh.display()))?;
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr);
        return Err(err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("it ended with an error and said nothing").trim().to_string());
    }
    holders_in(&String::from_utf8_lossy(&o.stdout), node, k)
}

/// Every node's holders, or why they are not known; all are asked at once.
pub(crate) fn ask_all(nodes: &[String], k: &KeyRef) -> Vec<(String, Result<Vec<Holder>, String>)> {
    std::thread::scope(|s| {
        let asked: Vec<_> = nodes.iter().map(|n| (n, s.spawn(move || ask(Path::new("ssh"), n, k)))).collect();
        asked.into_iter().map(|(n, t)| (n.clone(), t.join().unwrap_or_else(|_| Err("asking it failed".into())))).collect()
    })
}

/// WHY the versions `gone` names may not go, one line each: a node not asked,
/// a holder that cannot be read. With `lost`, a holder that would lose its
/// data counts as well (an end); without, only one under a legal hold (a deletion).
pub(crate) fn against(answers: &[(String, Result<Vec<Holder>, String>)], gone: &dyn Fn(KeyVersion) -> bool, lost: bool) -> Vec<String> {
    let mut out = Vec::new();
    for (n, a) in answers {
        let hs = match a {
            Ok(hs) => hs,
            Err(e) => {
                out.push(format!("node {n}: what it holds is not known: {e}"));
                continue;
            }
        };
        for h in hs {
            match h.version {
                None => out.push(format!("node {n}: {} cannot be read: {}", h.file.display(), h.unread)),
                Some(v) if gone(v) && lost => out.push(format!("node {n}: {} is wrapped under version {} — `aoex safe end key` there wraps it anew", h.file.display(), v.0)),
                Some(v) if gone(v) && !h.holds.is_empty() => out.push(format!("node {n}: {} is under legal hold: {}", h.file.display(), h.holds.join("; "))),
                Some(_) => {}
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k() -> KeyRef {
        KeyRef::parse("safe://bao/kek/acme/a").unwrap()
    }

    // tests: end key, delete key
    #[test]
    fn the_nodes_asked_are_the_others_and_every_word_is_a_node() {
        assert_eq!(others("n1, n2.example.net n3,n2.example.net", "N1.example.net").unwrap(), ["n2.example.net", "n3"]);
        assert!(others("", "n1").unwrap().is_empty());
        for bad in ["-oProxyCommand=x", "a@b", "n2;id", "$(id)"] {
            assert!(others(bad, "n1").unwrap_err().contains("is no node name"), "{bad}");
        }
    }

    // tests: end key, delete key
    #[test]
    fn an_answer_counts_only_from_its_node_for_the_key_and_with_versions() {
        let a = |node: &str, more: &str| format!("a banner\n{{\n \"key\": \"safe://bao/kek/acme/a\", \"node\": \"{node}\"{more}\n}}\n");
        let w = ", \"wrapped\": [{\"file\": \"/d/a.key\", \"version\": 1}]";
        assert_eq!(holders_in(&a("n2", w), "n2.example.net", &k()).unwrap()[0].version, Some(KeyVersion(1)));
        assert!(holders_in(&a("n1", w), "n2", &k()).unwrap_err().contains("of the node `n1`"));
        assert!(holders_in(&a("n2", ""), "n2", &k()).unwrap_err().contains("older"), "a node that cannot say it is no node without holders");
        assert!(holders_in(&a("n2", w), "n2", &KeyRef::parse("safe://bao/kek/acme/b").unwrap()).is_err());
        assert!(holders_in("", "n2", &k()).is_err());
    }
}
