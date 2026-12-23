//! WHERE A FOUND SECRET LEADS — what `aoex safe trace secret` asks of an
//! OpenBao, and nothing more:
//!
//! * [`BaoBackend::hashed_fields`]: the fields of one KV v2 secret, each
//!   HASHED INSIDE THE DRIVER by the caller's keyed hash — the answer is
//!   scrubbed when it is dropped, a value never leaves this function; what
//!   leaves is the field's name and 32 bytes that say nothing without the
//!   key of the run;
//! * [`BaoBackend::lookup_found_token`]: a token FOUND in a file, asked of
//!   this backend with `auth/token/lookup-self` — the token is its own
//!   login for that one question, goes to the members this backend is
//!   configured with and nowhere else (the configuration refuses clear text
//!   off the loopback), and what leaves is what the store says of it: its
//!   policies, its time to live, its display name. Never the token, never
//!   its accessor.

use serde_json::Value;

use safe_core::{Result, SafeError, Secret, SecretRef};

use crate::{BaoBackend, Target};

/// What the store says of a token — no token, no accessor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TokenFacts {
    pub display_name: String,
    pub policies: Vec<String>,
    /// seconds left; 0 = it never ends
    pub ttl: u64,
    /// RFC 3339, empty = it never ends
    pub expire_time: String,
    pub renewable: bool,
    pub orphan: bool,
    /// `service` or `batch`
    pub kind: String,
}

impl TokenFacts {
    /// Does it hold the policy `root`?
    pub fn root(&self) -> bool {
        self.policies.iter().any(|p| p == "root")
    }
}

/// The answer to the lookup of a found token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// the store knows the token: it opens the store with these facts
    Alive(TokenFacts),
    /// the store refuses the token (HTTP 403): revoked, expired, or of
    /// another store — it opens nothing HERE
    NotAlive,
    /// no answer: the reason (a sealed store, no member reached, …)
    Failed(String),
}

/// The facts of a `lookup-self` answer; `None`: no `data` in it.
pub fn facts_of(v: &Value) -> Option<TokenFacts> {
    let d = v.get("data")?.as_object()?;
    let text = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let flag = |k: &str| d.get(k).and_then(Value::as_bool).unwrap_or(false);
    Some(TokenFacts {
        display_name: text("display_name"),
        policies: d.get("policies").and_then(Value::as_array).map(|p| p.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default(),
        ttl: d.get("ttl").and_then(Value::as_u64).unwrap_or(0),
        expire_time: text("expire_time"),
        renewable: flag("renewable"),
        orphan: flag("orphan"),
        kind: text("type"),
    })
}

impl BaoBackend {
    /// The fields of a KV v2 secret, each as `hash(value)` — the value is
    /// hashed here and wiped with the answer. A text field is hashed as its
    /// bytes, any other (a number, a flag, a structure) as its JSON text,
    /// as `get` hands it out. No such secret: `NotFound`.
    pub fn hashed_fields(&self, r: &SecretRef, hash: &dyn Fn(&[u8]) -> [u8; 32]) -> Result<Vec<(String, [u8; 32])>> {
        let Target::Kv { mount, path } = self.target(r)? else {
            return Err(SafeError::NotSupported { backend: self.id.clone(), kind: "bao".into(), operation: "probe".into(), detail: "a database credential is made per request: it has no kept value to compare".into() });
        };
        let (a, _) = self.kv_read(mount, path, None, r)?.ok_or_else(|| SafeError::NotFound { reference: r.canonical(), backend: self.id.clone() })?;
        let mut out = Vec::new();
        if let Some(fields) = a.0["data"]["data"].as_object() {
            for (name, v) in fields {
                match v {
                    Value::Null => {}
                    Value::String(s) => out.push((name.clone(), hash(s.as_bytes()))),
                    other => {
                        let text = zeroize::Zeroizing::new(serde_json::to_vec(other).unwrap_or_default());
                        out.push((name.clone(), hash(&text)));
                    }
                }
            }
        }
        Ok(out)
    }

    /// Ask this backend what a FOUND token is (`auth/token/lookup-self`,
    /// the token as its own login). The answer names the token itself: only
    /// the facts leave this function, the answer is wiped.
    pub fn lookup_found_token(&self, token: &Secret) -> Lookup {
        let Some(text) = token.expose_str().map(str::trim).filter(|t| !t.is_empty() && !t.contains(char::is_whitespace)) else {
            return Lookup::Failed("the value is no token (not one word of text)".into());
        };
        match self.send("GET", "auth/token/lookup-self", None, Some(text)) {
            Err(e) => Lookup::Failed(e.to_string()),
            Ok((403, _)) => Lookup::NotAlive,
            Ok((status, bytes)) if status >= 400 => {
                let said = crate::errors_of(&bytes);
                Lookup::Failed(format!("lookup-self: HTTP {status}{}", if said.is_empty() { String::new() } else { format!(" — {said}") }))
            }
            Ok((_, bytes)) => match self.parse(&bytes, "lookup-self") {
                Ok(a) => facts_of(&a.0).map(Lookup::Alive).unwrap_or_else(|| Lookup::Failed("lookup-self: the answer names no token data".into())),
                Err(e) => Lookup::Failed(e.to_string()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // tests: trace secret
    #[test]
    fn the_facts_of_a_lookup_hold_no_token_and_no_accessor() {
        // the shape of OpenBao 2.x `auth/token/lookup-self`
        let v = json!({ "data": { "accessor": "acc-found-1", "id": "hvs.found-token-text", "display_name": "token-ci", "policies": ["ao", "default"], "ttl": 3540, "expire_time": "2027-01-01T00:00:00Z", "renewable": true, "orphan": false, "type": "service", "creation_time": 1797000000 } });
        let f = facts_of(&v).unwrap();
        assert_eq!((f.display_name.as_str(), f.ttl, f.expire_time.as_str(), f.renewable, f.orphan, f.kind.as_str()), ("token-ci", 3540, "2027-01-01T00:00:00Z", true, false, "service"));
        assert_eq!(f.policies, ["ao", "default"]);
        assert!(!f.root());
        let shown = format!("{f:?}");
        assert!(!shown.contains("hvs.found-token-text") && !shown.contains("acc-found-1"), "{shown}");
        // a root token: no end
        let r = facts_of(&json!({ "data": { "policies": ["root"], "ttl": 0, "expire_time": null, "display_name": "root" } })).unwrap();
        assert!(r.root() && r.ttl == 0 && r.expire_time.is_empty());
        assert_eq!(facts_of(&json!({ "errors": ["permission denied"] })), None);
    }
}
