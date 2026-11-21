//! WHO ASKS, IN WHICH JOB, WHY: the context of every access — what the
//! policy decides on and the audit records.

use std::fmt;

/// The assurance of the principal's authentication (NIST SP 800-63B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Assurance {
    Aal1,
    Aal2,
    Aal3,
}

impl Assurance {
    pub fn parse(s: &str) -> Option<Assurance> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aal1" | "1" => Some(Assurance::Aal1),
            "aal2" | "2" => Some(Assurance::Aal2),
            "aal3" | "3" => Some(Assurance::Aal3),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Assurance::Aal1 => "aal1",
            Assurance::Aal2 => "aal2",
            Assurance::Aal3 => "aal3",
        }
    }
}

/// A person or a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalKind {
    Person,
    Service,
}

/// THE PRINCIPAL — INTERIM. The identity layer `idnt` (crate `idnt-core`)
/// owns AO's principal type (`AoPrincipal`, with the assurance from the
/// IdP's `acr`/`amr`); until safe links it, this local type carries what
/// safe needs, in op/user's terms: an account name (a person) or a service
/// account (`svc:<name>`, op/user's `SERVICE_PREFIX`), and the assurance
/// of the session. INTEGRATION: replace by `idnt_core::AoPrincipal`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct AoPrincipal {
    /// the account name (`anna`) or the service account's name (`ao-prot-worker`)
    pub name: String,
    pub kind: PrincipalKind,
    pub assurance: Assurance,
}

/// op/user's prefix of a service account's principal (`svc:wfen`).
pub const SERVICE_PREFIX: &str = "svc:";

impl AoPrincipal {
    pub fn person(name: &str, assurance: Assurance) -> AoPrincipal {
        AoPrincipal { name: name.to_string(), kind: PrincipalKind::Person, assurance }
    }

    pub fn service(name: &str) -> AoPrincipal {
        // a service account authenticates by its key file: aal1 (op/user:
        // "exempt from MFA because the key is a local credential")
        AoPrincipal { name: name.to_string(), kind: PrincipalKind::Service, assurance: Assurance::Aal1 }
    }

    /// `svc:<name>` or `<name>` — parsed back by [`AoPrincipal::parse`].
    pub fn id(&self) -> String {
        match self.kind {
            PrincipalKind::Service => format!("{SERVICE_PREFIX}{}", self.name),
            PrincipalKind::Person => self.name.clone(),
        }
    }

    /// `svc:<name>` a service, anything else a person.
    pub fn parse(id: &str, assurance: Assurance) -> AoPrincipal {
        match id.strip_prefix(SERVICE_PREFIX) {
            Some(n) => AoPrincipal::service(n),
            None => AoPrincipal::person(id, assurance),
        }
    }
}

impl fmt::Display for AoPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.id())
    }
}

/// The job an access serves: a wfen/wlen run or another AO operation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Job {
    /// the run id (`AO_RUN_ID`) or the operation's id
    pub id: String,
    /// `<family>.<activity>` (`prot.backup`, `prot.restore`)
    pub kind: String,
}

/// Where the value would go. A value is RELEASED only to a worker executing
/// a job (design §7) — never to the GUI or the command line; a command line
/// may probe (read and drop) and store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Worker,
    Cli,
    Gui,
}

impl Channel {
    pub fn parse(s: &str) -> Option<Channel> {
        match s {
            "worker" => Some(Channel::Worker),
            "cli" => Some(Channel::Cli),
            "gui" => Some(Channel::Gui),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Channel::Worker => "worker",
            Channel::Cli => "cli",
            Channel::Gui => "gui",
        }
    }
}

/// THE ACCESS CONTEXT (design §3.2) — with the approvers of a four-eyes
/// operation, the break-glass marker and the channel added.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccessContext {
    pub principal: AoPrincipal,
    pub job: Option<Job>,
    /// shown in the audit: `nightly backup ora-prod01`
    pub reason: String,
    /// a change or incident reference
    pub ticket: Option<String>,
    /// who approved (four eyes): account names other than the principal
    #[serde(default)]
    pub approvers: Vec<String>,
    /// the break-glass path: allowed only by a break-glass rule, always reviewed
    #[serde(default)]
    pub break_glass: bool,
    pub channel: Channel,
}

impl AccessContext {
    pub fn new(principal: AoPrincipal, channel: Channel, reason: &str) -> AccessContext {
        AccessContext { principal, job: None, reason: reason.to_string(), ticket: None, approvers: Vec::new(), break_glass: false, channel }
    }

    pub fn with_job(mut self, id: &str, kind: &str) -> AccessContext {
        self.job = Some(Job { id: id.to_string(), kind: kind.to_string() });
        self
    }

    pub fn with_ticket(mut self, t: &str) -> AccessContext {
        self.ticket = Some(t.to_string());
        self
    }

    pub fn with_approver(mut self, a: &str) -> AccessContext {
        self.approvers.push(a.to_string());
        self
    }

    /// The approvers that count for four eyes: distinct, not the principal.
    pub fn independent_approvers(&self) -> Vec<&str> {
        let me = self.principal.name.as_str();
        let mut v: Vec<&str> = self.approvers.iter().map(String::as_str).filter(|a| !a.is_empty() && *a != me && *a != self.principal.id()).collect();
        v.sort_unstable();
        v.dedup();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principals_by_op_users_prefix() {
        let s = AoPrincipal::parse("svc:ao-prot-worker", Assurance::Aal2);
        assert_eq!((s.kind, s.name.as_str(), s.assurance), (PrincipalKind::Service, "ao-prot-worker", Assurance::Aal1));
        assert_eq!(s.to_string(), "svc:ao-prot-worker");
        let p = AoPrincipal::parse("anna", Assurance::Aal3);
        assert_eq!((p.kind, p.to_string().as_str()), (PrincipalKind::Person, "anna"));
    }

    #[test]
    fn assurance_orders_and_parses() {
        assert!(Assurance::Aal3 > Assurance::Aal2 && Assurance::Aal2 > Assurance::Aal1);
        assert_eq!(Assurance::parse("AAL3"), Some(Assurance::Aal3));
        assert_eq!(Assurance::parse("2"), Some(Assurance::Aal2));
        assert_eq!(Assurance::parse("aal4"), None);
    }

    #[test]
    fn the_principal_is_no_approver_of_its_own_request() {
        let c = AccessContext::new(AoPrincipal::person("anna", Assurance::Aal3), Channel::Cli, "r").with_approver("anna").with_approver("ben").with_approver("ben").with_approver("");
        assert_eq!(c.independent_approvers(), vec!["ben"]);
    }
}
