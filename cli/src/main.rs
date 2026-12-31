//! `aoex safe` — SECRETS AND KEYS BY REFERENCE on the command line.
//!
//! AO configuration holds references (`safe://<backend>/<path>[#<field>]`,
//! or the legacy `env:` · `file:` · `vault:` forms); safe resolves them
//! through the backend the estate configured
//! (`$AO_HOME/config/safe/backends.yaml`), checks AO's access policy
//! (`$AO_HOME/config/safe/policy.yaml`) and records every access
//! (`$AO_DATA/state/safe/audit.jsonl`).
//!
//! The command line NEVER shows a value: `test ref` reads and drops it
//! (a probe; a dynamic credential is leased and revoked at once),
//! `set secret` takes it on stdin, `list secrets` and `show secret` are
//! names and versions, and an operation that hands a value over (`get`,
//! `lease`, `checkout`, `unwrap`) is released to a worker executing a job
//! only — refused here by policy.
//!
//! THE LEASES (dynamic credentials, login tokens) are tracked
//! (`$AO_DATA/state/safe/leases/`): `list leases`, `renew leases` (one
//! pass: renew what a living consumer holds, revoke what an ended one
//! left), `revoke lease`.
//!
//! THE KEYS PLANE: key-encryption keys live in OpenBao's transit engine and
//! never leave it: `create key`, `show key`, `rotate key` (an overlap in
//! which the old version still unwraps), `end key`.

mod about;
mod eyes;
mod forward;
mod inventory;
mod envelope;
mod key_nodes;
mod keys;
mod leases;
mod moves;
mod ops;
mod posture;
mod reach;
mod reach_keys;
mod rotate;
mod scan;
#[cfg(test)]
mod prim_roots_diff;
#[cfg(test)]
mod prim_place_diff;
#[cfg(test)]
mod prim_names_diff;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// Secrets and keys by reference: test a reference, check an access, show
/// the backends' capabilities, render what AO needs inside each backend.
///
/// A reference names where a secret or a key is — never its value:
/// `safe://<backend>/<path>[#<field>]` (`safe://bao/kv/ao/storage/ontap-prod01#password`);
/// the legacy forms `env:NAME`, `file:/path` and `vault:<connection>/<path>#<field>`
/// are the same model (`safe://env/NAME`, `safe://plain/path`, `safe://<connection>/<path>#<field>`).
#[derive(Parser)]
#[command(name = "aoex-safe", bin_name = "aoex safe", version, disable_help_subcommand = true)]
pub struct Cli {
    /// The configuration directory: backends.yaml and policy.yaml (default:
    /// $AO_HOME/config/safe).
    #[arg(long, global = true, env = "AO_SAFE_CONFIG_DIR", value_name = "CONFIG_DIR")]
    pub config_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Top,
}

#[derive(Subcommand)]
pub enum Top {
    /// Test: ref — parse a reference, find its backend, check the policy and
    /// read the value once without showing it.
    Test {
        #[command(subcommand)]
        cmd: TestCmd,
    },
    /// Check: access — would AO's policy allow this operation on this
    /// reference, for this principal, in this job? store — the posture of
    /// the secret store and its key service, as findings.
    Check {
        #[command(subcommand)]
        cmd: CheckCmd,
    },
    /// Show: capabilities — the backends of this estate, their kinds, what
    /// each can do and which drivers are built; secret — the versions of
    /// one secret; key — the versions of a key-encryption key (never a
    /// value, never a key).
    Show {
        #[command(subcommand)]
        cmd: ShowCmd,
    },
    /// Render: manifest — what AO needs inside each backend (paths,
    /// principals, operations), from the policy.
    Render {
        #[command(subcommand)]
        cmd: RenderCmd,
    },
    /// Set: secret — store a value read from stdin (the development
    /// driver only; a vault is written by its owners).
    Set {
        #[command(subcommand)]
        cmd: SetCmd,
    },
    /// Rotate: secret — a new key for a secret AO owns in the store (the
    /// session key, the access key, ctpl's secret); key — a new version of
    /// a key-encryption key, the old one unwrapping for an overlap.
    Rotate {
        #[command(subcommand)]
        cmd: RotateCmd,
    },
    /// List: events — the audit of every access, hash-chained; leases —
    /// the dynamic credentials and login tokens AO holds, with their time
    /// left; secrets — the inventory of the secrets AO knows of, or the
    /// names below a path (never a value).
    List {
        #[command(subcommand)]
        cmd: ListCmd,
    },
    /// Renew: leases — one pass of the lease tracker: renew what a living
    /// consumer holds, revoke what an ended consumer left.
    Renew {
        #[command(subcommand)]
        cmd: RenewCmd,
    },
    /// Revoke: lease — end a lease at its backend now.
    Revoke {
        #[command(subcommand)]
        cmd: RevokeCmd,
    },
    /// Create: key — a key-encryption key or a signing key in its backend,
    /// which it never leaves.
    Create {
        #[command(subcommand)]
        cmd: CreateCmd,
    },
    /// Delete: key — the old versions of a key-encryption key destroyed for
    /// good (crypto-shredding).
    Delete {
        #[command(subcommand)]
        cmd: DeleteCmd,
    },
    /// End: key — the old versions of a rotated key whose overlap is over.
    End {
        #[command(subcommand)]
        cmd: EndCmd,
    },
    /// Encrypt: file — a file under a data key of its own, wrapped by a
    /// key-encryption key that never leaves its backend.
    Encrypt {
        #[command(subcommand)]
        cmd: EncryptCmd,
    },
    /// Decrypt: file — an encrypted file back into a plain one.
    Decrypt {
        #[command(subcommand)]
        cmd: DecryptCmd,
    },
    /// Sign: file — with a key that never leaves its backend.
    Sign {
        #[command(subcommand)]
        cmd: SignCmd,
    },
    /// Scan: secrets — secret-looking values in the files under a path
    /// (never shown: file, line, rule, key, length).
    Scan {
        #[command(subcommand)]
        cmd: ScanCmd,
    },
    /// Trace: secret — where a secret found in a file leads: the accounts
    /// a private key opens, the certificates it is the key of, the secrets
    /// of the store that hold the same value (never shown: fingerprints).
    Trace {
        #[command(subcommand)]
        cmd: TraceCmd,
    },
    /// Send: events — the audit, hash chain and all, to a SIEM: syslog,
    /// an HTTP endpoint or an OpenTelemetry collector (OTLP logs).
    Send {
        #[command(subcommand)]
        cmd: SendCmd,
    },
    /// Move: secrets — AO's file secrets into the estate's secret store
    /// (OpenBao), the configuration naming each rewritten to the reference.
    Move {
        #[command(subcommand)]
        cmd: MoveCmd,
    },
    /// Resolve: ref — read one reference for a family that consumes it (its
    /// own key or secret), the value onto a pipe — never a terminal. A MICRO
    /// COMMAND (`MICRO`): no card — a run of it as a card would put the value
    /// into the engine's step output; called directly by the services
    /// holding the right (role ao-service).
    Resolve {
        #[command(subcommand)]
        cmd: ResolveCmd,
    },
    /// What safe is, and which of its commands are built.
    Info {
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// The documents of safe, or one of them.
    Docs {
        /// One document by its name (commands, design …); empty = the list.
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum TestCmd {
    /// Test a reference: parse it, find its backend, check the policy and
    /// read the value once without showing it.
    ///
    /// The reference is parsed (a legacy form is shown with its canonical
    /// one), its backend found (configured, built in, or a prvd vault
    /// connection), AO's policy asked for the operation `probe` with you as
    /// the principal on the command line, and the driver reads the value
    /// and drops it at once. The value is never printed. Every test is a
    /// line in the audit. Exit 0 readable, 1 the backend failed or has no
    /// such value, 2 a malformed reference or a driver not built yet,
    /// 3 refused by policy (or the development driver in a production build).
    ///
    /// A DYNAMIC credential (an OpenBao database role,
    /// `safe://bao/database/creds/<role>`) is tested by leasing it: the
    /// account is made, the lease recorded by the tracker, the value
    /// dropped, and the lease revoked at once — unless `--hold-pid` names a
    /// process that holds it, which tests the lease's whole life (renewed
    /// while the process lives, revoked when it ended).
    #[command(name = "ref")]
    Ref {
        /// The reference: safe://<backend>/<path>[#<field>], env:NAME,
        /// file:/path or vault:<connection>/<path>#<field>.
        #[arg(long = "reference", value_name = "REFERENCE")]
        reference: String,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// The job this test is for (its run id), recorded in the audit
        /// (empty = no job).
        #[arg(long, value_name = "JOB_ID", env = "AO_RUN_ID")]
        job_id: Option<String>,
        /// The job's kind (`prot.backup`): the policy's job_kind (empty =
        /// no job kind).
        #[arg(long, value_name = "JOB_KIND")]
        job_kind: Option<String>,
        /// A dynamic credential only: keep the lease, held by the process
        /// with this pid — the tracker renews it while that process lives
        /// and revokes it when it ended (0 = lease and revoke at once).
        #[arg(long, value_name = "HOLD_PID", default_value_t = 0)]
        hold_pid: u32,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum CheckCmd {
    /// Check an access against AO's policy: allowed by which rule, or
    /// refused and why.
    ///
    /// Evaluates the policy (`policy.yaml`) for one request — the
    /// reference, the operation, the principal, the job, the assurance, the
    /// approvers, the ticket, the channel — and names the rule that allows
    /// it or the requirements that failed. Nothing is read from a backend
    /// and nothing is recorded: it is the question, not the access. Exit 0
    /// allowed, 3 refused, 2 a malformed request.
    #[command(name = "access")]
    Access {
        /// The reference (any form).
        #[arg(long = "reference", value_name = "REFERENCE")]
        reference: String,
        /// The operation: get · probe · store · lease · renew · revoke ·
        /// checkout · checkin · generate-dek · unwrap · rotate · rewrap · destroy.
        #[arg(long, default_value = "get")]
        operation: String,
        /// The principal: an account name, or svc:<name> for a service
        /// account (default: you).
        #[arg(long)]
        principal: Option<String>,
        /// The principal's assurance: aal1 · aal2 · aal3.
        #[arg(long, default_value = "aal1")]
        assurance: String,
        /// The job's id (empty = no job).
        #[arg(long, value_name = "JOB_ID")]
        job_id: Option<String>,
        /// The job's kind (`prot.backup`; empty = no job kind).
        #[arg(long, value_name = "JOB_KIND")]
        job_kind: Option<String>,
        /// A change or incident reference (empty = none).
        #[arg(long)]
        ticket: Option<String>,
        /// An approver (four eyes); repeat for more.
        #[arg(long = "approver", value_name = "APPROVER")]
        approvers: Vec<String>,
        /// Where the value would go: worker · cli · gui.
        #[arg(long, default_value = "worker")]
        channel: String,
        /// The break-glass path.
        #[arg(long = "break-glass", value_name = "BREAK_GLASS", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        break_glass: bool,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// Check the posture of the secret store and its key service: findings.
    ///
    /// What a security platform reports about a key vault, read of the
    /// estate's own OpenBao backend(s) — read only, metadata only. The
    /// backend: no audit device enabled (`store-audit-off`), the seal's kind
    /// reported and a sealed store (`store-seal`, `store-sealed`), AO asking
    /// in clear text or a listener with TLS switched off (`store-tls-off`,
    /// `store-listener-tls-off`). Access: AO itself logging in with a root
    /// token (`store-login-root`), a root token alive (`store-root-token`),
    /// a policy granting every path or a whole mount (`policy-too-broad`).
    /// Keys of the transit mounts: the newest version older than
    /// safe.posture.key-max-age (`key-not-rotated`), old versions that still
    /// unwrap after safe.posture.key-overlap-max (`key-old-versions-open`),
    /// exportable, plain-text backup or deletion allowed (`key-exportable`,
    /// `key-plaintext-backup`, `key-deletion-allowed`). Secrets of the KV v2
    /// mounts: the current version written longer ago than
    /// safe.posture.secret-max-age (`secret-not-rotated`) — from the store's
    /// version metadata, NEVER opening a value. A check that cannot be read
    /// (OpenBao refuses it to AO's login) is `unknown` with the reason, never
    /// fine. Needs a rule of AO's policy allowing `list` on
    /// `safe://<backend>/sys/posture`; a secret or key is named only where
    /// the policy allows `list` on it. One line of the audit per backend.
    /// `--output findings`: one JSON document for a reader (secm): state,
    /// reason, the sources read whole, the findings. Exit 0 no finding
    /// (unknowns are named), 1 a finding or a backend that answered nothing,
    /// 2 usage, 3 refused by AO's policy.
    #[command(name = "store")]
    Store {
        /// One OpenBao backend (empty = every backend of kind bao).
        #[arg(long, value_name = "BACKEND", default_value = "")]
        backend: String,
        /// The part read: all, or one of backend (seal, audit, TLS) ·
        /// access (logins, root tokens, policies) · keys · secrets.
        #[arg(long, value_name = "SCOPE", default_value = "all", value_parser = ["all", "backend", "access", "keys", "secrets"])]
        scope: String,
        /// The form: text, json (every check), or findings (the readers'
        /// document: findings and unknowns only).
        #[arg(long, value_name = "OUTPUT", default_value = "text", value_parser = ["text", "json", "findings"])]
        output: String,
    },
}

#[derive(Subcommand)]
pub enum ShowCmd {
    /// Show the backends and what each can do.
    ///
    /// Every backend this estate knows — configured in backends.yaml, the
    /// built-in legacy ones (env, plain), the prvd vault connections — with
    /// its kind, where it comes from, whether its driver is built (in this
    /// build), and its capabilities in the secrets plane (get, lease,
    /// checkout, store) and the keys plane (wrap, generate-dek, rotate,
    /// destroy, versions). With a backend id, that backend only.
    #[command(name = "capabilities")]
    Capabilities {
        /// One backend id (empty = every backend).
        #[arg(long = "backend", value_name = "BACKEND")]
        backend: Option<String>,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// Show the versions of one secret — never a value.
    ///
    /// For a secret of a versioned store (OpenBao KV v2): every version
    /// with when it was written, whether it is deleted or destroyed, and
    /// which one is current. Metadata only: no value is read. Needs a
    /// policy rule that allows the operation list; recorded in the audit.
    /// Exit 0, 1 no such secret or the backend failed, 2 a backend without
    /// versions, 3 refused by policy.
    #[command(name = "secret")]
    Secret {
        /// The secret's reference (a field, if named, is ignored).
        #[arg(long = "secret", value_name = "REFERENCE")]
        reference: String,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// Show a key: its versions and rotations, a signing key's public key — never the key.
    ///
    /// Asked of the key's backend (OpenBao's transit engine): every version
    /// with when it was made and whether it is in use, still unwraps (the
    /// overlap of a rotation) or ended; whether the key could be exported.
    /// From this node's ledger: the rotations with their overlap and
    /// approval, and the files that hold a data key wrapped under it. Of a
    /// signing key its public key too. No secret. Needs a policy rule that allows the operation list;
    /// recorded in the audit. Exit 0, 1 no such key or the backend failed, 2
    /// a backend without a keys plane, 3 refused by policy.
    #[command(name = "key")]
    Key {
        /// The key's reference: safe://<backend>/<transit mount>/<name>.
        #[arg(long = "key", value_name = "KEY_REFERENCE")]
        key: String,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum CreateCmd {
    /// Create a key in its backend, which it never leaves.
    ///
    /// A new key of OpenBao's transit engine: not exportable, no plaintext
    /// backup. An existing key is refused, never replaced. An aes-256 key is
    /// a key-encryption key: data keys are wrapped under it (`encrypt file`).
    /// A key of another algorithm signs (`sign file`, a certificate request
    /// of `aoex cert`); `show key` prints its public key. The key itself is
    /// never read, printed or written by AO. Needs a policy rule that names the operation
    /// create-key (four eyes where the rule says `approval: dual`); recorded
    /// in the audit. Exit 0, 1 it exists already or the backend failed, 2 a
    /// backend without a keys plane, 3 refused.
    #[command(name = "key")]
    Key {
        /// The key's reference: safe://<backend>/<transit mount>/<name>.
        #[arg(long = "key", value_name = "KEY_REFERENCE")]
        key: String,
        /// What the key does: aes-256 wraps data keys; ec-p256 (alias
        /// ecdsa-p256), ec-p384, ed25519, rsa-2048, rsa-3072 and rsa-4096
        /// sign.
        #[arg(long = "key-algorithm", value_name = "KEY_ALGORITHM", default_value = "aes-256", value_parser = key_algorithm())]
        algorithm: String,
        /// The approval of exactly this change by another account (`aoex usrm
        /// request approval --for …` — the dry run prints the line); empty =
        /// none. Used once.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// A change reference (empty = none).
        #[arg(long)]
        ticket: Option<String>,
        /// true = a DRY RUN: the policy checked, the backend asked whether
        /// the name is free; nothing made.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
    },
}

/// The words of `--key-algorithm`.
/// `--output text|json` read as "JSON wanted" (the commands that took `--json`).
fn output_json() -> impl clap::builder::TypedValueParser<Value = bool> {
    use clap::builder::TypedValueParser as _;
    clap::builder::PossibleValuesParser::new(["text", "json"]).map(|v| v == "json")
}

fn key_algorithm() -> clap::builder::PossibleValuesParser {
    safe_core::KeyAlgorithm::ALL
        .iter()
        .map(|a| {
            let v = clap::builder::PossibleValue::new(a.as_str());
            match a.as_str() {
                "ec-p256" => v.alias("ecdsa-p256"),
                "ec-p384" => v.alias("ecdsa-p384"),
                _ => v,
            }
        })
        .collect::<Vec<_>>()
        .into()
}

#[derive(Subcommand)]
pub enum TraceCmd {
    /// Trace a found secret to what it opens: accounts, certificates, the
    /// secrets of the store, a token's policies — by fingerprint only.
    ///
    /// Takes the findings of `scan secrets` under a path (one file, or a
    /// directory; `--key` and `--line` choose among them) and says where
    /// each leads. A PRIVATE KEY (OpenSSH, PKCS#1, SEC1, PKCS#8; RSA, ECDSA,
    /// Ed25519): the fingerprint of its public key (`SHA256:…`, as
    /// `ssh-keygen -lf` prints) against the `authorized_keys` of this node's
    /// accounts and the estate's list of fingerprints
    /// (safe.reach.ssh-fingerprints-file) — `opens the account X on the node
    /// Y`; its public-key hash against the certificates of
    /// safe.reach.certificates or `--certs` — `is the key of the certificate
    /// Z`. ANY VALUE: a keyed hash (HMAC-SHA-256 under a key drawn for this
    /// run) against the secrets of the OpenBao backend(s), each hashed inside
    /// the driver — `is the value of safe://…, used by …`; only secrets AO's
    /// policy lets this account `list` and `probe` are read, every other is
    /// `unknown` with the reason, never "no match". An OPENBAO TOKEN: with
    /// `--lookup true` asked of the configured backend (`lookup-self`) — its
    /// policies and time to live; without it sent nowhere. Any other kind:
    /// `unknown — no trace for this kind`. Three results per source: `LEAD`,
    /// `UNKNOWN` with the reason, `none` (the source was read and does not
    /// hold it). NEVER the value: it is read into a wiped buffer, hashed
    /// and dropped; the keyed hashes are not shown. The compare with a store
    /// needs a rule of AO's policy allowing `probe` on
    /// `safe://<backend>/sys/reach`. One line of the audit per traced secret
    /// and per secret read. `--output findings`: one JSON document for a
    /// reader (secm). Exit 0 no lead (unknowns are named), 1 a lead, 2
    /// usage, 3 a store refused by AO's policy.
    #[command(name = "secret")]
    Secret {
        /// One file, or a directory (a checkout, a configuration tree).
        #[arg(long = "path", value_name = "PATH")]
        path: String,
        /// Only the findings of this key (`password`, `API_TOKEN`); empty =
        /// every finding.
        #[arg(long, value_name = "KEY", default_value = "")]
        key: String,
        /// Only the finding at this line; 0 = every line.
        #[arg(long, value_name = "LINE", default_value_t = 0)]
        line: usize,
        /// true = every text file, not only configuration files (a key
        /// file without an extension).
        #[arg(long = "all-files", value_name = "ALL_FILES", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        all_files: bool,
        /// One OpenBao backend to compare with (empty = every backend of
        /// kind bao).
        #[arg(long, value_name = "BACKEND", default_value = "")]
        backend: String,
        /// Certificate files or directories, separated by `:`, in place of
        /// safe.reach.certificates (empty = the setting).
        #[arg(long, value_name = "CERTS", default_value = "")]
        certs: String,
        /// true = a found OpenBao token is asked of the configured backend
        /// (lookup-self) — the one place it is ever sent to.
        #[arg(long = "lookup", value_name = "LOOKUP", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        lookup: bool,
        /// The form: text, json (every step), or findings (the readers'
        /// document: leads and unknowns).
        #[arg(long, value_name = "OUTPUT", default_value = "text", value_parser = ["text", "json", "findings"])]
        output: String,
    },
}

#[derive(Subcommand)]
pub enum ScanCmd {
    /// Scan files for secret values: configuration that should hold a
    /// reference.
    ///
    /// AO's rule — configuration holds references, never values — over any
    /// checkout or directory (or one file): the rules of the fleet gate
    /// check-secret-values. `secret-key`: a key whose name says secret
    /// (password, token, client_secret, … — the fleet's secret-name rule;
    /// `<x>_file`, `<x>_env`, `<x>_ref` are references) holds a literal
    /// value, not a reference, an interpolation, a path, a placeholder or a
    /// word; `private-key`: a PEM private key block; `token`: a well-known
    /// token shape (AWS key id, GitHub, Slack, Vault/OpenBao, Google API
    /// key, a JSON Web Token); `url-password`: a URL with a password.
    /// Test fixtures (`specs/test/`, `tests/`, `fixtures/`) get the
    /// high-confidence rules only. A reviewed line passes with
    /// `# safe-scan: allow <why>`. The files: configuration (yaml, yml,
    /// toml, json, env, conf, ini, properties, cfg, `.env*`) outside build
    /// output, vendored code and lock files; `--all-files` every text
    /// file. A finding names the file, the line, the rule, the key and the
    /// value's length — NEVER the value. Reads only; nothing recorded.
    /// `--output findings`: one JSON document for a reader (secm,
    /// `aoex secm import findings --format safe`): state, the source read
    /// whole (`scan@<source>`), one finding per file, rule and key in
    /// secm's fields — a later document of the same source without it
    /// fixes it. `--source` names the checkout there (a pipeline names
    /// its repository). Exit 0 clean, 1 a finding, 2 no such path or no
    /// source name.
    Secrets {
        /// A directory (a checkout, a configuration tree) or one file.
        #[arg(long = "path", value_name = "PATH")]
        path: String,
        /// true = every text file, not only configuration files.
        #[arg(long = "all-files", value_name = "ALL_FILES", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        all_files: bool,
        /// The name of what is scanned in the readers' document (lower-case
        /// letters, digits and `-`, 32 at most); empty = the last part of
        /// the path, in that form.
        #[arg(long = "source", value_name = "SOURCE", default_value = "")]
        source: String,
        /// The form: text, json (file, line, rule, key, length), or
        /// findings (the readers' document).
        #[arg(long, value_name = "OUTPUT", default_value = "text", value_parser = ["text", "json", "findings"])]
        output: String,
    },
}

#[derive(Subcommand)]
pub enum SendCmd {
    /// Send the audit to a SIEM: the lines not forwarded yet, each with
    /// its place in the hash chain.
    ///
    /// The receiver (`--target`): `syslog+udp://HOST:PORT` or
    /// `syslog+tcp://HOST:PORT` (RFC 5424, facility authpriv, one message
    /// per event, its MSG the event's JSON; TCP with octet counting),
    /// `http://` or `https://…` (one JSON document per batch: the events,
    /// the first and last line, the chain's head after them, whether the
    /// chain held), `otlp+http://HOST:PORT` or `otlp+https://…` (OTLP/HTTP
    /// logs as JSON to `/v1/logs` — obsv's collector). Every event carries
    /// its line number, the link of the line before (`prev`) and its own
    /// link, so a receiver sees a removed or rewritten line; a line whose
    /// chain is broken is forwarded, marked `chain_break` (exit 1).
    ///
    /// A cursor per receiver (`$AO_DATA/state/safe/forward/<name>.json`)
    /// keeps the last line forwarded and its link: the next forward starts
    /// after it, once it found that line unchanged — a rewritten or cut
    /// audit is refused (exit 1) until `--from-start`. Run it on a schedule
    /// (its card, `send events`) to stream the audit. Never a value: the
    /// audit holds none. Exit 0 forwarded (or nothing new), 1 the receiver
    /// failed, the chain is broken or the audit changed under the cursor,
    /// 2 usage.
    Events {
        /// The receiver: syslog+udp://HOST:PORT · syslog+tcp://HOST:PORT ·
        /// http(s)://HOST[:PORT]/PATH · otlp+http(s)://HOST:PORT[/PATH]
        /// (default path /v1/logs).
        #[arg(long = "target", value_name = "TARGET")]
        target: String,
        /// The cursor's name (letters, digits, - _ .; empty = made from the
        /// receiver's scheme, host and port).
        #[arg(long = "name", value_name = "NAME", default_value = "")]
        name: String,
        /// true = forward the whole audit again from its first line (a
        /// new receiver, or an audit the cursor no longer matches).
        #[arg(long = "from-start", value_name = "FROM_START", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        from_start: bool,
        /// Events per message to an HTTP or OTLP receiver (1–5000).
        #[arg(long = "batch", value_name = "BATCH", default_value_t = 200)]
        batch: usize,
        /// A file holding the receiver's token (an HTTP or OTLP header
        /// `Authorization: Bearer <token>`, or the file's text as the
        /// header's value when it holds a space: `Splunk <token>`); empty =
        /// none.
        #[arg(long = "token-file", value_name = "TOKEN_FILE", default_value = "")]
        token_file: String,
        /// The CA that signed an https receiver's certificate (PEM); empty =
        /// the public roots.
        #[arg(long = "ca-file", value_name = "CA_FILE", default_value = "")]
        ca_file: String,
        /// Seconds to wait for the receiver.
        #[arg(long = "timeout-seconds", value_name = "SECONDS", default_value_t = 10)]
        timeout_seconds: u64,
        /// true = a DRY RUN: the receiver, the cursor, the lines that would
        /// be forwarded and the chain's state; nothing sent, the cursor not
        /// moved.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum SignCmd {
    /// Sign a file with a key that never leaves its backend.
    ///
    /// The backend of `--key` signs the file with the key's newest version
    /// and gives the signature: ECDSA as DER (SHA-256 for ec-p256, SHA-384
    /// for ec-p384), RSA as PKCS#1 v1.5 with SHA-256, Ed25519 as its 64
    /// bytes — the forms a certificate request carries. `show key` prints
    /// the public key it is checked with. The signature goes into a file of
    /// its own; one that is there is never replaced. A file of at most
    /// 16 MiB. Needs a policy rule that names the operation sign; recorded in
    /// the audit with the file's SHA-256. Exit 0, 1 the file or the backend
    /// failed or the key signs nothing, 2 a backend without a keys plane, 3
    /// refused.
    #[command(name = "file")]
    File {
        /// The file to sign.
        #[arg(long = "file", value_name = "FILE")]
        file: std::path::PathBuf,
        /// The signing key: safe://<backend>/<transit mount>/<name>.
        #[arg(long, value_name = "KEY_REFERENCE")]
        key: String,
        /// The signature's file (empty = the file's name with .sig).
        #[arg(long, value_name = "OUTPUT_FILE")]
        out: Option<std::path::PathBuf>,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// true = a DRY RUN: the policy, the files and the key checked;
        /// nothing signed, nothing written.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum EncryptCmd {
    /// Encrypt a file under a data key of its own.
    ///
    /// The backend of `--key` makes the data key (AES-256-GCM) and wraps it;
    /// the key-encryption key never leaves it. Two files come out: the
    /// encrypted one and `<file>.key`, the wrapped data key, which `end key`
    /// wraps anew after a rotation without touching the data. Both belong
    /// together. The plain file stays; a file that is there is never
    /// replaced. Runs as a step of a workflow: the policy hands a data key
    /// to a worker executing a job (job kind safe.encrypt-file), never to a
    /// command typed by hand. Needs a rule for the operation generate-dek;
    /// recorded in the audit. Exit 0, 1 the file or the backend failed, 2 a
    /// backend without a keys plane, 3 refused.
    #[command(name = "file")]
    File {
        /// The file to encrypt.
        #[arg(long = "file", value_name = "FILE")]
        file: std::path::PathBuf,
        /// The key-encryption key: safe://<backend>/<transit mount>/<name>.
        #[arg(long, value_name = "KEY_REFERENCE")]
        key: String,
        /// The encrypted file (empty = the file's name with .enc).
        #[arg(long, value_name = "OUTPUT_FILE")]
        out: Option<std::path::PathBuf>,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// true = a DRY RUN: the policy, the files and the key checked; no
        /// data key made, nothing written.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum DecryptCmd {
    /// Decrypt a file that `encrypt file` made.
    ///
    /// The wrapped data key is read from `<file>.key`, else from the file's
    /// own header, and opened by its backend. The plain file appears (mode
    /// 0600) only when the whole file was authenticated: a changed or cut
    /// one leaves nothing. Runs as a step of a workflow: the policy hands a
    /// data key to a worker executing a job (job kind safe.decrypt-file),
    /// never to a command typed by hand. Needs a rule for the operation
    /// unwrap; recorded in the audit. Exit 0, 1 the file or the backend failed, 2 a
    /// backend without a keys plane, 3 refused.
    #[command(name = "file")]
    File {
        /// The encrypted file.
        #[arg(long = "file", value_name = "FILE")]
        file: std::path::PathBuf,
        /// The plain file; one that is there is never replaced.
        #[arg(long, value_name = "OUTPUT_FILE")]
        out: std::path::PathBuf,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// true = a DRY RUN: the policy and the key's version checked;
        /// nothing opened, nothing written.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum DeleteCmd {
    /// Destroy the old versions of a key for good: crypto-shredding.
    ///
    /// The versions of a key-encryption key up to `--version` are destroyed
    /// in its backend (OpenBao's transit trim, a token's objects): every
    /// data key wrapped under them, and so every file it encrypted, can
    /// never be read again — the end of a retention. Only versions that
    /// were ended first (`end key`) and never the newest. Needs a ticket,
    /// AO's policy for `destroy` (a rule may ask for assurance aal3), four
    /// eyes on a production backend, and no standing legal hold
    /// (`legal-holds.json` of a chain) over a file of this node that loses
    /// its data; a key under `legal-hold/` is never shredded. The files that
    /// become unreadable are listed in the audit. Signing keys are refused.
    /// Exit 0, 1 the backend refused or a version still unwraps, 2 usage,
    /// 3 refused (policy, ticket, four eyes, legal hold).
    #[command(name = "key")]
    Key {
        /// The key's reference.
        #[arg(long = "key", value_name = "KEY_REFERENCE")]
        key: String,
        /// The newest version to destroy (every older one goes with it).
        #[arg(long = "version", value_name = "VERSION")]
        version: u32,
        /// The approval of exactly this change by another account (`aoex usrm
        /// request approval --for …` — the dry run prints the line); empty =
        /// none. Used once.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// The change reference. A must.
        #[arg(long)]
        ticket: Option<String>,
        /// true = a DRY RUN: the versions that would go, the files that would
        /// become unreadable, the legal-hold check and the four eyes it
        /// needs; nothing destroyed.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum EndCmd {
    /// End the old versions of a rotated key once their overlap is over.
    ///
    /// First every file of this node that holds a data key wrapped under an
    /// older version gets it wrapped anew under the newest one (the data is
    /// not encrypted again). Then, when the overlap of the rotation is over
    /// and no file is left behind, the versions before the new one are ended
    /// in the backend: they unwrap nothing any more. Within the overlap
    /// nothing ends. A file whose data key cannot be wrapped anew keeps the
    /// old version alive. The key material of an ended version is kept by
    /// the backend, whose operators can put it back. Without a reference:
    /// every key of this node's ledger. Nothing calls this by itself.
    ///
    /// The four-eyes approval of the rotation covers its end; a rotation
    /// made without one needs its own on a production backend. Exit 0, 1
    /// files left behind, the overlap of the named key still running, or the
    /// backend failed, 2 usage, 3 refused.
    #[command(name = "key")]
    Key {
        /// The key's reference (empty = every key of this node's ledger).
        #[arg(long = "key", value_name = "KEY_REFERENCE", default_value = "")]
        key: String,
        /// true = a file of the ledger that is gone no longer holds the old
        /// version: only for a file deleted on purpose, never for one moved.
        #[arg(long = "forget-missing", value_name = "FORGET_MISSING", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        forget_missing: bool,
        /// The approval of exactly this change by another account (`aoex usrm
        /// request approval --for …` — the dry run prints the line); empty =
        /// none. Used once.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// A change reference (empty = none).
        #[arg(long)]
        ticket: Option<String>,
        /// true = a DRY RUN: what would be wrapped anew and what would end;
        /// nothing changes.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum RenderCmd {
    /// Render the manifest: what AO needs inside each backend.
    ///
    /// From the policy: per backend, the path patterns AO uses, which
    /// principals use them and for which operations — the least-privilege
    /// setup the backend's owners create (manifest mode, the default for
    /// banks). For an OpenBao / Vault backend (kinds bao, vault-kv) also
    /// the policy paths with their capabilities, one policy per principal.
    /// YAML, for the customer's team. `--format tofu`: the OpenBao policies
    /// as OpenTofu resources instead (`vault_policy` of the vault provider,
    /// one provider per OpenBao backend with its address and namespace) —
    /// `tofu plan` and `tofu apply` with the backend owner's token; AO
    /// applies nothing.
    #[command(name = "manifest")]
    Manifest {
        /// One backend id (default: every backend the policy names).
        #[arg(long)]
        backend: Option<String>,
        /// manifest (YAML or JSON, the default) | tofu (OpenTofu HCL of the
        /// OpenBao policies)
        #[arg(long = "format", value_name = "FORMAT", default_value = "manifest", value_parser = ["manifest", "tofu"])]
        format: String,
        /// text (YAML) | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum SetCmd {
    /// Store a secret read from stdin — the development driver only.
    ///
    /// The value is read from stdin (never an argument: argv is visible to
    /// every user of the host), one trailing newline removed, and stored
    /// through the backend's driver. Only the development driver (kind
    /// file, systemd-creds) stores; every vault product is written by its
    /// owners, and the command says so (exit 2). Needs a policy rule that
    /// names the operation store. Recorded in the audit.
    #[command(name = "secret")]
    Secret {
        /// The reference to store under.
        #[arg(long = "secret", value_name = "REFERENCE")]
        reference: String,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// true = a DRY RUN: the reference, the backend and the policy
        /// checked, nothing read from stdin and nothing stored.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum RotateCmd {
    /// Rotate a secret AO owns that moved into the store: a new key, the
    /// old one verifying for a grace time.
    ///
    /// For the session key, the access key and ctpl's secret, read through
    /// their reference files (`$AO_DATA/ao/session.key.ref`,
    /// `access.key.ref`, `$AO_DATA/ctpl/jwt.secret.ref`): a new key of 32
    /// random bytes is stored through --via at a new path (the old one with
    /// `-<UTC stamp>`), read back with the daemons' login, the reference file
    /// rewritten — the new `ref:`, the old one under `previous:` until now +
    /// --grace-seconds — and the consumer asked to load it (a failure puts
    /// the reference file back). The old key file must be gone (`move
    /// secrets --remove-old`) and the reference file must not name it as its
    /// fallback. The services that loaded the old key keep it until
    /// restarted (said). Any other kind is refused with the way it is
    /// rotated: a service key by `aoex usrm rotate service-account` and a
    /// move again; a credential of another system (identity provider,
    /// connection, platform, AI provider, wiki) at that system, then `set
    /// secret`; the store's own login by the OpenBao kit. Needs AO's policy
    /// to allow store (through --via) and probe on the new reference.
    ///
    /// A STATIC ROLE of OpenBao's database engine
    /// (`safe://<backend>/<database mount>/static-creds/<role>`: a database
    /// or system account whose password OpenBao keeps) is rotated by OpenBao:
    /// it sets a new password at the database and keeps it; the role's last
    /// rotation must move. Nothing is written on this node, no value shown;
    /// its consumers read the new password by the same reference. Needs AO's
    /// policy to allow rotate on the reference. On a schedule: the schedule
    /// map's entry `safe.rotate-secret@safe-rotate-daily` (taken switched
    /// off). Exit
    /// 0, 1 the rotation failed (the reference file as before) or no
    /// configuration names the reference, 2 usage or a kind safe does not
    /// rotate, 3 refused by policy.
    #[command(name = "secret")]
    Secret {
        /// The reference the key is read by now (safe://<backend>/<path>#<field>).
        #[arg(long = "secret", value_name = "REFERENCE")]
        reference: String,
        /// The backend the new key is written through: one of the
        /// destination's kind whose login may write (the migration login
        /// bao-migrate); empty = the reference's own.
        #[arg(long, value_name = "VIA")]
        via: Option<String>,
        /// How long the old key still verifies the tokens it signed, in
        /// seconds.
        #[arg(long = "grace-seconds", value_name = "GRACE_SECONDS", default_value_t = 86400)]
        grace_seconds: u64,
        /// The application home to look in (empty = $AO_HOME).
        #[arg(long, value_name = "HOME_ARG")]
        home: Option<PathBuf>,
        /// The application data to look in (empty = $AO_DATA).
        #[arg(long = "data-root", value_name = "DATA_ROOT")]
        data: Option<PathBuf>,
        /// Who confirms the rotation: consumer (a new process of the
        /// consumer loads the new key) · store (the read-back only).
        #[arg(long = "confirm-by", value_name = "CONFIRM_BY", default_value = "consumer", value_parser = ["consumer", "store"])]
        verify: String,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// A change reference (empty = none).
        #[arg(long)]
        ticket: Option<String>,
        /// true = a DRY RUN: the reference file found, the new reference,
        /// the file's lines before and after, the policy checked; nothing
        /// stored or written.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// Rotate a key-encryption key: a new version, the old one unwrapping for an overlap.
    ///
    /// A new version of the key in its backend (OpenBao's transit engine).
    /// New data keys are wrapped under it at once; the version before it
    /// still unwraps until --overlap-seconds are over, so what is encrypted
    /// stays readable. `aoex safe end key` then wraps the data keys of this
    /// node's files anew and ends the old version. No key is ever shown.
    ///
    /// A backend is a production system unless its settings say
    /// `production: false`: there another account approves exactly this
    /// rotation (the key, the version it starts from, the overlap), and the
    /// approval covers the end of the old version too. Needs a policy rule
    /// that names the operation rotate. Recorded in the audit. Exit 0, 1 no
    /// such key or the backend failed, 2 usage or a backend without a keys
    /// plane, 3 refused by policy or without four eyes.
    #[command(name = "key")]
    Key {
        /// The key's reference: safe://<backend>/<transit mount>/<name>.
        #[arg(long = "key", value_name = "KEY_REFERENCE")]
        key: String,
        /// How long the old version still unwraps, in seconds (default: seven days).
        #[arg(long = "overlap-seconds", value_name = "OVERLAP_SECONDS", default_value_t = safe_keys::DEFAULT_OVERLAP_SECS)]
        overlap_seconds: u64,
        /// The approval of exactly this change by another account (`aoex usrm
        /// request approval --for …` — the dry run prints the line); empty =
        /// none. Used once.
        #[arg(long = "changes-approval", value_name = "CHANGES_APPROVAL", default_value = "")]
        approval: String,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// A change reference (empty = none).
        #[arg(long)]
        ticket: Option<String>,
        /// true = a DRY RUN: what the rotation would do, whether it would be
        /// allowed and the approval it needs; nothing changes.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum ListCmd {
    /// List the audit events: who used which reference, how, when, with
    /// what result.
    ///
    /// The family's audit, `$AO_DATA/state/safe/audit.jsonl`: one
    /// hash-chained line per access (never a value). With a reference
    /// pattern (`safe://bao/*`), its events only; `--since` a date or time
    /// (RFC 3339 prefix). The chain is checked: a removed or edited line is
    /// reported (exit 1).
    #[command(name = "events")]
    Events {
        /// A reference pattern (`*` any characters; empty = every event).
        #[arg(long = "pattern", value_name = "PATTERN")]
        pattern: Option<String>,
        /// From this date or time on (`2026-11-21`).
        #[arg(long)]
        since: Option<String>,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// List the leases AO holds: dynamic credentials and login tokens,
    /// each with its consumer and its time left.
    ///
    /// The tracker's ledger, `$AO_DATA/state/safe/leases/`: one record per
    /// lease — its short name, its status (`held`, `near-expiry`,
    /// `unrevoked`: its consumer ended and left it, `expired`: past its
    /// time to live and never revoked; with `--state all` also the closed
    /// ones: `revoked`, `gone`), its kind, the seconds left, the renewals,
    /// the reference and the consumer (a process, its job). Never a value.
    /// `--emit` chooses the form: `table`; `gauges`, one JSON object of
    /// gauges (`safe.leases.near_expiry`, `safe.leases.unrevoked`,
    /// `safe.leases.held`, `safe.leases.expired`, `safe.lease.seconds_left`)
    /// for a monitoring collector; `lines`, InfluxDB line protocol
    /// (`safe_lease_seconds_left` per lease). Exit 1 from the table when a
    /// lease is unrevoked or expired — the alert; a feed carries it as a
    /// gauge and exits 0.
    #[command(name = "leases")]
    Leases {
        /// Which leases: open (still at their backend) or all (the closed
        /// ones of the last days too).
        #[arg(long, value_name = "STATE", default_value = "open", value_parser = ["open", "all"])]
        state: String,
        /// A lease is near its expiry with this many seconds left, or fewer.
        #[arg(long, value_name = "NEAR_SECONDS", default_value_t = 300)]
        near_seconds: u64,
        /// The form: table · gauges · lines.
        #[arg(long, value_name = "EMIT", default_value = "table", value_parser = ["table", "gauges", "lines"])]
        emit: String,
        /// text | json (json: the leases as JSON, with --emit table)
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// List the secrets AO knows of (the inventory), or the names below a
    /// path of a secret store — never a value.
    ///
    /// WITHOUT A REFERENCE, THE INVENTORY: one row per secret AO knows of
    /// on this node and in the estate store (`$AO_DATA/cephfs/estate`,
    /// `AO_ESTATE_STORE`) — AO's own keys, the service account keys, the
    /// TLS keys, the identity provider's client secrets, the families'
    /// platform credentials, every secret field of a connection file (its
    /// `<field>_ref`, `<field>_file`, `<field>_env` target), the wfen
    /// credentials, safe's development store and the root-held secrets of
    /// the node services. Columns: name, kind, where (the path, or the
    /// reference as written), backend (plain · env · vault · bao · file),
    /// owner:mode, changed, used by, check, last access (safe's audit).
    /// The check: ok · too open (a mode wider than 0600, a private
    /// directory wider than 0700) · missing (a required secret absent) ·
    /// dangling reference (its file is not there, or it names no backend)
    /// · root-held (not readable by AO) · not checked (an environment
    /// variable this shell does not hold, a vault — no backend is asked).
    /// METADATA ONLY: a secret file is stat-ed, never opened; its value,
    /// its length and its hash are never read. Read-only, nothing recorded.
    ///
    /// WITH A REFERENCE (a backend that can list, OpenBao KV v2): the names
    /// directly below its path; a name ending in `/` is a folder. Needs a
    /// policy rule that allows the operation list; recorded in the audit.
    /// Exit 0, 1 no such path or the backend failed, 2 a backend that
    /// cannot list (or a filter with a reference), 3 refused by policy.
    #[command(name = "secrets")]
    Secrets {
        /// The path: safe://<backend>/<mount>[/<path>] (empty = the
        /// inventory of this node and the estate store).
        #[arg(long = "reference", value_name = "REFERENCE")]
        reference: Option<String>,
        /// The inventory: one kind only — ao-key · service-key · tls-key ·
        /// idp-client · platform-credential · connection-field ·
        /// wfen-credential · safe-store · node-service (empty = every kind).
        #[arg(long, value_name = "KIND")]
        kind: Option<String>,
        /// The inventory: one check only — ok · too-open · missing ·
        /// dangling · root-held · not-checked (empty = every row).
        #[arg(long, value_name = "CHECK")]
        check: Option<String>,
        /// The inventory: the secrets one family uses (empty = every family).
        #[arg(long, value_name = "FAMILY")]
        family: Option<String>,
        /// The form: text or json.
        #[arg(long, value_name = "OUTPUT", default_value = "text", value_parser = ["text", "json"])]
        output: String,
    },
}

#[derive(Subcommand)]
pub enum RenewCmd {
    /// One pass of the lease tracker: renew, revoke what was left, report.
    ///
    /// For every open lease of the ledger: one past its time to live is
    /// closed as expired; one whose consumer (the process that holds it)
    /// ended raises the alert `unrevoked` in the audit — once — and is
    /// revoked at its backend; one a living consumer holds is renewed when
    /// a third of its time to live is left (or `--before-seconds`), as long
    /// as AO's policy still allows what made it. A schedule runs the pass
    /// (every minute for leases of minutes). Exit 0, 1 when a renewal or a
    /// revocation failed or an unrevoked lease was left standing.
    #[command(name = "leases")]
    Leases {
        /// Renew a lease with this many seconds left, or fewer (0 = a third
        /// of its time to live).
        #[arg(long, value_name = "BEFORE_SECONDS", default_value_t = 0)]
        before_seconds: u64,
        /// false = raise the alert for a lease its consumer left, but do
        /// not revoke it (an operator decides: revoke lease).
        #[arg(long = "revoke-ended", value_name = "REVOKE_ENDED", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = true)]
        revoke_ended: bool,
        /// true = a DRY RUN: what the pass would renew, revoke and close;
        /// no backend asked, nothing changed.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum RevokeCmd {
    /// Revoke a lease at its backend now: one lease, a job's leases, or
    /// every lease an ended consumer left.
    ///
    /// The lease is ended at its backend (a dynamic account is dropped, a
    /// token invalidated), its record closed, the revocation written to
    /// the audit with who revoked and why. Name the lease by its short
    /// name (or its id), or `--job-id` for every open lease of a job, or
    /// `--ended` for every lease whose consumer ended. Needs a policy rule
    /// that allows the operation revoke on the lease's reference. A lease
    /// the backend no longer knows is closed as gone. Exit 0, 1 no such
    /// lease or the backend failed, 2 nothing named, 3 refused by policy.
    #[command(name = "lease")]
    Lease {
        /// The lease: its short name (a prefix that names one lease), or
        /// its id (empty = by --job-id or --ended).
        #[arg(long = "lease", value_name = "LEASE_NAME")]
        lease: Option<String>,
        /// Every open lease of this job (empty = not by job).
        #[arg(long, value_name = "JOB_ID")]
        job_id: Option<String>,
        /// true = every lease whose consumer ended.
        #[arg(long = "ended", value_name = "ENDED", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        ended: bool,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// true = a DRY RUN: the leases it would revoke and whether the
        /// policy allows it; no backend asked, nothing changed.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
pub enum MoveCmd {
    /// Move AO's file secrets into the secret store and rewrite the
    /// configuration that names them — dry run first, the old files kept,
    /// reversible.
    ///
    /// Every kind of file secret AO and its families keep is found below
    /// $AO_HOME and $AO_DATA (or --home / --data-root) and planned: MOVE when its
    /// consumer reads a reference of the store's kind (a wfen credential's
    /// `ref: file:` becomes `ref: safe://bao/kv/ao/wfen/credentials/<name>#value`,
    /// a connection's `password_file:` its `password_ref:`, a key read by its
    /// path gets a reference file `<key>.ref` beside it), HELD when its
    /// consumer reads it by path only (vvft's platform credentials: the line
    /// names the family change that moves them), STAYS when it must not move
    /// (TLS keys, the break-glass material: it must work while the store is
    /// down). No value is read for the plan and none is ever shown.
    ///
    /// A run stores each value through --via (default: the destination's
    /// backend), reads it back through the destination's own login (as the
    /// daemons log in) and compares, rewrites the one configuration line (or
    /// writes the key's reference file), and asks the consumer to read it
    /// through safe's resolver (`aoex wfen test credential`, `aoex prvd check
    /// connection`, `aoex usrm check identity | service-account | keys`,
    /// `aoex ctpl check jwt-secret`; a failure puts it back). The old file
    /// STAYS; the run is a journal ($AO_DATA/state/safe/moves/).
    /// `--remove-old` is the second pass after the verification: an old file
    /// is removed when its line still names the reference and the store holds
    /// exactly its value. `--back` puts every line back, removes the
    /// reference files and writes a removed file again from the store; both
    /// take `--kind`.
    /// Needs AO's policy to allow store and probe on the references.
    /// Exit 0, 1 a move failed (the item is left as it was), 2 usage, 3
    /// refused by policy.
    #[command(name = "secrets")]
    Secrets {
        /// The destination: the store's backend and the KV path below which
        /// every secret goes (safe://<backend>/<kv mount>/<path>).
        #[arg(long, value_name = "TO", default_value = "safe://bao/kv/ao")]
        to: String,
        /// The backend the values are written through: one of the
        /// destination's kind with a login that may write (the migration
        /// login bao-migrate); empty = the destination's own.
        #[arg(long, value_name = "VIA")]
        via: Option<String>,
        /// Only these kinds (repeat; empty = every kind but access-key): wfen-credential ·
        /// connection-secret · idp-client-secret · service-key · session-key ·
        /// access-key (moved only when named: every process that checks a
        /// step token would log in to the store to load it) ·
        /// platform-credentials · ctpl-jwt-secret · ai-key · docu-secret ·
        /// provider-credential · estate-node-key · arti-read-token ·
        /// openbao-login · backup-key · tls-key · break-glass.
        #[arg(long = "kind", value_name = "KIND")]
        kinds: Vec<String>,
        /// The application home to look in (empty = $AO_HOME).
        #[arg(long, value_name = "HOME_ARG")]
        home: Option<PathBuf>,
        /// The application data to look in (empty = $AO_DATA).
        #[arg(long = "data-root", value_name = "DATA_ROOT")]
        data: Option<PathBuf>,
        /// Who confirms a move: consumer (the consumer reads the reference;
        /// on failure the line is put back) · store (the read-back only).
        #[arg(long = "confirm-by", value_name = "CONFIRM_BY", default_value = "consumer", value_parser = ["consumer", "store"])]
        verify: String,
        /// true = THE SECOND PASS: remove the old file of every moved item
        /// whose line still names the reference and whose stored value is
        /// the file's.
        #[arg(long = "remove-old", value_name = "REMOVE_OLD", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        remove_old: bool,
        /// true = BACK: every rewritten line of the journals put back, a
        /// removed file written again from the store (0600).
        #[arg(long = "back", value_name = "BACK", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        back: bool,
        /// true = a value the store already holds at a reference is
        /// replaced by the file's (a new version): only for a secret changed
        /// in its file on purpose (a service key rotated by op/usrm). Without
        /// it another value there — another node's secret of the same name —
        /// is not overwritten and the item fails.
        #[arg(long = "replace", value_name = "REPLACE", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        replace: bool,
        /// Why — recorded in the audit; empty = no reason recorded.
        #[arg(long, value_name = "REASON", default_value = "")]
        reason: String,
        /// true = a DRY RUN: every move with its reference and every line
        /// that would change (old and new), every held and staying secret;
        /// the policy and each source checked; nothing stored or written.
        #[arg(long = "dry-run", value_name = "DRY_RUN", num_args = 0..=1, default_missing_value = "true",
              action = clap::ArgAction::Set, default_value_t = false)]
        dry_run: bool,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum ResolveCmd {
    /// Read one reference for its consumer: the value onto a pipe, never a
    /// terminal.
    ///
    /// SAFE'S RESOLVER FOR A FAMILY: a family that reads one of its own
    /// secrets from the estate's store — a connection's `<field>_ref:
    /// safe://…` (prvd-conn), an identity provider's `client_secret_ref`,
    /// a key whose reference file stands beside it (`session.key.ref`,
    /// `access.key.ref`, `service/<name>.key.ref`, `jwt.secret.ref`) —
    /// starts `aoex-safe resolve ref --reference <reference> --family <family>`: the store
    /// is found in the estate's backends, AO's policy decides `get` for the
    /// account this runs as (channel worker), the value is read and the
    /// access written to safe's audit before the value is written to
    /// stdout, as stored, no newline added. Refused when stdout is a
    /// terminal. Exit 0, 1 the store failed or has no such secret, 2 usage,
    /// 3 refused by policy.
    #[command(name = "ref")]
    Ref {
        /// The reference (safe://<backend>/<path>#<field>, or a legacy form).
        #[arg(long = "reference", value_name = "REFERENCE")]
        reference: String,
        /// The family that consumes it (user, prvd, ctpl, aoex …) — recorded
        /// in the audit. A must: the audit names a family, never a phrase
        /// standing in for one.
        #[arg(long = "family", value_name = "FAMILY", required = true)]
        consumer: String,
        /// What it is for — recorded in the audit; empty = no reason recorded.
        #[arg(long = "reason", value_name = "REASON", default_value = "")]
        what: String,
    },
}

/// THE MICRO COMMANDS (ao-ao docs/md/steps.md): kept in the spec as
/// `micro: true`, never given a card; listed and called directly only with
/// the right `micro-commands`. `resolve ref` hands a value to the program that started it; as a
/// card its value would land in the engine's step output.
pub(crate) const MICRO: &[&str] = &["resolve", "resolve ref"];

/// THE READS whose verb is no read (the dry-run registry's `class: read`
/// records of safe, ao-ao specs/catalogs/dry-run.yaml): under the dry
/// run's latch they run — never reported as not run.
const READS: &[&str] = &["check store", "docs", "resolve ref", "scan secrets", "trace secret"];

/// What the generator of the man pages and the CLI spec knows of safe (`AO_GENERATE`)
const GENERATE: command_spec::generate::Family = command_spec::generate::Family::new("safe", "aoex-safe", MICRO);

fn main() -> ExitCode {
    if let Some(code) = command_spec::generate::answer(&GENERATE, <Cli as clap::CommandFactory>::command) {
        return ExitCode::from(code);
    }
    // the release this binary was built from: `--version`, `info`, the GUI
    command_spec::release_main!();
    // THE MICRO COMMANDS (ao-ao docs/md/steps.md)
    command_spec::micro::declare(MICRO);
    // the reads whose verb is no read run under the dry run's latch (READS)
    command_spec::dry_run::declare_reads(READS);
    // the fleet policy: set | get policy, --policy P | none, the default policy
    let cli = command_spec::clap_bridge::parse_with_policy::<Cli>();
    // before a value is read: no core file, no debugger of the same account
    #[cfg(target_os = "linux")]
    if let Err(e) = safe_core::hardening::harden_process() {
        eprintln!("aoex safe: {e}");
        return ExitCode::from(e.exit_code());
    }
    match ops::run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("aoex safe: {e}");
            ExitCode::from(e.exit_code())
        }
    }
}

#[cfg(test)]
mod no_hidden_commands {
    /// NO HIDDEN COMMANDS (user 2026-12-14): `MICRO` is the only declaration.
    #[test]
    fn micro_is_the_only_declaration() {
        use clap::CommandFactory;
        let cmd = super::Cli::command();
        assert_eq!(command_spec::micro::hidden_paths(&cmd), Vec::<String>::new());
        for p in super::MICRO {
            let mut c = &cmd;
            for w in p.split_whitespace() {
                c = c.find_subcommand(w).unwrap_or_else(|| panic!("micro command {p} exists"));
            }
        }
    }
}
