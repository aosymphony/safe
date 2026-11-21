//! THE ERRORS of safe. No error carries a secret or key value: a backend's
//! message is passed through a driver's own wording, never a response body
//! that could hold a value.

/// Why an operation did not happen.
#[derive(Debug, thiserror::Error)]
pub enum SafeError {
    /// The text is no reference (the text shown only when it starts like one).
    #[error("{reference}: {why}")]
    InvalidRef { reference: String, why: String },
    /// No backend of that id is configured (or built in).
    #[error("no backend `{backend}` — configured backends are in $AO_HOME/config/safe/backends.yaml (built in: env, plain)")]
    UnknownBackend { backend: String },
    /// The configuration is wrong.
    #[error("{at}: {why}")]
    Config { at: String, why: String },
    /// AO's policy refuses the access.
    #[error("refused by policy: {why}")]
    Denied { why: String },
    /// The backend (or its driver in this build) cannot do this operation.
    #[error("{backend} ({kind}): {operation} is not supported{}", if .detail.is_empty() { String::new() } else { format!(" — {}", .detail) })]
    NotSupported { backend: String, kind: String, operation: String, detail: String },
    /// The driver of this backend kind is not built yet (a later phase).
    #[error("{backend}: the {kind} driver is not built yet — {phase}")]
    NotBuilt { backend: String, kind: String, phase: String },
    /// The driver refuses to run here (the development driver in a production build).
    #[error("{0}")]
    Refused(String),
    /// The reference names nothing in the backend.
    #[error("{reference}: not found in {backend}")]
    NotFound { reference: String, backend: String },
    /// The backend failed (unreachable, refused the credential, …).
    #[error("{backend}: {message}")]
    Backend { backend: String, message: String },
    /// A local I/O failure (the audit file, a credential file).
    #[error("{at}: {message}")]
    Io { at: String, message: String },
}

impl SafeError {
    /// The process exit of a command that ends with this error, by the fleet's
    /// convention: 1 a failure, 2 a usage error or a command not built yet,
    /// 3 an access refusal.
    pub fn exit_code(&self) -> u8 {
        match self {
            SafeError::InvalidRef { .. } | SafeError::NotBuilt { .. } | SafeError::NotSupported { .. } => 2,
            SafeError::Denied { .. } | SafeError::Refused(_) => 3,
            _ => 1,
        }
    }

    /// The short word of the outcome for the audit (`denied`, `failed`, …).
    pub fn outcome(&self) -> &'static str {
        match self {
            SafeError::Denied { .. } => "denied",
            SafeError::Refused(_) => "refused",
            SafeError::NotBuilt { .. } | SafeError::NotSupported { .. } => "unsupported",
            SafeError::NotFound { .. } => "not-found",
            SafeError::InvalidRef { .. } | SafeError::UnknownBackend { .. } | SafeError::Config { .. } => "invalid",
            SafeError::Backend { .. } | SafeError::Io { .. } => "failed",
        }
    }

    pub fn io(at: impl std::fmt::Display, e: impl std::fmt::Display) -> SafeError {
        SafeError::Io { at: at.to_string(), message: e.to_string() }
    }
}

pub type Result<T, E = SafeError> = std::result::Result<T, E>;
