//! # safe-core — secrets and keys by reference
//!
//! AO components never hold a secret or a key in their configuration: they
//! hold a [`SecretRef`] (`safe://<backend>/<path>[#<field>]`) or a
//! [`KeyRef`], and safe resolves it through the product the estate put
//! behind the backend id (OpenBao, CyberArk, a KMIP key manager, an HSM —
//! or, for development, systemd-creds files).
//!
//! - [`reference`] — the reference syntax, and the legacy forms (`env:` ·
//!   `file:` · `vault:`, prvd-conn's) mapped onto it;
//! - [`backend`] — the [`SecretBackend`] and [`KeyBackend`] traits, the
//!   operations, the capabilities, the [`Registry`] of a process's drivers;
//! - [`context`] — [`AccessContext`]: principal, job, reason, ticket,
//!   approvers, channel;
//! - [`secret`] — the memory-safety types: [`Secret`], [`Dek`] (no `Debug`,
//!   `Display`, `Clone` or serde), [`WrappedDek`] (fndn's `KeyEnvelope`);
//! - [`config`] — the estate's backends (`$AO_HOME/config/safe/backends.yaml`);
//! - [`hardening`] — `RLIMIT_CORE` 0 and `PR_SET_DUMPABLE` 0 for workers;
//! - [`error`] — [`SafeError`], with the fleet's exit codes.

#![deny(unsafe_code)]

pub mod backend;
pub mod config;
pub mod context;
pub mod error;
pub mod hardening;
pub mod legacy;
pub mod reference;
pub mod secret;

pub use backend::{KeyBackend, KeyCaps, Operation, Registry, SecretBackend, SecretCaps};
pub use context::{AccessContext, AoPrincipal, Assurance, Channel, Job, PrincipalKind};
pub use error::{Result, SafeError};
pub use reference::{KeyRef, RefForm, SecretRef};
pub use secret::{Checkout, Dek, KeyAlgorithm, KeyState, KeyVersion, Lease, LeaseId, LeaseKind, LeaseTerm, Secret, SecretVersion, SessionLease, WrappedDek};

#[cfg(test)]
mod tests;
