//! Custody, policy and audit for a signing vault: Nostr events over NIP-46 and, with the
//! `httpsig` feature, HTTP requests with Web Bot Auth.
//!
//! AGPL-3.0: the daemon side. The reusable traits live in `enclave-remote-signer-core`,
//! under Apache-2.0.

pub mod access;
pub mod audit_log;
#[cfg(feature = "aws")]
pub mod cbor;
pub mod hardening;
pub mod profiles;
pub mod rate;
pub mod sealed;
pub mod unwrap;

/// `var` if set, `default` otherwise.
pub fn env_or(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.to_string())
}
