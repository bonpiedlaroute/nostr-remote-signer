//! Protocol-neutral core of a signing vault: traits and shared types.
//!
//! Apache-2.0 on purpose — this is the crate an upstream project can adopt.

pub mod audit;
pub mod key_unwrapper;
pub mod profile;

pub use audit::{AuditRecord, AuditSink, Decision, DenyReason, unix_now};
pub use key_unwrapper::{DATA_KEY_LEN, KeyUnwrapError, KeyUnwrapper, UnwrapFuture};
pub use profile::{KeyType, Profile};
