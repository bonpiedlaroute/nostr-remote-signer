//! Signing profiles: one per protocol.
//!
//! A profile owns what is specific to its protocol: how requests arrive, what gets signed,
//! and the type of its keys. It opens only the keys sealed for it.

pub mod nostr;
#[cfg(feature = "httpsig")]
pub mod web_bot_auth;
