//! The Web Bot Auth profile: HTTP requests signed with Ed25519 keys (RFC 9421, as profiled
//! by `draft-ietf-webbotauth-httpsig-protocol`).

pub mod connections;
pub mod directory;
pub mod gate;
pub mod identities;
pub mod keys;
pub mod policy;
pub mod server;
pub mod service;
pub mod signature_base;
pub mod signer;
#[cfg(test)]
mod test_vectors;
