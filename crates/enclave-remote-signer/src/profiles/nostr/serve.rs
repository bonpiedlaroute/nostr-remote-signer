//! Serving the Nostr profile: one NIP-46 loop per identity, all behind the same gate.

use std::sync::Arc;

use anyhow::Result;
use enclave_remote_signer_core::AuditSink;
use nostr::key::PublicKey;
use nostr::nips::nip46::NostrConnectUri;
use nostr_connect::signer::{NostrConnectKeys, NostrConnectRemoteSigner};
use tokio::task::JoinSet;

use super::actions::{Gate, PolicyActions};

/// What the operator hands to the agents of one identity.
#[derive(Debug)]
pub struct Bunker {
    pub identity: PublicKey,
    pub uri: NostrConnectUri,
}

/// Starts one serve loop per identity on `serving`.
///
/// Takes the gate, and with it the journal sender: only the serve loops hold it, so
/// stopping them closes the journal.
pub fn spawn<S: AuditSink + 'static>(
    serving: &mut JoinSet<Result<()>>,
    identities: Vec<NostrConnectKeys>,
    relay: &str,
    gate: Gate<S>,
) -> Result<Vec<Bunker>> {
    let gate = Arc::new(gate);
    let mut bunkers = Vec::with_capacity(identities.len());
    for keys in identities {
        let identity = keys.user.public_key();
        let actions = PolicyActions::new(Arc::clone(&gate), identity);
        let signer = NostrConnectRemoteSigner::new(keys, [relay], None, None)?;
        bunkers.push(Bunker {
            identity,
            uri: signer.bunker_uri(),
        });
        serving.spawn(async move { Ok(signer.serve(actions).await?) });
    }
    Ok(bunkers)
}
