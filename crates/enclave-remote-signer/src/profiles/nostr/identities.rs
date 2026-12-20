//! The identities served over NIP-46, read at boot: for each, two sealed keys.

use std::collections::HashSet;

use anyhow::{Context, Result, bail};
use enclave_remote_signer_core::KeyUnwrapper;
use nostr::key::Keys;
use nostr_connect::signer::NostrConnectKeys;
use serde::Deserialize;

use super::keys;
use crate::sealed::SealedKey;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityFiles {
    /// Transport key, the one in the bunker:// URI.
    signer: String,
    /// Custodied key, the one that signs.
    user: String,
}

async fn load_sealed(path: &str, unwrapper: &dyn KeyUnwrapper) -> Result<Keys> {
    let sealed = SealedKey::read(path)?;
    tracing::info!(kek = %sealed.kek, path = %path, "opening sealed key");
    Ok(Keys::new(keys::open(&sealed, unwrapper).await?))
}

pub async fn load(path: &str, unwrapper: &dyn KeyUnwrapper) -> Result<Vec<NostrConnectKeys>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read identities at {path}"))?;
    let files: Vec<IdentityFiles> =
        serde_json::from_str(&raw).with_context(|| format!("invalid identities at {path}"))?;
    if files.is_empty() {
        bail!("{path} lists no identity");
    }

    let mut seen = HashSet::new();
    let mut identities = Vec::with_capacity(files.len());
    for f in files {
        let keys = NostrConnectKeys::new(
            load_sealed(&f.signer, unwrapper).await?,
            load_sealed(&f.user, unwrapper).await?,
        );
        // Two serve loops on one transport key would both answer.
        if !seen.insert(keys.signer.public_key()) || !seen.insert(keys.user.public_key()) {
            bail!("{path}: a key is used twice ({} / {})", f.signer, f.user);
        }
        identities.push(keys);
    }
    Ok(identities)
}
