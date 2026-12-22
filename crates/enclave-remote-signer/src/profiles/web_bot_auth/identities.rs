//! The keys that sign HTTP requests, read at boot: for each, a sealed key and the name it
//! signs under.

use std::collections::HashSet;

use anyhow::{Context, Result, bail};
use enclave_remote_signer_core::KeyUnwrapper;
use serde::Deserialize;

use super::keys;
use super::signer::{AgentSigner, SignatureAgent};
use crate::sealed::SealedKey;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    /// The sealed key, as the `seal_web_bot_auth` example writes it.
    key: String,
    /// The URL the public keys are published at: the value of `Signature-Agent`.
    signature_agent: String,
}

/// Where the keys are listed, if the vault is given any: without them it signs no HTTP
/// request. Read by `enclave-signerd`, and by `enclave-init` to know what to bridge.
///
/// Empty counts as not set: an enclave image always has the variable, and a build
/// argument fills it or not.
pub fn path() -> Option<String> {
    std::env::var("BUNKER_WEB_BOT_AUTH")
        .ok()
        .filter(|path| !path.is_empty())
}

pub async fn load(path: &str, unwrapper: &dyn KeyUnwrapper) -> Result<Vec<AgentSigner>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read Web Bot Auth keys at {path}"))?;
    let files: Vec<KeyFile> = serde_json::from_str(&raw)
        .with_context(|| format!("invalid Web Bot Auth keys at {path}"))?;
    if files.is_empty() {
        bail!("{path} lists no key");
    }

    let mut seen = HashSet::new();
    let mut signers = Vec::with_capacity(files.len());
    for f in files {
        let sealed = SealedKey::read(&f.key)?;
        tracing::info!(kek = %sealed.kek, path = %f.key, "opening sealed key");
        let key = keys::open(&sealed, unwrapper)
            .await
            .with_context(|| format!("cannot open {}", f.key))?;
        let agent = SignatureAgent::parse(&f.signature_agent)
            .with_context(|| format!("{path}: the signature_agent of {}", f.key))?;

        let signer = AgentSigner::new(key, agent);
        // An agent names its key by `keyid`: twice the same would be twice the same key.
        if !seen.insert(signer.keyid().to_string()) {
            bail!("{path}: a key is listed twice ({})", f.key);
        }
        signers.push(signer);
    }
    Ok(signers)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::profiles::nostr;
    use crate::unwrap::passphrase::test_unwrapper;

    const AGENT: &str = "https://signature-agent.test";

    fn dir(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wba-keys-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A fresh key sealed at `path`, and its `keyid`.
    async fn sealed_at(path: &Path) -> String {
        let key = keys::generate();
        let sealed = keys::seal(&key, &test_unwrapper()).await.unwrap();
        std::fs::write(path, serde_json::to_string(&sealed).unwrap()).unwrap();
        keys::thumbprint(&key.verifying_key())
    }

    /// The keys file of `dir`, listing `entries` as `(sealed key, signature_agent)`.
    async fn load_listing(dir: &Path, entries: &[(&Path, &str)]) -> Result<Vec<AgentSigner>> {
        let files: Vec<_> = entries
            .iter()
            .map(|(key, agent)| serde_json::json!({ "key": key, "signature_agent": agent }))
            .collect();
        let path = dir.join("web_bot_auth.json");
        std::fs::write(&path, serde_json::Value::from(files).to_string()).unwrap();
        load(path.to_str().unwrap(), &test_unwrapper()).await
    }

    #[tokio::test]
    async fn each_listed_key_becomes_a_signer_named_by_its_keyid() {
        let dir = dir("load");
        let (one, two) = (dir.join("one.sealed.json"), dir.join("two.sealed.json"));
        let keyids = [sealed_at(&one).await, sealed_at(&two).await];

        let signers = load_listing(&dir, &[(&one, AGENT), (&two, AGENT)])
            .await
            .unwrap();
        let loaded: Vec<_> = signers.iter().map(AgentSigner::keyid).collect();
        assert_eq!(loaded, keyids);
    }

    #[tokio::test]
    async fn rejects_a_file_that_would_sign_nothing_or_twice_the_same() {
        let dir = dir("listing");
        let key = dir.join("key.sealed.json");
        sealed_at(&key).await;

        assert!(load_listing(&dir, &[]).await.is_err());
        assert!(
            load_listing(&dir, &[(&key, AGENT), (&key, AGENT)])
                .await
                .is_err()
        );
        assert!(
            load_listing(&dir, &[(&dir.join("missing.json"), AGENT)])
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rejects_a_name_that_is_not_an_https_url() {
        let dir = dir("agent");
        let key = dir.join("key.sealed.json");
        sealed_at(&key).await;

        let plain_http = "http://signature-agent.test";
        assert!(load_listing(&dir, &[(&key, plain_http)]).await.is_err());
    }

    #[tokio::test]
    async fn a_nostr_key_signs_no_http_request() {
        let dir = dir("profile");
        let key = dir.join("nostr.sealed.json");
        let nostr_key = ::nostr::key::Keys::generate();
        let sealed = nostr::keys::seal(nostr_key.secret_key(), &test_unwrapper())
            .await
            .unwrap();
        std::fs::write(&key, serde_json::to_string(&sealed).unwrap()).unwrap();

        assert!(load_listing(&dir, &[(&key, AGENT)]).await.is_err());
    }
}
