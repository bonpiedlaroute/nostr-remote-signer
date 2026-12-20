//! Agent credentials: who may act, for which identity. Reloaded on SIGHUP.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

use anyhow::{Context, Result, bail};
use enclave_remote_signer_core::Profile;
use nostr::key::PublicKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentsFile {
    agents: Vec<AgentEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentEntry {
    name: String,
    /// Absent: Nostr, as before the field existed.
    profile: Option<Profile>,
    /// As the profile names a key: an npub or hex for Nostr, the `keyid` for Web Bot Auth.
    identity: String,
    token_sha256: String,
}

/// A key the vault holds, as its profile names it. An agent acts for one, so for one
/// profile: its credential is worth nothing in another.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Identity {
    Nostr(PublicKey),
    /// The `keyid` of the key: its JWK thumbprint.
    #[cfg(feature = "httpsig")]
    WebBotAuth(String),
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nostr(key) => key.fmt(f),
            #[cfg(feature = "httpsig")]
            Self::WebBotAuth(keyid) => keyid.fmt(f),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    pub name: String,
    pub identity: Identity,
}

/// Agents indexed by token hash. Immutable: a reload builds a new one.
#[derive(Debug, Default)]
pub struct Agents {
    by_token: HashMap<String, Agent>,
}

impl Agents {
    pub fn load(path: impl AsRef<Path>, served: &HashSet<Identity>) -> Result<Self> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read agents at {}", path.display()))?;
        Self::from_json(&raw, served)
            .with_context(|| format!("invalid agents at {}", path.display()))
    }

    pub fn from_json(raw: &str, served: &HashSet<Identity>) -> Result<Self> {
        let file: AgentsFile = serde_json::from_str(raw)?;

        let mut names = HashSet::new();
        let mut by_token = HashMap::new();
        for entry in file.agents {
            let name = entry.name;
            if !names.insert(name.clone()) {
                bail!("agent `{name}` is listed twice");
            }
            let identity = match entry.profile.unwrap_or(Profile::Nostr) {
                Profile::Nostr => PublicKey::parse(&entry.identity)
                    .map(Identity::Nostr)
                    .with_context(|| format!("agent `{name}`: invalid identity"))?,
                #[cfg(feature = "httpsig")]
                Profile::WebBotAuth => Identity::WebBotAuth(entry.identity),
                #[cfg(not(feature = "httpsig"))]
                Profile::WebBotAuth => {
                    bail!("agent `{name}`: this build has no Web Bot Auth profile")
                }
            };
            if !served.contains(&identity) {
                bail!("agent `{name}`: identity {identity} is not served by this bunker");
            }
            let hash = entry.token_sha256.to_ascii_lowercase();
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("agent `{name}`: token_sha256 must be 64 hex characters");
            }
            if by_token.insert(hash, Agent { name, identity }).is_some() {
                bail!("two agents share a token_sha256");
            }
        }
        Ok(Self { by_token })
    }

    pub fn get(&self, token_hash: &str) -> Option<&Agent> {
        self.by_token.get(token_hash)
    }
}

/// Where `enclave-signerd` reads the agents, and where `enclave-init` writes them.
pub fn agents_path() -> String {
    crate::env_or("BUNKER_AGENTS", "agents.json")
}

/// SHA-256, lowercase hex. A fast hash is enough: tokens are 256 random bits, not
/// passwords, and `approve` must not block.
pub fn token_hash(secret: &str) -> String {
    format!("{:x}", Sha256::digest(secret.as_bytes()))
}

/// Fails closed: an invalid file revokes every agent. Keeping the old list would keep
/// alive an agent that a broken edit meant to revoke.
pub fn reload(path: impl AsRef<Path>, served: &HashSet<Identity>) -> Agents {
    match Agents::load(&path, served) {
        Ok(agents) => {
            tracing::info!(path = %path.as_ref().display(), "agents reloaded");
            agents
        }
        Err(e) => {
            tracing::error!(
                error = %format!("{e:#}"),
                "agents rejected: every agent is revoked until the file is fixed"
            );
            Agents::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use nostr::key::Keys;

    use super::*;

    fn served() -> (PublicKey, HashSet<Identity>) {
        let identity = Keys::generate().public_key();
        (identity, HashSet::from([Identity::Nostr(identity)]))
    }

    fn file(identity: &PublicKey, entries: &[(&str, &str)]) -> String {
        let agents: Vec<_> = entries
            .iter()
            .map(|(name, token)| {
                serde_json::json!({
                    "name": name,
                    "identity": identity.to_hex(),
                    "token_sha256": token_hash(token),
                })
            })
            .collect();
        serde_json::json!({ "agents": agents }).to_string()
    }

    #[test]
    fn finds_an_agent_by_its_token() {
        let (identity, served) = served();
        let agents = Agents::from_json(&file(&identity, &[("bot", "t0ken")]), &served).unwrap();

        let agent = agents.get(&token_hash("t0ken")).unwrap();
        assert_eq!(agent.name, "bot");
        assert_eq!(agent.identity, Identity::Nostr(identity));
        assert!(agents.get(&token_hash("wrong")).is_none());
    }

    #[test]
    fn accepts_an_npub_and_an_uppercase_hash() {
        use nostr::nips::nip19::ToBech32;

        let (identity, served) = served();
        let raw = serde_json::json!({ "agents": [{
            "name": "bot",
            "identity": identity.to_bech32().unwrap(),
            "token_sha256": token_hash("t0ken").to_uppercase(),
        }]})
        .to_string();

        let agents = Agents::from_json(&raw, &served).unwrap();
        assert!(agents.get(&token_hash("t0ken")).is_some());
    }

    /// One agent, acting in `profile` for `identity`.
    fn in_profile(profile: &str, identity: &str) -> String {
        serde_json::json!({ "agents": [{
            "name": "bot",
            "profile": profile,
            "identity": identity,
            "token_sha256": token_hash("t0ken"),
        }]})
        .to_string()
    }

    #[test]
    fn an_agent_without_a_profile_is_a_nostr_one() {
        let (identity, served) = served();
        let unnamed = Agents::from_json(&file(&identity, &[("bot", "t0ken")]), &served).unwrap();
        let named = Agents::from_json(&in_profile("nostr", &identity.to_hex()), &served).unwrap();
        assert_eq!(
            unnamed.get(&token_hash("t0ken")),
            named.get(&token_hash("t0ken"))
        );
    }

    #[test]
    fn rejects_a_profile_nobody_knows() {
        let (identity, served) = served();
        assert!(Agents::from_json(&in_profile("ssh", &identity.to_hex()), &served).is_err());
    }

    #[cfg(feature = "httpsig")]
    #[test]
    fn a_web_bot_auth_agent_acts_for_a_keyid() {
        const KEYID: &str = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";
        let (nostr_identity, mut served) = served();
        served.insert(Identity::WebBotAuth(KEYID.to_string()));

        let agents = Agents::from_json(&in_profile("web-bot-auth", KEYID), &served).unwrap();
        let agent = agents.get(&token_hash("t0ken")).unwrap();
        assert_eq!(agent.identity, Identity::WebBotAuth(KEYID.to_string()));

        // A key the vault does not hold, and a key of another profile.
        for identity in ["another-keyid", &nostr_identity.to_hex()] {
            let raw = in_profile("web-bot-auth", identity);
            assert!(Agents::from_json(&raw, &served).is_err(), "{identity}");
        }
        // And the reverse: a `keyid` does not name a Nostr identity.
        assert!(Agents::from_json(&in_profile("nostr", KEYID), &served).is_err());
    }

    #[cfg(not(feature = "httpsig"))]
    #[test]
    fn a_web_bot_auth_agent_needs_a_build_with_that_profile() {
        let (identity, served) = served();
        let raw = in_profile("web-bot-auth", &identity.to_hex());
        assert!(Agents::from_json(&raw, &served).is_err());
    }

    #[test]
    fn an_empty_list_is_valid_and_trusts_nobody() {
        let (_, served) = served();
        let agents = Agents::from_json(r#"{ "agents": [] }"#, &served).unwrap();
        assert!(agents.get(&token_hash("")).is_none());
    }

    #[test]
    fn rejects_an_identity_the_bunker_does_not_serve() {
        let (_, served) = served();
        let stranger = Keys::generate().public_key();
        assert!(Agents::from_json(&file(&stranger, &[("bot", "t0ken")]), &served).is_err());
    }

    #[test]
    fn rejects_a_duplicate_name() {
        let (identity, served) = served();
        let raw = file(&identity, &[("bot", "one"), ("bot", "two")]);
        assert!(Agents::from_json(&raw, &served).is_err());
    }

    #[test]
    fn rejects_a_shared_token() {
        let (identity, served) = served();
        let raw = file(&identity, &[("a", "same"), ("b", "same")]);
        assert!(Agents::from_json(&raw, &served).is_err());
    }

    #[test]
    fn rejects_a_malformed_hash() {
        let (identity, served) = served();
        let raw = file(&identity, &[("bot", "t0ken")]).replace(&token_hash("t0ken"), "abc");
        assert!(Agents::from_json(&raw, &served).is_err());
    }

    #[test]
    fn rejects_a_misspelt_field() {
        let (identity, served) = served();
        let raw = file(&identity, &[("bot", "t0ken")]).replace("token_sha256", "token_sha");
        assert!(Agents::from_json(&raw, &served).is_err());
    }

    #[test]
    fn token_hash_is_the_sha256_shasum_prints() {
        // printf '%s' abc | shasum -a 256
        assert_eq!(
            token_hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_broken_file_on_reload_revokes_everyone() {
        let (identity, served) = served();
        let path = std::env::temp_dir().join(format!("c2-reload-{}.json", std::process::id()));

        std::fs::write(&path, file(&identity, &[("bot", "t0ken")])).unwrap();
        assert!(reload(&path, &served).get(&token_hash("t0ken")).is_some());

        std::fs::write(&path, "{ \"agents\": [ ").unwrap();
        assert!(reload(&path, &served).get(&token_hash("t0ken")).is_none());

        std::fs::remove_file(&path).unwrap();
    }
}
