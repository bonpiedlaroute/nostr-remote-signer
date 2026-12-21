//! The decision point: who asks, and whether the vault signs for them.

use std::collections::HashMap;
use std::sync::Arc;

use enclave_remote_signer_core::{Decision, DenyReason};
use tokio::sync::watch;

use super::policy::Policy;
use super::signer::Target;
use crate::access::{Agent, Agents, Identity, token_hash};
use crate::rate::RateLimiter;

#[derive(Debug)]
pub struct Gate {
    policy: Policy,
    /// One bucket per agent the policy names, at that agent's rate.
    rates: HashMap<String, RateLimiter<()>>,
    agents: watch::Receiver<Arc<Agents>>,
}

impl Gate {
    pub fn new(policy: Policy, agents: watch::Receiver<Arc<Agents>>) -> Self {
        let rates = policy
            .rate_limits()
            .map(|(agent, rate)| (agent.to_string(), RateLimiter::new(rate)))
            .collect();
        Self {
            policy,
            rates,
            agents,
        }
    }

    /// The agent `token` proves, if any, and whether a request to `target` is signed for it.
    pub fn decide(&self, token: Option<&str>, target: &Target) -> (Option<Agent>, Decision) {
        // Clone, so the watch lock is not held.
        let agents = Arc::clone(&self.agents.borrow());

        // Looked up in the current list on every request: this is what revokes. There is
        // no session that could outlive the credential.
        let known = token.and_then(|token| agents.get(&token_hash(token)));
        let Some(agent) = known.cloned() else {
            return (None, Decision::Denied(DenyReason::Unauthorized));
        };
        let decision = match self.check(&agent, target) {
            Ok(()) => Decision::Approved,
            Err(reason) => Decision::Denied(reason),
        };
        (Some(agent), decision)
    }

    fn check(&self, agent: &Agent, target: &Target) -> Result<(), DenyReason> {
        // A credential is for one profile: a Nostr agent signs no HTTP request.
        if !matches!(agent.identity, Identity::WebBotAuth(_)) {
            return Err(DenyReason::Unauthorized);
        }
        // Rate before policy: every request of an agent costs a token, allowed or not.
        // Otherwise the policy could be probed for free, at unbounded speed. An agent the
        // policy does not name has no bucket, and nothing to probe: it is refused everything.
        if let Some(rate) = self.rates.get(&agent.name)
            && !rate.check(&())
        {
            return Err(DenyReason::RateLimited);
        }
        self.policy.evaluate(&agent.name, target)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use nostr::key::Keys;

    use super::super::test_vectors::RFC_TEST_KEY_THUMBPRINT as KEYID;
    use super::*;

    /// `crawler` may make two requests, `buyer` many; the rates never refill within a test.
    const POLICY: &str = r#"{
        "web_bot_auth": {
            "agents": {
                "crawler": {
                    "allowed_domains": ["example.com"],
                    "rate_limit": { "burst": 2, "per_second": 0.001 }
                },
                "buyer": {
                    "allowed_domains": ["shop.example"],
                    "rate_limit": { "burst": 100, "per_second": 0.001 }
                }
            }
        }
    }"#;

    const ALLOWED: &str = "https://example.com/a";
    const FORBIDDEN: &str = "https://other.example/a";

    const APPROVED: Decision = Decision::Approved;
    const UNAUTHORIZED: Decision = Decision::Denied(DenyReason::Unauthorized);
    const RATE_LIMITED: Decision = Decision::Denied(DenyReason::RateLimited);
    const DOMAIN_NOT_ALLOWED: Decision = Decision::Denied(DenyReason::DomainNotAllowed);

    struct Vault {
        gate: Gate,
        agents: watch::Sender<Arc<Agents>>,
        served: HashSet<Identity>,
        nostr_identity: String,
    }

    impl Vault {
        /// Every agent but `bot` signs HTTP requests; the token of an agent is its name.
        fn new(names: &[&str]) -> Self {
            let nostr_identity = Keys::generate().public_key();
            let (agents, rx) = watch::channel(Arc::new(Agents::default()));
            let vault = Self {
                gate: Gate::new(Policy::from_json(POLICY).unwrap(), rx),
                agents,
                served: HashSet::from([
                    Identity::WebBotAuth(KEYID.to_string()),
                    Identity::Nostr(nostr_identity),
                ]),
                nostr_identity: nostr_identity.to_hex(),
            };
            vault.set_agents(names);
            vault
        }

        /// What SIGHUP does.
        fn set_agents(&self, names: &[&str]) {
            let agents: Vec<_> = names
                .iter()
                .map(|name| {
                    let (profile, identity) = match *name {
                        "bot" => ("nostr", self.nostr_identity.as_str()),
                        _ => ("web-bot-auth", KEYID),
                    };
                    serde_json::json!({
                        "name": name,
                        "profile": profile,
                        "identity": identity,
                        "token_sha256": token_hash(name),
                    })
                })
                .collect();
            let raw = serde_json::json!({ "agents": agents }).to_string();
            self.agents
                .send_replace(Arc::new(Agents::from_json(&raw, &self.served).unwrap()));
        }

        /// Who the vault took the request to come from, and what it decided.
        fn decide(&self, token: &str, url: &str) -> (Option<String>, Decision) {
            let target = Target::parse(url).unwrap();
            let (agent, decision) = self.gate.decide(Some(token), &target);
            (agent.map(|a| a.name), decision)
        }
    }

    fn named(agent: &str, decision: Decision) -> (Option<String>, Decision) {
        (Some(agent.to_string()), decision)
    }

    #[test]
    fn an_agent_signs_for_its_domains_with_its_key() {
        let vault = Vault::new(&["crawler"]);
        let (agent, decision) = vault
            .gate
            .decide(Some("crawler"), &Target::parse(ALLOWED).unwrap());
        assert_eq!(decision, APPROVED);
        assert_eq!(
            agent.unwrap().identity,
            Identity::WebBotAuth(KEYID.to_string())
        );
    }

    #[test]
    fn a_refused_domain_names_the_agent() {
        let vault = Vault::new(&["crawler"]);
        assert_eq!(
            vault.decide("crawler", FORBIDDEN),
            named("crawler", DOMAIN_NOT_ALLOWED)
        );
    }

    #[test]
    fn an_unknown_token_names_nobody() {
        let vault = Vault::new(&["crawler"]);
        assert_eq!(vault.decide("guess", ALLOWED), (None, UNAUTHORIZED));

        let no_token = vault.gate.decide(None, &Target::parse(ALLOWED).unwrap());
        assert_eq!(no_token, (None, UNAUTHORIZED));
    }

    #[test]
    fn a_nostr_agent_signs_no_http_request() {
        let vault = Vault::new(&["crawler", "bot"]);
        assert_eq!(vault.decide("bot", ALLOWED), named("bot", UNAUTHORIZED));
    }

    #[test]
    fn every_request_costs_a_token_allowed_or_not() {
        let vault = Vault::new(&["crawler"]);
        assert_eq!(
            vault.decide("crawler", FORBIDDEN),
            named("crawler", DOMAIN_NOT_ALLOWED)
        );
        assert_eq!(vault.decide("crawler", ALLOWED), named("crawler", APPROVED));
        // The third request is over the burst of two, allowed domain or not.
        assert_eq!(
            vault.decide("crawler", ALLOWED),
            named("crawler", RATE_LIMITED)
        );
        assert_eq!(
            vault.decide("crawler", FORBIDDEN),
            named("crawler", RATE_LIMITED)
        );
    }

    #[test]
    fn an_agent_over_its_rate_does_not_slow_another() {
        let vault = Vault::new(&["crawler", "buyer"]);
        for _ in 0..3 {
            vault.decide("crawler", ALLOWED);
        }
        assert_eq!(
            vault.decide("crawler", ALLOWED),
            named("crawler", RATE_LIMITED)
        );
        assert_eq!(
            vault.decide("buyer", "https://shop.example/cart"),
            named("buyer", APPROVED)
        );
    }

    #[test]
    fn a_revoked_agent_is_refused_on_its_very_next_request() {
        let vault = Vault::new(&["crawler", "buyer"]);
        assert_eq!(vault.decide("crawler", ALLOWED), named("crawler", APPROVED));

        vault.set_agents(&["buyer"]);
        // The vault no longer knows whose token this was.
        assert_eq!(vault.decide("crawler", ALLOWED), (None, UNAUTHORIZED));
        assert_eq!(
            vault.decide("buyer", "https://shop.example/cart"),
            named("buyer", APPROVED)
        );
    }

    #[test]
    fn an_agent_the_policy_does_not_name_signs_nothing() {
        let vault = Vault::new(&["stray"]);
        for _ in 0..3 {
            assert_eq!(
                vault.decide("stray", ALLOWED),
                named("stray", DOMAIN_NOT_ALLOWED)
            );
        }
    }
}
