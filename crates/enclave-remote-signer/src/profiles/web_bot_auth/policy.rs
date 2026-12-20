//! What each agent may sign, decided in memory.
//!
//! Default-deny: an agent the file does not name signs nothing, and neither does a domain
//! its entry does not list. Read from the `web_bot_auth` section of the policy file, once
//! at startup; without that section, nobody signs an HTTP request.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, ensure};
use enclave_remote_signer_core::DenyReason;
use serde::Deserialize;

use super::signer::Target;
use crate::rate::RateConfig;

/// The policy file, as this profile reads it. The fields beside the section are the Nostr
/// profile's: it reads the same file, and refuses the ones nobody knows.
#[derive(Debug, Deserialize)]
struct PolicyFile {
    #[serde(default)]
    web_bot_auth: Section,
}

/// `deny_unknown_fields` from here down: a typo fails loudly instead of silently producing
/// a policy that refuses everything.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Section {
    /// By agent name, as the agents file names it.
    agents: HashMap<String, AgentFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentFile {
    allowed_domains: Vec<String>,
    rate_limit: RateConfig,
}

#[derive(Debug, Clone)]
struct AgentPolicy {
    allowed_domains: HashSet<String>,
    rate_limit: RateConfig,
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    agents: HashMap<String, AgentPolicy>,
}

impl Policy {
    pub fn from_json(raw: &str) -> Result<Self> {
        let file: PolicyFile = serde_json::from_str(raw)?;

        let mut agents = HashMap::new();
        for (name, agent) in file.web_bot_auth.agents {
            let at = format!("web_bot_auth.agents.{name}");
            agent.rate_limit.validate(&format!("{at}.rate_limit"))?;

            let mut allowed_domains = HashSet::new();
            for domain in agent.allowed_domains {
                check_domain(&domain)
                    .with_context(|| format!("{at}.allowed_domains: `{domain}`"))?;
                allowed_domains.insert(domain);
            }
            let policy = AgentPolicy {
                allowed_domains,
                rate_limit: agent.rate_limit,
            };
            agents.insert(name, policy);
        }
        Ok(Self { agents })
    }

    /// Pure function of the request: no state, no clock, no I/O.
    pub fn evaluate(&self, agent: &str, target: &Target) -> Result<(), DenyReason> {
        match self.agents.get(agent) {
            Some(policy) if policy.allowed_domains.contains(target.authority()) => Ok(()),
            _ => Err(DenyReason::DomainNotAllowed),
        }
    }

    /// The rate of each agent the policy names.
    pub fn rate_limits(&self) -> impl Iterator<Item = (&str, RateConfig)> {
        self.agents
            .iter()
            .map(|(name, policy)| (name.as_str(), policy.rate_limit))
    }
}

/// A domain is written exactly as a signature names it, since that is what it is compared
/// to: anything else would be an entry that never matches, and nobody would know.
fn check_domain(domain: &str) -> Result<()> {
    // Read as a host name like any other: it would allow nothing.
    ensure!(
        !domain.contains('*'),
        "no wildcard: list each host by its name"
    );
    let target = Target::parse(&format!("https://{domain}/")).context("not a host name")?;
    ensure!(
        target.authority() == domain,
        "write it `{}`",
        target.authority()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = r#"{
        "web_bot_auth": {
            "agents": {
                "crawler": {
                    "allowed_domains": ["example.com", "api.example.com:8443"],
                    "rate_limit": { "burst": 10, "per_second": 1.0 }
                },
                "buyer": {
                    "allowed_domains": ["shop.example"],
                    "rate_limit": { "burst": 2, "per_second": 0.1 }
                }
            }
        }
    }"#;

    fn evaluate(policy: &Policy, agent: &str, url: &str) -> Result<(), DenyReason> {
        policy.evaluate(agent, &Target::parse(url).unwrap())
    }

    /// `POLICY`, with the domains of `crawler` replaced by one.
    fn with_domain(domain: &str) -> Result<Policy> {
        Policy::from_json(&POLICY.replace("\"example.com\", \"api.example.com:8443\"", domain))
    }

    #[test]
    fn allows_a_listed_domain() {
        let p = Policy::from_json(POLICY).unwrap();
        assert_eq!(evaluate(&p, "crawler", "https://example.com/a?x=1"), Ok(()));
        assert_eq!(evaluate(&p, "crawler", "https://EXAMPLE.com:443/"), Ok(()));
        assert_eq!(
            evaluate(&p, "crawler", "https://api.example.com:8443/v1"),
            Ok(())
        );
    }

    #[test]
    fn refuses_an_unlisted_domain() {
        let p = Policy::from_json(POLICY).unwrap();
        for url in [
            "https://other.example/",
            // A subdomain is another host, and so is another port.
            "https://www.example.com/",
            "https://example.com:8443/",
            "https://api.example.com/",
            // The host is what follows the credentials, whatever they look like.
            "https://example.com@evil.example/",
            "https://example.com.evil.example/",
        ] {
            assert_eq!(
                evaluate(&p, "crawler", url),
                Err(DenyReason::DomainNotAllowed),
                "{url}"
            );
        }
    }

    #[test]
    fn an_agent_has_its_own_domains() {
        let p = Policy::from_json(POLICY).unwrap();
        assert_eq!(evaluate(&p, "buyer", "https://shop.example/cart"), Ok(()));
        assert_eq!(
            evaluate(&p, "buyer", "https://example.com/"),
            Err(DenyReason::DomainNotAllowed)
        );
        assert_eq!(
            evaluate(&p, "crawler", "https://shop.example/cart"),
            Err(DenyReason::DomainNotAllowed)
        );
    }

    #[test]
    fn an_agent_the_policy_does_not_name_signs_nothing() {
        let p = Policy::from_json(POLICY).unwrap();
        assert_eq!(
            evaluate(&p, "stranger", "https://example.com/"),
            Err(DenyReason::DomainNotAllowed)
        );
    }

    #[test]
    fn an_agent_has_its_own_rate() {
        let p = Policy::from_json(POLICY).unwrap();
        let rates: HashMap<_, _> = p.rate_limits().collect();
        assert_eq!(rates.len(), 2);
        assert_eq!(rates["crawler"].burst, 10);
        assert_eq!(rates["buyer"].burst, 2);
    }

    #[test]
    fn the_shipped_example_policy_lets_nobody_sign_http() {
        // The section is optional: a policy written before it existed stays valid.
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../policy.example.json");
        let p = Policy::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(
            evaluate(&p, "crawler", "https://example.com/"),
            Err(DenyReason::DomainNotAllowed)
        );
        assert_eq!(p.rate_limits().count(), 0);
    }

    #[test]
    fn rejects_a_domain_that_would_never_match() {
        for domain in [
            "\"Example.com\"",
            "\"example.com:443\"",
            "\"example.com/\"",
            "\"example.com/shop\"",
            "\"https://example.com\"",
            "\"user@example.com\"",
            "\"*.example.com\"",
            "\"b\u{fc}cher.example\"",
            "\"\"",
        ] {
            assert!(with_domain(domain).is_err(), "{domain} accepted");
        }
        assert!(with_domain("\"xn--bcher-kva.example\"").is_ok());
        assert!(with_domain("\"[::1]:8443\"").is_ok());
    }

    #[test]
    fn an_agent_may_be_allowed_nothing() {
        let p = with_domain("").unwrap();
        assert_eq!(
            evaluate(&p, "crawler", "https://example.com/"),
            Err(DenyReason::DomainNotAllowed)
        );
    }

    #[test]
    fn rejects_a_misspelt_field() {
        for (field, typo) in [
            ("allowed_domains", "allowed_domain"),
            ("\"agents\"", "\"agent\""),
            ("rate_limit", "rate_limits"),
        ] {
            let bad = POLICY.replace(field, typo);
            assert!(Policy::from_json(&bad).is_err(), "{typo} accepted");
        }
    }

    #[test]
    fn rejects_a_zero_rate() {
        let bad = POLICY.replace("\"burst\": 10", "\"burst\": 0");
        assert!(Policy::from_json(&bad).is_err());
    }
}
