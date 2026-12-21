//! `sign_http`: from what an agent asks to what it gets back, with one journal line on
//! the way. Nothing here knows how the request arrived: the local socket is in `server`.

use std::collections::HashMap;

use anyhow::{Context, Result};
use enclave_remote_signer_core::{AuditRecord, AuditSink, Decision, DenyReason, Profile, unix_now};
use http::Method;
use serde::Serialize;

use super::gate::Gate;
use super::signer::{AgentSigner, Target, fresh_nonce};
use crate::access::{Agent, Identity};

/// What the agent adds to its request, and where that request has to go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Signed {
    pub signature: String,
    pub signature_input: String,
    pub signature_agent: String,
    /// The URL as the vault read it, which is the one the signature is for.
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Signed(Signed),
    Refused(DenyReason),
    /// Not a request to sign, so not a decision: nothing is journaled. Says why, without
    /// repeating what was sent.
    Invalid(String),
    /// Approved, and the vault failed to sign: its own fault, told in its log.
    Failed,
}

#[derive(Debug)]
pub struct Service<S> {
    gate: Gate,
    /// By `keyid`, which is how an agent names its key.
    signers: HashMap<String, AgentSigner>,
    audit: S,
}

impl<S: AuditSink> Service<S> {
    pub fn new(gate: Gate, signers: Vec<AgentSigner>, audit: S) -> Self {
        let signers = signers
            .into_iter()
            .map(|signer| (signer.keyid().to_string(), signer))
            .collect();
        Self {
            gate,
            signers,
            audit,
        }
    }

    /// Decides on the request `method` `url` from whoever holds `token`, journals the
    /// decision, and signs if it is approved.
    pub fn sign(&self, token: Option<&str>, method: &str, url: &str) -> Outcome {
        let (method, target) = match read(method, url) {
            Ok(request) => request,
            Err(e) => return Outcome::Invalid(format!("{e:#}")),
        };

        let (agent, decision) = self.gate.decide(token, &target);
        let signer = agent.as_ref().and_then(|agent| self.signer_of(agent));

        tracing::info!(
            agent = agent.as_ref().map_or("-", |a| a.name.as_str()),
            method = %method,
            authority = target.authority(),
            approved = decision.is_approved(),
            "request decided"
        );
        // The authority and nothing more of the URL: a path or a query may hold a secret.
        self.audit.record(AuditRecord {
            at: unix_now(),
            profile: Profile::WebBotAuth,
            identity: signer.map(|s| s.keyid().to_string()),
            caller: None,
            agent: agent.map(|a| a.name),
            method: method.to_string(),
            kind: None,
            authority: Some(target.authority().to_string()),
            decision,
        });

        if let Decision::Denied(reason) = decision {
            return Outcome::Refused(reason);
        }
        match signed(signer, &method, &target) {
            Ok(signed) => Outcome::Signed(signed),
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "an approved request was not signed");
                Outcome::Failed
            }
        }
    }

    /// The key `agent` signs with, if it is an agent of this profile.
    fn signer_of(&self, agent: &Agent) -> Option<&AgentSigner> {
        match &agent.identity {
            Identity::WebBotAuth(keyid) => self.signers.get(keyid),
            Identity::Nostr(_) => None,
        }
    }
}

/// The request to sign, or why it is not one. The errors do not repeat the URL.
fn read(method: &str, url: &str) -> Result<(Method, Target)> {
    let method = Method::from_bytes(method.as_bytes()).context("not an HTTP method")?;
    Ok((method, Target::parse(url)?))
}

fn signed(signer: Option<&AgentSigner>, method: &Method, target: &Target) -> Result<Signed> {
    let signer = signer.context("the vault does not hold the key of the agent")?;
    let headers = signer.sign(method.as_str(), target, unix_now(), &fresh_nonce()?)?;
    Ok(Signed {
        signature: headers.signature,
        signature_input: headers.signature_input,
        signature_agent: headers.signature_agent,
        url: target.as_str().to_string(),
    })
}

#[cfg(test)]
pub(super) mod tests {
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};

    use tokio::sync::watch;

    use super::super::policy::Policy;
    use super::super::signer::SignatureAgent;
    use super::super::test_vectors::{RFC_TEST_KEY_THUMBPRINT as KEYID, rfc_test_key};
    use super::*;
    use crate::access::{Agents, token_hash};

    const POLICY: &str = r#"{
        "web_bot_auth": {
            "agents": {
                "crawler": {
                    "allowed_domains": ["example.com"],
                    "rate_limit": { "burst": 100, "per_second": 0.001 }
                }
            }
        }
    }"#;

    pub(in super::super) const TOKEN: &str = "token-of-crawler";
    const AGENT_URL: &str = "https://signature-agent.test";

    /// A journal kept in memory.
    #[derive(Debug, Default, Clone)]
    pub(in super::super) struct Recorder(Arc<Mutex<Vec<AuditRecord>>>);

    impl AuditSink for Recorder {
        fn record(&self, record: AuditRecord) {
            self.0.lock().unwrap().push(record);
        }
    }

    impl Recorder {
        pub(in super::super) fn lines(&self) -> Vec<String> {
            let records = self.0.lock().unwrap();
            records.iter().map(AuditRecord::to_json_line).collect()
        }
    }

    /// A vault holding the RFC test key, with `crawler` as its only agent: a hundred
    /// requests, on `example.com`.
    pub(in super::super) fn service() -> (Service<Recorder>, Recorder) {
        let agents = serde_json::json!({ "agents": [{
            "name": "crawler",
            "profile": "web-bot-auth",
            "identity": KEYID,
            "token_sha256": token_hash(TOKEN),
        }]})
        .to_string();
        let served = HashSet::from([Identity::WebBotAuth(KEYID.to_string())]);
        let agents = Agents::from_json(&agents, &served).unwrap();
        // The sender may go: the gate reads the list it was given.
        let (_, agents) = watch::channel(Arc::new(agents));

        let gate = Gate::new(Policy::from_json(POLICY).unwrap(), agents);
        let signer = AgentSigner::new(rfc_test_key(), SignatureAgent::parse(AGENT_URL).unwrap());
        let journal = Recorder::default();
        (Service::new(gate, vec![signer], journal.clone()), journal)
    }

    #[test]
    fn an_approved_request_gets_the_three_headers_and_its_url() {
        let (service, journal) = service();
        let outcome = service.sign(Some(TOKEN), "GET", "https://Example.com/a/../b?x=1");

        let Outcome::Signed(signed) = outcome else {
            panic!("not signed: {outcome:?}");
        };
        assert_eq!(signed.url, "https://example.com/b?x=1");
        assert!(signed.signature.starts_with("sig1=:"));
        assert!(
            signed
                .signature_input
                .contains(&format!("keyid=\"{KEYID}\""))
        );
        assert_eq!(signed.signature_agent, format!("sig1=\"{AGENT_URL}\""));

        let lines = journal.lines();
        assert_eq!(lines.len(), 1);
        let line: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(line["agent"], "crawler");
        assert_eq!(line["authority"], "example.com");
        assert_eq!(line["decision"], "approved");
        assert_eq!(line["identity"], KEYID);
        assert_eq!(line["method"], "GET");
        assert_eq!(line["profile"], "web-bot-auth");
    }

    #[test]
    fn a_refused_request_is_journaled_and_not_signed() {
        let (service, journal) = service();

        let forbidden = service.sign(Some(TOKEN), "GET", "https://other.example/");
        assert_eq!(forbidden, Outcome::Refused(DenyReason::DomainNotAllowed));
        let stranger = service.sign(Some("guess"), "GET", "https://example.com/");
        assert_eq!(stranger, Outcome::Refused(DenyReason::Unauthorized));
        let nobody = service.sign(None, "GET", "https://example.com/");
        assert_eq!(nobody, Outcome::Refused(DenyReason::Unauthorized));

        let lines = journal.lines();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains(r#""agent":"crawler""#), "{}", lines[0]);
        assert!(lines[0].contains(r#""reason":"domain_not_allowed""#));
        // Nobody proved to be an agent: the line names no agent and no key.
        for line in &lines[1..] {
            assert!(line.contains(r#""agent":null"#), "{line}");
            assert!(line.contains(r#""identity":null"#), "{line}");
            assert!(line.contains(r#""reason":"unauthorized""#), "{line}");
        }
    }

    #[test]
    fn the_journal_never_holds_the_path_or_the_query() {
        let (service, journal) = service();
        service.sign(
            Some(TOKEN),
            "GET",
            "https://example.com/s3cret-path?token=s3cret",
        );
        service.sign(
            Some(TOKEN),
            "GET",
            "https://other.example/s3cret-path?token=s3cret",
        );

        let lines = journal.lines();
        assert_eq!(lines.len(), 2);
        assert!(
            lines.iter().all(|line| !line.contains("s3cret")),
            "{lines:?}"
        );
    }

    #[test]
    fn what_is_not_a_request_to_sign_is_not_a_decision() {
        let (service, journal) = service();
        for (method, url) in [
            ("GET", "http://example.com/?token=s3cret"),
            ("GET", "example.com/?token=s3cret"),
            ("GET /admin", "https://example.com/"),
            ("", "https://example.com/"),
        ] {
            let outcome = service.sign(Some(TOKEN), method, url);
            let Outcome::Invalid(why) = outcome else {
                panic!("{method:?} {url:?}: {outcome:?}");
            };
            assert!(!why.contains("s3cret"), "{why}");
        }
        assert!(journal.lines().is_empty());
    }
}
