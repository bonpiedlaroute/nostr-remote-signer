//! Cloudflare's `web-bot-auth`, as the website of these tests: given a request as it
//! arrives and the public keys a directory publishes, it rebuilds the signature base and
//! computes the thumbprints by itself. Nothing of ours takes part in the verification.

// Each test binary uses its share of this module.
#![allow(dead_code)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use ed25519_dalek::SigningKey;
use enclave_remote_signer::profiles::web_bot_auth::signer::SignatureHeaders;
use web_bot_auth::components::{
    CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParameters,
};
use web_bot_auth::keyring::{JSONWebKeySet, KeyRing, Thumbprintable};
use web_bot_auth::message_signatures::SignedMessage;
use web_bot_auth::{ImplementationError, SignatureAgentLink, WebBotAuthVerifier};

/// A request as a website receives it.
pub struct Received<'a> {
    pub method: &'a str,
    pub authority: &'a str,
    pub path: &'a str,
    pub headers: SignatureHeaders,
}

impl SignedMessage for Received<'_> {
    fn lookup_component(&self, name: &CoveredComponent) -> Vec<String> {
        let value = match name {
            CoveredComponent::HTTP(HTTPField { name, parameters }) => match name.as_str() {
                "signature" => self.headers.signature.clone(),
                "signature-input" => self.headers.signature_input.clone(),
                "signature-agent" => match parameters.0.as_slice() {
                    [] => self.headers.signature_agent.clone(),
                    // One member of the dictionary: its value, without `key=`.
                    [HTTPFieldParameters::Key(key)] => {
                        match self.headers.signature_agent.split_once('=') {
                            Some((member, value)) if member == key => value.to_string(),
                            _ => return vec![],
                        }
                    }
                    _ => return vec![],
                },
                _ => return vec![],
            },
            CoveredComponent::Derived(DerivedComponent::Authority { .. }) => self.authority.into(),
            CoveredComponent::Derived(DerivedComponent::Method { .. }) => self.method.into(),
            CoveredComponent::Derived(DerivedComponent::Path { .. }) => self.path.into(),
            CoveredComponent::Derived(_) => return vec![],
        };
        vec![value]
    }
}

/// The keys a website finds in the agent's directory: public keys, as JWKs.
pub fn directory(keys: &[&SigningKey]) -> KeyRing {
    let mut keyring = KeyRing::default();
    for key in keys {
        let jwk = Thumbprintable::OKP {
            crv: "Ed25519".to_string(),
            x: BASE64URL.encode(key.verifying_key().as_bytes()),
        };
        keyring.try_import_jwk(&jwk).unwrap();
    }
    keyring
}

/// The keys a website finds in a JWK Set it fetched, read by Cloudflare's own parser.
pub fn fetched(jwk_set: &str) -> KeyRing {
    let jwk_set: JSONWebKeySet = serde_json::from_str(jwk_set).expect("a JWK Set");
    let mut keyring = KeyRing::default();
    let refused = keyring.import_jwks(jwk_set);
    assert!(refused.iter().all(Option::is_none), "{refused:?}");
    keyring
}

/// Where the request says its agent's keys are published, as the verifier read it.
pub fn signature_agents(verifier: &WebBotAuthVerifier) -> Vec<&str> {
    verifier
        .get_signature_agents()
        .iter()
        .map(|link| match link {
            SignatureAgentLink::Directory(url)
            | SignatureAgentLink::JwksUri(url)
            | SignatureAgentLink::Cimd(url)
            | SignatureAgentLink::LegacyDirectory(url) => url.as_str(),
        })
        .collect()
}

pub fn verify(received: &Received, directory: &KeyRing) -> Result<(), ImplementationError> {
    WebBotAuthVerifier::parse(received)?
        .verify(directory, None)
        .map(|_| ())
}
