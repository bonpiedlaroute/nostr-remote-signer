//! Interoperability: what the vault signs, verified by Cloudflare's `web-bot-auth`, the
//! implementation of the draft's authors.
//!
//! The verifier is given the request as a website receives it, and the public key as a
//! key directory publishes it. It rebuilds the signature base and computes the key's
//! thumbprint by itself: nothing of ours takes part in the verification.

#![cfg(feature = "httpsig")]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use ed25519_dalek::SigningKey;
use enclave_remote_signer::profiles::web_bot_auth::keys;
use enclave_remote_signer::profiles::web_bot_auth::signer::{
    AgentSigner, SignatureAgent, SignatureHeaders, fresh_nonce,
};
use enclave_remote_signer_core::unix_now;
use url::Url;
use web_bot_auth::components::{
    CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParameters,
};
use web_bot_auth::keyring::{KeyRing, Thumbprintable};
use web_bot_auth::message_signatures::SignedMessage;
use web_bot_auth::{ImplementationError, SignatureAgentLink, WebBotAuthError, WebBotAuthVerifier};

const AGENT: &str = "https://agent.example/keys.json";

/// What the agent asked the vault to sign.
const METHOD: &str = "GET";
const TARGET: &str = "https://Shop.example/orders/42?page=2";

/// The same request, as the website sees it arrive.
const RECEIVED_AUTHORITY: &str = "shop.example";
const RECEIVED_PATH: &str = "/orders/42";

/// A request as a website receives it.
struct Received {
    method: &'static str,
    authority: &'static str,
    path: &'static str,
    headers: SignatureHeaders,
}

impl Received {
    fn as_sent(headers: SignatureHeaders) -> Self {
        Self {
            method: METHOD,
            authority: RECEIVED_AUTHORITY,
            path: RECEIVED_PATH,
            headers,
        }
    }
}

impl SignedMessage for Received {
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

fn signer(key: SigningKey) -> AgentSigner {
    AgentSigner::new(key, SignatureAgent::parse(AGENT).unwrap())
}

fn sign(signer: &AgentSigner, created: u64) -> SignatureHeaders {
    let target = Url::parse(TARGET).unwrap();
    signer
        .sign(METHOD, &target, created, &fresh_nonce().unwrap())
        .unwrap()
}

/// The keys a website finds in the agent's directory: public keys, as JWKs.
fn directory(keys: &[&SigningKey]) -> KeyRing {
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

fn verify(received: &Received, directory: &KeyRing) -> Result<(), ImplementationError> {
    WebBotAuthVerifier::parse(received)?
        .verify(directory, None)
        .map(|_| ())
}

#[test]
fn cloudflare_verifies_what_the_vault_signs() {
    let key = keys::generate();
    let received = Received::as_sent(sign(&signer(key.clone()), unix_now()));

    let verifier = WebBotAuthVerifier::parse(&received).unwrap();
    let agents: Vec<&str> = verifier
        .get_signature_agents()
        .iter()
        .map(|link| match link {
            SignatureAgentLink::Directory(url)
            | SignatureAgentLink::JwksUri(url)
            | SignatureAgentLink::Cimd(url)
            | SignatureAgentLink::LegacyDirectory(url) => url.as_str(),
        })
        .collect();
    assert_eq!(agents, [AGENT]);

    verifier
        .verify(&directory(&[&key]), None)
        .expect("Cloudflare's verifier accepts the signature");
}

#[test]
fn cloudflare_refuses_the_signature_anywhere_else() {
    let key = keys::generate();
    let headers = sign(&signer(key.clone()), unix_now());
    let directory = directory(&[&key]);
    verify(&Received::as_sent(headers.clone()), &directory).expect("valid as sent");

    let elsewhere = [
        Received {
            method: "DELETE",
            ..Received::as_sent(headers.clone())
        },
        Received {
            authority: "other.example",
            ..Received::as_sent(headers.clone())
        },
        Received {
            path: "/orders/43",
            ..Received::as_sent(headers.clone())
        },
    ];
    for received in &elsewhere {
        let refusal = verify(received, &directory);
        assert!(
            matches!(refusal, Err(ImplementationError::FailedToVerify(_))),
            "on {} {}{}: {refusal:?}",
            received.method,
            received.authority,
            received.path
        );
    }
}

#[test]
fn cloudflare_refuses_another_agent_name_on_the_same_signature() {
    let key = keys::generate();
    let mut headers = sign(&signer(key.clone()), unix_now());
    headers.signature_agent = r#"sig1="https://impostor.example/keys.json""#.to_string();

    let refusal = verify(&Received::as_sent(headers), &directory(&[&key]));
    assert!(
        matches!(refusal, Err(ImplementationError::FailedToVerify(_))),
        "{refusal:?}"
    );
}

#[test]
fn cloudflare_refuses_a_signature_past_its_minute() {
    let key = keys::generate();
    let two_minutes_ago = unix_now() - 120;
    let received = Received::as_sent(sign(&signer(key.clone()), two_minutes_ago));

    let refusal = verify(&received, &directory(&[&key]));
    assert!(
        matches!(
            refusal,
            Err(ImplementationError::WebBotAuth(
                WebBotAuthError::SignatureIsExpired
            ))
        ),
        "{refusal:?}"
    );
}

#[test]
fn cloudflare_refuses_a_key_the_directory_no_longer_lists() {
    let retired = keys::generate();
    let current = keys::generate();
    let received = Received::as_sent(sign(&signer(retired), unix_now()));

    let refusal = verify(&received, &directory(&[&current]));
    assert!(
        matches!(refusal, Err(ImplementationError::NoSuchKey)),
        "{refusal:?}"
    );
}
