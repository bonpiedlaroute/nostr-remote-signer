//! Interoperability: what the vault signs, verified by Cloudflare's `web-bot-auth`, the
//! implementation of the draft's authors.
//!
//! The verifier is given the request as a website receives it, and the public key as a
//! key directory publishes it. It rebuilds the signature base and computes the key's
//! thumbprint by itself: nothing of ours takes part in the verification.

#![cfg(feature = "httpsig")]

use cloudflare::{Received, directory, fetched, verify};
use ed25519_dalek::SigningKey;
use enclave_remote_signer::profiles::web_bot_auth::directory::Directory;
use enclave_remote_signer::profiles::web_bot_auth::keys;
use enclave_remote_signer::profiles::web_bot_auth::signer::{
    AgentSigner, SignatureAgent, SignatureHeaders, Target, fresh_nonce,
};
use enclave_remote_signer_core::unix_now;
use web_bot_auth::{ImplementationError, SignatureAgentLink, WebBotAuthError, WebBotAuthVerifier};

mod cloudflare;

const AGENT: &str = "https://agent.example/keys.json";

/// What the agent asked the vault to sign.
const METHOD: &str = "GET";
const TARGET: &str = "https://Shop.example/orders/42?page=2";

/// The same request, as the website sees it arrive.
const RECEIVED_AUTHORITY: &str = "shop.example";
const RECEIVED_PATH: &str = "/orders/42";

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

fn signer(key: SigningKey) -> AgentSigner {
    AgentSigner::new(key, SignatureAgent::parse(AGENT).unwrap())
}

fn sign(signer: &AgentSigner, created: u64) -> SignatureHeaders {
    let target = Target::parse(TARGET).unwrap();
    signer
        .sign(METHOD, &target, created, &fresh_nonce().unwrap())
        .unwrap()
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

/// The JWK Set the vault publishes at `AGENT` when it holds `keys`, as a website fetches it.
fn published(keys: &[&SigningKey]) -> String {
    let signers: Vec<_> = keys.iter().map(|key| signer((*key).clone())).collect();
    let directory = serde_json::to_value(Directory::of(&signers)).unwrap();
    directory[AGENT].to_string()
}

#[test]
fn cloudflare_reads_the_directory_the_vault_publishes() {
    let key = keys::generate();
    let received = Received::as_sent(sign(&signer(key.clone()), unix_now()));

    verify(&received, &fetched(&published(&[&key])))
        .expect("the signature names a key Cloudflare finds in the directory");
}

/// A rotation as the draft describes it (§5.5.2): the new key beside the old one, then
/// the old one taken out.
#[test]
fn cloudflare_follows_a_key_rotation() {
    let (old, new) = (keys::generate(), keys::generate());
    let by_old = Received::as_sent(sign(&signer(old.clone()), unix_now()));
    let by_new = Received::as_sent(sign(&signer(new.clone()), unix_now()));

    // Both published: the agent may sign with either, whichever its credential names.
    let both = fetched(&published(&[&old, &new]));
    verify(&by_old, &both).expect("the old key still verifies");
    verify(&by_new, &both).expect("the new key already verifies");

    // The old key is taken out: what it signed no longer verifies.
    let only_new = fetched(&published(&[&new]));
    verify(&by_new, &only_new).expect("the new key verifies alone");
    let refusal = verify(&by_old, &only_new);
    assert!(
        matches!(refusal, Err(ImplementationError::NoSuchKey)),
        "{refusal:?}"
    );
}
