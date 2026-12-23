//! Acceptance test of the Web Bot Auth profile: get an HTTP request signed while holding
//! no signing key, then check the signature the way a website does.
//!
//! Usage:
//!   cargo run --features httpsig --example sign_http -- <token file> <url> [method]
//!
//! What this proves: this process holds a token and nothing else. It tells the vault
//! which request it is about to make, and gets back the three headers that sign it, or a
//! refusal when the policy does not allow that website to this agent. Either way, the
//! vault's journal has one more line.
//!
//! The signature is not taken on the vault's word. Playing the website, this process
//! fetches the agent's public keys from `key-directory` and hands the request to
//! Cloudflare's `web-bot-auth`, which rebuilds what was signed by itself.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail, ensure};
use enclave_remote_signer::profiles::web_bot_auth::signature_base::authority;
use enclave_remote_signer::profiles::web_bot_auth::signer::SignatureHeaders;
use enclave_remote_signer::profiles::web_bot_auth::{directory, server};
use hyper::StatusCode;
use url::Url;
use web_bot_auth::WebBotAuthVerifier;

use cloudflare::Received;

// The agent and the website of the tests: the same code asks and verifies here.
#[path = "../tests/agent/mod.rs"]
mod agent;
#[path = "../tests/cloudflare/mod.rs"]
mod cloudflare;

const USAGE: &str =
    "usage: cargo run --features httpsig --example sign_http -- <token file> <url> [method]";

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let token_file = args.next().context(USAGE)?;
    let url = args.next().context(USAGE)?;
    let method = args.next().unwrap_or_else(|| "GET".to_string());
    // The only secret this process holds: it names the agent, and signs nothing.
    let token = fs::read_to_string(&token_file)
        .with_context(|| format!("cannot read the agent's token at {token_file}"))?;

    let socket = server::socket_path();
    println!("the vault's socket : {socket}");
    println!("request to sign    : {method} {url}");

    // 1. Ask. The vault checks the token, the rate and the policy, then signs.
    let (status, answer) =
        agent::ask(Path::new(&socket), Some(token.trim()), &method, &url).await?;
    if status != StatusCode::OK {
        bail!("refused by the vault ({}): {answer}", status.as_u16());
    }
    let field = |name: &str| {
        let value = answer[name].as_str().map(str::to_string);
        value.with_context(|| format!("the vault's answer has no {name}"))
    };
    let headers = SignatureHeaders {
        signature: field("signature")?,
        signature_input: field("signature_input")?,
        signature_agent: field("signature_agent")?,
    };
    let url = Url::parse(&field("url")?)?;

    println!("\n✅ signed by a key this process never held");
    println!("      Signature-Agent : {}", headers.signature_agent);
    println!("      Signature-Input : {}", headers.signature_input);
    println!("      Signature       : {}", headers.signature);

    // 2. The request as the website sees it arrive, with the three headers added.
    let received = Received {
        method: &method,
        authority: &authority(&url)?,
        path: url.path(),
        headers,
    };
    let verifier = WebBotAuthVerifier::parse(&received)
        .map_err(|e| anyhow!("not a Web Bot Auth request: {e:?}"))?;

    // 3. The proof. The website fetches the keys where `Signature-Agent` says: here,
    // from `key-directory`, standing behind whatever serves that URL over TLS.
    let agents = cloudflare::signature_agents(&verifier);
    let [location] = agents.as_slice() else {
        bail!("expected one Signature-Agent, got {agents:?}");
    };
    let location = Url::parse(location)?;
    let listen = directory::listen_address();
    let response = reqwest::Client::new()
        .get(format!("http://{listen}{}", location.path()))
        .header("host", authority(&location)?)
        .send()
        .await
        .with_context(|| format!("no key-directory answers at {listen}: start it to verify"))?;
    ensure!(
        response.status().is_success(),
        "key-directory answered {} for {location}",
        response.status()
    );
    let keys = cloudflare::fetched(&response.text().await?);
    verifier
        .verify(&keys, None)
        .map_err(|e| anyhow!("the website refuses the signature: {e:?}"))?;

    println!("\n✅ accepted by a website: Cloudflare's web-bot-auth, with the keys published at");
    println!("      {location}");
    Ok(())
}
