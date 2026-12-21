//! Generate the key of a Web Bot Auth agent, sealed into a file.
//!
//! Usage:
//!   BUNKER_PASSPHRASE='…' cargo run -p enclave-remote-signer --features httpsig \
//!     --example seal_web_bot_auth -- [out-path]
//!   BUNKER_ROOT_OF_TRUST=aws-kms BUNKER_KMS_KEY_ID='…' \
//!     cargo run -p enclave-remote-signer --features aws,httpsig \
//!     --example seal_web_bot_auth -- [out-path]
//!
//! The key is drawn in this process and leaves it sealed: it is never printed, and nobody
//! ever types it. Prints its `keyid`, which is the `identity` of the agent in the agents
//! file, and the public key a key directory publishes.

use std::fs::OpenOptions;
use std::io::Write;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use enclave_remote_signer::profiles::web_bot_auth::keys;
use enclave_remote_signer::unwrap;

#[tokio::main]
async fn main() -> Result<()> {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "web_bot_auth.sealed.json".to_string());
    let unwrapper = unwrap::from_env().await?;

    let key = keys::generate();
    let sealed = keys::seal(&key, unwrapper.as_ref()).await?;

    // Never over a key that already exists: it would be lost, and with it every
    // signature its agent is known by.
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out)
        .and_then(|mut file| file.write_all(serde_json::to_string_pretty(&sealed)?.as_bytes()))
        .with_context(|| format!("cannot write {out}"))?;

    let public = key.verifying_key();
    println!("sealed with : {}", unwrapper.name());
    println!("written to  : {out}");
    println!("keyid       : {}", keys::thumbprint(&public));
    println!("public key  : {}", BASE64URL.encode(public.as_bytes()));
    Ok(())
}
