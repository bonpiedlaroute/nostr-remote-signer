//! Seal a Nostr secret key into a sealed-key file.
//!
//! Usage:
//!   BUNKER_PASSPHRASE='…' cargo run -p enclave-remote-signer --example seal -- [out-path]
//!   BUNKER_ROOT_OF_TRUST=aws-kms BUNKER_KMS_KEY_ID='…' \
//!     cargo run -p enclave-remote-signer --features aws --example seal -- [out-path] [from]
//!
//! Reads the secret from stdin so it never lands in shell history or the process table.
//! With `from`, a file sealed with BUNKER_PASSPHRASE, the secret comes from that file
//! instead: the key moves to another root of trust without ever reaching the terminal.
//! Prints the public key: that is the value to register with `buzz-admin add-member`.

use std::io::{BufRead, Write};

use anyhow::{Context, Result};
use enclave_remote_signer::profiles;
use enclave_remote_signer::sealed::SealedKey;
use enclave_remote_signer::unwrap::{self, passphrase::PassphraseUnwrapper};
use nostr::prelude::*;
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let out = args
        .next()
        .unwrap_or_else(|| "identity.sealed.json".to_string());
    let from = args.next();
    let unwrapper = unwrap::from_env().await?;

    let keys = match from {
        Some(from) => {
            let sealed = SealedKey::read(&from)?;
            let passphrase = PassphraseUnwrapper::from_env()?;
            Keys::new(profiles::nostr::keys::open(&sealed, &passphrase).await?)
        }
        None => {
            eprint!("secret key (nsec or hex), then Enter: ");
            std::io::stderr().flush()?;
            let mut line = Zeroizing::new(String::new());
            std::io::stdin().lock().read_line(&mut line)?;
            Keys::parse(line.trim()).context("not a valid secret key")?
        }
    };
    let sealed = profiles::nostr::keys::seal(keys.secret_key(), unwrapper.as_ref()).await?;

    std::fs::write(&out, serde_json::to_string_pretty(&sealed)?)
        .with_context(|| format!("cannot write {out}"))?;

    println!("sealed with : {}", unwrapper.name());
    println!("written to  : {out}");
    println!("public key  : {}", keys.public_key().to_bech32()?);
    Ok(())
}
