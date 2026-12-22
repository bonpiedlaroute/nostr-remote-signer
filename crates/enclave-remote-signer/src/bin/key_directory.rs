//! The key directory of the Web Bot Auth profile: serves the public keys the vault wrote,
//! and holds none itself.
//!
//! Usage:
//!   cargo run -p enclave-remote-signer --features httpsig --bin key-directory
//!
//! Listens in plain HTTP on a local address: whatever terminates TLS for the URLs the
//! agents sign under forwards to it, with the `Host` it received.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use enclave_remote_signer::env_or;
use enclave_remote_signer::profiles::web_bot_auth::directory::{self, Directory};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "key_directory=info,enclave_remote_signer=info".into()),
        )
        .init();

    let listen: SocketAddr = env_or("BUNKER_KEY_DIRECTORY_LISTEN", "127.0.0.1:7778")
        .parse()
        .context("BUNKER_KEY_DIRECTORY_LISTEN must be ip:port")?;
    let file = PathBuf::from(directory::path());

    // Read once before listening: a directory with nothing to serve says so here, not
    // to the first website that asks.
    let published = Directory::read(&file)?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot listen on {listen}"))?;

    println!("key directory : {}", file.display());
    println!("listening on  : http://{}", listener.local_addr()?);
    for location in published.locations() {
        println!("serves        : {location}");
    }

    tokio::select! {
        served = directory::serve(listener, file) => served,
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}
