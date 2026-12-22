//! A NIP-46 bunker with envelope-encrypted key custody, serving several identities.
//!
//! Every decision leaves one line in an append-only journal. Agents are revoked at
//! runtime: edit the agents file, then SIGHUP.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Context, Result};
use enclave_remote_signer::access::{self, Agents, Identity};
use enclave_remote_signer::audit_log::audit_channel;
use enclave_remote_signer::profiles::nostr::actions::Gate;
use enclave_remote_signer::profiles::nostr::policy::Policy;
use enclave_remote_signer::profiles::nostr::{identities, serve};
#[cfg(feature = "httpsig")]
use enclave_remote_signer::profiles::web_bot_auth;
use enclave_remote_signer::{env_or, hardening, unwrap};
use nostr::nips::nip19::ToBech32;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tokio::task::JoinSet;

/// Transport relay: the bunker's own (`bunker-relay`) unless `BUNKER_RELAY` says otherwise.
const DEFAULT_RELAY: &str = "ws://127.0.0.1:7777";

/// Pending journal records before the writer is considered behind. Losses beyond that are
/// counted and written as an `audit_gap` line, never silently dropped.
const AUDIT_QUEUE: usize = 1024;

/// Public for the `bunkerd` alias, which runs this file under the vault's former name.
#[tokio::main]
pub async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                // The binary's own name: `enclave_signerd`, or `bunkerd` for the alias.
                concat!(
                    env!("CARGO_CRATE_NAME"),
                    "=info,enclave_remote_signer=info,nostr_connect=info,nostr_sdk=warn"
                )
                .into()
            }),
        )
        .init();

    // Before anything touches a secret: no swap, no core dumps.
    let hardening = hardening::harden();

    // The root of trust. Chosen HERE, by process configuration — never by the sealed
    // file, which an attacker with disk write access could otherwise downgrade.
    let unwrapper = unwrap::from_env().await?;

    let relay = env_or("BUNKER_RELAY", DEFAULT_RELAY);
    let identities_path = env_or("BUNKER_IDENTITIES", "identities.json");
    let identities = identities::load(&identities_path, unwrapper.as_ref()).await?;
    let served: HashSet<Identity> = identities
        .iter()
        .map(|k| Identity::Nostr(k.user.public_key()))
        .collect();

    // The keys that sign HTTP requests, if the vault is given any: without them it signs
    // none, and opens no socket.
    #[cfg(feature = "httpsig")]
    let http_keys_path = std::env::var("BUNKER_WEB_BOT_AUTH").ok();
    #[cfg(feature = "httpsig")]
    let http_signers = match &http_keys_path {
        Some(path) => web_bot_auth::identities::load(path, unwrapper.as_ref()).await?,
        None => Vec::new(),
    };
    #[cfg(feature = "httpsig")]
    let served: HashSet<Identity> = http_signers
        .iter()
        .map(|signer| Identity::WebBotAuth(signer.keyid().to_string()))
        .chain(served)
        .collect();

    // Default-deny policy. No policy file, no daemon: refusing to start beats approving
    // everything by accident.
    let policy_path = env_or("BUNKER_POLICY", "policy.json");
    let policy_file = std::fs::read_to_string(&policy_path)
        .with_context(|| format!("cannot read policy at {policy_path}"))?;
    let policy = Policy::from_json(&policy_file)
        .with_context(|| format!("invalid policy at {policy_path}"))?;
    #[cfg(feature = "httpsig")]
    let http_policy = web_bot_auth::policy::Policy::from_json(&policy_file)
        .with_context(|| format!("invalid policy at {policy_path}"))?;

    // Before the agents are read, so that no reload is missed, and before serving: the
    // default action of SIGHUP kills the process.
    let mut hangup = signal(SignalKind::hangup())?;
    let agents_path = access::agents_path();
    let (agents_tx, agents_rx) = watch::channel(Arc::new(Agents::load(&agents_path, &served)?));

    // Journal: the signing path only ever does a non-blocking try_send; a dedicated thread
    // makes every batch durable. A path, or vsock://CID:PORT in an enclave, which has no
    // disk: its parent keeps the journal.
    let audit_path = env_or("BUNKER_AUDIT_LOG", "audit.log");
    let (audit, receiver) = audit_channel(AUDIT_QUEUE);
    let writer = match audit_path.strip_prefix("vsock://") {
        Some(addr) => receiver.spawn_vsock(addr),
        None => receiver.spawn_writer(&audit_path),
    }
    .with_context(|| format!("cannot open audit log at {audit_path}"))?;

    let signers: Vec<String> = identities
        .iter()
        .map(|k| k.signer.public_key().to_hex())
        .collect();
    println!("\ntransport relay                  : {relay}");
    println!("BUNKER_RELAY_SIGNERS             : {}", signers.join(","));
    println!("root of trust                    : {}", unwrapper.name());
    println!(
        "memory locked / core dumps off   : {} / {}",
        hardening.memory_locked, hardening.core_dumps_disabled
    );
    println!("identities                       : {identities_path}");
    println!("policy                           : {policy_path}");
    println!("agents                           : {agents_path}");
    println!(
        "reload agents                    : kill -HUP {}",
        std::process::id()
    );
    println!("audit log                        : {audit_path}\n");

    let mut serving = JoinSet::new();

    #[cfg(feature = "httpsig")]
    if let Some(keys_path) = http_keys_path {
        let socket = env_or("BUNKER_HTTP_SOCKET", "web_bot_auth.sock");
        let listener = web_bot_auth::server::bind(socket.as_ref())
            .with_context(|| format!("cannot listen at {socket}"))?;

        // The public keys, for `key-directory` to serve: written before the first
        // signature, so that no signature names a key nobody can fetch.
        let directory = web_bot_auth::directory::path();
        web_bot_auth::directory::Directory::of(&http_signers).write(directory.as_ref())?;

        println!("Web Bot Auth keys   : {keys_path}");
        println!("Web Bot Auth socket : {socket}");
        println!("key directory       : {directory}");
        for signer in &http_signers {
            println!("keyid               : {}", signer.keyid());
            println!("Signature-Agent     : {}\n", signer.agent().as_str());
        }

        let gate = web_bot_auth::gate::Gate::new(http_policy, agents_rx.clone());
        let service = web_bot_auth::service::Service::new(gate, http_signers, audit.clone());
        serving.spawn(web_bot_auth::server::serve(listener, Arc::new(service)));
    }

    let gate = Gate::new(policy, agents_rx, audit);
    for bunker in serve::spawn(&mut serving, identities, &relay, gate)? {
        println!("identity   : {}", bunker.identity.to_bech32()?);
        println!("bunker URI : {}\n", bunker.uri);
    }

    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            agents_tx.send_replace(Arc::new(access::reload(&agents_path, &served)));
        }
    });

    tracing::info!("bunker listening - Ctrl-C to stop");

    // Flush the journal before reporting.
    let outcome = tokio::select! {
        Some(res) = serving.join_next() => res
            .context("serve loop panicked")
            .and_then(|r| r.context("serve loop failed")),
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown requested");
            Ok(())
        }
    };
    serving.shutdown().await;

    match writer.join() {
        Ok(Ok(())) => tracing::info!("audit log flushed"),
        Ok(Err(e)) => tracing::error!(error = %e, "audit writer failed"),
        Err(_) => tracing::error!("audit writer panicked"),
    }

    outcome
}
