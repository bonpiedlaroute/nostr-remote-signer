//! The safety net for the Nostr path: the real `enclave-signerd` binary, a real NIP-46 client, a
//! relay applying the bunker's own admission policy, and the journal as it lands on disk.
//!
//! Nothing here calls the vault's code directly: what these tests pin is what an agent
//! and an operator observe, so they must keep passing unchanged whatever is refactored
//! behind the binary.

use std::collections::HashSet;
use std::fmt::Debug;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use enclave_remote_signer::access::token_hash;
use enclave_remote_signer::profiles;
use enclave_remote_signer::profiles::nostr::relay::BunkerOnly;
use enclave_remote_signer::rate::RateConfig;
use enclave_remote_signer::unwrap::passphrase::{PASSPHRASE_ENV, PassphraseUnwrapper};
use nostr_connect::prelude::*;
use nostr_sdk::prelude::LocalRelay;
use serde_json::{Value, json};

/// The vault, and the name it had before: the same program.
const VAULT: &str = env!("CARGO_BIN_EXE_enclave-signerd");
const FORMER_NAME: &str = env!("CARGO_BIN_EXE_bunkerd");

const PASSPHRASE: &str = "correct horse battery staple";
const BOT_TOKEN: &str = "token-of-bot";

/// One request, answered by a vault that is up.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// One probe of a vault that may not be listening yet: a request sent too early is lost.
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);
/// The vault opens two sealed keys (scrypt) before it listens, and must exit when told.
const DAEMON_DEADLINE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(50);

/// The relay must not be what refuses: these tests are about the vault's decisions.
const RELAY_RATE: RateConfig = RateConfig {
    burst: 1000,
    per_second: 1000.0,
};

/// Kind 9 only. No refill to speak of, so a burst is an exact budget.
fn policy(per_caller_burst: u32) -> String {
    json!({
        "allowed_methods": ["connect", "get_public_key", "sign_event", "ping"],
        "allowed_kinds": [9],
        "rate_limit": {
            "per_caller": { "burst": per_caller_burst, "per_second": 0.001 },
            "global": { "burst": 1000, "per_second": 0.001 },
        },
    })
    .to_string()
}

fn unsigned(author: PublicKey, kind: u16, content: &str) -> UnsignedEvent {
    UnsignedEvent::new(author, Timestamp::now(), Kind::from(kind), [], content)
}

fn assert_rejected<T: Debug>(result: Result<T, Error>) {
    match result {
        Err(e) if e.kind() == ErrorKind::Rejected => {}
        other => panic!("expected a rejection, got {other:?}"),
    }
}

/// The journal once the vault has stopped.
struct Journal {
    raw: String,
    lines: Vec<Value>,
}

impl Journal {
    /// The lines of one caller, as `method: approved` or `method: <reason>`.
    fn decisions_for(&self, caller: PublicKey) -> Vec<String> {
        self.lines_for(caller)
            .map(|l| {
                let outcome = l["reason"].as_str().or(l["decision"].as_str()).unwrap();
                format!("{}: {outcome}", l["method"].as_str().unwrap())
            })
            .collect()
    }

    fn lines_for(&self, caller: PublicKey) -> impl Iterator<Item = &Value> {
        let caller = caller.to_hex();
        self.lines.iter().filter(move |l| l["caller"] == caller)
    }
}

/// A running `enclave-signerd` serving one identity, its relay, and its files in a private directory.
struct Vault {
    dir: PathBuf,
    daemon: Child,
    /// Held so that the relay lives as long as the vault.
    _relay: LocalRelay,
    relay_url: RelayUrl,
    transport: PublicKey,
    identity: PublicKey,
}

impl Vault {
    /// Starts the vault with `bot` as its only agent, and returns once it answers.
    async fn start(test: &str, policy: &str) -> Self {
        Self::start_binary(VAULT, test, policy).await
    }

    /// The same, from the binary at `program`.
    async fn start_binary(program: &str, test: &str, policy: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("e2e-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // SAFETY: every test of this binary sets the same value, so the race is benign.
        unsafe { std::env::set_var(PASSPHRASE_ENV, PASSPHRASE) };
        let unwrapper = PassphraseUnwrapper::from_env().unwrap();
        let transport = seal(&dir.join("signer.sealed.json"), &unwrapper).await;
        let identity = seal(&dir.join("identity.sealed.json"), &unwrapper).await;

        let identities = json!([{
            "signer": dir.join("signer.sealed.json"),
            "user": dir.join("identity.sealed.json"),
        }]);
        fs::write(dir.join("identities.json"), identities.to_string()).unwrap();
        fs::write(dir.join("policy.json"), policy).unwrap();

        let relay = LocalRelay::builder()
            .write_policy(BunkerOnly::new(
                HashSet::from([transport]),
                RELAY_RATE,
                RELAY_RATE,
            ))
            .build();
        relay.run().await.unwrap();
        let relay_url = relay.url().await;

        write_agents(&dir, identity, &[("bot", BOT_TOKEN)]);
        let vault = Self {
            daemon: spawn_daemon(program, &dir, &relay_url),
            dir,
            _relay: relay,
            relay_url,
            transport,
            identity,
        };
        vault.wait_until_serving().await;
        vault
    }

    /// The vault subscribes to its relay some time after it starts, and a request sent
    /// before that is lost. A refusal is the first proof that it listens.
    async fn wait_until_serving(&self) {
        let deadline = Instant::now() + DAEMON_DEADLINE;
        loop {
            let (_, probe) = self.client(None, PROBE_TIMEOUT);
            let answer = probe.get_public_key_async().await;
            probe.shutdown().await;
            match answer {
                Err(e) if e.kind() == ErrorKind::Rejected => return,
                _ if Instant::now() < deadline => {}
                other => panic!("the vault never answered: {other:?}"),
            }
        }
    }

    /// A NIP-46 client with a fresh transport key, which is how the journal names it.
    fn agent(&self, token: Option<&str>) -> (PublicKey, NostrConnect) {
        self.client(token, REQUEST_TIMEOUT)
    }

    fn client(&self, token: Option<&str>, timeout: Duration) -> (PublicKey, NostrConnect) {
        let keys = Keys::generate();
        let caller = keys.public_key();
        let uri = NostrConnectUri::Bunker {
            remote_signer_public_key: self.transport,
            relays: vec![self.relay_url.clone()],
            secret: token.map(String::from),
        };
        (caller, NostrConnect::new(uri, keys, timeout, None).unwrap())
    }

    fn signal(&self, signal: libc::c_int) {
        // SAFETY: kill takes a pid and a signal number, and touches no memory.
        let rc = unsafe { libc::kill(self.daemon.id() as libc::pid_t, signal) };
        assert_eq!(rc, 0, "cannot signal the vault");
    }

    /// Stops the vault as an operator does, and reads the journal it leaves behind.
    async fn stop(&mut self) -> Journal {
        self.signal(libc::SIGINT);
        let deadline = Instant::now() + DAEMON_DEADLINE;
        let status = loop {
            if let Some(status) = self.daemon.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "the vault did not stop");
            tokio::time::sleep(POLL).await;
        };
        assert!(status.success(), "the vault exited with {status}");

        let raw = fs::read_to_string(self.dir.join("audit.log")).unwrap();
        let lines = raw
            .lines()
            .map(|l| serde_json::from_str(l).expect("every journal line is JSON"))
            .collect();
        Journal { raw, lines }
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        if std::thread::panicking() {
            let output = fs::read_to_string(self.dir.join("daemon.log")).unwrap_or_default();
            eprintln!("--- vault output ---\n{output}");
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn spawn_daemon(program: &str, dir: &Path, relay_url: &RelayUrl) -> Child {
    let output = File::create(dir.join("daemon.log")).unwrap();
    Command::new(program)
        .env("BUNKER_ROOT_OF_TRUST", "passphrase")
        .env(PASSPHRASE_ENV, PASSPHRASE)
        .env("BUNKER_IDENTITIES", dir.join("identities.json"))
        .env("BUNKER_POLICY", dir.join("policy.json"))
        .env("BUNKER_AGENTS", dir.join("agents.json"))
        .env("BUNKER_AUDIT_LOG", dir.join("audit.log"))
        .env("BUNKER_RELAY", relay_url.to_string())
        .stdin(Stdio::null())
        .stdout(output.try_clone().unwrap())
        .stderr(output)
        .spawn()
        .expect("the vault must start")
}

/// What the operator edits before sending SIGHUP: `(name, token)` for each agent.
fn write_agents(dir: &Path, identity: PublicKey, agents: &[(&str, &str)]) {
    let agents: Vec<Value> = agents
        .iter()
        .map(|(name, token)| {
            json!({
                "name": name,
                "identity": identity.to_hex(),
                "token_sha256": token_hash(token),
            })
        })
        .collect();
    let file = json!({ "agents": agents }).to_string();
    fs::write(dir.join("agents.json"), file).unwrap();
}

/// A fresh key, sealed at `path`. Only its public half ever leaves this function.
async fn seal(path: &Path, unwrapper: &PassphraseUnwrapper) -> PublicKey {
    let keys = Keys::generate();
    let sealed = profiles::nostr::keys::seal(keys.secret_key(), unwrapper)
        .await
        .unwrap();
    fs::write(path, serde_json::to_string(&sealed).unwrap()).unwrap();
    keys.public_key()
}

#[tokio::test]
async fn an_agent_gets_an_event_signed_by_a_key_it_never_holds() {
    const CONTENT: &str = "TOP SECRET payload";
    let mut vault = Vault::start("sign", &policy(20)).await;
    let (caller, agent) = vault.agent(Some(BOT_TOKEN));

    assert_eq!(agent.get_public_key_async().await.unwrap(), vault.identity);
    let event = agent
        .sign_event_async(unsigned(vault.identity, 9, CONTENT))
        .await
        .unwrap();
    assert_eq!(event.pubkey, vault.identity);
    assert_eq!(event.content, CONTENT);
    event.verify().expect("the vault's signature must verify");
    agent.shutdown().await;

    let journal = vault.stop().await;
    assert_eq!(
        journal.decisions_for(caller),
        [
            "connect: approved",
            "get_public_key: approved",
            "sign_event: approved"
        ]
    );
    let signed = journal.lines_for(caller).last().unwrap();
    assert_eq!(signed["agent"], "bot");
    assert_eq!(signed["identity"], vault.identity.to_hex());
    assert_eq!(signed["kind"], 9);
    assert!(signed["at"].as_u64().unwrap() > 0);

    // Metadata only: neither what was signed nor the credential that allowed it.
    assert!(!journal.raw.contains(CONTENT), "{}", journal.raw);
    assert!(!journal.raw.contains(BOT_TOKEN), "{}", journal.raw);
}

#[tokio::test]
async fn the_former_name_bunkerd_still_serves() {
    let mut vault = Vault::start_binary(FORMER_NAME, "alias", &policy(20)).await;
    let (caller, agent) = vault.agent(Some(BOT_TOKEN));

    assert_eq!(agent.get_public_key_async().await.unwrap(), vault.identity);
    agent.shutdown().await;

    let journal = vault.stop().await;
    assert_eq!(
        journal.decisions_for(caller),
        ["connect: approved", "get_public_key: approved"]
    );
}

#[tokio::test]
async fn the_policy_refuses_and_the_journal_says_why() {
    let mut vault = Vault::start("policy", &policy(20)).await;
    let (caller, agent) = vault.agent(Some(BOT_TOKEN));
    let (stranger, no_token) = vault.agent(Some("guessed"));

    assert_rejected(
        agent
            .sign_event_async(unsigned(vault.identity, 1, "a note"))
            .await,
    );
    assert_rejected(agent.nip44_decrypt_async(&vault.identity, "opaque").await);
    // A refusal does not close the session.
    let allowed = unsigned(vault.identity, 9, "a message");
    agent.sign_event_async(allowed).await.unwrap();
    assert_rejected(no_token.get_public_key_async().await);
    agent.shutdown().await;
    no_token.shutdown().await;

    let journal = vault.stop().await;
    assert_eq!(
        journal.decisions_for(caller),
        [
            "connect: approved",
            "sign_event: kind_not_allowed",
            "nip44_decrypt: method_not_allowed",
            "sign_event: approved"
        ]
    );
    let refused = journal.lines_for(caller).nth(1).unwrap();
    assert_eq!(refused["decision"], "denied");
    assert_eq!(refused["kind"], 1);
    assert_eq!(refused["agent"], "bot");

    assert_eq!(journal.decisions_for(stranger), ["connect: unauthorized"]);
    assert!(journal.lines_for(stranger).all(|l| l["agent"].is_null()));
}

#[tokio::test]
async fn a_caller_over_its_rate_is_refused() {
    // Three requests, `connect` included.
    let mut vault = Vault::start("rate", &policy(3)).await;
    let (caller, agent) = vault.agent(Some(BOT_TOKEN));

    for _ in 0..2 {
        let allowed = unsigned(vault.identity, 9, "within budget");
        agent.sign_event_async(allowed).await.unwrap();
    }
    assert_rejected(
        agent
            .sign_event_async(unsigned(vault.identity, 9, "one too many"))
            .await,
    );
    agent.shutdown().await;

    let journal = vault.stop().await;
    assert_eq!(
        journal.decisions_for(caller),
        [
            "connect: approved",
            "sign_event: approved",
            "sign_event: approved",
            "sign_event: rate_limited"
        ]
    );
}

#[tokio::test]
async fn sighup_revokes_an_agent_on_its_open_session() {
    // A budget no polling can exhaust: a rate refusal must not pass for a revocation.
    let mut vault = Vault::start("sighup", &policy(1000)).await;
    let (caller, agent) = vault.agent(Some(BOT_TOKEN));
    let before = unsigned(vault.identity, 9, "before");
    agent.sign_event_async(before).await.unwrap();

    write_agents(&vault.dir, vault.identity, &[]);
    vault.signal(libc::SIGHUP);

    // The reload is asynchronous: the session stays valid until the vault has read the
    // file, then never again.
    let deadline = Instant::now() + DAEMON_DEADLINE;
    while let Ok(_signed) = agent
        .sign_event_async(unsigned(vault.identity, 9, "after"))
        .await
    {
        assert!(Instant::now() < deadline, "SIGHUP did not revoke the agent");
        tokio::time::sleep(POLL).await;
    }
    assert_rejected(
        agent
            .sign_event_async(unsigned(vault.identity, 9, "again"))
            .await,
    );

    // Its token no longer opens a session either.
    let (restarted, reconnecting) = vault.agent(Some(BOT_TOKEN));
    assert_rejected(reconnecting.get_public_key_async().await);
    agent.shutdown().await;
    reconnecting.shutdown().await;

    let journal = vault.stop().await;
    let decisions = journal.decisions_for(caller);
    assert_eq!(
        decisions[..2],
        ["connect: approved", "sign_event: approved"]
    );
    assert_eq!(decisions[decisions.len() - 2..], ["sign_event: revoked"; 2]);
    // The journal still names the agent it has just cut off.
    assert_eq!(journal.lines_for(caller).last().unwrap()["agent"], "bot");
    assert_eq!(journal.decisions_for(restarted), ["connect: unauthorized"]);
}
