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

#[cfg(feature = "httpsig")]
mod cloudflare;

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
        Self::start_with(program, test, policy, async |_| Vec::new()).await
    }

    /// The same, once `prepare` has added to the vault's files, with the environment
    /// variables it returns.
    async fn start_with(
        program: &str,
        test: &str,
        policy: &str,
        prepare: impl AsyncFnOnce(&Path) -> Vec<(&'static str, PathBuf)>,
    ) -> Self {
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
        let more = prepare(&dir).await;
        let vault = Self {
            daemon: spawn_daemon(program, &dir, &relay_url, &more),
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

fn spawn_daemon(
    program: &str,
    dir: &Path,
    relay_url: &RelayUrl,
    more: &[(&'static str, PathBuf)],
) -> Child {
    let output = File::create(dir.join("daemon.log")).unwrap();
    Command::new(program)
        .envs(more.iter().map(|(name, value)| (name, value)))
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

/// The Web Bot Auth path, through the same binary: an agent asks over the local socket,
/// and a website (Cloudflare's verifier) checks what it got.
#[cfg(feature = "httpsig")]
mod http {
    use std::os::unix::fs::PermissionsExt;

    use ed25519_dalek::SigningKey;
    use enclave_remote_signer::profiles::web_bot_auth::keys;
    use enclave_remote_signer::profiles::web_bot_auth::signer::SignatureHeaders;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::{Request, StatusCode};
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixStream;

    use super::*;
    use crate::cloudflare::{self, Received};

    const KEY_DIRECTORY: &str = env!("CARGO_BIN_EXE_key-directory");

    const CRAWLER_TOKEN: &str = "token-of-crawler";
    const DIRECTORY_HOST: &str = "crawler.example";
    const DIRECTORY_PATH: &str = "/.well-known/http-message-signatures-directory";
    const DIRECTORY: &str = "https://crawler.example/.well-known/http-message-signatures-directory";

    /// The policy of the Nostr tests, and `crawler` allowed `burst` requests to one website.
    fn policy(burst: u32) -> String {
        let mut policy: Value = serde_json::from_str(&super::policy(20)).unwrap();
        policy["web_bot_auth"] = json!({ "agents": { "crawler": {
            "allowed_domains": ["shop.example"],
            "rate_limit": { "burst": burst, "per_second": 0.001 },
        }}});
        policy.to_string()
    }

    /// What the operator edits before sending SIGHUP: the agents that sign HTTP requests,
    /// as `(name, token)`, all with the key named `keyid`.
    fn write_http_agents(dir: &Path, keyid: &str, agents: &[(&str, &str)]) {
        let agents: Vec<Value> = agents
            .iter()
            .map(|(name, token)| {
                json!({
                    "name": name,
                    "profile": "web-bot-auth",
                    "identity": keyid,
                    "token_sha256": token_hash(token),
                })
            })
            .collect();
        let file = json!({ "agents": agents }).to_string();
        fs::write(dir.join("agents.json"), file).unwrap();
    }

    /// A vault that also holds `key`, for `crawler` to sign HTTP requests with.
    async fn start(test: &str, burst: u32, key: &SigningKey) -> Vault {
        let keyid = keys::thumbprint(&key.verifying_key());
        Vault::start_with(VAULT, test, &policy(burst), async |dir| {
            let unwrapper = PassphraseUnwrapper::from_env().unwrap();
            let sealed = keys::seal(key, &unwrapper).await.unwrap();
            let sealed_path = dir.join("crawler.sealed.json");
            fs::write(&sealed_path, serde_json::to_string(&sealed).unwrap()).unwrap();

            let listing = json!([{ "key": sealed_path, "signature_agent": DIRECTORY }]);
            let listing_path = dir.join("web_bot_auth.json");
            fs::write(&listing_path, listing.to_string()).unwrap();

            write_http_agents(dir, &keyid, &[("crawler", CRAWLER_TOKEN)]);
            vec![
                ("BUNKER_WEB_BOT_AUTH", listing_path),
                ("BUNKER_HTTP_SOCKET", socket(dir)),
                ("BUNKER_KEY_DIRECTORY", published(dir)),
            ]
        })
        .await
    }

    fn socket(dir: &Path) -> PathBuf {
        dir.join("sign.sock")
    }

    /// The file the vault writes its public keys to.
    fn published(dir: &Path) -> PathBuf {
        dir.join("key_directory.json")
    }

    /// A running `key-directory`, serving what the vault of `dir` published.
    struct KeyDirectory {
        process: Child,
        address: String,
    }

    impl KeyDirectory {
        async fn start(dir: &Path) -> Self {
            // A port that was free a moment ago.
            let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = free.local_addr().unwrap().to_string();
            drop(free);

            let process = Command::new(KEY_DIRECTORY)
                .env("BUNKER_KEY_DIRECTORY", published(dir))
                .env("BUNKER_KEY_DIRECTORY_LISTEN", &address)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("the key directory must start");
            let directory = Self { process, address };

            let deadline = Instant::now() + DAEMON_DEADLINE;
            while directory.fetch("unknown.example", "/").await.is_err() {
                assert!(
                    Instant::now() < deadline,
                    "the key directory never answered"
                );
                tokio::time::sleep(POLL).await;
            }
            directory
        }

        /// What a website gets at `https://<host><path>`, once TLS is terminated: the
        /// status, the media type and the body.
        async fn fetch(&self, host: &str, path: &str) -> reqwest::Result<(u16, String, String)> {
            let response = reqwest::Client::new()
                .get(format!("http://{}{path}", self.address))
                .header("host", host)
                .send()
                .await?;
            let status = response.status().as_u16();
            let media_type = response.headers()["content-type"]
                .to_str()
                .unwrap()
                .to_string();
            Ok((status, media_type, response.text().await?))
        }
    }

    impl Drop for KeyDirectory {
        fn drop(&mut self) {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }

    /// Asks the vault to sign `method` on `url`, as an agent does: one HTTP request on
    /// the socket. Returns the status and the JSON body of the answer.
    async fn ask(
        vault: &Vault,
        token: Option<&str>,
        method: &str,
        url: &str,
    ) -> (StatusCode, Value) {
        let stream = UnixStream::connect(socket(&vault.dir)).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection);

        let mut request = Request::post("/sign").header("host", "vault");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let body = json!({ "method": method, "url": url }).to_string();
        let request = request.body(Full::new(Bytes::from(body))).unwrap();

        let response = sender.send_request(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// The lines of the journal that are about HTTP requests, as `agent method authority:
    /// approved` or `…: <reason>`.
    fn http_decisions(journal: &Journal) -> Vec<String> {
        journal
            .lines
            .iter()
            .filter(|l| l["profile"] == "web-bot-auth")
            .map(|l| {
                let outcome = l["reason"].as_str().or(l["decision"].as_str()).unwrap();
                format!(
                    "{} {} {}: {outcome}",
                    l["agent"].as_str().unwrap_or("-"),
                    l["method"].as_str().unwrap(),
                    l["authority"].as_str().unwrap()
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn an_agent_gets_a_request_signed_and_a_website_verifies_it() {
        let key = keys::generate();
        let mut vault = start("http-sign", 20, &key).await;

        let mode = fs::metadata(socket(&vault.dir))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the socket is its owner's alone");

        let asked = "https://Shop.example/orders/42?page=2&session=s3cret";
        let (status, signed) = ask(&vault, Some(CRAWLER_TOKEN), "GET", asked).await;
        assert_eq!(status, StatusCode::OK, "{signed}");
        assert_eq!(
            signed["url"],
            "https://shop.example/orders/42?page=2&session=s3cret"
        );

        // The request as the website sees it arrive, with the three headers added.
        let header = |name: &str| signed[name].as_str().unwrap().to_string();
        let received = Received {
            method: "GET",
            authority: "shop.example",
            path: "/orders/42",
            headers: SignatureHeaders {
                signature: header("signature"),
                signature_input: header("signature_input"),
                signature_agent: header("signature_agent"),
            },
        };
        assert_eq!(
            received.headers.signature_agent,
            format!("sig1=\"{DIRECTORY}\"")
        );

        // The website fetches the keys where `Signature-Agent` says, from a process that
        // holds none, and verifies with what it got.
        let directory = KeyDirectory::start(&vault.dir).await;
        let (status, media_type, jwk_set) = directory
            .fetch(DIRECTORY_HOST, DIRECTORY_PATH)
            .await
            .unwrap();
        assert_eq!(status, 200, "{jwk_set}");
        assert_eq!(
            media_type,
            "application/http-message-signatures-directory+json"
        );
        assert!(jwk_set.contains(&keys::thumbprint(&key.verifying_key())));
        cloudflare::verify(&received, &cloudflare::fetched(&jwk_set))
            .expect("Cloudflare's verifier accepts what the vault signed");

        // The same path on another host names nobody.
        let (status, _, _) = directory
            .fetch("other.example", DIRECTORY_PATH)
            .await
            .unwrap();
        assert_eq!(status, 404);

        // A connection left open must not keep the vault from stopping.
        let _idle = UnixStream::connect(socket(&vault.dir)).await.unwrap();
        let journal = vault.stop().await;
        assert_eq!(
            http_decisions(&journal),
            ["crawler GET shop.example: approved"]
        );
        let line = journal
            .lines
            .iter()
            .find(|l| l["profile"] == "web-bot-auth")
            .unwrap();
        assert_eq!(line["identity"], keys::thumbprint(&key.verifying_key()));
        assert_eq!(line["caller"], Value::Null);

        // Metadata only: the website, never the path, the query or the credential.
        for secret in ["orders", "s3cret", CRAWLER_TOKEN] {
            assert!(!journal.raw.contains(secret), "{}", journal.raw);
        }
    }

    #[tokio::test]
    async fn the_vault_refuses_and_the_journal_says_why() {
        let key = keys::generate();
        let mut vault = start("http-refuse", 3, &key).await;
        let allowed = "https://shop.example/cart";

        let refusals = [
            (
                ask(
                    &vault,
                    Some(CRAWLER_TOKEN),
                    "GET",
                    "https://bank.example/transfer?to=s3cret",
                )
                .await,
                (StatusCode::FORBIDDEN, "domain_not_allowed"),
            ),
            (
                ask(&vault, Some("a-guess"), "GET", allowed).await,
                (StatusCode::UNAUTHORIZED, "unauthorized"),
            ),
            (
                ask(&vault, None, "GET", allowed).await,
                (StatusCode::UNAUTHORIZED, "unauthorized"),
            ),
            // A Nostr agent's token is worth nothing here.
            (
                ask(&vault, Some(BOT_TOKEN), "GET", allowed).await,
                (StatusCode::UNAUTHORIZED, "unauthorized"),
            ),
        ];
        for ((status, body), (expected, reason)) in refusals {
            assert_eq!((status, body), (expected, json!({ "error": reason })));
        }

        // Plain HTTP is not a request the vault signs: no decision, no journal line.
        let (status, body) = ask(
            &vault,
            Some(CRAWLER_TOKEN),
            "GET",
            "http://shop.example/cart",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        // Three requests in all for `crawler`, and the refused one was the first.
        for _ in 0..2 {
            let (status, body) = ask(&vault, Some(CRAWLER_TOKEN), "POST", allowed).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let (status, body) = ask(&vault, Some(CRAWLER_TOKEN), "POST", allowed).await;
        assert_eq!(
            (status, body),
            (
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "error": "rate_limited" })
            )
        );

        let journal = vault.stop().await;
        assert_eq!(
            http_decisions(&journal),
            [
                "crawler GET bank.example: domain_not_allowed",
                "- GET shop.example: unauthorized",
                "- GET shop.example: unauthorized",
                "- GET shop.example: unauthorized",
                "crawler POST shop.example: approved",
                "crawler POST shop.example: approved",
                "crawler POST shop.example: rate_limited",
            ]
        );
        for secret in ["transfer", "s3cret", "a-guess", CRAWLER_TOKEN] {
            assert!(!journal.raw.contains(secret), "{}", journal.raw);
        }
    }

    #[tokio::test]
    async fn sighup_revokes_an_http_agent() {
        let key = keys::generate();
        // A budget no polling can exhaust: a rate refusal must not pass for a revocation.
        let mut vault = start("http-sighup", 1000, &key).await;
        let allowed = "https://shop.example/cart";

        let (status, _) = ask(&vault, Some(CRAWLER_TOKEN), "GET", allowed).await;
        assert_eq!(status, StatusCode::OK);

        let keyid = keys::thumbprint(&key.verifying_key());
        write_http_agents(&vault.dir, &keyid, &[]);
        vault.signal(libc::SIGHUP);

        // The reload is asynchronous: the token works until the vault has read the file,
        // then never again.
        let deadline = Instant::now() + DAEMON_DEADLINE;
        while ask(&vault, Some(CRAWLER_TOKEN), "GET", allowed).await.0 == StatusCode::OK {
            assert!(Instant::now() < deadline, "SIGHUP did not revoke the agent");
            tokio::time::sleep(POLL).await;
        }
        let (status, body) = ask(&vault, Some(CRAWLER_TOKEN), "GET", allowed).await;
        assert_eq!(
            (status, body),
            (StatusCode::UNAUTHORIZED, json!({ "error": "unauthorized" }))
        );

        let journal = vault.stop().await;
        let decisions = http_decisions(&journal);
        assert_eq!(decisions[0], "crawler GET shop.example: approved");
        // The vault no longer knows whose token it was.
        assert_eq!(
            decisions.last().unwrap(),
            "- GET shop.example: unauthorized"
        );
    }

    /// An enclave image always sets the variable, and leaves it empty for a vault that
    /// signs no HTTP request.
    #[tokio::test]
    async fn an_empty_keys_path_leaves_the_profile_off() {
        let policy = super::policy(20);
        let mut vault = Vault::start_with(VAULT, "http-off", &policy, async |dir| {
            vec![
                ("BUNKER_WEB_BOT_AUTH", PathBuf::new()),
                ("BUNKER_HTTP_SOCKET", socket(dir)),
                ("BUNKER_KEY_DIRECTORY", published(dir)),
            ]
        })
        .await;

        // It serves Nostr, or `start_with` would not have returned, and nothing else.
        assert!(!socket(&vault.dir).exists());
        assert!(!published(&vault.dir).exists());
        vault.stop().await;
    }
}
