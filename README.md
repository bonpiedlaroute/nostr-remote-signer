# enclave-remote-signer

A signing vault for AI agents. The agent host holds no secret key, only a revocable
credential. The vault holds the keys, applies a default-deny policy, journals every
decision, and cuts an agent off on its next request when you revoke it.

It signs for two protocols:

- **Nostr**, as a NIP-46 remote signer. Works with any NIP-46 client. Demonstrated against
  a self-hosted Buzz relay.
- **HTTP requests**, with Web Bot Auth (RFC 9421), when built with `--features httpsig`.
  Its signatures are verified by Cloudflare's `web-bot-auth` library.

> **Status: pre-release, unaudited.** Do not trust it with a key you cannot afford to lose.

## How it works

For Nostr; [Web Bot Auth](#web-bot-auth) has its own diagram below.

```
  agent host                   bunker-relay                  enclave-signerd (the vault)
  no secret key                own process, no keys          sealed keys, policy, journal
 ┌────────────────┐  kind     ┌───────────────────────┐     ┌─────────────────────────────┐
 │ agent          │  24133    │ NIP-46 only           │     │ decrypt                     │
 │  token         │──NIP-44──►│ addressed to bunker   │────►│ → credential → rate → policy│
 │  transport key │           │ per-IP + global rate  │     │ → sign (Schnorr, in memory) │
 │                │◄──────────│                       │◄────│ → one journal line          │
 └───────┬────────┘  signed   └───────────────────────┘     └─────────────────────────────┘
         │           event
         │ publishes the signed event
         ▼
   any Nostr relay
```

1. The agent sends encrypted NIP-46 requests to the bunker's transport relay.
2. `bunker-relay` admits only NIP-46 traffic addressed to this bunker, at a bounded rate.
3. `enclave-signerd` checks the agent's credential, the rate limits and the policy, signs
   with the custodied key, and writes one journal line. It never writes the content.
4. The agent publishes the signed event wherever it wants.

## Architecture

The vault is a signing core shared by every protocol, with one signing profile per
protocol. The core knows no protocol; a profile does not know where trust comes from.

```
┌─ the vault: one process ───────────────────────────────────────────────────┐
│ ┌──────────────────────────────────┐  ┌──────────────────────────────────┐ │
│ │ nostr                            │  │ web-bot-auth                     │ │
│ │ arrives      NIP-46, via a relay │  │ arrives      local API           │ │
│ │ key type     secp256k1 (Schnorr) │  │ key type     ed25519             │ │
│ │ signs        Nostr events        │  │ signs        HTTP requests       │ │
│ │ policy       methods, kinds      │  │ policy       domains             │ │
│ └─────────────────┬────────────────┘  └─────────────────┬────────────────┘ │
│                   │  a profile opens only its own keys  │                  │
│ ┌─────────────────▼─────────────────────────────────────▼────────────────┐ │
│ │ core: the same for every profile                                       │ │
│ │ agents       one token and one key per agent, revoked on SIGHUP        │ │
│ │ rate limits  token buckets, checked before anything else               │ │
│ │ journal      one line per decision, metadata only                      │ │
│ │ sealed keys  envelope encryption; profile and key type authenticated   │ │
│ └────────────────────────────────────┬───────────────────────────────────┘ │
│ ┌────────────────────────────────────▼───────────────────────────────────┐ │
│ │ root of trust                                                          │ │
│ │ a passphrase, AWS KMS, or AWS KMS attested from a Nitro Enclave        │ │
│ └────────────────────────────────────────────────────────────────────────┘ │
└────────────────────────────────────────────────────────────────────────────┘
```

- A **key type** is a signature algorithm: `secp256k1` (Schnorr, BIP-340) or `ed25519`.
- A **signing profile** is one protocol: how requests arrive, what gets signed, and what
  the policy can allow. There are two: Nostr, and Web Bot Auth (HTTP message
  signatures, RFC 9421), built with `--features httpsig`.
- **A key belongs to one profile.** A sealed key names its profile and its key type, and
  both are authenticated together with the key: change the label, and the key no longer
  opens. A profile opens only the keys sealed for it, so a Nostr key can never sign an
  HTTP request, nor the reverse.
- Whatever the profile, a request goes through the same checks in the same order (rate
  limit, credential, policy) and leaves one journal line.

### Web Bot Auth

A website can ask automated clients to prove who they are by signing their requests
(HTTP message signatures, RFC 9421, as profiled by the IETF draft
`draft-ietf-webbotauth-httpsig-protocol-01`). The agent asks the vault for that signature
over a local socket, not over Nostr:

```
  agent host                 enclave-signerd (the vault)       key directory
  no signing key             one Ed25519 key per agent         own process, no keys
 ┌────────────────┐  Unix   ┌─────────────────────────────┐   ┌─────────────────────┐
 │ agent          │  socket │ credential → rate → policy  │   │ public keys only,   │
 │  token         │────────►│ → build what gets signed    │──►│ as a JWK Set served │
 │  method + URL  │         │ → sign (Ed25519, in memory) │   │ over HTTPS          │
 │                │◄────────│ → one journal line          │   │                     │
 └───────┬────────┘  three  └─────────────────────────────┘   └──────────▲──────────┘
         │           headers                                             │
         │ sends its request with the three headers                      │ fetches the keys
         ▼                                                               │ and verifies
   any website ──────────────────────────────────────────────────────────┘
```

1. The agent sends the vault its token and the method and URL of the request it is about
   to make. It sends no hash: the vault builds the bytes it signs from that request.
2. The vault checks the token, the rate limits and the policy (is this domain allowed for
   this agent?), signs with the agent's key, and writes one journal line. The line names
   the agent and the domain, never the path or the query.
3. The agent adds the three headers the vault returns (`Signature`, `Signature-Input`,
   `Signature-Agent`) and sends its request.
4. The website fetches the agent's public keys at the URL in `Signature-Agent` and
   verifies the signature. The key directory holds public keys only: the vault produces
   the document, another process serves it. A key is rotated by publishing the new one
   beside the old one, then dropping the old one.

## What it does

| | |
|---|---|
| **Key custody** | Keys are sealed at rest by envelope encryption: a random data key (XChaCha20-Poly1305) wrapped by a root of trust, unwrapped once per key at boot. `enclave-signerd` uses a passphrase (`age`, scrypt) by default, or AWS KMS when built with `--features aws`. In an AWS Nitro Enclave, KMS releases the data keys to the measured image only ([proof](#proof-attested-key-release)). |
| **Memory hygiene** | Core dumps disabled, all memory locked against swap (`mlockall`, Linux only: macOS does not implement it), secrets zeroized on drop, `Debug` output redacted. A test runs the binary and searches its whole output for the key. |
| **Policy** | Default-deny allowlist (`policy.json`): NIP-46 methods and event kinds for Nostr, domains per agent for HTTP requests. |
| **Rate limits** | Token buckets per caller and for the whole bunker, checked before anything else. |
| **Agents** | Each agent has a random token; the vault stores only its SHA-256. One agent acts for one identity. |
| **Revocation** | Remove the agent from `agents.json`, send `SIGHUP`: its next request is refused, open session included. An invalid file revokes every agent instead of keeping a stale list. |
| **Audit journal** | One JSON line per decision: time, identity, caller, agent, method, kind, decision, reason. No content, ever. Append-only, mode 0600, fsync per batch, off the signing path. Lines lost under saturation are counted and recorded. |
| **Several identities** | One process serves every identity in `identities.json`, one `bunker://` URI each. |
| **Transport** | `bunker-relay` is the bunker's own relay. It admits NIP-46 for this bunker only, with per-IP and global rate limits, which bounds how much a flood can make the vault decrypt. |

## Quickstart

Requires Rust 1.95+, `openssl` and `jq`. Three terminals.

**Terminal 1: keys and configuration**

```bash
git clone https://github.com/bonpiedlaroute/enclave-remote-signer
cd enclave-remote-signer

# The root of trust. Keep this passphrase safe: it is the only way to open the keys.
printf 'passphrase: '; read -rs BUNKER_PASSPHRASE; echo; export BUNKER_PASSPHRASE

# Two keys, generated and sealed locally, never displayed: the transport key (the one
# in the bunker:// URI) and the identity your agent will sign as. To custody an
# existing identity instead, run `seal` alone and paste its nsec.
openssl rand -hex 32 | cargo run -q --example seal -- signer.sealed.json
openssl rand -hex 32 | cargo run -q --example seal -- identity.sealed.json

cp identities.example.json identities.json
jq '.allowed_kinds += [1]' policy.example.json > policy.json   # also allow text notes
echo '{ "agents": [] }' > agents.json
```

`seal` prints the public key of each sealed key: first the transport key, then the
identity.

**Terminal 2: the relay, first**

```bash
cd enclave-remote-signer
BUNKER_RELAY_SIGNERS='<public key printed for signer.sealed.json>' \
    cargo run -q --bin bunker-relay
```

**Terminal 1: the vault**

```bash
cargo run -q --bin enclave-signerd
```

`enclave-signerd` prints the identity and its `bunker://` URI. Start the relay first: when
it is missing, `enclave-signerd` retries every 10 to 60 seconds, and requests sent in the
meantime are lost. The vault's former name, `bunkerd`, is kept as an alias: the same
program.

**Terminal 3: an agent**

```bash
cd enclave-remote-signer

# A token for the agent, readable by you only. Register its hash, then reload.
(umask 077; openssl rand -hex 32 | tr -d '\n' > my-agent.token)
jq -n --arg id '<npub printed by enclave-signerd>' \
      --arg h "$(openssl dgst -sha256 -r < my-agent.token | cut -d' ' -f1)" \
      '{agents: [{name: "my-agent", identity: $id, token_sha256: $h}]}' > agents.json
kill -HUP "$(pgrep -x enclave-signerd)"

# Sign remotely: this process never sees the identity's secret key.
URI='<bunker URI printed by enclave-signerd>'
cargo run -q --example sign -- "$URI&secret=$(cat my-agent.token)"

# Revoke, and the same command is refused.
echo '{ "agents": [] }' > agents.json && kill -HUP "$(pgrep -x enclave-signerd)"
cargo run -q --example sign -- "$URI&secret=$(cat my-agent.token)"   # Error: Rejected

jq -c . audit.log
```

### The same for HTTP requests

Web Bot Auth, with the files of the quickstart. An agent gets a request signed for a
website the policy allows, is refused for another, and the journal has both.

**Terminal 1: stop the vault (Ctrl-C), give it a key for HTTP requests, start it again**

```bash
# The agent's key, generated and sealed locally, never displayed. Prints its keyid.
cargo run -q --features httpsig --example seal_web_bot_auth -- crawler.sealed.json
echo '[{ "key": "crawler.sealed.json",
         "signature_agent": "https://crawler.example/.well-known/http-message-signatures-directory" }]' > web_bot_auth.json

# The policy: `crawler` may sign requests to example.com, and to nothing else.
jq '.web_bot_auth.agents.crawler = {allowed_domains: ["example.com"],
                                    rate_limit: {burst: 10, per_second: 1.0}}' policy.json > policy.new && mv policy.new policy.json

# Its token, and its entry among the agents.
(umask 077; openssl rand -hex 32 | tr -d '\n' > crawler.token)
jq --arg id '<keyid printed by seal_web_bot_auth>' \
   --arg h "$(openssl dgst -sha256 -r < crawler.token | cut -d' ' -f1)" \
   '.agents += [{name: "crawler", profile: "web-bot-auth", identity: $id, token_sha256: $h}]' \
   agents.json > agents.new && mv agents.new agents.json

BUNKER_WEB_BOT_AUTH=web_bot_auth.json cargo run -q --features httpsig --bin enclave-signerd
```

**Terminal 3: the agent**

```bash
# The public keys, served by a process that holds no key.
cargo run -q --features httpsig --bin key-directory &

# Allowed: signed, then verified the way a website does it.
cargo run -q --features httpsig --example sign_http -- crawler.token https://example.com/orders/42

# Not allowed: refused, and nothing is signed.
cargo run -q --features httpsig --example sign_http -- crawler.token https://bank.example/transfer

jq -c 'select(.profile == "web-bot-auth")' audit.log
kill %1
```

```
✅ signed by a key this process never held
      Signature-Agent : sig1="https://crawler.example/.well-known/http-message-signatures-directory"
      Signature-Input : sig1=("@authority" "@method" "@path" "signature-agent";key="sig1");created=…
      Signature       : sig1=:S5oG…NAQ==:

✅ accepted by a website: Cloudflare's web-bot-auth, with the keys published at
      https://crawler.example/.well-known/http-message-signatures-directory

Error: refused by the vault (403): {"error":"domain_not_allowed"}
```

```json
{"agent":"crawler","at":1797980605,"authority":"example.com","caller":null,"decision":"approved","identity":"CdS4…qgw","kind":null,"method":"GET","profile":"web-bot-auth","reason":null}
{"agent":"crawler","at":1797980605,"authority":"bank.example","caller":null,"decision":"denied","identity":"CdS4…qgw","kind":null,"method":"GET","profile":"web-bot-auth","reason":"domain_not_allowed"}
```

`sign_http` holds a token and no key. It checks the signature itself, with Cloudflare's
`web-bot-auth` and the keys `key-directory` serves: nothing of the vault takes part in
the verification. The journal names the website, never the path.

## Configuration

`enclave-signerd` reads environment variables and three files. Every file is local to
the operator and ignored by git; the repository ships `*.example.json` templates.

| Variable | Default | |
|---|---|---|
| `BUNKER_ROOT_OF_TRUST` | `passphrase` | `passphrase`; with `--features aws`, `aws-kms`, or `nitro` (KMS, attested from an enclave) |
| `BUNKER_PASSPHRASE` | — (required with `passphrase`) | Root of trust for the sealed keys |
| `BUNKER_KMS_KEY_ID` | — (required with `aws-kms`, `nitro`) | The KMS key that wraps the data keys |
| `BUNKER_IDENTITIES` | `identities.json` | Sealed key pairs to serve, read at boot |
| `BUNKER_POLICY` | `policy.json` | Allowed methods, kinds and rate limits, read at boot |
| `BUNKER_AGENTS` | `agents.json` | Agents and their token hashes, reloaded on `SIGHUP` |
| `BUNKER_AUDIT_LOG` | `audit.log` | The journal |
| `BUNKER_RELAY` | `ws://127.0.0.1:7777` | Transport relay, written into the `bunker://` URIs |

`bunker-relay` reads `BUNKER_RELAY_SIGNERS` (required: the transport keys of the
`bunker://` URIs, comma-separated) and `BUNKER_RELAY_LISTEN` (default `127.0.0.1:7777`).

```jsonc
// identities.json — one entry per identity
[ { "signer": "signer.sealed.json", "user": "identity.sealed.json" } ]

// policy.json — default-deny: anything not listed is refused
{
  "allowed_methods": ["connect", "get_public_key", "sign_event", "ping"],
  "allowed_kinds": [9, 27235],
  "rate_limit": {
    "per_caller": { "burst": 20, "per_second": 2.0 },
    "global": { "burst": 100, "per_second": 10.0 }
  }
}

// agents.json — the token itself never reaches the vault
{ "agents": [ { "name": "my-agent", "identity": "npub1…", "token_sha256": "…" } ] }
```

Signals: `SIGHUP` reloads `agents.json`; `SIGINT` (Ctrl-C) stops after flushing the journal.

### Web Bot Auth

Built with `--features httpsig` and given `BUNKER_WEB_BOT_AUTH`, the vault also signs
HTTP requests, asked for over a local socket, and writes the public keys for
`key-directory` to publish.

| Variable | Default | |
|---|---|---|
| `BUNKER_WEB_BOT_AUTH` | — (the profile is off) | Sealed keys that sign HTTP requests, read at boot |
| `BUNKER_HTTP_SOCKET` | `web_bot_auth.sock` | The Unix socket agents ask on, mode 0600 |
| `BUNKER_KEY_DIRECTORY` | `key_directory.json` | The public keys: written by the vault at boot, read by `key-directory` |

```bash
# A key for the agent, generated and sealed locally, never displayed. Prints its keyid.
cargo run -q --features httpsig --example seal_web_bot_auth -- crawler.sealed.json
```

```jsonc
// web_bot_auth.json — one entry per key, with the URL its public key is published at
[ { "key": "crawler.sealed.json",
    "signature_agent": "https://crawler.example/.well-known/http-message-signatures-directory" } ]

// policy.json — one more section, optional. Default-deny: an agent it does not name
// signs nothing, and a domain is the exact host (and port, unless 443), no wildcard
"web_bot_auth": {
  "agents": {
    "crawler": {
      "allowed_domains": ["example.com", "api.example.com:8443"],
      "rate_limit": { "burst": 10, "per_second": 1.0 }
    }
  }
}

// agents.json — `profile` says what the agent signs (absent: Nostr), and `identity` is
// the keyid printed by seal_web_bot_auth
{ "name": "crawler", "profile": "web-bot-auth", "identity": "<keyid>", "token_sha256": "…" }
```

The agent sends the method and the URL of the request it is about to make, with its token:

```bash
curl --unix-socket web_bot_auth.sock http://vault/sign \
     -H "Authorization: Bearer $(cat crawler.token)" \
     -d '{"method":"GET","url":"https://example.com/orders/42?page=2"}'
```

```json
{"signature":"sig1=:l5c2…TCg==:","signature_input":"sig1=(\"@authority\" \"@method\" \"@path\" \"signature-agent\";key=\"sig1\");created=…","signature_agent":"sig1=\"https://crawler.example/…\"","url":"https://example.com/orders/42?page=2"}
```

The three values go into the `Signature`, `Signature-Input` and `Signature-Agent` headers
of the request, sent to `url` as returned: the signature covers the host, the method and
the path, for one minute. Only `https` URLs are signed.

| Status | Body | |
|---|---|---|
| 200 | the three headers and `url` | Signed |
| 401 | `{"error":"unauthorized"}` | No token, or one that names no agent of this profile |
| 403 | `{"error":"domain_not_allowed"}` | The policy does not list this domain for this agent |
| 429 | `{"error":"rate_limited"}` | The agent is over its rate; every request counts, refused or not |
| 400 | `{"error":"invalid_request","detail":"…"}` | Not a request to sign: nothing is journaled |

An agent is revoked as for Nostr: remove it from `agents.json`, send `SIGHUP`. Its next
request gets a 401.

**The key directory.** A website verifies a signature with the public key it fetches at
the `signature_agent` URL. `key-directory` serves it: a separate process that holds no
key and reads one file, the one the vault wrote.

```bash
cargo run -q --features httpsig --bin key-directory    # after the vault: it needs the file
```

It listens in plain HTTP on `BUNKER_KEY_DIRECTORY_LISTEN` (default `127.0.0.1:7778`).
Put it behind whatever terminates TLS for the `signature_agent` URLs, and have that
forward the `Host` it received: the directory answers for the exact URL, and 404 for
any other.

```bash
curl -H 'Host: crawler.example' \
     http://127.0.0.1:7778/.well-known/http-message-signatures-directory
```

```json
{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"Zpld…hRo","x":"eTKQ…F1w","use":"sig"}]}
```

Answers carry `Cache-Control: max-age=3600`: a website may keep the keys for an hour.

**Rotating a key.** Keys listed with the same `signature_agent` are published together,
and `agents.json` says which one an agent signs with:

1. Generate the new key with `seal_web_bot_auth`, add it to `web_bot_auth.json` under the
   same `signature_agent`, restart the vault. Both keys are published; the agent still
   signs with the old one.
2. An hour later, once no website holds a directory without the new key, set the agent's
   `identity` to the new keyid and send `SIGHUP`.
3. A few minutes later, remove the old key from `web_bot_auth.json` and restart the
   vault. Websites stop accepting the old key within the hour.

Removing a key is not a revocation: nothing tells a website to drop it before its copy
of the directory expires.

**In an enclave.** An enclave has no socket an agent could reach and no disk a web server
could read: `enclave-init` carries both over vsock, and `enclave/parent.sh` gives them
their usual shape on the parent instance.

| | Direction | vsock port |
|---|---|---|
| Requests to sign | parent → enclave | 7003 |
| Public keys, when the vault starts | enclave → parent | 7004 |

```bash
# The image: the profile is built in, and reads enclave/conf/web_bot_auth.json
docker build -f enclave/Dockerfile --build-arg WEB_BOT_AUTH=web_bot_auth.json -t vault .

# The parent: the CID is the one given to `nitro-cli run-enclave --enclave-cid`
ENCLAVE_CID=16 BUNKER_AGENTS=agents.json enclave/parent.sh
```

Agents on the parent then ask on `BUNKER_HTTP_SOCKET`, and `key-directory` serves
`BUNKER_KEY_DIRECTORY`, as with a vault outside an enclave. What the enclave changes:

- The private keys never leave it. The parent sees requests, answers and public keys.
- The socket on the parent is its owner's only, but any process of the parent can open
  vsock port 7003: the agent's token is what authorises a request, there as elsewhere.
- The parent publishes the keys, so whoever controls it, or the TLS endpoint in front
  of it, decides which keys websites accept at that URL. The enclave protects the
  agent's key, not the agent's name: such a party cannot sign with the vault's key or
  around its policy and journal, but it could publish a key of its own.

This path has been run over vsock on a single machine, not yet on Nitro.

## The audit journal

```json
{"agent":"my-agent","at":1791323857,"caller":"8e81…","decision":"approved","identity":"c061…","kind":1,"method":"sign_event","reason":null}
{"agent":null,"at":1791323901,"caller":"3852…","decision":"denied","identity":"c061…","kind":null,"method":"connect","reason":"unauthorized"}
```

Reasons: `method_not_allowed`, `kind_not_allowed`, `rate_limited`, `unauthorized`,
`revoked`. `caller` is the agent's NIP-46 transport key; `agent` is the name its
credential proved, kept on refusals and after revocation.

A signed HTTP request leaves the same line, with two more fields: its `profile` and the
`authority` it goes to. Never the path or the query.

```json
{"agent":"crawler","at":1797808417,"authority":"example.com","caller":null,"decision":"approved","identity":"CpxO…l7GI","kind":null,"method":"GET","profile":"web-bot-auth","reason":null}
{"agent":"crawler","at":1797808417,"authority":"bank.example","caller":null,"decision":"denied","identity":"CpxO…l7GI","kind":null,"method":"GET","profile":"web-bot-auth","reason":"domain_not_allowed"}
```

There, `identity` is the `keyid` of the agent's key, `method` the HTTP method, and the
reasons are `unauthorized`, `rate_limited` and `domain_not_allowed`.

## Threat model

In short:

- **A compromised agent host** can request signatures within the policy until it is
  revoked. It cannot obtain the key, and every request it makes is journaled.
- **A stolen copy of the vault's disk** yields sealed keys, which are useless without the
  root of trust.
- **Root on the vault host** gets the keys. Nostr signs with Schnorr (BIP-340), and no
  commodity KMS or HSM produces such signatures, so the key is in clear in the vault's
  memory while it signs. In an AWS Nitro Enclave, that memory is out of the host's reach
  and KMS releases the key to the measured image only: root on the parent instance can no
  longer decrypt it ([proof](#proof-attested-key-release)).
- **Anyone watching the relay** sees who talks to the bunker and when, never what they say.
- **A flood** cannot make the vault decrypt more than the relay's global rate. It can
  still deny service to legitimate agents while it lasts.

The full model, with known limitations, is in [docs/threat-model.md](docs/threat-model.md).

## Proof: attested key release

The vault can run in an AWS Nitro Enclave. Its keys are then sealed with a KMS key whose
policy lets only that enclave decrypt them: KMS checks the enclave's attestation document,
signed by AWS, against the image measurement pinned in the policy (PCR0), and answers in a
form only the enclave can open.

On 2026-10-15, on an EC2 instance, with a dev identity:

| Who asks KMS to decrypt the sealed key | Result |
|---|---|
| Root on the parent instance, with the instance's role | Refused |
| The vault's image, started in debug mode, where its PCRs read as zeros | Refused |
| The same image, without debug | Opens its keys; an agent gets an event signed |
| An administrator of the AWS account | Refused |

```text
[root@ip-172-31-17-228 ~]# aws sts get-caller-identity --query Arn --output text
arn:aws:sts::111122223333:assumed-role/bunker-vault-dev/i-0d2a500d68275b9d5
[root@ip-172-31-17-228 ~]# aws kms decrypt --region eu-west-3 --ciphertext-blob fileb:///tmp/wrapped-dek
aws: [ERROR]: An error occurred (AccessDeniedException) when calling the Decrypt operation: User: arn:aws:sts::111122223333:assumed-role/bunker-vault-dev/i-0d2a500d68275b9d5 is not authorized to perform: kms:Decrypt on resource: arn:aws:kms:eu-west-3:111122223333:key/4eb984c8-6e72-42ec-ad5d-9659f98f8c9f because no resource-based policy allows the kms:Decrypt action

[ec2-user@ip-172-31-17-228 ~]$ nitro-cli run-enclave --eif-path vault-d2-5.eif --cpu-count 2 --memory 2048 \
    --debug-mode --attach-console
…
Error: key unwrapper backend: service error: unhandled error (AccessDeniedException): …

[ec2-user@ip-172-31-17-228 ~]$ nitro-cli run-enclave --eif-path vault-d2-5.eif --cpu-count 2 --memory 2048
…
[ec2-user@ip-172-31-17-228 ~]$ ./sign "$URI&secret=$(cat dev-agent.token)"
…
✅ event signed remotely
…
[ec2-user@ip-172-31-17-228 ~]$ tail -1 audit.log
{"agent":"dev-agent",…,"decision":"approved",…,"kind":1,"method":"sign_event","reason":null}
```

The same PCR0 appears in the key policy in force, in `nitro-cli`'s measurement of the image,
and in the attested `Decrypt` that CloudTrail recorded. The full transcript, the policy, the
measurements and the CloudTrail events are in [docs/proof/2026-10-15](docs/proof/2026-10-15/),
with the account ID masked. The scripts in [`enclave/aws/`](enclave/aws/) created the key, its
policy and the instance.

What this does not show:

- **The build is not reproducible yet.** You can check that the policy, the image and
  CloudTrail agree on one PCR0, not recompute that PCR0 from these sources.
- **The AWS account's administrators can rewrite the key policy.** CloudTrail records every
  change.

## Compared with Keycast

[Keycast](https://github.com/divinevideo/keycast) is the most complete open-source NIP-46
signer, and it is in production. The comparison below was checked against its source at
commit `953db4b` (2026-10-08). If anything here is outdated, please open an issue.

| | Keycast | enclave-remote-signer |
|---|---|---|
| Product | Multi-tenant service: web UI, OAuth, teams, HTTP RPC alongside NIP-46 | One daemon for one operator's agents, configured by files |
| Storage | PostgreSQL | Files |
| Keys at rest | AES-256-GCM; master key from a file, AWS KMS or GCP KMS | Envelope: one data key per key, wrapped by a passphrase or AWS KMS |
| KMS calls | `Encrypt` / `Decrypt` on the payload | One unwrap per key, at boot |
| Policy | Reusable permission policies, managed in the UI | One default-deny file |
| Agent credentials | bcrypt-hashed connect secrets | SHA-256 of 256-bit random tokens |
| Per-signature audit | Removed in PR #39, citing privacy and performance | One line per decision, metadata only, off the signing path |
| Admin audit | Yes | No admin surface |
| Memory locking, core dumps | Not found in the code | `mlockall` (Linux), core dumps disabled |
| Transport | Any relay; its documentation uses public ones | Its own relay with a DoS guard, or any relay |
| Enclave attestation | No | AWS Nitro Enclaves: KMS releases the data keys to the measured image only ([proof](#proof-attested-key-release)) |

Keycast is the better choice for a hosted service with many users, a UI and team
management. This project targets a narrower case: agents that sign with a key
they must never hold, where every signature has to be accountable, and where, in an
enclave, even root on the host cannot decrypt the key.

## Roadmap

- **A reproducible enclave build**, so that anyone can recompute the image's PCR0 from the
  sources.
- A guide to run the vault in an enclave, under QEMU and on EC2, and to reproduce the proof.
- Hash-chained journal, for tamper evidence.
- Known agent transport keys at the relay, so that a flood cannot starve registered agents.

## Security

The claim this project makes is **"the key never resides on an agent host"**. It does
**not** claim "the key never leaves an HSM": no commodity KMS or HSM can produce a Nostr
signature, so the Schnorr computation always happens in the vault's process. In an AWS
Nitro Enclave, it adds that only the image whose measurement the KMS key policy pins can
decrypt the key, and that root on the host cannot.

Please report vulnerabilities privately, through GitHub's private vulnerability reporting
on this repository.

## Licensing

This repository is dual-licensed by directory:

| Path | Licence |
|---|---|
| `crates/enclave-remote-signer-core/` | Apache-2.0 |
| `crates/enclave-remote-signer/` (daemon) | AGPL-3.0-or-later |

The core is Apache-2.0 so it can be integrated anywhere, including in Apache-2.0
projects. The daemon is AGPL-3.0: running a modified version as a network service
requires publishing your modifications. A commercial licence removing that obligation
is available — open an issue.

## Contributing

Contributions require a `Signed-off-by` line (`git commit -s`), certifying the
[DCO](DCO).
