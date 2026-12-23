//! The key directory: the public keys of the vault, as a website fetches them at the URL
//! an agent signs under (draft-ietf-webbotauth-httpsig-protocol §5.5).
//!
//! The vault writes the document, another process serves it: what faces the Internet
//! holds no key, and reads nothing but that file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use http::header::{ALLOW, CACHE_CONTROL, HOST};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use url::Url;

use super::connections;
use super::keys::{PublicJwk, public_jwk};
use super::signer::AgentSigner;

/// The path that names a whole domain, and the media type the draft asks for there
/// (§5.5.1, §8.1).
const WELL_KNOWN: &str = "/.well-known/http-message-signatures-directory";
const DIRECTORY_MEDIA_TYPE: &str = "application/http-message-signatures-directory+json";
/// A JWK Set anywhere else (RFC 7517 §8.5.1).
const JWK_SET_MEDIA_TYPE: &str = "application/jwk-set+json";

/// How long a website may keep what it fetched: a key taken out of the directory keeps
/// verifying for that long, and a new one may stay unknown for as long (§5.5.2).
const CACHE: &str = "max-age=3600";

/// A JSON Web Key Set (RFC 7517 §5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwkSet {
    keys: Vec<PublicJwk>,
}

/// Every key set the vault publishes, by the URL it is fetched at.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Directory(BTreeMap<Url, JwkSet>);

impl Directory {
    /// The keys of `signers`, each under the URL it signs under. Keys that share a URL
    /// are one set: that is how a key is rotated, the new one beside the old.
    pub fn of(signers: &[AgentSigner]) -> Self {
        let mut sets: BTreeMap<Url, JwkSet> = BTreeMap::new();
        for signer in signers {
            let set = sets.entry(signer.agent().location()).or_default();
            set.keys.push(public_jwk(&signer.public_key()));
        }
        Self(sets)
    }

    pub fn read(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path)
            .with_context(|| format!("cannot read the key directory at {}", path.display()))?;
        serde_json::from_slice(&raw)
            .with_context(|| format!("invalid key directory at {}", path.display()))
    }

    /// Replaces the file at once: whoever reads it sees the old document or the new one,
    /// never half of one.
    pub fn write(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_vec(self).context("the key directory does not serialize")?;
        let mut partial = path.as_os_str().to_owned();
        partial.push(".partial");
        std::fs::write(&partial, json)
            .and_then(|()| std::fs::rename(&partial, path))
            .with_context(|| format!("cannot write the key directory at {}", path.display()))
    }

    /// The URLs keys are published at.
    pub fn locations(&self) -> impl Iterator<Item = &Url> {
        self.0.keys()
    }

    fn at(&self, location: &Url) -> Option<&JwkSet> {
        self.0.get(location)
    }
}

/// Where the vault writes the directory, and where `key-directory` reads it.
pub fn path() -> String {
    crate::env_or("BUNKER_KEY_DIRECTORY", "key_directory.json")
}

/// Where `key-directory` listens, in plain HTTP: `ip:port`.
pub fn listen_address() -> String {
    crate::env_or("BUNKER_KEY_DIRECTORY_LISTEN", "127.0.0.1:7778")
}

/// Serves the document at `file`, read again for every request: the vault rewrites it
/// when it starts with other keys, and what is served follows.
pub async fn serve(listener: TcpListener, file: PathBuf) -> Result<()> {
    let file = Arc::new(file);
    connections::serve(listener, move |request| {
        let file = Arc::clone(&file);
        async move {
            match Directory::read(&file) {
                Ok(directory) => answer(&directory, &request),
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "no key directory to serve");
                    error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
                }
            }
        }
    })
    .await
}

/// The key set at the URL `request` asks for. Anything but a 200 is, to a website, a
/// directory that cannot be found (§5.5).
fn answer<B>(directory: &Directory, request: &Request<B>) -> Response<Full<Bytes>> {
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        let mut refusal = error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        let allowed = HeaderValue::from_static("GET, HEAD");
        refusal.headers_mut().insert(ALLOW, allowed);
        return refusal;
    }
    let Some(set) = requested(request).and_then(|location| directory.at(&location).cloned()) else {
        return error(StatusCode::NOT_FOUND, "not_found");
    };

    let media_type = match request.uri().path() {
        WELL_KNOWN => DIRECTORY_MEDIA_TYPE,
        _ => JWK_SET_MEDIA_TYPE,
    };
    let body = serde_json::to_vec(&set).expect("a set of strings always serializes");
    let mut response = connections::response(StatusCode::OK, media_type, body);
    let cache = HeaderValue::from_static(CACHE);
    response.headers_mut().insert(CACHE_CONTROL, cache);
    response
}

/// The URL a website asked for, as it reads it: always `https`, since the directory is
/// behind whatever terminates TLS for it.
fn requested<B>(request: &Request<B>) -> Option<Url> {
    let host = request.headers().get(HOST)?.to_str().ok()?;
    let path = request.uri().path_and_query()?;
    Url::parse(&format!("https://{host}{path}")).ok()
}

fn error(status: StatusCode, code: &str) -> Response<Full<Bytes>> {
    let body = serde_json::json!({ "error": code }).to_string();
    connections::response(status, "application/json", body.into_bytes())
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use http::header::CONTENT_TYPE;
    use http_body_util::BodyExt;
    use sha2::{Digest, Sha256};

    use super::super::keys;
    use super::super::signer::SignatureAgent;
    use super::super::test_vectors::rfc_test_key;
    use super::*;

    const AGENT: &str =
        "https://signature-agent.test/.well-known/http-message-signatures-directory";

    fn signer(key: ed25519_dalek::SigningKey, agent: &str) -> AgentSigner {
        AgentSigner::new(key, SignatureAgent::parse(agent).unwrap())
    }

    fn keyid(key: &ed25519_dalek::SigningKey) -> String {
        keys::thumbprint(&key.verifying_key())
    }

    /// The `kid` of each key published at `url`.
    fn kids(directory: &Directory, url: &str) -> Vec<String> {
        let set = directory.at(&Url::parse(url).unwrap());
        let keys = set.map(|set| serde_json::to_value(set).unwrap()["keys"].take());
        let keys = keys
            .and_then(|keys| keys.as_array().cloned())
            .unwrap_or_default();
        keys.iter()
            .map(|k| k["kid"].as_str().unwrap().to_string())
            .collect()
    }

    fn get(host: Option<&str>, path: &str) -> Request<()> {
        let mut request = Request::get(path);
        if let Some(host) = host {
            request = request.header(HOST, host);
        }
        request.body(()).unwrap()
    }

    async fn body(response: Response<Full<Bytes>>) -> String {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// The directory of draft-ietf-webbotauth-httpsig-protocol-01 §E.2.3: the body as
    /// printed there, and the digest the draft computes over it.
    #[tokio::test]
    async fn the_directory_of_the_draft_is_reproduced_byte_for_byte() {
        let directory = Directory::of(&[signer(rfc_test_key(), AGENT)]);
        let request = get(Some("signature-agent.test"), WELL_KNOWN);
        let served = body(answer(&directory, &request)).await;

        assert_eq!(
            served,
            concat!(
                r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"poqkLGiymh_W0uP6PZFw-"#,
                r#"dvez3QJT5SolqXBCW38r0U","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw"#,
                r#"3c5D0bs","use":"sig"}]}"#,
            )
        );
        assert_eq!(
            STANDARD.encode(Sha256::digest(served.as_bytes())),
            "CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0="
        );
    }

    #[test]
    fn keys_that_sign_under_one_url_are_one_set() {
        let (old, new, other) = (keys::generate(), keys::generate(), keys::generate());
        let elsewhere = "https://other.test/jwks.json";
        let directory = Directory::of(&[
            signer(old.clone(), AGENT),
            signer(other.clone(), elsewhere),
            signer(new.clone(), AGENT),
        ]);

        assert_eq!(kids(&directory, AGENT), [keyid(&old), keyid(&new)]);
        assert_eq!(kids(&directory, elsewhere), [keyid(&other)]);
        assert_eq!(directory.locations().count(), 2);
    }

    #[test]
    fn a_url_is_found_however_it_is_spelt() {
        let key = keys::generate();
        let directory = Directory::of(&[signer(key.clone(), "https://Signature-Agent.test#keys")]);

        for spelling in [
            "https://signature-agent.test/",
            "https://signature-agent.test:443",
            "https://SIGNATURE-AGENT.TEST/",
        ] {
            assert_eq!(kids(&directory, spelling), [keyid(&key)], "{spelling}");
        }
        assert!(kids(&directory, "https://signature-agent.test/other").is_empty());
    }

    #[tokio::test]
    async fn a_key_set_is_served_at_its_url_and_nowhere_else() {
        let directory = Directory::of(&[
            signer(keys::generate(), AGENT),
            signer(keys::generate(), "https://other.test/jwks.json?v=1"),
        ]);

        let well_known = answer(&directory, &get(Some("signature-agent.test"), WELL_KNOWN));
        assert_eq!(well_known.status(), StatusCode::OK);
        assert_eq!(well_known.headers()[CONTENT_TYPE], DIRECTORY_MEDIA_TYPE);
        assert_eq!(well_known.headers()[CACHE_CONTROL], CACHE);

        let elsewhere = answer(&directory, &get(Some("other.test"), "/jwks.json?v=1"));
        assert_eq!(elsewhere.status(), StatusCode::OK);
        assert_eq!(elsewhere.headers()[CONTENT_TYPE], JWK_SET_MEDIA_TYPE);

        for (host, path) in [
            (Some("other.test"), WELL_KNOWN),
            (Some("signature-agent.test"), "/jwks.json?v=1"),
            (Some("other.test"), "/jwks.json"),
            (Some("unknown.test"), WELL_KNOWN),
            (None, WELL_KNOWN),
        ] {
            let missing = answer(&directory, &get(host, path));
            assert_eq!(missing.status(), StatusCode::NOT_FOUND, "{host:?} {path}");
        }
    }

    #[test]
    fn a_directory_is_only_read() {
        let directory = Directory::of(&[signer(keys::generate(), AGENT)]);
        let request = Request::post(WELL_KNOWN)
            .header(HOST, "signature-agent.test")
            .body(())
            .unwrap();

        let refusal = answer(&directory, &request);
        assert_eq!(refusal.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(refusal.headers()[ALLOW], "GET, HEAD");
    }

    fn file(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wba-directory-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("key_directory.json")
    }

    #[test]
    fn what_the_vault_writes_is_what_is_read() {
        let path = file("write");
        let first = Directory::of(&[signer(keys::generate(), AGENT)]);
        first.write(&path).unwrap();
        assert_eq!(Directory::read(&path).unwrap(), first);

        // Written again with another key, as after a restart: replaced, nothing left over.
        let second = Directory::of(&[signer(keys::generate(), AGENT)]);
        second.write(&path).unwrap();
        assert_eq!(Directory::read(&path).unwrap(), second);
        let left: Vec<_> = std::fs::read_dir(path.parent().unwrap()).unwrap().collect();
        assert_eq!(left.len(), 1);
    }

    #[test]
    fn a_file_that_holds_more_than_public_keys_is_not_served() {
        let path = file("private");
        let directory = Directory::of(&[signer(rfc_test_key(), AGENT)]);
        let json = serde_json::to_string(&directory).unwrap();
        // The private half of the RFC 9421 test key, as a JWK carries one (RFC 8037 §2).
        let with_private_key = json.replace(
            r#""use":"sig""#,
            r#""use":"sig","d":"n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU""#,
        );
        assert_ne!(with_private_key, json);

        std::fs::write(&path, with_private_key).unwrap();
        assert!(Directory::read(&path).is_err());
        assert!(Directory::read(&path.with_extension("missing")).is_err());
    }
}
