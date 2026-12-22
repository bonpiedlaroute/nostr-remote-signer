//! From a request to the three headers Web Bot Auth asks for: `Signature`,
//! `Signature-Input` and `Signature-Agent` (draft-ietf-webbotauth-httpsig-protocol §5.2).

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{SigningKey, VerifyingKey};
use sfv::{DictionarySerializer, KeyRef, RefBareItem, StringRef};
use url::Url;

use super::keys::thumbprint;
use super::signature_base::{Component, SignatureBase, SignatureParams, authority};

/// The label the three headers share: the vault adds one signature to a request.
const LABEL: &str = "sig1";

/// The `tag` that makes an HTTP message signature a Web Bot Auth one (§5.2.2).
const TAG: &str = "web-bot-auth";

/// How long a signature is valid. The draft allows a day; a signature is asked for right
/// before the request leaves, so a minute bounds what a captured one is worth.
const VALIDITY_SECS: u64 = 60;

const NONCE_LEN: usize = 32;

/// Where an agent's public keys are published, and what names the agent to a website:
/// the value of `Signature-Agent`. An absolute `https` URL (§5.2.1), kept as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureAgent(String);

impl SignatureAgent {
    pub fn parse(url: &str) -> Result<Self> {
        https_url(url).with_context(|| format!("not a Signature-Agent URL: {url:?}"))?;
        StringRef::from_str(url).with_context(|| format!("not printable ASCII: {url:?}"))?;
        Ok(Self(url.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Where a website fetches the keys: the URL as it reads it, without the fragment,
    /// which is never sent.
    pub fn location(&self) -> Url {
        let mut location = Url::parse(&self.0).expect("checked when it was parsed");
        location.set_fragment(None);
        location
    }
}

/// The request a signature is asked for: an absolute `https` URL. Never plain `http`: the
/// three headers would travel in clear, for anyone on the way to replay within their
/// minute (§6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    url: Url,
    authority: String,
}

impl Target {
    pub fn parse(url: &str) -> Result<Self> {
        let url = https_url(url)?;
        Ok(Self {
            authority: authority(&url)?,
            url,
        })
    }

    /// The website the request goes to, as the signature names it: the host, and the port
    /// unless it is 443.
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// The URL as the vault read it. The path is the one the signature covers: the
    /// request has to go there, not to another spelling of it.
    pub fn as_str(&self) -> &str {
        self.url.as_str()
    }
}

/// An absolute `https` URL. The error does not repeat the URL: the query of a target may
/// hold a secret, and an error ends up in a log.
fn https_url(url: &str) -> Result<Url> {
    let parsed = Url::parse(url).context("not an absolute URL")?;
    ensure!(
        parsed.scheme() == "https" && parsed.has_host(),
        "not an https URL"
    );
    Ok(parsed)
}

/// A nonce for one signature: random, never reused.
pub fn fresh_nonce() -> Result<String> {
    let mut bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut bytes).context("the system random generator failed")?;
    Ok(BASE64.encode(bytes))
}

/// The values of the three headers to add to the request, each named after its header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureHeaders {
    pub signature: String,
    pub signature_input: String,
    pub signature_agent: String,
}

/// One agent's key, and the name it signs under.
#[derive(Debug)]
pub struct AgentSigner {
    key: SigningKey,
    keyid: String,
    agent: SignatureAgent,
}

impl AgentSigner {
    pub fn new(key: SigningKey, agent: SignatureAgent) -> Self {
        Self {
            keyid: thumbprint(&key.verifying_key()),
            key,
            agent,
        }
    }

    /// The key's thumbprint: its `keyid`, and what the key directory lists it under.
    pub fn keyid(&self) -> &str {
        &self.keyid
    }

    /// The name the key signs under.
    pub fn agent(&self) -> &SignatureAgent {
        &self.agent
    }

    pub fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Signs `method` on `target`, as of `created` (Unix seconds).
    ///
    /// The signature covers the host, the method and the path, so it is worth nothing on
    /// another resource; and the agent's name, so it cannot be passed off as another's.
    /// The query and the body are not covered.
    pub fn sign(
        &self,
        method: &str,
        target: &Target,
        created: u64,
        nonce: &str,
    ) -> Result<SignatureHeaders> {
        let components = [
            Component::authority(&target.url)?,
            Component::method(method)?,
            Component::path(&target.url)?,
            Component::dictionary_string("signature-agent", LABEL, self.agent.as_str())?,
        ];
        let params = SignatureParams {
            created,
            keyid: self.keyid.clone(),
            alg: true,
            expires: Some(created + VALIDITY_SECS),
            nonce: Some(nonce.to_string()),
            tag: Some(TAG.to_string()),
        };
        let base = SignatureBase::new(&components, &params)?;
        let signature = base.sign(&self.key);

        Ok(SignatureHeaders {
            signature: labelled(signature.as_slice())?,
            // The parameters exactly as they were signed, not serialized a second time.
            signature_input: format!("{LABEL}={}", base.signature_params()),
            signature_agent: labelled(StringRef::from_str(self.agent.as_str())?)?,
        })
    }
}

/// The value of a header that is a dictionary (RFC 8941 §3.2) of one member, named by the
/// label.
fn labelled<'a>(value: impl Into<RefBareItem<'a>>) -> Result<String> {
    let mut dictionary = DictionarySerializer::new();
    dictionary.bare_item(KeyRef::constant(LABEL), value);
    dictionary.finish().context("a header without a member")
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signature, Verifier};

    use super::super::test_vectors::{RFC_TEST_KEY_THUMBPRINT as KEYID, rfc_test_key};
    use super::*;

    const AGENT: &str = "https://signature-agent.test";
    const CREATED: u64 = 1735689600;
    const NONCE: &str = "bm9uY2U=";

    fn signer() -> AgentSigner {
        AgentSigner::new(rfc_test_key(), SignatureAgent::parse(AGENT).unwrap())
    }

    fn sign(method: &str, target: &str) -> SignatureHeaders {
        let target = Target::parse(target).unwrap();
        signer().sign(method, &target, CREATED, NONCE).unwrap()
    }

    #[test]
    fn the_three_headers_carry_what_the_draft_requires() {
        let headers = sign("GET", "https://Example.com/path/to/resource?page=2");

        let signature_params = format!(
            "(\"@authority\" \"@method\" \"@path\" \"signature-agent\";key=\"sig1\")\
             ;created=1735689600;keyid=\"{KEYID}\";alg=\"ed25519\";expires=1735689660\
             ;nonce=\"{NONCE}\";tag=\"web-bot-auth\""
        );
        assert_eq!(headers.signature_input, format!("sig1={signature_params}"));
        assert_eq!(headers.signature_agent, format!("sig1=\"{AGENT}\""));

        // The base a verifier rebuilds from the request it receives and from these headers.
        let base = format!(
            "\"@authority\": example.com\n\
             \"@method\": GET\n\
             \"@path\": /path/to/resource\n\
             \"signature-agent\";key=\"sig1\": \"{AGENT}\"\n\
             \"@signature-params\": {signature_params}"
        );
        let signature = headers
            .signature
            .strip_prefix("sig1=:")
            .and_then(|s| s.strip_suffix(':'))
            .expect("a byte sequence under the label");
        let signature = Signature::from_slice(&BASE64.decode(signature).unwrap()).unwrap();
        rfc_test_key()
            .verifying_key()
            .verify(base.as_bytes(), &signature)
            .expect("the signature covers exactly that base");
    }

    #[test]
    fn a_signature_is_for_one_method_on_one_resource() {
        let reference = sign("GET", "https://example.com/a");
        for (method, target) in [
            ("POST", "https://example.com/a"),
            ("GET", "https://example.com/b"),
            ("GET", "https://other.example/a"),
        ] {
            assert_ne!(sign(method, target).signature, reference.signature);
        }
        // The query is not covered.
        assert_eq!(sign("GET", "https://example.com/a?x=1"), reference);
    }

    #[test]
    fn the_keyid_is_the_thumbprint_of_the_key() {
        assert_eq!(signer().keyid(), KEYID);
    }

    #[test]
    fn a_signature_agent_is_an_https_url_kept_as_written() {
        assert_eq!(SignatureAgent::parse(AGENT).unwrap().as_str(), AGENT);
        for url in [
            "http://signature-agent.test",
            "signature-agent.test",
            "/.well-known/http-message-signatures-directory",
            "mailto:bot@example.com",
            "https://signature-agent.test/caf\u{e9}",
            "https://signature-agent.test/\n",
            "",
        ] {
            assert!(SignatureAgent::parse(url).is_err(), "{url:?}");
        }
    }

    #[test]
    fn only_an_https_url_is_signed() {
        for url in [
            "http://example.com/a",
            "ftp://example.com/a",
            "example.com/a",
            "/a",
            "https://",
            "",
        ] {
            assert!(Target::parse(url).is_err(), "{url:?}");
        }
    }

    #[test]
    fn a_refused_target_is_not_repeated_in_the_error() {
        let error = Target::parse("http://example.com/a?token=s3cret").unwrap_err();
        assert!(!format!("{error:#}").contains("s3cret"));
    }

    #[test]
    fn a_target_names_its_website_as_the_signature_does() {
        let authority = |url: &str| Target::parse(url).unwrap().authority().to_string();
        assert_eq!(authority("https://Example.com/a?x=1"), "example.com");
        assert_eq!(authority("https://example.com:443/"), "example.com");
        assert_eq!(authority("https://example.com:8443/"), "example.com:8443");
    }

    #[test]
    fn a_target_is_read_once_and_given_back_as_read() {
        let as_read = |url: &str| Target::parse(url).unwrap().as_str().to_string();
        assert_eq!(as_read("https://Example.com"), "https://example.com/");
        assert_eq!(
            as_read("https://example.com/a/../b?x=1"),
            "https://example.com/b?x=1"
        );
    }

    #[test]
    fn a_fresh_nonce_is_never_the_same() {
        let nonce = fresh_nonce().unwrap();
        assert_eq!(BASE64.decode(&nonce).unwrap().len(), NONCE_LEN);
        assert_ne!(nonce, fresh_nonce().unwrap());
    }
}
