//! The signature base of RFC 9421: the exact bytes an HTTP message signature covers.
//!
//! The vault writes these bytes itself, from the request it is asked to sign. A key signs
//! a [`SignatureBase`] and nothing else: there is no way in for a ready-made base or a hash.

use std::borrow::BorrowMut;

use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::{Signer, SigningKey};
use http::{HeaderName, Method};
use sfv::{Integer, ItemSerializer, KeyRef, ListSerializer, ParameterSerializer, StringRef};
use url::Url;

/// The name of the last line of every base (§2.3).
const SIGNATURE_PARAMS: &StringRef = StringRef::constant("@signature-params");

/// The algorithm of [`SignatureBase::sign`], as registered for the `alg` parameter (§6.2.2).
const ALGORITHM: &StringRef = StringRef::constant("ed25519");

/// One covered component (§2): what identifies it in the base, and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    name: sfv::String,
    /// The member's key, when the component is one member of a dictionary field (§2.1.2).
    key: Option<sfv::String>,
    value: String,
}

impl Component {
    /// `@method` (§2.2.1).
    pub fn method(method: &str) -> Result<Self> {
        let method = Method::from_bytes(method.as_bytes())
            .with_context(|| format!("not an HTTP method: {method:?}"))?;
        Self::new("@method", None, method.as_str())
    }

    /// `@authority` (§2.2.3): the host in lowercase, and the port unless it is the
    /// scheme's default.
    pub fn authority(target: &Url) -> Result<Self> {
        let host = http_host(target)?;
        let authority = match target.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        Self::new("@authority", None, &authority)
    }

    /// `@path` (§2.2.6): the path alone, without the query.
    pub fn path(target: &Url) -> Result<Self> {
        http_host(target)?;
        Self::new("@path", None, target.path())
    }

    /// A header field sent once (§2.1).
    pub fn field(name: &str, value: &str) -> Result<Self> {
        Self::new(
            field_name(name)?.as_str(),
            None,
            value.trim_matches([' ', '\t']),
        )
    }

    /// One member of a dictionary header field (§2.1.2), when that member is a string.
    pub fn dictionary_string(field: &str, key: &str, value: &str) -> Result<Self> {
        let value = ItemSerializer::new()
            .bare_item(StringRef::from_str(value)?)
            .finish();
        Self::new(field_name(field)?.as_str(), Some(key), &value)
    }

    /// Every component goes through here: a value that could start a line of its own
    /// never enters a base.
    fn new(name: &str, key: Option<&str>, value: &str) -> Result<Self> {
        ensure!(
            value
                .bytes()
                .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b)),
            "the value of {name} holds more than printable ASCII"
        );
        Ok(Self {
            name: StringRef::from_str(name)?.to_owned(),
            key: key
                .map(StringRef::from_str)
                .transpose()?
                .map(ToOwned::to_owned),
            value: value.to_string(),
        })
    }

    /// The identifier as a line of the base starts with it (§2.5).
    fn identifier(&self) -> String {
        self.parameters(ItemSerializer::new().bare_item(&*self.name))
            .finish()
    }

    /// The identifier's parameters, after its `name`: wherever an identifier is written,
    /// it is written the same.
    fn parameters<W: BorrowMut<String>>(
        &self,
        name: ParameterSerializer<W>,
    ) -> ParameterSerializer<W> {
        match &self.key {
            Some(key) => name.parameter(KeyRef::constant("key"), &**key),
            None => name,
        }
    }
}

/// The signature parameters (§2.3), written in this order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureParams {
    /// Unix seconds.
    pub created: u64,
    pub keyid: String,
    /// Whether to name the algorithm. Optional: the key already says which one it is.
    pub alg: bool,
    /// Unix seconds.
    pub expires: Option<u64>,
    pub nonce: Option<String>,
    pub tag: Option<String>,
}

impl SignatureParams {
    /// The covered components and the parameters, as an Inner List (§2.3).
    fn serialize(&self, components: &[Component]) -> Result<String> {
        let mut list = ListSerializer::new();
        let mut covered = list.inner_list();
        // Each serializer writes as it goes, into the buffer `list` owns: what it hands
        // back when done is not needed.
        for component in components {
            let _ = component.parameters(covered.bare_item(&*component.name));
        }

        let mut params = covered
            .finish()
            .parameter(
                KeyRef::constant("created"),
                Integer::try_from(self.created)?,
            )
            .parameter(KeyRef::constant("keyid"), StringRef::from_str(&self.keyid)?);
        if self.alg {
            params = params.parameter(KeyRef::constant("alg"), ALGORITHM);
        }
        if let Some(expires) = self.expires {
            params = params.parameter(KeyRef::constant("expires"), Integer::try_from(expires)?);
        }
        if let Some(nonce) = &self.nonce {
            params = params.parameter(KeyRef::constant("nonce"), StringRef::from_str(nonce)?);
        }
        if let Some(tag) = &self.tag {
            params = params.parameter(KeyRef::constant("tag"), StringRef::from_str(tag)?);
        }
        let _ = params.finish();

        list.finish().context("the signature parameters are empty")
    }
}

/// A signature base (§2.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureBase {
    text: String,
    /// Where the value of the `@signature-params` line starts in `text`.
    params_at: usize,
}

impl SignatureBase {
    pub fn new(components: &[Component], params: &SignatureParams) -> Result<Self> {
        let mut text = String::new();
        let mut covered = Vec::with_capacity(components.len());
        for component in components {
            let identifier = component.identifier();
            if covered.contains(&identifier) {
                bail!("{identifier} is covered twice");
            }
            text.push_str(&identifier);
            text.push_str(": ");
            text.push_str(&component.value);
            text.push('\n');
            covered.push(identifier);
        }
        text.push_str(&ItemSerializer::new().bare_item(SIGNATURE_PARAMS).finish());
        text.push_str(": ");
        let params_at = text.len();
        text.push_str(&params.serialize(components)?);
        Ok(Self { text, params_at })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// What `Signature-Input` carries after the label (§4.1): the very characters that
    /// were signed.
    pub fn signature_params(&self) -> &str {
        &self.text[self.params_at..]
    }

    /// Ed25519 over the base itself, with no hash of our own before it (§3.3.6).
    pub fn sign(&self, key: &SigningKey) -> [u8; 64] {
        key.sign(self.text.as_bytes()).to_bytes()
    }
}

/// The host of an `http` or `https` target: no other scheme has the authority and the
/// path that HTTP defines.
fn http_host(target: &Url) -> Result<&str> {
    ensure!(
        matches!(target.scheme(), "http" | "https"),
        "not an HTTP target: scheme `{}`",
        target.scheme()
    );
    target.host_str().context("the target has no host")
}

/// A header name, in lowercase as a component is named (§2.1).
fn field_name(name: &str) -> Result<HeaderName> {
    HeaderName::from_bytes(name.as_bytes()).with_context(|| format!("not a header name: {name:?}"))
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    use super::*;

    /// The Ed25519 test key of RFC 9421 §B.1.4, which the Web Bot Auth draft reuses.
    /// Public knowledge: for reproducing published signatures, never for anything else.
    const RFC_TEST_KEY_D: &str = "n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU";

    fn rfc_test_key() -> SigningKey {
        let d: [u8; 32] = URL_SAFE_NO_PAD
            .decode(RFC_TEST_KEY_D)
            .unwrap()
            .try_into()
            .unwrap();
        SigningKey::from_bytes(&d)
    }

    fn url(target: &str) -> Url {
        Url::parse(target).unwrap()
    }

    fn params(created: u64, keyid: &str) -> SignatureParams {
        SignatureParams {
            created,
            keyid: keyid.to_string(),
            alg: false,
            expires: None,
            nonce: None,
            tag: None,
        }
    }

    /// RFC 9421 §B.2.6, "Signing a Request Using ed25519", over the test request of §B.2.
    #[test]
    fn rfc_9421_b_2_6_is_reproduced_byte_for_byte() {
        let target = url("https://example.com/foo?param=Value&Pet=dog");
        let components = [
            Component::field("Date", "Tue, 20 Apr 2021 02:07:55 GMT").unwrap(),
            Component::method("POST").unwrap(),
            Component::path(&target).unwrap(),
            Component::authority(&target).unwrap(),
            Component::field("Content-Type", "application/json").unwrap(),
            Component::field("Content-Length", "18").unwrap(),
        ];
        let base =
            SignatureBase::new(&components, &params(1618884473, "test-key-ed25519")).unwrap();

        assert_eq!(
            base.as_str(),
            concat!(
                "\"date\": Tue, 20 Apr 2021 02:07:55 GMT\n",
                "\"@method\": POST\n",
                "\"@path\": /foo\n",
                "\"@authority\": example.com\n",
                "\"content-type\": application/json\n",
                "\"content-length\": 18\n",
                "\"@signature-params\": (\"date\" \"@method\" \"@path\" \"@authority\" ",
                "\"content-type\" \"content-length\");created=1618884473",
                ";keyid=\"test-key-ed25519\"",
            )
        );
        assert_eq!(
            base.signature_params(),
            concat!(
                "(\"date\" \"@method\" \"@path\" \"@authority\" ",
                "\"content-type\" \"content-length\");created=1618884473",
                ";keyid=\"test-key-ed25519\"",
            )
        );
        assert_eq!(
            STANDARD.encode(base.sign(&rfc_test_key())),
            concat!(
                "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1",
                "u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==",
            )
        );
    }

    /// draft-ietf-webbotauth-httpsig-protocol-01 §E.2.1, "Signature-Agent Included
    /// Present on the Request".
    #[test]
    fn the_web_bot_auth_request_vector_is_reproduced_byte_for_byte() {
        const KEYID: &str = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";
        const NONCE: &str = concat!(
            "n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1",
            "YsauiA==",
        );
        let target = url("https://example.com/path/to/resource");
        let components = [
            Component::authority(&target).unwrap(),
            Component::dictionary_string("Signature-Agent", "sig2", "https://signature-agent.test")
                .unwrap(),
        ];
        let params = SignatureParams {
            alg: true,
            expires: Some(4889289600),
            nonce: Some(NONCE.to_string()),
            tag: Some("web-bot-auth".to_string()),
            ..params(1735689600, KEYID)
        };
        let base = SignatureBase::new(&components, &params).unwrap();

        let signature_params = format!(
            "(\"@authority\" \"signature-agent\";key=\"sig2\");created=1735689600\
             ;keyid=\"{KEYID}\";alg=\"ed25519\";expires=4889289600;nonce=\"{NONCE}\"\
             ;tag=\"web-bot-auth\""
        );
        assert_eq!(
            base.as_str(),
            format!(
                "\"@authority\": example.com\n\
                 \"signature-agent\";key=\"sig2\": \"https://signature-agent.test\"\n\
                 \"@signature-params\": {signature_params}"
            )
        );
        assert_eq!(base.signature_params(), signature_params);
        assert_eq!(
            STANDARD.encode(base.sign(&rfc_test_key())),
            concat!(
                "CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00",
                "xnABCQ==",
            )
        );
    }

    #[test]
    fn the_authority_is_normalized() {
        let authority = |target: &str| Component::authority(&url(target)).unwrap().value;
        assert_eq!(authority("https://EXAMPLE.com/"), "example.com");
        assert_eq!(authority("https://example.com:443/a"), "example.com");
        assert_eq!(authority("http://example.com:80"), "example.com");
        assert_eq!(authority("https://example.com:8443"), "example.com:8443");
        assert_eq!(authority("https://user:secret@example.com/"), "example.com");
        assert_eq!(authority("https://[::1]:8443/"), "[::1]:8443");
    }

    #[test]
    fn the_path_leaves_the_query_out() {
        let path = |target: &str| Component::path(&url(target)).unwrap().value;
        assert_eq!(path("https://example.com"), "/");
        assert_eq!(path("https://example.com/a/b?token=secret#top"), "/a/b");
    }

    #[test]
    fn only_an_http_target_has_an_authority_and_a_path() {
        for target in [
            "ftp://example.com/a",
            "mailto:someone@example.com",
            "file:///etc/passwd",
        ] {
            assert!(Component::authority(&url(target)).is_err(), "{target}");
            assert!(Component::path(&url(target)).is_err(), "{target}");
        }
    }

    #[test]
    fn a_value_cannot_start_a_line_of_its_own() {
        let injected = "x\n\"@authority\": evil.example";
        assert!(Component::field("x-note", injected).is_err());
        assert!(Component::method("GET\n").is_err());
        assert!(Component::method("GET /admin").is_err());
        assert!(Component::method("").is_err());
        assert!(Component::field("x note", "v").is_err());
        assert!(Component::field("@authority", "evil.example").is_err());
        assert!(Component::dictionary_string("signature-agent", "sig1", injected).is_err());
        assert!(Component::dictionary_string("signature-agent", "sig\n1", "v").is_err());
    }

    #[test]
    fn a_component_is_covered_once() {
        let target = url("https://example.com/");
        let twice = [
            Component::authority(&target).unwrap(),
            Component::authority(&target).unwrap(),
        ];
        assert!(SignatureBase::new(&twice, &params(1, "k")).is_err());
    }

    #[test]
    fn a_parameter_that_does_not_serialize_fails_the_base() {
        let no_components = [];
        let beyond_fifteen_digits = params(1_000_000_000_000_000, "k");
        assert!(SignatureBase::new(&no_components, &beyond_fifteen_digits).is_err());
        assert!(SignatureBase::new(&no_components, &params(1, "k\u{e9}y")).is_err());
    }
}
