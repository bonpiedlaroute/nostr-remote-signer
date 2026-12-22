//! The Web Bot Auth profile's keys, sealed for `Profile::WebBotAuth` and for nothing else.

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use ed25519_dalek::{SigningKey, VerifyingKey};
use enclave_remote_signer_core::{KeyUnwrapper, Profile};
use getrandom::SysRng;
use getrandom::rand_core::UnwrapErr;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::sealed::SealedKey;

/// A new key, drawn from the operating system's random generator.
pub fn generate() -> SigningKey {
    SigningKey::generate(&mut UnwrapErr(SysRng))
}

pub async fn seal(key: &SigningKey, unwrapper: &dyn KeyUnwrapper) -> Result<SealedKey> {
    let bytes = Zeroizing::new(key.to_bytes());
    SealedKey::seal(bytes.as_slice(), Profile::WebBotAuth, unwrapper).await
}

pub async fn open(sealed: &SealedKey, unwrapper: &dyn KeyUnwrapper) -> Result<SigningKey> {
    let bytes = sealed.open(Profile::WebBotAuth, unwrapper).await?;
    SigningKey::try_from(bytes.as_slice()).context("sealed payload is not an Ed25519 key")
}

/// How a JWK names an Ed25519 key (RFC 8037 §2).
const KTY: &str = "OKP";
const CRV: &str = "Ed25519";

/// The public key itself, as a JWK writes it.
fn x(key: &VerifyingKey) -> String {
    BASE64URL.encode(key.as_bytes())
}

/// The members of a public key that its thumbprint covers (RFC 8037 §2), declared in the
/// order RFC 7638 §3.3 hashes them: lexicographic.
#[derive(Serialize)]
struct ThumbprintMembers<'a> {
    crv: &'static str,
    kty: &'static str,
    x: &'a str,
}

/// A public key as a key directory lists it, its members in the order the draft writes
/// them (§5.5.1). There is no member for a private key, and a JWK that has one is not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicJwk {
    kty: String,
    crv: String,
    /// The thumbprint: what the signatures of the key name it by, as `keyid`.
    kid: String,
    x: String,
    #[serde(rename = "use")]
    usage: String,
}

pub fn public_jwk(key: &VerifyingKey) -> PublicJwk {
    PublicJwk {
        kty: KTY.to_string(),
        crv: CRV.to_string(),
        kid: thumbprint(key),
        x: x(key),
        usage: "sig".to_string(),
    }
}

/// The JWK SHA-256 thumbprint of a public key (RFC 7638), in base64url: what a signature
/// names its key by, as `keyid`.
pub fn thumbprint(key: &VerifyingKey) -> String {
    let members = ThumbprintMembers {
        crv: CRV,
        kty: KTY,
        x: &x(key),
    };
    // No whitespace, members in the order declared: the form RFC 7638 §3 asks for.
    let json = serde_json::to_vec(&members).expect("three strings always serialize");
    BASE64URL.encode(Sha256::digest(json))
}

#[cfg(test)]
mod tests {
    use super::super::test_vectors::{RFC_TEST_KEY_THUMBPRINT, rfc_test_key};
    use super::*;
    use crate::profiles::nostr;
    use crate::unwrap::passphrase::test_unwrapper;

    /// RFC 8037 §A.3, "JWK Thumbprint Canonicalization".
    #[test]
    fn the_rfc_8037_thumbprint_is_reproduced() {
        let x: [u8; 32] = BASE64URL
            .decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
            .unwrap()
            .try_into()
            .unwrap();
        let key = VerifyingKey::from_bytes(&x).unwrap();
        assert_eq!(
            thumbprint(&key),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }

    /// The `keyid` of every Ed25519 vector in draft-ietf-webbotauth-httpsig-protocol-01.
    #[test]
    fn the_web_bot_auth_keyid_is_reproduced() {
        assert_eq!(
            thumbprint(&rfc_test_key().verifying_key()),
            RFC_TEST_KEY_THUMBPRINT
        );
    }

    #[test]
    fn two_generated_keys_differ() {
        assert_ne!(generate().to_bytes(), generate().to_bytes());
    }

    #[tokio::test]
    async fn round_trip_preserves_the_key() {
        let key = generate();
        let sealed = seal(&key, &test_unwrapper()).await.unwrap();
        assert_eq!(sealed.profile, Some(Profile::WebBotAuth));
        assert_eq!(sealed.key_type, Some(Profile::WebBotAuth.key_type()));

        let opened = open(&sealed, &test_unwrapper()).await.unwrap();
        assert_eq!(opened.to_bytes(), key.to_bytes());
    }

    #[tokio::test]
    async fn a_web_bot_auth_key_never_opens_as_a_nostr_key() {
        let sealed = seal(&generate(), &test_unwrapper()).await.unwrap();
        assert!(nostr::keys::open(&sealed, &test_unwrapper()).await.is_err());
    }

    #[tokio::test]
    async fn a_nostr_key_never_opens_as_a_web_bot_auth_key() {
        let nostr_key = ::nostr::key::Keys::generate();
        let sealed = nostr::keys::seal(nostr_key.secret_key(), &test_unwrapper())
            .await
            .unwrap();
        assert!(open(&sealed, &test_unwrapper()).await.is_err());
    }
}
