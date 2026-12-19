//! The Nostr profile's keys, sealed for `Profile::Nostr` and for nothing else.

use anyhow::{Context, Result};
use enclave_remote_signer_core::{KeyUnwrapper, Profile};
use nostr::key::SecretKey;
use zeroize::Zeroizing;

use crate::sealed::SealedKey;

pub async fn seal(secret: &SecretKey, unwrapper: &dyn KeyUnwrapper) -> Result<SealedKey> {
    let bytes = Zeroizing::new(secret.secret_bytes());
    SealedKey::seal(bytes.as_slice(), Profile::Nostr, unwrapper).await
}

pub async fn open(sealed: &SealedKey, unwrapper: &dyn KeyUnwrapper) -> Result<SecretKey> {
    let bytes = sealed.open(Profile::Nostr, unwrapper).await?;
    SecretKey::from_slice(&bytes).context("sealed payload is not a valid secret key")
}

#[cfg(test)]
mod tests {
    use nostr::key::Keys;
    use nostr::nips::nip19::ToBech32;

    use super::*;
    use crate::unwrap::passphrase::test_unwrapper;

    /// Sealed by the last release that wrote version 1, with the unit tests' passphrase.
    /// A throwaway key: what matters is that the vault still opens it.
    const SEALED_V1: &str = include_str!("../../../tests/fixtures/sealed-v1.json");
    const SEALED_V1_PUBLIC_KEY: &str =
        "npub1spsxzsvt9smk43nf95662j96lk7awsxy264paae72lwaqfy6lhcskgcq46";

    #[tokio::test]
    async fn round_trip_preserves_the_secret() {
        let keys = Keys::generate();
        let sealed = seal(keys.secret_key(), &test_unwrapper()).await.unwrap();
        let opened = open(&sealed, &test_unwrapper()).await.unwrap();
        assert_eq!(opened.secret_bytes(), keys.secret_key().secret_bytes());
    }

    #[tokio::test]
    async fn a_key_sealed_before_profiles_existed_still_opens() {
        let sealed: SealedKey = serde_json::from_str(SEALED_V1).unwrap();
        assert_eq!((sealed.version, sealed.profile), (1, None));

        let opened = Keys::new(open(&sealed, &test_unwrapper()).await.unwrap());
        assert_eq!(
            opened.public_key().to_bech32().unwrap(),
            SEALED_V1_PUBLIC_KEY
        );
    }

    #[tokio::test]
    async fn a_key_sealed_before_profiles_existed_is_a_nostr_key_only() {
        let sealed: SealedKey = serde_json::from_str(SEALED_V1).unwrap();
        let other = sealed.open(Profile::WebBotAuth, &test_unwrapper()).await;
        assert!(other.is_err());
    }
}
