//! Envelope encryption for a custodied secret key.
//!
//! A random data key (DEK) encrypts the secret with XChaCha20-Poly1305; the root of trust
//! only ever sees the 32-byte DEK. XChaCha rather than AES-GCM for its 192-bit nonce: a
//! random nonce carries no birthday-bound concern, so there is no counter to persist.
//!
//! A sealed key is labelled with the one profile it may sign for, and with its key type.
//! The label is authenticated together with the key, as the AEAD's associated data: a file
//! edited to hand a key to another profile no longer opens.

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use enclave_remote_signer_core::{DATA_KEY_LEN, KeyType, KeyUnwrapper, Profile};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Bump when the on-disk layout changes. Refusing an unknown version beats guessing.
const SEALED_VERSION: u8 = 2;

/// Version 1 has no label: it was written when the vault only held Nostr keys.
const UNLABELLED_VERSION: u8 = 1;

/// A secret key at rest. Safe to commit to disk; useless without the root of trust.
///
/// Fields are base64 so the file stays greppable and diffable — an operator can see which
/// root of trust sealed it, and for which profile, without a tool.
#[derive(Debug, Serialize, Deserialize)]
pub struct SealedKey {
    pub version: u8,
    /// The only profile this key may sign for. Absent from a version 1 file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
    /// Absent from a version 1 file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_type: Option<KeyType>,
    /// Which root of trust wrapped the data key. Diagnostics only — never trusted for
    /// dispatch: the caller chooses the unwrapper, the file does not get to.
    pub kek: String,
    pub wrapped_dek: String,
    pub nonce: String,
    pub ciphertext: String,
}

/// What a sealed key claims to be, and the associated data that holds it to that claim.
struct Label {
    profile: Profile,
    key_type: KeyType,
    associated_data: Vec<u8>,
}

impl Label {
    fn new(profile: Profile, key_type: KeyType) -> Self {
        Self {
            profile,
            key_type,
            associated_data: format!("sealed-key/v{SEALED_VERSION}/{profile}/{key_type}")
                .into_bytes(),
        }
    }
}

impl SealedKey {
    /// A sealed-key file, as the `seal` example writes it.
    pub fn read(path: &str) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read sealed key at {path}"))?;
        serde_json::from_str(&raw).with_context(|| format!("{path} is not a valid sealed key"))
    }

    /// Seal a secret key for one profile. Run offline, once per key.
    pub async fn seal(
        secret: &[u8],
        profile: Profile,
        unwrapper: &dyn KeyUnwrapper,
    ) -> Result<Self> {
        let label = Label::new(profile, profile.key_type());
        let dek = XChaCha20Poly1305::generate_key(&mut OsRng);
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);

        let payload = Payload {
            msg: secret,
            aad: &label.associated_data,
        };
        let ciphertext = XChaCha20Poly1305::new(&dek)
            .encrypt(&nonce, payload)
            .map_err(|_| anyhow::anyhow!("sealing failed"))?;

        let wrapped_dek = unwrapper.wrap_data_key(dek.as_slice()).await?;

        Ok(Self {
            version: SEALED_VERSION,
            profile: Some(label.profile),
            key_type: Some(label.key_type),
            kek: unwrapper.name().to_string(),
            wrapped_dek: BASE64.encode(&wrapped_dek),
            nonce: BASE64.encode(nonce.as_slice()),
            ciphertext: BASE64.encode(&ciphertext),
        })
    }

    /// Open a key sealed for `profile`, and for no other. Exactly ONE call to the root of
    /// trust, at boot.
    pub async fn open(
        &self,
        profile: Profile,
        unwrapper: &dyn KeyUnwrapper,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let label = self.label()?;
        if label.profile != profile || label.key_type != profile.key_type() {
            bail!(
                "this key is sealed for {} ({}), not for {profile}",
                label.profile,
                label.key_type
            );
        }

        let wrapped = BASE64
            .decode(&self.wrapped_dek)
            .context("wrapped_dek is not valid base64")?;
        let nonce_bytes = BASE64
            .decode(&self.nonce)
            .context("nonce is not valid base64")?;
        let ciphertext = BASE64
            .decode(&self.ciphertext)
            .context("ciphertext is not valid base64")?;

        let dek: Zeroizing<Vec<u8>> = unwrapper.unwrap_data_key(&wrapped).await?;

        if dek.len() != DATA_KEY_LEN {
            bail!("unwrapped data key has the wrong length");
        }

        let cipher = XChaCha20Poly1305::new_from_slice(&dek)
            .map_err(|_| anyhow::anyhow!("invalid data key"))?;

        // The label above is only what the file says. This is where it is proved: a label
        // other than the one the key was sealed with fails here, like any tampering.
        let payload = Payload {
            msg: &ciphertext,
            aad: &label.associated_data,
        };
        cipher
            .decrypt(XNonce::from_slice(&nonce_bytes), payload)
            .map(Zeroizing::new)
            // No detail on purpose: a wrong passphrase and a tampered file must be
            // indistinguishable to an attacker probing the daemon.
            .map_err(|_| anyhow::anyhow!("cannot open sealed key"))
    }

    fn label(&self) -> Result<Label> {
        match (self.version, self.profile, self.key_type) {
            // No associated data either: version 1 authenticated the key alone.
            (UNLABELLED_VERSION, None, None) => Ok(Label {
                profile: Profile::Nostr,
                key_type: KeyType::Secp256k1,
                associated_data: Vec::new(),
            }),
            (SEALED_VERSION, Some(profile), Some(key_type)) => Ok(Label::new(profile, key_type)),
            (UNLABELLED_VERSION | SEALED_VERSION, ..) => bail!(
                "sealed key version {} does not carry the label of its version",
                self.version
            ),
            (version, ..) => {
                bail!("sealed key version {version} is not supported (expected {SEALED_VERSION})")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unwrap::passphrase::test_unwrapper;

    const SECRET: [u8; 32] = [0x5e; 32];

    async fn sealed() -> SealedKey {
        SealedKey::seal(&SECRET, Profile::Nostr, &test_unwrapper())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn round_trip_preserves_the_secret() {
        let opened = sealed()
            .await
            .open(Profile::Nostr, &test_unwrapper())
            .await
            .unwrap();
        assert_eq!(opened.as_slice(), SECRET);
    }

    #[tokio::test]
    async fn sealing_twice_gives_different_bytes() {
        // Fresh DEK and nonce every time: two seals of the same key must not match.
        let (a, b) = (sealed().await, sealed().await);
        assert_ne!(a.ciphertext, b.ciphertext);
        assert_ne!(a.wrapped_dek, b.wrapped_dek);
    }

    #[tokio::test]
    async fn a_tampered_ciphertext_is_rejected() {
        // The AEAD tag must catch a single flipped bit — this is what separates envelope
        // encryption from obfuscation.
        let mut sealed = sealed().await;
        let mut raw = BASE64.decode(&sealed.ciphertext).unwrap();
        raw[0] ^= 0x01;
        sealed.ciphertext = BASE64.encode(&raw);
        assert!(
            sealed
                .open(Profile::Nostr, &test_unwrapper())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn the_sealed_file_names_what_the_key_is_for_and_never_the_key() {
        let json = serde_json::to_value(sealed().await).unwrap();
        assert_eq!(json["version"], 2);
        assert_eq!(json["profile"], "nostr");
        assert_eq!(json["key_type"], "secp256k1");

        let secret_hex: String = SECRET.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!json.to_string().contains(&secret_hex));
    }

    #[tokio::test]
    async fn a_key_opens_for_its_profile_only() {
        let err = sealed()
            .await
            .open(Profile::WebBotAuth, &test_unwrapper())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("sealed for nostr"), "{err}");
    }

    #[tokio::test]
    async fn a_file_edited_to_change_its_label_no_longer_opens() {
        let unwrapper = test_unwrapper();
        let mut sealed = sealed().await;

        // Handed to another profile, with the key type that profile expects.
        (sealed.profile, sealed.key_type) = (Some(Profile::WebBotAuth), Some(KeyType::Ed25519));
        assert!(sealed.open(Profile::WebBotAuth, &unwrapper).await.is_err());

        // A key type its profile does not sign with.
        sealed.profile = Some(Profile::Nostr);
        assert!(sealed.open(Profile::Nostr, &unwrapper).await.is_err());

        // Downgraded to the version that has no label.
        (sealed.version, sealed.profile, sealed.key_type) = (UNLABELLED_VERSION, None, None);
        assert!(sealed.open(Profile::Nostr, &unwrapper).await.is_err());

        // A version that does not exist yet.
        sealed.version = SEALED_VERSION + 1;
        assert!(sealed.open(Profile::Nostr, &unwrapper).await.is_err());

        // The label it was sealed with, and nothing else, opens it.
        sealed.version = SEALED_VERSION;
        (sealed.profile, sealed.key_type) = (Some(Profile::Nostr), Some(KeyType::Secp256k1));
        assert!(sealed.open(Profile::Nostr, &unwrapper).await.is_ok());
    }
}
