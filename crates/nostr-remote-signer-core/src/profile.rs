//! What a custodied key is, and the one protocol it may sign for.
//!
//! Both names are written into a sealed key and authenticated with it: they are part of
//! the on-disk format. A name, once released, never changes.

use core::fmt;

use serde::{Deserialize, Serialize};

/// A signature algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyType {
    /// Schnorr signatures over secp256k1 (BIP-340).
    Secp256k1,
    /// EdDSA over Curve25519 (RFC 8032).
    Ed25519,
}

impl KeyType {
    /// The name written to disk.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Secp256k1 => "secp256k1",
            Self::Ed25519 => "ed25519",
        }
    }
}

impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A signing profile: one protocol, and the only use a key sealed for it will ever have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// Nostr events, requested over NIP-46.
    Nostr,
    /// HTTP message signatures (RFC 9421), as Web Bot Auth uses them.
    WebBotAuth,
}

impl Profile {
    /// The name written to disk.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nostr => "nostr",
            Self::WebBotAuth => "web-bot-auth",
        }
    }

    /// The key type this profile signs with.
    pub const fn key_type(self) -> KeyType {
        match self {
            Self::Nostr => KeyType::Secp256k1,
            Self::WebBotAuth => KeyType::Ed25519,
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;

    use super::*;

    /// `as_str` and serde must agree: one feeds the authenticated label of a sealed key,
    /// the other its JSON fields.
    fn assert_one_name<T>(value: T, name: &str)
    where
        T: Serialize + DeserializeOwned + fmt::Display + PartialEq + fmt::Debug,
    {
        let json = format!("\"{name}\"");
        assert_eq!(value.to_string(), name);
        assert_eq!(serde_json::to_string(&value).unwrap(), json);
        assert_eq!(serde_json::from_str::<T>(&json).unwrap(), value);
    }

    #[test]
    fn the_names_on_disk_are_pinned() {
        assert_one_name(KeyType::Secp256k1, "secp256k1");
        assert_one_name(KeyType::Ed25519, "ed25519");
        assert_one_name(Profile::Nostr, "nostr");
        assert_one_name(Profile::WebBotAuth, "web-bot-auth");
    }

    #[test]
    fn an_unknown_name_is_refused() {
        assert!(serde_json::from_str::<Profile>("\"Nostr\"").is_err());
        assert!(serde_json::from_str::<Profile>("\"ssh\"").is_err());
        assert!(serde_json::from_str::<KeyType>("\"rsa\"").is_err());
    }

    #[test]
    fn each_profile_signs_with_one_key_type() {
        assert_eq!(Profile::Nostr.key_type(), KeyType::Secp256k1);
        assert_eq!(Profile::WebBotAuth.key_type(), KeyType::Ed25519);
    }
}
