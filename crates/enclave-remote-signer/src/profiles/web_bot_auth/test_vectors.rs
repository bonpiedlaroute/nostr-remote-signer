//! The published key that the test vectors of RFC 9421 and of the Web Bot Auth draft are
//! signed with. Public knowledge: for reproducing those vectors, never for anything else.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;

/// The private member `d` of the Ed25519 test key of RFC 9421 §B.1.4.
const RFC_TEST_KEY_D: &str = "n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU";

/// Its JWK thumbprint, as draft-ietf-webbotauth-httpsig-protocol-01 §E.2 gives it.
pub const RFC_TEST_KEY_THUMBPRINT: &str = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";

pub fn rfc_test_key() -> SigningKey {
    let d: [u8; 32] = URL_SAFE_NO_PAD
        .decode(RFC_TEST_KEY_D)
        .unwrap()
        .try_into()
        .unwrap();
    SigningKey::from_bytes(&d)
}
