//! The mediator's private keys.

use owt_didcomm::{Ed25519KeyPair, Identity, X25519KeyPair};
use rand_core::{OsRng, RngCore as _};

/// An Ed25519 signing key plus an X25519 key-agreement key, as the raw
/// 32-byte private keys.
pub struct KeyPair {
    pub ed25519: [u8; 32],
    pub x25519: [u8; 32],
}

impl KeyPair {
    pub fn generate() -> Self {
        let (mut ed25519, mut x25519) = ([0; 32], [0; 32]);
        OsRng.fill_bytes(&mut ed25519);
        OsRng.fill_bytes(&mut x25519);
        Self { ed25519, x25519 }
    }

    /// The did:peer:2 of these keys, with a DIDComm service per endpoint.
    /// The same keys and endpoints always make the same DID.
    pub fn identity(&self, endpoints: &[&str]) -> Identity {
        Identity::new(
            &Ed25519KeyPair::from_secret(self.ed25519),
            X25519KeyPair::from_secret(self.x25519),
            endpoints,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wallets hold the mediator's DID, and their own DIDs name it: another
    /// DID for the same keys would lose their mail. This one was made by the
    /// first version, on the `didcomm` crate.
    #[test]
    fn the_did_of_given_keys_stays_the_same() {
        let keys = KeyPair {
            ed25519: [1; 32],
            x25519: [2; 32],
        };
        let identity = keys.identity(&[
            "https://mediator.example/didcomm",
            "wss://mediator.example/ws",
        ]);
        let expected = concat!(
            "did:peer:2.Ez6LSqaU49Tn4sboPj9gbrxmcJ7sHF5gu6bzAASfJnh9meXK6.Vz6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX",
            ".SeyJ0IjoiZG0iLCJzIjp7InVyaSI6Imh0dHBzOi8vbWVkaWF0b3IuZXhhbXBsZS9kaWRjb21tIiwiYSI6WyJkaWRjb21tL3YyIl19fQ",
            ".SeyJ0IjoiZG0iLCJzIjp7InVyaSI6IndzczovL21lZGlhdG9yLmV4YW1wbGUvd3MiLCJhIjpbImRpZGNvbW0vdjIiXX19",
        );
        assert_eq!(identity.did(), expected);
    }
}
