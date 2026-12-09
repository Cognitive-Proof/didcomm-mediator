//! Ed25519 + X25519 key pairs and their DID/JWK encodings.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{
    engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD as B64URL,
    Engine as _,
};
use didcomm::secrets::{Secret, SecretMaterial, SecretType};
use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};
use rand_core::OsRng;
use serde_json::json;
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

/// Multicodec prefixes (varint) for public keys.
pub const ED25519_PUB: [u8; 2] = [0xed, 0x01];
pub const X25519_PUB: [u8; 2] = [0xec, 0x01];

/// An Ed25519 signing key plus an X25519 key-agreement key.
pub struct KeyPair {
    pub ed25519: SigningKey,
    pub x25519: StaticSecret,
}

impl KeyPair {
    pub fn generate() -> Self {
        Self {
            ed25519: SigningKey::generate(&mut OsRng),
            x25519: StaticSecret::random_from_rng(OsRng),
        }
    }

    /// From PKCS#8 PEM files (`openssl genpkey -algorithm ED25519 / X25519`).
    pub fn from_pems(ed25519_pem: &str, x25519_pem: &str) -> Result<Self> {
        let ed25519 =
            SigningKey::from_pkcs8_pem(ed25519_pem).map_err(|e| anyhow!("Ed25519 key: {e}"))?;
        Ok(Self {
            ed25519,
            x25519: x25519_from_pkcs8_pem(x25519_pem)?,
        })
    }

    /// From the raw 32-byte private keys, as [`Self::to_bytes`] gives them.
    pub fn from_bytes(ed25519: [u8; 32], x25519: [u8; 32]) -> Self {
        Self {
            ed25519: SigningKey::from_bytes(&ed25519),
            x25519: StaticSecret::from(x25519),
        }
    }

    /// The raw private keys: (Ed25519, X25519).
    pub fn to_bytes(&self) -> ([u8; 32], [u8; 32]) {
        (self.ed25519.to_bytes(), self.x25519.to_bytes())
    }

    pub fn ed25519_public(&self) -> [u8; 32] {
        self.ed25519.verifying_key().to_bytes()
    }

    pub fn x25519_public(&self) -> [u8; 32] {
        XPublic::from(&self.x25519).to_bytes()
    }

    /// `z…` multibase (base58btc) of the multicodec Ed25519 public key.
    pub fn ed25519_multibase(&self) -> String {
        multibase(&ED25519_PUB, &self.ed25519_public())
    }

    /// `z…` multibase (base58btc) of the multicodec X25519 public key.
    pub fn x25519_multibase(&self) -> String {
        multibase(&X25519_PUB, &self.x25519_public())
    }

    /// The DIDComm secrets for `x25519_kid` and `ed25519_kid`, as private JWKs.
    pub fn secrets(&self, x25519_kid: &str, ed25519_kid: &str) -> Vec<Secret> {
        vec![
            Secret {
                id: x25519_kid.to_string(),
                type_: SecretType::JsonWebKey2020,
                secret_material: SecretMaterial::JWK {
                    private_key_jwk: json!({
                        "kty": "OKP", "crv": "X25519",
                        "x": B64URL.encode(self.x25519_public()),
                        "d": B64URL.encode(self.x25519.to_bytes()),
                    }),
                },
            },
            Secret {
                id: ed25519_kid.to_string(),
                type_: SecretType::JsonWebKey2020,
                secret_material: SecretMaterial::JWK {
                    private_key_jwk: json!({
                        "kty": "OKP", "crv": "Ed25519",
                        "x": B64URL.encode(self.ed25519_public()),
                        "d": B64URL.encode(self.ed25519.to_bytes()),
                    }),
                },
            },
        ]
    }
}

pub fn multibase(codec: &[u8; 2], key: &[u8; 32]) -> String {
    let mut bytes = codec.to_vec();
    bytes.extend_from_slice(key);
    format!("z{}", bs58::encode(bytes).into_string())
}

/// Decodes a `z…` multibase multicodec key, returning (codec, key).
pub fn decode_multibase(value: &str) -> Result<([u8; 2], [u8; 32])> {
    let b58 = value
        .strip_prefix('z')
        .ok_or_else(|| anyhow!("multibase key must start with 'z'"))?;
    let bytes = bs58::decode(b58).into_vec().context("base58btc")?;
    if bytes.len() != 34 {
        bail!("unexpected multicodec key length {}", bytes.len());
    }
    let codec = [bytes[0], bytes[1]];
    if codec != ED25519_PUB && codec != X25519_PUB {
        bail!("unsupported multicodec {:02x}{:02x}", codec[0], codec[1]);
    }
    Ok((codec, bytes[2..].try_into()?))
}

/// An X25519 private key from PKCS#8 PEM. OpenSSL's encoding is 48 bytes:
/// a fixed 16-byte header followed by the 32-byte key.
fn x25519_from_pkcs8_pem(pem: &str) -> Result<StaticSecret> {
    const HEADER: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04,
        0x20,
    ];
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = STANDARD.decode(b64.trim()).context("X25519 key PEM")?;
    if der.len() != 48 || der[..16] != HEADER {
        bail!("not an X25519 PKCS#8 private key");
    }
    let key: [u8; 32] = der[16..].try_into()?;
    Ok(StaticSecret::from(key))
}

/// `did:key` for an Ed25519 public key (`did:key:z6Mk…`).
pub fn did_key(ed25519_public: &[u8; 32]) -> String {
    format!("did:key:{}", multibase(&ED25519_PUB, ed25519_public))
}

/// The key id did:key uses for its only verification method
/// (`did:key:z6Mk…#z6Mk…`).
pub fn did_key_kid(did: &str) -> Result<String> {
    let id = did
        .strip_prefix("did:key:")
        .ok_or_else(|| anyhow!("not a did:key"))?;
    Ok(format!("{did}#{id}"))
}

/// The Ed25519 public key of a `did:key` (or one of its key ids).
pub fn did_key_ed25519(did_or_kid: &str) -> Result<[u8; 32]> {
    let did = did_or_kid.split_once('#').map_or(did_or_kid, |(d, _)| d);
    let id = did
        .strip_prefix("did:key:")
        .ok_or_else(|| anyhow!("not a did:key: {did}"))?;
    let (codec, key) = decode_multibase(id)?;
    if codec != ED25519_PUB {
        bail!("{did} is not an Ed25519 did:key");
    }
    Ok(key)
}

/// The DIDComm signing secret for an Ed25519 key under `kid`.
pub fn ed25519_secret(kid: &str, key: &SigningKey) -> Secret {
    Secret {
        id: kid.to_string(),
        type_: SecretType::JsonWebKey2020,
        secret_material: SecretMaterial::JWK {
            private_key_jwk: json!({
                "kty": "OKP", "crv": "Ed25519",
                "x": B64URL.encode(key.verifying_key().to_bytes()),
                "d": B64URL.encode(key.to_bytes()),
            }),
        },
    }
}
