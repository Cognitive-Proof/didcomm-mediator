//! did:peer numalgo 4 (https://identity.foundation/peer-did-method-spec/#method-4),
//! the default for Credo-ts DIDComm v2 connections.
//!
//! Long form `did:peer:4<hash>:<encoded doc>`: the doc is `z` + base58btc of
//! multicodec `json` (0x0200) + a JSON DID document whose ids are relative
//! (`#key-1`); the hash is `z` + base58btc of a sha2-256 multihash of the
//! encoded doc. The short form `did:peer:4<hash>` can only be resolved after
//! the long form has been seen.

use anyhow::{anyhow, bail, Context as _, Result};
use didcomm::did::{
    DIDDoc, Service, ServiceKind, VerificationMaterial, VerificationMethod, VerificationMethodType,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::didcomm::keys::{decode_multibase, ED25519_PUB, X25519_PUB};

pub const PREFIX: &str = "did:peer:4";

/// Whether `did` is a long-form did:peer:4.
pub fn is_long(did: &str) -> bool {
    did.strip_prefix(PREFIX)
        .is_some_and(|rest| rest.contains(':'))
}

/// The short form of a long-form did:peer:4.
pub fn short_form(did: &str) -> Option<&str> {
    let rest = did.strip_prefix(PREFIX)?;
    let hash_len = rest.find(':')?;
    Some(&did[..PREFIX.len() + hash_len])
}

/// Resolves a long-form did:peer:4. Returns the document for the long form
/// and for the short form (the same keys, ids under the short DID).
pub fn resolve(did: &str) -> Result<(DIDDoc, DIDDoc)> {
    let rest = did
        .strip_prefix(PREFIX)
        .ok_or_else(|| anyhow!("not a did:peer:4"))?;
    let (hash, encoded) = rest
        .split_once(':')
        .ok_or_else(|| anyhow!("short-form did:peer:4 can't be resolved on its own"))?;
    let digest = bs58::decode(
        hash.strip_prefix('z')
            .ok_or_else(|| anyhow!("hash is not base58btc"))?,
    )
    .into_vec()?;
    if digest.len() != 34
        || digest[..2] != [0x12, 0x20]
        || digest[2..] != Sha256::digest(encoded.as_bytes())[..]
    {
        bail!("did:peer:4 hash doesn't match its document");
    }
    let raw = bs58::decode(
        encoded
            .strip_prefix('z')
            .ok_or_else(|| anyhow!("document is not base58btc"))?,
    )
    .into_vec()?;
    let json = raw
        .strip_prefix(&[0x80, 0x04][..])
        .ok_or_else(|| anyhow!("document is not multicodec json"))?;
    let doc: Value = serde_json::from_slice(json).context("did:peer:4 document JSON")?;
    let short = short_form(did).unwrap_or(did);
    Ok((contextualize(&doc, did)?, contextualize(&doc, short)?))
}

/// Builds a DID document from the stored (relative) one, with ids under `did`.
fn contextualize(doc: &Value, did: &str) -> Result<DIDDoc> {
    let abs = |id: &str| {
        if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        }
    };
    let mut out = DIDDoc {
        id: did.to_string(),
        key_agreement: vec![],
        authentication: vec![],
        verification_method: vec![],
        service: vec![],
    };

    for vm in doc["verificationMethod"].as_array().into_iter().flatten() {
        out.verification_method.push(method(vm, &abs)?);
    }
    for (relationship, list) in [
        ("authentication", &mut out.authentication),
        ("keyAgreement", &mut out.key_agreement),
    ] {
        for entry in doc[relationship].as_array().into_iter().flatten() {
            match entry {
                Value::String(id) => list.push(abs(id)),
                Value::Object(_) => {
                    let vm = method(entry, &abs)?;
                    list.push(vm.id.clone());
                    out.verification_method.push(vm);
                }
                _ => bail!("bad {relationship} entry"),
            }
        }
    }
    for (n, s) in doc["service"].as_array().into_iter().flatten().enumerate() {
        if let Some(value) = crate::didcomm::peer::expand_service(s) {
            let id = s["id"]
                .as_str()
                .map(&abs)
                .unwrap_or_else(|| format!("{did}#service-{n}"));
            out.service.push(Service {
                id,
                service_endpoint: ServiceKind::DIDCommMessaging { value },
            });
        }
    }
    if out.key_agreement.is_empty() {
        bail!("did:peer:4 has no key-agreement key");
    }
    Ok(out)
}

fn method(vm: &Value, abs: &impl Fn(&str) -> String) -> Result<VerificationMethod> {
    let id = abs(vm["id"]
        .as_str()
        .ok_or_else(|| anyhow!("verification method without id"))?);
    let controller = vm["controller"]
        .as_str()
        .map(abs)
        .unwrap_or_else(|| id.split('#').next().unwrap_or_default().to_string());
    let (type_, verification_material) = match (
        vm["type"].as_str().unwrap_or_default(),
        vm.get("publicKeyBase58"),
        vm.get("publicKeyMultibase"),
        vm.get("publicKeyJwk"),
    ) {
        (
            t @ ("Ed25519VerificationKey2018" | "X25519KeyAgreementKey2019"),
            Some(Value::String(b58)),
            _,
            _,
        ) => (
            if t == "Ed25519VerificationKey2018" {
                VerificationMethodType::Ed25519VerificationKey2018
            } else {
                VerificationMethodType::X25519KeyAgreementKey2019
            },
            VerificationMaterial::Base58 {
                public_key_base58: b58.clone(),
            },
        ),
        (
            t @ ("Ed25519VerificationKey2020" | "X25519KeyAgreementKey2020" | "Multikey"),
            _,
            Some(Value::String(mb)),
            _,
        ) => {
            let type_ = match t {
                "Ed25519VerificationKey2020" => VerificationMethodType::Ed25519VerificationKey2020,
                "X25519KeyAgreementKey2020" => VerificationMethodType::X25519KeyAgreementKey2020,
                _ => match decode_multibase(mb)?.0 {
                    ED25519_PUB => VerificationMethodType::Ed25519VerificationKey2020,
                    X25519_PUB => VerificationMethodType::X25519KeyAgreementKey2020,
                    _ => bail!("unsupported Multikey"),
                },
            };
            (
                type_,
                VerificationMaterial::Multibase {
                    public_key_multibase: mb.clone(),
                },
            )
        }
        ("JsonWebKey2020", _, _, Some(jwk)) => (
            VerificationMethodType::JsonWebKey2020,
            VerificationMaterial::JWK {
                public_key_jwk: jwk.clone(),
            },
        ),
        (t, ..) => bail!("unsupported verification method type {t}"),
    };
    Ok(VerificationMethod {
        id,
        type_,
        controller,
        verification_material,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A did:peer:4 made by Credo-ts 0.8.0-alpha for a v2 connection.
    const CREDO: &str = "did:peer:4zQmSf2x3rctXUamM7wkBEGcGMK51pBMQTqiwnPxHmTvx5Qs:zFyKHvQkmxYjgtfeuaVqiVKu5TBZKwA8ZecskAKvXjHz1m2tEorfntMzd45cVTHdyWHLjJpwWtxXYAs1ijfDq5XLsCwBzheyWQT1ACgAKjTBwRzUaq6jxaz4sQABPNYi2CdidP3M48m77wncr3fVXiU8wxuLsDUTqqzDf147bfVkaP1GEi8ApBcmh6GhNNjg55JDxsg9Dg2BGaTM1ychE7tNRAGHFzZHkrPbwwSoTVSVgY8qAGqFkMg4T4uExVTpxon54Dz7Z1fVgukciGG9yPqPFKKThF1WaUrQzuimQeUxz6UYYw4XtH5QvBhBhXiikPJMmbBXnv7LUKa1LBTYdb6d93ApzFJhXFq7xXnkkRz9CgLk4zAGBWRHzrofbhCLayeFx9eJwtJUC8z81xdNriKz8CroygJNAnWTqUANyUxkyJ3MHHck5STQbgHDvfHuNKEoUrhwhXjbtKEz1yKriUvaLvre7stHp2j88LFfTmj8dj5AH2tn5n9nJ4SyRyS2bN3bf8JY4eZxQhMFZaynpJcpwAW5Qd5b7LAAVJVQsUFgNPR4o1HJ8YFj4rvUoneASezAGPsohpuRuu9L3F9PbJbBZP9GYJpsHQk1dQfzcygKEKJ7UugY";

    #[test]
    fn resolves_credo_long_and_short_forms() {
        let (long, short) = resolve(CREDO).unwrap();
        let short_did = short_form(CREDO).unwrap();
        assert_eq!(
            short_did,
            "did:peer:4zQmSf2x3rctXUamM7wkBEGcGMK51pBMQTqiwnPxHmTvx5Qs"
        );
        assert_eq!(long.key_agreement, vec![format!("{CREDO}#key-2")]);
        assert_eq!(short.authentication, vec![format!("{short_did}#key-1")]);
        assert_eq!(short.verification_method.len(), 2);
        assert!(matches!(
            short.verification_method[1].verification_material,
            VerificationMaterial::Base58 { .. }
        ));
        let ServiceKind::DIDCommMessaging { value } = &long.service[0].service_endpoint else {
            panic!()
        };
        assert_eq!(value.uri, "didcomm:transport/queue");
        assert_eq!(
            value.accept.as_deref(),
            Some(&["didcomm/v2".to_string()][..])
        );
    }

    #[test]
    fn refuses_a_tampered_document() {
        let tampered = CREDO.replacen(":zFyK", ":zFyL", 1);
        assert!(resolve(&tampered).is_err());
        assert!(resolve(short_form(CREDO).unwrap()).is_err());
    }
}
