//! DID and secrets resolvers for the didcomm crate.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use async_trait::async_trait;
use didcomm::{
    did::{DIDDoc, DIDResolver, VerificationMaterial, VerificationMethod, VerificationMethodType},
    error::{Error as DcError, ErrorKind, Result as DcResult},
    secrets::{Secret, SecretsResolver},
};

use crate::didcomm::{keys, peer, peer4};

/// Resolves did:peer:2, long-form did:peer:4 (registering its short form)
/// and Ed25519 did:key from the DID itself, and DIDs registered locally.
#[derive(Clone, Default)]
pub struct Resolver {
    local: Arc<RwLock<HashMap<String, DIDDoc>>>,
}

impl Resolver {
    pub fn register(&self, doc: DIDDoc) {
        self.local.write().unwrap().insert(doc.id.clone(), doc);
    }
}

#[async_trait]
impl DIDResolver for Resolver {
    async fn resolve(&self, did: &str) -> DcResult<Option<DIDDoc>> {
        if let Some(doc) = self.local.read().unwrap().get(did) {
            return Ok(Some(doc.clone()));
        }
        if peer4::is_long(did) {
            let (long, short) = peer4::resolve(did)
                .map_err(|e| DcError::msg(ErrorKind::DIDNotResolved, format!("{did}: {e:#}")))?;
            // Later messages may use the short form.
            self.register(short);
            return Ok(Some(long));
        }
        if did.starts_with(peer::PREFIX) {
            return peer::resolve(did)
                .map(Some)
                .map_err(|e| DcError::msg(ErrorKind::DIDNotResolved, format!("{did}: {e:#}")));
        }
        if did.starts_with("did:key:") {
            return did_key_doc(did)
                .map(Some)
                .map_err(|e| DcError::msg(ErrorKind::DIDNotResolved, format!("{did}: {e:#}")));
        }
        Ok(None)
    }
}

/// An Ed25519 did:key document: one verification method, usable for
/// authentication (signed messages). It has no key-agreement key, so
/// nothing can be encrypted to it.
fn did_key_doc(did: &str) -> anyhow::Result<DIDDoc> {
    keys::did_key_ed25519(did)?;
    let kid = keys::did_key_kid(did)?;
    let multibase = did.strip_prefix("did:key:").unwrap_or_default().to_string();
    Ok(DIDDoc {
        id: did.to_string(),
        key_agreement: vec![],
        authentication: vec![kid.clone()],
        verification_method: vec![VerificationMethod {
            id: kid,
            type_: VerificationMethodType::Ed25519VerificationKey2020,
            controller: did.to_string(),
            verification_material: VerificationMaterial::Multibase {
                public_key_multibase: multibase,
            },
        }],
        service: vec![],
    })
}

/// In-memory private keys, by kid.
#[derive(Clone, Default)]
pub struct SecretStore {
    secrets: Arc<RwLock<HashMap<String, Secret>>>,
}

impl SecretStore {
    pub fn insert(&self, secrets: Vec<Secret>) {
        let mut map = self.secrets.write().unwrap();
        for s in secrets {
            map.insert(s.id.clone(), s);
        }
    }

    /// Removes every secret belonging to `did`.
    pub fn remove_did(&self, did: &str) {
        let prefix = format!("{did}#");
        self.secrets
            .write()
            .unwrap()
            .retain(|kid, _| !kid.starts_with(&prefix));
    }
}

#[async_trait]
impl SecretsResolver for SecretStore {
    async fn get_secret(&self, secret_id: &str) -> DcResult<Option<Secret>> {
        Ok(self.secrets.read().unwrap().get(secret_id).cloned())
    }

    async fn find_secrets<'a>(&self, secret_ids: &'a [&'a str]) -> DcResult<Vec<&'a str>> {
        let map = self.secrets.read().unwrap();
        Ok(secret_ids
            .iter()
            .filter(|id| map.contains_key(**id))
            .copied()
            .collect())
    }
}
