//! Resolving clients' DIDs.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use owt_didcomm::{
    did::{
        did_of,
        peer::{is_peer4_long_form, peer4_short_form},
        resolve_local, DidDoc,
    },
    DidResolver, Result,
};

/// Resolves did:peer:2, did:peer:4 and did:key from the DID itself. It
/// remembers long-form did:peer:4s, which later messages may name by their
/// short form.
#[derive(Clone, Default)]
pub struct Resolver {
    long_forms: Arc<RwLock<HashMap<String, String>>>,
}

impl DidResolver for Resolver {
    fn resolve(&self, did: &str) -> Result<DidDoc> {
        let did = did_of(did);
        let Some(short) = peer4_short_form(did) else {
            return resolve_local(did);
        };
        if !is_peer4_long_form(did) {
            let long = self.long_forms.read().unwrap().get(&short).cloned();
            return resolve_local(long.as_deref().unwrap_or(did));
        }
        let doc = resolve_local(did)?;
        self.long_forms
            .write()
            .unwrap()
            .insert(short, did.to_string());
        Ok(doc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use owt_didcomm::{
        did::peer::{create_peer4, peer4_input_doc},
        Ed25519KeyPair, X25519KeyPair,
    };

    #[test]
    fn a_short_did_peer_4_resolves_once_its_long_form_was_seen() {
        let (auth, agreement) = (Ed25519KeyPair::generate(), X25519KeyPair::generate());
        let doc = peer4_input_doc(&auth.public(), &agreement.public(), &[], &[]);
        let (long, short) = create_peer4(&doc).unwrap();
        let resolver = Resolver::default();
        assert!(resolver.resolve(&short).is_err());
        resolver.resolve(&long).unwrap();
        let doc = resolver.clone().resolve(&short).unwrap();
        assert_eq!(doc.x25519_key_agreements()[0].key, agreement.public());
    }
}
