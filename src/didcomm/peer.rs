//! did:peer numalgo 2 (https://identity.foundation/peer-did-method-spec/).
//!
//! `did:peer:2.E<x25519>.V<ed25519>.S<service>…`: keys are multibase
//! multicodec, numbered `#key-1`, `#key-2`… in order of appearance; services
//! are base64url JSON in abbreviated form, `#service`, `#service-1`….

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use didcomm::did::{
    DIDCommMessagingService, DIDDoc, Service, ServiceKind, VerificationMaterial,
    VerificationMethod, VerificationMethodType,
};
use serde_json::{json, Value};

use crate::didcomm::keys::{decode_multibase, KeyPair, ED25519_PUB};

pub const PREFIX: &str = "did:peer:2";

/// Creates a did:peer:2 for `keys`, with one DIDComm messaging service per
/// endpoint URI (none for a wallet that only uses return routes).
pub fn create(keys: &KeyPair, endpoints: &[String]) -> String {
    let mut did = format!(
        "{PREFIX}.E{}.V{}",
        keys.x25519_multibase(),
        keys.ed25519_multibase()
    );
    for uri in endpoints {
        let service = json!({ "t": "dm", "s": { "uri": uri, "a": ["didcomm/v2"] } });
        did.push_str(".S");
        did.push_str(&B64URL.encode(service.to_string()));
    }
    did
}

/// The kids of a did:peer:2 created by [`create`]: (X25519, Ed25519).
pub fn kids(did: &str) -> (String, String) {
    (format!("{did}#key-1"), format!("{did}#key-2"))
}

/// Resolves a did:peer:2 into a DID document.
pub fn resolve(did: &str) -> Result<DIDDoc> {
    let rest = did
        .strip_prefix(PREFIX)
        .ok_or_else(|| anyhow!("not a did:peer:2"))?;
    let mut doc = DIDDoc {
        id: did.to_string(),
        key_agreement: vec![],
        authentication: vec![],
        verification_method: vec![],
        service: vec![],
    };
    let (mut key_n, mut service_n) = (0, 0);

    for element in rest.split('.').skip(1) {
        let (purpose, value) = element.split_at(1);
        match purpose {
            "E" | "V" | "A" | "I" | "D" => {
                key_n += 1;
                let id = format!("{did}#key-{key_n}");
                let (codec, _) = decode_multibase(value)?;
                let type_ = if codec == ED25519_PUB {
                    VerificationMethodType::Ed25519VerificationKey2020
                } else {
                    VerificationMethodType::X25519KeyAgreementKey2020
                };
                match purpose {
                    "E" => doc.key_agreement.push(id.clone()),
                    "V" => doc.authentication.push(id.clone()),
                    _ => {}
                }
                doc.verification_method.push(VerificationMethod {
                    id,
                    type_,
                    controller: did.to_string(),
                    verification_material: VerificationMaterial::Multibase {
                        public_key_multibase: value.to_string(),
                    },
                });
            }
            "S" => {
                let json: Value =
                    serde_json::from_slice(&B64URL.decode(value).context("service encoding")?)
                        .context("service JSON")?;
                let id = if service_n == 0 {
                    format!("{did}#service")
                } else {
                    format!("{did}#service-{service_n}")
                };
                service_n += 1;
                if let Some(service) = expand_service(&json) {
                    doc.service.push(Service {
                        id,
                        service_endpoint: ServiceKind::DIDCommMessaging { value: service },
                    });
                }
            }
            _ => bail!("unsupported did:peer:2 element `{purpose}`"),
        }
    }
    if doc.key_agreement.is_empty() {
        bail!("did:peer:2 has no key-agreement key");
    }
    Ok(doc)
}

/// Expands an abbreviated service: `{"t":"dm","s":{"uri","a","r"}}`, or the
/// older flat form `{"t":"dm","s":"<uri>","a":[…],"r":[…]}`.
pub(crate) fn expand_service(v: &Value) -> Option<DIDCommMessagingService> {
    let t = v["t"].as_str().or(v["type"].as_str())?;
    if t != "dm" && t != "DIDCommMessaging" {
        return None;
    }
    let s = v.get("s").or(v.get("serviceEndpoint"))?;
    let (uri, accept, routing) = match s {
        Value::String(uri) => (uri.clone(), &v["a"], &v["r"]),
        Value::Object(_) => (
            s["uri"].as_str()?.to_string(),
            s.get("a").unwrap_or(&s["accept"]),
            s.get("r").unwrap_or(&s["routingKeys"]),
        ),
        _ => return None,
    };
    let strings = |x: &Value| {
        x.as_array().map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
    };
    Some(DIDCommMessagingService {
        uri,
        accept: strings(accept),
        routing_keys: strings(routing).unwrap_or_default(),
    })
}

/// The service endpoint URIs in a DID document, in order.
pub fn endpoints(doc: &DIDDoc) -> Vec<String> {
    doc.service
        .iter()
        .filter_map(|s| match &s.service_endpoint {
            ServiceKind::DIDCommMessaging { value } => Some(value.uri.clone()),
            ServiceKind::Other { .. } => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let keys = KeyPair::generate();
        let did = create(
            &keys,
            &[
                "https://example.com/didcomm".into(),
                "wss://example.com/didcomm/ws".into(),
            ],
        );
        let doc = resolve(&did).unwrap();
        assert_eq!(doc.key_agreement, vec![format!("{did}#key-1")]);
        assert_eq!(doc.authentication, vec![format!("{did}#key-2")]);
        assert_eq!(
            endpoints(&doc),
            vec![
                "https://example.com/didcomm",
                "wss://example.com/didcomm/ws"
            ]
        );
        assert_eq!(doc.service[1].id, format!("{did}#service-1"));
    }

    /// The did:peer:2 example from the DIF spec (flat legacy service form).
    #[test]
    fn spec_example_resolves() {
        let did = "did:peer:2.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc.Vz6MkqRYqQiSgvZQdnBytw86Qbs2ZWUkGv22od935YF4s8M7V.Vz6MkgoLTnTypo3tDRwCkZXSccTPHRLhF4ZnjhueYAFpEX6vg.SeyJ0IjoiZG0iLCJzIjoiaHR0cHM6Ly9leGFtcGxlLmNvbS9lbmRwb2ludCIsInIiOlsiZGlkOmV4YW1wbGU6c29tZW1lZGlhdG9yI3NvbWVrZXkiXSwiYSI6WyJkaWRjb21tL3YyIiwiZGlkY29tbS9haXAyO2Vudj1yZmM1ODciXX0";
        let doc = resolve(did).unwrap();
        assert_eq!(doc.key_agreement.len(), 1);
        assert_eq!(doc.authentication.len(), 2);
        assert_eq!(endpoints(&doc), vec!["https://example.com/endpoint"]);
    }
}
