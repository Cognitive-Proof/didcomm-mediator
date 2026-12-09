//! DIDComm v2 building blocks on the `didcomm` crate, adapted from
//! did-com-o-tron's agent: did:peer:2 and did:peer:4, authcrypt envelopes,
//! Out-of-Band 2.0 invitations.

pub mod envelope;
pub mod keys;
pub mod oob;
pub mod peer;
pub mod peer4;
pub mod resolver;

/// A new message id.
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}
