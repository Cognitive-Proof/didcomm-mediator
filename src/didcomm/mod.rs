//! What the mediator adds to Open Wallet Tauri's `owt-didcomm`, which does
//! messages, envelopes and DIDs: its keys, a resolver that remembers its
//! clients' DIDs, and Out-of-Band 2.0 invitations.

pub mod keys;
pub mod oob;
pub mod resolver;

pub use owt_didcomm::{Attachment, Identity, Message};

/// A new message id.
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}
