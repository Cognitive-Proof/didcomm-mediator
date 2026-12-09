//! Authcrypt packing/unpacking shared by the agent and the test wallet.

use anyhow::{anyhow, bail, Result};
use didcomm::{Message, PackEncryptedOptions, UnpackOptions};

use crate::didcomm::resolver::{Resolver, SecretStore};

pub const MEDIA_TYPE_ENCRYPTED: &str = "application/didcomm-encrypted+json";

/// Encrypts `msg` from `from` to `to` with authcrypt (sender authenticated),
/// for delivery straight to `to` (no `forward` wrapping).
pub async fn pack(
    msg: &Message,
    to: &str,
    from: &str,
    resolver: &Resolver,
    secrets: &SecretStore,
) -> Result<String> {
    let options = PackEncryptedOptions {
        forward: false,
        ..Default::default()
    };
    let (packed, _) = msg
        .pack_encrypted(to, Some(from), None, resolver, secrets, &options)
        .await
        .map_err(|e| anyhow!("pack: {e}"))?;
    Ok(packed)
}

/// Encrypts `msg` from `from` to `to` with authcrypt and, if `to`'s DID
/// document routes through a mediator, wraps it in Routing 2.0 `forward`
/// messages. Returns the packed message and the endpoint to send it to
/// (`None` if `to` has no DIDComm service).
pub async fn pack_routed(
    msg: &Message,
    to: &str,
    from: &str,
    resolver: &Resolver,
    secrets: &SecretStore,
) -> Result<(String, Option<String>)> {
    let (packed, meta) = msg
        .pack_encrypted(
            to,
            Some(from),
            None,
            resolver,
            secrets,
            &PackEncryptedOptions::default(),
        )
        .await
        .map_err(|e| anyhow!("pack: {e}"))?;
    Ok((packed, meta.messaging_service.map(|s| s.service_endpoint)))
}

/// An unpacked, authenticated message.
pub struct Received {
    pub message: Message,
    /// Sender DID (authenticated by authcrypt).
    pub from: String,
    /// Our DID the message was encrypted to.
    pub to: String,
}

/// Decrypts `packed` and requires authcrypt: the message's `from` must be
/// the DID whose key encrypted it. Anonymous or plaintext messages are
/// refused.
pub async fn unpack(packed: &str, resolver: &Resolver, secrets: &SecretStore) -> Result<Received> {
    let (message, meta) = Message::unpack(packed, resolver, secrets, &UnpackOptions::default())
        .await
        .map_err(|e| anyhow!("unpack: {e}"))?;
    if !meta.encrypted || !meta.authenticated || meta.anonymous_sender {
        bail!("only authcrypt messages are accepted");
    }
    let from = message
        .from
        .clone()
        .ok_or_else(|| anyhow!("message has no `from`"))?;
    let sender_kid = meta
        .encrypted_from_kid
        .ok_or_else(|| anyhow!("no sender key"))?;
    if !sender_kid.starts_with(&format!("{from}#")) {
        bail!("`from` {from} does not match the encrypting key {sender_kid}");
    }
    let to_kid = meta
        .encrypted_to_kids
        .and_then(|k| k.into_iter().next())
        .ok_or_else(|| anyhow!("no recipient key"))?;
    let to = to_kid
        .split_once('#')
        .map_or(to_kid.as_str(), |(d, _)| d)
        .to_string();
    Ok(Received { message, from, to })
}
