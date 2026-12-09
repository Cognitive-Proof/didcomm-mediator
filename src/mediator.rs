//! The mediator: what it does with each DIDComm message it receives.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use didcomm::{Attachment, AttachmentData, Message, UnpackOptions};
use serde_json::{json, Value};
use tokio::sync::mpsc::UnboundedSender;

use crate::{
    didcomm::{
        envelope,
        keys::KeyPair,
        new_id, now,
        oob::{Invitation, INVITATION_TYPE},
        peer,
        resolver::{Resolver, SecretStore},
    },
    protocol::{self, problem},
    store::{QueueStatus, QueuedMessage, Store},
};

/// Limits.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Most messages queued for one client; forwards beyond are dropped.
    pub max_queued: u64,
    /// Most messages in one `delivery`.
    pub max_delivery: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_queued: 1000,
            max_delivery: 50,
        }
    }
}

/// Where a message came in, and so where replies go.
pub enum Transport {
    /// An HTTP POST. A reply goes back in the HTTP response, if the message
    /// asks for it with `return_route`.
    Http,
    /// A WebSocket session. Replies, and live deliveries once the client
    /// turns live delivery on, go on `tx`.
    WebSocket {
        session: u64,
        tx: UnboundedSender<String>,
    },
}

struct LiveSession {
    id: u64,
    tx: UnboundedSender<String>,
}

pub struct Mediator {
    /// The mediator's DID: a did:peer:2 naming its HTTP and WebSocket
    /// endpoints. It is both the DID clients talk to and the `routing_did`
    /// in grants.
    pub did: String,
    pub store: Store,
    resolver: Resolver,
    secrets: SecretStore,
    limits: Limits,
    /// Client DID → its WebSocket sessions with live delivery on.
    live: Mutex<HashMap<String, Vec<LiveSession>>>,
    next_session: AtomicU64,
}

impl Mediator {
    /// Loads (or creates) the keys from `store`. `origin` is where clients
    /// and senders reach the mediator, e.g. `https://mediator.example`.
    pub async fn new(store: Store, origin: &str, limits: Limits) -> Result<Self> {
        let keys: KeyPair = store.mediator_keys().await?;
        let origin = origin.trim_end_matches('/');
        let ws_origin = origin.replacen("http", "ws", 1);
        // HTTP first: senders use the first DIDComm service.
        let did = peer::create(
            &keys,
            &[format!("{origin}/didcomm"), format!("{ws_origin}/ws")],
        );
        let (x_kid, ed_kid) = peer::kids(&did);
        let secrets = SecretStore::default();
        secrets.insert(keys.secrets(&x_kid, &ed_kid));
        Ok(Self {
            did,
            store,
            resolver: Resolver::default(),
            secrets,
            limits,
            live: Mutex::new(HashMap::new()),
            next_session: AtomicU64::new(1),
        })
    }

    /// An Out-of-Band invitation to connect to the mediator. Any number of
    /// wallets can use it: the mediator keeps no state per invitation.
    pub fn invitation(&self) -> Invitation {
        Invitation {
            type_: INVITATION_TYPE.into(),
            id: new_id(),
            from: self.did.clone(),
            body: json!({
                "goal_code": protocol::GOAL_MEDIATOR,
                "goal": "Request mediation",
                "accept": ["didcomm/v2"],
            }),
        }
    }

    /// A new WebSocket session id.
    pub fn new_session(&self) -> u64 {
        self.next_session.fetch_add(1, Ordering::Relaxed)
    }

    /// Forgets a closed WebSocket session.
    pub fn end_session(&self, session: u64) {
        let mut live = self.live.lock().unwrap();
        for sessions in live.values_mut() {
            sessions.retain(|s| s.id != session);
        }
        live.retain(|_, v| !v.is_empty());
    }

    /// Handles one packed message. Returns the packed reply, if any, for
    /// the caller to send back on the same transport. Errors mean the
    /// message was refused before a reply could be made (undecryptable,
    /// unauthenticated).
    pub async fn receive(&self, packed: &str, transport: &Transport) -> Result<Option<String>> {
        let options = UnpackOptions {
            expect_decrypt_by_all_keys: false,
            unwrap_re_wrapping_forward: false,
        };
        let (msg, meta) = Message::unpack(packed, &self.resolver, &self.secrets, &options)
            .await
            .map_err(|e| anyhow!("unpack: {e}"))?;
        if !meta.encrypted {
            bail!("only encrypted messages are accepted");
        }
        if msg.type_ == protocol::FORWARD {
            // Senders usually anoncrypt forwards: the mediator needn't know them.
            self.forward(&msg).await?;
            return Ok(None);
        }
        if !meta.authenticated || meta.anonymous_sender {
            bail!("{} must be authcrypted", msg.type_);
        }
        let from = msg
            .from
            .clone()
            .ok_or_else(|| anyhow!("message has no `from`"))?;
        let sender_kid = meta
            .encrypted_from_kid
            .ok_or_else(|| anyhow!("no sender key"))?;
        if !sender_kid.starts_with(&format!("{from}#")) {
            bail!("`from` {from} does not match the encrypting key {sender_kid}");
        }

        let reply = match self.handle(&msg, &from, transport).await {
            Ok(reply) => reply,
            Err(e) => {
                tracing::warn!(type_ = msg.type_, "{e:#}");
                Some(self.problem(&msg, &from, problem::INTERNAL, "The mediator failed."))
            }
        };
        let Some(reply) = reply else { return Ok(None) };
        if matches!(transport, Transport::Http) && !wants_return_route(&msg) {
            // Mediator clients have no endpoint of their own: without a
            // return route there is nowhere to send the reply.
            tracing::debug!(type_ = reply.type_, "reply dropped: no return_route");
            return Ok(None);
        }
        Ok(Some(self.pack(&reply, &from).await?))
    }

    async fn pack(&self, msg: &Message, to: &str) -> Result<String> {
        envelope::pack(msg, to, &self.did, &self.resolver, &self.secrets).await
    }

    fn reply(&self, to: &Message, from: &str, type_: &str, body: Value) -> Message {
        Message::build(new_id(), type_.into(), body)
            .from(self.did.clone())
            .to(from.to_string())
            .thid(to.thid.clone().unwrap_or_else(|| to.id.clone()))
            .created_time(now())
            .finalize()
    }

    fn problem(&self, to: &Message, from: &str, code: &str, comment: &str) -> Message {
        Message::build(
            new_id(),
            protocol::PROBLEM_REPORT.into(),
            json!({ "code": code, "comment": comment }),
        )
        .from(self.did.clone())
        .to(from.to_string())
        .pthid(to.thid.clone().unwrap_or_else(|| to.id.clone()))
        .created_time(now())
        .finalize()
    }

    async fn handle(
        &self,
        msg: &Message,
        from: &str,
        transport: &Transport,
    ) -> Result<Option<Message>> {
        let t = msg.type_.as_str();
        match t {
            protocol::TRUST_PING => {
                let wanted = msg.body["response_requested"].as_bool().unwrap_or(true);
                return Ok(
                    wanted.then(|| self.reply(msg, from, protocol::TRUST_PING_RESPONSE, json!({})))
                );
            }
            protocol::DISCOVER_QUERIES => {
                return Ok(Some(self.reply(
                    msg,
                    from,
                    protocol::DISCOVER_DISCLOSE,
                    json!({ "disclosures": disclose(&msg.body) }),
                )));
            }
            protocol::MEDIATE_REQUEST => {
                self.store.grant(from).await?;
                tracing::info!(client = from, "mediation granted");
                return Ok(Some(self.reply(
                    msg,
                    from,
                    protocol::MEDIATE_GRANT,
                    json!({ "routing_did": self.did }),
                )));
            }
            protocol::PROBLEM_REPORT => {
                tracing::info!(client = from, body = %msg.body, "problem report from client");
                return Ok(None);
            }
            _ => {}
        }

        let granted_only = [
            protocol::RECIPIENT_UPDATE,
            protocol::RECIPIENT_QUERY,
            protocol::STATUS_REQUEST,
            protocol::DELIVERY_REQUEST,
            protocol::MESSAGES_RECEIVED,
            protocol::LIVE_DELIVERY_CHANGE,
        ];
        if !granted_only.contains(&t) {
            return Ok(Some(self.problem(
                msg,
                from,
                problem::UNSUPPORTED,
                &format!("The mediator does not handle {t}."),
            )));
        }
        if !self.store.is_granted(from).await? {
            return Ok(Some(self.problem(
                msg,
                from,
                problem::NOT_GRANTED,
                "Request mediation first.",
            )));
        }
        let recipient = msg.body["recipient_did"].as_str();

        match t {
            protocol::RECIPIENT_UPDATE => {
                let Some(updates) = msg.body["updates"].as_array() else {
                    return Ok(Some(self.problem(
                        msg,
                        from,
                        problem::BAD_MESSAGE,
                        "No updates.",
                    )));
                };
                let mut updated = vec![];
                for u in updates {
                    let did = u["recipient_did"].as_str().unwrap_or_default();
                    let action = u["action"].as_str().unwrap_or_default();
                    let result = match (action, did.starts_with("did:")) {
                        (_, false) => "client_error",
                        ("add", true) => self.store.add_recipient(from, did).await?.as_str(),
                        ("remove", true) => self.store.remove_recipient(from, did).await?.as_str(),
                        _ => "client_error",
                    };
                    updated
                        .push(json!({ "recipient_did": did, "action": action, "result": result }));
                }
                Ok(Some(self.reply(
                    msg,
                    from,
                    protocol::RECIPIENT_UPDATE_RESPONSE,
                    json!({ "updated": updated }),
                )))
            }
            protocol::RECIPIENT_QUERY => {
                let page = &msg.body["paginate"];
                let limit = page["limit"].as_i64().unwrap_or(100).clamp(1, 1000);
                let offset = page["offset"].as_u64().unwrap_or(0);
                let (dids, total) = self.store.recipients(from, offset, limit).await?;
                let remaining = total.saturating_sub(offset + dids.len() as u64);
                Ok(Some(self.reply(
                    msg,
                    from,
                    protocol::RECIPIENT,
                    json!({
                        "dids": dids.iter().map(|d| json!({ "recipient_did": d })).collect::<Vec<_>>(),
                        "pagination": { "count": dids.len(), "offset": offset, "remaining": remaining },
                    }),
                )))
            }
            protocol::STATUS_REQUEST => Ok(Some(self.status(msg, from, recipient).await?)),
            protocol::DELIVERY_REQUEST => {
                let limit = msg.body["limit"]
                    .as_i64()
                    .unwrap_or(10)
                    .clamp(1, self.limits.max_delivery);
                let queued = self.store.fetch(from, recipient, limit).await?;
                if queued.is_empty() {
                    // Nothing waits: the spec answers with a status.
                    return Ok(Some(self.status(msg, from, recipient).await?));
                }
                let mut delivery = self.delivery(from, recipient, &queued);
                delivery.thid = Some(msg.thid.clone().unwrap_or_else(|| msg.id.clone()));
                Ok(Some(delivery))
            }
            protocol::MESSAGES_RECEIVED => {
                let ids: Vec<String> = msg.body["message_id_list"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let deleted = self.store.delete(from, &ids).await?;
                tracing::debug!(client = from, deleted, "messages received");
                Ok(Some(self.status(msg, from, None).await?))
            }
            protocol::LIVE_DELIVERY_CHANGE => {
                let on = msg.body["live_delivery"].as_bool().unwrap_or(false);
                let Transport::WebSocket { session, tx } = transport else {
                    return Ok(Some(self.problem(
                        msg,
                        from,
                        problem::LIVE_MODE_NOT_SUPPORTED,
                        "Live delivery needs a WebSocket connection.",
                    )));
                };
                {
                    let mut live = self.live.lock().unwrap();
                    let sessions = live.entry(from.to_string()).or_default();
                    sessions.retain(|s| s.id != *session);
                    if on {
                        sessions.push(LiveSession {
                            id: *session,
                            tx: tx.clone(),
                        });
                    }
                    live.retain(|_, v| !v.is_empty());
                }
                // The status tells the client what is already waiting.
                Ok(Some(self.status(msg, from, None).await?))
            }
            _ => unreachable!(),
        }
    }

    fn is_live(&self, client_did: &str) -> bool {
        self.live.lock().unwrap().contains_key(client_did)
    }

    async fn status(&self, to: &Message, from: &str, recipient: Option<&str>) -> Result<Message> {
        let s: QueueStatus = self.store.status(from, recipient).await?;
        let mut body = json!({
            "message_count": s.message_count,
            "total_bytes": s.total_bytes,
            "live_delivery": self.is_live(from),
        });
        if let Some(r) = recipient {
            body["recipient_did"] = r.into();
        }
        if let Some(oldest) = s.oldest {
            let ms = oldest.timestamp_millis();
            body["oldest_received_time"] = (ms / 1000).into();
            body["longest_waited_seconds"] =
                ((mongodb::bson::DateTime::now().timestamp_millis() - ms) / 1000)
                    .max(0)
                    .into();
        }
        if let Some(newest) = s.newest {
            body["newest_received_time"] = (newest.timestamp_millis() / 1000).into();
        }
        Ok(self.reply(to, from, protocol::STATUS, body))
    }

    /// A `delivery` carrying `queued`. Each attachment's id is the queued
    /// message's id, which `messages-received` acknowledges.
    fn delivery(&self, client: &str, recipient: Option<&str>, queued: &[QueuedMessage]) -> Message {
        let attachments = queued
            .iter()
            .map(|q| {
                Attachment::base64(B64.encode(&q.message))
                    .id(q.id.clone())
                    .media_type(envelope::MEDIA_TYPE_ENCRYPTED.into())
                    .finalize()
            })
            .collect();
        let mut body = json!({});
        if let Some(r) = recipient {
            body["recipient_did"] = r.into();
        }
        Message::build(new_id(), protocol::DELIVERY.into(), body)
            .from(self.did.clone())
            .to(client.to_string())
            .created_time(now())
            .attachments(attachments)
            .finalize()
    }

    /// Queues a forwarded message for its recipient's client, and delivers
    /// it at once if the client has live delivery on. Forwards for DIDs no
    /// client registered are dropped: telling an anonymous sender which DIDs
    /// the mediator serves would let anyone probe for them.
    async fn forward(&self, msg: &Message) -> Result<()> {
        let next = msg.body["next"]
            .as_str()
            .ok_or_else(|| anyhow!("forward has no `next`"))?;
        let inner = forwarded_message(msg)?;
        let recipient = next.split_once('#').map_or(next, |(did, _)| did);
        let Some(client) = self.store.recipient_client(recipient).await? else {
            tracing::info!(recipient, "forward dropped: unknown recipient");
            return Ok(());
        };
        if self.store.count(&client, None).await? >= self.limits.max_queued {
            tracing::warn!(client, "forward dropped: queue full");
            return Ok(());
        }
        let queued = self.store.enqueue(&client, recipient, inner).await?;
        tracing::debug!(recipient, id = queued.id, "queued");

        let sessions: Vec<UnboundedSender<String>> = self
            .live
            .lock()
            .unwrap()
            .get(&client)
            .map(|s| s.iter().map(|s| s.tx.clone()).collect())
            .unwrap_or_default();
        if !sessions.is_empty() {
            // It stays queued until the client acknowledges it.
            let delivery = self.delivery(&client, Some(recipient), &[queued]);
            let packed = self.pack(&delivery, &client).await?;
            for tx in sessions {
                let _ = tx.send(packed.clone());
            }
        }
        Ok(())
    }
}

/// The message a `forward` carries in its first attachment, as JSON text.
fn forwarded_message(msg: &Message) -> Result<String> {
    let attachment = msg
        .attachments
        .as_ref()
        .and_then(|a| a.first())
        .ok_or_else(|| anyhow!("forward has no attachment"))?;
    let json: Value = match &attachment.data {
        AttachmentData::Json { value } => value.json.clone(),
        AttachmentData::Base64 { value } => serde_json::from_slice(
            &B64.decode(&value.base64)
                .or_else(|_| {
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(value.base64.trim_end_matches('='))
                })
                .context("forward attachment is not base64")?,
        )
        .context("forward attachment is not JSON")?,
        AttachmentData::Links { .. } => bail!("forward attachments by link are not supported"),
    };
    if json.get("ciphertext").is_none() {
        bail!("forwarded message is not encrypted");
    }
    Ok(json.to_string())
}

/// `return_route: "all"` or `"thread"` on a message.
fn wants_return_route(msg: &Message) -> bool {
    matches!(
        msg.extra_headers
            .get("return_route")
            .and_then(Value::as_str),
        Some("all" | "thread")
    )
}

/// Discover Features 2.0: the protocols matching the queries.
fn disclose(body: &Value) -> Vec<Value> {
    let queries = body["queries"].as_array().cloned().unwrap_or_default();
    let mut out = vec![];
    for q in queries {
        if q["feature-type"] != "protocol" {
            continue;
        }
        let pattern = q["match"].as_str().unwrap_or_default();
        for p in protocol::PROTOCOLS {
            let hit = match pattern.strip_suffix('*') {
                Some(prefix) => p.starts_with(prefix),
                None => *p == pattern,
            };
            if hit && !out.iter().any(|d: &Value| d["id"] == *p) {
                out.push(json!({ "feature-type": "protocol", "id": p }));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_features_matches_wildcards() {
        let d = disclose(&json!({ "queries": [
            { "feature-type": "protocol", "match": "https://didcomm.org/messagepickup/3.*" },
            { "feature-type": "protocol", "match": "https://didcomm.org/routing/2.0" },
            { "feature-type": "goal-code", "match": "*" },
        ]}));
        let ids: Vec<_> = d.iter().map(|d| d["id"].as_str().unwrap()).collect();
        assert_eq!(ids, vec![protocol::MESSAGE_PICKUP, protocol::ROUTING]);
    }
}
