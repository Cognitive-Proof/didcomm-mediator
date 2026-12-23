//! The wallet's side of mediation, and a sender.
//!
//! [`MediationClient`] is what a phone wallet does: connect to the mediator,
//! ask for mediation, make DIDs whose mail goes to the mediator, and pick the
//! mail up (over HTTP when it wakes, or live over a WebSocket while it is
//! open). [`Sender`] is any other agent sending to such a DID: nothing about
//! it is mediator-specific: like any sender, it wraps the message in
//! `forward` when the recipient's DID document names a mediator.

use std::{
    collections::{HashSet, VecDeque},
    fmt,
    sync::{Arc, Mutex},
};

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures_util::{SinkExt, StreamExt};
use owt_didcomm::{
    did::{did_of, resolve_local},
    envelope::{unpack, wrap_in_forwards},
    routing::route_to,
    Identity, LocalResolver, Message, DIDCOMM_ENCRYPTED_MEDIA_TYPE,
};
use serde_json::{json, Value};
use tokio_tungstenite::{tungstenite::Message as WsMessage, MaybeTlsStream, WebSocketStream};

use crate::{didcomm::oob::Invitation, protocol};

/// A problem report from the mediator.
#[derive(Debug, Clone)]
pub struct ProblemReport {
    pub code: String,
    pub comment: String,
}

impl fmt::Display for ProblemReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.comment)
    }
}

impl std::error::Error for ProblemReport {}

/// A message picked up from the mediator, decrypted.
#[derive(Debug, Clone)]
pub struct Delivered {
    /// The mediator's id for it (what `messages-received` acknowledges).
    pub id: String,
    pub message: Message,
    /// The sender's DID, if it authcrypted the message.
    pub from: Option<String>,
    /// Which of our DIDs it was encrypted to.
    pub to: String,
}

/// The queue, from a `status` message.
#[derive(Debug, Clone)]
pub struct Status {
    pub message_count: u64,
    pub total_bytes: u64,
    pub live_delivery: bool,
}

impl Status {
    fn from_body(body: &Value) -> Self {
        Self {
            message_count: body["message_count"].as_u64().unwrap_or_default(),
            total_bytes: body["total_bytes"].as_u64().unwrap_or_default(),
            live_delivery: body["live_delivery"].as_bool().unwrap_or_default(),
        }
    }
}

type Ws = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

/// A wallet's connection to its mediator.
#[derive(Clone)]
pub struct MediationClient {
    /// Our connection DID with the mediator (no endpoint: replies come back
    /// on the request's own HTTP response or WebSocket).
    identity: Identity,
    mediator_did: String,
    http_endpoint: String,
    ws_endpoint: Option<String>,
    /// The DIDs whose mail goes to the mediator.
    recipients: Arc<Mutex<Vec<Identity>>>,
    http: reqwest::Client,
    routing_did: Arc<Mutex<Option<String>>>,
}

impl MediationClient {
    /// Connects to the mediator of an Out-of-Band invitation URL.
    pub fn from_invitation(invitation_url: &str) -> Result<Self> {
        let invitation = Invitation::from_url(invitation_url)?;
        let doc = resolve_local(&invitation.from).context("mediator DID")?;
        let endpoint = |scheme: &str| {
            let services = doc.didcomm_v2_services();
            let mut uris = services.iter().map(|s| s.uri.clone());
            uris.find(|uri| uri.starts_with(scheme))
        };
        Ok(Self {
            identity: Identity::generate(&[]),
            http_endpoint: endpoint("http")
                .ok_or_else(|| anyhow!("the mediator has no HTTP endpoint"))?,
            ws_endpoint: endpoint("ws"),
            mediator_did: invitation.from,
            recipients: Arc::default(),
            http: reqwest::Client::new(),
            routing_did: Arc::default(),
        })
    }

    /// Our connection DID with the mediator.
    pub fn did(&self) -> &str {
        self.identity.did()
    }

    pub fn mediator_did(&self) -> &str {
        &self.mediator_did
    }

    /// The `routing_did` from the grant, once mediation is granted.
    pub fn routing_did(&self) -> Option<String> {
        self.routing_did.lock().unwrap().clone()
    }

    fn message(&self, type_: &str, body: Value) -> Message {
        let mut msg = message(type_, body, self.did(), &self.mediator_did);
        msg.return_route = Some("all".into());
        msg
    }

    fn pack(&self, msg: &Message) -> Result<String> {
        let mediator = resolve_local(&self.mediator_did)?;
        Ok(self.identity.pack(msg, &mediator)?.to_string())
    }

    /// Sends a message to the mediator over HTTP and returns its reply.
    /// A problem report comes back as a [`ProblemReport`] error.
    pub async fn request(&self, type_: &str, body: Value) -> Result<Message> {
        let msg = self.message(type_, body);
        let packed = self.pack(&msg)?;
        let response = self
            .http
            .post(&self.http_endpoint)
            .header("content-type", DIDCOMM_ENCRYPTED_MEDIA_TYPE)
            .body(packed)
            .send()
            .await
            .with_context(|| format!("POST {}", self.http_endpoint))?;
        if !response.status().is_success() {
            bail!("mediator answered HTTP {}", response.status());
        }
        let text = response.text().await?;
        if text.is_empty() {
            bail!("the mediator sent no reply to {type_}");
        }
        let reply = self.open_from_mediator(&text)?;
        let thread = reply.thid.as_deref().or(reply.pthid.as_deref());
        if thread != Some(msg.id.as_str()) {
            bail!("reply is not in the request's thread");
        }
        Ok(reply)
    }

    /// Unpacks a message from the mediator; a problem report is an error.
    fn open_from_mediator(&self, packed: &str) -> Result<Message> {
        let r = self.identity.unpack(packed.as_bytes(), &LocalResolver)?;
        let proven = r.metadata.authenticated && !r.metadata.anonymous_sender;
        if !proven || r.message.from.as_ref() != Some(&self.mediator_did) {
            bail!("message from {:?}, not the mediator", r.message.from);
        }
        if r.message.type_ == protocol::PROBLEM_REPORT {
            return Err(ProblemReport {
                code: r.message.body["code"].as_str().unwrap_or_default().into(),
                comment: r.message.body["comment"]
                    .as_str()
                    .unwrap_or_default()
                    .into(),
            }
            .into());
        }
        Ok(r.message)
    }

    /// Asks for mediation; returns the `routing_did` to use as our DIDs'
    /// service endpoint.
    pub async fn request_mediation(&self) -> Result<String> {
        let reply = self.request(protocol::MEDIATE_REQUEST, json!({})).await?;
        match reply.type_.as_str() {
            protocol::MEDIATE_GRANT => {
                let routing = reply.body["routing_did"]
                    .as_str()
                    .or_else(|| reply.body["routing_did"][0].as_str())
                    .ok_or_else(|| anyhow!("grant has no routing_did"))?
                    .to_string();
                *self.routing_did.lock().unwrap() = Some(routing.clone());
                Ok(routing)
            }
            protocol::MEDIATE_DENY => bail!("mediation denied"),
            t => bail!("unexpected reply {t}"),
        }
    }

    /// Makes a new DID whose mail goes to the mediator, and registers it.
    /// This is the DID to give to others (in an invitation, a connection).
    pub async fn create_recipient_did(&self) -> Result<String> {
        let routing = self
            .routing_did()
            .ok_or_else(|| anyhow!("request mediation first"))?;
        let recipient = Identity::generate(&[&routing]);
        let did = recipient.did().to_string();
        self.recipients.lock().unwrap().push(recipient);
        let result = self.update_recipient(&did, "add").await?;
        if result != "success" {
            bail!("the mediator did not register {did}: {result}");
        }
        Ok(did)
    }

    /// Adds or removes a recipient DID; returns the mediator's `result`.
    pub async fn update_recipient(&self, did: &str, action: &str) -> Result<String> {
        let reply = self
            .request(
                protocol::RECIPIENT_UPDATE,
                json!({ "updates": [{ "recipient_did": did, "action": action }] }),
            )
            .await?;
        Ok(reply.body["updated"][0]["result"]
            .as_str()
            .unwrap_or_default()
            .to_string())
    }

    /// The DIDs the mediator holds mail for, for us.
    pub async fn recipients(&self) -> Result<Vec<String>> {
        let reply = self
            .request(
                protocol::RECIPIENT_QUERY,
                json!({ "paginate": { "limit": 1000, "offset": 0 } }),
            )
            .await?;
        Ok(reply.body["dids"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|d| d["recipient_did"].as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default())
    }

    /// How many messages wait.
    pub async fn status(&self) -> Result<Status> {
        let reply = self.request(protocol::STATUS_REQUEST, json!({})).await?;
        Ok(Status::from_body(&reply.body))
    }

    /// Fetches up to `limit` waiting messages, decrypts them and tells the
    /// mediator to delete them.
    pub async fn pickup(&self, limit: u32) -> Result<Vec<Delivered>> {
        let reply = self
            .request(protocol::DELIVERY_REQUEST, json!({ "limit": limit }))
            .await?;
        if reply.type_ != protocol::DELIVERY {
            return Ok(vec![]); // a status: nothing waits
        }
        let (delivered, ids) = self.open_delivery(&reply);
        if !ids.is_empty() {
            self.request(
                protocol::MESSAGES_RECEIVED,
                json!({ "message_id_list": ids }),
            )
            .await?;
        }
        Ok(delivered)
    }

    /// Picks up until nothing waits.
    pub async fn pickup_all(&self) -> Result<Vec<Delivered>> {
        let mut all = vec![];
        loop {
            let batch = self.pickup(25).await?;
            if batch.is_empty() {
                return Ok(all);
            }
            all.extend(batch);
        }
    }

    /// Decrypts a `delivery`'s messages. Returns them and the ids of every
    /// attachment, including ones we couldn't read: those are acknowledged
    /// too, or they would come back forever.
    fn open_delivery(&self, delivery: &Message) -> (Vec<Delivered>, Vec<String>) {
        let mut out = vec![];
        let mut ids = vec![];
        for a in delivery.attachments.iter().flatten() {
            let Some(id) = a.id.clone() else { continue };
            ids.push(id.clone());
            let packed = match a.data["base64"].as_str() {
                Some(base64) => B64.decode(base64).ok(),
                None => a.data.get("json").map(|json| json.to_string().into_bytes()),
            };
            let Some(packed) = packed else {
                tracing::warn!(id, "unreadable delivery attachment");
                continue;
            };
            match self.open(&packed) {
                Ok((message, from, to)) => out.push(Delivered {
                    id,
                    message,
                    from,
                    to,
                }),
                Err(e) => tracing::warn!(id, "undecryptable delivered message: {e:#}"),
            }
        }
        (out, ids)
    }

    /// Decrypts a message sent to one of our recipient DIDs.
    fn open(&self, packed: &[u8]) -> Result<(Message, Option<String>, String)> {
        let recipients = self.recipients.lock().unwrap().clone();
        let unpacked = unpack(packed, &LocalResolver, &recipients)?;
        let (message, meta) = (unpacked.message, unpacked.metadata);
        if !meta.encrypted {
            bail!("not encrypted");
        }
        let proven = meta.authenticated && !meta.anonymous_sender;
        let from = message.from.clone().filter(|_| proven);
        let to = did_of(&meta.recipient_kid.unwrap_or_default()).to_string();
        Ok((message, from, to))
    }

    /// Opens a WebSocket with live delivery on: messages arrive as they
    /// reach the mediator, after any that were already waiting.
    pub async fn live(&self) -> Result<LiveSession> {
        let url = self
            .ws_endpoint
            .clone()
            .ok_or_else(|| anyhow!("the mediator has no WebSocket endpoint"))?;
        let (stream, _) = tokio_tungstenite::connect_async(&url)
            .await
            .with_context(|| format!("connect {url}"))?;
        let mut session = LiveSession {
            client: self.clone(),
            stream,
            buffer: VecDeque::new(),
            seen: HashSet::new(),
        };
        session
            .send(
                protocol::LIVE_DELIVERY_CHANGE,
                json!({ "live_delivery": true }),
            )
            .await?;
        // The mediator answers with a status; `next` fetches what waits.
        Ok(session)
    }
}

/// A WebSocket to the mediator with live delivery on.
pub struct LiveSession {
    client: MediationClient,
    stream: Ws,
    buffer: VecDeque<Delivered>,
    seen: HashSet<String>,
}

impl LiveSession {
    async fn send(&mut self, type_: &str, body: Value) -> Result<()> {
        let packed = self.client.pack(&self.client.message(type_, body))?;
        self.stream.send(WsMessage::text(packed)).await?;
        Ok(())
    }

    /// The next message for us, waiting as long as it takes.
    pub async fn next(&mut self) -> Result<Delivered> {
        loop {
            if let Some(d) = self.buffer.pop_front() {
                return Ok(d);
            }
            let text = match self.stream.next().await {
                Some(frame) => match frame? {
                    WsMessage::Text(t) => t.to_string(),
                    WsMessage::Binary(b) => String::from_utf8(b.to_vec())?,
                    WsMessage::Close(_) => bail!("the mediator closed the WebSocket"),
                    _ => continue,
                },
                None => bail!("the mediator closed the WebSocket"),
            };
            let msg = self.client.open_from_mediator(&text)?;
            match msg.type_.as_str() {
                protocol::STATUS => {
                    if Status::from_body(&msg.body).message_count > 0 {
                        self.send(protocol::DELIVERY_REQUEST, json!({ "limit": 25 }))
                            .await?;
                    }
                }
                protocol::DELIVERY => {
                    let (delivered, ids) = self.client.open_delivery(&msg);
                    if !ids.is_empty() {
                        self.send(
                            protocol::MESSAGES_RECEIVED,
                            json!({ "message_id_list": ids }),
                        )
                        .await?;
                    }
                    if self.seen.len() > 10_000 {
                        self.seen.clear();
                    }
                    for d in delivered {
                        // A message pushed live can also come in a batch
                        // before its acknowledgement lands.
                        if self.seen.insert(d.id.clone()) {
                            self.buffer.push_back(d);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// The next message, or an error after `secs` seconds.
    pub async fn next_within(&mut self, secs: u64) -> Result<Delivered> {
        tokio::time::timeout(std::time::Duration::from_secs(secs), self.next())
            .await
            .map_err(|_| anyhow!("no message within {secs} s"))?
    }

    pub async fn close(mut self) -> Result<()> {
        self.stream.close(None).await?;
        Ok(())
    }
}

/// An agent that sends to other DIDs, through their mediators if their DID
/// documents name one. Its own DID has no endpoint.
pub struct Sender {
    identity: Identity,
    http: reqwest::Client,
}

impl Default for Sender {
    fn default() -> Self {
        Self::new()
    }
}

impl Sender {
    pub fn new() -> Self {
        Self {
            identity: Identity::generate(&[]),
            http: reqwest::Client::new(),
        }
    }

    pub fn did(&self) -> &str {
        self.identity.did()
    }

    /// Sends a `type_` message with `body` to `to`; returns its id. It is
    /// authcrypted to `to`, wrapped for `to`'s mediator, and POSTed to the
    /// endpoint `to`'s DID document leads to.
    pub async fn send(&self, to: &str, type_: &str, body: Value) -> Result<String> {
        let msg = message(type_, body, self.did(), to);
        let doc = resolve_local(to)?;
        let route = route_to(&doc, &LocalResolver, |uri| uri.starts_with("http"))
            .ok_or_else(|| anyhow!("{to} has no DIDComm service over HTTP"))?;
        let packed = self.identity.pack(&msg, &doc)?;
        let packed = wrap_in_forwards(packed, to, &route.routing_keys, &LocalResolver)?;
        let endpoint = route.uri;
        let response = self
            .http
            .post(&endpoint)
            .header("content-type", DIDCOMM_ENCRYPTED_MEDIA_TYPE)
            .body(packed.to_string())
            .send()
            .await
            .with_context(|| format!("POST {endpoint}"))?;
        if !response.status().is_success() {
            bail!("{endpoint} answered HTTP {}", response.status());
        }
        Ok(msg.id)
    }
}

fn message(type_: &str, body: Value, from: &str, to: &str) -> Message {
    let mut msg = Message::new(type_, body);
    msg.from = Some(from.to_string());
    msg.to = Some(vec![to.to_string()]);
    msg
}
