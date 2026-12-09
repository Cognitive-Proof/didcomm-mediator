//! MongoDB storage.
//!
//! Collections:
//!
//! - `settings`: the mediator's private keys (one document), so every
//!   instance and restart has the same DID;
//! - `clients`: wallets granted mediation, by their connection DID;
//! - `recipients`: the DIDs each client gets mail for (`_id` = the DID, so a
//!   DID belongs to one client);
//! - `messages`: the queue. A message stays until its client acknowledges it
//!   with `messages-received`, or until it expires (TTL index).

use std::time::Duration;

use anyhow::{anyhow, Context as _, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures_util::TryStreamExt;
use mongodb::{
    bson::{doc, DateTime, Document},
    error::{ErrorKind, WriteFailure},
    options::IndexOptions,
    Collection, Database, IndexModel,
};
use serde::{Deserialize, Serialize};

use crate::didcomm::{keys::KeyPair, new_id};

const KEYS_ID: &str = "mediator-keys";
const TTL_INDEX: &str = "received_at_ttl";

#[derive(Debug, Serialize, Deserialize)]
struct KeysDoc {
    #[serde(rename = "_id")]
    id: String,
    ed25519: String,
    x25519: String,
    created_at: DateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientDoc {
    /// The client's connection DID: the `from` of its messages.
    #[serde(rename = "_id")]
    pub did: String,
    pub granted_at: DateTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipientDoc {
    #[serde(rename = "_id")]
    pub did: String,
    pub client_did: String,
    pub added_at: DateTime,
}

/// A queued message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedMessage {
    #[serde(rename = "_id")]
    pub id: String,
    pub client_did: String,
    pub recipient_did: String,
    /// The encrypted message (JWE JSON) exactly as the sender wrapped it.
    pub message: String,
    pub bytes: i64,
    pub received_at: DateTime,
}

/// What `recipient-update` did with one DID (Coordinate Mediation 3.0
/// `result` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateResult {
    Success,
    NoChange,
    /// The DID belongs to another client.
    ClientError,
}

impl UpdateResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::NoChange => "no_change",
            Self::ClientError => "client_error",
        }
    }
}

/// Queue statistics for a `status` message.
#[derive(Debug, Clone, Default)]
pub struct QueueStatus {
    pub message_count: u64,
    pub total_bytes: u64,
    pub oldest: Option<DateTime>,
    pub newest: Option<DateTime>,
}

#[derive(Clone)]
pub struct Store {
    db: Database,
    settings: Collection<KeysDoc>,
    clients: Collection<ClientDoc>,
    recipients: Collection<RecipientDoc>,
    messages: Collection<QueuedMessage>,
}

fn is_duplicate_key(e: &mongodb::error::Error) -> bool {
    matches!(&*e.kind, ErrorKind::Write(WriteFailure::WriteError(w)) if w.code == 11000)
}

impl Store {
    /// Connects to `uri`, uses database `db`, and creates the indexes.
    /// Messages expire `message_ttl` after they arrive.
    pub async fn connect(uri: &str, db: &str, message_ttl: Duration) -> Result<Self> {
        let client = mongodb::Client::with_uri_str(uri)
            .await
            .with_context(|| format!("MongoDB at {uri}"))?;
        let db = client.database(db);
        db.run_command(doc! { "ping": 1 })
            .await
            .with_context(|| format!("MongoDB at {uri} does not answer"))?;
        let store = Self {
            settings: db.collection("settings"),
            clients: db.collection("clients"),
            recipients: db.collection("recipients"),
            messages: db.collection("messages"),
            db,
        };
        store.create_indexes(message_ttl).await?;
        Ok(store)
    }

    async fn create_indexes(&self, message_ttl: Duration) -> Result<()> {
        self.recipients
            .create_index(IndexModel::builder().keys(doc! { "client_did": 1 }).build())
            .await?;
        self.messages
            .create_index(
                IndexModel::builder()
                    .keys(doc! { "client_did": 1, "recipient_did": 1, "received_at": 1 })
                    .build(),
            )
            .await?;
        let ttl = IndexModel::builder()
            .keys(doc! { "received_at": 1 })
            .options(
                IndexOptions::builder()
                    .name(TTL_INDEX.to_string())
                    .expire_after(message_ttl)
                    .build(),
            )
            .build();
        if self.messages.create_index(ttl.clone()).await.is_err() {
            // The TTL changed since the index was made: replace it.
            self.messages.drop_index(TTL_INDEX).await?;
            self.messages.create_index(ttl).await?;
        }
        Ok(())
    }

    /// Checks that MongoDB answers.
    pub async fn ping(&self) -> Result<()> {
        self.db.run_command(doc! { "ping": 1 }).await?;
        Ok(())
    }

    /// Drops the database (tests).
    pub async fn drop_database(&self) -> Result<()> {
        Ok(self.db.drop().await?)
    }

    /// The mediator's keys, created on first use. Kept in MongoDB so the
    /// mediator's DID survives restarts and is the same on every instance.
    pub async fn mediator_keys(&self) -> Result<KeyPair> {
        let decode = |doc: KeysDoc| -> Result<KeyPair> {
            let bytes = |s: &str| -> Result<[u8; 32]> {
                B64.decode(s)?
                    .try_into()
                    .map_err(|_| anyhow!("stored key is not 32 bytes"))
            };
            Ok(KeyPair::from_bytes(
                bytes(&doc.ed25519)?,
                bytes(&doc.x25519)?,
            ))
        };
        if let Some(doc) = self.settings.find_one(doc! { "_id": KEYS_ID }).await? {
            return decode(doc);
        }
        let keys = KeyPair::generate();
        let (ed, x) = keys.to_bytes();
        let doc = KeysDoc {
            id: KEYS_ID.into(),
            ed25519: B64.encode(ed),
            x25519: B64.encode(x),
            created_at: DateTime::now(),
        };
        match self.settings.insert_one(doc).await {
            Ok(_) => Ok(keys),
            // Another instance made them first.
            Err(e) if is_duplicate_key(&e) => decode(
                self.settings
                    .find_one(doc! { "_id": KEYS_ID })
                    .await?
                    .ok_or_else(|| anyhow!("mediator keys vanished"))?,
            ),
            Err(e) => Err(e.into()),
        }
    }

    /// Records a mediation grant (idempotent).
    pub async fn grant(&self, client_did: &str) -> Result<()> {
        self.clients
            .update_one(
                doc! { "_id": client_did },
                doc! { "$setOnInsert": { "granted_at": DateTime::now() } },
            )
            .upsert(true)
            .await?;
        Ok(())
    }

    pub async fn is_granted(&self, client_did: &str) -> Result<bool> {
        Ok(self
            .clients
            .find_one(doc! { "_id": client_did })
            .await?
            .is_some())
    }

    /// Registers `did` as a recipient of `client_did`.
    pub async fn add_recipient(&self, client_did: &str, did: &str) -> Result<UpdateResult> {
        let doc = RecipientDoc {
            did: did.into(),
            client_did: client_did.into(),
            added_at: DateTime::now(),
        };
        match self.recipients.insert_one(doc).await {
            Ok(_) => Ok(UpdateResult::Success),
            Err(e) if is_duplicate_key(&e) => {
                let owner = self.recipient_client(did).await?;
                Ok(if owner.as_deref() == Some(client_did) {
                    UpdateResult::NoChange
                } else {
                    UpdateResult::ClientError
                })
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Unregisters `did`, if `client_did` registered it.
    pub async fn remove_recipient(&self, client_did: &str, did: &str) -> Result<UpdateResult> {
        let deleted = self
            .recipients
            .delete_one(doc! { "_id": did, "client_did": client_did })
            .await?
            .deleted_count;
        Ok(if deleted == 1 {
            UpdateResult::Success
        } else {
            UpdateResult::NoChange
        })
    }

    /// A page of `client_did`'s recipients, and how many it has in all.
    pub async fn recipients(
        &self,
        client_did: &str,
        offset: u64,
        limit: i64,
    ) -> Result<(Vec<String>, u64)> {
        let filter = doc! { "client_did": client_did };
        let total = self.recipients.count_documents(filter.clone()).await?;
        let dids = self
            .recipients
            .find(filter)
            .sort(doc! { "_id": 1 })
            .skip(offset)
            .limit(limit)
            .await?
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .map(|r| r.did)
            .collect();
        Ok((dids, total))
    }

    /// The client that registered `did`, if any.
    pub async fn recipient_client(&self, did: &str) -> Result<Option<String>> {
        Ok(self
            .recipients
            .find_one(doc! { "_id": did })
            .await?
            .map(|r| r.client_did))
    }

    /// Queues `message` for `recipient_did`.
    pub async fn enqueue(
        &self,
        client_did: &str,
        recipient_did: &str,
        message: String,
    ) -> Result<QueuedMessage> {
        let queued = QueuedMessage {
            id: new_id(),
            client_did: client_did.into(),
            recipient_did: recipient_did.into(),
            bytes: message.len() as i64,
            message,
            received_at: DateTime::now(),
        };
        self.messages.insert_one(&queued).await?;
        Ok(queued)
    }

    fn queue_filter(client_did: &str, recipient_did: Option<&str>) -> Document {
        let mut filter = doc! { "client_did": client_did };
        if let Some(r) = recipient_did {
            filter.insert("recipient_did", r);
        }
        filter
    }

    /// How many messages wait for `client_did` (for one of its recipients,
    /// if given).
    pub async fn count(&self, client_did: &str, recipient_did: Option<&str>) -> Result<u64> {
        Ok(self
            .messages
            .count_documents(Self::queue_filter(client_did, recipient_did))
            .await?)
    }

    pub async fn status(
        &self,
        client_did: &str,
        recipient_did: Option<&str>,
    ) -> Result<QueueStatus> {
        let pipeline = vec![
            doc! { "$match": Self::queue_filter(client_did, recipient_did) },
            doc! { "$group": {
                "_id": null,
                "count": { "$sum": 1 },
                "bytes": { "$sum": "$bytes" },
                "oldest": { "$min": "$received_at" },
                "newest": { "$max": "$received_at" },
            } },
        ];
        let Some(group) = self.messages.aggregate(pipeline).await?.try_next().await? else {
            return Ok(QueueStatus::default());
        };
        let number = |k: &str| {
            group
                .get_i64(k)
                .or_else(|_| group.get_i32(k).map(i64::from))
                .unwrap_or_default()
                .max(0) as u64
        };
        Ok(QueueStatus {
            message_count: number("count"),
            total_bytes: number("bytes"),
            oldest: group.get_datetime("oldest").ok().copied(),
            newest: group.get_datetime("newest").ok().copied(),
        })
    }

    /// The oldest `limit` messages waiting for `client_did`.
    pub async fn fetch(
        &self,
        client_did: &str,
        recipient_did: Option<&str>,
        limit: i64,
    ) -> Result<Vec<QueuedMessage>> {
        Ok(self
            .messages
            .find(Self::queue_filter(client_did, recipient_did))
            .sort(doc! { "received_at": 1, "_id": 1 })
            .limit(limit)
            .await?
            .try_collect()
            .await?)
    }

    /// Deletes the messages `ids` of `client_did`; returns how many went.
    pub async fn delete(&self, client_did: &str, ids: &[String]) -> Result<u64> {
        Ok(self
            .messages
            .delete_many(doc! { "client_did": client_did, "_id": { "$in": ids } })
            .await?
            .deleted_count)
    }
}
