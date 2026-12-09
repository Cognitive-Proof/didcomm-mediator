//! A simple DIDComm v2 mediator.
//!
//! A mediator is an always-online agent that receives messages for wallets
//! that are often offline, such as phones, and holds them until the wallet
//! picks them up. It implements:
//!
//! - [Coordinate Mediation 3.0](https://didcomm.org/coordinate-mediation/3.0/):
//!   a wallet asks for mediation and registers the DIDs it wants mail for;
//! - [Routing 2.0](https://didcomm.org/routing/2.0/): senders wrap messages
//!   in `forward` messages encrypted to the mediator, which queues them;
//! - [Message Pickup 3.0](https://didcomm.org/messagepickup/3.0/): the wallet
//!   asks how many messages wait, fetches them, acknowledges them, or keeps a
//!   WebSocket open to get them as they arrive (live delivery).
//!
//! Queued messages, registrations and the mediator's keys live in MongoDB
//! ([`store`]). [`client`] is the wallet's side, and a sender helper.

pub mod client;
pub mod didcomm;
pub mod http;
pub mod mediator;
pub mod protocol;
pub mod store;
