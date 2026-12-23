# didcomm-mediator

A simple DIDComm v2 **mediator**, with MongoDB for storage.

A mediator is an always-online agent that takes messages for wallets that are often offline,
such as phones, and holds them until the wallet picks them up. A wallet puts the mediator's DID
in its own DIDs' service endpoints. Anyone sending to those DIDs then wraps the message in a
`forward` encrypted to the mediator (DIDComm libraries do this by themselves), and the mediator
queues it without being able to read it. When the phone wakes up it asks what is waiting, or
keeps a WebSocket open and gets messages as they arrive.

| Protocol | |
|---|---|
| [Coordinate Mediation 3.0](https://didcomm.org/coordinate-mediation/3.0/) | `mediate-request` → `mediate-grant` (the `routing_did` is the mediator's DID); `recipient-update`, `recipient-query`. |
| [Routing 2.0](https://didcomm.org/routing/2.0/) | `forward`, anoncrypted or authcrypted, for a registered recipient DID. |
| [Message Pickup 3.0](https://didcomm.org/messagepickup/3.0/) | `status-request`, `delivery-request`, `messages-received`, and `live-delivery-change` over a WebSocket. |
| Trust Ping 2.0, Discover Features 2.0, Report Problem 2.0 | |

## Run it

DIDComm comes from the `owt-didcomm` crate, which Cargo fetches from
[Open Wallet Tauri](https://github.com/Cognitive-Proof/didcomm-tauri-wallet). That repository is private, so git
must be signed in to a GitHub account that can read it.

```bash
docker compose up -d
```

```bash
cargo run
```

It logs its DID and an Out-of-Band invitation URL, which `GET /invitation` also returns. A
wallet uses the invitation to reach the mediator.

| Env | Default | |
|---|---|---|
| `PORT` | `4020` | |
| `PUBLIC_ORIGIN` | `http://localhost:$PORT` | Where wallets and senders reach the mediator. It is part of the mediator's DID. |
| `MONGODB_URI` | `mongodb://127.0.0.1:27017` | |
| `MONGODB_DB` | `didcomm_mediator` | |
| `MESSAGE_TTL_DAYS` | `30` | Messages nobody picks up are deleted after this. |
| `MAX_QUEUED` | `1000` | Most messages waiting for one wallet. Forwards beyond it are dropped. |

| Route | |
|---|---|
| `POST /didcomm` | One packed message. A reply comes back in the response if the message has `return_route: "all"`; otherwise 202. |
| `GET /ws` | DIDComm over a WebSocket: replies, and live delivery. |
| `GET /invitation` | An OOB 2.0 invitation (`goal_code: mediator-provision`), as JSON and as a URL. |
| `GET /` | The mediator's DID, an invitation URL and its protocols. |
| `GET /healthz` | 200 if MongoDB answers. |

## How a wallet uses it

`src/client.rs` has the wallet's side (`MediationClient`) and a plain sender (`Sender`):

```rust
let wallet = MediationClient::from_invitation(&invitation_url)?;
wallet.request_mediation().await?;
let my_did = wallet.create_recipient_did().await?;   // give this DID to others

// Phone wakes up:
for d in wallet.pickup_all().await? { /* d.message, d.from */ }

// Or, while the app is open:
let mut live = wallet.live().await?;
let d = live.next().await?;
```

`create_recipient_did` makes a `did:peer:2` whose service endpoint is the mediator's DID, and
registers it with `recipient-update`. Senders need nothing special: like any DIDComm sender,
`Sender::send` wraps the message in `forward` because the DID's service points at a mediator.

Messages stay queued until the wallet acknowledges them with `messages-received`. This
includes messages pushed live, so a message is not lost if the socket drops before it arrives.

## Storage

MongoDB, database `didcomm_mediator`:

| Collection | |
|---|---|
| `settings` | The mediator's private keys (one document), so its DID is the same after a restart and on every instance. |
| `clients` | Wallets granted mediation, by connection DID. |
| `recipients` | `_id` = recipient DID, plus the wallet it belongs to. A DID belongs to one wallet. |
| `messages` | The queue: the encrypted message as the sender wrapped it, its recipient and wallet, size and arrival time. There is a TTL index on arrival time. |

The mediator never sees message contents. It stores the encrypted inner message and learns only
which DID it is for, when it arrived and its size.

## Tests

```bash
docker compose up -d
```

```bash
cargo test
```

Each end-to-end test runs a mediator on a random port with its own MongoDB database, which it
drops at the end. Set `MONGODB_URI` to use another server. The tests cover:
- pickup over HTTP, in order and in batches;
- live delivery over a WebSocket, of messages that were already waiting and of new ones;
- a second wallet can't claim, read or delete another wallet's mail;
- forwards for unregistered or removed DIDs are dropped;
- live delivery over HTTP is refused;
- the queue limit;
- the DID and the queue survive a restart.

## Simple on purpose

- **Grants mediation to anyone** who asks. A real mediator would require an invitation code or
  an account.
- **Live delivery works on one instance.** Several instances can share the database, and pickup
  works across all of them, but a message is pushed live only if the wallet's WebSocket is
  connected to the instance that received the `forward`. Spreading live delivery across
  instances would need MongoDB change streams, which need a replica set.
- **No push notifications.** Waking a sleeping phone needs APNs or FCM. The place to add them is
  `Mediator::forward`, when the wallet is not connected live.
- **Private keys are stored unencrypted** in MongoDB. Use MongoDB's access control, or keep them
  in a KMS.
- **Forwards to unknown DIDs are dropped silently**, so senders can't use the mediator to probe
  which DIDs it serves.
- **Only did:peer is resolved.** That covers recipients made by `MediationClient` and Credo-style
  did:peer:2 and did:peer:4. Senders must be resolvable for authcrypted forwards.

Messages, envelopes and DIDs are Open Wallet Tauri's `owt-didcomm`. `src/didcomm/` has what the
mediator adds: its keys, a resolver that remembers its clients' DIDs, and OOB invitations.

## License

Apache-2.0 OR MIT.
