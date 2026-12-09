//! End to end: a mediator on a random port with a real MongoDB (each test
//! has its own database, dropped at the end), a wallet using it, and a
//! sender sending to the wallet's mediated DID.
//!
//! Needs MongoDB at `MONGODB_URI` (default `mongodb://127.0.0.1:27017`):
//! `docker compose up -d`.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use didcomm_mediator::{
    client::{MediationClient, ProblemReport, Sender},
    didcomm::{keys::KeyPair, peer},
    http::router,
    mediator::{Limits, Mediator},
    protocol::{self, problem},
    store::Store,
};
use serde_json::json;

const NOTE: &str = "https://example.org/notes/1.0/note";

struct Server {
    mediator: Arc<Mediator>,
    store: Store,
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    fn invitation_url(&self) -> String {
        self.mediator
            .invitation()
            .to_url(&format!("http://{}/", self.addr))
    }
}

async fn store(db: &str) -> Store {
    let uri = std::env::var("MONGODB_URI").unwrap_or_else(|_| "mongodb://127.0.0.1:27017".into());
    Store::connect(&uri, db, Duration::from_secs(3600))
        .await
        .expect("these tests need MongoDB: run `docker compose up -d` or set MONGODB_URI")
}

/// Starts a mediator on `addr` (port 0: any).
async fn start(store: Store, addr: SocketAddr, limits: Limits) -> Server {
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let mediator = Arc::new(Mediator::new(store.clone(), &origin, limits).await.unwrap());
    let app = router(mediator.clone(), &origin);
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Server {
        mediator,
        store,
        addr,
        task,
    }
}

fn db_name() -> String {
    format!("mediator_test_{}", uuid::Uuid::new_v4().simple())
}

async fn new_server() -> Server {
    start(
        store(&db_name()).await,
        "127.0.0.1:0".parse().unwrap(),
        Limits::default(),
    )
    .await
}

fn problem_code(e: &anyhow::Error) -> Option<String> {
    e.downcast_ref::<ProblemReport>().map(|p| p.code.clone())
}

/// The ack of a live delivery goes over the WebSocket; give it a moment
/// before checking the queue over HTTP.
async fn wait_for_count(wallet: &MediationClient, want: u64) {
    for _ in 0..40 {
        if wallet.status().await.unwrap().message_count == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("queue never reached {want}");
}

#[tokio::test]
async fn pickup_over_http() {
    let server = new_server().await;
    let wallet = MediationClient::from_invitation(&server.invitation_url()).unwrap();

    // Trust ping and Discover Features work before mediation.
    let pong = wallet
        .request(protocol::TRUST_PING, json!({ "response_requested": true }))
        .await
        .unwrap();
    assert_eq!(pong.type_, protocol::TRUST_PING_RESPONSE);
    let disclose = wallet
        .request(
            protocol::DISCOVER_QUERIES,
            json!({ "queries": [{ "feature-type": "protocol", "match": "https://didcomm.org/*" }] }),
        )
        .await
        .unwrap();
    assert_eq!(disclose.body["disclosures"].as_array().unwrap().len(), 5);

    let routing = wallet.request_mediation().await.unwrap();
    assert_eq!(routing, server.mediator.did);
    let alice = wallet.create_recipient_did().await.unwrap();
    assert_eq!(wallet.recipients().await.unwrap(), vec![alice.clone()]);
    // Registering it again changes nothing.
    assert_eq!(
        wallet.update_recipient(&alice, "add").await.unwrap(),
        "no_change"
    );

    // Bob knows only Alice's DID; its document sends him to the mediator.
    let bob = Sender::new();
    for n in 0..3 {
        bob.send(&alice, NOTE, json!({ "n": n })).await.unwrap();
    }
    let status = wallet.status().await.unwrap();
    assert_eq!(status.message_count, 3);
    assert!(status.total_bytes > 0);
    assert!(!status.live_delivery);

    let first = wallet.pickup(2).await.unwrap();
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].message.body["n"], 0);
    assert_eq!(first[1].message.body["n"], 1);
    assert_eq!(first[0].message.type_, NOTE);
    assert_eq!(first[0].from.as_deref(), Some(bob.did()));
    assert_eq!(first[0].to, alice);
    assert_eq!(wallet.status().await.unwrap().message_count, 1);

    let rest = wallet.pickup_all().await.unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].message.body["n"], 2);
    assert_eq!(wallet.status().await.unwrap().message_count, 0);
    assert!(wallet.pickup(10).await.unwrap().is_empty());

    server.store.drop_database().await.unwrap();
}

#[tokio::test]
async fn live_delivery_over_websocket() {
    let server = new_server().await;
    let wallet = MediationClient::from_invitation(&server.invitation_url()).unwrap();
    wallet.request_mediation().await.unwrap();
    let alice = wallet.create_recipient_did().await.unwrap();
    let bob = Sender::new();

    // Sent while the phone slept.
    bob.send(&alice, NOTE, json!({ "text": "while you were away" }))
        .await
        .unwrap();

    let mut live = wallet.live().await.unwrap();
    let waiting = live.next_within(5).await.unwrap();
    assert_eq!(waiting.message.body["text"], "while you were away");

    // Sent while it is connected: pushed at once.
    bob.send(&alice, NOTE, json!({ "text": "now" }))
        .await
        .unwrap();
    let pushed = live.next_within(5).await.unwrap();
    assert_eq!(pushed.message.body["text"], "now");
    assert_eq!(pushed.from.as_deref(), Some(bob.did()));

    // Both were acknowledged, so nothing is left.
    wait_for_count(&wallet, 0).await;
    assert!(wallet.status().await.unwrap().live_delivery);

    // After the socket closes, messages queue again.
    live.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    bob.send(&alice, NOTE, json!({ "text": "later" }))
        .await
        .unwrap();
    let status = wallet.status().await.unwrap();
    assert_eq!(status.message_count, 1);
    assert!(!status.live_delivery);

    server.store.drop_database().await.unwrap();
}

#[tokio::test]
async fn clients_are_isolated_and_bad_requests_refused() {
    let server = new_server().await;
    let invitation = server.invitation_url();
    let wallet = MediationClient::from_invitation(&invitation).unwrap();
    let routing = wallet.request_mediation().await.unwrap();
    let alice = wallet.create_recipient_did().await.unwrap();
    let bob = Sender::new();
    bob.send(&alice, NOTE, json!({ "secret": true }))
        .await
        .unwrap();

    // Mallory, another wallet, without a grant.
    let mallory = MediationClient::from_invitation(&invitation).unwrap();
    let e = mallory.status().await.unwrap_err();
    assert_eq!(problem_code(&e).as_deref(), Some(problem::NOT_GRANTED));

    // With a grant: she can't take Alice's DID or see or delete her mail.
    mallory.request_mediation().await.unwrap();
    assert_eq!(
        mallory.update_recipient(&alice, "add").await.unwrap(),
        "client_error"
    );
    assert_eq!(
        mallory.update_recipient(&alice, "remove").await.unwrap(),
        "no_change"
    );
    assert_eq!(mallory.status().await.unwrap().message_count, 0);
    assert!(mallory.pickup(10).await.unwrap().is_empty());
    let ids: Vec<String> = server
        .store
        .fetch(wallet.did(), None, 10)
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.id)
        .collect();
    mallory
        .request(
            protocol::MESSAGES_RECEIVED,
            json!({ "message_id_list": ids }),
        )
        .await
        .unwrap();
    assert_eq!(wallet.status().await.unwrap().message_count, 1);

    // Live delivery needs a WebSocket.
    let e = wallet
        .request(
            protocol::LIVE_DELIVERY_CHANGE,
            json!({ "live_delivery": true }),
        )
        .await
        .unwrap_err();
    assert_eq!(
        problem_code(&e).as_deref(),
        Some(problem::LIVE_MODE_NOT_SUPPORTED)
    );

    // Mail for a DID nobody registered is dropped.
    let stranger = peer::create(&KeyPair::generate(), &[routing]);
    bob.send(&stranger, NOTE, json!({})).await.unwrap();
    assert_eq!(server.store.count(wallet.did(), None).await.unwrap(), 1);
    assert_eq!(server.store.count(mallory.did(), None).await.unwrap(), 0);

    // Once Alice's DID is removed, mail for it is dropped too.
    assert_eq!(
        wallet.update_recipient(&alice, "remove").await.unwrap(),
        "success"
    );
    bob.send(&alice, NOTE, json!({})).await.unwrap();
    assert_eq!(wallet.status().await.unwrap().message_count, 1);
    assert!(wallet.recipients().await.unwrap().is_empty());

    // Plaintext is refused.
    let response = reqwest::Client::new()
        .post(format!("http://{}/didcomm", server.addr))
        .body(r#"{"id":"1","type":"https://didcomm.org/trust-ping/2.0/ping","body":{}}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);

    server.store.drop_database().await.unwrap();
}

#[tokio::test]
async fn queue_limit() {
    let server = start(
        store(&db_name()).await,
        "127.0.0.1:0".parse().unwrap(),
        Limits {
            max_queued: 2,
            ..Limits::default()
        },
    )
    .await;
    let wallet = MediationClient::from_invitation(&server.invitation_url()).unwrap();
    wallet.request_mediation().await.unwrap();
    let alice = wallet.create_recipient_did().await.unwrap();
    let bob = Sender::new();
    for n in 0..4 {
        bob.send(&alice, NOTE, json!({ "n": n })).await.unwrap();
    }
    let got = wallet.pickup_all().await.unwrap();
    let ns: Vec<_> = got.iter().map(|d| d.message.body["n"].clone()).collect();
    assert_eq!(ns, vec![json!(0), json!(1)]);

    server.store.drop_database().await.unwrap();
}

#[tokio::test]
async fn restart_keeps_the_did_and_the_queue() {
    let db = db_name();
    let first = new_server_on(&db, "127.0.0.1:0").await;
    let addr = first.addr;
    let did = first.mediator.did.clone();
    let wallet = MediationClient::from_invitation(&first.invitation_url()).unwrap();
    wallet.request_mediation().await.unwrap();
    let alice = wallet.create_recipient_did().await.unwrap();
    Sender::new()
        .send(&alice, NOTE, json!({ "text": "before the restart" }))
        .await
        .unwrap();

    first.task.abort();
    let _ = first.task.await;
    let second = new_server_on(&db, &addr.to_string()).await;
    assert_eq!(second.mediator.did, did);

    let got = wallet.pickup_all().await.unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].message.body["text"], "before the restart");

    second.store.drop_database().await.unwrap();
}

async fn new_server_on(db: &str, addr: &str) -> Server {
    start(store(db).await, addr.parse().unwrap(), Limits::default()).await
}
