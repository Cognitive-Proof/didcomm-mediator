//! HTTP: DIDComm over POST and WebSocket, the invitation, a health check.

use std::sync::Arc;

use axum::{
    extract::{
        ws::{Message as WsMessage, WebSocket, WebSocketUpgrade},
        DefaultBodyLimit, State,
    },
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use futures_util::{SinkExt, StreamExt};
use owt_didcomm::DIDCOMM_ENCRYPTED_MEDIA_TYPE;
use serde_json::json;
use tokio::sync::mpsc;

use crate::{
    mediator::{Mediator, Transport},
    protocol,
};

/// Largest DIDComm message accepted.
pub const MAX_MESSAGE: usize = 1 << 20;

#[derive(Clone)]
struct AppState {
    mediator: Arc<Mediator>,
    origin: String,
}

/// The mediator's routes. `origin` is its public origin, for invitation URLs.
pub fn router(mediator: Arc<Mediator>, origin: &str) -> Router {
    Router::new()
        .route("/", get(info))
        .route("/invitation", get(invitation))
        .route("/didcomm", post(didcomm_post))
        .route("/ws", get(didcomm_ws))
        .route("/healthz", get(health))
        .layer(DefaultBodyLimit::max(MAX_MESSAGE))
        .with_state(AppState {
            mediator,
            origin: origin.trim_end_matches('/').to_string(),
        })
}

/// `GET /`: what this is and how to connect.
async fn info(State(s): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "name": "didcomm-mediator",
        "did": s.mediator.did,
        "invitation_url": s.mediator.invitation().to_url(&format!("{}/", s.origin)),
        "protocols": protocol::PROTOCOLS,
    }))
}

/// `GET /invitation`: an Out-of-Band 2.0 invitation, as JSON and as a URL.
async fn invitation(State(s): State<AppState>) -> Json<serde_json::Value> {
    let invitation = s.mediator.invitation();
    Json(json!({
        "url": invitation.to_url(&format!("{}/", s.origin)),
        "invitation": invitation,
    }))
}

/// `POST /didcomm`: one packed message. A reply (only for messages with
/// `return_route`) comes back in the response; otherwise 202.
async fn didcomm_post(State(s): State<AppState>, body: String) -> Response {
    match s.mediator.receive(&body, &Transport::Http).await {
        Ok(Some(reply)) => (
            [(header::CONTENT_TYPE, DIDCOMM_ENCRYPTED_MEDIA_TYPE)],
            reply,
        )
            .into_response(),
        Ok(None) => StatusCode::ACCEPTED.into_response(),
        Err(e) => {
            tracing::info!("DIDComm message refused: {e:#}");
            (StatusCode::BAD_REQUEST, "DIDComm message refused").into_response()
        }
    }
}

/// `GET /ws`: DIDComm over a WebSocket. Replies come back on it, and so do
/// queued messages once the client turns live delivery on.
async fn didcomm_ws(State(s): State<AppState>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(MAX_MESSAGE)
        .on_upgrade(move |socket| ws_session(s.mediator, socket))
}

async fn ws_session(mediator: Arc<Mediator>, socket: WebSocket) {
    let session = mediator.new_session();
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        while let Some(text) = rx.recv().await {
            if sink.send(WsMessage::text(text)).await.is_err() {
                break;
            }
        }
    });
    let transport = Transport::WebSocket {
        session,
        tx: tx.clone(),
    };
    while let Some(Ok(frame)) = stream.next().await {
        let text = match frame {
            WsMessage::Text(t) => t.to_string(),
            WsMessage::Binary(b) => match String::from_utf8(b.to_vec()) {
                Ok(t) => t,
                Err(_) => break,
            },
            WsMessage::Close(_) => break,
            _ => continue,
        };
        match mediator.receive(&text, &transport).await {
            Ok(Some(reply)) => {
                let _ = tx.send(reply);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::info!("DIDComm message refused on WebSocket, closing it: {e:#}");
                break;
            }
        }
    }
    mediator.end_session(session);
    drop(transport);
    drop(tx);
    let _ = writer.await;
}

/// `GET /healthz`: 200 if MongoDB answers.
async fn health(State(s): State<AppState>) -> Response {
    match s.mediator.store.ping().await {
        Ok(()) => "ok".into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, format!("MongoDB: {e}")).into_response(),
    }
}
