//! `didcomm-mediator`: a DIDComm v2 mediator backed by MongoDB.
//!
//! Environment:
//! - `PORT` (default 4020)
//! - `PUBLIC_ORIGIN` (default `http://localhost:$PORT`): where wallets and
//!   senders reach the mediator; it is part of the mediator's DID.
//! - `MONGODB_URI` (default `mongodb://127.0.0.1:27017`), `MONGODB_DB`
//!   (default `didcomm_mediator`)
//! - `MESSAGE_TTL_DAYS` (default 30): undelivered messages expire after this.
//! - `MAX_QUEUED` (default 1000): most messages queued per client.

use std::{sync::Arc, time::Duration};

use didcomm_mediator::{
    http::router,
    mediator::{Limits, Mediator},
    store::Store,
};

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,didcomm=warn,mongodb=warn".into()),
        )
        .init();
    let port: u16 = env_or("PORT", 4020);
    let origin =
        std::env::var("PUBLIC_ORIGIN").unwrap_or_else(|_| format!("http://localhost:{port}"));
    let uri = std::env::var("MONGODB_URI").unwrap_or_else(|_| "mongodb://127.0.0.1:27017".into());
    let db = std::env::var("MONGODB_DB").unwrap_or_else(|_| "didcomm_mediator".into());
    let ttl = Duration::from_secs(env_or::<u64>("MESSAGE_TTL_DAYS", 30) * 24 * 3600);

    let store = Store::connect(&uri, &db, ttl).await?;
    let limits = Limits {
        max_queued: env_or("MAX_QUEUED", Limits::default().max_queued),
        ..Limits::default()
    };
    let mediator = Arc::new(Mediator::new(store, &origin, limits).await?);
    tracing::info!("mediator {} at {origin}", mediator.did);
    tracing::info!(
        "invitation: {}",
        mediator.invitation().to_url(&format!("{origin}/"))
    );
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    axum::serve(listener, router(mediator, &origin)).await?;
    Ok(())
}
