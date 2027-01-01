//! Proof of concept: connect the Discord gateway websocket through a proxy.
//!
//! The proxy is read from the `SERENITY_GATEWAY_PROXY` environment variable, which the patched
//! `WsClient::connect` consumes. Nothing else in serenity is aware of the proxy.
//!
//! Run with, for example:
//!
//! ```text
//! set DISCORD_TOKEN=...
//! set SERENITY_GATEWAY_PROXY=socks5://127.0.0.1:10808
//! cargo run --example e20_gateway_proxy
//! ```
//!
//! Exits 0 once READY has been received, 1 on error.

use std::env;
use std::time::Duration;

use serenity::async_trait;
use serenity::gateway::GatewayProxy;
use serenity::model::gateway::Ready;
use serenity::prelude::*;

struct Handler;

#[async_trait]
impl EventHandler for Handler {
    async fn ready(&self, _: Context, ready: Ready) {
        tracing::info!(
            user = %ready.user.name,
            id = %ready.user.id,
            session_id = %ready.session_id,
            "READY を受信しました"
        );

        // `Client::start` only returns on shutdown, and this is a one-shot check rather than a
        // long-lived bot, so report success and leave once the log line has flushed.
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            std::process::exit(0);
        });
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let token = env::var("DISCORD_TOKEN").expect("Expected DISCORD_TOKEN in the environment");

    match env::var("SERENITY_GATEWAY_PROXY") {
        Ok(raw) if !raw.trim().is_empty() => {
            tracing::info!(proxy = %raw, "gateway はプロキシ経由です");
        },
        _ => {
            tracing::warn!("SERENITY_GATEWAY_PROXY が未設定です（直接接続になります）");
        },
    }

    // Empty intents: the READY dispatch does not depend on any gateway intent, and keeping them
    // empty means the bot receives nothing but what it needs for this check.
    let mut builder = Client::builder(&token, GatewayIntents::empty()).event_handler(Handler);

    // The proxy is parsed here, by the caller, so serenity never reads process-global state.
    if let Ok(raw) = env::var("SERENITY_GATEWAY_PROXY") {
        if !raw.trim().is_empty() {
            match GatewayProxy::new(raw.trim()) {
                Ok(proxy) => builder = builder.proxy(proxy),
                Err(why) => {
                    tracing::error!(error = %why, "invalid SERENITY_GATEWAY_PROXY; connecting directly");
                },
            }
        }
    }

    let mut client = builder.await.expect("Err creating client");

    if let Err(why) = client.start().await {
        tracing::error!(error = %why, "gateway 接続に失敗しました");
        std::process::exit(1);
    }
}
