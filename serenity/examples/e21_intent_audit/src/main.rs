//! Audit of the gateway intent bitmask OTLW sends.
//!
//! Prints the numeric value and the on-the-wire `intents` field of the IDENTIFY
//! payload for a selectable intent set, then connects and reports what Discord
//! answers. Select the set with `AUDIT_INTENTS`:
//!
//! - `otlw`  - exactly what OTLW builds today
//! - `clean` - the same *meaningful* intents, but only bits Discord has defined
//! - `none`  - no intents
//! - `hex:N` - a raw bitmask
//!
//! The proxy is taken from `SERENITY_GATEWAY_PROXY`, as the PoC does.

use std::env;

use serenity::async_trait;
use serenity::gateway::GatewayProxy;
use serenity::model::gateway::Ready;
use serenity::prelude::*;
use std::time::Duration;

/// Every intent bit Discord currently defines, with the bit index.
const KNOWN: &[(u8, &str)] = &[
    (0, "GUILDS"),
    (1, "GUILD_MEMBERS"),
    (2, "GUILD_MODERATION"),
    (3, "GUILD_EXPRESSIONS"),
    (4, "GUILD_INTEGRATIONS"),
    (5, "GUILD_WEBHOOKS"),
    (6, "GUILD_INVITES"),
    (7, "GUILD_VOICE_STATES"),
    (8, "GUILD_PRESENCES"),
    (9, "GUILD_MESSAGES"),
    (10, "GUILD_MESSAGE_REACTIONS"),
    (11, "GUILD_MESSAGE_TYPING"),
    (12, "DIRECT_MESSAGES"),
    (13, "DIRECT_MESSAGE_REACTIONS"),
    (14, "DIRECT_MESSAGE_TYPING"),
    (15, "MESSAGE_CONTENT"),
    (16, "GUILD_SCHEDULED_EVENTS"),
    (20, "AUTO_MODERATION_CONFIGURATION"),
    (21, "AUTO_MODERATION_EXECUTION"),
    (24, "GUILD_MESSAGE_POLLS"),
    (25, "DIRECT_MESSAGE_POLLS"),
];

fn otlw_intents() -> GatewayIntents {
    GatewayIntents::non_privileged()
        | GatewayIntents::MESSAGE_CONTENT
        | GatewayIntents::GUILD_MEMBERS
        | GatewayIntents::GUILD_MODERATION
}

/// The same intents OTLW means to request, expressed as only defined bits.
fn clean_intents() -> GatewayIntents {
    GatewayIntents::GUILDS
        | GatewayIntents::GUILD_MEMBERS
        | GatewayIntents::GUILD_MODERATION
        | GatewayIntents::GUILD_EMOJIS_AND_STICKERS
        | GatewayIntents::GUILD_INTEGRATIONS
        | GatewayIntents::GUILD_WEBHOOKS
        | GatewayIntents::GUILD_INVITES
        | GatewayIntents::GUILD_VOICE_STATES
        | GatewayIntents::GUILD_MESSAGES
        | GatewayIntents::GUILD_MESSAGE_REACTIONS
        | GatewayIntents::GUILD_MESSAGE_TYPING
        | GatewayIntents::MESSAGE_CONTENT
        | GatewayIntents::GUILD_SCHEDULED_EVENTS
        | GatewayIntents::AUTO_MODERATION_CONFIGURATION
        | GatewayIntents::AUTO_MODERATION_EXECUTION
        | GatewayIntents::GUILD_MESSAGE_POLLS
        | GatewayIntents::DIRECT_MESSAGES
        | GatewayIntents::DIRECT_MESSAGE_REACTIONS
        | GatewayIntents::DIRECT_MESSAGE_TYPING
        | GatewayIntents::DIRECT_MESSAGE_POLLS
}

fn select(spec: &str) -> GatewayIntents {
    match spec {
        "otlw" => otlw_intents(),
        "clean" => clean_intents(),
        "none" => GatewayIntents::empty(),
        other => match other.strip_prefix("hex:") {
            Some(hex) => {
                let raw = u64::from_str_radix(hex.trim_start_matches("0x"), 16)
                    .unwrap_or_else(|err| panic!("bad hex mask {hex}: {err}"));

                GatewayIntents::from_bits_retain(raw)
            },
            None => panic!("unknown AUDIT_INTENTS spec: {spec}"),
        },
    }
}

/// Reports the mask: numeric value, which defined bits are present, and - the
/// important part - how many *undefined* bits are also being requested.
fn report(label: &str, intents: GatewayIntents) {
    let bits = intents.bits();

    println!("--- intent set: {label} ---");
    println!("  bits()      = {bits}");
    println!("  bits() hex  = 0x{bits:016X}");

    let present: Vec<&str> = KNOWN
        .iter()
        .filter(|(bit, _)| bits & (1_u64 << bit) != 0)
        .map(|(_, name)| *name)
        .collect();
    println!("  defined bits present   ({}): {}", present.len(), present.join(", "));

    let absent: Vec<&str> = KNOWN
        .iter()
        .filter(|(bit, _)| bits & (1_u64 << bit) == 0)
        .map(|(_, name)| *name)
        .collect();
    println!("  defined bits absent    ({}): {}", absent.len(), absent.join(", "));

    // Any bit at or above 32 cannot be a u32 intent; Discord's intents are all
    // below bit 26. Count the set bits that no defined intent accounts for.
    let mut defined_mask = 0_u64;
    for (bit, _) in KNOWN {
        defined_mask |= 1_u64 << bit;
    }
    let undefined = bits & !defined_mask;
    println!("  UNDEFINED bits set     ({}): 0x{undefined:016X}", undefined.count_ones());

    // The exact value serenity puts on the wire for the `intents` field.
    let wire = serde_json::to_string(&intents).unwrap();
    println!("  serialized `intents`   = {wire}");
    println!();
}

struct Handler;

#[async_trait]
impl EventHandler for Handler {
    async fn ready(&self, _: Context, ready: Ready) {
        println!("RESULT: READY  user={} session={}", ready.user.name, ready.session_id);
        tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(200)).await;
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

    let spec = env::var("AUDIT_INTENTS").unwrap_or_else(|_| "otlw".to_string());
    let intents = select(&spec);
    report(&spec, intents);

    // Show what a faithful reproduction of serenity's IDENTIFY struct carries.
    let identify_preview = serde_json::json!({
        "op": 2,
        "d": {
            "compress": true,
            "token": "<redacted>",
            "large_threshold": 250,
            "shard": [0, 1],
            "intents": serde_json::to_value(intents).unwrap(),
        },
    });
    println!("IDENTIFY payload shape: {}\n", serde_json::to_string(&identify_preview).unwrap());

    let token = env::var("DISCORD_TOKEN").expect("Expected DISCORD_TOKEN");

    let mut builder = if env::var("AUDIT_REST").as_deref() == Ok("proxy") {
        // Replicate OTLW exactly: serenity's REST client is a reqwest client that
        // already carries the proxy, so the gateway URL is fetched through it.
        let proxy_url = env::var("SERENITY_GATEWAY_PROXY").expect("SERENITY_GATEWAY_PROXY");
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(&proxy_url).expect("proxy url"))
            .build()
            .expect("reqwest client");
        let http = serenity::http::HttpBuilder::new(&token)
            .client(client)
            .build();

        serenity::client::ClientBuilder::new_with_http(http, intents).event_handler(Handler)
    } else {
        Client::builder(&token, intents).event_handler(Handler)
    };

    if let Ok(raw) = env::var("SERENITY_GATEWAY_PROXY") {
        if let Ok(proxy) = GatewayProxy::new(raw.trim()) {
            builder = builder.proxy(proxy);
        }
    }

    let mut client = builder.await.expect("Err creating client");
    if let Err(why) = client.start().await {
        println!("RESULT: ERROR {why}");
        std::process::exit(1);
    }
}
