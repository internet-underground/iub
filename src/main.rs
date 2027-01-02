mod ca;
mod config;
use config::Config;
type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;
mod auth;
mod commands;
mod db;
mod delegate;
mod permissions;
mod runtime;
mod steps;
use serenity::all::*;
use std::sync::{Arc, Mutex};
struct State {
    config: Config,
    ca: ca::Ca,
    db: Mutex<rusqlite::Connection>,
    http: reqwest::Client,
}
type Data = Arc<State>;
#[tokio::main]
async fn main() -> std::process::ExitCode {
    if let Err(reason) = run().await {
        eprintln!("IUB 停止。{reason}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
async fn run() -> Result<()> {
    let config::Startup {
        config,
        token,
        proxy,
    } = config::Startup::load()?;
    runtime::prepare(&config)?;
    let guild = GuildId::new(config.guild);
    let ca = ca::Ca::load(&config)?;
    let raw = serde_json::to_vec(&config)?;
    let db =
        Mutex::new(db::open(&config, &ca, &raw).map_err(|e| format!("SQLite 初期化失敗。{e}"))?);
    let discord = Http::new(&token);
    let guild_owner = runtime::discord(&discord, &config).await?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|_| "添付取得用 HTTP クライアントを初期化できません")?;
    let data = Arc::new(State {
        config,
        ca,
        db,
        http,
    });
    runtime::publish_crl(&data).map_err(|e| format!("中間 CA の CRL 初期化失敗。{e}"))?;
    if data.config.level >= config::Level::Info {
        eprintln!("CA、CRL、DB、Discord の起動前検証に成功しました。");
    }
    let monitor = data.clone();
    let framework = poise::Framework::<Data, Error>::builder()
        .options(poise::FrameworkOptions {
            commands: commands::all(),
            on_error: |err| {
                Box::pin(async move {
                    if let Some(ctx) = err.ctx() {
                        let reason = match &err {
                            poise::FrameworkError::Command {error,..}=>commands::failure(error),
                            poise::FrameworkError::ArgumentParse{..}=>"引数の形式が違います。添付ファイルと入力欄を確認してください。",
                            poise::FrameworkError::CommandStructureMismatch{..}=>"Discord のコマンド定義が古い可能性があります。Discord を再読み込みしてください。",
                            _=>"コマンド処理に失敗しました。管理者にコマンド名をお知らせください。",
                        };
                        eprintln!("/{}: {reason}",ctx.command().qualified_name);
                        let cmd=ctx.command().qualified_name.as_ref();
                        let reply=poise::CreateReply::default().ephemeral(true);
                        let reply=if matches!(cmd,"ca issue"|"ca renew"|"ca delegate"|"verify") && ctx.guild_id().map(|g|g.get())==Some(ctx.data().config.guild) {
                            steps::with_guide(reply.content(format!("{reason}\n手順は添付を確認してください。初回は `/ca issue`、更新は `/ca renew` に CSR を添付してください。")))
                        } else {reply.content(reason)};
                        let _=ctx.send(reply).await;
                    } else {
                        eprintln!("イベント処理またはコマンド登録に失敗しました。")
                    }
                })
            },
            event_handler: |fw, event| {
                Box::pin(async move {
                    let data = fw.user_data;
                    match event {
                        FullEvent::GuildUpdate { new_data, .. }
                            if new_data.id.get() == data.config.guild =>
                        {
                            let mut db = data.db.lock().map_err(|_| "db")?;
                            let tx = db.transaction()?;
                            let owner = new_data.owner_id.to_string();
                            if tx.execute(
                                "INSERT INTO settings VALUES('owner',?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE value<>excluded.value",
                                [&owner],
                            )? > 0
                            {
                                db::audit(&tx, "discord", "owner", &owner)?;
                            }
                            tx.commit()?;
                        }
                        FullEvent::GuildMemberUpdate { event, .. }
                            if event.guild_id.get() == data.config.guild =>
                        {
                            // A cache miss is not evidence of role loss. The delegation
                            // monitor independently checks the current roles via REST.
                            let Some(granted) = fw
                                .serenity_context
                                .cache
                                .guild(event.guild_id)
                                .and_then(|guild| {
                                    let mut admin = false;
                                    for id in &event.roles {
                                        admin |= guild.roles.get(id)?.permissions.administrator();
                                    }
                                    Some(admin)
                                })
                            else {
                                return Ok(());
                            };
                            let level = permissions::role(&data.config, &event.roles, granted);
                            let mut db = data.db.lock().map_err(|_| "db")?;
                            let tx = db.transaction()?;
                            db::track(&tx, &event.user.id.to_string(), level)?;
                            if level != "administrator"
                                && tx
                                    .query_row(
                                        "SELECT value<>? FROM settings WHERE key='owner'",
                                        [event.user.id.to_string()],
                                        |r| r.get::<_, bool>(0),
                                    )
                                    .unwrap_or(false)
                            {
                                delegate::lost(&tx, &event.user.id.to_string())?;
                            }
                            tx.commit()?;
                        }
                        FullEvent::GuildMemberRemoval { guild_id, user, .. }
                            if guild_id.get() == data.config.guild =>
                        {
                            let mut db = data.db.lock().map_err(|_| "db")?;
                            let tx = db.transaction()?;
                            let uid = user.id.to_string();
                            db::track(&tx, &uid, "left")?;
                            db::leave(&tx, &uid)?;
                            tx.commit()?;
                        }
                        _ => {}
                    }
                    Ok(())
                })
            },
            ..Default::default()
        })
        .setup(move |ctx, _, fw| {
            Box::pin(async move {
                if data.config.delegation_dir.is_some() {
                    let owner = guild_owner.to_string();
                    let db = data.db.lock().map_err(|_| "db")?;
                    db.execute("INSERT OR REPLACE INTO settings VALUES('owner',?)", [owner])?;
                }
                poise::builtins::register_in_guild(ctx, &fw.options().commands, guild).await?;
                Ok(data)
            })
        })
        .build();
    let mut builder = ClientBuilder::new_with_http(
        discord,
        GatewayIntents::GUILDS | GatewayIntents::GUILD_MEMBERS,
    )
    .framework(framework);
    if let Some(proxy) = proxy {
        builder = builder.proxy(proxy)
    }
    let mut client = builder
        .await
        .map_err(|_| "Discord クライアント初期化失敗。Gateway 設定を確認してください")?;
    let refresh = tokio::spawn(runtime::refresh(monitor.clone()));
    let worker = tokio::spawn(delegate::monitor(monitor, client.http.clone()));
    let result = client.start().await;
    worker.abort();
    refresh.abort();
    result.map_err(gateway_failure)?;
    Ok(())
}

fn gateway_failure(error: serenity::Error) -> &'static str {
    use serenity::gateway::GatewayError;
    use serenity::Error::{Client, Gateway};
    match error {
        Gateway(GatewayError::DisallowedGatewayIntents) =>
            "Discord Gateway 4014。Developer Portal の Bot → Privileged Gateway Intents で Server Members Intent を有効にして保存し、再起動してください。",
        Gateway(GatewayError::InvalidGatewayIntents) =>
            "Discord Gateway 4013。要求した Intent の値が不正です。GatewayIntents の指定を確認してください。",
        Gateway(GatewayError::InvalidAuthentication) =>
            "Discord Gateway 4004。Bot の認証に失敗しました。DISCORD_TOKEN を確認してください。",
        Gateway(GatewayError::Proxy(_)) =>
            "Gateway プロキシ接続失敗。IUB_GATEWAY_PROXY とプロキシの稼働状態を確認してください。",
        Client(serenity::client::ClientError::ShardBootFailure) =>
            "Discord Gateway のシャードを起動できませんでした。",
        _ => "Discord Gateway 接続失敗。ネットワークと Discord の稼働状況を確認してください。",
    }
}

#[test]
fn gateway_errors_are_distinct_and_redacted() {
    use serenity::gateway::GatewayError::*;
    for (error, code) in [
        (DisallowedGatewayIntents, "4014"),
        (InvalidGatewayIntents, "4013"),
        (InvalidAuthentication, "4004"),
    ] {
        assert!(gateway_failure(error.into()).contains(code));
    }
    assert!(!gateway_failure(Proxy("sensitive".into()).into()).contains("sensitive"));
}
