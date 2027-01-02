use crate::{auth, db, permissions, Data, Error, Result, State};
use poise::CreateReply;
use rusqlite::{params, Connection};
use serenity::all::{Attachment, CreateAttachment, User};
type Context<'a> = poise::Context<'a, Data, Error>;
pub fn all() -> Vec<poise::Command<Data, Error>> {
    vec![verify(), info(), ca()]
}
struct Actor {
    id: String,
    name: String,
    display: String,
    role: &'static str,
    admin: bool,
}
fn message(body: impl Into<String>) -> CreateReply {
    CreateReply::default().ephemeral(true).content(body)
}
fn file(body: impl Into<String>, name: &str, bytes: Vec<u8>) -> CreateReply {
    message(body).attachment(CreateAttachment::bytes(bytes, name))
}
async fn execute(
    ctx: Context<'_>,
    op: impl FnOnce(&Connection, &State, &Actor) -> Result<CreateReply> + Send + 'static,
) -> Result<()> {
    let guild = ctx.guild_id().ok_or("guild")?;
    let state = ctx.data().clone();
    if guild.get() != state.config.guild {
        return Err("guild".into());
    }
    ctx.defer_ephemeral().await?;
    let member = ctx.author_member().await.ok_or("member")?;
    let command = ctx.command().qualified_name.to_string();
    let joined = member.joined_at.ok_or("membership")?.to_string();
    let mut role = permissions::role(
        &state.config,
        &member.roles,
        member.permissions.is_some_and(|p| p.administrator()),
    );
    let mut admin = false;
    if (state.config.admin_revoke && command == "ca revoke") || command == "ca delegate" {
        let current = ctx.http().get_member(guild, ctx.author().id).await?;
        let server = ctx.http().get_guild(guild).await?;
        if current.joined_at != member.joined_at {
            return Err("membership".into());
        }
        let owner = server.owner_id == ctx.author().id;
        let granted = server.member_permissions(&current).administrator();
        role = permissions::role(&state.config, &current.roles, granted);
        admin = if command == "ca delegate" {
            permissions::administrator(role, owner, granted)
        } else {
            permissions::can_revoke(&state.config, role, owner, granted)
        };
    }
    let actor = Actor {
        id: ctx.author().id.to_string(),
        name: ctx.author().name.clone(),
        display: ctx.author().display_name().to_owned(),
        role,
        admin,
    };
    let reply = tokio::task::spawn_blocking(move || -> Result<CreateReply> {
        let mut conn = state.db.lock().map_err(|_| "db")?;
        if actor.admin || command == "ca delegate" {
            db::audit(&conn, &actor.id, "admin_command", &command)?;
        }
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO users VALUES(?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name",
            [&actor.id, &actor.name],
        )?;
        db::track(&tx, &actor.id, actor.role)?;
        db::membership(&tx, &actor.id, &joined)?;
        if command == "ca delegate" && !actor.admin {
            crate::delegate::lost(&tx, &actor.id)?;
            tx.commit()?;
            return Ok(message("中間 CA 申請には現在の管理者権限が必要です。"));
        }
        if !matches!(command.as_str(), "verify" | "ca issue")
            && !db::authenticated(&tx, &state.ca, &actor.id)
        {
            tx.commit()?;
            return Ok(message(
                "初回登録は /ca issue、有効な証明書での再認証は /verify を使用してください。",
            ));
        }
        let response = op(&tx, &state, &actor)?;
        tx.commit()?;
        Ok(response)
    })
    .await??;
    ctx.send(reply).await?;
    Ok(())
}
fn authentication<'a>(db: &'a Connection, state: &'a State, a: &'a Actor) -> auth::Auth<'a> {
    auth::Auth {
        db,
        ca: &state.ca,
        config: &state.config,
        id: &a.id,
        name: &a.display,
    }
}
fn response(out: auth::Outcome) -> CreateReply {
    match out {
        auth::Outcome::Text(text) => message(text),
        auth::Outcome::Issued(serial, pem) => file(
            format!("証明書を発行し認証を登録しました。シリアル番号 {serial} を保存してください。"),
            "certificate.pem",
            pem,
        ),
    }
}
/// 明示的な再認証を開始するか、申請・更新・再認証の署名を提出します。
#[poise::command(slash_command)]
async fn verify(
    ctx: Context<'_>,
    #[description = "再認証する証明書の番号。省略時は登録中の証明書"] serial: Option<String>,
    #[description = "端末で作成した DER 署名の16進表記のみ。秘密鍵は禁止"] signature: Option<
        String,
    >,
) -> Result<()> {
    execute(ctx, move |db, state, a| {
        Ok(response(
            authentication(db, state, a).verify(serial.as_deref(), signature.as_deref())?,
        ))
    })
    .await
}
/// 公開プロフィールを確認し、自分の公開範囲を設定します。
#[poise::command(slash_command)]
async fn info(
    ctx: Context<'_>,
    #[description = "対象ユーザー"] user: Option<User>,
    #[description = "自分の名前と UID を認証済みメンバーに公開する"] public: Option<bool>,
) -> Result<()> {
    execute(ctx, move |db, _, a| {
        Ok(message(db::info(
            db,
            &a.id,
            &user
                .map(|u| u.id.to_string())
                .unwrap_or_else(|| a.id.clone()),
            public,
        )?))
    })
    .await
}
/// 証明書の管理
#[poise::command(
    slash_command,
    subcommands(
        "issue", "delegate", "renew", "revoke", "search", "inspect", "download", "check", "list",
        "root", "chain", "crl", "status"
    )
)]
async fn ca(_: Context<'_>) -> Result<()> {
    Ok(())
}

async fn fetch(ctx: Context<'_>, att: Attachment) -> Result<Vec<u8>> {
    if ctx.guild_id().map(|g| g.get()) != Some(ctx.data().config.guild)
        || !(1..=ctx.data().config.csr_max_bytes).contains(&att.size)
    {
        return Err("attachment".into());
    }
    let url = reqwest::Url::parse(&att.url)?;
    if url.scheme() != "https"
        || url.host_str() != Some("cdn.discordapp.com")
        || !url.path().starts_with("/attachments/")
    {
        return Err("cdn".into());
    }
    let mut response = ctx.data().http.get(url).send().await?.error_for_status()?;
    let mut bytes = vec![];
    while let Some(chunk) = response.chunk().await? {
        if bytes.len() + chunk.len() > att.size as usize {
            return Err("size".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() != att.size as usize {
        return Err("size".into());
    }
    Ok(bytes)
}
async fn enroll(
    ctx: Context<'_>,
    csr: Attachment,
    consent: bool,
    old: Option<String>,
    days: Option<u32>,
) -> Result<()> {
    if !consent {
        ctx.send(message(
            "証明書には Discord UID とCN（未指定時は表示名）が含まれます。同意が必要です。",
        ))
        .await?;
        return Ok(());
    }
    ctx.defer_ephemeral().await?;
    let bytes = fetch(ctx, csr).await?;
    execute(ctx, move |db, state, a| {
        Ok(response(authentication(db, state, a).enroll(
            &bytes,
            old.as_deref(),
            days.unwrap_or(state.config.certificate_days),
        )?))
    })
    .await
}
/// P-384 CSR で申請します。秘密鍵は送信禁止です。
#[poise::command(slash_command)]
async fn issue(
    ctx: Context<'_>,
    #[description = "PKCS#10 CSR (PEM / DER、16 KiB 以下)"] csr: Attachment,
    #[description = "証明書に Discord UID とCN（未指定時は表示名）を記載することに同意"]
    consent: bool,
    #[description = "有効日数 (1〜365)"] days: Option<u32>,
) -> Result<()> {
    enroll(ctx, csr, consent, None, days).await
}
/// 管理者用の中間 CA 申請、署名提出、申請状況の確認
#[poise::command(slash_command)]
async fn delegate(
    ctx: Context<'_>,
    #[description = "中間 CA 用 P-384 CSR のみ。秘密鍵は禁止"] csr: Option<Attachment>,
    #[description = "CN と Discord UID の記載と Root CA 管理者への申請に同意"] consent: Option<
        bool,
    >,
    #[description = "申請鍵による DER 署名の16進表記"] signature: Option<String>,
    #[description = "状況確認または証明書取得の申請番号"] request: Option<String>,
) -> Result<()> {
    ctx.defer_ephemeral().await?;
    let bytes = match csr {
        Some(att) if consent == Some(true) => Some(fetch(ctx, att).await?),
        Some(_) => return Err("consent".into()),
        None => None,
    };
    execute(ctx, move |db, state, a| {
        let Some(_) = state
            .config
            .delegation_dir
            .as_ref()
            .filter(|dir| dir.is_dir())
        else {
            return Ok(message(
                "中間 CA 申請の管理ディレクトリが設定されていません。",
            ));
        };
        match (bytes, signature, request) {
            (Some(data), None, None) => Ok(message(crate::delegate::begin(
                db,
                &state.config,
                &a.id,
                &a.display,
                &data,
            )?)),
            (None, Some(sig), None) => Ok(message(crate::delegate::submit(db, &a.id, &sig)?)),
            (None, None, rid) => delegate_status(db, state, &a.id, rid),
            _ => Err("arguments".into()),
        }
    })
    .await
}
fn delegate_status(
    db: &Connection,
    state: &State,
    uid: &str,
    rid: Option<String>,
) -> Result<CreateReply> {
    let (id, status, cert) = db.query_row(
        "SELECT id,status,cert FROM delegates WHERE uid=? AND (? IS NULL OR id=?)
         ORDER BY rowid DESC LIMIT 1",
        params![uid, rid, rid],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<Vec<u8>>>(2)?,
            ))
        },
    )?;
    if status == "issued" {
        let x = openssl::x509::X509::from_der(&cert.ok_or("certificate")?)?;
        let crl = state.ca.root_list()?;
        if matches!(crl.get_by_cert(&x), openssl::x509::CrlStatus::NotRevoked)
            && x.not_after() > &*openssl::asn1::Asn1Time::days_from_now(0)?
        {
            return Ok(file(id, "delegate.pem", x.to_pem()?));
        }
        return Ok(message("失効または期限切れです。"));
    }
    Ok(message(format!("{id} / {status}")))
}
/// 新しい CSR で自分の証明書を更新します。
#[poise::command(slash_command)]
async fn renew(
    ctx: Context<'_>,
    #[description = "旧シリアル番号"] serial: String,
    #[description = "PKCS#10 CSR のみ。秘密鍵は禁止"] csr: Attachment,
    #[description = "Discord UID・CN（未指定時は表示名）の記載と設定に従う旧証明書の失効に同意"]
    consent: bool,
    #[description = "有効日数"] days: Option<u32>,
) -> Result<()> {
    enroll(ctx, csr, consent, Some(serial), days).await
}
/// 証明書を失効します。
#[poise::command(slash_command)]
async fn revoke(
    ctx: Context<'_>,
    #[description = "失効するシリアル番号"] serial: String,
) -> Result<()> {
    execute(ctx, move |db, _, a| {
        let admin = a.admin;
        if admin {
            db::audit(db, &a.id, "admin_revoke", &serial)?;
        }
        db::revoke(db, &a.id, &serial, admin)?;
        Ok(message("失効しました。"))
    })
    .await
}
/// 公開された証明書を検索します。
#[poise::command(slash_command)]
async fn search(
    ctx: Context<'_>,
    #[description = "対象ユーザー"] user: User,
    #[description = "ページ番号 (0から)"] page: Option<u32>,
) -> Result<()> {
    execute(ctx, move |db, state, a| {
        Ok(message(db::list(
            db,
            &a.id,
            &user.id.to_string(),
            page.unwrap_or(0),
            state.config.allow_public,
        )?))
    })
    .await
}
/// 自分の証明書を表示します。
#[poise::command(slash_command)]
async fn list(
    ctx: Context<'_>,
    #[description = "ページ番号 (0から)"] page: Option<u32>,
) -> Result<()> {
    execute(ctx, move |db, state, a| {
        Ok(message(db::list(
            db,
            &a.id,
            &a.id,
            page.unwrap_or(0),
            state.config.allow_public,
        )?))
    })
    .await
}
/// 証明書の詳細を表示し、本人のみ公開範囲を設定できます。
#[poise::command(slash_command)]
async fn inspect(
    ctx: Context<'_>,
    #[description = "シリアル番号"] serial: String,
    #[description = "UID・名前を含む証明書全体と失効状態の閲覧・取得を認証済みメンバーに許可"]
    public: Option<bool>,
) -> Result<()> {
    execute(ctx, move |db, state, a| {
        if let Some(p) = public {
            if p && !state.config.allow_public {
                return Ok(message("証明書の公開はサーバー設定で無効です。"));
            }
            if db.execute(
                "UPDATE certificates SET public=? WHERE uid=? AND serial=?",
                params![p, a.id, serial],
            )? != 1
            {
                return Err("owner".into());
            }
            db::audit(db, &a.id, if p { "publish" } else { "unpublish" }, &serial)?;
        }
        let (cert, rev) = db::visible(db, &a.id, &serial, state.config.allow_public)?;
        Ok(file(
            if rev { "失効" } else { "未失効" },
            "details.txt",
            cert.to_text()?,
        ))
    })
    .await
}
/// 証明書を PEM または DER で取得します。
#[poise::command(slash_command)]
async fn download(
    ctx: Context<'_>,
    #[description = "シリアル番号"] serial: String,
    #[description = "DER 形式"] der: Option<bool>,
) -> Result<()> {
    execute(ctx, move |db, state, a| {
        let (cert, _) = db::visible(db, &a.id, &serial, state.config.allow_public)?;
        Ok(if der.unwrap_or(false) {
            file("DER", "certificate.der", cert.to_der()?)
        } else {
            file("PEM", "certificate.pem", cert.to_pem()?)
        })
    })
    .await
}
/// チェーン、有効期限、失効状態、UID を検証します。
#[poise::command(slash_command, rename = "verify")]
async fn check(
    ctx: Context<'_>, #[description = "シリアル番号"] serial: String
) -> Result<()> {
    execute(ctx, move |db, state, a| {
        let (cert, _) = db::visible(db, &a.id, &serial, state.config.allow_public)?;
        let id = cert
            .subject_name()
            .entries_by_nid(openssl::nid::Nid::USERID)
            .next()
            .ok_or("uid")?
            .data()
            .to_string()?;
        Ok(message(
            if db::active(db, &state.ca, &id, &serial).is_ok() {
                "有効"
            } else {
                "無効または検証不能"
            },
        ))
    })
    .await
}
/// Root CA 証明書を取得します。
#[poise::command(slash_command)]
async fn root(ctx: Context<'_>) -> Result<()> {
    execute(ctx, |_, state, _| {
        Ok(file("Root CA", "root.pem", state.ca.root.to_pem()?))
    })
    .await
}
/// 中間 CA と Root CA を取得します。
#[poise::command(slash_command)]
async fn chain(ctx: Context<'_>) -> Result<()> {
    execute(ctx, |_, state, _| {
        Ok(file(
            "CA chain",
            "chain.pem",
            [state.ca.issuer.to_pem()?, state.ca.root.to_pem()?].concat(),
        ))
    })
    .await
}
/// 中間 CA の失効リストを取得します。
#[poise::command(slash_command)]
async fn crl(ctx: Context<'_>) -> Result<()> {
    execute(ctx, |db, state, a| {
        Ok(file(
            "CRL",
            "issuer.crl.pem",
            crate::runtime::make_crl(db, &state.ca, &a.id)?,
        ))
    })
    .await
}
/// CA の状態を確認します。
#[poise::command(slash_command)]
async fn status(ctx: Context<'_>) -> Result<()> {
    execute(ctx, |_, state, _| {
        Ok(message(format!(
            "中間 CA 有効 / {} / 期限 {}",
            state.config.algorithm.label(),
            state.ca.issuer.not_after()
        )))
    })
    .await
}

#[test]
fn command_tree() {
    let mut commands = all();
    poise::framework::set_qualified_names(&mut commands);
    assert_eq!(
        poise::builtins::create_application_commands(&commands).len(),
        3
    );
    assert_eq!(commands[0].qualified_name, "verify");
    let names = commands[2]
        .subcommands
        .iter()
        .map(|c| c.qualified_name.as_ref())
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        [
            "ca issue",
            "ca delegate",
            "ca renew",
            "ca revoke",
            "ca search",
            "ca inspect",
            "ca download",
            "ca verify",
            "ca list",
            "ca root",
            "ca chain",
            "ca crl",
            "ca status"
        ]
    );
}
