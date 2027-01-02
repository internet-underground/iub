use crate::{auth, db, permissions, steps, Data, Error, Result, State};
use poise::CreateReply;
use rusqlite::{params, Connection};
use serenity::all::{Attachment, CreateAttachment, User};
type Context<'a> = poise::Context<'a, Data, Error>;
pub fn all() -> Vec<poise::Command<Data, Error>> {
    vec![verify(), info(), ca(), guide()]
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
/// OpenSSL の導入、鍵生成、CSR 作成、署名の手順を表示します。登録前でも利用できます。
#[poise::command(slash_command, guild_only)]
async fn guide(ctx: Context<'_>) -> Result<()> {
    if ctx.guild_id().map(|g| g.get()) != Some(ctx.data().config.guild) {
        return Err("guild".into());
    }
    ctx.send(steps::with_guide(message(steps::preparation("ca issue"))))
        .await?;
    Ok(())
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
                "初回は `/ca issue` に CSR を添付してください。再認証は `/verify serial:証明書番号` です。",
            ));
        }
        let response = op(&tx, &state, &actor)?;
        tx.commit()?;
        Ok(response)
    })
    .await??;
    let reply = if matches!(
        ctx.command().qualified_name.as_ref(),
        "ca issue" | "ca renew" | "ca delegate" | "verify"
    ) {
        steps::with_guide(reply)
    } else {
        reply
    };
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
            format!("発行・登録完了。certificate.pem を鍵と同じフォルダーに保存してください。追加署名は不要です。\nDiscord で確認 → `/ca verify serial:{serial}`\n再取得 → `/ca download serial:{serial}`\n保存先の端末で内容を確認できます。\n```sh\nopenssl x509 -in certificate.pem -noout -subject -issuer -serial -dates\n```"),
            "certificate.pem",
            pem,
        ),
    }
}
/// 発行・鍵変更の署名を提出するか、再認証します。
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
        let result=db::info(
            db,
            &a.id,
            &user
                .map(|u| u.id.to_string())
                .unwrap_or_else(|| a.id.clone()),
            public,
        )?;
        Ok(message(format!("{result}\n自分の証明書は `/ca list`、プロフィールを非公開に戻すには `/info public:false`。")))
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

fn attachment_url(raw: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw).map_err(|_| "cdn")?;
    if url.scheme() != "https"
        || url.host_str() != Some("cdn.discordapp.com")
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || !(url.path().starts_with("/attachments/")
            || url.path().starts_with("/ephemeral-attachments/"))
    {
        return Err("cdn".into());
    }
    Ok(url)
}
async fn fetch(ctx: Context<'_>, att: Attachment) -> Result<Vec<u8>> {
    if ctx.guild_id().map(|g| g.get()) != Some(ctx.data().config.guild) {
        return Err("guild".into());
    }
    if !(1..=ctx.data().config.csr_max_bytes).contains(&att.size) {
        return Err("attachment".into());
    }
    let url = attachment_url(&att.url)?;
    let mut response = ctx.data().http.get(url).send().await?;
    if !response.status().is_success() {
        return Err("download".into());
    }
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
/// P-384 CSR で申請し、/verify で署名を提出します。秘密鍵は送信禁止です。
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
    if rid.is_none()
        && !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM delegates WHERE uid=?)",
            [uid],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(message(steps::preparation("ca delegate")));
    }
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
            return Ok(file(format!("申請 {id} の証明書を保存して確認してください。\n```sh\nopenssl x509 -in delegate.pem -noout -text\n```"), "delegate.pem", x.to_pem()?));
        }
        return Ok(message("失効または期限切れです。"));
    }
    Ok(message(format!("{id} / {status}\n状況確認は `/ca delegate request:{id}`。新規申請は添付の手順 5 を参照してください。")))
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
        Ok(message("失効しました。登録証明書を失効した場合は新しい鍵で `/ca issue`、別の有効な証明書があれば `/verify serial:証明書番号` を使用してください。"))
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
        let result=db::list(
            db,
            &a.id,
            &user.id.to_string(),
            page.unwrap_or(0),
            state.config.allow_public,
        )?;
        Ok(message(format!("{result}\n見つかった番号で `/ca inspect serial:番号` または `/ca download serial:番号`。")))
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
        let result = db::list(
            db,
            &a.id,
            &a.id,
            page.unwrap_or(0),
            state.config.allow_public,
        )?;
        Ok(message(format!(
            "{result}\n詳細は `/ca inspect serial:番号`、更新手順は `/ca renew`。"
        )))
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
            if rev {
                "失効済みです。詳細は添付を確認してください。"
            } else {
                "未失効です。期限とチェーンも確認するには `/ca verify serial:番号`。"
            },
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
            file("添付を保存したフォルダーで内容を確認できます。\n```sh\nopenssl x509 -inform DER -in certificate.der -noout -subject -issuer -serial -dates\n```", "certificate.der", cert.to_der()?)
        } else {
            file("添付を保存したフォルダーで内容を確認できます。\n```sh\nopenssl x509 -in certificate.pem -noout -subject -issuer -serial -dates\n```", "certificate.pem", cert.to_pem()?)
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
                "有効です。取得は `/ca download serial:番号`。"
            } else {
                "無効または検証不能です。使用を止め、`/ca inspect serial:番号` と `/ca status` を確認してください。"
            },
        ))
    })
    .await
}
/// Root CA 証明書を取得します。
#[poise::command(slash_command)]
async fn root(ctx: Context<'_>) -> Result<()> {
    execute(ctx, |_, state, _| {
        Ok(file("信頼する前に、管理者から別経路で取得した指紋と照合してください。\n```sh\nopenssl x509 -in root.pem -noout -fingerprint -sha256\n```", "root.pem", state.ca.root.to_pem()?))
    })
    .await
}
/// 中間 CA と Root CA を取得します。
#[poise::command(slash_command)]
async fn chain(ctx: Context<'_>) -> Result<()> {
    execute(ctx, |_, state, _| {
        Ok(file(
            "添付を保存したフォルダーで内容を確認できます。\n```sh\nopenssl crl2pkcs7 -nocrl -certfile chain.pem | openssl pkcs7 -print_certs -noout\n```",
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
            "添付を保存したフォルダーで内容を確認できます。\n```sh\nopenssl crl -in issuer.crl.pem -noout -text\n```",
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
            "中間 CA 有効 / {} / 期限 {}\n証明書チェーンは `/ca chain`、失効リストは `/ca crl`。",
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
        4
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

// Never echo request URLs, arguments, Discord payloads or database errors.
pub fn failure(error: &Error) -> &'static str {
    if let Some(e) = error.downcast_ref::<rusqlite::Error>() {
        return if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
            "対象が見つからないか、閲覧できません。番号と公開設定を確認してください。"
        } else {
            "データベース処理に失敗しました。管理者は DB と監査ログの書き込み権限・空き容量を確認してください。"
        };
    }
    if error.is::<reqwest::Error>() {
        return "Discord から添付を取得できません。Bot の CDN 接続を確認してください。";
    }
    if error.is::<serenity::Error>() {
        return "Discord API の処理に失敗しました。Bot の権限と接続を確認してください。";
    }
    if error.is::<openssl::error::ErrorStack>() {
        return "証明書の暗号処理に失敗しました。管理者は CA と CRL を確認してください。";
    }
    match error.to_string().as_str(){
 "guild"=>"このサーバーでは利用できません。",
 "member"|"membership"=>"サーバーへの参加情報を確認できません。サーバー内で再実行してください。",
 "attachment"|"size"|"CSR size"=>"添付サイズが不正です。空ファイルや IUB_CSR_MAX_BYTES の設定上限超過を確認してください。",
 "cdn"=>"Discord の添付 URL を確認できません。CSR をファイルとして直接添付してください。",
 "download"=>"Discord が添付の取得を拒否しました。CSR を添付し直してください。",
 "PEM"|"DER"=>"PKCS#10 CSR を読み取れません。証明書や秘密鍵ではなく、申請用の .csr（PEM または DER）を添付してください。",
 "P-384 required"=>"CSR の鍵が非対応です。利用者用 ECDSA P-384（secp384r1）鍵で作成した CSR が必要です。",
 "CSR signature"=>"CSR の署名が不正です。端末で CSR を作り直してください。",
 "ambiguous CN"|"invalid CN"=>"CSR の CN を確認してください。1 件、64文字以内で前後の空白・制御文字は使えません。",
 "days"=>"有効日数は 1〜365 の整数で指定してください。",
 "consent"=>"証明書の記載内容に同意する場合は consent を true にしてください。",
 "arguments"=>"CSR、署名、申請番号のいずれか一つを指定してください。",
 "authentication"=>"先に /verify で再認証してください。",
 "private"|"owner"|"revoke"=>"対象が非公開か、この操作を行う権限がありません。",
 _=>"処理を完了できませんでした。管理者にコマンド名をお知らせください。",
 }
}
#[test]
fn attachment_checks_and_safe_diagnostics() {
    for path in ["attachments", "ephemeral-attachments"] {
        assert!(attachment_url(&format!(
            "https://cdn.discordapp.com/{path}/1/2/x.csr?ex=123"
        ))
        .is_ok());
    }
    for url in [
        "https://cdn.discordapp.com.example.org/attachments/a",
        "http://cdn.discordapp.com/attachments/a",
        "https://cdn.discordapp.com/other/a",
    ] {
        assert!(attachment_url(url).is_err());
    }
    assert!(!failure(&"sensitive input".into()).contains("sensitive"));
    assert!(failure(&"P-384 required".into()).contains("P-384"));
}
