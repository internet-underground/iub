use crate::{ca::Ca, config::Level, db, Config, Data, Result, State};
use rusqlite::Connection;
use serenity::all::{GuildId, Http, Role, RoleId};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

fn parent(path: &Path) -> Result<&Path> {
    if path.file_name().is_none() {
        return Err("ファイル名がありません".into());
    }
    Ok(path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new(".")))
}
fn directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .map_err(|e| format!("保存ディレクトリを作成できません ({})", e.kind()).into())
}
fn resolved(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return Ok(path.canonicalize()?);
    }
    Ok(parent(path)?
        .canonicalize()?
        .join(path.file_name().ok_or("ファイル名がありません")?))
}
pub fn prepare(c: &Config) -> Result<()> {
    for name in [&c.database, &c.audit_log, &c.root_crl, &c.issuer_crl] {
        if name == ":memory:" || name.starts_with("file:") {
            return Err("永続ファイルのパスを指定してください".into());
        }
        directory(parent(Path::new(name))?)?;
    }
    if let Some(dir) = &c.delegation_dir {
        directory(dir)?;
    }
    let mut paths = HashSet::new();
    #[cfg(unix)]
    let mut files = HashSet::new();
    for (name, value) in [
        ("IUB_ROOT_CA_CERT", &c.root),
        ("IUB_ISSUER_CERT", &c.issuer),
        ("IUB_ISSUER_KEY", &c.key),
        ("IUB_ROOT_CRL", &c.root_crl),
        ("IUB_DATABASE", &c.database),
        ("IUB_AUDIT_LOG", &c.audit_log),
        ("IUB_ISSUER_CRL", &c.issuer_crl),
    ] {
        let p = Path::new(value);
        if (p.exists() && !p.is_file()) || (!p.exists() && p.is_symlink()) {
            return Err(format!("{name} は通常ファイルを指定してください").into());
        }
        if matches!(
            name,
            "IUB_ROOT_CA_CERT" | "IUB_ISSUER_CERT" | "IUB_ISSUER_KEY" | "IUB_ROOT_CRL"
        ) && !p.is_file()
        {
            return Err(format!("{name} が存在しないか読み取れません").into());
        }
        #[cfg(unix)]
        if p.is_file() {
            use std::os::unix::fs::MetadataExt;
            let meta = p.metadata()?;
            if !files.insert((meta.dev(), meta.ino())) {
                return Err(format!("{name} が他のファイルと同一です").into());
            }
        }
        let path = resolved(p).map_err(|_| format!("{name} のパスを確認できません"))?;
        if !paths.insert(path) {
            return Err(format!("{name} が別の入出力先と重複しています").into());
        }
    }
    Ok(())
}
fn guild_config(c: &Config, guild: u64, owner: u64, roles: &HashMap<RoleId, Role>) -> Result<()> {
    if guild != c.guild || c.owner.is_some_and(|expected| owner != expected) {
        return Err("対象 Guild または DISCORD_OWNER_ID が Discord と一致しません".into());
    }
    for (id, label) in [
        (c.administrator, "Administrator"),
        (c.moderator, "Moderator"),
    ] {
        let Some(id) = id else { continue };
        let role = roles
            .get(&RoleId::new(id))
            .ok_or_else(|| format!("{label} ロールが対象 Guild にありません"))?;
        if role.managed {
            return Err("連携サービス管理ロールは指定できません".into());
        }
        if Some(id) == c.administrator && !role.permissions.administrator() {
            return Err("指定した Administrator ロールに Administrator 権限がありません".into());
        }
    }
    Ok(())
}
pub async fn discord(http: &Http, c: &Config) -> Result<u64> {
    let user = http
        .get_current_user()
        .await
        .map_err(|_| "Discord Bot 認証失敗。DISCORD_TOKEN と REST 接続を確認してください")?;
    if !user.bot {
        return Err("Bot アカウントが必要です".into());
    }
    let guild=http.get_guild(GuildId::new(c.guild)).await.map_err(|_|{
        "対象 Guild を取得できません。DISCORD_GUILD_ID、Bot の参加状況と REST 接続を確認してください"
    })?;
    guild_config(c, guild.id.get(), guild.owner_id.get(), &guild.roles)?;
    Ok(guild.owner_id.get())
}
pub fn make_crl(db: &Connection, ca: &Ca, actor: &str) -> Result<Vec<u8>> {
    db::audit(db, actor, "crl", "issuer")?;
    let number = db.last_insert_rowid();
    let mut q = db.prepare("SELECT serial,revoked FROM certificates WHERE revoked IS NOT NULL")?;
    let entries = q
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    ca.crl(number, entries)
}
pub fn publish_crl(state: &State) -> Result<()> {
    let path = Path::new(&state.config.issuer_crl);
    if path.is_symlink() {
        return Err("IUB_ISSUER_CRL にシンボリックリンクは使用できません".into());
    }
    if path.exists() {
        let old = openssl::x509::X509Crl::from_pem(&fs::read(path)?)
            .map_err(|_| "出力先に既存の CRL 以外のファイルがあります")?;
        if !old.verify(&*state.ca.issuer.public_key()?)? {
            return Err("既存の出力 CRL はこの中間 CA の署名ではありません".into());
        }
    }
    if state.config.level >= Level::Warn {
        let now = openssl::asn1::Asn1Time::days_from_now(0)?;
        if let Some(next) = state.ca.root_list()?.next_update() {
            let remaining = now.diff(next)?;
            if i64::from(remaining.days) * 86400 + i64::from(remaining.secs)
                <= state.config.crl_refresh as i64
            {
                eprintln!("次回 CRL 更新までに Root CRL の期限が切れます。")
            }
        }
    }
    let mut db = state.db.lock().map_err(|_| "DB lock")?;
    let tx = db.transaction()?;
    let bytes = make_crl(&tx, &state.ca, "system")?;
    tx.commit()?;
    let tmp = parent(path)?.join(format!(".iub-crl-{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)?;
    let result = (|| -> Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
pub async fn refresh(data: Data) {
    loop {
        tokio::time::sleep(Duration::from_secs(data.config.crl_refresh)).await;
        let state = data.clone();
        match tokio::task::spawn_blocking(move || publish_crl(&state)).await {
            Ok(Ok(())) => {
                if data.config.level >= Level::Info {
                    eprintln!("Bot 中間 CA の CRL を更新しました。")
                }
            }
            _ => eprintln!("CRL 更新失敗。Root CRL、CA 期限、DB、出力先を確認してください。"),
        }
    }
}

#[test]
fn guild_and_roles() {
    use serenity::all::Permissions;
    let mut c = Config::fixture();
    let mut roles = HashMap::new();
    let mut admin = Role::default();
    admin.id = RoleId::new(c.administrator.unwrap());
    admin.permissions = Permissions::ADMINISTRATOR;
    roles.insert(admin.id, admin);
    assert!(guild_config(&c, c.guild, c.owner.unwrap(), &roles).is_err());
    let mut moderator = Role::default();
    moderator.id = RoleId::new(c.moderator.unwrap());
    roles.insert(moderator.id, moderator);
    assert!(guild_config(&c, c.guild, c.owner.unwrap(), &roles).is_ok());
    assert!(guild_config(&c, c.guild, 999, &roles).is_err());
    assert!(guild_config(&c, 999, c.owner.unwrap(), &roles).is_err());
    roles
        .get_mut(&RoleId::new(c.administrator.unwrap()))
        .unwrap()
        .permissions = Permissions::empty();
    assert!(guild_config(&c, c.guild, c.owner.unwrap(), &roles).is_err());

    c.administrator = None;
    c.moderator = None;
    c.owner = None;
    assert!(guild_config(&c, c.guild, 999, &HashMap::new()).is_ok());
    assert!(guild_config(&c, 999, 999, &HashMap::new()).is_err());
}
