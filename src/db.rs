use crate::{ca::Ca, Config, Result};
use openssl::{nid::Nid, x509::X509};
use rusqlite::{params, Connection, OptionalExtension};

pub fn audit(db: &Connection, actor: &str, action: &str, target: &str) -> Result<()> {
    db.execute(
        "INSERT INTO audit(actor,action,target) VALUES(?,?,?)",
        [actor, action, target],
    )?;
    Ok(())
}
pub fn open(c: &Config, ca: &Ca, raw: &[u8]) -> Result<Connection> {
    let mut db = Connection::open(&c.database)?;
    db.execute_batch(include_str!("schema.sql"))?;
    db.execute("ATTACH DATABASE ? AS history", [&c.audit_log])
        .map_err(|_| "監査 DB を開けません")?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS history.records(
        id INTEGER PRIMARY KEY,time INTEGER,actor TEXT,action TEXT,target TEXT);
        CREATE TABLE IF NOT EXISTS history.source(binding TEXT PRIMARY KEY);
        CREATE TEMP TRIGGER mirror_audit AFTER INSERT ON main.audit
        BEGIN INSERT INTO records VALUES(NEW.id,NEW.time,NEW.actor,NEW.action,NEW.target); END;",
    )?;

    let tx = db.transaction()?;
    let binding = format!(
        "{}:{:?}",
        c.guild,
        openssl::sha::sha256(&ca.issuer.to_der()?)
    );
    tx.execute(
        "INSERT OR IGNORE INTO settings VALUES('binding',?)",
        [&binding],
    )?;
    if !tx.query_row(
        "SELECT value=? FROM settings WHERE key='binding'",
        [binding],
        |r| r.get::<_, bool>(0),
    )? {
        return Err("database binding".into());
    }
    tx.execute(
        "INSERT OR IGNORE INTO history.source SELECT value FROM settings WHERE key='binding'",
        [],
    )?;
    if tx.query_row("SELECT count(*) FROM history.source", [], |r| {
        r.get::<_, i64>(0)
    })? != 1
    {
        return Err("監査 DB の Guild または発行 CA が異なります".into());
    }
    tx.execute_batch("INSERT OR IGNORE INTO history.records SELECT * FROM main.audit;")?;
    migrate_auth(&tx)?;
    migrate_keys(&tx, ca)?;
    if !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('proofs') WHERE name='cn')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        tx.execute_batch(
            "DELETE FROM proofs; ALTER TABLE proofs ADD COLUMN cn TEXT NOT NULL DEFAULT '';",
        )?;
    }
    let hash = format!("{:?}", openssl::sha::sha256(raw));
    if tx.execute(
        "INSERT INTO settings VALUES('config',?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE value<>excluded.value",
        [&hash],
    )? > 0
    {
        audit(&tx, "system", "config", &hash)?;
        tx.execute_batch("DELETE FROM proofs; DELETE FROM delegate_proofs;")?;
    }
    tx.commit()?;
    Ok(db)
}
// Normalize curve points so compressed and uncompressed encodings compare equal.
pub fn fingerprint(key: &openssl::pkey::PKeyRef<openssl::pkey::Public>) -> Result<[u8; 32]> {
    let ec = key.ec_key()?;
    let mut ctx = openssl::bn::BigNumContext::new()?;
    let point = ec.public_key().to_bytes(
        ec.group(),
        openssl::ec::PointConversionForm::UNCOMPRESSED,
        &mut ctx,
    )?;
    Ok(openssl::sha::sha256(&point))
}
fn migrate_keys(db: &Connection, ca: &Ca) -> Result<()> {
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM settings WHERE key='key_history_v1')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(());
    }
    // Retire old issuance challenges without interrupting reauthentication.
    db.execute("DELETE FROM proofs WHERE purpose!='reauth'", [])?;
    for cert in [&ca.root, &ca.issuer] {
        let key = cert.public_key()?;
        if key.id() == openssl::pkey::Id::EC {
            reserve(db, &key)?;
        }
    }
    let mut requests = db.prepare("SELECT request FROM delegates")?;
    for data in requests.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let key = openssl::x509::X509Req::from_der(&data?)?.public_key()?;
        reserve(db, &key)?;
    }
    let mut certs = db.prepare("SELECT uid,serial,spki FROM certificates ORDER BY rowid")?;
    let mut rows = certs.query([])?;
    while let Some(row) = rows.next()? {
        let key = openssl::pkey::PKey::public_key_from_der(row.get_ref(2)?.as_blob()?)?;
        // Legacy keys shared by multiple owners stay blocked.
        db.execute(
            "INSERT INTO key_history VALUES(?,?,?)
 ON CONFLICT(fingerprint) DO UPDATE SET
 uid=CASE WHEN uid=excluded.uid THEN uid END,
 serial=CASE WHEN uid=excluded.uid THEN excluded.serial END",
            params![
                fingerprint(&key)?,
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?
            ],
        )?;
    }
    db.execute("INSERT INTO settings VALUES('key_history_v1','1')", [])?;
    Ok(())
}
type PublicKey = openssl::pkey::PKeyRef<openssl::pkey::Public>;
pub fn reserve(db: &Connection, key: &PublicKey) -> Result<bool> {
    Ok(db.execute(
        "INSERT INTO key_history(fingerprint) VALUES(?) ON CONFLICT DO NOTHING",
        [fingerprint(key)?],
    )? == 1)
}
pub fn available(db: &Connection, key: &PublicKey, id: &str, old: Option<&str>) -> Result<bool> {
    let row = db
        .query_row(
            "SELECT coalesce(uid=? AND serial=?,0) FROM key_history WHERE fingerprint=?",
            params![id, old, fingerprint(key)?],
            |r| r.get::<_, bool>(0),
        )
        .optional()?;
    Ok(row.unwrap_or(true))
}
pub fn record_key(
    db: &Connection,
    key: &PublicKey,
    uid: &str,
    serial: &str,
    old: Option<&str>,
) -> Result<()> {
    if db.execute(
        "INSERT INTO key_history VALUES(?,?,?)
 ON CONFLICT(fingerprint) DO UPDATE SET serial=excluded.serial
 WHERE uid=excluded.uid AND serial=?",
        params![fingerprint(key)?, uid, serial, old],
    )? != 1
    {
        return Err("duplicate key".into());
    }
    Ok(())
}
fn migrate_auth(tx: &Connection) -> Result<()> {
    if tx.table_exists(None, "sessions")? {
        tx.execute_batch(
            "INSERT OR IGNORE INTO registrations(uid,serial)
            SELECT uid,serial FROM sessions WHERE expires>unixepoch() AND serial IS NOT NULL;
            DROP TABLE sessions; DROP TABLE IF EXISTS challenges;",
        )?;
        audit(tx, "system", "auth_migration", "registrations")?;
    }
    Ok(())
}
pub fn track(db: &Connection, id: &str, level: &str) -> Result<()> {
    if db.execute(
        "INSERT INTO roles VALUES(?,?)
            ON CONFLICT(uid) DO UPDATE SET level=excluded.level WHERE level<>excluded.level",
        [id, level],
    )? > 0
    {
        audit(db, "discord", "role", &format!("{id} {level}"))?;
    }
    Ok(())
}
pub fn active(db: &Connection, ca: &Ca, id: &str, s: &str) -> Result<X509> {
    let der: Vec<u8> = db.query_row(
        "SELECT der FROM certificates WHERE uid=? AND serial=? AND revoked IS NULL",
        [id, s],
        |r| r.get(0),
    )?;
    let cert = X509::from_der(&der)?;
    let mut uid = cert.subject_name().entries_by_nid(Nid::USERID);
    if uid.next().ok_or("uid")?.data().as_slice() != id.as_bytes()
        || uid.next().is_some()
        || cert.serial_number().to_bn()?.to_hex_str()?.to_string() != s
    {
        return Err("binding".into());
    }
    ca.validate(Some(&cert))?;
    Ok(cert)
}
pub fn authenticated(db: &Connection, ca: &Ca, id: &str) -> bool {
    let s = db.query_row("SELECT serial FROM registrations WHERE uid=?", [id], |r| {
        r.get::<_, String>(0)
    });
    s.is_ok_and(|s| active(db, ca, id, &s).is_ok())
}
pub fn revoke(db: &Connection, actor: &str, s: &str, admin: bool) -> Result<()> {
    if db.execute(
        "UPDATE certificates SET revoked=unixepoch()
            WHERE serial=? AND revoked IS NULL AND (uid=? OR ?)",
        params![s, actor, admin],
    )? != 1
    {
        return Err("revoke".into());
    }
    db.execute("DELETE FROM registrations WHERE serial=?", [s])?;
    db.execute("DELETE FROM proofs WHERE serial=?", [s])?;
    audit(db, actor, "revoke", s)
}
pub fn visible(db: &Connection, id: &str, s: &str, allow: bool) -> Result<(X509, bool)> {
    let (der, revoked) = db.query_row(
        "SELECT der,revoked IS NOT NULL FROM certificates WHERE serial=? AND (uid=? OR (public=1 AND ?))",
        params![s,id,allow],
        |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?)),
    )?;
    Ok((X509::from_der(&der)?, revoked))
}
pub fn list(db: &Connection, id: &str, target: &str, page: u32, allow: bool) -> Result<String> {
    let mut q = db.prepare(
        "SELECT serial,revoked IS NOT NULL FROM certificates
            WHERE uid=? AND (uid=? OR (public=1 AND ?))
            ORDER BY issued DESC,rowid DESC LIMIT 20 OFFSET ?",
    )?;
    let rows = q
        .query_map(params![target, id, allow, i64::from(page) * 20], |r| {
            Ok(format!(
                "{} {}",
                r.get::<_, String>(0)?,
                if r.get::<_, bool>(1)? {
                    "失効"
                } else {
                    "未失効"
                }
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(if rows.is_empty() {
        "該当なし".into()
    } else {
        rows.join("\n")
    })
}
pub fn info(db: &Connection, id: &str, target: &str, share: Option<bool>) -> Result<String> {
    if let Some(value) = share {
        if id != target {
            return Err("owner".into());
        }
        db.execute(
            "INSERT OR REPLACE INTO parameters VALUES(?,'profile',?)",
            [id, if value { "yes" } else { "no" }],
        )?;
        audit(db, id, "profile", if value { "public" } else { "private" })?;
    }
    let public = db
        .query_row(
            "SELECT value='yes' FROM parameters WHERE uid=? AND key='profile'",
            [target],
            |r| r.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false);
    if !public && id != target {
        return Err("private".into());
    }
    let name: String = db.query_row("SELECT name FROM users WHERE id=?", [target], |r| r.get(0))?;
    Ok(format!(
        "{name} / UID {target} / {}",
        if public { "公開" } else { "非公開" }
    ))
}

pub fn leave(db: &Connection, id: &str) -> Result<()> {
    for sql in [
        "DELETE FROM registrations WHERE uid=?",
        "DELETE FROM proofs WHERE uid=?",
        "DELETE FROM membership WHERE uid=?",
    ] {
        db.execute(sql, [id])?;
    }
    crate::delegate::lost(db, id)?;
    audit(db, "discord", "membership_end", id)
}
pub fn membership(db: &Connection, id: &str, joined: &str) -> Result<()> {
    let previous: Option<String> = db
        .query_row("SELECT joined FROM membership WHERE uid=?", [id], |r| {
            r.get(0)
        })
        .optional()?;
    if previous.as_deref().is_some_and(|old| old != joined) {
        leave(db, id)?;
    }
    db.execute("INSERT OR IGNORE INTO membership VALUES(?,?)", [id, joined])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn migrate_once() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(include_str!("schema.sql"))?;
        db.execute_batch("INSERT INTO users VALUES('1','user'),('2','other');
        INSERT INTO certificates(serial,uid,der,spki) VALUES('AB','1',X'00',X'00'),('CD','2',X'00',X'00');
        CREATE TABLE sessions(uid TEXT,serial TEXT,expires INTEGER);
        CREATE TABLE challenges(uid TEXT);
        INSERT INTO sessions VALUES('1','AB',unixepoch()+60),('2','CD',0);")?;
        migrate_auth(&db)?;
        migrate_auth(&db)?;
        assert!(!db.table_exists(None, "challenges")?);
        assert_eq!(
            db.query_row("SELECT group_concat(serial) FROM registrations", [], |r| {
                r.get::<_, String>(0)
            })?,
            "AB"
        );
        Ok(())
    }
    #[test]
    fn consent_and_revocation() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(include_str!("schema.sql"))?;
        db.execute_batch("INSERT INTO users VALUES('1','user');INSERT INTO certificates(serial,uid,der,spki) VALUES('AB','1',X'00',X'00');")?;
        assert!(info(&db, "2", "1", None).is_err());
        assert!(info(&db, "2", "1", Some(true)).is_err());
        info(&db, "1", "1", Some(true))?;
        assert!(info(&db, "2", "1", None)?.contains("user"));
        assert_eq!(list(&db, "2", "1", 0, true)?, "該当なし");
        assert!(list(&db, "1", "1", 0, true)?.contains("AB"));
        db.execute("UPDATE certificates SET public=1", [])?;
        assert!(list(&db, "2", "1", 0, true)?.contains("AB"));
        assert_eq!(list(&db, "2", "1", 0, false)?, "該当なし");
        assert!(revoke(&db, "2", "AB", false).is_err());
        revoke(&db, "1", "AB", false)?;
        assert!(revoke(&db, "1", "AB", false).is_err());
        Ok(())
    }
}
