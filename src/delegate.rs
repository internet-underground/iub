//! Root-signed certificates only. No signing keys are used by this module.
use crate::{
    auth::{hex, valid},
    ca::{self, Ca},
    db, permissions, Config, Data, Result,
};
use openssl::{
    asn1::Asn1Time,
    nid::Nid,
    sha::sha256,
    x509::{CrlStatus, X509KeyUsage, X509},
};
use rusqlite::{params, Connection, OptionalExtension};
use serenity::all::{GuildId, Http, UserId};
use std::{fs, path::Path, sync::Arc, time::Duration};

pub fn begin(db: &Connection, c: &Config, id: &str, display: &str, data: &[u8]) -> Result<String> {
    if data.len() > c.csr_max_bytes as usize {
        return Err("CSR size".into());
    }
    let req = ca::csr(data, display)?;
    if !db::available(db, &req.key, id, None)? {
        return Ok(crate::auth::DUPLICATE.into());
    }
    let mut nonce = [0; 32];
    openssl::rand::rand_bytes(&mut nonce)?;
    let expires: i64 = db.query_row("SELECT unixepoch()+?", [c.challenge_seconds], |r| r.get(0))?;
    let msg = format!(
        "IUB:delegate:{}:{id}:{}:{}:{expires}:{}",
        c.guild,
        hex(&sha256(&req.der)),
        hex(&sha256(req.cn.as_bytes())),
        hex(&nonce)
    );
    db.execute(
        "INSERT OR REPLACE INTO delegate_proofs VALUES(?,?,?,?,?)",
        params![id, req.der, req.cn, msg, expires],
    )?;
    db::audit(db, id, "delegate_start", id)?;
    crate::auth::instructions(&msg, c.challenge_seconds, true)
}
pub fn submit(db: &Connection, id: &str, sig: &str) -> Result<String> {
    let proof = db
        .query_row(
            "DELETE FROM delegate_proofs WHERE uid=?
 RETURNING request,cn,message,expires>unixepoch()",
            [id],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, bool>(3)?,
                ))
            },
        )
        .optional()?;
    if let Some((request, cn, msg, true)) = proof {
        let req = ca::csr(&request, &cn)?;
        if req.cn == cn && valid(&req.key, &msg, sig).unwrap_or(false) {
            if !db::reserve(db, &req.key)? {
                return Ok(crate::auth::DUPLICATE.into());
            }
            let rid = hex(&sha256(msg.as_bytes()));
            db.execute(
                "INSERT INTO delegates(id,uid,cn,request,message,signature,status)
 VALUES(?,?,?,?,?,?,'pending')",
                params![rid, id, cn, request, msg, sig],
            )?;
            db::audit(db, id, "delegate_pending", &rid)?;
            return Ok(format!("Root CA 管理者の承認待ちです。承認後は `/ca delegate request:{rid}` で取得してください。"));
        }
    }
    db::audit(db, id, "delegate_proof_failed", id)?;
    Ok("署名を確認できません。`/ca delegate csr:request.csr consent:true` からやり直してください。".into())
}
pub fn lost(db: &Connection, id: &str) -> Result<()> {
    db.execute("DELETE FROM delegate_proofs WHERE uid=?", [id])?;
    if db.execute(
 "UPDATE delegates SET status=CASE status WHEN 'issued' THEN 'revoke_pending' ELSE 'cancelled' END
 WHERE uid=? AND status IN ('issued','pending')",
 [id],
 )? > 0 {
 db::audit(db,"discord","delegate_privilege_lost",id)?;
 }
    Ok(())
}
fn subject(cert: &X509, nid: Nid) -> Result<String> {
    let mut values = cert.subject_name().entries_by_nid(nid);
    let value = values
        .next()
        .ok_or("missing attribute")?
        .data()
        .to_string()?;
    if values.next().is_some() {
        return Err("ambiguous attribute".into());
    }
    Ok(value)
}
fn validate(ca: &Ca, cert: &X509, uid: &str, cn: &str, request: &[u8]) -> Result<()> {
    let now = Asn1Time::days_from_now(0)?;
    let key = ca::csr(request, cn)?.key;
    if !ca::is_ca(cert)
        || cert.version() != 2
        || cert.pathlen() != Some(1)
        || cert.key_usage() != Some(X509KeyUsage::KEY_CERT_SIGN | X509KeyUsage::CRL_SIGN)
        || cert.subject_name().entries().count() != 2
        || subject(cert, Nid::COMMONNAME)? != cn
        || subject(cert, Nid::USERID)? != uid
        || !cert.public_key()?.public_eq(&key)
        || cert.issuer_name().to_der()? != ca.root.subject_name().to_der()?
        || !cert.verify(&*ca.root.public_key()?)?
        || cert.not_before() > &*now
        || cert.not_after() <= &*now
        || cert.not_after() > ca.root.not_after()
        || ca.root.pathlen().is_some_and(|n| n < 2)
    {
        return Err("invalid delegated CA".into());
    }
    Ok(())
}
fn publish(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    fs::write(&tmp, data)?;
    fs::rename(tmp, dir.join(name))?;
    Ok(())
}
fn sync_one(db: &Connection, ca: &Ca, dir: &Path, rid: &str, authorized: bool) -> Result<()> {
    let (uid, cn, request, msg, sig, mut status, mut der) = db.query_row(
        "SELECT uid,cn,request,message,signature,status,cert FROM delegates WHERE id=?",
        [rid],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<Vec<u8>>>(6)?,
            ))
        },
    )?;
    if rid.len() != 64 || !rid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("request id".into());
    }
    let incoming = dir.join(format!("{rid}.pem"));
    let pending = format!("{rid}.json");
    if der.is_none() && incoming.try_exists()? {
        if dir.join(&pending).try_exists()? {
            fs::remove_file(dir.join(&pending))?;
        }
        let cert = X509::from_pem(&fs::read(incoming)?)?;
        validate(ca, &cert, &uid, &cn, &request)?;
        let serial = cert.serial_number().to_bn()?.to_hex_str()?.to_string();
        status = if status == "pending" && authorized && db::authenticated(db, ca, &uid) {
            "issued"
        } else {
            "revoke_pending"
        }
        .into();
        der = Some(cert.to_der()?);
        db.execute(
            "UPDATE delegates SET status=?,serial=?,cert=? WHERE id=?",
            params![status, serial, der, rid],
        )?;
        db::audit(db, "root", "delegate_import", rid)?;
    }
    if status == "pending" && authorized && db::authenticated(db, ca, &uid) {
        let now: i64 = db.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
        let document = serde_json::json!({"uid":uid,"cn":cn,"request":hex(&request),"message":msg,"signature":sig,"checked":now,"id":rid});
        publish(dir, &pending, &serde_json::to_vec_pretty(&document)?)?;
    } else if dir.join(&pending).try_exists()? {
        fs::remove_file(dir.join(&pending))?;
    }
    if let Some(bytes) = der {
        let cert = X509::from_der(&bytes)?;
        let revoke = format!("{rid}.revoke.pem");
        if status == "revoke_pending" {
            publish(dir, &revoke, &cert.to_pem()?)?;
        }
        if matches!(ca.root_list()?.get_by_cert(&cert), CrlStatus::Revoked(_)) {
            db.execute("UPDATE delegates SET status='revoked' WHERE id=?", [rid])?;
            db::audit(db, "root", "delegate_revoked", rid)?;
            if dir.join(&revoke).try_exists()? {
                fs::remove_file(dir.join(revoke))?;
            }
        }
    }
    Ok(())
}
async fn current(http: &Http, c: &Config, uid: &str) -> Result<bool> {
    let guild = GuildId::new(c.guild);
    let user = UserId::new(uid.parse()?);
    let member = match http.get_member(guild, user).await {
        Ok(m) => m,
        Err(serenity::Error::Http(e)) if e.status_code().is_some_and(|s| s.as_u16() == 404) => {
            return Ok(false)
        }
        Err(e) => return Err(e.into()),
    };
    let server = http.get_guild(guild).await?;
    let granted = server.member_permissions(&member).administrator();
    Ok(permissions::administrator(
        permissions::role(c, &member.roles, granted),
        server.owner_id == user,
        granted,
    ))
}
async fn sync(data: &Data, http: &Http, dir: &Path) -> Result<()> {
    let rows = {
        let db = data.db.lock().map_err(|_| "db")?;
        let mut q = db.prepare("SELECT id,uid,status FROM delegates WHERE status!='revoked'")?;
        let rows = q
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    for (rid, uid, status) in rows {
        let active = matches!(status.as_str(), "issued" | "pending");
        let allowed = if active {
            current(http, &data.config, &uid).await.ok()
        } else {
            Some(false)
        };
        let mut db = data.db.lock().map_err(|_| "db")?;
        if active && allowed == Some(false) {
            let tx = db.transaction()?;
            lost(&tx, &uid)?;
            tx.commit()?;
        }
        let tx = db.transaction()?;
        if allowed.is_none() {
            eprintln!("中間 CA のロール確認失敗 {rid}");
            let path = dir.join(format!("{rid}.json"));
            if path.try_exists()? {
                fs::remove_file(path)?;
            }
            continue;
        }
        match sync_one(&tx, &data.ca, dir, &rid, allowed == Some(true)) {
            Ok(()) => tx.commit()?,
            Err(_) => eprintln!("中間 CA 申請の同期失敗 {rid}"),
        }
    }
    Ok(())
}
pub async fn monitor(data: Data, http: Arc<Http>) {
    let Some(dir) = &data.config.delegation_dir else {
        return;
    };
    loop {
        if sync(&data, &http, dir).await.is_err() {
            eprintln!("中間 CA 管理ディレクトリと DB を確認してください。")
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

#[cfg(test)]
pub fn test_exchange(db: &Connection, ca: &Ca, dir: &Path) -> Result<()> {
    let id: String = db.query_row("SELECT id FROM delegates", [], |r| r.get(0))?;
    let status = || {
        db.query_row("SELECT status FROM delegates", [], |r| {
            r.get::<_, String>(0)
        })
    };
    let run = |action: &str, args: &[&str]| -> Result<bool> {
        Ok(std::process::Command::new(std::env::var("IUB_TEST_ADMIN")?)
            .current_dir(dir)
            .env("IUB_ROOT_KEY", std::env::var("IUB_TEST_ROOT")?)
            .args([action, &id])
            .args(args)
            .status()?
            .success())
    };
    sync_one(db, ca, dir, &id, true)?;
    assert_eq!(status()?, "pending");
    assert!(!run("approve", &["100", "999", "1"])?);
    assert!(run("approve", &["100", "42", "1"])?);
    fs::copy(
        dir.join(format!("approved/{id}/certificate.pem")),
        dir.join(format!("{id}.pem")),
    )?;
    sync_one(db, ca, dir, &id, true)?;
    assert_eq!(status()?, "issued");
    lost(db, "42")?;
    sync_one(db, ca, dir, &id, false)?;
    assert_eq!(status()?, "revoke_pending");
    assert!(run("revoke", &[])?);
    fs::copy(dir.join("root.crl.next"), dir.join("root.crl"))?;
    sync_one(db, ca, dir, &id, false)?;
    assert_eq!(status()?, "revoked");
    Ok(())
}
