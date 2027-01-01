use crate::{
    ca::{self, Ca},
    db, Config, Result,
};
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Public},
    sign::Verifier,
};
use rusqlite::{params, Connection, OptionalExtension};

pub enum Outcome {
    Text(String),
    Issued(String, Vec<u8>),
}
pub struct Auth<'a> {
    pub db: &'a Connection,
    pub ca: &'a Ca,
    pub config: &'a Config,
    pub id: &'a str,
    pub name: &'a str,
}
pub(crate) struct Proof {
    cn: String,
    purpose: String,
    serial: Option<String>,
    spki: Vec<u8>,
    days: u32,
    nonce: String,
    expires: i64,
}
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}
impl Proof {
    fn message(&self, guild: u64, id: &str) -> String {
        format!(
            "IUB:v3:{guild}:{id}:{}:{}:{}:{}:{}:{}:{}",
            self.purpose,
            self.serial.as_deref().unwrap_or("-"),
            hex(&openssl::sha::sha256(&self.spki)),
            self.days,
            self.expires,
            self.nonce,
            hex(&openssl::sha::sha256(self.cn.as_bytes()))
        )
    }
    pub(crate) fn valid(key: &PKey<Public>, message: &str, sig: &str) -> Result<bool> {
        if sig.len() > 208
            || !sig.len().is_multiple_of(2)
            || !sig.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Ok(false);
        }
        let bytes = (0..sig.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&sig[i..i + 2], 16))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut v = Verifier::new(MessageDigest::sha384(), key)?;
        v.update(message.as_bytes())?;
        Ok(v.verify(&bytes)?)
    }
}
impl Auth<'_> {
    fn begin(
        &self,
        purpose: &str,
        serial: Option<&str>,
        key: &PKey<Public>,
        days: u32,
        cn: &str,
    ) -> Result<Outcome> {
        let mut nonce = [0; 32];
        openssl::rand::rand_bytes(&mut nonce)?;
        let p = Proof {
            cn: cn.to_string(),
            purpose: purpose.into(),
            serial: serial.map(str::to_owned),
            spki: key.public_key_to_der()?,
            days,
            nonce: hex(&nonce),
            expires: self.db.query_row(
                "SELECT unixepoch()+?",
                [self.config.challenge_seconds],
                |r| r.get(0),
            )?,
        };
        self.db.execute(
            "INSERT OR REPLACE INTO proofs(uid,serial,purpose,spki,days,nonce,expires,cn)
 VALUES(?,?,?,?,?,?,?,?)",
            params![self.id, serial, purpose, p.spki, days, p.nonce, p.expires, cn],
        )?;
        let msg = p.message(self.config.guild, self.id);
        Ok(Outcome::Text(format!("{}秒以内に次の1行を改行なしで対象鍵で SHA-384 署名し、/verify signature: に DER 署名の16進表記だけを送信してください。秘密鍵は送信禁止です。\n```\n{msg}\n```",self.config.challenge_seconds)))
    }
    pub fn enroll(&self, data: &[u8], old: Option<&str>, days: u32) -> Result<Outcome> {
        if data.len() > self.config.csr_max_bytes as usize || !(1..=365).contains(&days) {
            return Err("days".into());
        }
        let ca::Request { key, cn, .. } = ca::csr(data, self.name)?;
        if let Some(s) = old {
            let cert = db::active(self.db, self.ca, self.id, s)?;
            if !db::authenticated(self.db, self.ca, self.id) {
                return Err("authentication".into());
            }
            if cert.public_key()?.public_eq(&key) && self.registered_key(&key)? {
                return self.issue(&key, old, days, &cn);
            }
            return self.begin("renew", old, &key, days, &cn);
        }
        if db::authenticated(self.db, self.ca, self.id) && self.registered_key(&key)? {
            return self.issue(&key, None, days, &cn);
        }
        self.begin("issue", None, &key, days, &cn)
    }
    fn registered_key(&self, key: &PKey<Public>) -> Result<bool> {
        let s: String = self.db.query_row(
            "SELECT serial FROM registrations WHERE uid=?",
            [self.id],
            |r| r.get(0),
        )?;
        Ok(db::active(self.db, self.ca, self.id, &s)?
            .public_key()?
            .public_eq(key))
    }
    fn register(&self, s: &str) -> Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO registrations VALUES(?,?)",
            [self.id, s],
        )?;
        self.db
            .execute("DELETE FROM proofs WHERE uid=?", [self.id])?;
        Ok(())
    }
    fn issue(&self, key: &PKey<Public>, old: Option<&str>, days: u32, cn: &str) -> Result<Outcome> {
        let (serial, cert) = self.ca.issue(self.id, cn, key, days)?;
        self.db.execute(
            "INSERT INTO certificates(serial,uid,der,spki) VALUES(?,?,?,?)",
            params![serial, self.id, cert.to_der()?, key.public_key_to_der()?],
        )?;
        if let Some(s) = old {
            if self.config.revoke_on_renew {
                db::revoke(self.db, self.id, s, false)?;
            }
        }
        self.register(&serial)?;
        db::audit(
            self.db,
            self.id,
            if old.is_some() { "renew" } else { "issue" },
            &serial,
        )?;
        Ok(Outcome::Issued(serial, cert.to_pem()?))
    }
    fn failed(&self) -> Result<Outcome> {
        db::audit(self.db, self.id, "auth_failed", "proof")?;
        Ok(Outcome::Text(
            "認証できませんでした。申請または再認証をやり直してください。".into(),
        ))
    }
    pub fn verify(&self, serial: Option<&str>, signature: Option<&str>) -> Result<Outcome> {
        let Some(sig) = signature else {
            let registered = self
                .db
                .query_row(
                    "SELECT serial FROM registrations WHERE uid=?",
                    [self.id],
                    |r| r.get::<_, String>(0),
                )
                .optional()?;
            let Some(s) = serial.or(registered.as_deref()) else {
                return Ok(Outcome::Text(
                    "初回は /ca issue、再認証は /verify serial:証明書番号 を使用してください。"
                        .into(),
                ));
            };
            let Ok(cert) = db::active(self.db, self.ca, self.id, s) else {
                return self.failed();
            };
            return self.begin("reauth", Some(s), &cert.public_key()?, 0, "");
        };
        let proof = self
            .db
            .query_row(
                "DELETE FROM proofs WHERE uid=?
 RETURNING purpose,serial,spki,days,nonce,expires,expires>unixepoch(),cn",
                [self.id],
                |r| {
                    Ok((
                        Proof {
                            cn: r.get(7)?,
                            purpose: r.get(0)?,
                            serial: r.get(1)?,
                            spki: r.get(2)?,
                            days: r.get(3)?,
                            nonce: r.get(4)?,
                            expires: r.get(5)?,
                        },
                        r.get::<_, bool>(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((p, true)) = proof else {
            return self.failed();
        };
        let key = PKey::public_key_from_der(&p.spki)?;
        if (serial.is_some() && serial != p.serial.as_deref())
            || !Proof::valid(&key, &p.message(self.config.guild, self.id), sig).unwrap_or(false)
        {
            return self.failed();
        }
        // Preserve consumption if signing or a subsequent database write fails.
        self.db.execute_batch("SAVEPOINT finish_proof")?;
        match self.finish(&p, &key) {
            Ok(outcome) => {
                self.db.execute_batch("RELEASE finish_proof")?;
                Ok(outcome)
            }
            Err(_) => {
                self.db
                    .execute_batch("ROLLBACK TO finish_proof; RELEASE finish_proof")?;
                self.failed()
            }
        }
    }
    fn finish(&self, p: &Proof, key: &PKey<Public>) -> Result<Outcome> {
        let result = match (p.purpose.as_str(), p.serial.as_deref()) {
            ("issue", None) => self.issue(key, None, p.days, &p.cn)?,
            ("renew", Some(s))
                if db::authenticated(self.db, self.ca, self.id)
                    && db::active(self.db, self.ca, self.id, s).is_ok() =>
            {
                self.issue(key, Some(s), p.days, &p.cn)?
            }
            ("reauth", Some(s))
                if db::active(self.db, self.ca, self.id, s)
                    .and_then(|cert| Ok(cert.public_key()?.public_eq(key)))
                    .unwrap_or(false) =>
            {
                self.register(s)?;
                Outcome::Text("再認証しました。".into())
            }
            _ => return self.failed(),
        };
        db::audit(self.db, self.id, "auth_ok", &p.purpose)?;
        Ok(result)
    }
}
