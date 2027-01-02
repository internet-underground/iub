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
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}
pub const DUPLICATE:&str="この公開鍵は使用済みです。新規申請には別の鍵で作った CSR が必要です。自分の有効な証明書を更新する場合は /ca renew、再認証は /verify を使ってください。";

pub fn instructions(msg: &str, seconds: u32, delegate: bool) -> Result<String> {
    // Only the protocol's generated ASCII fields may enter the quoted shell literal.
    if !msg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-'))
    {
        return Err("challenge format".into());
    }
    let command = if delegate { "/ca delegate" } else { "/verify" };
    let limit = if seconds.is_multiple_of(60) {
        format!("{}分", seconds / 60)
    } else {
        format!("{seconds}秒")
    };
    Ok(format!(
        r#"**鍵の確認（{limit}以内・1回限り）**
Mac で鍵ファイルを使う場合
1. 下のコマンドを丸ごとコピーして「ターミナル」に貼り付け、Enter。
2. CSR を作ったときの**自分の秘密鍵ファイル**を選択。署名だけがコピーされます。
```sh
( set -o pipefail; k=$(osascript -e 'POSIX path of (choose file with prompt "CSR に対応する利用者用の秘密鍵を選択")') && s=$(printf %s '{msg}' | openssl dgst -sha384 -sign "$k" | xxd -p -c 256) && test -n "$s" && printf %s "$s" | pbcopy && echo '署名をコピーしました' )
```
3. 「署名をコピーしました」と出たら Discord で `{command}` の **signature** 欄に ⌘V で貼り付けて送信。他の欄は空で OK です。
秘密鍵・PIN は送信禁止です。Bot の issuer.key は使わないでください。

別の端末やハードウェア鍵では、次の1行を改行なしで SHA-384 署名し、DER 署名を16進数で提出します。
```
{msg}
```"#
    ))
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
impl Auth<'_> {
    fn message(&self, serial: &str, spki: &[u8], expires: i64, nonce: &str) -> String {
        format!(
            "IUB:v3:{}:{}:reauth:{}:{}:0:{}:{}:{}",
            self.config.guild,
            self.id,
            serial,
            hex(&openssl::sha::sha256(spki)),
            expires,
            nonce,
            hex(&openssl::sha::sha256(b""))
        )
    }
    fn begin(&self, serial: &str, key: &PKey<Public>) -> Result<Outcome> {
        let mut nonce = [0; 32];
        openssl::rand::rand_bytes(&mut nonce)?;
        let spki = key.public_key_to_der()?;
        let nonce = hex(&nonce);
        let expires = self.db.query_row(
            "SELECT unixepoch()+?",
            [self.config.challenge_seconds],
            |r| r.get(0),
        )?;
        self.db.execute(
            "INSERT OR REPLACE INTO proofs(uid,serial,purpose,spki,days,nonce,expires,cn)
             VALUES(?,?,'reauth',?,0,?,?,'')",
            params![self.id, serial, spki, nonce, expires],
        )?;
        let msg = self.message(serial, &spki, expires, &nonce);
        Ok(Outcome::Text(instructions(
            &msg,
            self.config.challenge_seconds,
            false,
        )?))
    }
    pub fn enroll(&self, data: &[u8], old: Option<&str>, days: u32) -> Result<Outcome> {
        if data.len() > self.config.csr_max_bytes as usize {
            return Err("size".into());
        }
        if !(1..=365).contains(&days) {
            return Err("days".into());
        }
        let ca::Request { key, cn, .. } = ca::csr(data, self.name)?;
        if let Some(s) = old {
            if !db::authenticated(self.db, self.ca, self.id) {
                return Err("authentication".into());
            }
            db::active(self.db, self.ca, self.id, s)?;
        }
        self.issue(&key, old, days, &cn)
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
        if !db::available(self.db, key, self.id, old)? {
            db::audit(self.db, self.id, "duplicate_key", "csr")?;
            return Ok(Outcome::Text(DUPLICATE.into()));
        }
        let (serial, cert) = self.ca.issue(self.id, cn, key, days)?;
        self.db.execute(
            "INSERT INTO certificates(serial,uid,der,spki) VALUES(?,?,?,?)",
            params![serial, self.id, cert.to_der()?, key.public_key_to_der()?],
        )?;
        db::record_key(self.db, key, self.id, &serial, old)?;
        if let Some(s) = old {
            if self.config.revoke_on_renew {
                db::revoke(self.db, self.id, s, false)?;
            }
        }
        self.register(&serial)?;
        db::audit(self.db, self.id, "auth_ok", "csr_signature")?;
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
            "署名が一致しないか期限切れです。/verify で再認証をやり直してください。".into(),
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
            return self.begin(s, &cert.public_key()?);
        };
        let proof = self
            .db
            .query_row(
                "DELETE FROM proofs WHERE uid=? AND purpose='reauth'
             RETURNING serial,spki,nonce,expires,expires>unixepoch()",
                [self.id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, bool>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((s, spki, nonce, expires, true)) = proof else {
            return self.failed();
        };
        let Ok(cert) = db::active(self.db, self.ca, self.id, &s) else {
            return self.failed();
        };
        let key = cert.public_key()?;
        if serial.is_some_and(|n| n != s)
            || key.public_key_to_der()? != spki
            || !valid(&key, &self.message(&s, &spki, expires, &nonce), sig).unwrap_or(false)
        {
            return self.failed();
        }
        self.register(&s)?;
        db::audit(self.db, self.id, "auth_ok", "reauth")?;
        Ok(Outcome::Text("再認証しました。".into()))
    }
}

#[test]
fn challenge_commands_are_scoped() {
    assert!(instructions("IUB:42:sig", 600, false)
        .unwrap()
        .contains("`/verify`"));
    assert!(instructions("IUB:delegate:42", 600, true)
        .unwrap()
        .contains("`/ca delegate`"));
    assert!(instructions("IUB:bad'input", 600, false).is_err());
}
