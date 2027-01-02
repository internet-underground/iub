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
    let folder = if delegate { "delegate" } else { "user" };
    let (title, retry) = if delegate {
        ("中間 CA 申請を続けます", "/ca delegate")
    } else if msg.contains(":renew:") {
        (
            "鍵の変更を続けます。新しい CSR を作った鍵を使います",
            "/ca renew",
        )
    } else if msg.contains(":reauth:") {
        ("再認証を続けます。対象証明書の鍵を使います", "/verify")
    } else {
        (
            "CSR を受け取りました。証明書の発行はまだ完了していません",
            "/ca issue",
        )
    };
    Ok(format!(
        r#"**{title}**
あと 1 回、手元の鍵で作った署名を送ると確認できます。**{limit}以内・1回限り**。鍵の作り直しは不要です。

**① CSR を作った PC で端末を開く**
・Windows はスタートから「MSYS2 MSYS」を開き、次の 1 行を貼って Enter（PowerShell は使いません）。
```sh
export HOME="$(cygpath -u "$USERPROFILE")"
```
・Mac は ⌘＋スペースで「ターミナル」を検索して開きます。
・Linux はアプリ一覧から「端末」を開きます。

**② 使う秘密鍵を指定する**
手順書どおりなら下を端末に貼って Enter。別の場所なら引用符内を自分の鍵のパスに変更します。選ぶのは CSR を作ったときの鍵です。
```sh
k="$HOME/.iub/{folder}/user.key"
```
**③ 同じ端末で署名する**
下の枠を丸ごとコピーして貼り付け、Enter。パスフレーズを求められたら端末に入力して Enter。入力中に文字が見えなくても正常です。
```sh
( set -o pipefail; s=$(printf %s '{msg}' | openssl dgst -sha384 -sign "${{k:?}}" | od -An -v -tx1 | tr -d '[:space:]') && test -n "$s" && printf '%s\n' "$s" )
```
**④ Discord に戻る**
端末に出た **30 から始まる長い英数字**だけを末尾までコピー（折り返しも含む）。このサーバーで `{command}` を選び、**signature** 欄に貼って送信。他の欄は空で OK です。**秘密鍵・PIN・パスフレーズは送信禁止。**

ファイルが見つからない場合は②のパスを確認。期限切れ・送信失敗時は `{retry}` から再開。OpenSSL の導入は添付の手順 1 を参照してください。

ハードウェア鍵の場合のみ、下の 1 行を改行なしで SHA-384 署名し、DER 署名を16進数で④へ。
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
pub(crate) struct Proof {
    cn: String,
    purpose: String,
    serial: Option<String>,
    spki: Vec<u8>,
    days: u32,
    nonce: String,
    expires: i64,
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

            let cert = db::active(self.db, self.ca, self.id, s)?;
            if cert.public_key()?.public_eq(&key) && self.registered_key(&key)? {
                return self.issue(&key, old, days, &cn);
            }
        }
        if !db::available(self.db, &key, self.id, old)? {
            db::audit(self.db, self.id, "duplicate_key", "csr")?;
            return Ok(Outcome::Text(DUPLICATE.into()));
        }
        self.begin(
            if old.is_some() { "renew" } else { "issue" },
            old,
            &key,
            days,
            &cn,
        )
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
            "署名が一致しないか期限切れです。新規なら `/ca issue`、更新なら `/ca renew` で CSR を再提出、再認証なら `/verify` で新しい署名対象を取得してください。".into(),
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
            || !valid(&key, &p.message(self.config.guild, self.id), sig).unwrap_or(false)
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
                Outcome::Text("再認証しました。`/ca list` で証明書を確認できます。".into())
            }
            _ => return self.failed(),
        };
        if p.purpose == "reauth" || matches!(result, Outcome::Issued(..)) {
            db::audit(self.db, self.id, "auth_ok", &p.purpose)?;
        }
        Ok(result)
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

#[test]
fn portable_signing_instructions() {
    for (delegate, folder) in [(true, "delegate"), (false, "user")] {
        let text = instructions(&"a".repeat(400), 600, delegate).unwrap();
        assert!(text.encode_utf16().count() <= 2000);
        assert!(text.contains(&format!("$HOME/.iub/{folder}/user.key")));
        assert!(text.contains("od -An -v -tx1"));
        assert!(text.contains("signature") && text.contains("30 から始まる"));
        assert!(text.find("② 使う").unwrap() < text.find("③ 同じ").unwrap());
    }
}
