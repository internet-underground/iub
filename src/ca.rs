use crate::{config::Algorithm, Config, Result};
use foreign_types::ForeignTypeRef;
use openssl::{
    asn1::Asn1Time,
    bn::{BigNum, MsbOption},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private, Public},
    stack::Stack,
    x509::{extension::*, store::X509StoreBuilder, verify::X509VerifyFlags, *},
};
use std::fs;

pub struct Ca {
    pub root: X509,
    pub issuer: X509,
    key: PKey<Private>,
    root_crl: String,
    algorithm: Algorithm,
}
fn check_curve<T: openssl::pkey::HasPublic>(key: &PKey<T>) -> Result<()> {
    let ec = key.ec_key()?;
    ec.check_key()?;
    if ec.group().curve_name() != Some(Nid::SECP384R1) {
        return Err("P-384 required".into());
    }
    Ok(())
}
pub struct Request {
    pub key: PKey<Public>,
    pub cn: String,
    pub der: Vec<u8>,
}
fn common_name(subject: &X509NameRef, fallback: &str) -> Result<String> {
    let mut names = subject.entries_by_nid(Nid::COMMONNAME);
    let value = names
        .next()
        .map(|e| e.data().to_string())
        .transpose()?
        .unwrap_or_default();
    if names.next().is_some() {
        return Err("ambiguous CN".into());
    }
    let name = if value.is_empty() { fallback } else { &value };
    let invalid = |c: char| {
        c.is_control()
            || matches!(c,
          '\u{fffd}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' |
          '\u{feff}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{061c}')
    };
    if name.is_empty()
        || name != name.trim()
        || name.chars().count() > 64
        || name.chars().any(invalid)
    {
        return Err("invalid CN".into());
    }
    Ok(name.to_owned())
}
pub(crate) fn csr(data: &[u8], fallback: &str) -> Result<Request> {
    if data.len() > 16384 {
        return Err("size".into());
    }
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let pem = data.trim_ascii();
    let req = if pem.starts_with(b"-----BEGIN CERTIFICATE REQUEST-----")
        || pem.starts_with(b"-----BEGIN NEW CERTIFICATE REQUEST-----")
    {
        let data = pem;
        if !(data.ends_with(b"-----END CERTIFICATE REQUEST-----")
            || data.ends_with(b"-----END NEW CERTIFICATE REQUEST-----"))
            || data.windows(11).skip(1).any(|x| x == b"-----BEGIN ")
        {
            return Err("PEM".into());
        }
        X509Req::from_pem(data).map_err(|_| "PEM")?
    } else {
        let r = X509Req::from_der(data).map_err(|_| "DER")?;
        if r.to_der()? != data {
            return Err("DER".into());
        }
        r
    };
    let key = req.public_key().map_err(|_| "P-384 required")?;
    check_curve(&key).map_err(|_| "P-384 required")?;
    if !req.verify(&key).map_err(|_| "CSR signature")? {
        return Err("CSR signature".into());
    }
    Ok(Request {
        key,
        cn: common_name(req.subject_name(), fallback)?,
        der: req.to_der()?,
    })
}
impl Algorithm {
    fn validate_key(self, key: &PKey<Private>) -> Result<()> {
        match self {
            Self::EcdsaP384Sha384 => check_curve(key)
                .map_err(|_| "Bot 発行鍵は有効な ECDSA P-384 鍵である必要があります".into()),
            Self::PostQuantum(name) => {
                let expected = std::ffi::CString::new(name)?;
                // SAFETY: the key and NUL-terminated algorithm name outlive this call.
                if unsafe { openssl_sys::EVP_PKEY_is_a(key.as_ptr(), expected.as_ptr()) } != 1 {
                    return Err(format!("IUB_ISSUER_KEY が {name} と一致しません").into());
                }
                Ok(())
            }
        }
    }
    // Pure ML-DSA and SLH-DSA require a NULL digest, distinct from EVP_md_null().
    fn digest(self) -> *const openssl_sys::EVP_MD {
        match self {
            Self::EcdsaP384Sha384 => MessageDigest::sha384().as_ptr(),
            Self::PostQuantum(_) => std::ptr::null(),
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::EcdsaP384Sha384 => "ECDSA P-384 / SHA-384",
            Self::PostQuantum(name) => name,
        }
    }
}
pub fn is_ca(cert: &X509Ref) -> bool {
    use openssl_sys::{EXFLAG_BCONS, EXFLAG_CA, EXFLAG_INVALID};
    // SAFETY: OpenSSL borrows this live X509 for the duration of the call.
    let flags = unsafe { openssl_sys::X509_get_extension_flags(cert.as_ptr()) };
    flags & (EXFLAG_BCONS | EXFLAG_CA | EXFLAG_INVALID) == EXFLAG_BCONS | EXFLAG_CA
}
fn public_ca(path: &str, label: &str) -> Result<X509> {
    let bytes = fs::read(path).map_err(|e| format!("{label} を読み取れません ({})", e.kind()))?;
    let bytes = bytes.trim_ascii();
    if !bytes.starts_with(b"-----BEGIN CERTIFICATE-----")
        || !bytes.ends_with(b"-----END CERTIFICATE-----")
        || bytes.windows(11).skip(1).any(|b| b == b"-----BEGIN ")
    {
        return Err(format!("{label} は公開証明書 1 枚の PEM が必要です").into());
    }
    let cert = X509::from_pem(bytes).map_err(|_| format!("{label} は不正な PEM です"))?;
    let now = Asn1Time::days_from_now(0)?;
    if cert.not_before() > &*now || cert.not_after() <= &*now {
        return Err(format!("{label} が有効期間外です").into());
    }
    if !is_ca(&cert) {
        return Err(format!("{label} に CA:TRUE が必要です").into());
    }
    if !cert
        .key_usage()
        .is_some_and(|u| u.contains(X509KeyUsage::KEY_CERT_SIGN | X509KeyUsage::CRL_SIGN))
    {
        return Err(format!("{label} に keyCertSign と cRLSign が必要です").into());
    }
    Ok(cert)
}
impl Ca {
    fn expiry<'a>(&'a self, end: &'a openssl::asn1::Asn1TimeRef) -> &'a openssl::asn1::Asn1TimeRef {
        let mut t = end;
        for ca in [&self.root, &self.issuer] {
            if ca.not_after() < t {
                t = ca.not_after()
            }
        }
        t
    }
    pub fn load(c: &Config) -> Result<Self> {
        let root = public_ca(&c.root, "Root CA")?;
        let issuer = public_ca(&c.issuer, "Bot 中間 CA")?;
        if issuer.pathlen() != Some(0) {
            return Err("Bot 中間 CA に pathlen:0 が必要です".into());
        }
        let root_key = root.public_key()?;
        let issuer_key = issuer.public_key()?;
        if !root.verify(&root_key)?
            || root.subject_name().to_der()? != root.issuer_name().to_der()?
            || issuer.issuer_name().to_der()? != root.subject_name().to_der()?
            || !issuer.verify(&root_key)?
            || issuer_key.public_eq(&root_key)
        {
            return Err("Root CA 自己署名または Bot 中間 CA への信頼チェーンが不正です".into());
        }
        let bytes = fs::read(&c.key)
            .map_err(|e| format!("IUB_ISSUER_KEY を読み取れません ({})", e.kind()))?;
        let key = if bytes.starts_with(b"-----BEGIN ") {
            PKey::private_key_from_pem_callback(&bytes, |_| Ok(0))
        } else {
            PKey::private_key_from_der(&bytes)
        }
        .map_err(|_| {
            "IUB_ISSUER_KEY の形式が不正です。暗号化なしの PEM または DER を指定してください"
        })?;
        c.algorithm.validate_key(&key)?;
        if !issuer_key.public_eq(&key) {
            return Err("Bot 発行鍵と中間 CA 証明書が一致しません".into());
        }
        let ca = Self {
            root,
            issuer,
            key,
            root_crl: c.root_crl.clone(),
            algorithm: c.algorithm,
        };
        ca.validate(None)?;
        Ok(ca)
    }

    pub fn root_list(&self) -> Result<X509Crl> {
        let bytes = fs::read(&self.root_crl)
            .map_err(|e| format!("IUB_ROOT_CRL を読み取れません ({})", e.kind()))?;
        let crl = X509Crl::from_pem(&bytes).map_err(|_| "Root CRL の PEM が不正です")?;
        let now = Asn1Time::days_from_now(0)?;
        if crl.issuer_name().to_der()? != self.root.subject_name().to_der()?
            || !crl.verify(&*self.root.public_key()?)?
        {
            return Err("Root CRL の発行者または署名が不正です".into());
        }
        if crl.last_update() > &*now || crl.next_update().is_none_or(|t| t <= &*now) {
            return Err("Root CRL が有効期間外または nextUpdate がありません".into());
        }
        if !matches!(crl.get_by_cert(&self.issuer), CrlStatus::NotRevoked) {
            return Err("Bot 中間 CA は Root CRL で失効しています".into());
        }
        Ok(crl)
    }
    pub fn validate(&self, leaf: Option<&X509>) -> Result<()> {
        self.root_list()?;
        let mut store = X509StoreBuilder::new()?;
        store.add_cert(self.root.clone())?;
        store.set_flags(X509VerifyFlags::X509_STRICT | X509VerifyFlags::CHECK_SS_SIGNATURE)?;
        let mut chain = Stack::new()?;
        if let Some(cert) = leaf {
            if !cert.verify(&self.key)? {
                return Err("issuer mismatch".into());
            }
            chain.push(self.issuer.clone())?;
            store.set_purpose(X509PurposeId::SSL_CLIENT)?;
        }
        if !X509StoreContext::new()?.init(
            &store.build(),
            leaf.unwrap_or(&self.issuer),
            &chain,
            |ctx| ctx.verify_cert(),
        )? {
            return Err("CA チェーンの OpenSSL 厳格検証に失敗しました".into());
        }
        Ok(())
    }
    pub fn issue(
        &self,
        id: &str,
        name: &str,
        key: &PKey<Public>,
        days: u32,
    ) -> Result<(String, X509)> {
        if !(1..=365).contains(&days) {
            return Err("days".into());
        }
        self.validate(None)?;
        check_curve(key)?;
        let mut subject = X509Name::builder()?;
        subject.append_entry_by_nid(Nid::COMMONNAME, name)?;
        subject.append_entry_by_nid(Nid::USERID, id)?;
        let mut serial = BigNum::new()?;
        serial.rand(159, MsbOption::ONE, false)?;
        let mut b = X509::builder()?;
        b.set_version(2)?;
        b.set_serial_number(&*serial.to_asn1_integer()?)?;
        b.set_subject_name(&subject.build())?;
        b.set_issuer_name(self.issuer.subject_name())?;
        b.set_pubkey(key)?;
        b.set_not_before(&*Asn1Time::days_from_now(0)?)?;
        let end = Asn1Time::days_from_now(days)?;
        b.set_not_after(self.expiry(&end))?;
        b.append_extension(BasicConstraints::new().critical().build()?)?;
        b.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
        b.append_extension(ExtendedKeyUsage::new().client_auth().build()?)?;
        let ctx = b.x509v3_context(Some(&self.issuer), None);
        let ski = SubjectKeyIdentifier::new().build(&ctx)?;
        let aki = AuthorityKeyIdentifier::new().keyid(true).build(&ctx)?;
        b.append_extension(ski)?;
        b.append_extension(aki)?;
        let mut cert = b.build();
        // SAFETY: sign an exclusively owned, initialized X509 with a live key.
        let target: &mut X509Ref = &mut cert;
        if unsafe {
            openssl_sys::X509_sign(target.as_ptr(), self.key.as_ptr(), self.algorithm.digest())
        } <= 0
        {
            return Err(openssl::error::ErrorStack::get().into());
        }
        self.validate(Some(&cert))?;
        Ok((serial.to_hex_str()?.to_string(), cert))
    }
    pub fn crl(&self, number: i64, entries: Vec<(String, i64)>) -> Result<Vec<u8>> {
        self.validate(None)?;
        let mut b = X509CrlBuilder::new()?;
        b.set_issuer_name(self.issuer.subject_name())?;
        b.set_last_update(&*Asn1Time::days_from_now(0)?)?;
        b.set_next_update(self.expiry(&*Asn1Time::days_from_now(1)?))?;
        let dummy = X509::builder()?;
        b.append_extension(
            AuthorityKeyIdentifier::new()
                .keyid(true)
                .build(&dummy.x509v3_context(Some(&self.issuer), None))?,
        )?;
        b.append_extension(CrlNumber::new(BigNum::from_dec_str(&number.to_string())?)?.build()?)?;
        for (serial, time) in entries {
            let mut r = X509RevokedBuilder::new()?;
            r.set_serial_number(&*BigNum::from_hex_str(&serial)?.to_asn1_integer()?)?;
            r.set_revocation_date(&*Asn1Time::from_unix(time)?)?;
            b.add_revoked(r.build())?;
        }
        b.sort()?;
        let mut crl = b.build()?;
        // SAFETY: the fresh CRL is exclusively owned and the signing key is live.
        let target: &mut X509CrlRef = &mut crl;
        if unsafe {
            openssl_sys::X509_CRL_sign(target.as_ptr(), self.key.as_ptr(), self.algorithm.digest())
        } <= 0
        {
            return Err(openssl::error::ErrorStack::get().into());
        }
        if !crl.verify(&*self.issuer.public_key()?)? {
            return Err("発行 CRL の署名検証失敗".into());
        }
        Ok(crl.to_pem()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const REQUEST: &[u8] = include_bytes!("../tests/data/request.csr");
    #[test]
    #[ignore = "requires tests/pq.sh"]
    fn pq_issuers() -> Result<()> {
        let dir = std::env::var("IUB_TEST_DIR")?;
        let mut c = Config::fixture();
        c.root = format!("{dir}/root.pem");
        c.root_crl = format!("{dir}/preflight.crl");
        let user = csr(REQUEST, "alice")?.key;
        for name in crate::config::PQ_NAMES {
            eprintln!("Testing {name}");
            c.key = format!("{dir}/{name}.key");
            c.issuer = format!("{dir}/{name}.pem");
            c.algorithm = if name == "ML-DSA-65" {
                "ML-DSA-44"
            } else {
                "ML-DSA-65"
            }
            .parse()?;
            assert!(Ca::load(&c).err().unwrap().to_string().contains("一致"));
            c.algorithm = name.parse()?;
            let ca = Ca::load(&c)?;
            let (serial, cert) = ca.issue("42", "alice", &user, 1)?;
            let pem = ca.crl(1, vec![(serial, 1_700_000_000)])?;
            let crl = X509Crl::from_pem(&pem)?;
            assert!(matches!(crl.get_by_cert(&cert), CrlStatus::Revoked(_)));
            assert!(crl.verify(&*ca.issuer.public_key()?)?);
            fs::write(format!("{dir}/{name}.leaf"), cert.to_pem()?)?;
            fs::write(format!("{dir}/{name}.crl"), pem)?;
        }
        Ok(())
    }
    #[test]
    fn cn_policy() -> Result<()> {
        let empty = X509Name::builder()?.build();
        assert_eq!(common_name(&empty, "表示名")?, "表示名");
        assert_eq!(csr(REQUEST, "display")?.cn, "ignored");
        for bad in ["a\0b", "a\nb", "a\u{202e}b", &"a".repeat(65)] {
            assert!(common_name(&empty, bad).is_err());
        }
        let mut many = X509Name::builder()?;
        many.append_entry_by_nid(Nid::COMMONNAME, "one")?;
        many.append_entry_by_nid(Nid::COMMONNAME, "two")?;
        assert!(common_name(&many.build(), "display").is_err());
        Ok(())
    }
    #[test]
    fn csr_formats_and_tampering() -> Result<()> {
        let mut der = X509Req::from_pem(REQUEST)?.to_der()?;
        assert!(csr(&der, "fallback")?
            .key
            .public_eq(&*csr(REQUEST, "fallback")?.key));
        assert!(csr(&[b"\xef\xbb\xbf  ".as_slice(), REQUEST].concat(), "display").is_ok());
        assert!(csr(b"-----BEGIN CERTIFICATE-----", "display").is_err());
        *der.last_mut().unwrap() ^= 1;
        assert!(csr(&der, "x").is_err());
        assert!(csr(&[0; 16385], "x").is_err());
        assert!(csr(&[REQUEST, REQUEST].concat(), "x").is_err());
        Ok(())
    }
    #[test]
    #[ignore = "requires isolated public rustls test fixtures"]
    fn preflight() -> Result<()> {
        use crate::{db, runtime, State};
        let dir = std::env::var("IUB_TEST_DIR")?;
        let mut c = Config::fixture();
        c.root = format!("{dir}/root.pem");
        c.key = std::env::var("IUB_TEST_FIXTURE_KEY")?;
        c.issuer = format!("{dir}/issuer.pem");
        c.root_crl = format!("{dir}/preflight.crl");
        c.issuer_crl = c.key.clone();
        c.delegation_dir = None;
        c.database = format!("{dir}/state/bot.sqlite3");
        c.audit_log = format!("{dir}/logs/audit.sqlite3");
        assert!(runtime::prepare(&c).is_err());
        c.issuer_crl = format!("{dir}/crls/issuer.pem");
        runtime::prepare(&c)?;
        for (bad, reason) in [
            ("bad-path", "pathlen"),
            ("bad-usage", "cRLSign"),
            ("other", "一致"),
        ] {
            c.issuer = format!("{dir}/{bad}.pem");
            assert!(Ca::load(&c).err().unwrap().to_string().contains(reason));
        }
        c.issuer = format!("{dir}/issuer.pem");
        c.root_crl = format!("{dir}/expired.crl");
        assert!(Ca::load(&c).err().unwrap().to_string().contains("有効期間"));
        c.root_crl = format!("{dir}/preflight.crl");
        let ca = Ca::load(&c)?;
        // Upgrade an existing DB with a revoked public key.
        let legacy = rusqlite::Connection::open(&c.database)?;
        legacy.execute_batch(include_str!("schema.sql"))?;
        legacy.execute("INSERT INTO users VALUES('42','alice')", [])?;
        let spki = fs::read(std::env::var("IUB_TEST_OLD_SPKI")?)?;
        legacy.execute(
            "INSERT INTO certificates(serial,uid,der,spki,revoked) VALUES('AA','42',X'00',?,1)",
            [&spki],
        )?;
        drop(legacy);
        let db = db::open(&c, &ca, b"test")?;
        let legacy_key = PKey::public_key_from_der(&spki)?;
        assert!(!db::available(&db, &legacy_key, "42", None)?);
        assert!(!db::available(&db, &legacy_key, "43", None)?);
        let state = State {
            config: c,
            ca,
            db: std::sync::Mutex::new(db),
            http: reqwest::Client::new(),
        };
        runtime::publish_crl(&state)?;
        runtime::publish_crl(&state)?;
        let db = state.db.lock().unwrap();
        assert!(
            db.query_row(
                "SELECT count(*) FROM history.records WHERE action='crl'",
                [],
                |r| r.get::<_, i64>(0)
            )? == 2
        );
        let mut c = state.config;
        c.root_crl = c.issuer_crl.clone();
        assert!(Ca::load(&c).is_err());
        Ok(())
    }
    #[test]
    #[ignore = "requires isolated public rustls test fixtures"]
    fn offline_chain() -> Result<()> {
        use crate::{auth, db};
        use openssl::sign::Signer;
        let mut c = Config::fixture();
        let path = std::env::var("IUB_TEST_DIR")?;
        c.root = format!("{path}/root.pem");
        c.issuer = format!("{path}/issuer.pem");
        c.root_crl = format!("{path}/root.crl");
        c.key = std::env::var("IUB_TEST_FIXTURE_KEY")?;
        c.database = ":memory:".into();
        c.audit_log = ":memory:".into();
        let ca = Ca::load(&c)?;
        let full = db::open(&c, &ca, b"test")?;
        assert!(!db::available(
            &full,
            &*ca.issuer.public_key()?,
            "42",
            None
        )?);
        // The published signing fixture doubles as the user key in this isolated
        // schema. The production CA key reservation is tested above.
        let db = rusqlite::Connection::open_in_memory()?;
        db.execute_batch(include_str!("schema.sql"))?;
        db.execute_batch(
            "INSERT INTO users VALUES('42','alice'),('43','bob'); SAVEPOINT scenario;",
        )?;
        use auth::Outcome;
        let auth = auth::Auth {
            db: &db,
            ca: &ca,
            config: &c,
            id: "42",
            name: "alice",
        };
        db::membership(&db, "42", "first")?;
        assert!(auth.enroll(REQUEST, None, 366).is_err());
        let sign = |out: Outcome| -> Result<String> {
            let Outcome::Text(text) = out else {
                panic!("expected challenge")
            };
            let msg = text
                .lines()
                .find(|s| s.starts_with("IUB:"))
                .ok_or("challenge")?;
            let mut signer = Signer::new(MessageDigest::sha384(), &ca.key)?;
            signer.update(msg.as_bytes())?;
            Ok(signer
                .sign_to_vec()?
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(""))
        };
        let submit = |sig: &str| auth.verify(None, Some(sig));
        let sig = sign(auth.enroll(REQUEST, None, 365)?)?;
        assert!(!db::authenticated(&db, &ca, "42"));
        submit("invalid")?;
        assert!(matches!(submit(&sig)?, Outcome::Text(_)));
        assert_eq!(
            db.query_row("SELECT count(*) FROM certificates", [], |r| r
                .get::<_, i64>(0))?,
            0
        );
        let sig = sign(auth.enroll(REQUEST, None, 365)?)?;
        let Outcome::Issued(first, pem) = submit(&sig)? else {
            panic!("signed issue")
        };
        assert_eq!(
            db.query_row("SELECT count(*) FROM proofs", [], |r| r.get::<_, i64>(0))?,
            0
        );
        assert!(matches!(auth.enroll(REQUEST,None,365)?,Outcome::Text(t) if t==auth::DUPLICATE));
        let bob = auth::Auth {
            id: "43",
            name: "bob",
            ..auth
        };
        assert!(matches!(bob.enroll(REQUEST,None,365)?,Outcome::Text(t) if t==auth::DUPLICATE));
        assert!(!db::authenticated(&db, &ca, "43"));
        let sig = sign(auth.verify(None, None)?)?;
        let ttl: i64 = db.query_row("SELECT expires-unixepoch() FROM proofs", [], |r| r.get(0))?;
        assert!((599..=600).contains(&ttl));
        submit("invalid")?;
        assert!(matches!(submit(&sig)?,Outcome::Text(t) if t.contains("期限切れ")));
        let sig = sign(auth.verify(None, None)?)?;
        db.execute("UPDATE proofs SET expires=0", [])?;
        assert!(matches!(submit(&sig)?,Outcome::Text(t) if t.contains("期限切れ")));
        let cert = X509::from_pem(&pem)?;
        assert!(cert.not_after() <= ca.issuer.not_after());
        assert!(String::from_utf8(cert.to_text()?)?.contains("CA:FALSE"));
        assert!(db::active(&db, &ca, "43", &first).is_err());
        assert!(db::visible(&db, "43", &first, true).is_err());
        assert!(db::authenticated(&db, &ca, "42"));
        assert_eq!(
            cert.subject_name()
                .entries_by_nid(Nid::COMMONNAME)
                .next()
                .unwrap()
                .data()
                .to_string()?,
            "ignored"
        );
        // A signed CSR with a forged UID must not override the Discord ID.
        let mut req = X509Req::builder()?;
        let mut subject = X509Name::builder()?;
        subject.append_entry_by_nid(Nid::COMMONNAME, "代理 CA")?;
        subject.append_entry_by_nid(Nid::USERID, "999")?;
        req.set_subject_name(&subject.build())?;
        req.set_pubkey(&ca.key)?;
        req.sign(&ca.key, MessageDigest::sha384())?;
        let data = req.build().to_der()?;
        assert!(matches!(auth.enroll(&data,None,365)?,Outcome::Text(t) if t==auth::DUPLICATE));
        assert_eq!(
            crate::delegate::begin(&db, &c, "42", "alice", &data)?,
            auth::DUPLICATE
        );
        let Outcome::Issued(second, _) = auth.enroll(REQUEST, Some(&first), 365)? else {
            panic!("same key")
        };
        assert!(db::active(&db, &ca, "42", &first).is_err());
        assert!(db::authenticated(&db, &ca, "42"));
        let sig = sign(auth.verify(None, None)?)?;
        db::membership(&db, "42", "rejoined")?;
        submit(&sig)?;
        assert!(!db::authenticated(&db, &ca, "42"));
        let sig = sign(auth.verify(Some(&second), None)?)?;
        submit(&sig)?;
        assert!(db::authenticated(&db, &ca, "42"));

        db.execute_batch("ROLLBACK TO scenario;")?;
        // Simulate a previous registration using a distinct public test key.
        let other = PKey::public_key_from_der(&fs::read(std::env::var("IUB_TEST_OLD_SPKI")?)?)?;
        assert!(!other.public_eq(&ca.key));
        let (old, previous) = ca.issue("42", "alice", &other, 365)?;
        db.execute(
            "INSERT INTO certificates(serial,uid,der,spki) VALUES(?,'42',?,?)",
            rusqlite::params![old, previous.to_der()?, other.public_key_to_der()?],
        )?;
        db.execute("INSERT INTO registrations VALUES('42',?)", [&old])?;
        db::record_key(&db, &other, "42", &old, None)?;
        db.execute_batch("SAVEPOINT rotation;")?;
        let sig = sign(auth.enroll(REQUEST, Some(&old), 365)?)?;
        assert!(db::active(&db, &ca, "42", &old).is_ok());
        let Outcome::Issued(s, pem) = submit(&sig)? else {
            panic!("signed rotation")
        };
        let cert = X509::from_pem(&pem)?;
        assert!(db::active(&db, &ca, "42", &old).is_err());
        assert!(db::authenticated(&db, &ca, "42"));
        let empty = X509Crl::from_pem(&ca.crl(1, vec![])?)?;
        assert!(empty.verify(&ca.key)?);
        db::revoke(&db, "42", &s, false)?;
        assert!(!db::authenticated(&db, &ca, "42"));
        let crl = X509Crl::from_pem(&ca.crl(
            2,
            vec![(s, db.query_row("SELECT unixepoch()", [], |r| r.get(0))?)],
        )?)?;
        assert!(matches!(crl.get_by_cert(&cert), CrlStatus::Revoked(_)));
        assert!(matches!(auth.enroll(REQUEST,None,365)?,Outcome::Text(t) if t==auth::DUPLICATE));
        db.execute_batch("ROLLBACK TO rotation;")?;
        let start = || crate::delegate::begin(&db, &c, "42", "alice", &data);
        let sig = sign(Outcome::Text(start()?))?;
        crate::delegate::submit(&db, "42", "00")?;
        crate::delegate::submit(&db, "42", &sig)?;
        assert_eq!(
            db.query_row("SELECT count(*) FROM delegates", [], |r| r.get::<_, i64>(0))?,
            0
        );
        let sig = sign(Outcome::Text(start()?))?;
        crate::delegate::submit(&db, "42", &sig)?;
        crate::delegate::submit(&db, "42", &sig)?;
        crate::delegate::test_exchange(&db, &ca, std::path::Path::new(&path))?;
        assert_eq!(start()?, auth::DUPLICATE);
        assert!(matches!(auth.enroll(REQUEST,None,365)?,Outcome::Text(t) if t==auth::DUPLICATE));
        Ok(())
    }
}
