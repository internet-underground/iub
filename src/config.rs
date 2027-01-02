use crate::Result;
use serenity::gateway::GatewayProxy;
use std::{collections::HashMap, env, fs, io::ErrorKind, path::PathBuf, str::FromStr};

#[derive(Clone, Copy, serde::Serialize)]
pub enum Algorithm {
    EcdsaP384Sha384,
    PostQuantum(&'static str),
}

pub const PQ_NAMES: [&str; 15] = [
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

impl FromStr for Algorithm {
    type Err = crate::Error;
    fn from_str(raw: &str) -> Result<Self> {
        if raw == "ECDSA_P384_SHA384" {
            return Ok(Self::EcdsaP384Sha384);
        }
        let name = raw.replace('_', "-");
        PQ_NAMES
            .into_iter()
            .find(|n| n.eq_ignore_ascii_case(&name))
            .map(Self::PostQuantum)
            .ok_or_else(|| "IUB_CA_ALGORITHM は未対応です".into())
    }
}
#[test]
fn signature_settings() {
    for name in PQ_NAMES {
        assert_eq!(name.parse::<Algorithm>().unwrap().label(), name);
        assert_eq!(
            name.to_uppercase()
                .replace('-', "_")
                .parse::<Algorithm>()
                .unwrap()
                .label(),
            name
        );
    }
    for invalid in [
        "",
        "ML-DSA",
        "ML_DSA_64",
        "SLH-DSA-SHA2-128",
        "ML-KEM-768",
        "auto",
    ] {
        assert!(invalid.parse::<Algorithm>().is_err());
    }
}

#[derive(Clone, Copy, PartialEq, PartialOrd, serde::Serialize)]
pub enum Level {
    Error,
    Warn,
    Info,
}

#[derive(serde::Serialize)]
pub struct Config {
    pub guild: u64,
    pub owner: Option<u64>,
    pub moderator: Option<u64>,
    pub administrator: Option<u64>,
    pub database: String,
    pub audit_log: String,
    pub root: String,
    pub issuer: String,
    pub key: String,
    pub root_crl: String,
    pub issuer_crl: String,
    pub crl_refresh: u64,
    pub delegation_dir: Option<PathBuf>,
    pub algorithm: Algorithm,
    pub certificate_days: u32,
    pub challenge_seconds: u32,
    pub csr_max_bytes: u32,
    pub allow_public: bool,
    pub revoke_on_renew: bool,
    pub admin_revoke: bool,
    pub level: Level,
}
// Credentials never enter the serializable configuration or audit fingerprint.
pub struct Startup {
    pub config: Config,
    pub token: String,
    pub proxy: Option<GatewayProxy>,
}

fn parse_file(text: &str) -> Result<HashMap<String, String>> {
    let mut values = HashMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let error = || format!(".env の {} 行目が不正または重複しています", i + 1);
        let (name, value) = line.split_once('=').ok_or_else(error)?;
        let name = name.trim();
        let mut value = value.trim();
        if value.starts_with(['\'', '"']) {
            if value.len() < 2 || !value.ends_with(&value[..1]) {
                return Err(error().into());
            }
            value = &value[1..value.len() - 1];
        }
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit())
            || values.insert(name.into(), value.into()).is_some()
        {
            return Err(error().into());
        }
    }
    Ok(values)
}
struct Values(HashMap<String, String>);
impl Values {
    fn optional(&self, key: &str) -> Option<String> {
        self.0.get(key).filter(|s| !s.trim().is_empty()).cloned()
    }
    fn required(&self, key: &str) -> Result<String> {
        self.optional(key)
            .ok_or_else(|| format!("{key} が未設定です").into())
    }
    fn optional_id(&self, key: &str) -> Result<Option<u64>> {
        self.optional(key).map(|_| self.get(key)).transpose()
    }
    fn get<T: FromStr>(&self, key: &str) -> Result<T> {
        self.required(key)?
            .parse()
            .map_err(|_| format!("{key} の形式が不正です").into())
    }
    fn bounded<T: FromStr + PartialOrd>(&self, key: &str, min: T, max: T) -> Result<T> {
        let n = self.get(key)?;
        if n < min || n > max {
            return Err(format!("{key} が許容範囲外です").into());
        }
        Ok(n)
    }
}
impl Startup {
    pub fn load() -> Result<Self> {
        let mut map = match fs::read_to_string(".env") {
            Ok(s) => parse_file(&s)?,
            Err(e) if e.kind() == ErrorKind::NotFound => HashMap::new(),
            Err(_) => return Err(".env を読み取れません".into()),
        };
        // Use the template as an allowlist only. Never import offline CA settings.
        let names = parse_file(include_str!("../.env.example"))?;
        if map.keys().any(|name| !names.contains_key(name)) {
            return Err(".env に未対応の項目があります。.env.example を確認してください".into());
        }
        for key in names.keys() {
            match env::var(key) {
                Ok(value) => {
                    map.insert(key.clone(), value);
                }
                Err(env::VarError::NotPresent) => {}
                Err(env::VarError::NotUnicode(_)) => {
                    return Err(format!("{key} の文字コードが不正です").into())
                }
            }
        }
        Self::from_values(Values(map))
    }
    fn from_values(v: Values) -> Result<Self> {
        let token = v.required("DISCORD_TOKEN")?;
        if token.split('.').count() != 3
            || token.split('.').any(|p| {
                p.is_empty()
                    || !p
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            return Err("DISCORD_TOKEN の形式が不正です".into());
        }
        let proxy = v
            .optional("IUB_GATEWAY_PROXY")
            .map(|url| GatewayProxy::new(&url).map_err(|_| "IUB_GATEWAY_PROXY が不正です"))
            .transpose()?;
        let config = Config::from_values(&v)?;
        Ok(Self {
            config,
            token,
            proxy,
        })
    }
}
impl Config {
    fn from_values(v: &Values) -> Result<Self> {
        let c = Self {
            guild: v.get("DISCORD_GUILD_ID")?,
            owner: v.optional_id("DISCORD_OWNER_ID")?,
            administrator: v.optional_id("DISCORD_ADMINISTRATOR_ROLE_ID")?,
            moderator: v.optional_id("DISCORD_MODERATOR_ROLE_ID")?,
            database: v.required("IUB_DATABASE")?,
            audit_log: v.required("IUB_AUDIT_LOG")?,
            root: v.required("IUB_ROOT_CA_CERT")?,
            issuer: v.required("IUB_ISSUER_CERT")?,
            key: v.required("IUB_ISSUER_KEY")?,
            root_crl: v.required("IUB_ROOT_CRL")?,
            issuer_crl: v.required("IUB_ISSUER_CRL")?,
            crl_refresh: v.bounded("IUB_CRL_REFRESH_SECONDS", 1, 86399)?,
            delegation_dir: v.optional("IUB_DELEGATION_DIR").map(PathBuf::from),
            algorithm: v.required("IUB_CA_ALGORITHM")?.parse()?,
            certificate_days: v.bounded("IUB_CERTIFICATE_DAYS", 1, 365)?,
            challenge_seconds: v.bounded("IUB_CHALLENGE_SECONDS", 1, 600)?,
            csr_max_bytes: v.bounded("IUB_CSR_MAX_BYTES", 1, 16384)?,
            allow_public: v.get("IUB_ALLOW_PUBLIC_CERTIFICATES")?,
            revoke_on_renew: v.get("IUB_REVOKE_ON_RENEW")?,
            admin_revoke: v.get("IUB_ADMIN_REVOKE")?,
            level: match v.required("IUB_LOG_LEVEL")?.as_str() {
                "error" => Level::Error,
                "warn" => Level::Warn,
                "info" => Level::Info,
                _ => return Err("IUB_LOG_LEVEL は error / warn / info のいずれかです".into()),
            },
        };
        let ids = [Some(c.guild), c.owner, c.administrator, c.moderator]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        if ids
            .iter()
            .enumerate()
            .any(|(i, n)| *n == 0 || ids[..i].contains(n))
        {
            return Err("Discord の各 ID は異なる正の整数で指定してください".into());
        }
        Ok(c)
    }
    #[cfg(test)]
    pub fn fixture() -> Self {
        Self::from_values(&test_values()).unwrap()
    }
}
#[cfg(test)]
fn test_values() -> Values {
    let mut v = parse_file(include_str!("../.env.example")).unwrap();
    for (k, n) in [
        ("DISCORD_GUILD_ID", "100"),
        ("DISCORD_MODERATOR_ROLE_ID", "101"),
        ("DISCORD_ADMINISTRATOR_ROLE_ID", "102"),
        ("DISCORD_OWNER_ID", "103"),
    ] {
        v.insert(k.into(), n.into());
    }
    Values(v)
}
#[test]
fn invalid_settings() {
    for (k, val) in [
        ("IUB_CA_ALGORITHM", "unknown"),
        ("IUB_CHALLENGE_SECONDS", "601"),
        ("IUB_CSR_MAX_BYTES", "0"),
        ("IUB_CERTIFICATE_DAYS", "366"),
        ("DISCORD_OWNER_ID", "100"),
        ("IUB_ROOT_CA_CERT", ""),
        ("IUB_CRL_REFRESH_SECONDS", "86400"),
    ] {
        let mut v = test_values();
        v.0.insert(k.into(), val.into());
        assert!(Config::from_values(&v).is_err());
    }
    assert!(Startup::from_values(test_values()).is_err());
    assert!(parse_file("A=1\nA=2").is_err());
}

#[test]
fn only_guild_id_required() {
    let mut v = test_values();
    v.0.remove("DISCORD_OWNER_ID");
    v.0.insert("DISCORD_ADMINISTRATOR_ROLE_ID".into(), String::new());
    v.0.remove("DISCORD_MODERATOR_ROLE_ID");
    let c = Config::from_values(&v).unwrap();
    assert_eq!((c.owner, c.administrator, c.moderator), (None, None, None));
    v.0.remove("DISCORD_GUILD_ID");
    assert!(Config::from_values(&v).is_err());
}
