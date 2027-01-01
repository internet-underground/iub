//! Separate offline operator utility. Never linked into, or invoked by, IUB.
use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    nid::Nid,
    sha::sha256,
    sign::Verifier,
    x509::{CrlStatus, X509Crl, X509Req, X509},
};
use std::{
    fs,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}
fn decode(input: &str) -> Result<Vec<u8>> {
    if !input.is_ascii() || !input.len().is_multiple_of(2) {
        return Err("hex".into());
    }
    (0..input.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&input[i..i + 2], 16)?))
        .collect()
}
fn ca(args: &[&str]) -> Result<()> {
    if !Command::new("openssl")
        .args(["ca", "-config", "root-admin.cnf"])
        .args(args)
        .status()?
        .success()
    {
        return Err("OpenSSL CA operation failed".into());
    }
    Ok(())
}
fn approve(root: &X509, rid: &str, guild: u64, uid: u64, days: u32) -> Result<()> {
    let document: serde_json::Value = serde_json::from_slice(&fs::read(format!("{rid}.json"))?)?;
    let field = |name: &str| document[name].as_str().ok_or("missing field");
    let cn = field("cn")?;
    let msg = field("message")?;
    let der = decode(field("request")?)?;
    let request = X509Req::from_der(&der)?;
    let key = request.public_key()?;
    let prefix = format!(
        "IUB:delegate:{guild}:{uid}:{}:{}:",
        hex(&sha256(&der)),
        hex(&sha256(cn.as_bytes()))
    );
    let mut verifier = Verifier::new(MessageDigest::sha384(), &key)?;
    verifier.update(msg.as_bytes())?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let checked = document["checked"].as_u64().ok_or("timestamp")?;
    if now < checked
        || now - checked > 60
        || !msg.starts_with(&prefix)
        || hex(&sha256(msg.as_bytes())) != rid
        || field("uid")? != uid.to_string()
        || field("id")? != rid
        || !request.verify(&key)?
        || !verifier.verify(&decode(field("signature")?)?)?
        || key.ec_key()?.group().curve_name() != Some(Nid::SECP384R1)
        || cn.trim().is_empty()
        || cn.chars().count() > 64
        || cn.chars().any(char::is_control)
        || !(1..=365).contains(&days)
        || root.not_after() <= &*Asn1Time::days_from_now(days)?
        || root.pathlen().is_some_and(|n| n < 2)
    {
        return Err("request, role confirmation or CA validity check failed".into());
    }
    let name = cn
        .replace('\\', "\\\\")
        .replace('/', "\\/")
        .replace('+', "\\+");
    let subject = format!("/CN={name}/UID={uid}");
    let archive = format!("approved/{rid}");
    fs::create_dir(&archive)?;
    let csr = format!("{archive}/request.pem");
    fs::write(&csr, request.to_pem()?)?;
    fs::write(
        format!("{archive}/approval.json"),
        serde_json::to_vec_pretty(&document)?,
    )?;
    let out = format!("{archive}/certificate.pem");
    ca(&[
        "-batch",
        "-utf8",
        "-notext",
        "-in",
        &csr,
        "-subj",
        &subject,
        "-days",
        &days.to_string(),
        "-out",
        &out,
    ])?;
    let cert = X509::from_pem(&fs::read(&out)?)?;
    if !cert.verify(&*root.public_key()?)?
        || !cert.public_key()?.public_eq(&key)
        || cert.pathlen() != Some(1)
    {
        return Err("issued certificate mismatch".into());
    }
    println!("{out}");
    Ok(())
}
fn revoke(root: &X509, rid: &str) -> Result<()> {
    let archived = format!("approved/{rid}/certificate.pem");
    let cert = X509::from_pem(&fs::read(&archived)?)?;
    if cert.to_der()? != X509::from_pem(&fs::read(format!("{rid}.revoke.pem"))?)?.to_der()?
        || !cert.verify(&*root.public_key()?)?
    {
        return Err("unknown certificate".into());
    }
    let serial = cert.serial_number().to_bn()?.to_hex_str()?.to_string();
    let index = fs::read_to_string("index")?;
    if !index
        .lines()
        .any(|line| line.starts_with("R\t") && line.split('\t').nth(3) == Some(&serial))
    {
        ca(&["-revoke", &archived])?;
    }
    ca(&["-gencrl", "-out", "root.crl.next"])?;
    let crl = X509Crl::from_pem(&fs::read("root.crl.next")?)?;
    if !crl.verify(&*root.public_key()?)?
        || !matches!(crl.get_by_cert(&cert), CrlStatus::Revoked(_))
    {
        return Err("CRL verification failed".into());
    }
    println!("root.crl.next");
    Ok(())
}
fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let rid = args.get(1).ok_or("missing request id")?;
    if rid.len() != 64 || !rid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid request id".into());
    }
    if fs::read("root-admin.cnf")? != include_bytes!("root-admin.cnf")
        || !Path::new("approved").is_dir()
    {
        return Err("offline directory".into());
    }
    let root = X509::from_pem(&fs::read("root.pem")?)?;
    match args[0].as_str() {
        "approve" if args.len() == 5 => approve(
            &root,
            rid,
            args[2].parse()?,
            args[3].parse()?,
            args[4].parse()?,
        ),
        "revoke" if args.len() == 2 => revoke(&root, rid),
        _ => Err("approve ID GUILD UID DAYS | revoke ID".into()),
    }
}
