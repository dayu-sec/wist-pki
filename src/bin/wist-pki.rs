//! `wist-pki` 命令行：把栈脚本里的密钥/证书生成逻辑固化成 Rust。
//!
//! 子命令：
//!   key ensure    --key PATH [--alg p384|ed25519] [--public-line PATH]
//!   ca ensure     --cert PATH --key PATH --cn NAME --days N [--if-exists keep|error]
//!   leaf ensure   --cert PATH --key PATH --cn NAME --san SPEC... --days N
//!                 (--ca-cert PATH --ca-key PATH | --self-signed)
//!                 [--eku serverAuth|clientAuth] [--refresh missing|san]
//!                 [--san-stamp PATH]
//!
//! 所有新生成的密钥统一 ECDSA P-384（读取已有较旧算法密钥仅用于幂等/导出公钥）。

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P384_SHA384, SanType,
};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
};
use time::{Duration, OffsetDateTime};
use wist_pki::inspect::first_certificate_der;
use wist_pki::{CertificateAuthority, fs as pki_fs};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

const CLIENT_NOT_BEFORE_SKEW_SECONDS: i64 = 300;

fn main() {
    if let Err(error) = run() {
        eprintln!("错误：{error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().map(String::as_str) else {
        return Err(usage());
    };
    if command == "-h" || command == "--help" || command == "help" {
        println!("{}", usage());
        return Ok(());
    }
    let Some(subcommand) = args.get(1).map(String::as_str) else {
        return Err(usage());
    };
    let opts = Opts::parse(&args[2..])?;
    match (command, subcommand) {
        ("key", "ensure") => key_ensure(&opts),
        ("ca", "ensure") => ca_ensure(&opts),
        ("leaf", "ensure") => leaf_ensure(&opts),
        _ => Err(format!("未知命令：{command} {subcommand}\n{}", usage())),
    }
}

fn usage() -> String {
    "用法：\n  wist-pki key ensure --key PATH [--alg p384|ed25519] [--public-line PATH]\n  wist-pki ca ensure --cert PATH --key PATH --cn NAME --days N [--if-exists keep|error]\n  wist-pki leaf ensure --cert PATH --key PATH --cn NAME --san SPEC... --days N (--ca-cert PATH --ca-key PATH | --self-signed) [--eku serverAuth|clientAuth] [--refresh missing|san] [--san-stamp PATH]".to_string()
}

#[derive(Default)]
struct Opts {
    values: BTreeMap<String, Vec<String>>,
    flags: BTreeSet<String>,
}

impl Opts {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut opts = Self::default();
        let mut index = 0;
        while index < args.len() {
            let arg = &args[index];
            if !arg.starts_with("--") {
                return Err(format!("未知参数：{arg}"));
            }
            if matches!(arg.as_str(), "--self-signed" | "--force") {
                opts.flags.insert(arg.clone());
                index += 1;
                continue;
            }
            let Some(value) = args.get(index + 1) else {
                return Err(format!("{arg} 缺少参数值"));
            };
            opts.values
                .entry(arg.clone())
                .or_default()
                .push(value.clone());
            index += 2;
        }
        Ok(opts)
    }

    fn one(&self, key: &str) -> Option<String> {
        self.values.get(key).and_then(|items| items.last().cloned())
    }

    fn all(&self, key: &str) -> Vec<String> {
        self.values.get(key).cloned().unwrap_or_default()
    }

    fn require(&self, key: &str) -> Result<String, String> {
        self.one(key).ok_or_else(|| format!("缺少参数 {key}"))
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
}

fn key_ensure(opts: &Opts) -> Result<(), String> {
    let path = opts.require("--key")?;
    let path = Path::new(&path);
    let alg = opts.one("--alg").unwrap_or_else(|| "p384".to_string());
    if path.exists() {
        println!("  密钥已存在，跳过：{}", path.display());
    } else {
        let key = match alg.as_str() {
            "p384" | "ecdsa-p384-sha384" => KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
                .map_err(|err| format!("生成 P-384 密钥失败：{err}"))?,
            "ed25519" => KeyPair::generate_for(&rcgen::PKCS_ED25519)
                .map_err(|err| format!("生成 Ed25519 密钥失败：{err}"))?,
            other => return Err(format!("不支持的密钥算法：{other}")),
        };
        pki_fs::write_pem(path, &key.serialize_pem(), 0o600)?;
        println!("  已生成密钥：{}（{alg}）", path.display());
    }
    if let Some(pub_path) = opts.one("--public-line") {
        let line = public_line_from_key(path)?;
        let pub_path = Path::new(&pub_path);
        write_if_changed(pub_path, &format!("{line}\n"), 0o644)?;
        println!("  已派生公钥行：{}", pub_path.display());
    }
    Ok(())
}

fn ca_ensure(opts: &Opts) -> Result<(), String> {
    let cert_path = opts.require("--cert")?;
    let key_path = opts.require("--key")?;
    let cn = opts.require("--cn")?;
    let days = parse_days(opts)?;
    let mode = opts
        .one("--if-exists")
        .unwrap_or_else(|| "keep".to_string());
    let cert = Path::new(&cert_path);
    let key = Path::new(&key_path);
    if cert.exists() && key.exists() {
        if mode == "error" {
            return Err(format!(
                "已存在 CA 私钥：{}，拒绝覆盖（FORCE=1 才可轮换）",
                key.display()
            ));
        }
        println!("  CA 已存在，跳过：{}", cert.display());
        return Ok(());
    }
    if cert.exists() || key.exists() {
        return Err(format!(
            "CA 不完整：{} 与 {} 必须同时存在",
            cert.display(),
            key.display()
        ));
    }
    let (_, cert_pem, key_pem) = CertificateAuthority::generate_with_days(&cn, days)?;
    pki_fs::write_pem(cert, &cert_pem, 0o644)?;
    pki_fs::write_pem(key, &key_pem, 0o600)?;
    println!("  已生成 CA：{}（P-384）", cert.display());
    Ok(())
}

fn leaf_ensure(opts: &Opts) -> Result<(), String> {
    let cert_path = opts.require("--cert")?;
    let key_path = opts.require("--key")?;
    let cn = opts.require("--cn")?;
    let days = parse_days(opts)?;
    let sans = parse_sans(&opts.all("--san"))?;
    let self_signed = opts.flag("--self-signed");
    let eku = opts
        .one("--eku")
        .unwrap_or_else(|| "serverAuth".to_string());
    let client_auth = match eku.as_str() {
        "serverAuth" => false,
        "clientAuth" => true,
        other => return Err(format!("不支持的 EKU：{other}")),
    };
    let refresh = opts
        .one("--refresh")
        .unwrap_or_else(|| "missing".to_string());
    let cert = Path::new(&cert_path);
    let key = Path::new(&key_path);

    if cert.exists() && key.exists() {
        if refresh == "missing" {
            println!("  叶证书已存在，跳过：{}", cert.display());
            write_san_stamp(opts, &sans)?;
            return Ok(());
        }
        if refresh != "san" {
            return Err(format!("不支持的 --refresh：{refresh}"));
        }
        let existing_key = KeyPair::from_pem(&pki_fs::read_pem(key)?)
            .map_err(|err| format!("解析私钥 {} 失败：{err}", key.display()))?;
        let cert_pem = pki_fs::read_pem(cert)?;
        let cert_der = first_certificate_der(&cert_pem)?;
        let (_, parsed) = X509Certificate::from_der(&cert_der)
            .map_err(|err| format!("解析证书 {} 失败：{err}", cert.display()))?;
        let pair_ok = parsed.public_key().raw == existing_key.public_key_der().as_slice();
        let chain_ok = if self_signed {
            parsed.verify_signature(None).is_ok()
        } else {
            let ca_cert = opts.require("--ca-cert")?;
            let ca_pem = pki_fs::read_pem(Path::new(&ca_cert))?;
            let ca_der = first_certificate_der(&ca_pem)?;
            let (_, ca_parsed) = X509Certificate::from_der(&ca_der)
                .map_err(|err| format!("解析 CA 证书 {ca_cert} 失败：{err}"))?;
            parsed
                .verify_signature(Some(ca_parsed.public_key()))
                .is_ok()
        };
        if pair_ok && chain_ok && cert_covers(&parsed, &sans) {
            println!("  叶证书已覆盖所需 SAN，跳过：{}", cert.display());
            write_san_stamp(opts, &sans)?;
            return Ok(());
        }
        println!("  叶证书需重签（CA/SAN/配对不满足）：{}", cert.display());
    }

    let (key_pair, key_generated) = if key.exists() {
        let pair = KeyPair::from_pem(&pki_fs::read_pem(key)?)
            .map_err(|err| format!("解析私钥 {} 失败：{err}", key.display()))?;
        (pair, false)
    } else {
        let pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
            .map_err(|err| format!("生成 P-384 密钥失败：{err}"))?;
        (pair, true)
    };

    let mut csr_params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn.clone());
    csr_params.distinguished_name = dn;
    let csr_pem = csr_params
        .serialize_request(&key_pair)
        .map_err(|err| format!("生成 CSR 失败：{err}"))?
        .pem()
        .map_err(|err| format!("CSR 编码 PEM 失败：{err}"))?;

    let cert_pem = if self_signed {
        self_signed_leaf(&key_pair, &cn, &sans, days, client_auth)?
    } else {
        let ca_cert = opts.require("--ca-cert")?;
        let ca_key = opts.require("--ca-key")?;
        let ca = CertificateAuthority::load(Path::new(&ca_cert), Path::new(&ca_key))?;
        let dns: Vec<String> = sans
            .iter()
            .filter_map(|san| match san {
                SanSpec::Dns(name) => Some(name.clone()),
                SanSpec::Ip(_) => None,
            })
            .collect();
        let ips: Vec<IpAddr> = sans
            .iter()
            .filter_map(|san| match san {
                SanSpec::Ip(ip) => Some(*ip),
                SanSpec::Dns(_) => None,
            })
            .collect();
        let ttl = days
            .checked_mul(86_400)
            .ok_or_else(|| "证书有效期溢出".to_string())?;
        ca.issue_leaf(&csr_pem, &cn, &dns, &ips, client_auth, ttl)?
            .certificate_pem
    };

    if key_generated {
        pki_fs::write_pem(key, &key_pair.serialize_pem(), 0o600)?;
    }
    pki_fs::write_pem(cert, &cert_pem, 0o644)?;
    println!("  已签发叶证书：{}", cert.display());
    write_san_stamp(opts, &sans)?;
    Ok(())
}

fn self_signed_leaf(
    key: &KeyPair,
    cn: &str,
    sans: &[SanSpec],
    days: i64,
    client_auth: bool,
) -> Result<String, String> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn.to_string());
    params.distinguished_name = dn;
    params.subject_alt_names = rcgen_sans(sans)?;
    params.is_ca = IsCa::ExplicitNoCa;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::seconds(CLIENT_NOT_BEFORE_SKEW_SECONDS);
    params.not_after = now + Duration::days(days.max(1));
    if client_auth {
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    } else {
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    }
    let cert = params
        .self_signed(key)
        .map_err(|err| format!("生成自签叶证书失败：{err}"))?;
    Ok(cert.pem())
}

fn public_line_from_key(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("读取私钥 {} 失败：{err}", path.display()))?;
    let block = pem::parse(&text).map_err(|err| format!("解析 PEM 失败：{err}"))?;
    let der = block.contents();
    let rng = SystemRandom::new();
    if let Ok(pair) = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, der, &rng) {
        let point = pair.public_key().as_ref();
        if point.len() == 97 {
            return Ok(format!("ecdsa-p384-sha384:{}", hex(point)));
        }
    }
    if let Ok(pair) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
        return Ok(hex(pair.public_key().as_ref()));
    }
    Err(format!(
        "无法识别私钥算法（{}）：只支持 Ed25519 与 ECDSA P-384",
        path.display()
    ))
}

fn parse_days(opts: &Opts) -> Result<i64, String> {
    let raw = opts.require("--days")?;
    let days: i64 = raw
        .parse()
        .map_err(|_| format!("--days 必须是非负整数：{raw}"))?;
    if days <= 0 {
        return Err("--days 必须 > 0".to_string());
    }
    Ok(days)
}

#[derive(Debug, Clone)]
enum SanSpec {
    Dns(String),
    Ip(IpAddr),
}

fn parse_sans(specs: &[String]) -> Result<Vec<SanSpec>, String> {
    let mut out = Vec::new();
    for raw in specs {
        for part in raw.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let spec = if let Some(dns) = part.strip_prefix("DNS:") {
                SanSpec::Dns(normalize_dns(dns)?)
            } else if let Some(ip) = part.strip_prefix("IP:") {
                let ip: IpAddr = ip
                    .trim()
                    .parse()
                    .map_err(|_| format!("非法的 IP SAN：{part}"))?;
                SanSpec::Ip(ip)
            } else if let Ok(ip) = part.parse::<IpAddr>() {
                SanSpec::Ip(ip)
            } else {
                SanSpec::Dns(normalize_dns(part)?)
            };
            if !out.iter().any(|existing| same_san(existing, &spec)) {
                out.push(spec);
            }
        }
    }
    Ok(out)
}

fn normalize_dns(raw: &str) -> Result<String, String> {
    let name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.chars().any(char::is_whitespace) || name.len() > 253 {
        return Err(format!("非法的 DNS SAN：{raw:?}"));
    }
    Ok(name)
}

fn same_san(left: &SanSpec, right: &SanSpec) -> bool {
    match (left, right) {
        (SanSpec::Dns(a), SanSpec::Dns(b)) => a == b,
        (SanSpec::Ip(a), SanSpec::Ip(b)) => a == b,
        _ => false,
    }
}

fn rcgen_sans(sans: &[SanSpec]) -> Result<Vec<SanType>, String> {
    let mut out = Vec::with_capacity(sans.len());
    for san in sans {
        match san {
            SanSpec::Dns(name) => {
                out.push(SanType::DnsName(
                    name.clone()
                        .try_into()
                        .map_err(|_| format!("非法的 DNS SAN：{name}"))?,
                ));
            }
            SanSpec::Ip(ip) => out.push(SanType::IpAddress(*ip)),
        }
    }
    Ok(out)
}

fn cert_covers(cert: &X509Certificate<'_>, wanted: &[SanSpec]) -> bool {
    let mut dns = Vec::new();
    let mut ips = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(value) => dns.push(value.to_ascii_lowercase()),
                GeneralName::IPAddress(bytes) => {
                    if let Some(ip) = ip_from_bytes(bytes) {
                        ips.push(ip);
                    }
                }
                _ => {}
            }
        }
    }
    wanted.iter().all(|spec| match spec {
        SanSpec::Dns(host) => dns.iter().any(|pattern| dns_covers(pattern, host)),
        SanSpec::Ip(ip) => ips.contains(ip),
    })
}

fn dns_covers(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if pattern == host {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    host.strip_suffix(suffix)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .is_some_and(|prefix| !prefix.is_empty() && !prefix.contains('.'))
}

fn ip_from_bytes(bytes: &[u8]) -> Option<IpAddr> {
    if bytes.len() == 4 {
        return Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        )));
    }
    if bytes.len() == 16 {
        let array: [u8; 16] = bytes.try_into().ok()?;
        return Some(IpAddr::V6(Ipv6Addr::from(array)));
    }
    None
}

fn write_san_stamp(opts: &Opts, sans: &[SanSpec]) -> Result<(), String> {
    let Some(path) = opts.one("--san-stamp") else {
        return Ok(());
    };
    let stamp = sans
        .iter()
        .map(|san| match san {
            SanSpec::Dns(name) => format!("DNS:{name}"),
            SanSpec::Ip(ip) => format!("IP:{ip}"),
        })
        .collect::<Vec<_>>()
        .join(",");
    write_if_changed(Path::new(&path), &stamp, 0o644)
}

fn write_if_changed(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    if let Ok(existing) = std::fs::read_to_string(path)
        && existing == content
    {
        return Ok(());
    }
    pki_fs::write_pem(path, content, mode)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
