//! 证书监测：对特定域名或 IP 做 TLS 握手并解析证书有效期等具体信息。
//!
//! 设计要点：
//! - 仅完成握手取证书即断开（不发 HTTP 请求），带总超时，避免目标不可达拖死任务；
//! - 接受任意证书链（含自签），监测的正是「这张证书是什么、何时到期」，验证由用户自行决定；
//! - 域名走 SNI，IP 直连（rustls 对 IP ServerName 不发送 SNI，符合连接语义）；
//! - 解析失败/握手失败都归入 `ok=false` 并给出原因，前端按 error 态展示。

use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::{ClientConfig, ClientConnection};
use rustls_pki_types::ServerName;
use std::fmt::Debug;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;
use x509_parser::prelude::*;

/// 单条证书监测结果。
#[derive(Debug, Clone, serde::Serialize)]
pub struct CertInfo {
    pub ok: bool,
    pub error: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    /// Unix 毫秒；握手成功但解析失败时可能为 None。
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    /// 相对探测时刻的剩余天数（可为负=已过期）。
    pub days_left: Option<i64>,
    /// SAN DNS 名称（JSON 数组序列化存放）。
    pub san: Vec<String>,
    pub fingerprint: Option<String>,
}

/// 解析 `host` 或 `host:port`；`[IPv6]:port` 与裸 IPv6 均支持。
pub fn parse_target(raw: &str) -> anyhow::Result<(String, u16)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 253 {
        anyhow::bail!("目标长度需在 1~253 字符");
    }
    if let Some(rest) = raw.strip_prefix('[') {
        // [IPv6]:port
        let Some((ip, port)) = rest.split_once(']') else {
            anyhow::bail!("非法 IPv6 目标: {raw}");
        };
        let port = port
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| anyhow::anyhow!("非法端口: {raw}"))?
            .unwrap_or(443);
        if port == 0 {
            anyhow::bail!("端口不能为 0");
        }
        if ip.parse::<std::net::IpAddr>().is_err() {
            anyhow::bail!("非法 IPv6 地址: {ip}");
        }
        return Ok((ip.trim_matches('[').to_string(), port));
    }
    let (host, port) = match raw.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => {
            let port = p
                .parse::<u16>()
                .map_err(|_| anyhow::anyhow!("非法端口: {raw}"))?;
            if port == 0 {
                anyhow::bail!("端口不能为 0");
            }
            (h.to_string(), port)
        }
        // 裸 IPv6（多冒号）或无端口
        _ => (raw.to_string(), 443u16),
    };
    if host.parse::<std::net::IpAddr>().is_err()
        && !host
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63)
    {
        anyhow::bail!("非法主机名: {host}");
    }
    Ok((host, port))
}

/// 告警分级：expired(过期) / critical / warn / ok。
/// 供前端配色与闪烁；阈值来自配置（cert_warn_days / cert_critical_days）。
pub fn severity(days_left: i64, warn_days: u32, critical_days: u32) -> &'static str {
    if days_left < 0 {
        "expired"
    } else if days_left <= critical_days as i64 {
        "critical"
    } else if days_left <= warn_days as i64 {
        "warn"
    } else {
        "ok"
    }
}

/// 危险验证器：接受任意证书链。监测工具的职责是「读取证书」，
/// 证书有效性判断交给告警分级与用户。
#[derive(Debug)]
struct AcceptAnyServer;

impl ServerCertVerifier for AcceptAnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
        ]
    }
}

fn tls_config() -> Arc<ClientConfig> {
    static CONFIG: std::sync::OnceLock<Arc<ClientConfig>> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = Arc::new(default_provider());
            let verifier = AcceptAnyServer;
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
                .expect("TLS 版本组合无效")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth()
                .into()
        })
        .clone()
}

/// 2.5.4.3（commonName）的 DER 编码字节。
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

fn rdns_name(rdns: &x509_parser::x509::RelativeDistinguishedName) -> Option<String> {
    rdns.iter()
        .find(|attr| attr.attr_type().as_bytes() == OID_COMMON_NAME)
        .and_then(|attr| attr.as_str().ok())
        .map(|s| s.to_string())
}

fn parse_certificate(der: &[u8], now_ms: i64) -> CertInfo {
    let mut info = CertInfo {
        ok: true,
        error: None,
        subject: None,
        issuer: None,
        not_before: None,
        not_after: None,
        days_left: None,
        san: Vec::new(),
        fingerprint: None,
    };
    let parsed = match parse_x509_certificate(der) {
        Ok((_, cert)) => cert,
        Err(err) => {
            info.ok = false;
            info.error = Some(format!("证书解析失败: {err}"));
            return info;
        }
    };
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(der);
    info.fingerprint = Some(
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    );
    info.subject = parsed.subject().iter_rdn().find_map(rdns_name);
    info.issuer = parsed.issuer().iter_rdn().find_map(rdns_name);
    let validity = parsed.validity();
    let nb = validity.not_before.timestamp() as i64 * 1000;
    let na = validity.not_after.timestamp() as i64 * 1000;
    info.not_before = Some(nb);
    info.not_after = Some(na);
    info.days_left = Some((na - now_ms) / 86_400_000);
    if let Ok(Some(ext)) = parsed.subject_alternative_name() {
        info.san = ext
            .value
            .general_names
            .iter()
            .filter_map(|gn| match gn {
                GeneralName::DNSName(name) => Some(name.to_string()),
                _ => None,
            })
            .collect();
    }
    info
}

fn failed_info(message: String) -> CertInfo {
    CertInfo {
        ok: false,
        error: Some(message),
        subject: None,
        issuer: None,
        not_before: None,
        not_after: None,
        days_left: None,
        san: Vec::new(),
        fingerprint: None,
    }
}

/// 对 `host:port` 完成一次 TLS 握手并解析叶子证书；整体超时 `timeout`。
pub async fn probe(host: &str, port: u16, timeout: Duration) -> CertInfo {
    let host = host.to_string();
    let joined = tokio::time::timeout(
        timeout,
        tokio::task::spawn_blocking(move || probe_blocking(&host, port)),
    )
    .await;
    match joined {
        Ok(Ok(Ok(info))) => info,
        Ok(Ok(Err(err))) => failed_info(format!("探测失败: {err}")),
        Ok(Err(err)) => failed_info(format!("探测任务异常: {err}")),
        Err(_) => failed_info(format!("探测超时（>{timeout:?}）")),
    }
}

fn probe_blocking(host: &str, port: u16) -> anyhow::Result<CertInfo> {
    let addr = format!("{host}:{port}");
    let mut stream =
        TcpStream::connect(&addr).map_err(|err| anyhow::anyhow!("TCP 连接失败: {err}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|err| anyhow::anyhow!("ServerName 构造失败: {err}"))?;
    let mut conn = ClientConnection::new(tls_config(), server_name)
        .map_err(|err| anyhow::anyhow!("TLS 会话创建失败: {err}"))?;
    // 只握手取证书即断开；不发送任何应用层数据。
    conn.complete_io(&mut stream)
        .map_err(|err| anyhow::anyhow!("TLS 握手失败: {err}"))?;
    let now_ms = crate::store::now_ms();
    let leaf = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| anyhow::anyhow!("服务器未提供证书"))?;
    Ok(parse_certificate(leaf.as_ref(), now_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_supports_host_port_and_ipv6() {
        assert_eq!(
            parse_target("example.com").unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(
            parse_target("example.com:8443").unwrap(),
            ("example.com".into(), 8443)
        );
        assert_eq!(
            parse_target("127.0.0.1:9443").unwrap(),
            ("127.0.0.1".into(), 9443)
        );
        assert_eq!(parse_target("::1").unwrap(), ("::1".into(), 443));
        assert_eq!(parse_target("[::1]:9443").unwrap(), ("::1".into(), 9443));
        assert!(parse_target("").is_err());
        assert!(parse_target("example.com:0").is_err());
        assert!(parse_target("example.com:notaport").is_err());
        assert!(parse_target("[::1").is_err());
        assert!(parse_target(&"a".repeat(254)).is_err());
    }

    #[test]
    fn severity_levels_follow_thresholds() {
        assert_eq!(severity(-1, 30, 7), "expired");
        assert_eq!(severity(0, 30, 7), "critical");
        assert_eq!(severity(7, 30, 7), "critical");
        assert_eq!(severity(8, 30, 7), "warn");
        assert_eq!(severity(30, 30, 7), "warn");
        assert_eq!(severity(31, 30, 7), "ok");
    }

    #[test]
    fn debug_real_probe() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let info = probe("cloudflare.com", 443, Duration::from_secs(15)).await;
            eprintln!(
                "DBG real probe: ok={} error={:?} subject={:?} days={:?} fp={:?}",
                info.ok, info.error, info.subject, info.days_left, info.fingerprint
            );
            assert!(info.ok, "真实 TLS 探测应成功: {:?}", info.error);
            assert!(info.subject.as_deref().unwrap_or("").contains("cloudflare"));
        });
    }

    #[test]
    fn probe_fails_fast_for_unreachable_target() {
        // 不监听的回环端口：立即连接拒绝而非超时
        let port = free_tcp_port();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let info = probe("127.0.0.1", port, Duration::from_secs(3)).await;
            assert!(!info.ok);
            assert!(info.error.unwrap().contains("TCP 连接失败"));
        });
    }

    fn free_tcp_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }
}
