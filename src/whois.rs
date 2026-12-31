//! WHOIS（TCP 43 端口）兜底查询：RDAP 全部不可达时的第二数据源。
//!
//! 查询链：whois.iana.org（或覆写端点）→ 应答中的 `whois:` 引荐服务器 →
//! 注册商/注册局 whois。解析采取白名单字段 + 严格校验：
//! - 到期日期必须可解析且落在 1990~2100 年，否则视为未获取；
//! - NS / 注册商字段做字符白名单过滤；
//! - 任何失败只产生 error，不覆盖已确认数据（store 层保证）。

use chrono::NaiveDateTime;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const MAX_RESPONSE: usize = 1024 * 1024;

/// 允许的到期时间区间（Unix 毫秒）。
const MIN_TS_MS: i64 = 631_152_000_000; // 1990-01-01
const MAX_TS_MS: i64 = 4_102_444_800_000; // 2100-01-01

fn read_all(stream: &mut TcpStream) -> anyhow::Result<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_RESPONSE {
            anyhow::bail!("WHOIS 应答超过 1 MiB 上限");
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// 对 whois 服务器发送查询并读取全部文本。
fn query_server(server: &str, domain: &str) -> anyhow::Result<String> {
    let mut stream = TcpStream::connect(server)
        .map_err(|err| anyhow::anyhow!("WHOIS 连接 {server} 失败: {err}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(8))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(8))).ok();
    stream
        .write_all(format!("{domain}\r\n").as_bytes())
        .map_err(|err| anyhow::anyhow!("WHOIS 发送失败: {err}"))?;
    read_all(&mut stream)
}

/// 尝试多种常见 whois 日期格式并做区间校验。
fn parse_expiry_date(value: &str) -> Option<i64> {
    let value = value.trim();
    let datetime_formats = [
        "%Y-%m-%dT%H:%M:%S%.fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S",
    ];
    for fmt in datetime_formats {
        if let Ok(ts) =
            NaiveDateTime::parse_from_str(value, fmt).map(|dt| dt.and_utc().timestamp_millis())
        {
            return (MIN_TS_MS..=MAX_TS_MS).contains(&ts).then_some(ts);
        }
    }
    // 纯日期格式：补午夜 00:00:00
    let date_formats = ["%Y-%m-%d", "%Y/%m/%d", "%d-%b-%Y"];
    for fmt in date_formats {
        if let Ok(date) = chrono::NaiveDate::parse_from_str(value, fmt)
            && let Some(midnight) = date.and_hms_opt(0, 0, 0)
        {
            let ts = midnight.and_utc().timestamp_millis();
            return (MIN_TS_MS..=MAX_TS_MS).contains(&ts).then_some(ts);
        }
    }
    None
}

fn field_value(text: &str, keys: &[&str]) -> Option<String> {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        for key in keys {
            if let Some(prefix_len) = lower.starts_with(key).then_some(key.len()) {
                // 从原始行取值（保留大小写：日期的 T/Z 等不可小写）
                let rest = &line[prefix_len..];
                let rest = rest.trim_start_matches([':', ' ']);
                let cleaned: String = rest
                    .chars()
                    .filter(|c| {
                        c.is_ascii_alphanumeric()
                            || *c == '-'
                            || *c == '.'
                            || *c == ' '
                            || *c == ':'
                    })
                    .collect();
                let cleaned = cleaned.trim();
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    None
}

fn collect_nameservers(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        for key in ["name server:", "nserver:", "nameserver:"] {
            if let Some(rest) = lower.strip_prefix(key) {
                let mut ns = rest.trim().to_lowercase();
                ns.retain(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
                if ns.contains('.') {
                    names.push(ns.trim_end_matches('.').to_string());
                }
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

/// WHOIS 查询入口：iana 引荐（可覆写端点）→ 注册局/注册商 → 解析。
/// `endpoint_override` 供测试注入（`host:port`）。
pub async fn query_domain(
    host: &str,
    endpoint_override: Option<&str>,
    now_ms: i64,
) -> crate::rdap::DomainInfo {
    let host = host.trim_end_matches('.').to_lowercase();
    let endpoint_override = endpoint_override.map(str::to_string);
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::task::spawn_blocking(move || query_blocking(&host, endpoint_override.as_deref())),
    )
    .await;
    match result {
        Ok(Ok(Ok(info))) => info,
        Ok(Ok(Err(err))) => {
            let mut info = crate::rdap::DomainInfo::failed(format!("WHOIS 查询失败: {err}"));
            info.source = "whois".into();
            info
        }
        Ok(Err(err)) => {
            let mut info = crate::rdap::DomainInfo::failed(format!("WHOIS 任务异常: {err}"));
            info.source = "whois".into();
            info
        }
        Err(_) => {
            let mut info = crate::rdap::DomainInfo::failed("WHOIS 查询超时（>20s）".into());
            info.source = "whois".into();
            info
        }
    }
    .with_days_left(now_ms)
}

/// 常见 TLD 的注册局 WHOIS 直连端点：中国等网络环境下 iana.org 常被墙，
/// 直连注册局 whois（verisign/cnnic 等）通常可达，是 RDAP 全失败时的关键兜底。
fn tld_direct_whois(host: &str) -> Option<String> {
    let tld = host.rsplit('.').next()?.to_lowercase();
    Some(
        match tld.as_str() {
            "com" | "net" => "whois.verisign-grs.com:43",
            "cn" => "whois.cnnic.cn:43",
            "org" => "whois.publicinterestregistry.net:43",
            "io" | "dev" | "app" | "fm" | "ai" | "cc" | "tv" => "whois.nic.google.com:43",
            "xyz" => "whois.nic.xyz:43",
            _ => return None,
        }
        .to_string(),
    )
}

fn query_blocking(
    host: &str,
    endpoint_override: Option<&str>,
) -> anyhow::Result<crate::rdap::DomainInfo> {
    let primary = endpoint_override.unwrap_or("whois.iana.org:43").to_string();
    // 查询队列：iana 引荐引导 → 引荐注册局 → 注册局 WHOIS 直连兜底
    //（中国等网络环境 iana.org 常不可达，直连 verisign/cnnic 通常可达）
    let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    queue.push_back(primary.clone());
    if let Some(direct) = tld_direct_whois(host) {
        queue.push_back(direct);
    }
    let mut queried: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut texts: Vec<String> = Vec::new();
    let mut failures: Vec<String> = Vec::new();
    while let Some(server) = queue.pop_front() {
        if !queried.insert(server.clone()) {
            continue;
        }
        match query_server(&server, host) {
            Ok(text) => {
                texts.push(text.clone());
                // iana 引荐到注册局 whois；引荐服务器插队到直连兜底之前（权威性更高）
                if server == primary
                    && let Some(referral) = field_value(&text, &["whois:"])
                {
                    let referral_server = if referral.contains(':') {
                        referral
                    } else {
                        format!("{referral}:43")
                    };
                    queue.push_front(referral_server);
                }
                // 拿到可解析的到期日期即提前收尾，减少不必要的查询
                if let Some(value) = field_value(
                    &text,
                    &[
                        "registry expiry date:",
                        "registrar registration expiration date:",
                        "expiration date:",
                        "expiry date:",
                        "expiration time:",
                        "paid-till:",
                        "expires:",
                    ],
                ) && parse_expiry_date(&value).is_some()
                {
                    break;
                }
            }
            Err(err) => failures.push(format!("{server}: {err}")),
        }
    }
    if texts.is_empty() {
        anyhow::bail!("全部 WHOIS 服务器不可达: {}", failures.join("；"));
    }
    let combined = texts.join("\n");
    let expiration = field_value(
        &combined,
        &[
            "registry expiry date:",
            "registrar registration expiration date:",
            "expiration date:",
            "expiry date:",
            "expiration time:",
            "paid-till:",
            "expires:",
        ],
    )
    .and_then(|v| parse_expiry_date(&v));
    let Some(expiration) = expiration else {
        anyhow::bail!("WHOIS 未提供可解析的到期日期（TLD 可能不支持）");
    };
    let nameservers = collect_nameservers(&combined);
    let dns_provider = crate::rdap::dns_provider_for(&nameservers);
    let registrar = field_value(&combined, &["registrar:"]);
    Ok(crate::rdap::DomainInfo {
        ok: true,
        error: None,
        source: "whois".into(),
        expiration: Some(expiration),
        days_left: None,
        statuses: Vec::new(),
        registrar,
        nameservers,
        dns_provider,
        queried_name: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_expiry_accepts_common_formats_and_rejects_outliers() {
        let base = NaiveDateTime::parse_from_str("2026-06-01 00:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap()
            .and_utc()
            .timestamp_millis();
        let day = 86_400_000i64;
        assert_eq!(
            parse_expiry_date("2027-08-13T04:00:00Z"),
            Some(
                NaiveDateTime::parse_from_str("2027-08-13 04:00:00", "%Y-%m-%d %H:%M:%S")
                    .unwrap()
                    .and_utc()
                    .timestamp_millis()
            )
        );
        assert!(parse_expiry_date("2027-08-13").is_some());
        assert!(parse_expiry_date("13-Aug-2027").is_some());
        assert!(parse_expiry_date("2027/08/13").is_some());
        assert_eq!(parse_expiry_date("not-a-date"), None);
        assert_eq!(parse_expiry_date("1899-01-01"), None);
        assert_eq!(parse_expiry_date("2200-01-01"), None);
        let _ = (base, day);
    }

    #[test]
    fn field_extraction_filters_whitelisted_chars() {
        let text = "Registry Expiry Date: 2027-08-13T04:00:00Z\nRegistrar: Example Registrar, Inc.\nName Server: NS1.EXAMPLE.COM\n";
        assert_eq!(
            field_value(text, &["registry expiry date:"]).as_deref(),
            Some("2027-08-13T04:00:00Z")
        );
        assert_eq!(
            field_value(text, &["registrar:"]).as_deref(),
            Some("Example Registrar Inc.")
        );
        assert_eq!(collect_nameservers(text), vec!["ns1.example.com"]);
    }

    #[test]
    fn tld_direct_whois_covers_common_tlds() {
        assert_eq!(
            tld_direct_whois("www.baidu.com").as_deref(),
            Some("whois.verisign-grs.com:43")
        );
        assert_eq!(
            tld_direct_whois("example.cn").as_deref(),
            Some("whois.cnnic.cn:43")
        );
        assert_eq!(tld_direct_whois("example.invalid"), None);
        assert_eq!(tld_direct_whois("localhost"), None);
    }

    #[test]
    fn query_fails_fast_for_unreachable_server() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let info = query_domain("example.invalid", Some("127.0.0.1:1"), 0).await;
            assert!(!info.ok);
            assert!(info.error.unwrap().contains("WHOIS"));
        });
    }

    #[test]
    fn whois_query_parses_registry_response_end_to_end() {
        use std::io::Write as _;
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 256];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                let _ = stream.write_all(
                    b"Domain Name: EXAMPLE.COM\r\nRegistry Expiry Date: 2027-08-13T04:00:00Z\r\nRegistrar: Example Registrar, Inc.\r\nName Server: NS1.EXAMPLE.COM\r\n\r\n",
                );
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });
        let now = NaiveDateTime::parse_from_str("2026-12-31 00:00:00", "%Y-%m-%d %H:%M:%S")
            .unwrap()
            .and_utc()
            .timestamp_millis();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let info = query_domain("example.com", Some(&format!("127.0.0.1:{port}")), now).await;
            assert!(info.ok, "whois 查询应成功: {:?}", info.error);
            assert_eq!(info.source, "whois");
            assert_eq!(info.days_left, Some(225));
            assert_eq!(info.registrar.as_deref(), Some("Example Registrar Inc."));
            assert_eq!(info.nameservers, vec!["ns1.example.com"]);
        });
    }
}
