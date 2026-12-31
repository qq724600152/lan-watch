//! 域名注册数据（RDAP）查询与解析：注册到期、状态、注册商、权威 NS。
//!
//! 可靠性原则（不信任任何未经校验的数据）：
//! - 仅使用 HTTPS 的 ICANN RDAP 引导服务（rdap.org → 注册局权威端点）；
//! - 响应体上限 1 MiB，超限即失败；
//! - 解析出的到期时间必须落在 1990-01-01 ~ 2100-01-01，否则视为无效数据；
//! - 任何失败只产生 error，**不覆盖**上一次成功写入的真实数据（由 store 层保证）；
//! - IP 目标不适用（无注册概念），显式返回 not_applicable；
//! - NS 查询失败时宁可留空，也绝不编造 DNS 服务商。

use chrono::DateTime;
use serde_json::Value;

pub const RDAP_BASE_DEFAULT: &str = "https://rdap.org/domain/";

/// 允许的到期时间区间（Unix 毫秒），之外一律判为无效数据。
const MIN_TS_MS: i64 = 631_152_000_000; // 1990-01-01
const MAX_TS_MS: i64 = 4_102_444_800_000; // 2100-01-01

/// 域名注册信息探测结果。
#[derive(Debug, Clone, serde::Serialize)]
pub struct DomainInfo {
    pub ok: bool,
    pub error: Option<String>,
    /// rdap = RDAP 权威数据；not_applicable = IP 目标无注册概念
    pub source: String,
    /// 注册到期（Unix 毫秒）；仅在校验通过后填写
    pub expiration: Option<i64>,
    pub days_left: Option<i64>,
    /// RDAP status 列表（如 clientTransferProhibited）
    pub statuses: Vec<String>,
    pub registrar: Option<String>,
    /// 权威 NS 主机名（小写、去尾点、排序）
    pub nameservers: Vec<String>,
    /// 按 NS 后缀识别的 DNS 服务商；无法识别时为 None（绝不猜测）
    pub dns_provider: Option<String>,
}

impl DomainInfo {
    fn failed(message: String) -> Self {
        Self {
            ok: false,
            error: Some(message),
            source: "rdap".into(),
            expiration: None,
            days_left: None,
            statuses: Vec::new(),
            registrar: None,
            nameservers: Vec::new(),
            dns_provider: None,
        }
    }
}

/// 是否为可查询注册数据的域名（非 IP、含点、无非法字符）。
pub fn is_registrable_domain(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let host = host.trim_end_matches('.').to_lowercase();
    !host.is_empty()
        && host.contains('.')
        && host
            .split('.')
            .all(|label| !label.is_empty() && label.len() <= 63)
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

fn parse_event_ts(raw: &str) -> Option<i64> {
    let ts = DateTime::parse_from_rfc3339(raw).ok()?.timestamp_millis();
    (MIN_TS_MS..=MAX_TS_MS).contains(&ts).then_some(ts)
}

/// 从 RDAP JSON 提取域名信息；关键字段缺失/非法视为失败，绝不半信半疑。
pub fn parse_rdap(body: &str, now_ms: i64) -> DomainInfo {
    let json: Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(err) => return DomainInfo::failed(format!("RDAP JSON 解析失败: {err}")),
    };
    let mut info = DomainInfo {
        ok: true,
        error: None,
        source: "rdap".into(),
        expiration: None,
        days_left: None,
        statuses: Vec::new(),
        registrar: None,
        nameservers: Vec::new(),
        dns_provider: None,
    };
    if let Some(statuses) = json.get("status").and_then(Value::as_array) {
        info.statuses = statuses
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
    }
    if let Some(events) = json.get("events").and_then(Value::as_array) {
        for event in events {
            if event.get("eventAction").and_then(Value::as_str) == Some("expiration")
                && let Some(raw) = event.get("eventDate").and_then(Value::as_str)
            {
                match parse_event_ts(raw) {
                    Some(ts) => info.expiration = Some(ts),
                    None => {
                        return DomainInfo::failed(format!("到期时间非法（超出可信区间）: {raw}"));
                    }
                }
            }
        }
    }
    if info.expiration.is_none() {
        // RDAP 正常但注册局未提供到期（部分 ccTLD）：明确标注，而非编造
        return DomainInfo::failed("注册局未提供到期日期（该 TLD 暂不支持）".into());
    }
    info.days_left = Some((info.expiration.unwrap() - now_ms) / 86_400_000);
    if let Some(nameservers) = json.get("nameservers").and_then(Value::as_array) {
        for ns in nameservers {
            if let Some(name) = ns.get("ldhName").and_then(Value::as_str) {
                let mut name = name.trim_end_matches('.').to_lowercase();
                // NS 主机名白名单化，杜绝异常字符混入
                name.retain(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
                if name.contains('.') {
                    info.nameservers.push(name);
                }
            }
        }
        info.nameservers.sort();
        info.nameservers.dedup();
    }
    if let Some(entities) = json.get("entities").and_then(Value::as_array) {
        for entity in entities {
            let is_registrar = entity
                .get("roles")
                .and_then(Value::as_array)
                .is_some_and(|roles| roles.iter().any(|r| r.as_str() == Some("registrar")));
            if !is_registrar {
                continue;
            }
            if let Some(vcard) = entity.get("vcardArray").and_then(Value::as_array)
                && vcard.len() >= 2
                && let Some(rows) = vcard[1].as_array()
            {
                for row in rows {
                    if row.get(0).and_then(Value::as_str) == Some("fn")
                        && let Some(name) = row.get(3).and_then(Value::as_str)
                    {
                        info.registrar = Some(name.to_string());
                    }
                }
            }
        }
    }
    info.dns_provider = dns_provider_for(&info.nameservers);
    info
}

/// 对域名执行一次 RDAP 查询（HTTPS，30s 总超时，响应体 ≤1 MiB）。
/// `rdap_base` 可用环境变量 `LANWATCH_RDAP_BASE` 覆盖（默认 `https://rdap.org/domain/`）。
pub async fn query_domain(host: &str, rdap_base: &str, now_ms: i64) -> DomainInfo {
    if !is_registrable_domain(host) {
        let mut info = DomainInfo::failed("非域名目标（IP 无注册概念）".into());
        info.source = "not_applicable".into();
        info.ok = true;
        info.error = None;
        return info;
    }
    let host = host.trim_end_matches('.').to_lowercase();
    let base = rdap_base.trim_end_matches('/');
    let url = format!("{base}/{host}");
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::task::spawn_blocking(move || query_blocking(&url)),
    )
    .await;
    match result {
        Ok(Ok(Ok(body))) => parse_rdap(&body, now_ms),
        Ok(Ok(Err(err))) => DomainInfo::failed(format!("RDAP 查询失败: {err}")),
        Ok(Err(err)) => DomainInfo::failed(format!("RDAP 任务异常: {err}")),
        Err(_) => DomainInfo::failed("RDAP 查询超时（>30s）".into()),
    }
}

fn query_blocking(url: &str) -> anyhow::Result<String> {
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(25))
        .user_agent("lan-watch/1.0")
        .build();
    let response = agent.get(url).call()?;
    let mut reader = std::io::Read::take(response.into_reader(), 1024 * 1024);
    let mut body = String::new();
    std::io::Read::read_to_string(&mut reader, &mut body)?;
    Ok(body)
}

/// RDAP base（环境变量覆盖仅用于测试注入）。
pub fn rdap_base() -> String {
    std::env::var("LANWATCH_RDAP_BASE").unwrap_or_else(|_| RDAP_BASE_DEFAULT.into())
}

/// 按权威 NS 主机名后缀识别 DNS 服务商；未收录的后缀返回 None（不猜测）。
pub fn dns_provider_for(nameservers: &[String]) -> Option<String> {
    const MAP: &[(&str, &str)] = &[
        ("cloudflare.com", "Cloudflare"),
        ("awsdns", "Amazon Route 53"),
        ("googledomains.com", "Google Cloud DNS"),
        ("ns.google.com", "Google Cloud DNS"),
        ("dnspod.net", "DNSPod（腾讯云）"),
        ("tencentcloudcli.com", "腾讯云 DNS"),
        ("aliyundns.com", "阿里云 DNS"),
        ("alidns.com", "阿里云 DNS"),
        ("aliyun.com", "阿里云 DNS"),
        ("hichina.com", "阿里云（万网）"),
        ("azure-dns", "Microsoft Azure DNS"),
        ("ultradns", "UltraDNS"),
        ("akam.net", "Akamai"),
        ("nsone.net", "NS1"),
        ("dnsmadeeasy.com", "DNS Made Easy"),
        ("constellix.com", "Constellix"),
        ("dynect.net", "Oracle Dyn"),
        ("digitalocean.com", "DigitalOcean"),
        ("linode.com", "Linode"),
        ("hetzner", "Hetzner"),
        ("ovh.net", "OVH"),
        ("gandi.net", "Gandi"),
        ("huaweicloud", "华为云 DNS"),
        ("dns.baidu.com", "百度智能云"),
        ("west.cn", "西部数码"),
        ("xinnet.com", "新网"),
        ("gname-dns.com", "Gname"),
        ("zdns.cn", "ZDNS"),
    ];
    for (needle, provider) in MAP {
        if nameservers.iter().any(|ns| ns.contains(needle)) {
            return Some(provider.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "ldhName": "EXAMPLE.COM",
      "status": ["client transfer prohibited"],
      "events": [
        {"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"},
        {"eventAction":"expiration","eventDate":"2027-08-13T04:00:00Z"}
      ],
      "nameservers": [
        {"ldhName":"A.IANA-SERVERS.NET."},
        {"ldhName":"B.IANA-SERVERS.NET"}
      ],
      "entities": [
        {"roles":["registrar"],"vcardArray":["vcard",[
          ["version",{},"text","4.0"],
          ["fn",{},"text","RESERVED-Internet Assigned Numbers Authority"]
        ]]}
      ]
    }"#;

    fn now() -> i64 {
        DateTime::parse_from_rfc3339("2026-12-31T00:00:00Z")
            .unwrap()
            .timestamp_millis()
    }

    #[test]
    fn parse_rdap_extracts_all_fields() {
        let info = parse_rdap(SAMPLE, now());
        assert!(info.ok);
        assert_eq!(info.source, "rdap");
        assert!(info.expiration.is_some());
        assert_eq!(info.statuses, vec!["client transfer prohibited"]);
        assert_eq!(
            info.nameservers,
            vec!["a.iana-servers.net", "b.iana-servers.net"]
        );
        assert_eq!(info.dns_provider, None);
        assert_eq!(
            info.registrar.as_deref(),
            Some("RESERVED-Internet Assigned Numbers Authority")
        );
    }

    #[test]
    fn missing_expiration_is_failure_not_guess() {
        let body = r#"{"ldhName":"example.com","events":[{"eventAction":"registration","eventDate":"2026-01-01T00:00:00Z"}]}"#;
        let info = parse_rdap(body, now());
        assert!(!info.ok);
        assert!(info.error.unwrap().contains("未提供到期日期"));
    }

    #[test]
    fn absurd_expiration_is_rejected() {
        let body =
            r#"{"events":[{"eventAction":"expiration","eventDate":"1900-01-01T00:00:00Z"}]}"#;
        let info = parse_rdap(body, now());
        assert!(!info.ok);
        assert!(info.error.unwrap().contains("非法"));
        let body =
            r#"{"events":[{"eventAction":"expiration","eventDate":"2200-01-01T00:00:00Z"}]}"#;
        assert!(!parse_rdap(body, now()).ok);
        let body = r#"{"events":[{"eventAction":"expiration","eventDate":"not-a-date"}]}"#;
        assert!(!parse_rdap(body, now()).ok);
    }

    #[test]
    fn provider_map_recipes_known_suffixes() {
        assert_eq!(
            dns_provider_for(&["ns1.cloudflare.com".into()]).as_deref(),
            Some("Cloudflare")
        );
        assert_eq!(
            dns_provider_for(&["ns-123.awsdns-45.com".into()]).as_deref(),
            Some("Amazon Route 53")
        );
        assert_eq!(
            dns_provider_for(&["ns3.dnspod.net".into()]).as_deref(),
            Some("DNSPod（腾讯云）")
        );
        assert_eq!(dns_provider_for(&["ns1.unknown-isp.example".into()]), None);
        assert_eq!(dns_provider_for(&[]), None);
    }

    #[test]
    fn ip_targets_are_not_applicable() {
        let info = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async { query_domain("127.0.0.1", "https://rdap.org/domain/", now()).await });
        assert!(info.ok);
        assert_eq!(info.source, "not_applicable");
        assert!(info.expiration.is_none());
    }
}
