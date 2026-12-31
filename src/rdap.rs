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
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};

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
    pub(crate) fn failed(message: String) -> Self {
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

    /// 依据到期时间补齐剩余天数（供 WHOIS 等后置解析的数据源复用）。
    pub(crate) fn with_days_left(mut self, now_ms: i64) -> Self {
        if let Some(expiration) = self.expiration {
            self.days_left = Some((expiration - now_ms) / 86_400_000);
        }
        self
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

/// 对域名执行一次查询：RDAP 多端点链（HTTPS）→ WHOIS 兜底（TCP 43）。
/// 任一数据源成功即返回；全部失败时聚合各端点原因。
/// `rdap_base` 可用环境变量 `LANWATCH_RDAP_BASE` 覆盖（仅测试注入，单端点模式）。
pub async fn query_domain(host: &str, rdap_base: &str, now_ms: i64) -> DomainInfo {
    if !is_registrable_domain(host) {
        let mut info = DomainInfo::failed("非域名目标（IP 无注册概念）".into());
        info.source = "not_applicable".into();
        info.ok = true;
        info.error = None;
        return info;
    }
    let host = host.trim_end_matches('.').to_lowercase();
    let override_base =
        if rdap_base.trim_end_matches('/') != RDAP_BASE_DEFAULT.trim_end_matches('/') {
            Some(rdap_base.to_string())
        } else {
            None
        };
    let urls = candidate_urls(&host, override_base.as_deref());
    let mut failures: Vec<String> = Vec::new();
    for url in &urls {
        let fetch_url = url.clone();
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            tokio::task::spawn_blocking(move || query_blocking(&fetch_url)),
        )
        .await;
        let outcome: Result<DomainInfo, String> = match result {
            Ok(Ok(Ok(body))) => {
                let info = parse_rdap(&body, now_ms);
                if info.ok {
                    return info;
                }
                Err(format!("{}: {}", url, info.error.unwrap_or_default()))
            }
            Ok(Ok(Err(err))) => Err(format!("{url}: {err}")),
            Ok(Err(err)) => Err(format!("{url}: 任务异常 {err}")),
            Err(_) => Err(format!("{url}: 超时 >15s")),
        };
        if let Err(reason) = outcome {
            failures.push(reason);
        }
    }
    // RDAP 全部失败 → WHOIS（TCP 43）兜底
    let whois_info = crate::whois::query_domain(&host, whois_endpoint().as_deref(), now_ms).await;
    if whois_info.ok {
        return whois_info;
    }
    failures.push(format!("WHOIS: {}", whois_info.error.unwrap_or_default()));
    DomainInfo::failed(format!(
        "全部数据源失败（共 {} 个）: {}",
        failures.len(),
        failures.join("；")
    ))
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

/// WHOIS 兜底端点（环境变量覆盖仅用于测试注入）。
pub fn whois_endpoint() -> Option<String> {
    std::env::var("LANWATCH_WHOIS_ENDPOINT").ok()
}

/// 常见 TLD 的注册局 RDAP 直连地址（IANA 引导不可达时的兜底）。
fn builtin_rdap_base(tld: &str) -> Option<String> {
    let base = match tld {
        "com" | "net" => "https://rdap.verisign.com",
        "org" => "https://rdap.publicinterestregistry.org/rdap",
        "cn" => "https://rdap.cnnic.cn",
        "info" | "io" | "dev" | "app" | "fm" | "ai" | "cc" | "tv" => {
            "https://rdap.identitydigital.services/rdap"
        }
        "xyz" => "https://xyz.xyz/api/rdap",
        _ => return None,
    };
    Some(match tld {
        "com" => format!("{base}/com/v1/domain/"),
        "net" => format!("{base}/net/v1/domain/"),
        _ => format!("{base}/domain/"),
    })
}

/// IANA RDAP 引导数据缓存：tld → 注册局 RDAP base，24 小时刷新。
type BootstrapCache = RwLock<Option<(std::collections::HashMap<String, String>, Instant)>>;
fn iana_bootstrap() -> Option<std::collections::HashMap<String, String>> {
    static CACHE: OnceLock<BootstrapCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(None));
    let mut guard = cache.write().ok()?;
    if let Some((map, at)) = guard.as_ref()
        && at.elapsed() < Duration::from_secs(24 * 3600)
    {
        return Some(map.clone());
    }
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .user_agent("lan-watch/1.0")
        .build();
    let result = (|| -> anyhow::Result<std::collections::HashMap<String, String>> {
        let mut reader = std::io::Read::take(
            agent
                .get("https://data.iana.org/rdap/dns.json")
                .call()?
                .into_reader(),
            2 * 1024 * 1024,
        );
        let mut body = String::new();
        std::io::Read::read_to_string(&mut reader, &mut body)?;
        let json: Value = serde_json::from_str(&body)?;
        let mut map = std::collections::HashMap::new();
        if let Some(services) = json.get("services").and_then(Value::as_array) {
            for service in services {
                let Some(tlds) = service.get(0).and_then(Value::as_array) else {
                    continue;
                };
                let Some(urls) = service.get(1).and_then(Value::as_array) else {
                    continue;
                };
                let Some(url) = urls.first().and_then(Value::as_str) else {
                    continue;
                };
                for tld in tlds.iter().filter_map(Value::as_str) {
                    map.entry(tld.to_lowercase())
                        .or_insert_with(|| url.to_string());
                }
            }
        }
        Ok(map)
    })();
    match result {
        Ok(map) if !map.is_empty() => {
            *guard = Some((map.clone(), Instant::now()));
            Some(map)
        }
        _ => None,
    }
}

/// 单个域名的 RDAP 候选端点列表（按优先级）：
/// 环境变量覆写 → IANA 引导的注册局直连 → 内置常见 TLD 直连 → rdap.org 引导。
fn candidate_urls(host: &str, override_base: Option<&str>) -> Vec<String> {
    if let Some(base) = override_base {
        return vec![format!("{}/{host}", base.trim_end_matches('/'))];
    }
    let host = host.trim_end_matches('.').to_lowercase();
    let tld = host.rsplit('.').next().unwrap_or("").to_string();
    let mut urls = Vec::new();
    if let Some(base) = iana_bootstrap().and_then(|map| map.get(&tld).cloned()) {
        urls.push(format!("{}/{host}", base.trim_end_matches('/')));
    }
    if let Some(base) = builtin_rdap_base(&tld) {
        urls.push(format!("{}/{host}", base.trim_end_matches('/')));
    }
    urls.push(format!("{RDAP_BASE_DEFAULT}{host}"));
    // 去重（IANA 与内置直连可能给出相同注册局地址），保持首次出现顺序
    let mut seen = std::collections::HashSet::new();
    urls.retain(|url| seen.insert(url.clone()));
    urls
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
