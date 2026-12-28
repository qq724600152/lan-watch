use crate::config::Config;
use futures::StreamExt;
use if_addrs::IfAddr;
use ipnet::{IpNet, Ipv4Net};
use rand::random;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use surge_ping::{Client, Config as PingConfig, PingIdentifier, PingSequence};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub ip: IpAddr,
    pub online: bool,
    pub latency_ms: f64,
    pub method: &'static str,
    /// 本次探测命中的 TCP 端口（ICMP 成功时也会并行采集，便于更完善地展示设备服务）。
    pub open_ports: Vec<u16>,
}

#[derive(Debug, Clone)]
pub struct ProbeSettings {
    pub tcp_timeout: Duration,
    pub icmp_timeout: Duration,
    pub concurrency: usize,
    pub ports: Vec<u16>,
    pub enable_icmp: bool,
    pub enable_tcp: bool,
    /// Linux 同网段主动 ARP 探测（可发现禁用 ICMP/TCP 的设备并补全 MAC）。
    pub enable_arp_probe: bool,
    pub arp_probe_mark_online: bool,
    pub arp_probe_timeout_ms: u64,
}

impl ProbeSettings {
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            tcp_timeout: Duration::from_millis(cfg.tcp_timeout_ms),
            icmp_timeout: Duration::from_millis(cfg.icmp_timeout_ms),
            concurrency: cfg.concurrency,
            ports: cfg.ports.clone(),
            enable_icmp: cfg.enable_icmp,
            enable_tcp: cfg.enable_tcp,
            enable_arp_probe: cfg.enable_arp_probe,
            arp_probe_mark_online: cfg.arp_probe_mark_online,
            arp_probe_timeout_ms: cfg.arp_probe_timeout_ms,
        }
    }
}

/// 全局在途 TCP 连接上限，防止 concurrency × ports 耗尽文件描述符。
const MAX_TCP_INFLIGHT: usize = 512;

pub struct Prober {
    icmp_client: Option<Client>,
    tcp_gate: Arc<Semaphore>,
}

impl Prober {
    pub fn new() -> Self {
        let icmp_client = match Client::new(&PingConfig::default()) {
            Ok(client) => {
                tracing::info!("ICMP 探测已启用（非特权 ICMP socket）");
                Some(client)
            }
            Err(err) => {
                tracing::warn!("ICMP socket 初始化失败，将仅使用 TCP/ARP 探测: {err}");
                None
            }
        };
        Self {
            icmp_client,
            tcp_gate: Arc::new(Semaphore::new(MAX_TCP_INFLIGHT)),
        }
    }

    pub fn icmp_capable(&self) -> bool {
        self.icmp_client.is_some()
    }

    /// 边扫边按批投递结果，避免大网段必须等整轮扫完才更新状态与离线。
    pub async fn sweep_to(
        &self,
        targets: &[IpAddr],
        settings: &ProbeSettings,
        chunk_size: usize,
        tx: tokio::sync::mpsc::UnboundedSender<Vec<ProbeResult>>,
    ) {
        let chunk_size = chunk_size.max(1);
        let semaphore = Arc::new(Semaphore::new(settings.concurrency));
        let mut stream = futures::stream::iter(targets.iter().copied())
            .map(|ip| {
                let sem = semaphore.clone();
                async move {
                    let _permit = sem.acquire().await.ok()?;
                    Some(self.probe(ip, settings).await)
                }
            })
            .buffer_unordered(settings.concurrency);
        let mut batch = Vec::with_capacity(chunk_size);
        while let Some(item) = stream.next().await {
            if let Some(result) = item {
                batch.push(result);
            }
            if batch.len() >= chunk_size && tx.send(std::mem::take(&mut batch)).is_err() {
                return;
            }
        }
        if !batch.is_empty() {
            let _ = tx.send(batch);
        }
    }

    /// 在线设备本轮失联后的即时复核：短超时、连续确认，防止因单轮丢包误报离线，
    /// 同时让真正关机的设备在数秒内判定离线，而不必等满多个扫描周期。
    pub async fn probe_fast(&self, ip: IpAddr, settings: &ProbeSettings) -> ProbeResult {
        let fast = ProbeSettings {
            icmp_timeout: settings.icmp_timeout.min(Duration::from_millis(250)),
            tcp_timeout: settings.tcp_timeout.min(Duration::from_millis(180)),
            ..settings.clone()
        };
        self.probe(ip, &fast).await
    }

    async fn probe(&self, ip: IpAddr, settings: &ProbeSettings) -> ProbeResult {
        let payload = b"lan-watch::probe::v1";
        let icmp_future = async {
            let (client, timeout) = match (&self.icmp_client, settings.enable_icmp) {
                (Some(client), true) => (client, settings.icmp_timeout),
                _ => return None,
            };
            let mut pinger = client.pinger(ip, PingIdentifier(random::<u16>())).await;
            pinger.timeout(timeout);
            let started = Instant::now();
            // 序列号必须每次随机：Linux 非特权 socket 上 surge-ping 会丢弃随机
            // ident，若序列号固定为 1，同 IP 并发探测会因 IdenticalRequests 冲突
            // 立即失败，可能把在线设备误判为离线。
            match pinger.ping(PingSequence(random::<u16>()), payload).await {
                Ok((_, rtt)) => Some((rtt.as_secs_f64() * 1000.0, "icmp")),
                Err(_) => {
                    let _ = started;
                    None
                }
            }
        };

        let gate = self.tcp_gate.clone();
        let tcp_future = async {
            if !settings.enable_tcp || settings.ports.is_empty() {
                return (None, Vec::new());
            }
            // 门闩按「单个在途 TCP 连接」而非「单个 IP」获取，
            // 否则 concurrency × ports 仍会突破最大 socket 数并触发 EMFILE 误判离线。
            let probes = settings.ports.iter().map(|port| {
                let gate = gate.clone();
                let addr = SocketAddr::new(ip, *port);
                async move {
                    let Ok(permit) = gate.acquire().await else {
                        return None;
                    };
                    let started = Instant::now();
                    let result = tokio::time::timeout(settings.tcp_timeout, async move {
                        let stream = TcpStream::connect(addr).await;
                        // 连接一旦完成立即释放门闩，避免占着额度统计耗时。
                        drop(permit);
                        stream
                    })
                    .await;
                    match result {
                        Ok(Ok(_stream)) => Some((*port, started.elapsed().as_secs_f64() * 1000.0)),
                        _ => None,
                    }
                }
            });
            let hits: Vec<(u16, f64)> = futures::future::join_all(probes)
                .await
                .into_iter()
                .flatten()
                .collect();
            let best = hits
                .iter()
                .map(|(_, latency)| *latency)
                .fold(f64::INFINITY, f64::min);
            if best.is_finite() {
                let mut ports: Vec<u16> = hits.into_iter().map(|(port, _)| port).collect();
                ports.sort_unstable();
                (Some((best, "tcp")), ports)
            } else {
                (None, Vec::new())
            }
        };

        let (icmp, (tcp, open_ports)) = tokio::join!(icmp_future, tcp_future);
        match resolve_probe(icmp, tcp) {
            Some((latency_ms, method)) => ProbeResult {
                ip,
                online: true,
                latency_ms,
                method,
                open_ports,
            },
            None => ProbeResult {
                ip,
                online: false,
                latency_ms: 0.0,
                method: "none",
                open_ports: Vec::new(),
            },
        }
    }
}

/// 双通道都成功时固定优先 ICMP：ICMP 是更直接的在线证明，
/// 避免每轮按微秒级延迟竞速导致 method 在 icmp/tcp 之间反复翻转。
fn resolve_probe(
    icmp: Option<(f64, &'static str)>,
    tcp: Option<(f64, &'static str)>,
) -> Option<(f64, &'static str)> {
    match (icmp, tcp) {
        (Some((a, ma)), Some((b, _mb))) => Some((a.min(b), ma)),
        (Some(v), None) | (None, Some(v)) => Some(v),
        (None, None) => None,
    }
}

/// 枚举本机处于 UP 状态的 IPv4 网段（CIDR 格式）。
pub fn detect_subnets() -> Vec<String> {
    let mut nets = Vec::new();
    match if_addrs::get_if_addrs() {
        Ok(interfaces) => {
            for iface in interfaces {
                if iface.is_loopback() || iface.is_link_local() || !iface.is_oper_up() {
                    continue;
                }
                let IfAddr::V4(v4) = iface.addr else { continue };
                if v4.netmask == Ipv4Addr::UNSPECIFIED || v4.ip.is_unspecified() {
                    continue;
                }
                let prefix = mask_to_prefix(v4.netmask);
                if prefix >= 31 {
                    continue;
                }
                if let Ok(net) = Ipv4Net::new(v4.ip, prefix) {
                    let cidr = net.trunc().to_string();
                    if !nets.contains(&cidr) {
                        nets.push(cidr);
                    }
                }
            }
        }
        Err(err) => tracing::warn!("枚举本机网卡失败: {err}"),
    }
    nets
}

fn mask_to_prefix(mask: Ipv4Addr) -> u8 {
    let value = u32::from(mask);
    if value == 0 {
        return 0;
    }
    (!value).leading_zeros() as u8
}

/// 判断 IP 是否属于某个 CIDR，用于按网段（域）分组展示。
/// 展开一个 CIDR 的所有可用 IP，超出上限时截断并返回 truncated=true。
pub fn cidr_hosts(cidr: &str, max: usize) -> anyhow::Result<(Vec<IpAddr>, bool)> {
    let net: IpNet = cidr
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("无效网段: {cidr}"))?;
    let mut hosts = Vec::new();
    for (index, ip) in net.hosts().enumerate() {
        if index >= max {
            return Ok((hosts, true));
        }
        hosts.push(ip);
    }
    Ok((hosts, false))
}

pub fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    cidr.trim()
        .parse::<IpNet>()
        .map(|net| net.contains(&ip))
        .unwrap_or(false)
}

/// 将 CIDR 列表展开为待探测 IP。限制总数以避免误配超大网段拖垮进程。
pub fn expand_targets(subnets: &[String], excluded: &[IpAddr]) -> anyhow::Result<Vec<IpAddr>> {
    const MAX_TARGETS: usize = 65_536;
    let excluded: HashSet<IpAddr> = excluded.iter().copied().collect();
    let mut targets = Vec::new();
    let mut seen = HashSet::new();

    for raw in subnets {
        let net: IpNet = raw
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("无效网段: {raw}"))?;
        for ip in net.hosts() {
            if excluded.contains(&ip) || !seen.insert(ip) {
                continue;
            }
            targets.push(ip);
            if targets.len() > MAX_TARGETS {
                anyhow::bail!(
                    "扫描目标超过 {} 个，请缩小 subnets 范围（当前配置: {}）",
                    MAX_TARGETS,
                    raw
                );
            }
        }
    }
    if targets.is_empty() {
        anyhow::bail!("没有可扫描的 IP，请检查 subnets / exclude_ips 配置");
    }
    Ok(targets)
}

/// 解析系统 ARP 缓存，返回 IP -> MAC 映射。跨平台，无需管理员权限。
/// Linux 下 net-tools（arp 命令）可能未安装，直接补读 /proc/net/arp。
/// `arp -a` 子进程可能挂起（PATH 异常、nsswitch 卡顿等），统一套超时，
/// 避免 spawn_blocking 线程与扫描主循环被永久拖死。
pub async fn read_arp_cache() -> HashMap<IpAddr, String> {
    let mut map = HashMap::new();
    // kill_on_drop 保证超时后子进程被终止，不泄漏阻塞线程、子进程与管道 FD。
    let child = Command::new("arp").arg("-a").kill_on_drop(true).output();
    match tokio::time::timeout(Duration::from_secs(5), child).await {
        Ok(Ok(output)) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let ip = line.split_whitespace().find_map(|token| {
                    let t = token.trim_matches(|c: char| c == '(' || c == ')');
                    t.parse::<IpAddr>().ok()
                });
                let Some(ip) = ip else { continue };
                if let Some(mac) = line.split_whitespace().find_map(looks_like_mac)
                    && mac != "00:00:00:00:00:00"
                {
                    map.insert(ip, mac);
                }
            }
        }
        Ok(Ok(_)) => {}
        Ok(Err(err)) => tracing::debug!("读取 arp -a 失败，改用 /proc/net/arp: {err}"),
        Err(_) => tracing::warn!("读取系统 ARP 缓存超时（arp 命令疑似挂起），本轮跳过"),
    }
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            let Ok(ip) = cols[0].parse::<IpAddr>() else {
                continue;
            };
            if let Some(mac) = looks_like_mac(cols[3])
                && mac != "00:00:00:00:00:00"
            {
                map.insert(ip, mac);
            }
        }
    }
    map
}

fn looks_like_mac(token: &str) -> Option<String> {
    let hex_digits = |s: &str| s.chars().all(|c| c.is_ascii_hexdigit());
    let normalized = if token.contains('-') {
        let parts: Vec<&str> = token.split('-').collect();
        if parts.len() != 6 || !parts.iter().all(|p| p.len() == 2 && hex_digits(p)) {
            return None;
        }
        parts.join(":")
    } else if token.contains(':') {
        let parts: Vec<&str> = token.split(':').collect();
        if parts.len() != 6
            || !parts
                .iter()
                .all(|p| !p.is_empty() && p.len() <= 2 && hex_digits(p))
        {
            return None;
        }
        parts
            .iter()
            .map(|p| format!("{:0>2}", p))
            .collect::<Vec<_>>()
            .join(":")
    } else {
        return None;
    };
    Some(normalized.to_uppercase())
}

/// 反向 DNS 查询（阻塞操作放进线程池），失败返回 None。
pub async fn reverse_hostname(ip: IpAddr) -> Option<String> {
    let result = tokio::time::timeout(Duration::from_millis(800), async {
        tokio::task::spawn_blocking(move || {
            let name = dns_lookup::lookup_addr(&ip).ok()?;
            if name.is_empty() || name == ip.to_string() {
                None
            } else {
                Some(name)
            }
        })
        .await
        .ok()
        .flatten()
    })
    .await;
    result.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_probe_always_prefers_icmp_regardless_of_latency() {
        // TCP 更快时仍固定取 ICMP，避免 method 在蓝/绿之间反复翻转
        assert_eq!(
            resolve_probe(Some((12.0, "icmp")), Some((1.0, "tcp"))),
            Some((1.0, "icmp"))
        );
        assert_eq!(
            resolve_probe(Some((1.0, "icmp")), Some((12.0, "tcp"))),
            Some((1.0, "icmp"))
        );
        assert_eq!(resolve_probe(None, Some((5.0, "tcp"))), Some((5.0, "tcp")));
        assert_eq!(
            resolve_probe(Some((5.0, "icmp")), None),
            Some((5.0, "icmp"))
        );
        assert_eq!(resolve_probe(None, None), None);
    }

    #[test]
    fn mask_to_prefix_covers_common_masks() {
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 0)), 24);
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 255, 252)), 30);
        assert_eq!(mask_to_prefix(Ipv4Addr::new(255, 255, 254, 0)), 23);
        assert_eq!(mask_to_prefix(Ipv4Addr::UNSPECIFIED), 0);
    }

    #[test]
    fn mac_parser_normalizes_windows_and_unix_formats() {
        assert_eq!(
            looks_like_mac("00-1B-44-11-3A-B7"),
            Some("00:1B:44:11:3A:B7".into())
        );
        assert_eq!(
            looks_like_mac("0:1b:44:11:3a:b7"),
            Some("00:1B:44:11:3A:B7".into())
        );
        assert_eq!(looks_like_mac("00:11:22"), None);
        assert_eq!(looks_like_mac("dynamic"), None);
    }

    #[test]
    fn expand_targets_honors_exclusions() {
        let subnets = vec!["127.0.0.0/30".to_string()];
        let excluded: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let targets = expand_targets(&subnets, &excluded).unwrap();
        assert_eq!(targets, vec!["127.0.0.2".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn cidr_hosts_caps_grid_slots() {
        let (ips, truncated) = cidr_hosts("127.0.0.0/29", 2).unwrap();
        assert_eq!(
            ips,
            vec![
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "127.0.0.2".parse().unwrap()
            ]
        );
        assert!(truncated);
        let (ips, truncated) = cidr_hosts("127.0.0.0/30", 8).unwrap();
        assert_eq!(ips.len(), 2);
        assert!(!truncated);
    }

    #[test]
    fn expand_targets_rejects_invalid_cidr() {
        assert!(expand_targets(&["not-a-subnet".into()], &[]).is_err());
    }
}
