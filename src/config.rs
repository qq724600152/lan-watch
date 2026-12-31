use clap::Parser;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

#[derive(Parser, Debug, Clone)]
#[command(
    name = "lan-watch",
    version,
    about = "局域网 IP 在线状态统计与可视化工具"
)]
pub struct Cli {
    /// 配置文件路径（不存在时自动生成默认配置；省略时使用 exe 同目录的 config.toml，
    /// 避免从不同工作目录启动时读到另一份配置、造成「扫描网段丢失」的假象）
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// 覆盖 Web 监听端口
    #[arg(short, long)]
    pub port: Option<u16>,

    /// 覆盖 Web 监听地址（默认仅本机 127.0.0.1；0.0.0.0 会开放给局域网）
    #[arg(long)]
    pub listen: Option<String>,

    /// 覆盖数据目录
    #[arg(short = 'd', long)]
    pub data_dir: Option<PathBuf>,

    /// 禁用 ICMP 探测（仅使用 TCP + ARP）
    #[arg(long)]
    pub no_icmp: bool,

    /// 禁用 TCP 端口探测（仅使用 ICMP + ARP）
    #[arg(long)]
    pub no_tcp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Web 界面监听地址
    pub listen: String,
    pub port: u16,

    /// SQLite 数据库存放目录
    pub data_dir: PathBuf,

    /// 待扫描网段，留空则不扫描（Web 参数抽屉展示本机网卡段仅作参考）
    pub subnets: Vec<String>,
    /// 从扫描列表中排除的 IP
    pub exclude_ips: Vec<String>,

    /// 两轮扫描之间的间隔（秒）
    pub scan_interval_secs: u64,
    /// 单次 TCP 连接超时（毫秒）
    pub tcp_timeout_ms: u64,
    /// 单次 ICMP 回显超时（毫秒）
    pub icmp_timeout_ms: u64,
    /// 并发探测的 IP 数量
    pub concurrency: usize,
    /// TCP 探测端口列表
    pub ports: Vec<u16>,

    pub enable_icmp: bool,
    pub enable_tcp: bool,
    pub enable_arp: bool,
    /// Linux 同网段主动 ARP 探测：补齐 MAC 与辅助发现
    pub enable_arp_probe: bool,
    /// 是否允许「仅 ARP 有回复」单独判在线；默认关闭以避免代理 ARP / 虚拟交换机误报
    pub arp_probe_mark_online: bool,
    /// 主动 ARP 等待回复的超时（毫秒）
    pub arp_probe_timeout_ms: u64,
    /// 在线设备失联时立即短超时复核，加速真实关机后的离线判定
    pub fast_offline_confirm: bool,
    /// 看门狗巡检在线设备的间隔（秒），与完整扫描间隔解耦
    pub offline_check_secs: u64,
    /// 首次上线时异步采集 HTTP/HTTPS 服务指纹（Server / 标题）与 mDNS/NBNS 主机名
    pub enable_service_probe: bool,

    /// 接入类型判定窗口（分钟）：30 / 60 / 1440 / 10080，默认 1440=最近 24 小时
    pub access_window_minutes: u32,
    /// LAN 接入：所选窗口内在线时长占比 ≥ 该值（默认 90%）
    pub lan_online_rate_min: f64,
    /// 疑似 WiFi 接入：所选窗口内上线次数 ≥ 该值（默认 3 次）
    pub wifi_min_online_events: u32,
    /// 短会话判定（秒）：所选窗口内持续短于该值的在线会话算一次抖动
    pub short_session_secs: u64,
    /// 疑似 WiFi 接入：所选窗口内短会话数 ≥ 该值（默认 3 次）
    pub wifi_min_short_sessions: u32,

    /// 连续失败多少轮后才判定离线（抗抖动）
    pub offline_threshold: u32,
    /// 历史事件保留天数
    pub history_retention_days: u32,
    /// 每隔多少轮刷新一次 ARP 缓存
    pub arp_refresh_every: u32,
    /// 每轮扫描后保留多少条新事件推送给前端
    pub trend_hours: u32,

    /// 新设备接入通知 Webhook（POST JSON）；留空关闭。
    pub notify_webhook_url: String,

    /// 证书监测：将到期告警阈值（天）。剩余 ≤ warn 视为「将到期」。
    pub cert_warn_days: u32,
    /// 证书监测：紧急告警阈值（天）。剩余 ≤ critical 视为「紧急」，格子/列表闪烁。
    pub cert_critical_days: u32,
    /// 证书自动复检间隔（秒），启动后立即检查一轮。
    pub cert_check_interval_secs: u64,

    pub log_level: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1".into(),
            port: 8787,
            data_dir: PathBuf::from("data"),
            subnets: Vec::new(),
            exclude_ips: Vec::new(),
            scan_interval_secs: 10,
            tcp_timeout_ms: 350,
            icmp_timeout_ms: 700,
            concurrency: 128,
            ports: vec![80, 443, 445, 22, 8080, 3389],
            enable_icmp: true,
            enable_tcp: true,
            enable_arp: true,
            enable_arp_probe: true,
            arp_probe_mark_online: false,
            arp_probe_timeout_ms: 350,
            fast_offline_confirm: true,
            offline_check_secs: 2,
            enable_service_probe: true,
            access_window_minutes: 1440,
            lan_online_rate_min: 0.90,
            wifi_min_online_events: 3,
            short_session_secs: 600,
            wifi_min_short_sessions: 3,
            offline_threshold: 2,
            history_retention_days: 90,
            arp_refresh_every: 3,
            trend_hours: 72,
            notify_webhook_url: String::new(),
            cert_warn_days: 30,
            cert_critical_days: 7,
            cert_check_interval_secs: 21_600,
            log_level: "info".into(),
        }
    }
}

impl Config {
    pub fn load_or_create(path: &Path) -> anyhow::Result<Self> {
        if !path.exists() {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let default = Self::default();
            fs::write(path, include_str!("../config.toml"))?;
            tracing::info!("已生成带注释的默认配置文件: {}", path.display());
            return Ok(default);
        }
        let text = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&text)?;
        Ok(cfg)
    }

    /// 解析为可直接绑定的 SocketAddr；IPv6 由标准库自动补方括号。
    pub fn bind_addr(&self) -> anyhow::Result<SocketAddr> {
        let ip: IpAddr = self.listen.trim().parse().map_err(|_| {
            anyhow::anyhow!(
                "listen 必须是 IP 地址（如 127.0.0.1 或 0.0.0.0），当前值: {}",
                self.listen
            )
        })?;
        Ok(SocketAddr::new(ip, self.port))
    }

    /// 是否监听所有网卡：仅当用户显式配置通配地址时为真。
    pub fn is_public_listen(&self) -> bool {
        self.listen
            .trim()
            .parse::<IpAddr>()
            .map(|ip| ip.is_unspecified())
            .unwrap_or(false)
    }

    /// 日志展示用：通配地址替换为回环地址，便于用户直接打开。
    pub fn display_addr(&self) -> anyhow::Result<SocketAddr> {
        let bound = self.bind_addr()?;
        if !bound.ip().is_unspecified() {
            return Ok(bound);
        }
        let loopback: IpAddr = if bound.is_ipv4() {
            "127.0.0.1".parse()?
        } else {
            "::1".parse()?
        };
        Ok(SocketAddr::new(loopback, self.port))
    }

    /// 只改写指定字段所在的行，保留用户手写注释与示例。
    /// 写入值取自校验后的 Config，保证文件里存的与运行时实际生效的一致。
    #[cfg(test)]
    pub fn save_patch(path: &Path, cfg: &Config, patch: &ConfigPatch) -> anyhow::Result<()> {
        Self::save_patch_filtered(path, cfg, patch, &[])
    }

    /// 与 `save_patch` 相同，但跳过命令行覆盖的字段，避免临时 CLI 参数被 Web 保存永久化。
    pub fn save_patch_filtered(
        path: &Path,
        cfg: &Config,
        patch: &ConfigPatch,
        skip_keys: &[&str],
    ) -> anyhow::Result<()> {
        let text = fs::read_to_string(path)?;
        let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
        let patch_keys = patch.keys();
        for key in Self::ALL_KEYS {
            // TOML 重复键会导致解析失败：规范化所有已知字段，只保留首个定义；
            // 仅本次请求包含、且未被 CLI 覆盖的字段写回新值。
            let value = if patch_keys.contains(key) && !skip_keys.contains(key) {
                cfg.toml_value(key)
            } else {
                None
            };
            let trimmed_key = format!("{key} =");
            let compact_key = format!("{key}=");
            let matches_key = |line: &str| {
                let trimmed = line.trim_start();
                trimmed.starts_with(&trimmed_key) || trimmed.starts_with(&compact_key)
            };
            let mut seen = false;
            let mut kept: Vec<String> = Vec::with_capacity(lines.len());
            for line in lines {
                if matches_key(&line) {
                    if seen {
                        continue;
                    }
                    seen = true;
                    if let Some(value) = &value {
                        let comment = line
                            .find('#')
                            .map(|index| line[index..].to_string())
                            .unwrap_or_default();
                        kept.push(if comment.is_empty() {
                            format!("{key} = {value}")
                        } else {
                            format!("{key} = {value}  {comment}")
                        });
                    } else {
                        kept.push(line);
                    }
                } else {
                    kept.push(line);
                }
            }
            if !seen && let Some(value) = value {
                kept.push(format!("{key} = {value}"));
            }
            lines = kept;
        }
        let mut output = lines.join("\n");
        output.push('\n');
        atomic_write(path, &output)
    }

    /// Web 可写字段全集；用于规范化重复键，避免非法 TOML 无法保存。
    const ALL_KEYS: &'static [&'static str] = &[
        "subnets",
        "exclude_ips",
        "scan_interval_secs",
        "tcp_timeout_ms",
        "icmp_timeout_ms",
        "concurrency",
        "offline_threshold",
        "history_retention_days",
        "trend_hours",
        "ports",
        "enable_icmp",
        "enable_tcp",
        "enable_arp",
        "enable_arp_probe",
        "arp_probe_mark_online",
        "access_window_minutes",
        "lan_online_rate_min",
        "wifi_min_online_events",
        "short_session_secs",
        "wifi_min_short_sessions",
        "arp_probe_timeout_ms",
        "fast_offline_confirm",
        "offline_check_secs",
        "enable_service_probe",
        "notify_webhook_url",
        "cert_warn_days",
        "cert_critical_days",
        "cert_check_interval_secs",
        "listen",
        "port",
        "data_dir",
        "arp_refresh_every",
        "log_level",
    ];

    /// 按字段名返回校验后的 TOML 值。
    fn toml_value(&self, key: &str) -> Option<String> {
        Some(match key {
            "subnets" => format_string_array(&self.subnets),
            "exclude_ips" => format_string_array(&self.exclude_ips),
            "scan_interval_secs" => self.scan_interval_secs.to_string(),
            "tcp_timeout_ms" => self.tcp_timeout_ms.to_string(),
            "icmp_timeout_ms" => self.icmp_timeout_ms.to_string(),
            "concurrency" => self.concurrency.to_string(),
            "offline_threshold" => self.offline_threshold.to_string(),
            "history_retention_days" => self.history_retention_days.to_string(),
            "trend_hours" => self.trend_hours.to_string(),
            "ports" => format!(
                "[{}]",
                self.ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "enable_icmp" => self.enable_icmp.to_string(),
            "enable_tcp" => self.enable_tcp.to_string(),
            "enable_arp" => self.enable_arp.to_string(),
            "enable_arp_probe" => self.enable_arp_probe.to_string(),
            "arp_probe_mark_online" => self.arp_probe_mark_online.to_string(),
            "access_window_minutes" => self.access_window_minutes.to_string(),
            "lan_online_rate_min" => self.lan_online_rate_min.to_string(),
            "wifi_min_online_events" => self.wifi_min_online_events.to_string(),
            "short_session_secs" => self.short_session_secs.to_string(),
            "wifi_min_short_sessions" => self.wifi_min_short_sessions.to_string(),
            "arp_probe_timeout_ms" => self.arp_probe_timeout_ms.to_string(),
            "fast_offline_confirm" => self.fast_offline_confirm.to_string(),
            "offline_check_secs" => self.offline_check_secs.to_string(),
            "enable_service_probe" => self.enable_service_probe.to_string(),
            "notify_webhook_url" => format!(
                "\"{}\"",
                self.notify_webhook_url
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
            ),
            "cert_warn_days" => self.cert_warn_days.to_string(),
            "cert_critical_days" => self.cert_critical_days.to_string(),
            "cert_check_interval_secs" => self.cert_check_interval_secs.to_string(),
            _ => return None,
        })
    }

    pub fn apply_cli(&mut self, cli: &Cli) {
        if let Some(port) = cli.port {
            self.port = port;
        }
        if let Some(listen) = &cli.listen {
            self.listen = listen.clone();
        }
        if let Some(dir) = &cli.data_dir {
            self.data_dir = dir.clone();
        }
        if cli.no_icmp {
            self.enable_icmp = false;
        }
        if cli.no_tcp {
            self.enable_tcp = false;
        }
    }

    pub fn validate(&mut self) -> anyhow::Result<()> {
        self.bind_addr()?;
        self.scan_interval_secs = self.scan_interval_secs.clamp(1, 86_400);
        self.tcp_timeout_ms = self.tcp_timeout_ms.clamp(20, 10_000);
        self.icmp_timeout_ms = self.icmp_timeout_ms.clamp(20, 10_000);
        self.concurrency = self.concurrency.clamp(1, 4096);
        self.offline_threshold = self.offline_threshold.clamp(1, 60);
        self.history_retention_days = self.history_retention_days.clamp(1, 3650);
        // 图表与分类窗口不得大于数据保留期，否则基线会因历史被清理而失真。
        self.trend_hours = self
            .trend_hours
            .clamp(1, 720)
            .min(self.history_retention_days * 24);
        self.access_window_minutes = self
            .access_window_minutes
            .clamp(30, 10_080)
            .min(self.history_retention_days * 1440);
        self.arp_refresh_every = self.arp_refresh_every.clamp(1, 3600);
        self.arp_probe_timeout_ms = self.arp_probe_timeout_ms.clamp(80, 3000);
        self.offline_check_secs = self.offline_check_secs.clamp(1, 60);
        // f64.clamp 对 NaN 原样返回（比较恒为 false）：TOML 手写 `nan` 会让
        // 接入类型判定全部失效，必须显式拒绝非有限值。
        if !self.lan_online_rate_min.is_finite() {
            anyhow::bail!("lan_online_rate_min 必须是有限数值");
        }
        self.lan_online_rate_min = self.lan_online_rate_min.clamp(0.5, 1.0);
        self.wifi_min_online_events = self.wifi_min_online_events.clamp(1, 1000);
        self.short_session_secs = self.short_session_secs.clamp(30, 3600);
        self.wifi_min_short_sessions = self.wifi_min_short_sessions.clamp(1, 1000);
        // Webhook 地址：留空关闭；启用时必须是 http/https 且长度受控。
        self.notify_webhook_url = self.notify_webhook_url.trim().to_string();
        if self.notify_webhook_url.len() > 512 {
            anyhow::bail!("notify_webhook_url 长度不得超过 512");
        }
        if !self.notify_webhook_url.is_empty()
            && !self.notify_webhook_url.starts_with("http://")
            && !self.notify_webhook_url.starts_with("https://")
        {
            anyhow::bail!("notify_webhook_url 必须以 http:// 或 https:// 开头");
        }
        // 证书监测阈值：warn 不得小于 critical（warn 覆盖更长的提前量）。
        self.cert_warn_days = self.cert_warn_days.clamp(1, 365);
        self.cert_critical_days = self.cert_critical_days.clamp(1, 365);
        if self.cert_warn_days < self.cert_critical_days {
            self.cert_warn_days = self.cert_critical_days;
        }
        self.cert_check_interval_secs = self.cert_check_interval_secs.clamp(300, 604_800);
        self.ports.retain(|p| *p != 0);
        self.ports.sort_unstable();
        self.ports.dedup();
        if self.ports.len() > 32 {
            self.ports.truncate(32);
        }
        for subnet in &self.subnets {
            subnet
                .trim()
                .parse::<IpNet>()
                .map_err(|_| anyhow::anyhow!("subnets 中存在非法 CIDR: {subnet}"))?;
        }
        for ip in &self.exclude_ips {
            ip.trim()
                .parse::<IpAddr>()
                .map_err(|_| anyhow::anyhow!("exclude_ips 中存在非法 IP: {ip}"))?;
        }
        if !self.enable_icmp && (!self.enable_tcp || self.ports.is_empty()) {
            anyhow::bail!("至少需保留一种有效探测方式：启用 ICMP，或启用 TCP 并配置非空端口");
        }
        Ok(())
    }

    pub fn excluded(&self) -> Vec<IpAddr> {
        self.exclude_ips
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    }
}

/// 前端可调整的运行时参数（不会覆盖监听地址、数据目录等启动参数）。
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConfigPatch {
    pub subnets: Option<Vec<String>>,
    pub exclude_ips: Option<Vec<String>>,
    pub scan_interval_secs: Option<u64>,
    pub tcp_timeout_ms: Option<u64>,
    pub icmp_timeout_ms: Option<u64>,
    pub concurrency: Option<usize>,
    pub ports: Option<Vec<u16>>,
    pub enable_icmp: Option<bool>,
    pub enable_tcp: Option<bool>,
    pub enable_arp: Option<bool>,
    pub enable_arp_probe: Option<bool>,
    pub arp_probe_mark_online: Option<bool>,
    pub arp_probe_timeout_ms: Option<u64>,
    pub access_window_minutes: Option<u32>,
    pub lan_online_rate_min: Option<f64>,
    pub wifi_min_online_events: Option<u32>,
    pub short_session_secs: Option<u64>,
    pub wifi_min_short_sessions: Option<u32>,
    pub fast_offline_confirm: Option<bool>,
    pub offline_check_secs: Option<u64>,
    pub enable_service_probe: Option<bool>,
    pub offline_threshold: Option<u32>,
    pub history_retention_days: Option<u32>,
    pub trend_hours: Option<u32>,
    pub notify_webhook_url: Option<String>,
    pub cert_warn_days: Option<u32>,
    pub cert_critical_days: Option<u32>,
    pub cert_check_interval_secs: Option<u64>,
}

impl ConfigPatch {
    /// 未鉴权写接口的内存/磁盘放大边界：限制数组元素数量和单个元素长度。
    pub fn validate_bounds(&self) -> anyhow::Result<()> {
        const MAX_SUBNETS: usize = 128;
        const MAX_EXCLUDE_IPS: usize = 4096;
        const MAX_PORT_ENTRIES: usize = 32;
        const MAX_ENTRY_LEN: usize = 64;
        if let Some(items) = &self.subnets {
            if items.len() > MAX_SUBNETS {
                anyhow::bail!("subnets 最多允许 {MAX_SUBNETS} 个网段");
            }
            if items.iter().any(|s| s.len() > MAX_ENTRY_LEN) {
                anyhow::bail!("subnets 单项长度不得超过 {MAX_ENTRY_LEN}");
            }
        }
        if let Some(items) = &self.exclude_ips {
            if items.len() > MAX_EXCLUDE_IPS {
                anyhow::bail!("exclude_ips 最多允许 {MAX_EXCLUDE_IPS} 个 IP");
            }
            if items.iter().any(|s| s.len() > MAX_ENTRY_LEN) {
                anyhow::bail!("exclude_ips 单项长度不得超过 {MAX_ENTRY_LEN}");
            }
        }
        if let Some(items) = &self.ports
            && items.len() > MAX_PORT_ENTRIES
        {
            anyhow::bail!("ports 最多允许 {MAX_PORT_ENTRIES} 个端口");
        }
        Ok(())
    }

    pub fn apply(self, cfg: &mut Config) {
        macro_rules! maybe {
            ($field:ident) => {
                if let Some(v) = self.$field {
                    cfg.$field = v;
                }
            };
        }
        maybe!(subnets);
        maybe!(exclude_ips);
        maybe!(scan_interval_secs);
        maybe!(tcp_timeout_ms);
        maybe!(icmp_timeout_ms);
        maybe!(concurrency);
        maybe!(ports);
        maybe!(enable_icmp);
        maybe!(enable_tcp);
        maybe!(enable_arp);
        maybe!(enable_arp_probe);
        maybe!(arp_probe_mark_online);
        maybe!(arp_probe_timeout_ms);
        maybe!(access_window_minutes);
        maybe!(lan_online_rate_min);
        maybe!(wifi_min_online_events);
        maybe!(short_session_secs);
        maybe!(wifi_min_short_sessions);
        maybe!(fast_offline_confirm);
        maybe!(offline_check_secs);
        maybe!(enable_service_probe);
        maybe!(offline_threshold);
        maybe!(history_retention_days);
        maybe!(trend_hours);
        maybe!(notify_webhook_url);
        maybe!(cert_warn_days);
        maybe!(cert_critical_days);
        maybe!(cert_check_interval_secs);
    }

    /// 本次请求实际包含了哪些字段（只写这些字段，避免覆盖用户手改内容）。
    pub fn keys(&self) -> Vec<&'static str> {
        let mut keys = Vec::new();
        macro_rules! present {
            ($field:ident) => {
                if self.$field.is_some() {
                    keys.push(stringify!($field));
                }
            };
        }
        present!(subnets);
        present!(exclude_ips);
        present!(scan_interval_secs);
        present!(tcp_timeout_ms);
        present!(icmp_timeout_ms);
        present!(concurrency);
        present!(ports);
        present!(enable_icmp);
        present!(enable_tcp);
        present!(enable_arp);
        present!(enable_arp_probe);
        present!(arp_probe_mark_online);
        present!(arp_probe_timeout_ms);
        present!(access_window_minutes);
        present!(lan_online_rate_min);
        present!(wifi_min_online_events);
        present!(short_session_secs);
        present!(wifi_min_short_sessions);
        present!(fast_offline_confirm);
        present!(offline_check_secs);
        present!(enable_service_probe);
        present!(offline_threshold);
        present!(history_retention_days);
        present!(trend_hours);
        present!(notify_webhook_url);
        present!(cert_warn_days);
        present!(cert_critical_days);
        present!(cert_check_interval_secs);
        keys
    }
}

/// 先写临时文件再原子替换。绝不回退原地直写：原地直写一旦中途失败会截断
/// config.toml，导致扫描网段归零或启动解析失败。替换失败时保留原文件并报错。
/// 写入前先把原文件复制为 `config.toml.bak`（尽力而为），即使极端情况损坏也可手工恢复。
fn atomic_write(path: &Path, content: &str) -> anyhow::Result<()> {
    // 写盘前先完整解析，确保任何情况下都不会把损坏内容提交为配置。
    let _: Config = toml::from_str(content)
        .map_err(|err| anyhow::anyhow!("配置内容校验失败，已拒绝写入: {err}"))?;
    if path.exists() {
        let backup = path.with_extension("toml.bak");
        if let Err(err) = fs::copy(path, &backup) {
            tracing::warn!("配置备份失败（继续写入）: {err}");
        }
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp = path.with_file_name(format!("{name}.{}.{unique}.tmp", std::process::id()));
    fs::write(&temp, content)?;
    let mut last_err = None;
    for attempt in 0..3 {
        match fs::rename(&temp, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < 2 {
                    std::thread::sleep(std::time::Duration::from_millis(50 * (attempt + 1)));
                }
            }
        }
    }
    let err = last_err.unwrap_or_else(|| std::io::Error::other("未知替换错误"));
    let _ = fs::remove_file(&temp);
    Err(anyhow::anyhow!(
        "配置原子替换失败，原配置保持不变（{}）: {err}",
        path.display()
    ))
}

fn format_string_array(values: &[String]) -> String {
    let escaped = values
        .iter()
        .map(|value| format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect::<Vec<_>>();
    format!("[{}]", escaped.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_clamps_out_of_range_values() {
        let mut cfg = Config {
            scan_interval_secs: 0,
            concurrency: 100_000,
            ports: vec![80, 80, 443, 0],
            ..Default::default()
        };
        cfg.validate().unwrap();
        assert_eq!(cfg.scan_interval_secs, 1);
        assert_eq!(cfg.concurrency, 4096);
        assert_eq!(cfg.ports, vec![80, 443]);
    }

    #[test]
    fn validate_requires_at_least_one_probe_method() {
        let mut cfg = Config {
            enable_icmp: false,
            enable_tcp: false,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        // 只开 TCP 但端口为空也无法产生任何有效探测。
        let mut cfg = Config {
            enable_icmp: false,
            ports: vec![],
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_caps_ports_to_prevent_connection_storm() {
        let mut cfg = Config {
            ports: (1..=65535).collect(),
            ..Default::default()
        };
        cfg.validate().unwrap();
        assert_eq!(cfg.ports.len(), 32);
    }

    #[test]
    fn default_listen_is_loopback_only() {
        let cfg = Config::default();
        assert_eq!(cfg.listen, "127.0.0.1");
        assert!(!cfg.is_public_listen());
        assert_eq!(cfg.bind_addr().unwrap().to_string(), "127.0.0.1:8787");
        assert_eq!(cfg.display_addr().unwrap().to_string(), "127.0.0.1:8787");
    }

    #[test]
    fn public_listen_is_detected_and_formats_ipv6() {
        let cfg = Config {
            listen: "0.0.0.0".into(),
            ..Default::default()
        };
        assert!(cfg.is_public_listen());
        assert_eq!(cfg.bind_addr().unwrap().to_string(), "0.0.0.0:8787");
        assert_eq!(cfg.display_addr().unwrap().to_string(), "127.0.0.1:8787");

        let cfg_v6 = Config {
            listen: "::".into(),
            ..Default::default()
        };
        assert!(cfg_v6.is_public_listen());
        assert_eq!(cfg_v6.bind_addr().unwrap().to_string(), "[::]:8787");
        assert_eq!(cfg_v6.display_addr().unwrap().to_string(), "[::1]:8787");
    }

    #[test]
    fn validate_rejects_invalid_listen() {
        let mut cfg = Config {
            listen: "not-an-ip".into(),
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn cli_can_override_listen() {
        let cli = Cli {
            config: Some(PathBuf::from("config.toml")),
            port: None,
            listen: Some("0.0.0.0".into()),
            data_dir: None,
            no_icmp: false,
            no_tcp: false,
        };
        let mut cfg = Config::default();
        cfg.apply_cli(&cli);
        assert_eq!(cfg.listen, "0.0.0.0");
        assert!(cfg.is_public_listen());
    }

    #[test]
    fn save_patch_preserves_comments() {
        let path =
            std::env::temp_dir().join(format!("lan-watch-config-test-{}.toml", std::process::id()));
        fs::write(
            &path,
            "# 我的注释\nscan_interval_secs = 10  # 扫描间隔\nports = [80]\n",
        )
        .unwrap();
        let patch = ConfigPatch {
            scan_interval_secs: Some(5),
            ..Default::default()
        };
        let cfg = Config {
            scan_interval_secs: 5,
            ..Default::default()
        };
        Config::save_patch(&path, &cfg, &patch).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(text.contains("# 我的注释"));
        assert!(text.contains("scan_interval_secs = 5  # 扫描间隔"));
        assert!(text.contains("ports = [80]"));
    }

    #[test]
    fn save_patch_writes_clamped_values() {
        let path =
            std::env::temp_dir().join(format!("lan-watch-clamp-test-{}.toml", std::process::id()));
        fs::write(&path, "concurrency = 8\n").unwrap();
        let patch = ConfigPatch {
            concurrency: Some(999_999),
            ..Default::default()
        };
        let mut cfg = Config {
            concurrency: 999_999,
            ..Default::default()
        };
        cfg.validate().unwrap();
        Config::save_patch(&path, &cfg, &patch).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(text.contains("concurrency = 4096"));
    }

    #[test]
    fn validate_rejects_invalid_cidr_and_exclude_ip() {
        let mut cfg = Config {
            subnets: vec!["bad-cidr".into()],
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        let mut cfg = Config {
            exclude_ips: vec!["999.1.1.1".into()],
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn new_probe_options_default_and_validate() {
        let mut cfg = Config {
            arp_probe_timeout_ms: 0,
            ..Default::default()
        };
        assert!(cfg.enable_arp_probe);
        assert!(cfg.fast_offline_confirm);
        assert!(cfg.enable_service_probe);
        cfg.validate().unwrap();
        assert_eq!(cfg.arp_probe_timeout_ms, 80);
        let text = toml::to_string_pretty(&cfg).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.arp_probe_timeout_ms, 80);
        assert_eq!(parsed.enable_arp_probe, cfg.enable_arp_probe);
    }

    #[test]
    fn save_patch_normalizes_duplicate_keys() {
        let path =
            std::env::temp_dir().join(format!("lan-watch-dup-test-{}.toml", std::process::id()));
        fs::write(
            &path,
            "subnets = [\"10.0.0.0/24\"]  # 主网段\nscan_interval_secs = 10\nsubnets = [\"192.168.1.0/24\"]\n",
        )
        .unwrap();
        let patch = ConfigPatch {
            scan_interval_secs: Some(30),
            ..Default::default()
        };
        let cfg = Config {
            subnets: vec!["10.0.0.0/24".into()],
            scan_interval_secs: 30,
            ..Default::default()
        };
        Config::save_patch(&path, &cfg, &patch).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.subnets, vec!["10.0.0.0/24"]);
        assert_eq!(parsed.scan_interval_secs, 30);
        assert!(text.contains("# 主网段"));
    }

    #[test]
    fn save_patch_filtered_skips_cli_overridden_fields() {
        let path =
            std::env::temp_dir().join(format!("lan-watch-skip-test-{}.toml", std::process::id()));
        fs::write(&path, "enable_icmp = true\nsubnets = []\n").unwrap();
        let patch = ConfigPatch {
            enable_icmp: Some(false),
            subnets: Some(vec!["10.1.0.0/24".into()]),
            ..Default::default()
        };
        let mut cfg = Config {
            enable_icmp: false,
            subnets: vec!["10.1.0.0/24".into()],
            ..Default::default()
        };
        cfg.validate().unwrap();
        Config::save_patch_filtered(&path, &cfg, &patch, &["enable_icmp"]).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert!(parsed.enable_icmp, "--no-icmp 临时覆盖不得写回配置文件");
        assert_eq!(parsed.subnets, vec!["10.1.0.0/24"]);
    }

    #[test]
    fn patch_bounds_reject_oversized_arrays() {
        let patch = ConfigPatch {
            subnets: Some(vec!["10.0.0.0/24".into(); 129]),
            ..Default::default()
        };
        assert!(patch.validate_bounds().is_err());
        let patch = ConfigPatch {
            ports: Some(vec![80; 33]),
            ..Default::default()
        };
        assert!(patch.validate_bounds().is_err());
    }

    #[test]
    fn config_survives_web_save_and_restart() {
        // 复现「启动时丢失扫描网段」回归：Web 保存网段 → 重新 load_or_create 读取 → 必须保留
        let path =
            std::env::temp_dir().join(format!("lan-watch-restart-{}.toml", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut cfg = Config::load_or_create(&path).unwrap();
        cfg.subnets = vec!["192.168.1.0/24".into(), "10.10.10.0/24".into()];
        cfg.scan_interval_secs = 15;
        cfg.validate().unwrap();
        let patch = ConfigPatch {
            subnets: Some(cfg.subnets.clone()),
            scan_interval_secs: Some(15),
            ..Default::default()
        };
        Config::save_patch_filtered(&path, &cfg, &patch, &[]).unwrap();
        // 备份文件生成（极端损坏可手工恢复）
        assert!(
            path.with_extension("toml.bak").exists(),
            "写回前应有 .bak 备份"
        );
        // 模拟重启：全新进程从同一文件读取
        let reloaded = Config::load_or_create(&path).unwrap();
        assert_eq!(reloaded.subnets, vec!["192.168.1.0/24", "10.10.10.0/24"]);
        assert_eq!(reloaded.scan_interval_secs, 15);
        // 备份 = 本次写入前的快照（默认模板），损坏时可手工回滚
        let backup_text = fs::read_to_string(path.with_extension("toml.bak")).unwrap();
        assert!(backup_text.contains("scan_interval_secs = 10"));
        assert!(!backup_text.contains("scan_interval_secs = 15"));
        fs::remove_file(&path).unwrap();
        let _ = fs::remove_file(path.with_extension("toml.bak"));
    }

    #[test]
    fn nan_rate_is_rejected_not_clamped() {
        // TOML 允许 `nan`/`inf` 浮点字面量：f64::clamp 对 NaN 原样返回，
        // 必须显式拒绝，避免接入类型判定全部失效。
        let mut cfg = Config {
            lan_online_rate_min: f64::NAN,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        let mut cfg = Config {
            lan_online_rate_min: f64::INFINITY,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn webhook_url_validation() {
        let mut cfg = Config {
            notify_webhook_url: "  ".into(),
            ..Default::default()
        };
        cfg.validate().unwrap();
        assert_eq!(cfg.notify_webhook_url, "");
        let mut cfg = Config {
            notify_webhook_url: "ftp://example.com".into(),
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        let mut cfg = Config {
            notify_webhook_url: "https://example.com/hook".into(),
            ..Default::default()
        };
        cfg.validate().unwrap();
        assert_eq!(cfg.notify_webhook_url, "https://example.com/hook");
    }

    #[test]
    fn config_round_trips_through_toml() {
        let cfg = Config::default();
        let text = toml::to_string_pretty(&cfg).unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.port, cfg.port);
        assert_eq!(parsed.ports, cfg.ports);
        assert_eq!(parsed.offline_threshold, cfg.offline_threshold);
    }
}
