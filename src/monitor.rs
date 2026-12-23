use crate::auth::Auth;
use crate::config::Config;
use crate::net::{
    ProbeSettings, Prober, cidr_hosts, detect_subnets, expand_targets, ip_in_cidr, read_arp_cache,
    reverse_hostname,
};
use crate::store::{
    EventDto, PruneStats, RECENT_OFFLINE_MS, StatsDto, Store, StoreCounts, TrendDto, now_ms,
    stats_from_devices,
};
use futures::StreamExt;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::sync::{Notify, RwLock, broadcast, mpsc};

#[derive(Debug, Clone, Serialize)]
pub struct ScanInfo {
    pub targets: usize,
    pub subnets: Vec<String>,
    pub duration_ms: u64,
    pub cycles: u64,
    pub last_scan_at: i64,
    pub icmp_available: bool,
    /// 本机网卡网段，仅作配置参考，不会自动启用。
    pub detected_subnets: Vec<String>,
}

/// 网格总览中的一个小格子：网段内每个 IP 都有槽位，包括尚未发现的 IP。
#[derive(Debug, Clone, Serialize)]
pub struct IpSlotDto {
    pub ip: String,
    pub discovered: bool,
    pub online: bool,
    pub method: Option<String>,
    pub latency_ms: Option<f64>,
    pub hostname: Option<String>,
    pub mac: Option<String>,
    pub total_online_ms: i64,
    pub sessions: u32,
    pub availability: f64,
    pub last_seen: i64,
    pub online_since: Option<i64>,
    /// 最近一次离线判定在 30 分钟内（且当前仍离线）。
    pub recent_offline: bool,
    /// 48 小时内该 IP 出现不同 MAC / 设备。
    pub recent_mac_change: bool,
}

/// 按网段（域）拆分的独立视图，前端可只看某一个域而不与其他网段混在一起。
#[derive(Debug, Clone, Serialize)]
pub struct DomainDto {
    pub name: String,
    pub stats: StatsDto,
    pub devices: Vec<crate::store::DeviceDto>,
    pub trend: TrendDto,
    pub ips: Vec<String>,
    pub slots: Vec<IpSlotDto>,
    pub slots_truncated: bool,
}

/// 数据自维护状态：保留天数、最近一次清理结果、当前数据量。
#[derive(Debug, Clone, Serialize, Default)]
pub struct MaintenanceDto {
    pub retention_days: u32,
    pub last_prune: Option<PruneStats>,
    pub counts: StoreCounts,
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub generated_at: i64,
    pub config: Config,
    pub stats: StatsDto,
    pub devices: Vec<crate::store::DeviceDto>,
    pub trend: TrendDto,
    pub recent_events: Vec<EventDto>,
    pub scan: ScanInfo,
    pub domains: Vec<DomainDto>,
    pub maintenance: MaintenanceDto,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsMessage {
    Snapshot { data: Box<Snapshot> },
    Events { data: Vec<EventDto> },
}

pub struct Monitor {
    pub store: Arc<Store>,
    pub auth: Arc<Auth>,
    pub config: Arc<RwLock<Config>>,
    pub tx: broadcast::Sender<WsMessage>,
    scan_trigger: mpsc::UnboundedSender<()>,
    shutdown: Arc<Notify>,
    scan: Arc<RwLock<ScanInfo>>,
    cycles: Arc<AtomicU64>,
    maintenance: Arc<RwLock<MaintenanceDto>>,
}

impl Monitor {
    pub fn new(
        store: Arc<Store>,
        auth: Arc<Auth>,
        config: Arc<RwLock<Config>>,
        tx: broadcast::Sender<WsMessage>,
        shutdown: Arc<Notify>,
        scan_trigger: mpsc::UnboundedSender<()>,
    ) -> Self {
        Self {
            store: store.clone(),
            auth,
            config,
            tx,
            scan_trigger,
            shutdown,
            scan: Arc::new(RwLock::new(ScanInfo {
                targets: 0,
                subnets: Vec::new(),
                duration_ms: 0,
                cycles: 0,
                last_scan_at: 0,
                icmp_available: false,
                detected_subnets: detect_subnets(),
            })),
            cycles: Arc::new(AtomicU64::new(0)),
            maintenance: Arc::new(RwLock::new(MaintenanceDto {
                retention_days: crate::config::Config::default().history_retention_days,
                last_prune: None,
                counts: store.counts().unwrap_or_default(),
            })),
        }
    }

    /// 立即执行一次自清理并刷新维护统计；供监控循环与 Web 配置热更新共用。
    pub async fn prune_now(&self) -> anyhow::Result<PruneStats> {
        let retention = self.config.read().await.history_retention_days;
        let stats = self.store.prune(retention)?;
        // 定期清理过期登录会话；只操作 auth.db，不影响任何监控历史。
        if let Err(err) = self.auth.cleanup_sessions(stats.at) {
            tracing::warn!("登录会话定期清理失败: {err}");
        }
        let counts = self.store.counts().unwrap_or_default();
        let mut maintenance = self.maintenance.write().await;
        maintenance.retention_days = retention;
        maintenance.last_prune = Some(stats.clone());
        maintenance.counts = counts;
        Ok(stats)
    }

    pub async fn run(
        self: Arc<Self>,
        mut trigger: mpsc::UnboundedReceiver<()>,
    ) -> anyhow::Result<()> {
        let detected = detect_subnets();
        tracing::info!(
            "本机网卡网段（仅供参考，未配置 subnets 时不会自动扫描）: {}",
            detected.join(", ")
        );

        let prober = Prober::new();
        let icmp_available = prober.icmp_capable();
        {
            let mut info = self.scan.write().await;
            info.detected_subnets = detected.clone();
            info.icmp_available = icmp_available;
        }

        let mut targets: Vec<IpAddr> = Vec::new();
        let mut active_subnets: Vec<String> = Vec::new();
        let mut arp: HashMap<IpAddr, String> = HashMap::new();
        let mut arp_counter: u32 = u32::MAX;
        let mut last_invalid_subnets: Option<Vec<String>> = None;
        let mut last_prune_attempt: i64 = 0;
        let mut cycle: u64 = 0;

        loop {
            let cfg = self.config.read().await.clone();
            let effective = cfg.subnets.clone();
            if effective != active_subnets {
                if effective.is_empty() {
                    // 未配置网段时不展开本机网卡的所有 IP，也不产生网格槽位。
                    targets.clear();
                    active_subnets.clear();
                    last_invalid_subnets = None;
                    tracing::info!("尚未配置扫描网段，请在参数设置或 config.toml 中填写 CIDR");
                    let mut info = self.scan.write().await;
                    info.targets = 0;
                    info.subnets.clear();
                } else {
                    // 用户在 Web 端可能输入尚未生效的网段；解析失败时保留上一轮目标继续监控。
                    match expand_targets(&effective, &cfg.excluded()) {
                        Ok(expanded) => {
                            last_invalid_subnets = None;
                            targets = expanded;
                            active_subnets = effective.clone();
                            tracing::info!(
                                "扫描目标 {} 个 IP（网段: {}）",
                                targets.len(),
                                effective.join(", ")
                            );
                            let mut info = self.scan.write().await;
                            info.targets = targets.len();
                            info.subnets = effective;
                        }
                        Err(err) => {
                            if last_invalid_subnets.as_deref() != Some(effective.as_slice()) {
                                tracing::warn!("网段配置无效，沿用上一轮扫描目标: {err}");
                                last_invalid_subnets = Some(effective.clone());
                            }
                        }
                    }
                }
            }

            if cfg.enable_arp && (arp_counter >= cfg.arp_refresh_every || cycle == 0) {
                arp = read_arp_cache().await;
                arp_counter = 0;
                tracing::debug!("ARP 缓存刷新，识别 {} 个 MAC 地址", arp.len());
            }
            arp_counter += 1;

            let started = Instant::now();
            let settings = ProbeSettings::from_config(&cfg);
            let results = prober.sweep(&targets, &settings).await;
            let duration = started.elapsed().as_millis() as u64;
            let ts = now_ms();

            // 单轮数据库写入失败不应终结整个长稳进程：记录日志并退避后继续下一轮。
            let events = match self
                .store
                .apply_sweep(&results, &arp, cfg.offline_threshold, ts)
            {
                Ok(events) => events,
                Err(err) => {
                    tracing::error!("本轮写入失败，10 秒后重试: {err:#}");
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => {}
                        _ = self.shutdown.notified() => break,
                    }
                    continue;
                }
            };
            self.resolve_new_hostnames(&events).await;

            // 按时间触发清理（最多间隔 10 分钟），避免扫描间隔很大时
            // 每 60 轮才清理一次导致保留期被拉长（例如间隔 1 小时 = 60 小时才清）。
            if last_prune_attempt == 0 || ts - last_prune_attempt >= 600_000 {
                last_prune_attempt = ts;
                match self.prune_now().await {
                    Ok(stats) if stats.events > 0 || stats.devices > 0 || stats.usage > 0 => {
                        tracing::info!(
                            "自维护清理：事件 {} 条、设备 {} 台、使用区间 {} 段（保留 {} 天）",
                            stats.events,
                            stats.devices,
                            stats.usage,
                            cfg.history_retention_days
                        )
                    }
                    Ok(_) => {}
                    Err(err) => tracing::warn!("自维护清理失败: {err}"),
                }
            }

            cycle += 1;
            {
                let mut info = self.scan.write().await;
                info.duration_ms = duration;
                info.cycles = cycle;
                info.last_scan_at = ts;
            }
            self.cycles.store(cycle, Ordering::Relaxed);

            tracing::debug!(
                "第 {} 轮扫描完成: {} IP / {} 在线 / {} ms",
                cycle,
                results.len(),
                results.iter().filter(|r| r.online).count(),
                duration
            );

            match self.snapshot().await {
                Ok(snapshot) => {
                    let _ = self.tx.send(WsMessage::Snapshot {
                        data: Box::new(snapshot),
                    });
                }
                Err(err) => tracing::warn!("本轮快照生成失败，保留上一轮视图: {err:#}"),
            }
            if !events.is_empty() {
                let _ = self.tx.send(WsMessage::Events { data: events });
            }

            let interval = tokio::time::Duration::from_secs(cfg.scan_interval_secs);
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                Some(_) = trigger.recv() => tracing::info!("收到手动扫描请求"),
                _ = self.shutdown.notified() => break,
            }
        }
        tracing::info!("监控循环已停止");
        Ok(())
    }

    async fn resolve_new_hostnames(&self, events: &[EventDto]) {
        let ips: Vec<IpAddr> = events
            .iter()
            .filter(|e| e.kind == "online")
            .filter_map(|e| e.ip.parse().ok())
            .collect();
        if ips.is_empty() {
            return;
        }
        let store = self.store.clone();
        tokio::spawn(async move {
            futures::stream::iter(ips)
                .map(|ip| {
                    let store = store.clone();
                    async move {
                        if let Some(name) = reverse_hostname(ip).await {
                            let _ = store.set_hostname(&ip.to_string(), &name);
                        }
                    }
                })
                .buffer_unordered(8)
                .collect::<Vec<_>>()
                .await;
        });
    }

    pub async fn snapshot(&self) -> anyhow::Result<Snapshot> {
        let cfg = self.config.read().await.clone();
        let scan = self.scan.read().await.clone();
        let generated_at = now_ms();
        let mut maintenance = self.maintenance.read().await.clone();
        if let Ok(counts) = self.store.counts() {
            maintenance.counts = counts;
        }

        // 未配置网段时：不自动展开网卡 IP，也不展示任何设备数据或网格槽位。
        if cfg.subnets.is_empty() {
            return Ok(Snapshot {
                generated_at,
                config: cfg.clone(),
                stats: StatsDto {
                    total: 0,
                    online: 0,
                    offline: 0,
                    online_rate: 0.0,
                    total_online_ms: 0,
                    sessions: 0,
                    avg_latency_ms: 0.0,
                },
                devices: Vec::new(),
                trend: TrendDto {
                    from: generated_at,
                    bucket_ms: cfg.trend_hours as i64 * 3_600_000 / 72,
                    counts: vec![0; 72],
                },
                recent_events: Vec::new(),
                scan,
                domains: Vec::new(),
                maintenance,
            });
        }

        let devices = self.store.list_devices()?;
        let stats = stats_from_devices(&devices);
        let trend_window = self.store.trend_window(cfg.trend_hours)?;
        let trend = Store::trend_counts(&trend_window, 72, None);
        let recent_events = self.store.events(200, generated_at - 86_400_000)?;
        let activity = self.store.recent_activity(generated_at)?;

        // 每个网段（域）单独成组，避免不同网段的数据混在一起。
        let subnets = cfg.subnets.clone();
        let mut grouped: HashMap<String, Vec<crate::store::DeviceDto>> = HashMap::new();
        for device in &devices {
            let ip = device.ip.parse::<std::net::IpAddr>().ok();
            let domain = subnets
                .iter()
                .find(|cidr| ip.map(|addr| ip_in_cidr(addr, cidr)).unwrap_or(false))
                .cloned()
                .unwrap_or_else(|| "未归类 IP".to_string());
            grouped.entry(domain).or_default().push(device.clone());
        }
        let mut domains: Vec<DomainDto> = grouped
            .into_iter()
            .map(|(name, group)| {
                let ips: Vec<String> = group.iter().map(|d| d.ip.clone()).collect();
                let allowed: HashSet<String> = ips.iter().cloned().collect();
                let domain_trend = Store::trend_counts(&trend_window, 72, Some(&allowed));
                let device_map: HashMap<IpAddr, &crate::store::DeviceDto> = group
                    .iter()
                    .filter_map(|device| device.ip.parse::<IpAddr>().ok().map(|ip| (ip, device)))
                    .collect();
                // 网格展示整个网段的槽位，未发现的 IP 也占一格（灰色）。
                let (host_ips, truncated) = match cidr_hosts(&name, 4096) {
                    Ok(value) => value,
                    Err(_) => (
                        group
                            .iter()
                            .filter_map(|device| device.ip.parse::<IpAddr>().ok())
                            .collect(),
                        false,
                    ),
                };
                let slots = host_ips
                    .into_iter()
                    .map(|ip| {
                        let key = ip.to_string();
                        let flags = activity.get(&key);
                        let recent_offline = flags
                            .and_then(|f| f.last_offline_ts)
                            .is_some_and(|ts| ts >= generated_at - RECENT_OFFLINE_MS);
                        let recent_mac_change = flags.is_some_and(|f| f.mac_changed);
                        match device_map.get(&ip) {
                            Some(device) => IpSlotDto {
                                ip: device.ip.clone(),
                                discovered: true,
                                online: device.online,
                                method: device.method.clone(),
                                latency_ms: device.latency_ms,
                                hostname: device.hostname.clone(),
                                mac: device.mac.clone(),
                                total_online_ms: device.total_online_ms,
                                sessions: device.sessions,
                                availability: device.availability,
                                last_seen: device.last_seen,
                                online_since: device.online_since,
                                recent_offline: recent_offline && !device.online,
                                recent_mac_change,
                            },
                            None => IpSlotDto {
                                ip: key,
                                discovered: false,
                                online: false,
                                method: None,
                                latency_ms: None,
                                hostname: None,
                                mac: None,
                                total_online_ms: 0,
                                sessions: 0,
                                availability: 0.0,
                                last_seen: 0,
                                online_since: None,
                                recent_offline: false,
                                recent_mac_change: false,
                            },
                        }
                    })
                    .collect();
                DomainDto {
                    name,
                    stats: stats_from_devices(&group),
                    devices: group,
                    trend: domain_trend,
                    ips,
                    slots,
                    slots_truncated: truncated,
                }
            })
            .collect();
        domains.sort_by(|a, b| a.name.cmp(&b.name));

        Ok(Snapshot {
            generated_at,
            config: cfg,
            stats,
            devices,
            trend,
            recent_events,
            scan,
            domains,
            maintenance,
        })
    }

    pub fn trigger_scan(&self) {
        let _ = self.scan_trigger.send(());
    }
}
