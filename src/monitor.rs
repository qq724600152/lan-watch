use crate::arp;
use crate::auth::Auth;
use crate::config::Config;
use crate::enrich;
use crate::net::{
    ProbeResult, ProbeSettings, Prober, cidr_hosts, detect_subnets, expand_targets, ip_in_cidr,
    read_arp_cache, reverse_hostname,
};
use crate::store::{
    AccessDto, AccessThresholds, EventDto, PruneStats, RECENT_OFFLINE_MS, StatsDto, Store,
    StoreCounts, TrendDto, now_ms, stats_from_devices,
};
use futures::StreamExt;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, RwLock, Semaphore, broadcast, mpsc};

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
    /// 最近一轮扫描的通道命中统计：TCP 连接成功的 IP 数（诊断「全红」的关键指标）。
    pub tcp_hits: usize,
    /// 最近一轮读取到的系统 ARP 表条目数（MAC 补全能力指标）。
    pub arp_entries: usize,
    /// 最近一轮 ICMP 回复成功的 IP 数。
    pub icmp_hits: usize,
}

/// 网格总览中的一个小格子：网段内每个 IP 都有槽位，包括尚未发现的 IP。
#[derive(Debug, Clone, Serialize)]
pub struct IpSlotDto {
    pub ip: String,
    pub discovered: bool,
    pub online: bool,
    pub method: Option<String>,
    /// OUI 厂商（内置常见平台表 + 数据目录 oui.csv 扩展）。
    pub vendor: Option<String>,
    /// 在线判定仅来自主动 ARP（ICMP/TCP 均未命中）：置信度低于绿态，格子显示黄态。
    pub arp_only: bool,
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
    /// 用户配置的备注（名字），有备注时前端优先展示备注而非 MAC。
    pub note: String,
    /// IP↔MAC 绑定不符告警，存在时格子必须闪烁提示。
    pub binding_warning: Option<String>,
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
    pub last_prune_error: Option<String>,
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
    pub access: AccessDto,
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
    scan_trigger: mpsc::Sender<()>,
    shutdown: Arc<Notify>,
    scan: Arc<RwLock<ScanInfo>>,
    cycles: Arc<AtomicU64>,
    maintenance: Arc<RwLock<MaintenanceDto>>,
    /// 快照推送节流门闩（单调 Instant，避免系统时钟回拨冻结推送）。
    snapshot_gate: std::sync::Mutex<Option<Instant>>,
    /// 节流命中或生成失败时置位，由后台补发任务在窗口结束后补推最终快照。
    snapshot_dirty: AtomicBool,
    /// 后台服务指纹/主机名探查任务的全局并发上限，防止任务与 FD 无界累积。
    enrich_gate: Arc<Semaphore>,
    /// 进程生命周期内已见过的设备 IP 基线：首次出现的新设备触发 Webhook 通知。
    known_devices: Arc<Mutex<HashSet<String>>>,
    /// 证书监测：立即触发一轮全量检查的许可（Web 保存目标 / 手动检查时使用）。
    cert_trigger: Arc<tokio::sync::Semaphore>,
}

impl Monitor {
    pub fn new(
        store: Arc<Store>,
        auth: Arc<Auth>,
        config: Arc<RwLock<Config>>,
        tx: broadcast::Sender<WsMessage>,
        shutdown: Arc<Notify>,
        scan_trigger: mpsc::Sender<()>,
    ) -> Self {
        let cert_trigger = Arc::new(tokio::sync::Semaphore::new(0));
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
                tcp_hits: 0,
                icmp_hits: 0,
                arp_entries: 0,
            })),
            cycles: Arc::new(AtomicU64::new(0)),
            snapshot_gate: std::sync::Mutex::new(None),
            snapshot_dirty: AtomicBool::new(false),
            enrich_gate: Arc::new(Semaphore::new(16)),
            known_devices: Arc::new(Mutex::new(store.all_device_ips().unwrap_or_default())),
            cert_trigger,
            maintenance: Arc::new(RwLock::new(MaintenanceDto {
                retention_days: crate::config::Config::default().history_retention_days,
                last_prune: None,
                last_prune_error: None,
                counts: store.counts().unwrap_or_default(),
            })),
        }
    }

    /// 立即执行一次自清理并刷新维护统计；供监控循环与 Web 配置热更新共用。
    pub async fn prune_now(&self) -> anyhow::Result<PruneStats> {
        let retention = self.config.read().await.history_retention_days;
        let store = self.store.clone();
        // 删除/VACUUM 可能耗时数秒，放到阻塞线程池，避免占住 HTTP / WebSocket 异步工作线程。
        let (stats, counts) = tokio::task::spawn_blocking(move || {
            let stats = store.prune(retention)?;
            let counts = store.counts().unwrap_or_default();
            Ok::<_, anyhow::Error>((stats, counts))
        })
        .await
        .map_err(|err| anyhow::anyhow!("清理任务异常: {err}"))??;
        // 定期清理过期登录会话；只操作 auth.db，不影响任何监控历史。
        let auth = self.auth.clone();
        if let Ok(Err(err)) = tokio::task::spawn_blocking(move || {
            let now = auth.now_monotonic();
            auth.cleanup_sessions(now)
        })
        .await
        {
            tracing::warn!("登录会话定期清理失败: {err}");
        }
        let mut maintenance = self.maintenance.write().await;
        maintenance.retention_days = retention;
        maintenance.last_prune = Some(stats.clone());
        maintenance.last_prune_error = None;
        maintenance.counts = counts;
        Ok(stats)
    }

    pub async fn run(self: Arc<Self>, mut trigger: mpsc::Receiver<()>) -> anyhow::Result<()> {
        let detected = detect_subnets();
        tracing::info!(
            "本机网卡网段（仅供参考，未配置 subnets 时不会自动扫描）: {}",
            detected.join(", ")
        );

        // 快照脏标记补发：节流命中或被丢弃的最终快照会在窗口结束后补推，
        // 避免长扫描间隔下 WS 视图长期停留在旧状态。
        {
            let monitor = self.clone();
            let shutdown = self.shutdown.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(400)) => {
                            if monitor.snapshot_dirty.load(Ordering::SeqCst) {
                                monitor.broadcast_snapshot().await;
                            }
                        }
                        _ = shutdown.notified() => break,
                    }
                }
            });
        }

        // 证书监测循环：独立于扫描主循环，启动即检查一轮，之后按配置间隔复检；
        // Web 保存目标 / 手动「立即检查」会经 cert_trigger 通道立即触发。
        {
            let monitor = self.clone();
            let shutdown = self.shutdown.clone();
            tokio::spawn(async move {
                if let Err(err) = monitor.cert_loop(shutdown).await {
                    tracing::warn!("证书监测循环异常退出: {err}");
                }
            });
        }

        let prober = Arc::new(Prober::new());
        let icmp_available = prober.icmp_capable();
        {
            let mut info = self.scan.write().await;
            info.detected_subnets = detected.clone();
            info.icmp_available = icmp_available;
        }

        let mut targets: Vec<IpAddr> = Vec::new();
        let mut active_subnets: Vec<String> = Vec::new();
        let mut arp: HashMap<IpAddr, String> = HashMap::new();
        let mut gateway_macs: HashSet<String> = HashSet::new();
        let mut arp_counter: u32 = u32::MAX;
        let mut last_invalid_subnets: Option<Vec<String>> = None;
        let mut last_prune_attempt: i64 = 0;
        let mut cycle: u64 = 0;

        'scan: loop {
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

            let started = Instant::now();
            let settings = ProbeSettings::from_config(&cfg);
            let (chunk_tx, mut chunk_rx) = mpsc::unbounded_channel::<Vec<ProbeResult>>();
            {
                let prober = prober.clone();
                let targets = targets.clone();
                let settings = settings.clone();
                tokio::spawn(async move {
                    prober.sweep_to(&targets, &settings, 32, chunk_tx).await;
                });
            }

            // 被动 ARP 缓存 + Linux 同网段主动 ARP 并行执行，不增加扫描周期耗时。
            // 两者共用 arp_refresh_every 轮门控：主动 ARP 若每轮全量广播，
            // 大网段下会造成持续的广播风暴。
            let refresh_due = cycle == 0 || arp_counter >= cfg.arp_refresh_every;
            let do_passive_arp = cfg.enable_arp && refresh_due;
            let do_active_arp = settings.enable_arp_probe && refresh_due;
            let arp_timeout = settings.arp_probe_timeout_ms;
            let gw_seed = gateway_macs.clone();
            let mut arp_fut = Box::pin(async {
                let passive = if do_passive_arp {
                    read_arp_cache().await
                } else {
                    HashMap::new()
                };
                let active = if do_active_arp {
                    // 网关 MAC 过滤不能依赖本轮被动缓存：被动刷新被门控时
                    // 缓存为空会令代理 ARP 过滤完全失效，故回退到上次记忆值。
                    let mut ignore = arp::gateway_mac(&passive);
                    if ignore.is_empty() {
                        ignore = gw_seed;
                    }
                    arp::active_arp_probe(&targets, arp_timeout, ignore).await
                } else {
                    HashMap::new()
                };
                (passive, active)
            });
            // 边 ARP 边消费首批探测结果，确保大网段下状态持续更新。
            let mut first_chunks: Vec<Vec<ProbeResult>> = Vec::new();
            let arp_result = loop {
                tokio::select! {
                    result = &mut arp_fut => break result,
                    chunk = chunk_rx.recv() => {
                        if let Some(chunk) = chunk {
                            first_chunks.push(chunk);
                        } else {
                            break arp_fut.await;
                        }
                    }
                }
            };
            let (passive_arp, active_arp) = arp_result;
            if do_passive_arp {
                // 每轮以当前系统 ARP 缓存为准整体替换，避免关机设备的旧 MAC 跨轮残留。
                arp = passive_arp;
                let gates = arp::gateway_mac(&arp);
                if !gates.is_empty() {
                    // 记住最近一次有效网关 MAC，供未刷新轮的主动 ARP 过滤使用。
                    gateway_macs = gates;
                }
                tracing::debug!("ARP 缓存刷新，识别 {} 个 MAC 地址", arp.len());
            } else {
                arp.clear();
            }
            if do_passive_arp || do_active_arp {
                arp_counter = 0;
            } else {
                // 防 u32::MAX 初始值在 enable_arp=false 时自增溢出（debug 构建会 panic）。
                arp_counter = arp_counter.saturating_add(1);
            }
            // 主动 ARP 的 MAC 仅在本轮生效（arp 每轮已重置），不跨轮累积。
            for (ip, mac) in &active_arp {
                arp.insert(*ip, mac.clone());
            }

            let mut online_ips = match self.store.online_ips() {
                Ok(ips) => ips,
                Err(err) => {
                    tracing::error!("读取在线设备失败，10 秒后重试: {err:#}");
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                        _ = self.shutdown.notified() => break,
                    }
                    continue;
                }
            };
            let mut seen_ips: HashSet<String> = HashSet::new();
            let mut online_seen: HashSet<IpAddr> = HashSet::new();
            let mut events: Vec<EventDto> = Vec::new();
            let mut ts = now_ms();
            let mut last_push = Instant::now() - Duration::from_millis(500);
            let mut write_failed = false;
            // 通道命中统计：诊断「配置后全红」——TCP/ICMP 全未命中时给出建议。
            let mut tcp_hits = 0usize;
            let mut icmp_hits = 0usize;

            let mut chunks = Box::pin(futures::stream::iter(first_chunks).chain(
                futures::stream::unfold(chunk_rx, |mut rx| async move {
                    rx.recv().await.map(|chunk| (chunk, rx))
                }),
            ));
            while let Some(chunk) = chunks.next().await {
                for result in &chunk {
                    match result.method {
                        "tcp" => tcp_hits += 1,
                        "icmp" => icmp_hits += 1,
                        _ => {}
                    }
                }
                match self
                    .apply_chunk(
                        &prober,
                        chunk,
                        &arp,
                        &settings,
                        &cfg,
                        &mut online_ips,
                        &mut seen_ips,
                        &mut online_seen,
                        &mut events,
                        &mut ts,
                        &mut last_push,
                    )
                    .await
                {
                    Ok(()) => {}
                    Err(err) => {
                        tracing::error!("本轮写入失败，10 秒后重试: {err:#}");
                        write_failed = true;
                        break;
                    }
                }
            }

            if write_failed {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                    _ = self.shutdown.notified() => break,
                }
                continue;
            }

            // 主动 ARP 仅补 MAC，默认不单独判在线：路由器/虚拟交换机的代理 ARP
            // 可能用关机设备的 IP 回复，若直接判活会与看门狗的 ICMP/TCP 判定反复震荡，
            // 产生「设备没开却出现 0~3 分钟使用区间」的假在线。仅在明确无代理 ARP 时开启。
            let arp_only: Vec<ProbeResult> = if settings.arp_probe_mark_online {
                active_arp
                    .keys()
                    .filter(|ip| !online_seen.contains(ip))
                    .map(|ip| ProbeResult {
                        ip: *ip,
                        online: true,
                        latency_ms: 0.0,
                        method: "arp",
                        open_ports: Vec::new(),
                    })
                    .collect()
            } else {
                Vec::new()
            };
            if !arp_only.is_empty()
                && let Err(err) = self
                    .apply_chunk(
                        &prober,
                        arp_only,
                        &arp,
                        &settings,
                        &cfg,
                        &mut online_ips,
                        &mut seen_ips,
                        &mut online_seen,
                        &mut events,
                        &mut ts,
                        &mut last_push,
                    )
                    .await
            {
                tracing::warn!("主动 ARP 结果写入失败: {err}");
            }

            // 网段变更/排除 IP 后不再被扫描的设备，及时结算在线会话，避免永远停留在关机前状态。
            let stale: Vec<String> = online_ips.difference(&seen_ips).cloned().collect();
            if !stale.is_empty() {
                match self.store.settle_ips(&stale, now_ms()) {
                    Ok(settled) => {
                        tracing::info!("结算 {} 台脱离扫描范围设备的在线会话", settled.len());
                        events.extend(settled);
                        // 结算成功后立即移出在线集合，避免看门狗继续探测范围外 IP。
                        for ip in &stale {
                            online_ips.remove(ip);
                        }
                    }
                    Err(err) => {
                        tracing::warn!("结算陈旧在线会话失败: {err}");
                        for ip in &stale {
                            online_ips.remove(ip);
                        }
                    }
                }
            }

            let duration = started.elapsed().as_millis() as u64;
            let ts = now_ms();
            self.broadcast_snapshot().await;
            if !events.is_empty() {
                self.notify_new_devices(&events, &arp);
                let _ = self.tx.send(WsMessage::Events { data: events });
            }

            // 按时间触发清理（最多间隔 10 分钟），避免扫描间隔很大时
            // 每 60 轮才清理一次导致保留期被拉长（例如间隔 1 小时 = 60 小时才清）。
            if last_prune_attempt == 0 || ts - last_prune_attempt >= 600_000 {
                match self.prune_now().await {
                    Ok(stats) => {
                        last_prune_attempt = ts;
                        if stats.events > 0 || stats.devices > 0 || stats.usage > 0 {
                            tracing::info!(
                                "自维护清理：事件 {} 条、设备 {} 台、使用区间 {} 段（保留 {} 天）",
                                stats.events,
                                stats.devices,
                                stats.usage,
                                cfg.history_retention_days
                            )
                        }
                    }
                    Err(err) => {
                        tracing::warn!("自维护清理失败，60 秒后重试: {err}");
                        // 失败后 60 秒退避重试，而非固定等满 10 分钟；UI 同步暴露失败原因。
                        last_prune_attempt = ts.saturating_sub(540_000);
                        self.maintenance.write().await.last_prune_error = Some(err.to_string());
                    }
                }
            }

            cycle += 1;
            {
                let mut info = self.scan.write().await;
                info.duration_ms = duration;
                info.cycles = cycle;
                info.last_scan_at = ts;
                info.tcp_hits = tcp_hits;
                info.icmp_hits = icmp_hits;
                info.arp_entries = arp.len();
            }
            self.cycles.store(cycle, Ordering::Relaxed);

            tracing::debug!(
                "第 {} 轮扫描完成: {} IP / {} ms",
                cycle,
                seen_ips.len(),
                duration
            );

            // 等待下一轮完整扫描期间，按秒级看门狗巡检在线设备，
            // 使关机离线判定不受长扫描间隔影响。
            let interval = Duration::from_secs(cfg.scan_interval_secs);
            let wait_started = Instant::now();
            let watchdog_interval = Duration::from_secs(cfg.offline_check_secs);
            loop {
                if wait_started.elapsed() >= interval {
                    break;
                }
                let remaining = interval.saturating_sub(wait_started.elapsed());
                tokio::select! {
                    _ = tokio::time::sleep(remaining.min(watchdog_interval)) => {
                        // 看门狗与 fast_offline_confirm 解耦：即使关闭即时复核，
                        // offline_check_secs 巡检仍独立生效，避免静默禁用离线判定。
                        if !online_ips.is_empty() {
                            self.watchdog_check(
                                &prober,
                                &settings,
                                &arp,
                                &cfg,
                                &mut online_ips,
                                &mut last_push,
                            ).await;
                        }
                    }
                    Some(_) = trigger.recv() => {
                        tracing::info!("收到手动扫描请求");
                        break;
                    }
                    _ = self.shutdown.notified() => break 'scan,
                }
            }
        }
        tracing::info!("监控循环已停止");
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_chunk(
        &self,
        prober: &Arc<Prober>,
        chunk: Vec<ProbeResult>,
        arp: &HashMap<IpAddr, String>,
        settings: &ProbeSettings,
        cfg: &Config,
        online_ips: &mut HashSet<String>,
        seen_ips: &mut HashSet<String>,
        online_seen: &mut HashSet<IpAddr>,
        events_out: &mut Vec<EventDto>,
        ts: &mut i64,
        last_push: &mut Instant,
    ) -> anyhow::Result<()> {
        let mut chunk = chunk;
        if chunk.is_empty() {
            return Ok(());
        }
        *ts = now_ms();
        for result in &chunk {
            seen_ips.insert(result.ip.to_string());
            if result.online {
                online_seen.insert(result.ip);
            }
        }

        // 在线设备本轮失联：短超时连续复核两次，避免单轮丢包误报，
        // 但真实关机会在当轮即计入足够失败次数并判离线。
        let (confirmed, recovered) = if cfg.fast_offline_confirm {
            let candidates: Vec<IpAddr> = chunk
                .iter()
                .filter(|r| !r.online && online_ips.contains(&r.ip.to_string()))
                .map(|r| r.ip)
                .collect();
            self.confirm_failures(prober, settings, candidates).await
        } else {
            (HashSet::new(), Vec::new())
        };
        // 即时复核成功的设备用复核结果替换原失败结果，避免 offline_threshold=1 时
        // 已证实在网的设备被误判离线，也避免同轮重复计入 probes。
        if !recovered.is_empty() {
            let mut by_ip: HashMap<IpAddr, ProbeResult> =
                recovered.into_iter().map(|r| (r.ip, r)).collect();
            for result in &mut chunk {
                if let Some(ok) = by_ip.remove(&result.ip) {
                    *result = ok;
                }
            }
        }

        let events = self
            .store
            .apply_sweep(&chunk, arp, cfg.offline_threshold, *ts, &confirmed)?;
        for event in &events {
            match event.kind.as_str() {
                "online" => {
                    online_ips.insert(event.ip.clone());
                }
                "offline" => {
                    online_ips.remove(&event.ip);
                }
                _ => {}
            }
        }
        if cfg.enable_service_probe {
            self.enrich_online(&events, &chunk);
        } else {
            self.resolve_new_hostnames(&events).await;
        }
        events_out.extend(events);

        if last_push.elapsed() >= Duration::from_millis(1000) {
            *last_push = Instant::now();
            self.broadcast_snapshot().await;
        }
        Ok(())
    }

    /// Web 侧触发的证书立即检查；许可会被循环消费，多余许可合并不产生重复轮次。
    pub fn trigger_cert_check(&self) {
        self.cert_trigger.add_permits(1);
    }

    /// 证书监测循环：首次立即检查，之后每 cert_check_interval_secs 复检一轮，
    /// 或被 trigger 立即唤醒；间隔读取运行时配置，支持 Web 热更新。
    async fn cert_loop(self: Arc<Self>, shutdown: Arc<Notify>) -> anyhow::Result<()> {
        loop {
            let interval = {
                let cfg = self.config.read().await;
                Duration::from_secs(cfg.cert_check_interval_secs)
            };
            let permit = tokio::select! {
                permit = self.cert_trigger.clone().acquire_owned() => permit.ok(),
                _ = tokio::time::sleep(interval) => None,
                _ = shutdown.notified() => return Ok(()),
            };
            drop(permit);
            if let Err(err) = self.run_cert_round().await {
                tracing::warn!("证书监测轮次失败，下轮重试: {err}");
            }
        }
    }

    /// 一轮证书检查：并发探测全部目标并写库。
    async fn run_cert_round(&self) -> anyhow::Result<()> {
        let (warn_days, critical_days) = {
            let cfg = self.config.read().await;
            (cfg.cert_warn_days, cfg.cert_critical_days)
        };
        let store = self.store.clone();
        let store2 = store.clone();
        let targets: Vec<crate::store::CertTargetDto> =
            tokio::task::spawn_blocking(move || store.list_cert_targets()).await??;
        tracing::info!("DBG 证书轮启动: {} 目标", targets.len());
        if targets.is_empty() {
            return Ok(());
        }
        // 域名注册数据（RDAP 到期 + DNS 服务商）：与证书探测**并行**执行
        //（写不同表无冲突），避免慢 DNS 目标阻塞域名数据更新；
        // 成功才覆盖真实数据，失败仅记错误（store 层保证）。
        let rdap_base = crate::rdap::rdap_base();
        let store3 = self.store.clone();
        let mut domain_hosts: Vec<String> = targets
            .iter()
            .filter(|t| crate::rdap::is_registrable_domain(&t.host))
            .map(|t| t.host.trim_end_matches('.').to_lowercase())
            .collect();
        domain_hosts.sort();
        domain_hosts.dedup();
        let domain_task = tokio::spawn(async move {
            let infos = futures::stream::iter(domain_hosts)
                .map(|host| {
                    let rdap_base = rdap_base.clone();
                    async move {
                        let now = crate::store::now_ms();
                        let mut info = crate::rdap::query_domain(&host, &rdap_base, now).await;
                        // RDAP 未返回权威 NS 时，用实时 NS 查询补充（真实生效记录）
                        if info.ok && info.nameservers.is_empty() {
                            let live = crate::dns::query_nameservers(&host);
                            if !live.is_empty() {
                                info.nameservers = live;
                                info.dns_provider =
                                    crate::rdap::dns_provider_for(&info.nameservers);
                            }
                        }
                        (host, info)
                    }
                })
                .buffer_unordered(8)
                .collect::<Vec<_>>()
                .await;
            let result = tokio::task::spawn_blocking(move || {
                for (host, info) in &infos {
                    if let Err(err) = store3.upsert_domain_status(host, info) {
                        tracing::warn!("写入域名注册数据失败: {err}");
                    }
                }
            })
            .await;
            if let Err(err) = result {
                tracing::warn!("域名数据落库任务异常: {err}");
            }
        });
        let results = futures::stream::iter(targets)
            .map(|target| async move {
                let info =
                    crate::certs::probe(&target.host, target.port, Duration::from_secs(8)).await;
                (target, info)
            })
            .buffer_unordered(16)
            .collect::<Vec<_>>()
            .await;
        #[cfg(debug_assertions)]
        eprintln!("DBG cert collect done: {}", results.len());
        tracing::info!("DBG 证书探测完成: {} 条", results.len());
        tokio::spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                for (target, info) in &results {
                    let severity = match info.days_left {
                        Some(days) => crate::certs::severity(days, warn_days, critical_days),
                        None => "error",
                    };
                    if let Err(err) =
                        store2.upsert_cert_status(&target.host, target.port, info, severity)
                    {
                        tracing::warn!("写入证书状态失败: {err}");
                    }
                }
            })
            .await;
            if let Err(err) = result {
                tracing::warn!("证书状态落库任务异常: {err}");
            }
        });
        // 等域名任务收尾，保证下一轮触发时上一轮数据已全部落库（顺序可复现）。
        let _ = domain_task.await;
        Ok(())
    }

    /// 新设备接入 Webhook 通知：仅对进程生命周期内首次出现的 IP 触发一次，
    /// POST JSON 到 `notify_webhook_url`（未配置时跳过）；失败仅记日志不影响扫描。
    fn notify_new_devices(&self, events: &[EventDto], arp: &HashMap<IpAddr, String>) {
        let online: Vec<&EventDto> = events.iter().filter(|e| e.kind == "online").collect();
        if online.is_empty() {
            return;
        }
        let Ok(mut known) = self.known_devices.lock() else {
            return;
        };
        let url = {
            // 短暂读配置后立即释放，不在锁内做任何阻塞操作。
            let cfg = self.config.try_read();
            match cfg {
                Ok(cfg) => cfg.notify_webhook_url.clone(),
                Err(_) => return,
            }
        };
        if url.is_empty() {
            // 未配置通知时仅维护基线，避免 known 集合无限增长之外的行为。
            for event in online {
                known.insert(event.ip.clone());
            }
            return;
        }
        let mut payload = Vec::new();
        for event in online {
            if known.insert(event.ip.clone()) {
                let mac = arp
                    .get(
                        &event
                            .ip
                            .parse::<IpAddr>()
                            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                    )
                    .cloned();
                payload.push(serde_json::json!({
                    "event": "new_device",
                    "ip": event.ip,
                    "mac": mac,
                    "ts": event.ts,
                }));
            }
        }
        drop(known);
        if payload.is_empty() {
            return;
        }
        tokio::spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let agent = ureq::AgentBuilder::new()
                    .timeout(std::time::Duration::from_secs(5))
                    .build();
                for item in &payload {
                    if let Err(err) = agent
                        .post(&url)
                        .set("Content-Type", "application/json")
                        .set("User-Agent", "lan-watch/1.0")
                        .send_json(item)
                    {
                        tracing::warn!("新设备 Webhook 通知失败: {err}");
                    }
                }
            })
            .await;
            if let Err(err) = result {
                tracing::warn!("新设备 Webhook 任务异常: {err}");
            }
        });
    }

    /// 并发对可疑失联 IP 做两次短超时复核；返回（确认失联, 复核成功）。
    /// 并发度与完整扫描一致，避免大网段全网失联时串行复核阻塞监控主循环。
    async fn confirm_failures(
        &self,
        prober: &Arc<Prober>,
        settings: &ProbeSettings,
        candidates: Vec<IpAddr>,
    ) -> (HashSet<String>, Vec<ProbeResult>) {
        if candidates.is_empty() {
            return (HashSet::new(), Vec::new());
        }
        let limit = settings.concurrency.clamp(1, 256);
        let semaphore = Arc::new(Semaphore::new(limit));
        let outcomes = futures::stream::iter(candidates)
            .map(|ip| {
                let sem = semaphore.clone();
                async move {
                    let _permit = sem.acquire().await.ok()?;
                    let first = prober.probe_fast(ip, settings).await;
                    if first.online {
                        return Some((ip, Some(first)));
                    }
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    let second = prober.probe_fast(ip, settings).await;
                    Some((ip, second.online.then_some(second)))
                }
            })
            .buffer_unordered(limit)
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten();
        let mut confirmed = HashSet::new();
        let mut recovered = Vec::new();
        for (ip, result) in outcomes {
            if let Some(result) = result {
                recovered.push(result);
            } else {
                confirmed.insert(ip.to_string());
            }
        }
        (confirmed, recovered)
    }

    /// 在线设备看门狗：按秒级巡检当前在线 IP，与完整扫描间隔解耦。
    /// 避免大网段或长扫描间隔下，设备关机后要等下一轮完整扫描才被发现。
    async fn watchdog_check(
        &self,
        prober: &Arc<Prober>,
        settings: &ProbeSettings,
        arp: &HashMap<IpAddr, String>,
        cfg: &Config,
        online_ips: &mut HashSet<String>,
        last_push: &mut Instant,
    ) {
        let candidates: Vec<IpAddr> = online_ips.iter().filter_map(|ip| ip.parse().ok()).collect();
        if candidates.is_empty() {
            return;
        }
        let limit = settings.concurrency.clamp(1, 256);
        let semaphore = Arc::new(Semaphore::new(limit));
        let failed: Vec<IpAddr> = futures::stream::iter(candidates.clone())
            .map(|ip| {
                let sem = semaphore.clone();
                async move {
                    let _permit = sem.acquire().await.ok()?;
                    let result = prober.probe_fast(ip, settings).await;
                    if result.online { None } else { Some(ip) }
                }
            })
            .buffer_unordered(limit)
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .collect();
        // 首轮或复核中探测成功的设备都要清零 miss_streak，避免累计失败误判离线；
        // 30 秒内持续健康且无失败计数的设备跳过写库，降低看门狗写放大。
        let failed_set: HashSet<IpAddr> = failed.iter().copied().collect();
        let (confirmed, recovered) = self.confirm_failures(prober, settings, failed).await;
        let mut ips: Vec<String> = recovered.into_iter().map(|r| r.ip.to_string()).collect();
        ips.extend(
            candidates
                .iter()
                .filter(|ip| !failed_set.contains(ip))
                .map(|ip| ip.to_string()),
        );
        if !ips.is_empty()
            && let Err(err) = self.store.record_probe_success(&ips, now_ms(), 30_000)
        {
            tracing::warn!("记录看门狗成功探测失败: {err}");
        }
        if confirmed.is_empty() {
            return;
        }
        let results: Vec<ProbeResult> = confirmed
            .iter()
            .filter_map(|ip| {
                ip.parse::<IpAddr>().ok().map(|addr| ProbeResult {
                    ip: addr,
                    online: false,
                    latency_ms: 0.0,
                    method: "none",
                    open_ports: Vec::new(),
                })
            })
            .collect();
        match self
            .store
            .apply_sweep(&results, arp, cfg.offline_threshold, now_ms(), &confirmed)
        {
            Ok(events) => {
                // 仅在真正生成 offline 事件时移出在线集合；阈值未到时仍需继续巡检。
                let offline_ips: HashSet<String> = events
                    .iter()
                    .filter(|event| event.kind == "offline")
                    .map(|event| event.ip.clone())
                    .collect();
                for ip in &offline_ips {
                    online_ips.remove(ip);
                }
                if !events.is_empty() {
                    tracing::info!("看门狗判定 {} 台设备离线", events.len());
                    let _ = self.tx.send(WsMessage::Events { data: events });
                    if last_push.elapsed() >= Duration::from_millis(1000) {
                        *last_push = Instant::now();
                        self.broadcast_snapshot().await;
                    }
                }
            }
            Err(err) => tracing::warn!("看门狗写入失败: {err}"),
        }
    }

    async fn broadcast_snapshot(&self) {
        // 使用单调 Instant 节流 + 脏标记补发：既不会被系统时钟回拨冻结，
        // 也不会把本轮最终快照静默吞掉；生成失败时释放门闩以便立即重试。
        const MIN_INTERVAL: Duration = Duration::from_millis(800);
        self.snapshot_dirty.store(true, Ordering::SeqCst);
        let now = Instant::now();
        {
            let mut gate = self
                .snapshot_gate
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            if gate.is_some_and(|prev| now.duration_since(prev) < MIN_INTERVAL) {
                return;
            }
            *gate = Some(now);
        }
        match self.snapshot().await {
            Ok(snapshot) => {
                self.snapshot_dirty.store(false, Ordering::SeqCst);
                let _ = self.tx.send(WsMessage::Snapshot {
                    data: Box::new(snapshot),
                });
            }
            Err(err) => {
                tracing::warn!("本轮快照生成失败，保留上一轮视图: {err:#}");
                let mut gate = self
                    .snapshot_gate
                    .lock()
                    .unwrap_or_else(|err| err.into_inner());
                *gate = None;
            }
        }
    }

    /// 新上线设备异步补充 HTTP 服务指纹、mDNS / NetBIOS 主机名与反向 DNS。
    fn enrich_online(&self, events: &[EventDto], chunk: &[ProbeResult]) {
        let ips: Vec<String> = events
            .iter()
            .filter(|e| e.kind == "online")
            .map(|e| e.ip.clone())
            .collect();
        if ips.is_empty() {
            return;
        }
        let port_map: HashMap<String, Vec<u16>> = chunk
            .iter()
            .map(|r| (r.ip.to_string(), r.open_ports.clone()))
            .collect();
        let store = self.store.clone();
        let gate = self.enrich_gate.clone();
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            // 全局门闩限制在途 enrich 任务数量，退出时立即取消，避免任务与 FD 累积。
            let Ok(_permit) = gate.acquire_owned().await else {
                return;
            };
            tokio::select! {
                _ = async {
                    futures::stream::iter(ips)
                        .map(|ip| {
                            let store = store.clone();
                            let ports = port_map.get(&ip).cloned().unwrap_or_default();
                            async move {
                                let addr: IpAddr = ip.parse().ok()?;
                                let service = enrich::http_fingerprint(addr, &ports).await;
                                if let Some(info) = service {
                                    let _ = store.set_service_info(&ip, &info);
                                }
                                let mut hostname = enrich::mdns_hostname(addr).await;
                                if hostname.is_none() {
                                    hostname = enrich::nbns_hostname(addr).await;
                                }
                                if hostname.is_none() {
                                    hostname = reverse_hostname(addr).await;
                                }
                                if let Some(name) = hostname {
                                    let _ = store.set_hostname(&ip, &name);
                                }
                                Some(())
                            }
                        })
                        .buffer_unordered(8)
                        .collect::<Vec<_>>()
                        .await;
                } => {}
                _ = shutdown.notified() => {}
            }
        });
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
        let gate = self.enrich_gate.clone();
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            let Ok(_permit) = gate.try_acquire_owned() else {
                return;
            };
            tokio::select! {
                _ = async {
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
                } => {}
                _ = shutdown.notified() => {}
            }
        });
    }

    pub async fn snapshot(&self) -> anyhow::Result<Snapshot> {
        let cfg = self.config.read().await.clone();
        let scan = self.scan.read().await.clone();
        let maintenance = self.maintenance.read().await.clone();
        // 同步 SQLite 多表窗口查询放到 blocking 池，避免阻塞 Tokio worker。
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || Self::snapshot_sync(&store, cfg, scan, maintenance))
            .await
            .map_err(|err| anyhow::anyhow!("快照任务异常: {err}"))?
    }

    fn snapshot_sync(
        store: &Store,
        cfg: Config,
        scan: ScanInfo,
        maintenance: MaintenanceDto,
    ) -> anyhow::Result<Snapshot> {
        let generated_at = store.now_monotonic();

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
                access: store.access_classification_for_domain(
                    generated_at,
                    &AccessThresholds::from_config(&cfg),
                    None,
                    &cfg.subnets,
                )?,
                maintenance,
            });
        }

        let devices = store.list_devices()?;
        let stats = stats_from_devices(&devices);
        let trend_window = store.trend_window(cfg.trend_hours, cfg.history_retention_days)?;
        let trend = Store::trend_counts(&trend_window, 72, None);
        let recent_events = store.events(200, generated_at - 86_400_000)?;
        let activity = store.recent_activity(generated_at)?;
        let labels = store.label_map()?;
        let warnings: HashMap<String, String> = devices
            .iter()
            .filter_map(|d| {
                d.binding_warning
                    .as_ref()
                    .map(|warning| (d.ip.clone(), warning.clone()))
            })
            .collect();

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
                                vendor: device.vendor.clone(),
                                arp_only: device.online && device.method.as_deref() == Some("arp"),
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
                                note: device.note.clone(),
                                binding_warning: device.binding_warning.clone(),
                            },
                            None => {
                                let label = labels.get(&key);
                                let binding_warning = warnings.get(&key).cloned();
                                IpSlotDto {
                                    ip: key,
                                    discovered: false,
                                    online: false,
                                    method: None,
                                    vendor: None,
                                    arp_only: false,
                                    latency_ms: None,
                                    hostname: None,
                                    mac: label.and_then(|item| item.mac.clone()),
                                    total_online_ms: 0,
                                    sessions: 0,
                                    availability: 0.0,
                                    last_seen: 0,
                                    online_since: None,
                                    recent_offline: false,
                                    recent_mac_change: false,
                                    note: label.map(|item| item.note.clone()).unwrap_or_default(),
                                    binding_warning,
                                }
                            }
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
            config: cfg.clone(),
            stats,
            devices,
            trend,
            recent_events,
            scan,
            domains,
            access: store.access_classification_for_domain(
                generated_at,
                &AccessThresholds::from_config(&cfg),
                None,
                &cfg.subnets,
            )?,
            maintenance,
        })
    }

    /// 手动扫描请求合并：容量为 1 的信道保证多次连点/连续配置保存不会积压多轮全量扫描。
    pub fn trigger_scan(&self) {
        let _ = self.scan_trigger.try_send(());
    }
}
