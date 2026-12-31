use crate::net::{ProbeResult, ip_in_cidr};
use chrono::{DateTime, Local};
use rusqlite::types::ToSql;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// 单次时间窗口读取的事件上限，防止极端抖动下内存失控。
pub const MAX_WINDOW_EVENTS: usize = 500_000;
/// 网格「刚离线」标记的判定窗口（与前端 30 分钟口径一致）。
pub const RECENT_OFFLINE_MS: i64 = 30 * 60_000;
/// 不属于任何已配置网段的设备域名称。
pub const UNCLASSIFIED_DOMAIN: &str = "未归类 IP";

fn ip_in_domain(ip: &str, cidr: Option<&str>, subnets: &[String]) -> bool {
    match cidr {
        None => true,
        Some(domain) if domain == UNCLASSIFIED_DOMAIN => ip
            .parse::<IpAddr>()
            .ok()
            .is_none_or(|addr| !subnets.iter().any(|subnet| ip_in_cidr(addr, subnet))),
        Some(domain) => ip
            .parse::<IpAddr>()
            .is_ok_and(|addr| ip_in_cidr(addr, domain)),
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceDto {
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub online: bool,
    pub first_seen: i64,
    pub last_seen: i64,
    pub online_since: Option<i64>,
    pub total_online_ms: i64,
    pub sessions: u32,
    pub latency_ms: Option<f64>,
    pub method: Option<String>,
    pub open_ports: Vec<u16>,
    pub service_info: Option<String>,
    /// 按 OUI 前缀识别的厂商（内置常见平台表 + 数据目录 oui.csv 扩展）。
    pub vendor: Option<String>,
    pub probes: u32,
    pub hits: u32,
    pub availability: f64,
    /// 用户为 IP 配置的备注（名字）；有备注时前端优先展示备注而非 MAC。
    pub note: String,
    /// 规划状态：unplanned / assigned / reserved / disabled（来自 ip_labels，未配置为 unplanned）。
    pub plan_status: String,
    /// 设备表实际探测到的 MAC（不随备注覆盖，用于展示绑定不符）。
    pub observed_mac: Option<String>,
    /// IP↔MAC 绑定不符时的明确告警原因，正常为 None。
    pub binding_warning: Option<String>,
}

/// 证书监测目标。
#[derive(Debug, Clone, Serialize)]
pub struct CertTargetDto {
    pub host: String,
    pub port: u16,
    pub added_at: i64,
}

/// 证书监测单条状态（含剩余天数与告警分级）。
#[derive(Debug, Clone, Serialize)]
pub struct CertStatusDto {
    pub host: String,
    pub port: u16,
    pub ok: bool,
    pub error: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub days_left: Option<i64>,
    /// expired / critical / warn / ok / error（尚未检查或检查失败）
    pub severity: String,
    pub san: Vec<String>,
    pub fingerprint: Option<String>,
    pub checked_at: i64,
}

/// 域名注册数据状态（RDAP 到期 + DNS 服务商）。
#[derive(Debug, Clone, Serialize)]
pub struct DomainStatusDto {
    pub host: String,
    pub ok: bool,
    pub source: String,
    pub expiration: Option<i64>,
    pub days_left: Option<i64>,
    pub statuses: Vec<String>,
    pub registrar: Option<String>,
    pub nameservers: Vec<String>,
    pub dns_provider: Option<String>,
    /// 子域名回退到注册域查询时的实际查询名；无回退时为 None
    pub queried_name: Option<String>,
    /// ok / warn / critical / expired / error / not_applicable / no_data
    pub severity: String,
    pub checked_at: i64,
    pub last_error: Option<String>,
    pub last_error_at: Option<i64>,
    pub error_count: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CertSummaryDto {
    pub total: usize,
    pub ok: usize,
    pub warn: usize,
    pub critical: usize,
    pub expired: usize,
    pub error: usize,
    /// 最紧急的剩余天数（无任何有效状态时为 None）。
    pub min_days_left: Option<i64>,
}

/// 用户为网段内 IP 配置的静态 MAC 与备注（名字）及规划状态。
#[derive(Debug, Clone, Serialize)]
pub struct IpLabelDto {
    pub ip: String,
    pub mac: Option<String>,
    pub note: String,
    /// assigned=已分配、reserved=保留、disabled=禁用
    pub status: String,
    pub updated_at: i64,
}

/// 备注管理界面展示用：附带当前观测 MAC 与规划合规告警。
#[derive(Debug, Clone, Serialize)]
pub struct IpLabelStatus {
    pub ip: String,
    pub mac: Option<String>,
    pub note: String,
    pub status: String,
    pub updated_at: i64,
    pub observed_mac: Option<String>,
    pub warning: Option<String>,
}

/// 规划 vs 实测差异审计条目。
#[derive(Debug, Clone, Serialize)]
pub struct AuditItemDto {
    pub ip: String,
    /// mac_mismatch / mac_conflict / disabled_online / reserved_online / unplanned_online / planned_offline
    pub kind: &'static str,
    /// high / medium / low
    pub severity: &'static str,
    /// unplanned / assigned / reserved / disabled
    pub plan_status: &'static str,
    pub label_mac: Option<String>,
    pub label_note: String,
    pub observed_mac: Option<String>,
    pub online: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct AuditSummaryDto {
    pub total: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub mac_mismatch: usize,
    pub mac_conflict: usize,
    pub violation_online: usize,
    pub unplanned_online: usize,
    pub planned_offline: usize,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct AuditDto {
    pub items: Vec<AuditItemDto>,
    pub summary: AuditSummaryDto,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventDto {
    pub id: i64,
    pub ip: String,
    pub ts: i64,
    pub kind: String,
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsDto {
    pub total: usize,
    pub online: usize,
    pub offline: usize,
    pub online_rate: f64,
    pub total_online_ms: i64,
    pub sessions: u32,
    pub avg_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrendDto {
    pub from: i64,
    pub bucket_ms: i64,
    pub counts: Vec<usize>,
}

/// 坐席占用矩阵中的一行：一个 IP 在连续时间桶里的状态。
/// cells: 0 = 未采集，1 = 在线，2 = 离线。
#[derive(Debug, Clone, Serialize)]
pub struct OccupancyRow {
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub cells: Vec<u8>,
    pub online_buckets: usize,
    pub known_buckets: usize,
    pub full_online: bool,
    pub long_online: bool,
    pub current_online: bool,
    pub total_online_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct OccupancySummary {
    pub ip_count: usize,
    pub online_now: usize,
    pub offline_now: usize,
    pub full_online_count: usize,
    pub long_online_count: usize,
    pub total_up: usize,
    pub total_down: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct OccupancyDto {
    pub from: i64,
    pub to: i64,
    pub bucket_ms: i64,
    pub subnet: String,
    pub buckets: Vec<i64>,
    pub labels: Vec<String>,
    pub rows: Vec<OccupancyRow>,
    pub bucket_online: Vec<usize>,
    pub bucket_offline: Vec<usize>,
    pub bucket_up: Vec<usize>,
    pub bucket_down: Vec<usize>,
    pub summary: OccupancySummary,
}

#[derive(Debug, Clone)]
pub struct RawEvent {
    pub ts: i64,
    pub ip: String,
    pub kind: String,
}

/// 一次读取的时间窗口基线 + 窗口内事件，供全局与多域趋势图复用，
/// 避免每个域各做一次全历史扫描。
pub struct EventWindow {
    pub from: i64,
    pub to: i64,
    pub baseline: HashMap<String, bool>,
    pub events: Vec<RawEvent>,
}

/// 一个 IP 的一段使用区间：同一 MAC 连续在线期间只保留一行，
/// 每次探测只更新 last_seen，避免长期在线设备反复写行。
#[derive(Debug, Clone, Serialize)]
pub struct UsageDto {
    pub id: i64,
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub start_ts: i64,
    pub end_ts: Option<i64>,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PruneStats {
    pub events: usize,
    pub devices: usize,
    pub usage: usize,
    pub cutoff: i64,
    pub at: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct StoreCounts {
    pub devices: usize,
    pub events: usize,
    pub usage: usize,
    pub db_bytes: i64,
}

/// 网格着色用的近期活动标记，按 IP 批量返回，避免每格一次查询。
#[derive(Debug, Clone, Default)]
pub struct RecentActivity {
    /// 最近 30 分钟内最近一次判定离线的时间戳（事件落库时间，即"开始计算"的时刻）。
    pub last_offline_ts: Option<i64>,
    /// 48 小时内该 IP 上出现了不同的 MAC / 设备。
    pub mac_changed: bool,
}

/// 接入类型判定阈值；所有阈值统一以 `window_minutes` 为计算窗口。
#[derive(Debug, Clone, Serialize)]
pub struct AccessThresholds {
    /// 判定窗口（分钟）：30 / 60 / 1440 / 10080，默认 1440 = 最近 24 小时
    pub window_minutes: u32,
    /// LAN 接入：窗口内在线时长占比 ≥ 该值
    pub lan_online_rate_min: f64,
    /// 疑似 WiFi 接入：窗口内上线次数 ≥ 该值
    pub wifi_min_online_events: u32,
    /// 短会话阈值（秒）
    pub short_session_secs: u64,
    /// 疑似 WiFi 接入：窗口内短会话数 ≥ 该值
    pub wifi_min_short_sessions: u32,
}

impl AccessThresholds {
    pub fn from_config(cfg: &crate::config::Config) -> Self {
        Self {
            window_minutes: cfg.access_window_minutes,
            lan_online_rate_min: cfg.lan_online_rate_min,
            wifi_min_online_events: cfg.wifi_min_online_events,
            short_session_secs: cfg.short_session_secs,
            wifi_min_short_sessions: cfg.wifi_min_short_sessions,
        }
    }

    pub fn window_label(&self) -> String {
        match self.window_minutes {
            m if m < 60 => format!("最近 {} 分钟", m),
            m if m < 1440 => format!("最近 {} 小时", m / 60),
            1440 => "最近 24 小时".into(),
            m => format!("最近 {} 天", m / 1440),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessInfo {
    pub mac: String,
    pub ips: Vec<String>,
    pub online_ms: i64,
    pub window_ms: i64,
    pub online_rate: f64,
    pub online_events: u32,
    pub short_sessions: u32,
    /// "lan" = LAN 接入；"wifi" = 疑似 WiFi 接入；"unknown" = 样本不足
    pub kind: &'static str,
    /// 判定依据（含时间窗口与阈值）
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessDto {
    pub from: i64,
    pub to: i64,
    pub window_minutes: u32,
    pub window_label: String,
    pub thresholds: AccessThresholds,
    pub by_mac: HashMap<String, AccessInfo>,
    pub lan_count: usize,
    pub wifi_count: usize,
}

/// 系统时钟单次允许的最大前跳步长（5 分钟），避免大幅前跳触发提前清理。
const MAX_CLOCK_STEP_MS: i64 = 300_000;
/// 事件与使用区间硬行数上限：极端抖动场景下约束磁盘占用的理论上界。
const MAX_EVENT_ROWS: i64 = 2_000_000;
const MAX_USAGE_ROWS: i64 = 400_000;
/// 设备表硬上限：即使网段频繁变更或长期无人清理，也约束其磁盘理论上界。
const MAX_DEVICE_ROWS: i64 = 65_536;
/// 两次 VACUUM 的最小间隔，避免频繁长持锁阻塞监控与 API。
const VACUUM_COOLDOWN_MS: i64 = 600_000;

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    db_path: std::path::PathBuf,
    /// 单调写入时钟：防止 NTP 校时回拨使事件按 (ts, id) 排序与状态机实际顺序不一致。
    last_ts: Arc<AtomicI64>,
    /// 受限墙上时钟与对应单调时刻，用于按真实流逝速率约束校时前跳。
    wall_clock: Arc<Mutex<(i64, Instant)>>,
    /// VACUUM 或 WAL 截断因忙被跳过时置位，后续清理轮次重试。
    vacuum_pending: Arc<AtomicBool>,
    /// 上次 VACUUM 尝试时刻（单调时钟），用于限频。
    last_vacuum_ms: Arc<AtomicI64>,
}

type DeviceRow = (
    i64,
    bool,
    Option<i64>,
    u32,
    u32,
    u32,
    u32,
    Option<f64>,
    Option<String>,
    Option<String>,
    Option<String>,
);

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL UNIQUE,
                ip_num INTEGER NOT NULL DEFAULT 0,
                mac TEXT,
                hostname TEXT,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                is_online INTEGER NOT NULL DEFAULT 0,
                online_since INTEGER,
                miss_streak INTEGER NOT NULL DEFAULT 0,
                total_online_ms INTEGER NOT NULL DEFAULT 0,
                sessions INTEGER NOT NULL DEFAULT 0,
                latency_ms REAL,
                method TEXT,
                probes INTEGER NOT NULL DEFAULT 0,
                hits INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_devices_ip_num ON devices(ip_num);

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                ts INTEGER NOT NULL,
                kind TEXT NOT NULL,
                latency_ms REAL
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
            CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON events(ip, ts);
            CREATE INDEX IF NOT EXISTS idx_events_offline_ts ON events(ts, ip) WHERE kind = 'offline';

            CREATE TABLE IF NOT EXISTS ip_usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL,
                mac TEXT,
                hostname TEXT,
                start_ts INTEGER NOT NULL,
                end_ts INTEGER,
                last_seen INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_usage_ip_start ON ip_usage(ip, start_ts);
            CREATE INDEX IF NOT EXISTS idx_usage_start ON ip_usage(start_ts);
            CREATE INDEX IF NOT EXISTS idx_usage_open ON ip_usage(end_ts, last_seen);
            CREATE INDEX IF NOT EXISTS idx_usage_end ON ip_usage(end_ts);

            CREATE TABLE IF NOT EXISTS ip_labels (
                ip TEXT PRIMARY KEY,
                mac TEXT,
                note TEXT NOT NULL DEFAULT '',
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cert_targets (
                host TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 443,
                added_at INTEGER NOT NULL,
                PRIMARY KEY (host, port)
            );

            CREATE TABLE IF NOT EXISTS cert_status (
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                ok INTEGER NOT NULL,
                error TEXT,
                subject TEXT,
                issuer TEXT,
                not_before INTEGER,
                not_after INTEGER,
                days_left INTEGER,
                san TEXT,
                fingerprint TEXT,
                checked_at INTEGER NOT NULL,
                PRIMARY KEY (host, port)
            );

            CREATE TABLE IF NOT EXISTS domain_status (
                host TEXT PRIMARY KEY,
                ok INTEGER NOT NULL,
                source TEXT NOT NULL DEFAULT 'rdap',
                expiration INTEGER,
                days_left INTEGER,
                statuses TEXT,
                registrar TEXT,
                nameservers TEXT,
                dns_provider TEXT,
                queried_name TEXT,
                checked_at INTEGER NOT NULL,
                last_error TEXT,
                last_error_at INTEGER,
                error_count INTEGER NOT NULL DEFAULT 0
            );
            "#,
        )?;
        let has_method = {
            let mut stmt = conn.prepare("PRAGMA table_info(devices)")?;
            let names = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            names.iter().any(|name| name == "method")
        };
        if !has_method {
            conn.execute("ALTER TABLE devices ADD COLUMN method TEXT", [])?;
        }
        let cols = {
            let mut stmt = conn.prepare("PRAGMA table_info(devices)")?;
            stmt.query_map([], |row| row.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !cols.iter().any(|name| name == "open_ports") {
            conn.execute("ALTER TABLE devices ADD COLUMN open_ports TEXT", [])?;
        }
        if !cols.iter().any(|name| name == "service_info") {
            conn.execute("ALTER TABLE devices ADD COLUMN service_info TEXT", [])?;
        }
        let label_cols = {
            let mut stmt = conn.prepare("PRAGMA table_info(ip_labels)")?;
            stmt.query_map([], |row| row.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !label_cols.iter().any(|name| name == "status") {
            conn.execute(
                "ALTER TABLE ip_labels ADD COLUMN status TEXT NOT NULL DEFAULT 'assigned'",
                [],
            )?;
        }
        // 域名状态表新增 queried_name（子域名回退到注册域时标注实际查询名）
        let domain_cols = {
            let mut stmt = conn.prepare("PRAGMA table_info(domain_status)")?;
            stmt.query_map([], |row| row.get::<_, String>(1))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !domain_cols.iter().any(|name| name == "queried_name") {
            conn.execute("ALTER TABLE domain_status ADD COLUMN queried_name TEXT", [])?;
        }
        let max_ts: i64 = conn
            .query_row(
                "SELECT MAX(ts) FROM (SELECT MAX(ts) AS ts FROM events \
                 UNION ALL SELECT MAX(last_seen) FROM devices \
                 UNION ALL SELECT MAX(last_seen) FROM ip_usage)",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )?
            .unwrap_or(0);
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: path.to_path_buf(),
            last_ts: Arc::new(AtomicI64::new(max_ts)),
            wall_clock: Arc::new(Mutex::new((now_ms(), Instant::now()))),
            vacuum_pending: Arc::new(AtomicBool::new(false)),
            last_vacuum_ms: Arc::new(AtomicI64::new(0)),
        };
        // 重启结算使用库内最后活动时刻而非当前墙上时钟：停机期不计入任何在线账，
        // 也避免系统时钟回拨 / 空库把单调时钟推到未来。
        if max_ts > 0 {
            store.close_stale_sessions(max_ts)?;
        }
        Ok(store)
    }

    /// 事件/会话时间戳单调递增；回拨时沿用上次已落库时间，前跳超过 5 分钟则限幅，
    /// 保证状态机顺序，也避免 NTP 大幅前跳触发提前清理历史。
    fn monotonic_ts(&self, ts: i64) -> i64 {
        let bounded = ts.min(self.bounded_wall());
        self.last_ts
            .fetch_max(bounded, Ordering::SeqCst)
            .max(bounded)
    }

    /// 受限墙上时钟：相对上次观测按真实流逝速率前进，额外容忍一次 MAX_CLOCK_STEP_MS
    /// 校时步长；NTP 大幅前跳不会被逐次调用累积放大，回拨则不回退时钟。
    fn bounded_wall(&self) -> i64 {
        let Ok(mut clock) = self.wall_clock.lock() else {
            return now_ms();
        };
        let wall = now_ms();
        let instant = Instant::now();
        let (prev_wall, prev_inst) = *clock;
        let elapsed = instant.saturating_duration_since(prev_inst).as_millis() as i64;
        let ceiling = prev_wall.saturating_add(elapsed.saturating_add(MAX_CLOCK_STEP_MS));
        let next = wall.min(ceiling);
        if next > prev_wall {
            *clock = (next, instant);
        }
        next
    }

    /// 与写入事件保持同一单调时钟的「当前时间」，供所有按时间戳查询的读接口使用，
    /// 避免系统时钟回拨时查询窗口落在已写入事件之前。
    pub fn now_monotonic(&self) -> i64 {
        self.monotonic_ts(now_ms())
    }

    /// 记录看门狗 / 即时复核中的成功探测：清零连续失败计数，避免偶发扫描丢包
    /// 被误累计为「连续失败」而提前判离线；同时刷新最近探测时间与在线使用段。
    /// 记录看门狗成功探测。grace_ms 内持续健康且 miss_streak=0 的设备跳过写库，
    /// 避免每 2 秒对全部在线设备做双表 UPDATE 造成 WAL 写放大。
    pub fn record_probe_success(
        &self,
        ips: &[String],
        ts: i64,
        grace_ms: i64,
    ) -> anyhow::Result<()> {
        if ips.is_empty() {
            return Ok(());
        }
        let ts = self.monotonic_ts(ts);
        let floor = ts - grace_ms;
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let tx = conn.unchecked_transaction()?;
        let mut changed = false;
        for ip in ips {
            let updated = tx.execute(
                "UPDATE devices SET miss_streak = 0, last_seen = ?2, \
                 probes = probes + 1, hits = hits + 1 \
                 WHERE ip = ?1 AND is_online = 1 AND (miss_streak != 0 OR last_seen < ?3)",
                params![ip, ts, floor],
            )?;
            if updated > 0 {
                changed = true;
                tx.execute(
                    "UPDATE ip_usage SET last_seen = ?2 \
                     WHERE ip = ?1 AND end_ts IS NULL AND last_seen < ?3",
                    params![ip, ts, floor],
                )?;
            }
        }
        if changed {
            tx.commit()?;
        }
        Ok(())
    }

    /// 进程重启或正常退出时把遗留的在线会话在当前时刻关闭，避免把停机时间算进在线时长。
    pub fn close_stale_sessions(&self, ts: i64) -> anyhow::Result<()> {
        let ts = self.monotonic_ts(ts);
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt =
            conn.prepare("SELECT ip, online_since, last_seen FROM devices WHERE is_online = 1")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);

        let tx = conn.unchecked_transaction()?;
        for (ip, since, last_seen) in rows {
            let since = since.unwrap_or(last_seen);
            let end = last_seen.max(since).min(ts);
            let elapsed = (end - since).max(0);
            tx.execute(
                "UPDATE devices SET is_online = 0, online_since = NULL, miss_streak = 0, \
                 total_online_ms = total_online_ms + ?2 WHERE ip = ?1",
                params![ip, elapsed],
            )?;
            let last_kind: Option<String> = tx
                .query_row(
                    "SELECT kind FROM events WHERE ip = ?1 ORDER BY ts DESC, id DESC LIMIT 1",
                    params![ip],
                    |row| row.get(0),
                )
                .optional()?;
            if last_kind.as_deref() != Some("offline") {
                // 停机期既不计入在线时长，也不计入使用区间与趋势图：离线事件落在最后探测时刻。
                tx.execute(
                    "INSERT INTO events (ip, ts, kind, latency_ms) VALUES (?1, ?2, 'offline', NULL)",
                    params![ip, end],
                )?;
            }
            tx.execute(
                "UPDATE ip_usage SET end_ts = ?2 WHERE ip = ?1 AND end_ts IS NULL",
                params![ip, end],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// 数据库中已登记的全部设备 IP，用于「新设备接入」通知的启动基线。
    pub fn all_device_ips(&self) -> anyhow::Result<HashSet<String>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare("SELECT ip FROM devices")?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<HashSet<_>>>()?;
        Ok(rows)
    }

    /// 当前被判定为在线的所有 IP；用于快速复核失联设备与清理脱离扫描范围的在线会话。
    pub fn online_ips(&self) -> anyhow::Result<HashSet<String>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare("SELECT ip FROM devices WHERE is_online = 1")?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows.into_iter().collect())
    }

    /// 配置网段变更后，把不再被探测但仍标记在线的设备在当前时刻结算为离线，
    /// 避免它们永久停留在关机前的动态。
    pub fn settle_ips(&self, ips: &[String], ts: i64) -> anyhow::Result<Vec<EventDto>> {
        if ips.is_empty() {
            return Ok(Vec::new());
        }
        let ts = self.monotonic_ts(ts);
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let tx = conn.unchecked_transaction()?;
        let mut events = Vec::new();
        for ip in ips {
            let row: Option<(Option<i64>, i64)> = tx
                .query_row(
                    "SELECT online_since, last_seen FROM devices WHERE ip = ?1 AND is_online = 1",
                    params![ip],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((since, last_seen)) = row else {
                continue;
            };
            let since = since.unwrap_or(last_seen);
            // 与 close_stale_sessions / 正常离线保持同一口径：结算到最后一次成功探测时刻。
            let end = last_seen.max(since).min(ts);
            let elapsed = (end - since).max(0);
            tx.execute(
                "UPDATE devices SET is_online = 0, online_since = NULL, miss_streak = 0, \
                 total_online_ms = total_online_ms + ?2 WHERE ip = ?1",
                params![ip, elapsed],
            )?;
            tx.execute(
                "INSERT INTO events (ip, ts, kind, latency_ms) VALUES (?1, ?2, 'offline', NULL)",
                params![ip, end],
            )?;
            events.push(EventDto {
                id: tx.last_insert_rowid(),
                ip: ip.clone(),
                ts: end,
                kind: "offline".into(),
                latency_ms: None,
            });
            tx.execute(
                "UPDATE ip_usage SET end_ts = ?2 WHERE ip = ?1 AND end_ts IS NULL",
                params![ip, end],
            )?;
        }
        tx.commit()?;
        Ok(events)
    }

    /// `fast_confirmed` 中的 IP 已由即时短超时复核连续确认失联，
    /// 额外计入失败轮数，使真实关机在当轮即被判离线（仍保留抗偶发丢包能力）。
    pub fn apply_sweep(
        &self,
        results: &[ProbeResult],
        arp: &HashMap<IpAddr, String>,
        offline_threshold: u32,
        ts: i64,
        fast_confirmed: &HashSet<String>,
    ) -> anyhow::Result<Vec<EventDto>> {
        let ts = self.monotonic_ts(ts);
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let tx = conn.unchecked_transaction()?;
        let mut events = Vec::new();

        for result in results {
            // 探测结果来自网络栈，写入前做基本校验，避免 NaN/负延迟污染统计。
            let latency_ms = if result.latency_ms.is_finite() && result.latency_ms >= 0.0 {
                result.latency_ms.min(60_000.0)
            } else {
                0.0
            };
            let key = result.ip.to_string();
            let existing: Option<DeviceRow> = tx
                .query_row(
                    "SELECT id, is_online, online_since, miss_streak, probes, hits, sessions, latency_ms, mac, hostname, method \
                     FROM devices WHERE ip = ?1",
                    params![key],
                    |row| {
                        Ok((
                            row.get(0)?,
                            row.get::<_, i32>(1)? != 0,
                            row.get(2)?,
                            row.get::<_, i64>(3)? as u32,
                            row.get::<_, i64>(4)? as u32,
                            row.get::<_, i64>(5)? as u32,
                            row.get::<_, i64>(6)? as u32,
                            row.get(7)?,
                            row.get(8)?,
                            row.get(9)?,
                            row.get(10)?,
                        ))
                    },
                )
                .optional()?;

            let mac = arp.get(&result.ip).cloned();
            let old_streak = existing.as_ref().map(|e| e.3).unwrap_or(0);
            let (
                id,
                was_online,
                online_since,
                _probes,
                _hits,
                sessions,
                old_latency,
                effective_mac,
                mac_changed,
            ) = match existing {
                Some((
                    id,
                    on,
                    since,
                    _streak,
                    probes,
                    hits,
                    sessions,
                    latency,
                    old_mac,
                    _old_host,
                    _old_method,
                )) => {
                    let changed = mac.is_some() && mac != old_mac;
                    let merged_mac = mac.or_else(|| old_mac.clone());
                    // 仅在 MAC 真正变化时写库，避免每轮每台设备产生冗余 UPDATE 与 WAL 帧。
                    if merged_mac != old_mac {
                        tx.execute(
                            "UPDATE devices SET mac = ?2 WHERE id = ?1",
                            params![id, merged_mac],
                        )?;
                    }
                    (
                        id, on, since, probes, hits, sessions, latency, merged_mac, changed,
                    )
                }
                None => {
                    tx.execute(
                        "INSERT INTO devices (ip, ip_num, first_seen, last_seen, mac) VALUES (?1, ?2, ?3, ?3, ?4)",
                        params![key, ip_to_num(result.ip), ts, mac],
                    )?;
                    let id = tx.last_insert_rowid();
                    // 新设备的首次使用区间必须带上已写入 devices.mac 的 MAC，
                    // 否则接入分类与 48h MAC 变化检测会漏掉首段。
                    (id, false, None, 0, 0, 0, None, mac.clone(), false)
                }
            };

            let latency = if result.online {
                Some(match old_latency {
                    Some(old) if old > 0.0 => old * 0.7 + latency_ms * 0.3,
                    _ => latency_ms,
                })
            } else {
                old_latency
            };

            let mut new_since = online_since;
            let mut sessions = sessions;
            let mut event_kind = None;

            if result.online {
                if !was_online {
                    new_since = Some(ts);
                    sessions += 1;
                    event_kind = Some("online");
                }
                let ports_json = serde_json::to_string(&result.open_ports).unwrap_or_default();
                tx.execute(
                    "UPDATE devices SET is_online = 1, online_since = ?2, miss_streak = 0, \
                     last_seen = ?3, latency_ms = ?4, probes = probes + 1, hits = hits + 1, sessions = ?5, \
                     method = ?6, open_ports = ?7 WHERE id = ?1",
                    params![id, new_since, ts, latency, sessions, result.method, ports_json],
                )?;
            } else {
                let extra_miss = u32::from(fast_confirmed.contains(&key)) * 2;
                let current_streak = old_streak.saturating_add(1 + extra_miss);
                if was_online {
                    tx.execute(
                        "UPDATE devices SET miss_streak = ?3, probes = probes + 1, \
                         latency_ms = ?2, last_seen = ?4 WHERE id = ?1",
                        params![id, latency, current_streak, ts],
                    )?;
                } else {
                    tx.execute(
                        "UPDATE devices SET miss_streak = ?2, probes = probes + 1, last_seen = ?3 WHERE id = ?1",
                        params![id, current_streak, ts],
                    )?;
                }
                if was_online && current_streak >= offline_threshold {
                    let elapsed = online_since.map(|since| (ts - since).max(0)).unwrap_or(0);
                    event_kind = Some("offline");
                    tx.execute(
                        "UPDATE devices SET is_online = 0, online_since = NULL, miss_streak = 0, \
                         total_online_ms = total_online_ms + ?2 WHERE id = ?1",
                        params![id, elapsed],
                    )?;
                }
            }

            if let Some(kind) = event_kind {
                tx.execute(
                    "INSERT INTO events (ip, ts, kind, latency_ms) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        key,
                        ts,
                        kind,
                        if kind == "online" {
                            Some(latency_ms)
                        } else {
                            None
                        }
                    ],
                )?;
                events.push(EventDto {
                    id: tx.last_insert_rowid(),
                    ip: key.clone(),
                    ts,
                    kind: kind.to_string(),
                    latency_ms: if kind == "online" {
                        Some(latency_ms)
                    } else {
                        None
                    },
                });
            }

            // IP 使用区间：上线开新段，在线期间只更新 last_seen（长期在线不重复写行），
            // 离线或 MAC 变化时闭合当前段。空数据（从未探测）不产生任何区间行。
            match event_kind {
                Some("online") => {
                    tx.execute(
                        "UPDATE ip_usage SET end_ts = ?2 WHERE ip = ?1 AND end_ts IS NULL",
                        params![key, ts],
                    )?;
                    tx.execute(
                        "INSERT INTO ip_usage (ip, mac, hostname, start_ts, end_ts, last_seen) \
                         VALUES (?1, ?2, NULL, ?3, NULL, ?3)",
                        params![key, effective_mac, ts],
                    )?;
                }
                Some(_) => {
                    tx.execute(
                        "UPDATE ip_usage SET end_ts = ?2 WHERE ip = ?1 AND end_ts IS NULL",
                        params![key, ts],
                    )?;
                }
                None if mac_changed && was_online => {
                    tx.execute(
                        "UPDATE ip_usage SET end_ts = ?2 WHERE ip = ?1 AND end_ts IS NULL",
                        params![key, ts],
                    )?;
                    tx.execute(
                        "INSERT INTO ip_usage (ip, mac, hostname, start_ts, end_ts, last_seen) \
                         VALUES (?1, ?2, NULL, ?3, NULL, ?3)",
                        params![key, effective_mac, ts],
                    )?;
                }
                None if result.online => {
                    tx.execute(
                        "UPDATE ip_usage SET last_seen = ?2 WHERE ip = ?1 AND end_ts IS NULL",
                        params![key, ts],
                    )?;
                }
                _ => {}
            }
        }
        tx.commit()?;
        Ok(events)
    }

    pub fn set_hostname(&self, ip: &str, hostname: &str) -> anyhow::Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        conn.execute(
            "UPDATE devices SET hostname = ?2 WHERE ip = ?1 AND (hostname IS NULL OR hostname = '')",
            params![ip, hostname],
        )?;
        Ok(())
    }

    pub fn set_service_info(&self, ip: &str, info: &str) -> anyhow::Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        conn.execute(
            "UPDATE devices SET service_info = ?2 WHERE ip = ?1",
            params![ip, info],
        )?;
        Ok(())
    }

    pub fn list_devices(&self) -> anyhow::Result<Vec<DeviceDto>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare(
            "SELECT ip, mac, hostname, is_online, first_seen, last_seen, online_since, \
             total_online_ms, sessions, latency_ms, method, open_ports, service_info, probes, hits \
             FROM devices ORDER BY ip_num, ip",
        )?;
        let rows = stmt.query_map([], |row| {
            let probes: i64 = row.get(13)?;
            let hits: i64 = row.get(14)?;
            let ports_raw: Option<String> = row.get(11)?;
            let open_ports: Vec<u16> = ports_raw
                .as_deref()
                .and_then(|text| serde_json::from_str(text).ok())
                .unwrap_or_default();
            Ok(DeviceDto {
                ip: row.get(0)?,
                mac: row.get(1)?,
                hostname: row.get(2)?,
                online: row.get::<_, i32>(3)? != 0,
                first_seen: row.get(4)?,
                last_seen: row.get(5)?,
                online_since: row.get(6)?,
                total_online_ms: row.get(7)?,
                sessions: row.get::<_, i64>(8)? as u32,
                latency_ms: row.get(9)?,
                method: row.get(10)?,
                open_ports,
                service_info: row.get(12)?,
                vendor: row
                    .get::<_, Option<String>>(1)?
                    .as_deref()
                    .and_then(crate::oui::lookup),
                probes: probes as u32,
                hits: hits as u32,
                availability: if probes > 0 {
                    hits as f64 / probes as f64
                } else {
                    0.0
                },
                observed_mac: row.get(1)?,
                note: String::new(),
                plan_status: "unplanned".into(),
                binding_warning: None,
            })
        })?;
        let mut devices = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        drop(conn);
        // 叠加用户配置的静态 MAC 与备注；不写回 devices 表，避免影响真实 MAC 变化检测。
        let labels = self.label_map()?;
        let warnings = self.binding_warnings(&labels, &devices)?;
        for device in &mut devices {
            if let Some(label) = labels.get(&device.ip) {
                device.note = label.note.clone();
                device.plan_status = label.status.clone();
                if let Some(mac) = &label.mac {
                    device.mac = Some(mac.clone());
                }
            }
            device.binding_warning = warnings.get(&device.ip).cloned();
        }
        Ok(devices)
    }

    /// 计算规划合规与绑定告警：静态 MAC 不符、已绑定 MAC 出现在其它 IP、
    /// 全局同 MAC 多 IP 冲突、禁用/保留 IP 实际在线，均触发格子闪烁与清单提示。
    fn binding_warnings(
        &self,
        labels: &HashMap<String, IpLabelDto>,
        devices: &[DeviceDto],
    ) -> anyhow::Result<HashMap<String, String>> {
        let observed: HashMap<String, String> = devices
            .iter()
            .filter_map(|d| {
                d.observed_mac
                    .as_ref()
                    .map(|mac| (d.ip.clone(), mac.clone()))
            })
            .collect();
        let mut mac_to_ips: HashMap<String, Vec<String>> = HashMap::new();
        for (ip, mac) in &observed {
            mac_to_ips.entry(mac.clone()).or_default().push(ip.clone());
        }
        let mut warnings = HashMap::new();
        for (ip, label) in labels {
            if matches!(label.status.as_str(), "disabled" | "reserved")
                && devices.iter().any(|d| d.ip == *ip && d.online)
            {
                let word = if label.status == "disabled" {
                    "禁用"
                } else {
                    "保留"
                };
                warnings.insert(ip.clone(), format!("规划违规：{word} IP {ip} 实际在线"));
            }
            let Some(bound) = label.mac.as_deref() else {
                continue;
            };
            if let Some(actual) = observed.get(ip).filter(|actual| actual.as_str() != bound) {
                warnings.insert(
                    ip.clone(),
                    format!("绑定不符：{ip} 实际 MAC 为 {actual}，与绑定 {bound} 不一致"),
                );
            }
            let others: Vec<String> = mac_to_ips
                .get(bound)
                .map(|ips| {
                    ips.iter()
                        .filter(|other| other.as_str() != ip)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            if !others.is_empty() {
                let msg = format!(
                    "绑定不符：MAC {bound} 已绑定至 {ip}，却出现在 {}",
                    others.join("、")
                );
                warnings.entry(ip.clone()).or_insert_with(|| msg.clone());
                for other in others {
                    warnings.entry(other).or_insert_with(|| msg.clone());
                }
            }
        }
        // 全局同 MAC 多 IP 冲突：即便尚未配置静态绑定，也必须提示并闪烁。
        for (mac, ips) in &mut mac_to_ips {
            if ips.len() > 1 {
                ips.sort();
                let msg = format!("MAC 冲突：{mac} 同时出现在 {}", ips.join("、"));
                for ip in ips {
                    warnings.entry(ip.clone()).or_insert_with(|| msg.clone());
                }
            }
        }
        Ok(warnings)
    }

    /// 备注管理界面展示：附带实际 MAC 与绑定不符提示。
    pub fn list_label_status(&self) -> anyhow::Result<Vec<IpLabelStatus>> {
        let devices = self.list_devices()?;
        let by_ip: HashMap<String, &DeviceDto> =
            devices.iter().map(|d| (d.ip.clone(), d)).collect();
        Ok(self
            .list_labels()?
            .into_iter()
            .map(|label| {
                let device = by_ip.get(&label.ip).copied();
                IpLabelStatus {
                    ip: label.ip.clone(),
                    mac: label.mac.clone(),
                    note: label.note,
                    status: label.status,
                    updated_at: label.updated_at,
                    observed_mac: device.and_then(|d| d.observed_mac.clone()),
                    warning: device.and_then(|d| d.binding_warning.clone()),
                }
            })
            .collect())
    }

    pub fn list_labels(&self) -> anyhow::Result<Vec<IpLabelDto>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt =
            conn.prepare("SELECT ip, mac, note, status, updated_at FROM ip_labels ORDER BY ip")?;
        let rows = stmt.query_map([], |row| {
            Ok(IpLabelDto {
                ip: row.get(0)?,
                mac: row.get(1)?,
                note: row.get(2)?,
                status: row.get(3)?,
                updated_at: row.get(4)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn label_map(&self) -> anyhow::Result<HashMap<String, IpLabelDto>> {
        Ok(self
            .list_labels()?
            .into_iter()
            .map(|label| (label.ip.clone(), label))
            .collect())
    }

    /// 规范化规划状态；缺省按 assigned（已分配）处理。
    pub fn normalize_status(raw: &str) -> &'static str {
        match raw.trim() {
            "reserved" => "reserved",
            "disabled" => "disabled",
            _ => "assigned",
        }
    }

    /// status 为 None 时：已存在记录保留原状态，新建记录默认 assigned。
    pub fn upsert_label(
        &self,
        ip: &str,
        mac: Option<&str>,
        note: &str,
        status: Option<&str>,
    ) -> anyhow::Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mac = mac.map(|value| value.trim().replace('-', ":").to_uppercase());
        let existing_status: Option<String> = conn
            .query_row(
                "SELECT status FROM ip_labels WHERE ip = ?1",
                params![ip],
                |row| row.get(0),
            )
            .optional()?;
        let status = status
            .map(Self::normalize_status)
            .or(existing_status.as_deref())
            .unwrap_or("assigned");
        conn.execute(
            "INSERT INTO ip_labels (ip, mac, note, status, updated_at) VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(ip) DO UPDATE SET mac = excluded.mac, note = excluded.note, \
             status = excluded.status, updated_at = excluded.updated_at",
            params![ip, mac, note.trim(), status, now_ms()],
        )?;
        Ok(())
    }

    pub fn delete_label(&self, ip: &str) -> anyhow::Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        conn.execute("DELETE FROM ip_labels WHERE ip = ?1", params![ip])?;
        Ok(())
    }

    /// 全量替换证书监测目标（单事务）；返回实际写入条数。
    pub fn replace_cert_targets(&self, targets: &[(String, u16)]) -> anyhow::Result<usize> {
        let ts = now_ms();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let tx = conn.unchecked_transaction()?;
        tx.execute("DELETE FROM cert_targets", [])?;
        let mut affected = 0usize;
        for (host, port) in targets {
            affected += tx.execute(
                "INSERT INTO cert_targets (host, port, added_at) VALUES (?1, ?2, ?3)",
                params![host, *port as i64, ts],
            )?;
        }
        // 被移除的目标同步清掉旧状态与域名数据，避免幽灵条目。
        tx.execute(
            "DELETE FROM cert_status WHERE NOT EXISTS \
             (SELECT 1 FROM cert_targets t WHERE t.host = cert_status.host AND t.port = cert_status.port)",
            [],
        )?;
        tx.execute(
            "DELETE FROM domain_status WHERE NOT EXISTS \
             (SELECT 1 FROM cert_targets t WHERE t.host = domain_status.host)",
            [],
        )?;
        tx.commit()?;
        Ok(affected)
    }

    /// 写入域名注册数据。可靠性纪律：
    /// - 探测**成功**才整体覆盖主数据（expiration/nameservers/provider…）；
    /// - 探测**失败**绝不触碰已确认的真实数据，只追加 last_error / error_count；
    /// - 首次失败插入仅含错误的基线行，前端按 error 态展示。
    pub fn upsert_domain_status(
        &self,
        host: &str,
        info: &crate::rdap::DomainInfo,
    ) -> anyhow::Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let now = now_ms();
        if info.ok {
            conn.execute(
                "INSERT INTO domain_status (host, ok, source, expiration, days_left, statuses, \
                 registrar, nameservers, dns_provider, queried_name, checked_at, last_error, \
                 last_error_at, error_count) \
                 VALUES (?1, 1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, 0) \
                 ON CONFLICT(host) DO UPDATE SET ok = 1, source = excluded.source, \
                 expiration = excluded.expiration, days_left = excluded.days_left, \
                 statuses = excluded.statuses, registrar = excluded.registrar, \
                 nameservers = excluded.nameservers, dns_provider = excluded.dns_provider, \
                 queried_name = excluded.queried_name, checked_at = excluded.checked_at, \
                 last_error = NULL, last_error_at = NULL, error_count = 0",
                params![
                    host,
                    info.source,
                    info.expiration,
                    info.days_left,
                    serde_json::to_string(&info.statuses)?,
                    info.registrar,
                    serde_json::to_string(&info.nameservers)?,
                    info.dns_provider,
                    info.queried_name,
                    now,
                ],
            )?;
        } else {
            let error = info.error.clone().unwrap_or_default();
            conn.execute(
                "INSERT INTO domain_status (host, ok, source, expiration, days_left, statuses, \
                 registrar, nameservers, dns_provider, queried_name, checked_at, last_error, \
                 last_error_at, error_count) \
                 VALUES (?1, 0, ?2, NULL, NULL, '[]', NULL, '[]', NULL, NULL, ?3, ?4, ?3, 1) \
                 ON CONFLICT(host) DO UPDATE SET ok = 0, last_error = excluded.last_error, \
                 last_error_at = excluded.last_error_at, \
                 error_count = domain_status.error_count + 1",
                params![host, info.source, now, error],
            )?;
        }
        Ok(())
    }

    /// 域名注册数据列表；以监测目标为基准（IP 目标合成 not_applicable 条目），
    /// 告警分级按配置阈值，未查过的为 no_data。
    pub fn list_domain_status(
        &self,
        warn_days: u32,
        critical_days: u32,
    ) -> anyhow::Result<Vec<DomainStatusDto>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare(
            "SELECT t.host, COALESCE(d.ok, 1), COALESCE(d.source, 'not_applicable'), \
             d.expiration, d.days_left, d.statuses, d.registrar, d.nameservers, d.dns_provider, \
             d.queried_name, COALESCE(d.checked_at, 0), d.last_error, d.last_error_at, \
             COALESCE(d.error_count, 0) \
             FROM cert_targets t \
             LEFT JOIN domain_status d ON d.host = t.host \
             ORDER BY t.host",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                    row.get::<_, i64>(10)?,
                    row.get::<_, Option<String>>(11)?,
                    row.get::<_, Option<i64>>(12)?,
                    row.get::<_, i64>(13)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut items = Vec::with_capacity(rows.len());
        for (
            host,
            ok,
            source,
            expiration,
            days_left,
            statuses,
            registrar,
            nameservers,
            provider,
            queried_name,
            checked_at,
            last_error,
            last_error_at,
            error_count,
        ) in rows
        {
            let statuses_list: Vec<String> = statuses
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or_default();
            let ns_list: Vec<String> = nameservers
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or_default();
            let severity = if source == "not_applicable" {
                // 无 domain_status 行的合成条目：区分「IP 目标不适用」与「域名尚未检查」
                if crate::rdap::is_registrable_domain(&host) {
                    "no_data".to_string()
                } else {
                    "not_applicable".to_string()
                }
            } else if expiration.is_some() {
                // 有已确认的真实数据：即使最近一次检查失败，也按到期时间分级展示
                //（前端会以 last_error / error_count 标注「数据为上次成功结果」）
                crate::certs::severity(days_left.unwrap(), warn_days, critical_days).to_string()
            } else if ok == 0 {
                "error".to_string()
            } else {
                "no_data".to_string()
            };
            items.push(DomainStatusDto {
                host,
                ok: ok == 1,
                source,
                expiration,
                days_left,
                statuses: statuses_list,
                registrar,
                nameservers: ns_list,
                dns_provider: provider,
                queried_name,
                severity,
                checked_at,
                last_error,
                last_error_at,
                error_count,
            });
        }
        Ok(items)
    }

    pub fn list_cert_targets(&self) -> anyhow::Result<Vec<CertTargetDto>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt =
            conn.prepare("SELECT host, port, added_at FROM cert_targets ORDER BY host, port")?;
        let rows = stmt
            .query_map([], |row| {
                Ok(CertTargetDto {
                    host: row.get(0)?,
                    port: row.get::<_, i64>(1)? as u16,
                    added_at: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// 写入一次证书探测结果；`severity` 由调用方按配置阈值计算后入库。
    pub fn upsert_cert_status(
        &self,
        host: &str,
        port: u16,
        info: &crate::certs::CertInfo,
        severity: &str,
    ) -> anyhow::Result<()> {
        let _ = severity;
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        conn.execute(
            "INSERT INTO cert_status (host, port, ok, error, subject, issuer, not_before, \
             not_after, days_left, san, fingerprint, checked_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
             ON CONFLICT(host, port) DO UPDATE SET ok = excluded.ok, error = excluded.error, \
             subject = excluded.subject, issuer = excluded.issuer, not_before = excluded.not_before, \
             not_after = excluded.not_after, days_left = excluded.days_left, san = excluded.san, \
             fingerprint = excluded.fingerprint, checked_at = excluded.checked_at",
            params![
                host,
                port as i64,
                info.ok,
                info.error,
                info.subject,
                info.issuer,
                info.not_before,
                info.not_after,
                info.days_left,
                serde_json::to_string(&info.san)?,
                info.fingerprint,
                now_ms(),
            ],
        )?;
        Ok(())
    }

    /// 证书目标及其最新状态；告警分级按配置阈值计算，未检查过的为 unchecked。
    pub fn list_cert_status(
        &self,
        warn_days: u32,
        critical_days: u32,
    ) -> anyhow::Result<(Vec<CertStatusDto>, CertSummaryDto)> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare(
            "SELECT t.host, t.port, COALESCE(s.ok, -1), s.error, s.subject, s.issuer, \
             s.not_before, s.not_after, s.days_left, s.san, s.fingerprint, COALESCE(s.checked_at, 0) \
             FROM cert_targets t \
             LEFT JOIN cert_status s ON s.host = t.host AND s.port = t.port \
             ORDER BY t.host, t.port",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, Option<String>>(9)?,
                    row.get::<_, Option<String>>(10)?,
                    row.get::<_, i64>(11)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        let mut items = Vec::with_capacity(rows.len());
        let mut summary = CertSummaryDto {
            total: rows.len(),
            ..Default::default()
        };
        for (host, port, ok, error, subject, issuer, nb, na, days_left, san, fp, checked_at) in rows
        {
            let san_list: Vec<String> = san
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or_default();
            let severity = if ok < 0 {
                "unchecked".to_string()
            } else if ok == 0 {
                "error".to_string()
            } else {
                match days_left {
                    Some(days) => {
                        crate::certs::severity(days, warn_days, critical_days).to_string()
                    }
                    None => "error".to_string(),
                }
            };
            match severity.as_str() {
                "ok" => summary.ok += 1,
                "warn" => summary.warn += 1,
                "critical" => summary.critical += 1,
                "expired" => summary.expired += 1,
                _ => summary.error += 1,
            }
            if let Some(days) = days_left
                && severity != "error"
                && severity != "unchecked"
            {
                summary.min_days_left =
                    Some(summary.min_days_left.map_or(days, |min: i64| min.min(days)));
            }
            items.push(CertStatusDto {
                host,
                port: port as u16,
                ok: ok == 1,
                error,
                subject,
                issuer,
                not_before: nb,
                not_after: na,
                days_left,
                severity,
                san: san_list,
                fingerprint: fp,
                checked_at,
            });
        }
        Ok((items, summary))
    }

    /// 规划 vs 实测差异审计：把静态绑定不符、全局 MAC 冲突、违规在线、
    /// 未规划在线与已规划未在线汇总为可批量处理的差异清单。
    pub fn audit(&self) -> anyhow::Result<AuditDto> {
        let devices = self.list_devices()?;
        let labels = self.label_map()?;
        let mut mac_to_ips: HashMap<String, Vec<String>> = HashMap::new();
        for d in &devices {
            if let Some(mac) = &d.observed_mac
                && !mac.is_empty()
            {
                mac_to_ips
                    .entry(mac.clone())
                    .or_default()
                    .push(d.ip.clone());
            }
        }
        let mut items: Vec<AuditItemDto> = Vec::new();
        for d in &devices {
            let label = labels.get(&d.ip);
            let plan_status: &'static str = label
                .map(|l| match l.status.as_str() {
                    "reserved" => "reserved",
                    "disabled" => "disabled",
                    _ => "assigned",
                })
                .unwrap_or("unplanned");
            let mut push = |kind: &'static str, severity: &'static str, reason: String| {
                items.push(AuditItemDto {
                    ip: d.ip.clone(),
                    kind,
                    severity,
                    plan_status,
                    label_mac: label.and_then(|l| l.mac.clone()),
                    label_note: label.map(|l| l.note.clone()).unwrap_or_default(),
                    observed_mac: d.observed_mac.clone(),
                    online: d.online,
                    reason,
                });
            };
            if let Some(bound) = label.and_then(|l| l.mac.as_deref())
                && let Some(actual) = d.observed_mac.as_deref()
                && actual != bound
            {
                push(
                    "mac_mismatch",
                    "high",
                    format!("实际 MAC {actual} 与绑定 {bound} 不一致"),
                );
            }
            let conflict_ips: Vec<String> = d
                .observed_mac
                .as_ref()
                .and_then(|mac| mac_to_ips.get(mac))
                .filter(|ips| ips.len() > 1)
                .cloned()
                .unwrap_or_default();
            if !conflict_ips.is_empty() {
                let mut peers = conflict_ips;
                peers.sort();
                push(
                    "mac_conflict",
                    "high",
                    format!(
                        "MAC {} 同时出现在 {}",
                        d.observed_mac.as_deref().unwrap_or(""),
                        peers.join("、")
                    ),
                );
            }
            if d.online && matches!(plan_status, "disabled" | "reserved") {
                let word = if plan_status == "disabled" {
                    "禁用"
                } else {
                    "保留"
                };
                push(
                    if plan_status == "disabled" {
                        "disabled_online"
                    } else {
                        "reserved_online"
                    },
                    "high",
                    format!("{word} IP 实际在线，与规划不符"),
                );
            }
            if d.online && label.is_none() {
                push(
                    "unplanned_online",
                    "medium",
                    "已发现在线但尚未纳入规划".into(),
                );
            }
        }
        // 已规划（assigned）但从未发现或当前离线的 IP：提示排查或调整规划。
        for (ip, label) in &labels {
            if label.status == "assigned" {
                let device = devices.iter().find(|d| d.ip == *ip);
                if device.is_none_or(|d| !d.online) {
                    items.push(AuditItemDto {
                        ip: ip.clone(),
                        kind: "planned_offline",
                        severity: "low",
                        plan_status: "assigned",
                        label_mac: label.mac.clone(),
                        label_note: label.note.clone(),
                        observed_mac: device.and_then(|d| d.observed_mac.clone()),
                        online: false,
                        reason: "已规划设备当前未在线或尚未被发现".into(),
                    });
                }
            }
        }
        let severity_rank = |s: &str| match s {
            "high" => 0,
            "medium" => 1,
            _ => 2,
        };
        items.sort_by(|a, b| {
            severity_rank(a.severity)
                .cmp(&severity_rank(b.severity))
                .then_with(|| a.ip.cmp(&b.ip))
                .then_with(|| a.kind.cmp(b.kind))
        });
        let mut summary = AuditSummaryDto {
            total: items.len(),
            ..Default::default()
        };
        for it in &items {
            match it.severity {
                "high" => summary.high += 1,
                "medium" => summary.medium += 1,
                _ => summary.low += 1,
            }
            match it.kind {
                "mac_mismatch" => summary.mac_mismatch += 1,
                "mac_conflict" => summary.mac_conflict += 1,
                "disabled_online" | "reserved_online" => summary.violation_online += 1,
                "unplanned_online" => summary.unplanned_online += 1,
                "planned_offline" => summary.planned_offline += 1,
                _ => {}
            }
        }
        Ok(AuditDto { items, summary })
    }

    /// 差异批量处理：按实测回填/修正绑定、纳入规划、调整规划状态或删除备注。
    pub fn batch_labels(
        &self,
        action: &str,
        ips: &[String],
        status: Option<&str>,
        note: Option<&str>,
    ) -> anyhow::Result<usize> {
        if ips.is_empty() || ips.len() > 1024 {
            anyhow::bail!("批量处理 IP 数量需在 1~1024 之间");
        }
        let devices = self.list_devices()?;
        let by_ip: HashMap<String, &DeviceDto> =
            devices.iter().map(|d| (d.ip.clone(), d)).collect();
        let labels = self.label_map()?;
        let ts = now_ms();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let tx = conn.unchecked_transaction()?;
        let mut affected = 0usize;
        for ip in ips {
            let device = by_ip.get(ip).copied();
            let existing = labels.get(ip);
            match action {
                "adopt_mac" => {
                    let Some(mac) = device.and_then(|d| d.observed_mac.as_deref()) else {
                        continue;
                    };
                    let keep_note = existing.map(|l| l.note.as_str()).unwrap_or("");
                    let keep_status = existing.map(|l| l.status.as_str()).unwrap_or("assigned");
                    tx.execute(
                        "INSERT INTO ip_labels (ip, mac, note, status, updated_at) VALUES (?1, ?2, ?3, ?4, ?5) \
                         ON CONFLICT(ip) DO UPDATE SET mac = excluded.mac, updated_at = excluded.updated_at",
                        params![ip, mac, keep_note, keep_status, ts],
                    )?;
                    affected += 1;
                }
                "adopt_online" => {
                    if !device.is_some_and(|d| d.online) {
                        continue;
                    }
                    let mac = device.and_then(|d| d.observed_mac.as_deref());
                    let keep_note = existing.map(|l| l.note.as_str()).unwrap_or("");
                    tx.execute(
                        "INSERT INTO ip_labels (ip, mac, note, status, updated_at) VALUES (?1, ?2, ?3, 'assigned', ?4) \
                         ON CONFLICT(ip) DO UPDATE SET status = 'assigned', updated_at = excluded.updated_at",
                        params![ip, mac, keep_note, ts],
                    )?;
                    affected += 1;
                }
                "set_status" => {
                    let status = status.map(Self::normalize_status).unwrap_or("assigned");
                    let mac = existing.and_then(|l| l.mac.as_deref());
                    let keep_note = note.or(existing.map(|l| l.note.as_str())).unwrap_or("");
                    tx.execute(
                        "INSERT INTO ip_labels (ip, mac, note, status, updated_at) VALUES (?1, ?2, ?3, ?4, ?5) \
                         ON CONFLICT(ip) DO UPDATE SET status = excluded.status, \
                         note = excluded.note, updated_at = excluded.updated_at",
                        params![ip, mac, keep_note, status, ts],
                    )?;
                    affected += 1;
                }
                "delete" => {
                    affected += tx.execute("DELETE FROM ip_labels WHERE ip = ?1", params![ip])?;
                }
                _ => anyhow::bail!("不支持的批量操作: {action}"),
            }
        }
        tx.commit()?;
        Ok(affected)
    }

    pub fn events(&self, limit: usize, since: i64) -> anyhow::Result<Vec<EventDto>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare(
            "SELECT id, ip, ts, kind, latency_ms FROM events WHERE ts >= ?1 ORDER BY ts DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since, limit as i64], map_event)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn device_events(&self, ip: &str, limit: usize) -> anyhow::Result<Vec<EventDto>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare(
            "SELECT id, ip, ts, kind, latency_ms FROM events WHERE ip = ?1 ORDER BY ts DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![ip, limit as i64], map_event)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// 单个 IP 的 MAC / 使用时间区间历史，按开始时间倒序。
    pub fn device_usage(&self, ip: &str, limit: usize) -> anyhow::Result<Vec<UsageDto>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare(
            "SELECT id, ip, mac, hostname, start_ts, end_ts, last_seen FROM ip_usage \
             WHERE ip = ?1 ORDER BY start_ts DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![ip, limit as i64], |row| {
            Ok(UsageDto {
                id: row.get(0)?,
                ip: row.get(1)?,
                mac: row.get(2)?,
                hostname: row.get(3)?,
                start_ts: row.get(4)?,
                end_ts: row.get(5)?,
                last_seen: row.get(6)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// 当前设备 IP 集合，用于把基线读取限定在真实设备范围内。
    pub fn device_ips(&self) -> anyhow::Result<HashSet<String>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare("SELECT ip FROM devices")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<HashSet<_>>>()
            .map_err(Into::into)
    }

    /// 按「最新 N 条」读取窗口事件并返回升序，避免数据爆炸时截断丢掉最新状态。
    /// 若发生截断，调用方应以首条事件的 ts 作为新的窗口起点重算基线。
    #[cfg(test)]
    pub fn raw_events_window(
        &self,
        from: i64,
        to: i64,
        limit: usize,
    ) -> anyhow::Result<(Vec<RawEvent>, bool)> {
        self.raw_events_window_scoped(from, to, None, limit)
    }

    /// 按目标 IP 集合限定事件读取，避免其他网段的高频事件挤占目标域的限额。
    pub fn raw_events_window_for_ips(
        &self,
        from: i64,
        to: i64,
        ips: &HashSet<String>,
        limit: usize,
    ) -> anyhow::Result<(Vec<RawEvent>, bool)> {
        if ips.is_empty() {
            return Ok((Vec::new(), false));
        }
        // 超长 IN 列表会触及 SQLite 变量上限：分批按目标 IP 查询并合并，
        // 而不是退化为全局读取（全局截断会让目标域丢失最近事件、基线失真）。
        if ips.len() > 900 {
            let all: Vec<String> = ips.iter().cloned().collect();
            let mut merged: Vec<RawEvent> = Vec::with_capacity(limit);
            let mut truncated = false;
            for chunk in all.chunks(900) {
                let set: HashSet<String> = chunk.iter().cloned().collect();
                let (rows, part_truncated) =
                    self.raw_events_window_scoped(from, to, Some(&set), limit)?;
                truncated |= part_truncated;
                merged.extend(rows);
            }
            merged.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| a.ip.cmp(&b.ip)));
            truncated |= merged.len() > limit;
            merged.truncate(limit);
            return Ok((merged, truncated));
        }
        self.raw_events_window_scoped(from, to, Some(ips), limit)
    }

    fn raw_events_window_scoped(
        &self,
        from: i64,
        to: i64,
        ips: Option<&HashSet<String>>,
        limit: usize,
    ) -> anyhow::Result<(Vec<RawEvent>, bool)> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let sql = match ips {
            Some(set) if !set.is_empty() => format!(
                "SELECT ts, ip, kind FROM events WHERE ts >= ? AND ts <= ? \
                 AND ip IN ({}) ORDER BY ts DESC, id DESC LIMIT ?",
                vec!["?"; set.len()].join(",")
            ),
            _ => "SELECT ts, ip, kind FROM events WHERE ts >= ? AND ts <= ? \
                  ORDER BY ts DESC, id DESC LIMIT ?"
                .to_string(),
        };
        let limit_i64 = limit as i64;
        let mut binds: Vec<&dyn ToSql> = vec![&from, &to];
        if let Some(set) = ips {
            for ip in set {
                binds.push(ip);
            }
        }
        binds.push(&limit_i64);
        let mut stmt = conn.prepare(&sql)?;
        let mut events = stmt
            .query_map(params_from_iter(binds), |row| {
                Ok(RawEvent {
                    ts: row.get(0)?,
                    ip: row.get(1)?,
                    kind: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let truncated = events.len() >= limit;
        events.reverse();
        Ok((events, truncated))
    }

    /// 一次读取窗口基线与窗口内事件，供全局趋势与多个域共享，避免 N+1 次全历史扫描。
    pub fn event_window(
        &self,
        from: i64,
        to: i64,
        ips: &HashSet<String>,
    ) -> anyhow::Result<EventWindow> {
        let (events, truncated) =
            self.raw_events_window_for_ips(from, to, ips, MAX_WINDOW_EVENTS)?;
        // 截断时只保留最新事件，并把窗口起点/基线对齐到首条保留事件，避免用过时基线错算当前在线数。
        let effective_from = if truncated {
            events.first().map(|event| event.ts).unwrap_or(from)
        } else {
            from
        };
        let baseline = self.baseline_states(effective_from, ips)?;
        Ok(EventWindow {
            from: effective_from,
            to,
            baseline,
            events,
        })
    }

    /// 窗口开始前指定 IP 的最后状态：按 `(ip, ts)` 索引逐 IP 反向定位一条，
    /// 不再对全部历史事件做窗口函数全表扫描。
    pub fn baseline_states(
        &self,
        before: i64,
        ips: &HashSet<String>,
    ) -> anyhow::Result<HashMap<String, bool>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare(
            "SELECT kind FROM events WHERE ip = ?1 AND ts < ?2 ORDER BY ts DESC, id DESC LIMIT 1",
        )?;
        let mut result = HashMap::with_capacity(ips.len());
        for ip in ips {
            let kind: Option<String> = stmt
                .query_row(params![ip, before], |row| row.get(0))
                .optional()?;
            if let Some(kind) = kind {
                result.insert(ip.clone(), kind == "online");
            }
        }
        Ok(result)
    }

    /// 纯计算：基于共享窗口还原趋势桶，可按域过滤 IP。
    pub fn trend_counts(
        window: &EventWindow,
        buckets: usize,
        allowed: Option<&HashSet<String>>,
    ) -> TrendDto {
        let bucket_ms = ((window.to - window.from).max(1) / buckets as i64).max(1);
        let mut current = window
            .baseline
            .iter()
            .filter(|(ip, online)| **online && allowed.is_none_or(|set| set.contains(*ip)))
            .count();
        let mut counts = Vec::with_capacity(buckets);
        let mut cursor = 0usize;
        for index in 0..buckets {
            let end = window.from + (index as i64 + 1) * bucket_ms;
            while cursor < window.events.len() && window.events[cursor].ts <= end {
                if allowed.is_none_or(|set| set.contains(&window.events[cursor].ip)) {
                    if window.events[cursor].kind == "online" {
                        current += 1;
                    } else {
                        current = current.saturating_sub(1);
                    }
                }
                cursor += 1;
            }
            counts.push(current);
        }
        TrendDto {
            from: window.from,
            bucket_ms,
            counts,
        }
    }

    /// 仅读取一次趋势窗口，供多域复用；窗口不会越过数据保留期，避免部分历史被清理后基线失真。
    pub fn trend_window(&self, hours: u32, retention_days: u32) -> anyhow::Result<EventWindow> {
        let to = self.monotonic_ts(now_ms());
        let from = to - (hours as i64) * 3_600_000;
        let floor = to - (retention_days.max(1) as i64) * 86_400_000;
        let ips = self.device_ips()?;
        self.event_window(from.max(floor), to, &ips)
    }

    /// 坐席占用矩阵：按 IP × 时间桶还原在线/离线/未采集状态。
    #[cfg(test)]
    pub fn occupancy(
        &self,
        cidr: Option<&str>,
        span_secs: u32,
        bucket_secs: u32,
        retention_days: u32,
    ) -> anyhow::Result<OccupancyDto> {
        self.occupancy_for_domain(cidr, &[], span_secs, bucket_secs, retention_days)
    }

    /// 支持「未归类 IP」等域过滤的占用矩阵查询。
    pub fn occupancy_for_domain(
        &self,
        cidr: Option<&str>,
        subnets: &[String],
        span_secs: u32,
        bucket_secs: u32,
        retention_days: u32,
    ) -> anyhow::Result<OccupancyDto> {
        let to = self.monotonic_ts(now_ms());
        let bucket_ms = (bucket_secs.clamp(300, 21_600) as i64) * 1000;
        let span = ((span_secs.clamp(300, 604_800) as i64) * 1000)
            .min((retention_days.max(1) as i64) * 86_400_000)
            .max(bucket_ms);
        let buckets = ((span + bucket_ms - 1) / bucket_ms).clamp(1, 720) as usize;
        let from = to - buckets as i64 * bucket_ms;
        let subnet = cidr.unwrap_or("全部网段").to_string();

        let devices: Vec<DeviceDto> = self
            .list_devices()?
            .into_iter()
            .filter(|device| ip_in_domain(&device.ip, cidr, subnets))
            .collect();
        let allowed: HashSet<String> = devices.iter().map(|d| d.ip.clone()).collect();

        let (events, truncated) =
            self.raw_events_window_for_ips(from, to, &allowed, MAX_WINDOW_EVENTS)?;
        // 截断时丢弃较早的时间桶并前移窗口，使 retained 基线与显示桶严格对齐。
        let (from, buckets, events) = if truncated {
            let first = events.first().map(|e| e.ts).unwrap_or(from);
            let kept = ((to - first + bucket_ms - 1) / bucket_ms).clamp(1, 720) as usize;
            let new_from = to - kept as i64 * bucket_ms;
            (
                new_from,
                kept,
                events
                    .into_iter()
                    .filter(|event| event.ts >= new_from)
                    .collect::<Vec<_>>(),
            )
        } else {
            (from, buckets, events)
        };
        let mut grouped: HashMap<String, Vec<(i64, String)>> = HashMap::new();
        for event in events {
            if allowed.contains(&event.ip) {
                grouped
                    .entry(event.ip)
                    .or_default()
                    .push((event.ts, event.kind));
            }
        }
        let baseline = self.baseline_states(from, &allowed)?;
        for values in grouped.values_mut() {
            values.sort_by_key(|item| item.0);
        }

        let labels: Vec<String> = (0..buckets)
            .map(|i| bucket_label(from + i as i64 * bucket_ms))
            .collect();
        let mut bucket_online = vec![0usize; buckets];
        let mut bucket_offline = vec![0usize; buckets];
        let mut bucket_up = vec![0usize; buckets];
        let mut bucket_down = vec![0usize; buckets];
        let mut rows = Vec::with_capacity(devices.len());

        for device in &devices {
            let events = grouped.get(&device.ip).cloned().unwrap_or_default();
            let mut state = baseline.get(&device.ip).copied();
            let mut cells = Vec::with_capacity(buckets);
            let mut cursor = 0usize;
            for index in 0..buckets {
                let start = from + index as i64 * bucket_ms;
                let end = start + bucket_ms;
                while cursor < events.len() && events[cursor].0 < end {
                    if events[cursor].0 >= start {
                        let online = events[cursor].1 == "online";
                        state = Some(online);
                        if online {
                            bucket_up[index] += 1;
                        } else {
                            bucket_down[index] += 1;
                        }
                    }
                    cursor += 1;
                }
                let cell = match state {
                    Some(true) => 1u8,
                    Some(false) => 2u8,
                    None => 0u8,
                };
                if cell == 1 {
                    bucket_online[index] += 1;
                } else if cell == 2 {
                    bucket_offline[index] += 1;
                }
                cells.push(cell);
            }
            let online_buckets = cells.iter().filter(|cell| **cell == 1).count();
            let known_buckets = cells.iter().filter(|cell| **cell != 0).count();
            rows.push(OccupancyRow {
                ip: device.ip.clone(),
                mac: device.mac.clone(),
                hostname: device.hostname.clone(),
                cells,
                online_buckets,
                known_buckets,
                full_online: known_buckets == buckets && online_buckets == buckets,
                long_online: online_buckets as f64 / buckets as f64 >= 0.8,
                current_online: device.online,
                total_online_ms: device.total_online_ms,
            });
        }

        let mut bucket_list = Vec::with_capacity(buckets);
        for index in 0..buckets {
            bucket_list.push(from + index as i64 * bucket_ms);
        }
        let summary = OccupancySummary {
            ip_count: rows.len(),
            online_now: rows.iter().filter(|row| row.current_online).count(),
            offline_now: rows.iter().filter(|row| !row.current_online).count(),
            full_online_count: rows.iter().filter(|row| row.full_online).count(),
            long_online_count: rows.iter().filter(|row| row.long_online).count(),
            total_up: bucket_up.iter().sum(),
            total_down: bucket_down.iter().sum(),
        };
        Ok(OccupancyDto {
            from,
            to,
            bucket_ms,
            subnet,
            buckets: bucket_list,
            labels,
            rows,
            bucket_online,
            bucket_offline,
            bucket_up,
            bucket_down,
            summary,
        })
    }

    /// 自清理：删除超过保留期的事件、MAC 使用段、长期失联设备，并回收 WAL。
    /// 全部删除在单事务内完成，返回各类清理数量供 UI 展示。
    pub fn prune(&self, retention_days: u32) -> anyhow::Result<PruneStats> {
        let at = self.monotonic_ts(now_ms());
        let cutoff = at - (retention_days.max(1) as i64) * 86_400_000;
        let (stats, vacuum_due) = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
            let tx = conn.unchecked_transaction()?;
            // 长期在线设备可能连续数月没有状态翻转，其唯一的 online 事件会被保留期删除；
            // 在 cutoff 处补一个在线锚点事件，保证趋势/坐席图基线仍能还原该设备在线。
            tx.execute(
                "INSERT INTO events (ip, ts, kind, latency_ms) \
                 SELECT d.ip, ?1, 'online', NULL FROM devices d \
                 WHERE d.is_online = 1 AND d.last_seen >= ?2 \
                   AND (SELECT e.kind FROM events e WHERE e.ip = d.ip \
                        ORDER BY e.ts DESC, e.id DESC LIMIT 1) = 'online' \
                   AND (SELECT MAX(e.ts) FROM events e WHERE e.ip = d.ip) < ?1",
                params![cutoff, cutoff],
            )?;
            let mut events = tx.execute("DELETE FROM events WHERE ts < ?1", params![cutoff])?;
            let mut usage = tx.execute(
                "DELETE FROM ip_usage WHERE end_ts IS NOT NULL AND end_ts < ?1",
                params![cutoff],
            )? + tx.execute(
                "DELETE FROM ip_usage WHERE end_ts IS NULL AND last_seen < ?1",
                params![cutoff],
            )?;
            // 硬行数上限：极端抖动下按时间删除可能来不及生效，淘汰最旧记录以约束磁盘理论上界。
            let event_rows: i64 = tx.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
            if event_rows > MAX_EVENT_ROWS {
                let trimmed = tx.execute(
                    "DELETE FROM events WHERE id IN \
                     (SELECT id FROM events ORDER BY ts ASC, id ASC LIMIT ?1)",
                    params![event_rows - MAX_EVENT_ROWS],
                )?;
                events += trimmed;
                tracing::warn!("事件表达到硬上限 {MAX_EVENT_ROWS}，淘汰最旧 {trimmed} 条");
            }
            // 仅淘汰已关闭的使用区间；开放段属于当前在线设备，删除会造成在线账与统计口径分裂。
            let usage_rows: i64 =
                tx.query_row("SELECT COUNT(*) FROM ip_usage", [], |r| r.get(0))?;
            if usage_rows > MAX_USAGE_ROWS {
                let trimmed = tx.execute(
                    "DELETE FROM ip_usage WHERE id IN \
                     (SELECT id FROM ip_usage WHERE end_ts IS NOT NULL \
                      ORDER BY start_ts ASC, id ASC LIMIT ?1)",
                    params![usage_rows - MAX_USAGE_ROWS],
                )?;
                usage += trimmed;
                tracing::warn!(
                    "使用区间表达到硬上限 {MAX_USAGE_ROWS}，淘汰最旧已关闭 {trimmed} 条"
                );
            }
            // 设备硬上限：仅淘汰离线且最久未活动的设备，连带清理其使用区间。
            let mut capped_devices = 0usize;
            let device_rows: i64 =
                tx.query_row("SELECT COUNT(*) FROM devices", [], |r| r.get(0))?;
            if device_rows > MAX_DEVICE_ROWS {
                let mut stmt = tx.prepare(
                    "SELECT ip FROM devices WHERE is_online = 0 \
                     ORDER BY last_seen ASC, id ASC LIMIT ?1",
                )?;
                let excess_ips: Vec<String> = stmt
                    .query_map(params![device_rows - MAX_DEVICE_ROWS], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                drop(stmt);
                capped_devices = excess_ips.len();
                let mut del_usage = tx.prepare("DELETE FROM ip_usage WHERE ip = ?1")?;
                let mut del_device = tx.prepare("DELETE FROM devices WHERE ip = ?1")?;
                for ip in &excess_ips {
                    usage += del_usage.execute(params![ip])?;
                    del_device.execute(params![ip])?;
                }
                drop(del_usage);
                drop(del_device);
                tracing::warn!(
                    "设备表达到硬上限 {MAX_DEVICE_ROWS}，淘汰最久离线 {} 台",
                    excess_ips.len()
                );
            }
            // 设备本身只在长期失联且保留期内没有事件时才清理，避免丢失还在活跃的历史。
            let mut del_devices = tx.prepare(
                "DELETE FROM devices WHERE last_seen < ?1 AND NOT EXISTS \
                 (SELECT 1 FROM events e WHERE e.ip = devices.ip AND e.ts >= ?1) \
                 RETURNING ip",
            )?;
            let deleted_ips: Vec<String> = del_devices
                .query_map(params![cutoff], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            drop(del_devices);
            // 同步清理已删设备残留的使用区间，避免接入类型统计出现「幽灵设备」。
            let mut del_usage = tx.prepare("DELETE FROM ip_usage WHERE ip = ?1")?;
            let mut orphan_usage = 0;
            for ip in &deleted_ips {
                orphan_usage += del_usage.execute(params![ip])?;
            }
            drop(del_usage);
            let stats = PruneStats {
                events,
                devices: deleted_ips.len() + capped_devices,
                usage: usage + orphan_usage,
                cutoff,
                at,
            };
            tx.commit()?;
            let freelist: i64 = conn
                .query_row("PRAGMA freelist_count", [], |row| row.get(0))
                .unwrap_or(0);
            let pages: i64 = conn
                .query_row("PRAGMA page_count", [], |row| row.get(0))
                .unwrap_or(1);
            let vacuum_due = stats.events + stats.devices + stats.usage >= 1000
                || self.vacuum_pending.load(Ordering::SeqCst)
                || freelist * 5 >= pages;
            (stats, vacuum_due)
        };
        // 释放 Mutex 后再做重型空间回收，且仅在锁空闲时 opportunistic 执行；
        // 忙时置位 pending，后续轮次持续重试，避免保留期调小后磁盘高水位不释放。
        if vacuum_due && at - self.last_vacuum_ms.load(Ordering::SeqCst) >= VACUUM_COOLDOWN_MS {
            self.last_vacuum_ms.store(at, Ordering::SeqCst);
            match self.conn.try_lock() {
                Ok(conn) => match conn.execute_batch("VACUUM") {
                    Ok(()) => self.vacuum_pending.store(false, Ordering::SeqCst),
                    Err(err) => {
                        tracing::warn!("数据库空间回收（VACUUM）失败: {err}");
                        self.vacuum_pending.store(true, Ordering::SeqCst);
                    }
                },
                Err(_) => {
                    tracing::debug!("数据库忙，跳过本轮 VACUUM，下轮重试");
                    self.vacuum_pending.store(true, Ordering::SeqCst);
                }
            }
        }
        if let Ok(conn) = self.conn.try_lock() {
            // WAL 截断，避免长时间运行后 -wal 文件无限增长。
            let busy: i64 = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
                .unwrap_or(-1);
            if busy != 0 {
                tracing::debug!("WAL 检查点未完全截断: busy={busy}");
                self.vacuum_pending.store(true, Ordering::SeqCst);
            }
        }
        Ok(stats)
    }

    /// 一次性取出每个 IP 的近期离线时间（30 分钟内）与 48 小时内 MAC 变化标记。
    /// 只查时间窗口内的数据，窗口前 MAC 基线按 `(ip, start_ts)` 索引单点反查，
    /// 避免每轮扫描全表读取并排序 `ip_usage` / `events`。
    pub fn recent_activity(&self, now: i64) -> anyhow::Result<HashMap<String, RecentActivity>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut result: HashMap<String, RecentActivity> = HashMap::new();

        let offline_from = now - RECENT_OFFLINE_MS;
        let mut offline = conn.prepare(
            "SELECT ip, MAX(ts) FROM events \
             WHERE kind = 'offline' AND ts >= ?1 AND ts <= ?2 GROUP BY ip",
        )?;
        let rows = offline.query_map(params![offline_from, now], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (ip, ts) = row?;
            result.entry(ip).or_default().last_offline_ts = Some(ts);
        }
        drop(offline);

        let mac_cutoff = now - 48 * 3_600_000;
        let window_macs = {
            let mut usage = conn
                .prepare("SELECT ip, mac FROM ip_usage WHERE start_ts >= ?1 AND start_ts <= ?2")?;
            let rows = usage.query_map(params![mac_cutoff, now], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })?;
            let mut grouped: HashMap<String, HashSet<String>> = HashMap::new();
            for row in rows {
                let (ip, mac) = row?;
                let set = grouped.entry(ip).or_default();
                if let Some(mac) = mac {
                    set.insert(mac);
                }
            }
            grouped
        };

        let mut prior_stmt = conn.prepare(
            "SELECT mac FROM ip_usage WHERE ip = ?1 AND start_ts < ?2 \
             ORDER BY start_ts DESC, id DESC LIMIT 1",
        )?;
        for (ip, macs) in window_macs {
            let mac_changed = macs.len() > 1 || {
                let prior = prior_stmt
                    .query_row(params![&ip, mac_cutoff], |row| {
                        row.get::<_, Option<String>>(0)
                    })
                    .optional()?
                    .flatten();
                prior.is_some_and(|prior| macs.iter().any(|mac| mac != &prior))
            };
            if mac_changed {
                result.entry(ip).or_default().mac_changed = true;
            }
        }
        Ok(result)
    }

    /// 按 MAC 汇总指定窗口内的在线率与上下线次数，标注 LAN 接入 / 疑似 WiFi 接入。
    /// 所有阈值统一基于 `thresholds.window_minutes` 的滚动窗口（默认最近 24 小时）。
    #[cfg(test)]
    pub fn access_classification(
        &self,
        now: i64,
        thresholds: &AccessThresholds,
        cidr: Option<&str>,
    ) -> anyhow::Result<AccessDto> {
        self.access_classification_for_domain(now, thresholds, cidr, &[])
    }

    /// 支持「未归类 IP」等域过滤的接入类型统计。
    pub fn access_classification_for_domain(
        &self,
        now: i64,
        thresholds: &AccessThresholds,
        cidr: Option<&str>,
        subnets: &[String],
    ) -> anyhow::Result<AccessDto> {
        let window_ms = thresholds.window_minutes as i64 * 60_000;
        let from = now - window_ms;
        let short_ms = thresholds.short_session_secs as i64 * 1000;
        let label = thresholds.window_label();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let mut stmt = conn.prepare(
            "SELECT ip, mac, start_ts, end_ts FROM ip_usage \
             WHERE start_ts <= ?2 AND (end_ts IS NULL OR end_ts >= ?1) \
             ORDER BY start_ts DESC LIMIT 200000",
        )?;
        let rows = stmt.query_map(params![from, now], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        })?;
        #[derive(Default)]
        struct Agg {
            ips: HashSet<String>,
            intervals: Vec<(i64, i64)>,
        }
        let mut grouped: HashMap<String, Agg> = HashMap::new();
        for row in rows {
            let (ip, mac, start_ts, end_ts) = row?;
            if !ip_in_domain(&ip, cidr, subnets) {
                continue;
            }
            let Some(mac) = mac.filter(|m| !m.trim().is_empty()) else {
                continue;
            };
            let mac = mac.to_uppercase();
            let start = start_ts.max(from);
            let end = end_ts.unwrap_or(now).min(now);
            if end <= start {
                continue;
            }
            let entry = grouped.entry(mac).or_default();
            entry.ips.insert(ip);
            entry.intervals.push((start, end));
        }

        let mut by_mac = HashMap::new();
        for (mac, agg) in grouped {
            // 合并同 MAC 的重叠区间（同一设备多 IP / MAC 变更分段），避免在线时长与上线次数重复计数。
            let mut intervals = agg.intervals;
            intervals.sort_by_key(|(start, _)| *start);
            let mut merged: Vec<(i64, i64)> = Vec::new();
            for (start, end) in intervals {
                match merged.last_mut() {
                    // 仅合并真正重叠的区间；首尾相接（start == last.1）代表一次独立上下线。
                    Some(last) if start < last.1 => last.1 = last.1.max(end),
                    _ => merged.push((start, end)),
                }
            }
            let online_ms: i64 = merged.iter().map(|(s, e)| e - s).sum();
            let online_events = merged.len() as u32;
            let short_sessions = merged.iter().filter(|(s, e)| e - s < short_ms).count() as u32;
            let online_rate = (online_ms as f64 / window_ms as f64).clamp(0.0, 1.0);
            // 优先判定长期在线（LAN），再判定多次上下线/短会话（疑似 WiFi）。
            let (kind, reason) = if online_rate >= thresholds.lan_online_rate_min {
                (
                    "lan",
                    format!(
                        "{label}在线率 {:.1}%（≥{:.0}%，按 LAN 接入）",
                        online_rate * 100.0,
                        thresholds.lan_online_rate_min * 100.0
                    ),
                )
            } else if online_events >= thresholds.wifi_min_online_events
                || short_sessions >= thresholds.wifi_min_short_sessions
            {
                (
                    "wifi",
                    format!(
                        "{label}上线 {} 次（≥{} 次）/ 短会话 {} 次（≥{} 次，短于 {} 分钟），疑似 WiFi 接入",
                        online_events,
                        thresholds.wifi_min_online_events,
                        short_sessions,
                        thresholds.wifi_min_short_sessions,
                        thresholds.short_session_secs / 60
                    ),
                )
            } else {
                ("unknown", format!("{label}样本不足或在线率未达 LAN 阈值"))
            };
            by_mac.insert(
                mac.clone(),
                AccessInfo {
                    mac,
                    ips: agg.ips.into_iter().collect(),
                    online_ms,
                    window_ms,
                    online_rate,
                    online_events,
                    short_sessions,
                    kind,
                    reason,
                },
            );
        }
        let lan_count = by_mac.values().filter(|v| v.kind == "lan").count();
        let wifi_count = by_mac.values().filter(|v| v.kind == "wifi").count();
        Ok(AccessDto {
            from,
            to: now,
            window_minutes: thresholds.window_minutes,
            window_label: label.clone(),
            thresholds: thresholds.clone(),
            by_mac,
            lan_count,
            wifi_count,
        })
    }

    /// 供快照展示的数据量统计。
    pub fn counts(&self) -> anyhow::Result<StoreCounts> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("数据库锁被占用"))?;
        let scalar = |sql: &str| -> anyhow::Result<usize> {
            Ok(conn
                .query_row(sql, [], |row| row.get::<_, i64>(0))
                .unwrap_or(0) as usize)
        };
        let pages: i64 = conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap_or(0);
        let page_size: i64 = conn
            .query_row("PRAGMA page_size", [], |row| row.get(0))
            .unwrap_or(0);
        let mut db_bytes = pages.saturating_mul(page_size);
        // 磁盘实际占用还包含 WAL / SHM，不能只统计主库页数。
        for suffix in ["-wal", "-shm"] {
            let mut name = self.db_path.as_os_str().to_os_string();
            name.push(suffix);
            if let Ok(meta) = std::fs::metadata(std::path::PathBuf::from(name)) {
                db_bytes = db_bytes.saturating_add(meta.len() as i64);
            }
        }
        Ok(StoreCounts {
            devices: scalar("SELECT COUNT(*) FROM devices")?,
            events: scalar("SELECT COUNT(*) FROM events")?,
            usage: scalar("SELECT COUNT(*) FROM ip_usage")?,
            db_bytes,
        })
    }
}

fn bucket_label(ts: i64) -> String {
    DateTime::from_timestamp_millis(ts)
        .map(|dt| dt.with_timezone(&Local).format("%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

pub fn stats_from_devices(devices: &[DeviceDto]) -> StatsDto {
    let total = devices.len();
    let online = devices.iter().filter(|d| d.online).count();
    let latencies: Vec<f64> = devices
        .iter()
        .filter_map(|d| d.latency_ms)
        .filter(|v| *v > 0.0)
        .collect();
    StatsDto {
        total,
        online,
        offline: total - online,
        online_rate: if total > 0 {
            online as f64 / total as f64
        } else {
            0.0
        },
        total_online_ms: devices.iter().map(|d| d.total_online_ms).sum(),
        sessions: devices.iter().map(|d| d.sessions).sum(),
        avg_latency_ms: if latencies.is_empty() {
            0.0
        } else {
            latencies.iter().sum::<f64>() / latencies.len() as f64
        },
    }
}

fn map_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventDto> {
    Ok(EventDto {
        id: row.get(0)?,
        ip: row.get(1)?,
        ts: row.get(2)?,
        kind: row.get(3)?,
        latency_ms: row.get(4)?,
    })
}

fn ip_to_num(ip: IpAddr) -> i64 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) as i64,
        IpAddr::V6(_) => i64::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(online: bool, latency: f64) -> ProbeResult {
        ProbeResult {
            ip: "127.0.0.9".parse().unwrap(),
            online,
            latency_ms: latency,
            method: "icmp",
            open_ports: vec![80],
        }
    }

    fn temp_store(tag: &str) -> (Store, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("lan-watch-store-{}-{tag}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        (Store::open(&path).unwrap(), path)
    }

    fn cleanup(path: &std::path::Path) {
        let name = path.to_string_lossy();
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{name}-wal"));
        let _ = std::fs::remove_file(format!("{name}-shm"));
    }

    #[test]
    fn sweep_writes_online_then_offline_with_elapsed_time() {
        let (store, path) = temp_store("transition");
        store
            .apply_sweep(
                &[probe(true, 1.5)],
                &HashMap::new(),
                1,
                1_000,
                &HashSet::new(),
            )
            .unwrap();
        let device = &store.list_devices().unwrap()[0];
        assert!(device.online);
        assert_eq!(device.sessions, 1);

        store
            .apply_sweep(
                &[probe(false, 0.0)],
                &HashMap::new(),
                1,
                4_000,
                &HashSet::new(),
            )
            .unwrap();
        let device = &store.list_devices().unwrap()[0];
        assert!(!device.online);
        assert_eq!(device.total_online_ms, 3_000);
        assert_eq!(store.device_events("127.0.0.9", 10).unwrap().len(), 2);
        cleanup(&path);
    }

    #[test]
    fn access_classification_distinguishes_lan_and_wifi_by_window() {
        let (store, path) = temp_store("access");
        let now = 2_000_000_i64;
        let th24 = AccessThresholds {
            window_minutes: 1440,
            lan_online_rate_min: 0.90,
            wifi_min_online_events: 3,
            short_session_secs: 600,
            wifi_min_short_sessions: 3,
        };
        let mut th30 = th24.clone();
        th30.window_minutes = 30;
        {
            let conn = store.conn.lock().unwrap();
            // LAN 设备：同一 MAC 连续在线 23 小时
            conn.execute(
                "INSERT INTO ip_usage (ip, mac, start_ts, end_ts, last_seen) VALUES (?1, ?2, ?3, ?4, ?4)",
                params!["10.0.0.1", "AA:AA:AA:AA:AA:01", now - 23 * 3_600_000, now],
            )
            .unwrap();
            // WiFi 设备：同一 MAC 多次短时上下线（间隔数小时，分布在 24h 内；最近 10 分钟还有 1 次）
            for minutes in [20 * 60, 15 * 60, 10 * 60, 4 * 60, 10] {
                let start = now - minutes * 60_000;
                conn.execute(
                    "INSERT INTO ip_usage (ip, mac, start_ts, end_ts, last_seen) VALUES (?1, ?2, ?3, ?4, ?4)",
                    params!["10.0.0.2", "BB:BB:BB:BB:BB:02", start, start + 120_000],
                )
                .unwrap();
            }
            // 同一 MAC 两个 IP 的重叠区间：合并后不应重复计入在线时长
            conn.execute(
                "INSERT INTO ip_usage (ip, mac, start_ts, end_ts, last_seen) VALUES (?1, ?2, ?3, ?4, ?4)",
                params!["10.0.0.3", "AA:AA:AA:AA:AA:01", now - 23 * 3_600_000, now],
            )
            .unwrap();
        }
        let d = store.access_classification(now, &th24, None).unwrap();
        assert_eq!(d.by_mac["AA:AA:AA:AA:AA:01"].kind, "lan");
        assert_eq!(d.by_mac["AA:AA:AA:AA:AA:01"].online_events, 1);
        assert_eq!(d.by_mac["AA:AA:AA:AA:AA:01"].online_ms, 23 * 3_600_000);
        assert_eq!(d.by_mac["BB:BB:BB:BB:BB:02"].kind, "wifi");
        assert_eq!(d.by_mac["BB:BB:BB:BB:BB:02"].online_events, 5);
        assert_eq!(d.by_mac["BB:BB:BB:BB:BB:02"].short_sessions, 5);
        assert!(
            d.by_mac["BB:BB:BB:BB:BB:02"]
                .reason
                .contains("最近 24 小时")
        );
        assert_eq!(d.lan_count, 1);
        assert_eq!(d.wifi_count, 1);

        let d30 = store.access_classification(now, &th30, None).unwrap();
        assert_eq!(d30.window_label, "最近 30 分钟");
        assert!(
            d30.by_mac["AA:AA:AA:AA:AA:01"]
                .reason
                .contains("最近 30 分钟")
        );
        // 30 分钟窗口只有 1 次上线，不足以判定 WiFi，说明阈值严格随窗口变化
        assert_eq!(d30.by_mac["BB:BB:BB:BB:BB:02"].kind, "unknown");
        assert_eq!(d30.by_mac["BB:BB:BB:BB:BB:02"].online_events, 1);
        cleanup(&path);
    }

    #[test]
    fn fast_confirm_marks_offline_in_single_sweep() {
        let (store, path) = temp_store("fast-confirm");
        store
            .apply_sweep(
                &[probe(true, 1.0)],
                &HashMap::new(),
                2,
                1_000,
                &HashSet::new(),
            )
            .unwrap();
        let mut confirmed = HashSet::new();
        confirmed.insert("127.0.0.9".to_string());
        let events = store
            .apply_sweep(&[probe(false, 0.0)], &HashMap::new(), 2, 2_000, &confirmed)
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "offline");
        assert!(!store.list_devices().unwrap()[0].online);
        cleanup(&path);
    }

    #[test]
    fn settle_ips_and_shutdown_close_online_sessions() {
        let (store, path) = temp_store("settle");
        store
            .apply_sweep(
                &[probe(true, 1.0)],
                &HashMap::new(),
                2,
                1_000,
                &HashSet::new(),
            )
            .unwrap();
        // 结算与停机均截止到最后一次成功探测时刻（1_000），不把结算/停机间隔算成在线。
        let events = store.settle_ips(&["127.0.0.9".to_string()], 5_000).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].ts, 1_000);
        assert_eq!(store.list_devices().unwrap()[0].total_online_ms, 0);
        assert_eq!(
            store.device_usage("127.0.0.9", 10).unwrap()[0].end_ts,
            Some(1_000)
        );

        store
            .apply_sweep(
                &[probe(true, 1.0)],
                &HashMap::new(),
                2,
                6_000,
                &HashSet::new(),
            )
            .unwrap();
        // 看门狗成功探测刷新 last_seen 并清零 miss_streak，停机结算应截止到该时刻。
        store
            .record_probe_success(&["127.0.0.9".to_string()], 7_000, 0)
            .unwrap();
        store.close_stale_sessions(9_000).unwrap();
        assert!(!store.list_devices().unwrap()[0].online);
        assert_eq!(store.list_devices().unwrap()[0].total_online_ms, 1_000);
        let usage = store.device_usage("127.0.0.9", 10).unwrap();
        assert_eq!(usage[0].end_ts, Some(7_000));
        let events = store.device_events("127.0.0.9", 10).unwrap();
        assert_eq!(events[0].kind, "offline");
        assert_eq!(events[0].ts, 7_000);
        cleanup(&path);
    }

    #[test]
    fn invalid_latency_is_clamped_to_zero() {
        let (store, path) = temp_store("latency");
        store
            .apply_sweep(
                &[probe(true, f64::NAN)],
                &HashMap::new(),
                1,
                1_000,
                &HashSet::new(),
            )
            .unwrap();
        let device = &store.list_devices().unwrap()[0];
        assert_eq!(device.latency_ms, Some(0.0));
        assert_eq!(device.hits, 1);
        cleanup(&path);
    }

    #[test]
    fn usage_segment_updates_in_place_and_closes_on_offline() {
        let (store, path) = temp_store("usage");
        store
            .apply_sweep(
                &[probe(true, 1.0)],
                &HashMap::new(),
                1,
                1_000,
                &HashSet::new(),
            )
            .unwrap();
        store
            .apply_sweep(
                &[probe(true, 1.0)],
                &HashMap::new(),
                1,
                2_000,
                &HashSet::new(),
            )
            .unwrap();
        let rows = store.device_usage("127.0.0.9", 10).unwrap();
        assert_eq!(rows.len(), 1, "长期在线只应保留一个使用区间");
        assert_eq!(rows[0].start_ts, 1_000);
        assert_eq!(rows[0].last_seen, 2_000);
        assert!(rows[0].end_ts.is_none());

        store
            .apply_sweep(
                &[probe(false, 0.0)],
                &HashMap::new(),
                1,
                5_000,
                &HashSet::new(),
            )
            .unwrap();
        let rows = store.device_usage("127.0.0.9", 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].end_ts, Some(5_000));
        cleanup(&path);
    }

    #[test]
    fn usage_segment_splits_on_mac_change() {
        let (store, path) = temp_store("mac");
        let ip: IpAddr = "127.0.0.9".parse().unwrap();
        let mut first = HashMap::new();
        first.insert(ip, "AA:BB:CC:00:00:01".to_string());
        store
            .apply_sweep(&[probe(true, 1.0)], &first, 1, 1_000, &HashSet::new())
            .unwrap();
        let mut second = HashMap::new();
        second.insert(ip, "AA:BB:CC:00:00:02".to_string());
        store
            .apply_sweep(&[probe(true, 1.0)], &second, 1, 2_000, &HashSet::new())
            .unwrap();
        let rows = store.device_usage("127.0.0.9", 10).unwrap();
        assert_eq!(rows.len(), 2, "MAC 变化应切分使用区间");
        assert_eq!(rows[0].start_ts, 2_000);
        assert_eq!(rows[1].end_ts, Some(2_000));
        cleanup(&path);
    }

    #[test]
    fn prune_removes_expired_data_and_keeps_recent() {
        let (store, path) = temp_store("prune");
        let now = now_ms();
        let old = now - 200 * 86_400_000;
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO devices (ip, ip_num, first_seen, last_seen) VALUES ('10.0.0.1', 1, ?1, ?1)",
                params![old],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO devices (ip, ip_num, first_seen, last_seen) VALUES ('10.0.0.2', 2, ?1, ?1)",
                params![now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO events (ip, ts, kind) VALUES ('10.0.0.1', ?1, 'online')",
                params![old],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO events (ip, ts, kind) VALUES ('10.0.0.2', ?1, 'online')",
                params![now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ip_usage (ip, start_ts, end_ts, last_seen) VALUES ('10.0.0.1', ?1, ?1, ?1)",
                params![old],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ip_usage (ip, start_ts, end_ts, last_seen) VALUES ('10.0.0.2', ?1, NULL, ?1)",
                params![now],
            )
            .unwrap();
        }
        let stats = store.prune(90).unwrap();
        assert_eq!(stats.events, 1);
        assert_eq!(stats.usage, 1);
        assert_eq!(stats.devices, 1);
        let counts = store.counts().unwrap();
        assert_eq!(counts.devices, 1);
        assert_eq!(counts.events, 1);
        assert_eq!(counts.usage, 1);
        cleanup(&path);
    }

    #[test]
    fn recent_activity_tracks_offline_and_mac_changes() {
        let (store, path) = temp_store("activity");
        let now = now_ms();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO events (ip, ts, kind) VALUES ('10.0.0.5', ?1, 'offline')",
                params![now - 10 * 60_000],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO events (ip, ts, kind) VALUES ('10.0.0.6', ?1, 'offline')",
                params![now - 60 * 60_000],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ip_usage (ip, mac, start_ts, end_ts, last_seen) VALUES ('10.0.0.5', 'AA', ?1, ?1, ?1)",
                params![now - 10 * 86_400_000],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ip_usage (ip, mac, start_ts, end_ts, last_seen) VALUES ('10.0.0.5', 'BB', ?1, NULL, ?1)",
                params![now - 60 * 60_000],
            )
            .unwrap();
        }
        let activity = store.recent_activity(now).unwrap();
        let recent = activity.get("10.0.0.5").unwrap();
        assert!(recent.last_offline_ts.is_some());
        assert!(recent.mac_changed, "48 小时内 MAC 变化应被标记");
        assert!(
            activity
                .get("10.0.0.6")
                .and_then(|a| a.last_offline_ts)
                .is_none(),
            "超过 30 分钟的离线事件不应进入近期标记"
        );
        cleanup(&path);
    }

    #[test]
    fn shared_event_window_renders_global_and_domain_trends() {
        let (store, path) = temp_store("shared-window");
        let now = now_ms();
        let from = now - 3_600_000;
        {
            let conn = store.conn.lock().unwrap();
            for ip in ["10.0.1.1", "10.0.2.1"] {
                conn.execute(
                    "INSERT INTO events (ip, ts, kind) VALUES (?1, ?2, 'online')",
                    params![ip, from - 60_000],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO events (ip, ts, kind) VALUES ('10.0.1.1', ?1, 'offline')",
                params![from + 600_000],
            )
            .unwrap();
        }
        let ips = store.device_ips().unwrap_or_default();
        let ips = if ips.is_empty() {
            HashSet::from(["10.0.1.1".to_string(), "10.0.2.1".to_string()])
        } else {
            ips
        };
        let window = store.event_window(from, now, &ips).unwrap();
        assert_eq!(window.baseline.len(), 2);
        assert_eq!(
            window.baseline.values().filter(|online| **online).count(),
            2
        );
        let global = Store::trend_counts(&window, 3, None);
        let domain =
            Store::trend_counts(&window, 3, Some(&HashSet::from(["10.0.1.1".to_string()])));
        assert_eq!(global.counts[0], 1, "窗口前两条在线，首桶内 1 台离线");
        assert_eq!(global.counts[2], 1, "另一台仍在线");
        assert_eq!(domain.counts[0], 0, "单域首桶内唯一 IP 离线后归零");
        assert_eq!(domain.counts[2], 0, "单域保持离线");
        cleanup(&path);
    }

    #[test]
    fn windowed_event_reads_ignore_old_history() {
        let (store, path) = temp_store("window");
        let now = now_ms();
        let old = now - 200 * 86_400_000;
        let from = now - 86_400_000;
        {
            let conn = store.conn.lock().unwrap();
            for i in 0..1_000 {
                conn.execute(
                    "INSERT INTO events (ip, ts, kind) VALUES ('10.0.0.9', ?1, 'online')",
                    params![old + i],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO events (ip, ts, kind) VALUES ('10.0.0.9', ?1, 'online')",
                params![from + 1_000],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO events (ip, ts, kind) VALUES ('10.0.0.9', ?1, 'offline')",
                params![from + 2_000],
            )
            .unwrap();
        }
        let (events, _) = store.raw_events_window(from, i64::MAX, 100).unwrap();
        assert_eq!(events.len(), 2, "窗口读取必须忽略窗口外历史");
        let baseline = store
            .baseline_states(from, &HashSet::from(["10.0.0.9".to_string()]))
            .unwrap();
        assert_eq!(baseline.get("10.0.0.9"), Some(&true));
        cleanup(&path);
    }

    #[test]
    fn heartbeat_resets_miss_streak_preventing_false_offline() {
        let (store, path) = temp_store("heartbeat");
        let ip = "127.0.0.9".to_string();
        store
            .apply_sweep(
                &[probe(true, 1.0)],
                &HashMap::new(),
                2,
                1_000,
                &HashSet::new(),
            )
            .unwrap();
        // 第 1 次扫描丢包（streak=1），但看门狗 / 即时复核探测成功。
        store
            .apply_sweep(
                &[probe(false, 0.0)],
                &HashMap::new(),
                2,
                2_000,
                &HashSet::new(),
            )
            .unwrap();
        store
            .record_probe_success(std::slice::from_ref(&ip), 3_000, 0)
            .unwrap();
        // 第 2 次扫描丢包时 streak 应从 0 重新计数，不达到阈值 2。
        store
            .apply_sweep(
                &[probe(false, 0.0)],
                &HashMap::new(),
                2,
                4_000,
                &HashSet::new(),
            )
            .unwrap();
        let device = &store.list_devices().unwrap()[0];
        assert!(device.online, "成功探测已清零失败计数，不应误判离线");
        assert_eq!(store.device_events(&ip, 10).unwrap().len(), 1);
        cleanup(&path);
    }

    #[test]
    fn prune_preserves_online_anchor_and_cleans_orphan_usage() {
        let (store, path) = temp_store("prune-anchor");
        let now = now_ms();
        let ancient = now - 100 * 86_400_000;
        {
            let conn = store.conn.lock().unwrap();
            // 连续在线 100 天、last_seen 仍新鲜的设备：唯一 online 事件已超出保留期。
            conn.execute(
                "INSERT INTO devices (ip, ip_num, first_seen, last_seen, is_online, online_since) \
                 VALUES ('10.0.0.1', 1, ?1, ?2, 1, ?1)",
                params![ancient, now - 1_000],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO events (ip, ts, kind) VALUES ('10.0.0.1', ?1, 'online')",
                params![ancient],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO ip_usage (ip, mac, start_ts, end_ts, last_seen) \
                 VALUES ('10.0.0.1', 'AA:AA:AA:AA:AA:01', ?1, NULL, ?2)",
                params![ancient, now - 1_000],
            )
            .unwrap();
            // 已被删除设备残留的区间行。
            conn.execute(
                "INSERT INTO ip_usage (ip, mac, start_ts, end_ts, last_seen) \
                 VALUES ('10.0.0.9', 'BB:BB:BB:BB:BB:09', ?1, ?2, ?2)",
                params![ancient, ancient + 1_000],
            )
            .unwrap();
        }
        let stats = store.prune(1).unwrap();
        assert_eq!(stats.devices, 0);
        assert_eq!(
            store
                .baseline_states(now, &HashSet::from(["10.0.0.1".to_string()]))
                .unwrap()
                .get("10.0.0.1"),
            Some(&true),
            "长期在线设备必须在保留期边界保留在线锚点"
        );
        assert_eq!(store.counts().unwrap().usage, 1, "孤儿子区间应被清理");
        cleanup(&path);
    }

    #[test]
    fn event_window_truncation_keeps_newest_events() {
        let (store, path) = temp_store("truncate");
        {
            let conn = store.conn.lock().unwrap();
            for i in 0..10 {
                conn.execute(
                    "INSERT INTO events (ip, ts, kind) VALUES ('10.0.0.9', ?1, 'online')",
                    params![1_000 + i * 100],
                )
                .unwrap();
            }
        }
        let (events, truncated) = store.raw_events_window(0, 10_000, 5).unwrap();
        assert!(truncated);
        assert_eq!(events.len(), 5);
        assert_eq!(events[0].ts, 1_500, "截断时必须保留最新 5 条");
        assert_eq!(events[4].ts, 1_900);
        cleanup(&path);
    }

    #[test]
    fn offline_probes_keep_device_through_prune() {
        let (store, path) = temp_store("offline-last-seen");
        let now = now_ms();
        let ancient = now - 100 * 86_400_000;
        store
            .apply_sweep(
                &[probe(true, 1.0)],
                &HashMap::new(),
                1,
                ancient,
                &HashSet::new(),
            )
            .unwrap();
        let offline_ts = now - 1_000;
        store
            .apply_sweep(
                &[probe(false, 0.0)],
                &HashMap::new(),
                1,
                offline_ts,
                &HashSet::new(),
            )
            .unwrap();
        let device = &store.list_devices().unwrap()[0];
        assert_eq!(device.last_seen, offline_ts, "离线探测也要刷新最近探测时间");
        assert_eq!(device.total_online_ms, offline_ts - ancient);
        let stats = store.prune(1).unwrap();
        assert_eq!(
            stats.devices, 0,
            "仍在扫描范围内的长期离线设备不能被删后重建"
        );
        assert_eq!(store.counts().unwrap().devices, 1);
        cleanup(&path);
    }

    #[test]
    fn access_classification_counts_adjacent_sessions_and_ignores_zero_length() {
        let (store, path) = temp_store("adjacent");
        let now = 1_000_000_i64;
        {
            let conn = store.conn.lock().unwrap();
            for (start, end) in [(10_000, 11_000), (11_000, 12_000), (20_000, 20_000)] {
                conn.execute(
                    "INSERT INTO ip_usage (ip, mac, start_ts, end_ts, last_seen) \
                     VALUES ('10.0.0.9', 'AA:AA:AA:AA:AA:09', ?1, ?2, ?2)",
                    params![start, end],
                )
                .unwrap();
            }
        }
        let th = AccessThresholds {
            window_minutes: 30,
            lan_online_rate_min: 0.9,
            wifi_min_online_events: 3,
            short_session_secs: 600,
            wifi_min_short_sessions: 3,
        };
        let d = store.access_classification(now, &th, None).unwrap();
        let info = &d.by_mac["AA:AA:AA:AA:AA:09"];
        assert_eq!(info.online_events, 2, "首尾相接的两段应算两次上线");
        assert_eq!(info.online_ms, 2_000);
        assert_eq!(info.short_sessions, 2, "零长区间不应计入短会话");
        cleanup(&path);
    }

    #[test]
    fn clock_rollback_keeps_event_order_monotonic() {
        let (store, path) = temp_store("rollback");
        store
            .apply_sweep(
                &[probe(true, 1.0)],
                &HashMap::new(),
                1,
                5_000,
                &HashSet::new(),
            )
            .unwrap();
        let mut confirmed = HashSet::new();
        confirmed.insert("127.0.0.9".to_string());
        let events = store
            .apply_sweep(&[probe(false, 0.0)], &HashMap::new(), 1, 3_000, &confirmed)
            .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].ts, 5_000, "时钟回拨时事件时间不得倒退");
        let all = store.device_events("127.0.0.9", 10).unwrap();
        assert_eq!(all[0].ts, 5_000);
        assert_eq!(all[1].ts, 5_000);
        cleanup(&path);
    }

    #[test]
    fn occupancy_honors_minutes_and_retention_window() {
        let (store, path) = temp_store("occupancy_span");
        // 30 分钟窗口 + 30 分钟桶 = 1 桶；24 小时窗口 + 30 分钟桶 = 48 桶。
        let short = store.occupancy(None, 1_800, 1_800, 90).unwrap();
        assert_eq!(short.buckets.len(), 1);
        let day = store.occupancy(None, 86_400, 1_800, 90).unwrap();
        assert_eq!(day.buckets.len(), 48);
        // 30 天请求在 2 天保留期下应被钳到 48 桶（1 小时桶）。
        let capped = store.occupancy(None, 30 * 86_400, 3_600, 2).unwrap();
        assert_eq!(capped.buckets.len(), 48);
        cleanup(&path);
    }

    #[test]
    fn first_usage_segment_keeps_mac_for_new_device() {
        let (store, path) = temp_store("first_usage_mac");
        let mut arp = HashMap::new();
        arp.insert(probe(true, 1.0).ip, "AA:BB:CC:DD:EE:FF".to_string());
        store
            .apply_sweep(&[probe(true, 1.0)], &arp, 1, 2_000, &HashSet::new())
            .unwrap();
        let usage = store.device_usage("127.0.0.9", 10).unwrap();
        assert_eq!(usage.len(), 1);
        assert_eq!(usage[0].mac.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        cleanup(&path);
    }

    #[test]
    fn unclassified_domain_filters_occupancy_and_access() {
        let (store, path) = temp_store("unclassified");
        let now = store.now_monotonic();
        {
            let conn = store.conn.lock().unwrap();
            for (ip, mac) in [
                ("127.0.0.9", "AA:AA:AA:AA:AA:09"),
                ("10.0.0.5", "BB:BB:BB:BB:BB:05"),
            ] {
                conn.execute(
                    "INSERT INTO devices (ip, ip_num, first_seen, last_seen, is_online) \
                     VALUES (?1, 0, ?2, ?2, 0)",
                    params![ip, now],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO ip_usage (ip, mac, start_ts, end_ts, last_seen) \
                     VALUES (?1, ?2, ?3, ?4, ?4)",
                    params![ip, mac, now - 5_000, now],
                )
                .unwrap();
            }
        }
        let subnets = vec!["10.0.0.0/24".to_string()];
        let occ = store
            .occupancy_for_domain(Some(UNCLASSIFIED_DOMAIN), &subnets, 1_800, 300, 90)
            .unwrap();
        assert_eq!(occ.rows.len(), 1);
        assert_eq!(occ.rows[0].ip, "127.0.0.9");
        let th = AccessThresholds::from_config(&crate::config::Config::default());
        let access = store
            .access_classification_for_domain(now, &th, Some(UNCLASSIFIED_DOMAIN), &subnets)
            .unwrap();
        assert_eq!(access.by_mac.len(), 1);
        assert!(access.by_mac.contains_key("AA:AA:AA:AA:AA:09"));
        cleanup(&path);
    }

    #[test]
    fn window_events_scoped_to_requested_ips() {
        let (store, path) = temp_store("scoped_events");
        {
            let conn = store.conn.lock().unwrap();
            for ip in ["127.0.0.9", "127.0.0.10"] {
                conn.execute(
                    "INSERT INTO events (ip, ts, kind) VALUES (?1, 1000, 'online')",
                    params![ip],
                )
                .unwrap();
            }
        }
        let mut allowed = HashSet::new();
        allowed.insert("127.0.0.9".to_string());
        let (events, truncated) = store
            .raw_events_window_for_ips(0, 2_000, &allowed, 100)
            .unwrap();
        assert!(!truncated);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].ip, "127.0.0.9");
        cleanup(&path);
    }

    #[test]
    fn ip_labels_override_mac_and_note_without_touching_devices_table() {
        let (store, path) = temp_store("ip_labels");
        store
            .apply_sweep(
                &[probe(true, 1.0)],
                &HashMap::new(),
                1,
                2_000,
                &HashSet::new(),
            )
            .unwrap();
        store
            .upsert_label("127.0.0.9", Some("aa:bb:cc:dd:ee:01"), "前台电脑", None)
            .unwrap();
        let labels = store.list_labels().unwrap();
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].mac.as_deref(), Some("AA:BB:CC:DD:EE:01"));
        assert_eq!(labels[0].note, "前台电脑");
        let devices = store.list_devices().unwrap();
        assert_eq!(devices[0].note, "前台电脑");
        assert_eq!(devices[0].mac.as_deref(), Some("AA:BB:CC:DD:EE:01"));
        // 原始 devices 表不被备注覆盖，避免影响真实 MAC 变化判定。
        {
            let conn = store.conn.lock().unwrap();
            let stored_mac: Option<String> = conn
                .query_row("SELECT mac FROM devices WHERE ip = '127.0.0.9'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert!(stored_mac.is_none());
        }
        store.delete_label("127.0.0.9").unwrap();
        assert!(store.list_labels().unwrap().is_empty());
        assert!(store.list_devices().unwrap()[0].note.is_empty());
        cleanup(&path);
    }

    #[test]
    fn binding_mismatch_flags_ip_and_mac_conflicts() {
        let (store, path) = temp_store("binding_mismatch");
        {
            let conn = store.conn.lock().unwrap();
            for (ip, mac) in [
                ("10.0.0.1", "AA:AA:AA:AA:AA:01"),
                ("10.0.0.2", "BB:BB:BB:BB:BB:02"),
            ] {
                conn.execute(
                    "INSERT INTO devices (ip, ip_num, first_seen, last_seen, is_online, mac) \
                     VALUES (?1, 0, 1000, 1000, 1, ?2)",
                    params![ip, mac],
                )
                .unwrap();
            }
        }
        // 将 10.0.0.1 绑定到 10.0.0.2 当前使用的 MAC，制造双重绑定不符。
        store
            .upsert_label("10.0.0.1", Some("BB:BB:BB:BB:BB:02"), "前台", None)
            .unwrap();
        let devices = store.list_devices().unwrap();
        assert!(
            devices[0].binding_warning.is_some(),
            "IP 实际 MAC 与绑定不符须告警"
        );
        assert!(
            devices[1].binding_warning.is_some(),
            "绑定 MAC 出现在其它 IP 须告警"
        );
        assert_eq!(
            devices[0].observed_mac.as_deref(),
            Some("AA:AA:AA:AA:AA:01")
        );
        assert_eq!(devices[0].mac.as_deref(), Some("BB:BB:BB:BB:BB:02"));
        let status = store.list_label_status().unwrap();
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].observed_mac.as_deref(), Some("AA:AA:AA:AA:AA:01"));
        assert!(status[0].warning.is_some());
        cleanup(&path);
    }

    #[test]
    fn audit_detects_planning_differences_and_mac_conflicts() {
        let (store, path) = temp_store("plan_audit");
        {
            let conn = store.conn.lock().unwrap();
            for (ip, mac, online) in [
                ("10.0.0.1", "AA:AA:AA:AA:AA:01", 1),
                ("10.0.0.2", "AA:AA:AA:AA:AA:01", 1), // 与 .1 全局 MAC 冲突
                ("10.0.0.3", "BB:BB:BB:BB:BB:03", 1), // 禁用在线
                ("10.0.0.4", "CC:CC:CC:CC:CC:04", 1), // 未规划在线
                ("10.0.0.5", "DD:DD:DD:DD:DD:05", 0), // 已规划未在线
                ("10.0.0.6", "EE:EE:EE:EE:EE:06", 1), // 静态绑定不符
            ] {
                conn.execute(
                    "INSERT INTO devices (ip, ip_num, first_seen, last_seen, is_online, mac) \
                     VALUES (?1, 0, 1000, 1000, ?2, ?3)",
                    params![ip, online, mac],
                )
                .unwrap();
            }
        }
        store
            .upsert_label("10.0.0.3", None, "禁用设备", Some("disabled"))
            .unwrap();
        store
            .upsert_label("10.0.0.5", None, "计划上线", Some("assigned"))
            .unwrap();
        store
            .upsert_label(
                "10.0.0.6",
                Some("FF:FF:FF:FF:FF:06"),
                "错绑",
                Some("assigned"),
            )
            .unwrap();
        let audit = store.audit().unwrap();
        let kinds = |k: &str| audit.items.iter().filter(|i| i.kind == k).count();
        assert_eq!(kinds("mac_conflict"), 2);
        assert_eq!(kinds("mac_mismatch"), 1);
        assert_eq!(kinds("disabled_online"), 1);
        assert_eq!(kinds("unplanned_online"), 3);
        assert_eq!(kinds("planned_offline"), 1);
        assert_eq!(audit.summary.high, 4);
        assert_eq!(audit.summary.total, audit.items.len());
        // 告警同样注入设备 DTO，驱动格子闪烁
        let devices = store.list_devices().unwrap();
        assert_eq!(devices.len(), 6);
        assert!(
            devices
                .iter()
                .filter(|d| !matches!(d.ip.as_str(), "10.0.0.4" | "10.0.0.5"))
                .all(|d| d.binding_warning.is_some())
        );
        assert!(
            devices
                .iter()
                .find(|d| d.ip == "10.0.0.5")
                .unwrap()
                .binding_warning
                .is_none()
        );
        let statuses = store.list_label_status().unwrap();
        assert_eq!(
            statuses.iter().find(|s| s.ip == "10.0.0.6").unwrap().status,
            "assigned"
        );
        cleanup(&path);
    }

    #[test]
    fn batch_labels_adopt_and_status_normalization() {
        let (store, path) = temp_store("batch_labels");
        {
            let conn = store.conn.lock().unwrap();
            for (ip, mac, online) in [
                ("10.0.1.1", "AA:AA:AA:AA:AA:11", 1),
                ("10.0.1.2", "BB:BB:BB:BB:BB:22", 1),
                ("10.0.1.3", "CC:CC:CC:CC:CC:33", 0),
            ] {
                conn.execute(
                    "INSERT INTO devices (ip, ip_num, first_seen, last_seen, is_online, mac) \
                     VALUES (?1, 0, 1000, 1000, ?2, ?3)",
                    params![ip, online, mac],
                )
                .unwrap();
            }
        }
        store
            .upsert_label("10.0.1.1", Some("00:00:00:00:00:00"), "前台", None)
            .unwrap();
        // 按实测修正绑定，保留备注与状态
        assert_eq!(
            store
                .batch_labels("adopt_mac", &["10.0.1.1".into()], None, None)
                .unwrap(),
            1
        );
        let labels = store.label_map().unwrap();
        assert_eq!(labels["10.0.1.1"].mac.as_deref(), Some("AA:AA:AA:AA:AA:11"));
        assert_eq!(labels["10.0.1.1"].note, "前台");
        assert_eq!(labels["10.0.1.1"].status, "assigned");
        // 纳入规划仅处理在线 IP
        assert_eq!(
            store
                .batch_labels(
                    "adopt_online",
                    &["10.0.1.2".into(), "10.0.1.3".into()],
                    None,
                    None
                )
                .unwrap(),
            1
        );
        assert!(store.label_map().unwrap().contains_key("10.0.1.2"));
        assert!(!store.label_map().unwrap().contains_key("10.0.1.3"));
        // 状态规范化与删除
        assert_eq!(
            store
                .batch_labels(
                    "set_status",
                    &["10.0.1.3".into()],
                    Some("invalid-status"),
                    None
                )
                .unwrap(),
            1
        );
        assert_eq!(store.label_map().unwrap()["10.0.1.3"].status, "assigned");
        store
            .batch_labels("set_status", &["10.0.1.3".into()], Some("reserved"), None)
            .unwrap();
        assert_eq!(store.label_map().unwrap()["10.0.1.3"].status, "reserved");
        assert_eq!(
            store
                .batch_labels("delete", &["10.0.1.3".into()], None, None)
                .unwrap(),
            1
        );
        assert!(!store.label_map().unwrap().contains_key("10.0.1.3"));
        assert!(
            store
                .batch_labels("unknown", &["10.0.1.1".into()], None, None)
                .is_err()
        );
        cleanup(&path);
    }

    #[test]
    fn clock_forward_jump_is_bounded() {
        let (store, path) = temp_store("forward_jump");
        let wall = now_ms();
        let ts = store.monotonic_ts(wall + 86_400_000);
        assert!(
            ts <= wall + MAX_CLOCK_STEP_MS + 1_000,
            "大幅前跳必须被限幅，避免提前清理历史: {ts}"
        );
        cleanup(&path);
    }
}
