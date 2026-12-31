mod api;
mod arp;
mod auth;
mod certs;
mod config;
mod dns;
mod enrich;
mod monitor;
mod net;
mod oui;
mod rdap;
mod store;
mod whois;

use api::AppState;
use auth::Auth;
use clap::Parser;
use config::{Cli, Config};
use monitor::Monitor;
use std::fs;
use std::sync::Arc;
use store::Store;
use tokio::net::TcpListener;
use tokio::sync::{Notify, RwLock, Semaphore, broadcast, mpsc};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    // 配置路径锚定 exe 所在目录：双击 exe 或从任意工作目录启动都读到同一份
    // config.toml / 数据目录，杜绝「换目录启动 → 扫描网段丢失」的假象。
    let config_path = match &cli.config {
        Some(path) => path.clone(),
        None => std::env::current_exe()?
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .join("config.toml"),
    };
    let mut cfg = Config::load_or_create(&config_path)?;
    // 相对 data_dir 以 config 文件所在目录为基准，与 Web 原地写回同一份文件。
    if cfg.data_dir.is_relative() {
        let base = config_path
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .to_path_buf();
        cfg.data_dir = base.join(&cfg.data_dir);
    }
    let cli_overrides = cli_override_keys(&cli);
    cfg.apply_cli(&cli);
    cfg.validate()?;

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cfg.log_level)),
        )
        .with_target(false)
        .init();

    fs::create_dir_all(&cfg.data_dir)?;
    restrict_private_paths(&config_path, &cfg.data_dir);
    // 可选的 OUI 厂商扩展表：数据目录下 oui.csv（`前缀或完整MAC,厂商`）。
    match oui::load_extra_file(&cfg.data_dir.join("oui.csv")) {
        Ok(count) if count > 0 => tracing::info!("已加载 OUI 厂商扩展表 {count} 条"),
        Ok(_) => {}
        Err(err) => tracing::debug!("未加载 OUI 扩展表（可放 data_dir/oui.csv）: {err}"),
    }
    // 单实例门闩：操作系统在进程退出（含崩溃）时自动释放，避免共享数据目录双活写库。
    let _instance_guard = instance_lock::acquire(&cfg.data_dir)?;
    let db_path = cfg.data_dir.join("lan-watch.db");
    tracing::info!("数据库: {}", db_path.display());

    let store = Arc::new(Store::open(&db_path)?);
    let auth = Arc::new(Auth::open(
        &cfg.data_dir.join("lan-watch-auth.db"),
        cfg.is_public_listen(),
    )?);
    let runtime_config = Arc::new(RwLock::new(cfg.clone()));
    let (tx, _) = broadcast::channel(128);
    let shutdown = Arc::new(Notify::new());
    let (trigger_tx, trigger_rx) = mpsc::channel(1);

    let monitor = Arc::new(Monitor::new(
        store,
        auth.clone(),
        runtime_config,
        tx,
        shutdown.clone(),
        trigger_tx,
    ));
    let monitor_task = {
        let monitor = monitor.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            if let Err(err) = monitor.run(trigger_rx).await {
                tracing::error!("监控循环异常退出: {err:#}");
                shutdown.notify_waiters();
            }
        })
    };

    let state = AppState {
        monitor: monitor.clone(),
        auth,
        config_path: Arc::new(config_path.clone()),
        cli_overrides: Arc::new(cli_overrides),
        ws_gate: Arc::new(Semaphore::new(32)),
    };
    let app = api::router(state);
    let bind_addr = cfg.bind_addr()?;
    let listener = TcpListener::bind(bind_addr).await?;
    if cfg.is_public_listen() {
        tracing::warn!(
            "安全提醒：listen={} 会监听所有网卡，看板已启用管理员账号登录保护，请确认已设置强密码；如非必要请改回 127.0.0.1，或用防火墙限制来源 IP",
            cfg.listen
        );
    }
    tracing::info!("Web 界面已启动: http://{}", cfg.display_addr()?);

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(shutdown.clone()))
        .await?;

    monitor_task.abort();
    // 正常停止服务时把在线设备在退出时刻结算为离线，避免数据库停留在关机前的在线动态。
    if let Err(err) = monitor.store.close_stale_sessions(store::now_ms()) {
        tracing::warn!("退出时结算在线会话失败: {err}");
    }
    tracing::info!("服务已退出");
    Ok(())
}

/// 记录由命令行显式覆盖的字段，避免 Web 全字段保存把临时参数永久写回 config.toml。
fn cli_override_keys(cli: &Cli) -> Vec<&'static str> {
    let mut keys = Vec::new();
    if cli.port.is_some() {
        keys.push("port");
    }
    if cli.listen.is_some() {
        keys.push("listen");
    }
    if cli.data_dir.is_some() {
        keys.push("data_dir");
    }
    if cli.no_icmp {
        keys.push("enable_icmp");
    }
    if cli.no_tcp {
        keys.push("enable_tcp");
    }
    keys
}

/// Unix 下收紧配置与数据目录权限：数据库含设备资产与认证会话，避免同机其它用户读取。
fn restrict_private_paths(config_path: &std::path::Path, data_dir: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700)) {
            tracing::warn!("收紧数据目录权限失败: {err}");
        }
        if config_path.exists()
            && let Err(err) = fs::set_permissions(config_path, fs::Permissions::from_mode(0o600))
        {
            tracing::warn!("收紧配置文件权限失败: {err}");
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (config_path, data_dir);
    }
}

#[cfg(windows)]
mod instance_lock {
    use anyhow::anyhow;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut u8,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *const u8,
            disposition: u32,
            flags: u32,
            template: *mut u8,
        ) -> *mut u8;
        fn LockFileEx(
            file: *mut u8,
            flags: u32,
            reserved: u32,
            count_low: u32,
            count_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(
            file: *mut u8,
            reserved: u32,
            count_low: u32,
            count_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn GetLastError() -> u32;
        fn CloseHandle(handle: *mut u8) -> i32;
    }

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_ALWAYS: u32 = 4;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;
    const ERROR_LOCK_VIOLATION: u32 = 33;
    const INVALID_HANDLE_VALUE: *mut u8 = usize::MAX as *mut u8;

    /// 基于数据目录内锁文件的独占字节锁：跨会话唯一，OS 在进程退出/崩溃时自动释放。
    pub struct InstanceGuard {
        handle: *mut u8,
        path: PathBuf,
    }

    impl Drop for InstanceGuard {
        fn drop(&mut self) {
            unsafe {
                let mut ov = Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    h_event: std::ptr::null_mut(),
                };
                UnlockFileEx(self.handle, 0, 1, 0, &mut ov);
                CloseHandle(self.handle);
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    pub fn acquire(data_dir: &Path) -> anyhow::Result<InstanceGuard> {
        let path = data_dir.join(".instance.lock");
        let wide: Vec<u16> = OsStr::new(&path).encode_wide().chain(Some(0)).collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                1 | 2,
                std::ptr::null(),
                OPEN_ALWAYS,
                0,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(anyhow!(
                "无法打开数据目录锁文件 {}: {}",
                path.display(),
                unsafe { GetLastError() }
            ));
        }
        let mut ov = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        };
        let ok = unsafe {
            LockFileEx(
                handle,
                LOCKFILE_FAIL_IMMEDIATELY | LOCKFILE_EXCLUSIVE_LOCK,
                0,
                1,
                0,
                &mut ov,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            unsafe { CloseHandle(handle) };
            if err == ERROR_LOCK_VIOLATION {
                return Err(anyhow!(
                    "数据目录已被另一个 LAN Watch 实例占用: {}",
                    data_dir.display()
                ));
            }
            return Err(anyhow!("获取数据目录锁失败: {err}"));
        }
        Ok(InstanceGuard { handle, path })
    }
}

#[cfg(unix)]
mod instance_lock {
    use anyhow::anyhow;
    use std::os::fd::AsRawFd;
    use std::path::Path;

    /// 持有文件描述符即持有 flock；Drop 时 OS 自动释放。
    pub struct InstanceGuard {
        _file: std::fs::File,
    }

    pub fn acquire(data_dir: &Path) -> anyhow::Result<InstanceGuard> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(data_dir.join(".instance.lock"))?;
        let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if ret != 0 {
            return Err(anyhow!(
                "数据目录已被另一个 LAN Watch 实例占用: {}",
                data_dir.display()
            ));
        }
        Ok(InstanceGuard { _file: file })
    }
}

async fn shutdown_signal(shutdown: Arc<Notify>) {
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => stream.recv().await,
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = tokio::signal::ctrl_c() => tracing::info!("收到 Ctrl+C，正在关闭…"),
        _ = terminate => tracing::info!("收到终止信号，正在关闭…"),
        _ = shutdown.notified() => tracing::info!("监控循环请求关闭…"),
    }
    shutdown.notify_waiters();
}
