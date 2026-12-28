mod api;
mod arp;
mod auth;
mod config;
mod enrich;
mod monitor;
mod net;
mod store;

use api::AppState;
use auth::Auth;
use clap::Parser;
use config::{Cli, Config};
use monitor::Monitor;
use std::fs;
use std::sync::Arc;
use store::Store;
use tokio::net::TcpListener;
use tokio::sync::{Notify, RwLock, broadcast, mpsc};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let mut cfg = Config::load_or_create(&cli.config)?;
    cfg.apply_cli(&cli);
    cfg.validate()?;

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&cfg.log_level)),
        )
        .with_target(false)
        .init();

    fs::create_dir_all(&cfg.data_dir)?;
    // 单实例门闩：操作系统在进程退出（含崩溃）时自动释放，避免共享数据目录双活写库。
    let _instance_guard = instance_lock::acquire(&cfg.data_dir)?;
    let db_path = cfg.data_dir.join("lan-watch.db");
    tracing::info!("数据库: {}", db_path.display());

    let store = Arc::new(Store::open(&db_path)?);
    let auth = Arc::new(Auth::open(&cfg.data_dir.join("lan-watch-auth.db"))?);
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
        config_path: Arc::new(cli.config.clone()),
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

#[cfg(windows)]
mod instance_lock {
    use anyhow::anyhow;
    use sha2::{Digest, Sha256};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(attrs: *const u8, owner: i32, name: *const u16) -> *mut u8;
        fn GetLastError() -> u32;
        fn CloseHandle(handle: *mut u8) -> i32;
    }

    pub struct InstanceGuard(*mut u8);

    impl Drop for InstanceGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    pub fn acquire(data_dir: &Path) -> anyhow::Result<InstanceGuard> {
        let canonical = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        let digest = Sha256::digest(canonical.to_string_lossy().as_bytes());
        let suffix: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        let name = format!("Local\\LANWatch_{suffix}");
        let wide: Vec<u16> = OsStr::new(&name).encode_wide().chain(Some(0)).collect();
        let handle = unsafe { CreateMutexW(std::ptr::null(), 1, wide.as_ptr()) };
        if handle.is_null() || unsafe { GetLastError() } == 183 {
            if !handle.is_null() {
                unsafe {
                    CloseHandle(handle);
                }
            }
            return Err(anyhow!(
                "数据目录已被另一个 LAN Watch 实例占用: {}",
                data_dir.display()
            ));
        }
        Ok(InstanceGuard(handle))
    }
}

#[cfg(all(unix, target_os = "linux"))]
mod instance_lock {
    use anyhow::anyhow;
    use std::os::fd::AsRawFd;
    use std::path::Path;

    pub struct InstanceGuard(std::fs::File);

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
        Ok(InstanceGuard(file))
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
mod instance_lock {
    use std::path::Path;
    pub struct InstanceGuard;
    pub fn acquire(_data_dir: &Path) -> anyhow::Result<InstanceGuard> {
        Ok(InstanceGuard)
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
