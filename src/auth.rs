use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::http::{HeaderMap, header};
use rand_core::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const COOKIE_NAME: &str = "lw_session";
/// 会话空闲 30 天后失效；每次访问会滑动续期。
pub const SESSION_TTL_MS: i64 = 30 * 86_400_000;
/// 单账号最多保留的有效会话数，防止长期积累。
pub const MAX_SESSIONS_PER_USER: usize = 10;
/// 会话清理最短间隔（1 分钟），避免每次请求都写库。
const CLEANUP_INTERVAL_MS: i64 = 60_000;
const MIN_PASSWORD_LEN: usize = 8;
const MAX_PASSWORD_LEN: usize = 256;
const MAX_USERNAME_LEN: usize = 32;
/// 单个账号连续登录失败达到该次数后，锁定 LOGIN_LOCKOUT_MS。
const MAX_LOGIN_FAILURES: u32 = 5;
/// 登录失败锁定时长（使用单调时钟，系统校时回拨不会误锁账号）。
const LOGIN_LOCKOUT: Duration = Duration::from_secs(60);
/// 内存中的失败计数条目上限，防止未鉴权登录请求无界增长导致 OOM。
const MAX_FAILURE_GATES: usize = 4096;
/// 会话时钟单次允许的最大前跳步长（5 分钟）。
const MAX_CLOCK_STEP_MS: i64 = 300_000;
/// 全局同时在途的 Argon2 计算上限，防止大量不同用户名打满 CPU。
const MAX_CONCURRENT_HASHES: usize = 2;

/// 非阻塞 Argon2 并发门闩：拿不到许可立即返回 Busy，绝不挂起 Tokio worker 或阻塞线程。
struct HashLimiter {
    sem: Arc<tokio::sync::Semaphore>,
}

impl HashLimiter {
    fn try_acquire(self: &Arc<Self>) -> Result<tokio::sync::OwnedSemaphorePermit, AuthError> {
        self.sem
            .clone()
            .try_acquire_owned()
            .map_err(|_| AuthError::Busy("认证请求过于繁忙，请稍后再试".into()))
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthStatus {
    pub needs_setup: bool,
    pub authenticated: bool,
    pub username: Option<String>,
    pub expires_at: Option<i64>,
    /// 对外监听时需要一次性引导令牌才能创建首个管理员，防止同网段抢注。
    pub setup_token_required: bool,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub token: String,
    pub expires_at: i64,
}

#[derive(Debug)]
pub enum AuthError {
    /// 参数不合法，可回显给前端。
    Invalid(String),
    /// 凭据错误（401），可回显给前端。
    Unauthorized(String),
    /// 资源已存在（409），可回显给前端。
    Conflict(String),
    /// 认证并发打满，快速拒绝（429），避免阻塞服务线程。
    Busy(String),
    /// 数据库/系统错误，仅写日志。
    Internal(anyhow::Error),
}

impl From<anyhow::Error> for AuthError {
    fn from(err: anyhow::Error) -> Self {
        Self::Internal(err)
    }
}

impl From<rusqlite::Error> for AuthError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Internal(err.into())
    }
}

/// 单账号登录失败门闩：锁覆盖「检查锁定 -> 校验口令 -> 更新计数」，
/// 消除并发请求同时通过检查导致限速绕过的 TOCTOU；计时用单调时钟避免校时误锁。
#[derive(Default)]
struct LoginGate {
    failures: u32,
    last_failure: Option<Instant>,
}

/// 账号与会话存储。与监控库分开存放，初始化/登录/清理均不触碰监控记录。
#[derive(Clone)]
pub struct Auth {
    conn: Arc<Mutex<Connection>>,
    dummy_hash: String,
    last_cleanup: Arc<AtomicI64>,
    /// 会话单调时钟与上墙上钟观测值，防止校时导致会话集体失效或异常延期。
    last_ts: Arc<AtomicI64>,
    wall_clock: Arc<Mutex<(i64, Instant)>>,
    /// 登录失败计数（仅内存，不落库）：账号 -> 单账号门闩；条目数有上限。
    failures: Arc<Mutex<HashMap<String, Arc<Mutex<LoginGate>>>>>,
    hash_gate: Arc<HashLimiter>,
    /// 对外监听首装引导令牌的 SHA-256；创建管理员后清空。
    setup_token_hash: Arc<Mutex<Option<String>>>,
    setup_token_path: Option<std::path::PathBuf>,
}

const SETUP_GATE_KEY: &str = "__setup_token__";

impl Auth {
    pub fn open(path: &Path, require_setup_token: bool) -> anyhow::Result<Self> {
        Self::open_inner(path, require_setup_token, false)
    }

    #[cfg(test)]
    fn open_for_test(path: &Path) -> anyhow::Result<Self> {
        Self::open_inner(path, false, true)
    }

    fn open_inner(
        path: &Path,
        require_setup_token: bool,
        suppress_setup_token_file: bool,
    ) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
            CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username, last_seen_at);
            "#,
        )?;
        // 用户不存在时也做一次 Argon2 校验，避免通过响应时间枚举账号。
        let salt = SaltString::generate(&mut OsRng);
        let dummy_hash = Argon2::default()
            .hash_password(b"dummy-password-for-timing-equalization", &salt)
            .map_err(|err| anyhow::anyhow!("初始化口令校验器失败: {err}"))?
            .to_string();
        // 只用已发生的 last_seen_at 初始化单调时钟；若用 expires_at（未来时刻），
        // 重启后 now_monotonic() 会跳到过期时间并把全部有效会话清理掉。
        let max_session_ts: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(last_seen_at), 0) FROM sessions",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        let mut setup_token_hash = None;
        let mut setup_token_path = None;
        if require_setup_token {
            let user_count: i64 =
                conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
            if user_count == 0 {
                let mut bytes = [0u8; 32];
                OsRng.fill_bytes(&mut bytes);
                let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                if !suppress_setup_token_file {
                    let token_path = path.with_extension("setup.token");
                    write_protected_token(&token_path, &token)?;
                    setup_token_path = Some(token_path.clone());
                    tracing::warn!(
                        "首次安装引导令牌（防同网段抢注管理员）: {token}；亦存放于 {}",
                        token_path.display()
                    );
                }
                setup_token_hash = Some(token_sha256(&token));
            }
        }
        let auth = Self {
            conn: Arc::new(Mutex::new(conn)),
            dummy_hash,
            last_cleanup: Arc::new(AtomicI64::new(0)),
            last_ts: Arc::new(AtomicI64::new(max_session_ts)),
            wall_clock: Arc::new(Mutex::new((now_ms(), Instant::now()))),
            failures: Arc::new(Mutex::new(HashMap::new())),
            hash_gate: Arc::new(HashLimiter {
                sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HASHES)),
            }),
            setup_token_hash: Arc::new(Mutex::new(setup_token_hash)),
            setup_token_path,
        };
        let now = auth.now_monotonic();
        auth.cleanup_sessions(now)?;
        Ok(auth)
    }

    pub fn setup_token_required(&self) -> bool {
        self.setup_token_hash
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }

    /// 核对首装引导令牌；连续错误受单账号门闩限速，防止暴力猜测。
    fn verify_setup_token(&self, token: Option<&str>) -> Result<(), AuthError> {
        let expected = self
            .setup_token_hash
            .lock()
            .map_err(|_| anyhow::anyhow!("引导令牌锁被占用"))?
            .clone();
        let Some(expected) = expected else {
            return Ok(());
        };
        let gate = self.gate_for(SETUP_GATE_KEY)?;
        let mut state = gate
            .lock()
            .map_err(|_| anyhow::anyhow!("引导令牌门闩被占用"))?;
        if state.failures >= MAX_LOGIN_FAILURES
            && state
                .last_failure
                .is_some_and(|at| at.elapsed() < LOGIN_LOCKOUT)
        {
            return Err(AuthError::Unauthorized(
                "引导令牌尝试过于频繁，请 1 分钟后再试".into(),
            ));
        }
        let ok = token
            .map(|t| token_sha256(t.trim()) == expected)
            .unwrap_or(false);
        if !ok {
            state.failures = state.failures.saturating_add(1);
            state.last_failure = Some(Instant::now());
            return Err(AuthError::Unauthorized(
                "首次安装引导令牌不正确，请查看启动日志或数据目录 setup.token".into(),
            ));
        }
        state.failures = 0;
        state.last_failure = None;
        Ok(())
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

    /// 会话时间戳单调递增且限制前跳步长，避免系统校时让会话失效或异常延期。
    pub fn now_monotonic(&self) -> i64 {
        let bounded = now_ms().min(self.bounded_wall());
        self.last_ts
            .fetch_max(bounded, Ordering::SeqCst)
            .max(bounded)
    }

    pub fn needs_setup(&self) -> anyhow::Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("认证库锁被占用"))?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        Ok(count == 0)
    }

    pub fn status(&self, headers: &HeaderMap) -> anyhow::Result<AuthStatus> {
        let needs_setup = self.needs_setup()?;
        let session = self.authenticate(headers)?;
        Ok(AuthStatus {
            needs_setup,
            authenticated: session.is_some(),
            username: session.as_ref().map(|(u, _)| u.clone()),
            expires_at: session.map(|(_, e)| e),
            setup_token_required: needs_setup && self.setup_token_required(),
        })
    }

    /// 校验 Cookie 中的会话令牌，返回 (用户名, 过期时间)。
    pub fn authenticate(&self, headers: &HeaderMap) -> anyhow::Result<Option<(String, i64)>> {
        let Some(token) = cookie_token(headers) else {
            return Ok(None);
        };
        let now = self.now_monotonic();
        let hash = token_sha256(&token);
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("认证库锁被占用"))?;
        let row: Option<(String, i64, i64, i64)> = conn
            .query_row(
                "SELECT username, expires_at, last_seen_at, created_at FROM sessions WHERE token_hash = ?1",
                params![hash],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((username, expires_at, last_seen_at, created_at)) = row else {
            return Ok(None);
        };
        if expires_at <= now {
            conn.execute("DELETE FROM sessions WHERE token_hash = ?1", params![hash])?;
            return Ok(None);
        }
        // 滑动续期：单条条件 UPDATE 在持有认证库锁时原子完成，避免 SELECT→UPDATE 竞态。
        if now - last_seen_at >= CLEANUP_INTERVAL_MS {
            let new_expires = now + SESSION_TTL_MS;
            conn.execute(
                "UPDATE sessions SET last_seen_at = ?2, expires_at = ?3 \
                 WHERE token_hash = ?1 AND last_seen_at < ?2",
                params![hash, now, new_expires],
            )?;
            drop(conn);
            self.maybe_cleanup(now);
            return Ok(Some((username, new_expires)));
        }
        drop(conn);
        Ok(Some((username, expires_at.max(created_at))))
    }

    /// 首次安装创建管理员；已有账号时拒绝，避免覆盖或绕过。
    #[cfg(test)]
    pub fn setup(&self, username: &str, password: &str) -> Result<Session, AuthError> {
        self.setup_with_token(username, password, None)
    }

    /// 带一次性引导令牌的首装入口（对外监听时必须提供）。
    pub fn setup_with_token(
        &self,
        username: &str,
        password: &str,
        setup_token: Option<&str>,
    ) -> Result<Session, AuthError> {
        validate_credentials(username, password).map_err(AuthError::Invalid)?;
        self.verify_setup_token(setup_token)?;
        {
            let conn = self
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("认证库锁被占用"))?;
            let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
            if count > 0 {
                return Err(AuthError::Conflict("管理员账号已存在，请直接登录".into()));
            }
        }
        // Argon2 在锁外计算，避免首次安装阻塞所有鉴权检查；
        // 插入前在锁内复查 COUNT，保留并发 setup 的原子性。
        let _permit = self.hash_gate.try_acquire()?;
        let hash = hash_password(password)?;
        let now = self.now_monotonic();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("认证库锁被占用"))?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        if count > 0 {
            return Err(AuthError::Conflict("管理员账号已存在，请直接登录".into()));
        }
        conn.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?1, ?2, ?3)",
            params![username.trim(), hash, now],
        )?;
        drop(conn);
        // 管理员一旦建立，一次性引导令牌立即失效并删除磁盘明文。
        if let Ok(mut guard) = self.setup_token_hash.lock() {
            *guard = None;
        }
        if let Some(path) = &self.setup_token_path {
            let _ = std::fs::remove_file(path);
        }
        self.create_session(username.trim(), now)
    }

    /// 取单账号门闩；失败表有条目上限，超限时淘汰最久未活动门闩。
    /// 重要锁序纪律：绝不持 `failures` 表锁去获取单个门闩锁，否则会与
    /// `login`（持门闩做 Argon2 -> maybe_cleanup -> cleanup_failures 取表锁）
    /// 形成 ABBA 死锁。
    fn gate_for(&self, user: &str) -> Result<Arc<Mutex<LoginGate>>, AuthError> {
        let snapshot = {
            let failures = self
                .failures
                .lock()
                .map_err(|_| anyhow::anyhow!("登录失败计数锁被占用"))?;
            if let Some(gate) = failures.get(user) {
                return Ok(gate.clone());
            }
            if failures.len() < MAX_FAILURE_GATES {
                let gate = Arc::new(Mutex::new(LoginGate::default()));
                let mut failures = failures;
                failures.insert(user.to_string(), gate.clone());
                return Ok(gate);
            }
            // 先克隆条目并释放表锁，再逐个检查门闩状态。
            failures
                .iter()
                .map(|(name, gate)| (name.clone(), gate.clone()))
                .collect::<Vec<_>>()
        };
        let expired = Self::expired_gate_keys(&snapshot);
        // 极端洪泛时的兜底淘汰目标也在表锁外计算，杜绝嵌套锁序。
        let fallback_oldest = snapshot
            .iter()
            .map(|(name, gate)| {
                let at = gate
                    .lock()
                    .ok()
                    .and_then(|g| g.last_failure)
                    .unwrap_or_else(Instant::now);
                (name.clone(), at)
            })
            .min_by_key(|(_, at)| *at)
            .map(|(name, _)| name);
        {
            let mut failures = self
                .failures
                .lock()
                .map_err(|_| anyhow::anyhow!("登录失败计数锁被占用"))?;
            for key in &expired {
                failures.remove(key);
            }
            if failures.len() >= MAX_FAILURE_GATES
                && let Some(name) = fallback_oldest
            {
                failures.remove(&name);
            }
            let gate = Arc::new(Mutex::new(LoginGate::default()));
            failures.insert(user.to_string(), gate.clone());
            Ok(gate)
        }
    }

    /// 返回可清理的门闩键（无失败计数，或距上次失败已超过锁定时长）。
    fn expired_gate_keys(snapshot: &[(String, Arc<Mutex<LoginGate>>)]) -> Vec<String> {
        snapshot
            .iter()
            .filter_map(|(name, gate)| {
                let active = gate.lock().ok().is_some_and(|g| {
                    g.failures > 0
                        && g.last_failure
                            .is_some_and(|at| at.elapsed() < LOGIN_LOCKOUT)
                });
                (!active).then(|| name.clone())
            })
            .collect()
    }

    fn cleanup_failures(&self) {
        let Ok(snapshot) = self.failures.lock().map(|failures| {
            failures
                .iter()
                .map(|(name, gate)| (name.clone(), gate.clone()))
                .collect::<Vec<_>>()
        }) else {
            return;
        };
        let expired = Self::expired_gate_keys(&snapshot);
        if !expired.is_empty()
            && let Ok(mut failures) = self.failures.lock()
        {
            for key in expired {
                failures.remove(&key);
            }
        }
    }

    pub fn login(&self, username: &str, password: &str) -> Result<Session, AuthError> {
        let user = username.trim();
        // 未鉴权入口必须限制输入长度：既约束 Argon2 输入，也约束失败表键长。
        if user.len() > MAX_USERNAME_LEN || password.len() > MAX_PASSWORD_LEN {
            return Err(AuthError::Invalid("账号或密码过长".into()));
        }
        let now = self.now_monotonic();
        let gate = self.gate_for(user)?;
        // 单账号门闩覆盖「检查锁定 -> 读哈希 -> Argon2 校验 -> 更新计数」，
        // 消除并发请求绕过 5 次/分钟限速的 TOCTOU；认证库锁在查询后立即释放。
        let mut state = gate
            .lock()
            .map_err(|_| anyhow::anyhow!("登录失败计数锁被占用"))?;
        if state.failures >= MAX_LOGIN_FAILURES
            && state
                .last_failure
                .is_some_and(|at| at.elapsed() < LOGIN_LOCKOUT)
        {
            return Err(AuthError::Unauthorized(
                "登录尝试过于频繁，请 1 分钟后再试".into(),
            ));
        }
        let stored: Option<String> = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("认证库锁被占用"))?;
            conn.query_row(
                "SELECT password_hash FROM users WHERE username = ?1",
                params![user],
                |row| row.get(0),
            )
            .optional()?
        };
        let hash = stored.as_deref().unwrap_or(&self.dummy_hash);
        let ok = {
            let _permit = self.hash_gate.try_acquire()?;
            verify_password(password, hash)?
        };
        if !ok || stored.is_none() {
            state.failures = state.failures.saturating_add(1);
            state.last_failure = Some(Instant::now());
            return Err(AuthError::Unauthorized("账号或密码错误".into()));
        }
        state.failures = 0;
        state.last_failure = None;
        drop(state);
        self.maybe_cleanup(now);
        self.create_session(user, now)
    }

    pub fn logout(&self, token: &str) -> anyhow::Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("认证库锁被占用"))?;
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            params![token_sha256(token)],
        )?;
        Ok(())
    }

    /// 清理过期会话，并限制每个账号的有效会话数量。只操作 sessions 表，
    /// 不删除 users、不触碰任何监控记录。
    pub fn cleanup_sessions(&self, now: i64) -> anyhow::Result<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("认证库锁被占用"))?;
        let tx = conn.unchecked_transaction()?;
        let expired = tx.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now])?;
        let mut excess = 0usize;
        let usernames: Vec<String> = {
            let mut stmt = tx.prepare("SELECT DISTINCT username FROM sessions")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for username in usernames {
            excess += tx.execute(
                "DELETE FROM sessions WHERE username = ?1 AND token_hash NOT IN \
                 (SELECT token_hash FROM sessions WHERE username = ?1 \
                  ORDER BY last_seen_at DESC, created_at DESC LIMIT ?2)",
                params![username, MAX_SESSIONS_PER_USER as i64],
            )?;
        }
        tx.commit()?;
        let total = expired + excess;
        if total > 0 {
            let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                r.get::<_, i64>(0)
            });
        }
        // 释放认证库连接后再清理内存门闩：避免持 conn 锁 -> 取门闩锁，
        // 与 login 持门闩锁 -> 取 conn 锁形成 ABBA 死锁。
        drop(conn);
        self.last_cleanup.store(now, Ordering::Relaxed);
        self.cleanup_failures();
        Ok(total)
    }

    fn maybe_cleanup(&self, now: i64) {
        let last = self.last_cleanup.load(Ordering::Relaxed);
        if now - last >= CLEANUP_INTERVAL_MS {
            if let Err(err) = self.cleanup_sessions(now) {
                tracing::warn!("登录会话清理失败: {err}");
            }
            self.cleanup_failures();
        }
    }

    fn create_session(&self, username: &str, now: i64) -> Result<Session, AuthError> {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        let token = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let hash = token_sha256(&token);
        let expires_at = now + SESSION_TTL_MS;
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("认证库锁被占用"))?;
        conn.execute(
            "INSERT INTO sessions (token_hash, username, created_at, last_seen_at, expires_at) \
             VALUES (?1, ?2, ?3, ?3, ?4)",
            params![hash, username, now, expires_at],
        )?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE username = ?1",
            params![username],
            |row| row.get(0),
        )?;
        drop(conn);
        if count > MAX_SESSIONS_PER_USER as i64 {
            self.cleanup_sessions(now)?;
        }
        Ok(Session { token, expires_at })
    }
}

fn validate_credentials(username: &str, password: &str) -> Result<(), String> {
    let user = username.trim();
    if user.len() < 3 || user.len() > 32 {
        return Err("账号长度需为 3~32 个字符".into());
    }
    if !user
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("账号只能包含字母、数字、下划线、连字符和点".into());
    }
    if password.len() < MIN_PASSWORD_LEN || password.len() > MAX_PASSWORD_LEN {
        return Err(format!(
            "密码长度需为 {MIN_PASSWORD_LEN}~{MAX_PASSWORD_LEN} 个字符"
        ));
    }
    Ok(())
}

fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| anyhow::anyhow!("密码哈希失败: {err}"))?
        .to_string())
}

fn verify_password(password: &str, phc: &str) -> anyhow::Result<bool> {
    let parsed =
        PasswordHash::new(phc).map_err(|err| anyhow::anyhow!("密码哈希格式错误: {err}"))?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// 写出首装引导令牌：Unix 下强制 0600，避免同机其它用户读取后抢注管理员。
fn write_protected_token(path: &Path, token: &str) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(token.as_bytes())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, token.as_bytes())?;
        Ok(())
    }
}

fn token_sha256(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(text) = value.to_str() else { continue };
        for part in text.split(';') {
            let part = part.trim();
            if let Some((name, token)) = part.split_once('=')
                && name.trim() == COOKIE_NAME
                && token.len() == 64
                && token.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Some(token.to_string());
            }
        }
    }
    None
}

pub fn cookie_header(session: &Session) -> String {
    let max_age = ((session.expires_at - now_ms()) / 1000).max(1);
    format!(
        "{COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}",
        session.token
    )
}

pub fn clear_cookie_header() -> String {
    format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn temp_auth(tag: &str) -> (Auth, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("lan-watch-auth-{}-{tag}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        (Auth::open_for_test(&path).unwrap(), path)
    }

    fn cookie_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{COOKIE_NAME}={token}")).unwrap(),
        );
        headers
    }

    #[test]
    fn setup_hashes_password_and_persists_session() {
        let (auth, path) = temp_auth("setup");
        assert!(auth.needs_setup().unwrap());
        let session = auth.setup("admin", "StrongPass123!").unwrap();
        assert!(!auth.needs_setup().unwrap());
        assert_eq!(session.token.len(), 64);
        let status = auth.status(&cookie_headers(&session.token)).unwrap();
        assert!(status.authenticated);
        assert_eq!(status.username.as_deref(), Some("admin"));
        // 明文密码不得落库
        let conn = Connection::open(&path).unwrap();
        let hash: String = conn
            .query_row("SELECT password_hash FROM users", [], |r| r.get(0))
            .unwrap();
        assert!(hash.starts_with("$argon2"));
        assert!(!hash.contains("StrongPass123!"));
        // 二次创建必须被拒绝
        assert!(matches!(
            auth.setup("other", "AnotherPass123!"),
            Err(AuthError::Conflict(_))
        ));
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn sessions_survive_reopen() {
        let (auth, path) = temp_auth("reopen");
        let session = auth.setup("admin", "StrongPass123!").unwrap();
        drop(auth);
        let reopened = Auth::open_for_test(&path).unwrap();
        assert!(
            reopened
                .status(&cookie_headers(&session.token))
                .unwrap()
                .authenticated,
            "重启后有效会话不得被启动清理误删"
        );
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn login_failure_and_session_cleanup_preserve_users() {
        let (auth, path) = temp_auth("cleanup");
        let session = auth.setup("admin", "StrongPass123!").unwrap();
        assert!(matches!(
            auth.login("admin", "wrong-password"),
            Err(AuthError::Unauthorized(_))
        ));
        assert!(matches!(
            auth.login("nobody", "StrongPass123!"),
            Err(AuthError::Unauthorized(_))
        ));
        assert!(auth.login("admin", "StrongPass123!").is_ok());

        let now = now_ms();
        let conn = auth.conn.lock().unwrap();
        conn.execute("UPDATE sessions SET expires_at = ?1", params![now - 1000])
            .unwrap();
        drop(conn);
        assert_eq!(auth.cleanup_sessions(now).unwrap(), 2);
        assert!(
            !auth
                .status(&cookie_headers(&session.token))
                .unwrap()
                .authenticated
        );
        assert!(!auth.needs_setup().unwrap(), "清理会话不能删除用户");
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn login_locks_out_after_repeated_failures() {
        let (auth, path) = temp_auth("lockout");
        auth.setup("admin", "StrongPass123!").unwrap();
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(matches!(
                auth.login("admin", "wrong-password"),
                Err(AuthError::Unauthorized(_))
            ));
        }
        // 锁定期内即使密码正确也拒绝（不做 Argon2 校验）
        assert!(matches!(
            auth.login("admin", "StrongPass123!"),
            Err(AuthError::Unauthorized(msg)) if msg.contains("频繁")
        ));
        // 锁定窗口过后可正常登录，且成功登录会清除失败计数
        {
            let failures = auth.failures.lock().unwrap();
            for gate in failures.values() {
                let mut state = gate.lock().unwrap();
                state.last_failure = Some(Instant::now() - LOGIN_LOCKOUT - Duration::from_secs(1));
            }
        }
        assert!(auth.login("admin", "StrongPass123!").is_ok());
        assert!(
            auth.failures
                .lock()
                .unwrap()
                .values()
                .all(|g| g.lock().unwrap().failures == 0)
        );
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn concurrent_successful_logins_do_not_deadlock() {
        let (auth, path) = temp_auth("conc_login");
        auth.setup("admin", "StrongPass123!").unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(12));
        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..12 {
            let auth = auth.clone();
            let barrier = barrier.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                barrier.wait();
                let _ = tx.send(auth.login("admin", "StrongPass123!").is_ok());
            });
        }
        for _ in 0..12 {
            let ok = rx
                .recv_timeout(Duration::from_secs(15))
                .expect("并发登录不得因门闩锁序倒置而死锁");
            assert!(ok);
        }
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn public_setup_requires_bootstrap_token() {
        let path = std::env::temp_dir().join(format!("lan-watch-token-{}.db", std::process::id()));
        let token_path = path.with_extension("setup.token");
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
        let _ = std::fs::remove_file(&token_path);
        let auth = Auth::open(&path, true).unwrap();
        assert!(auth.setup_token_required());
        let token = std::fs::read_to_string(&token_path).unwrap();
        assert_eq!(token.len(), 64);
        // 无令牌或错误令牌均不得抢注管理员
        assert!(matches!(
            auth.setup_with_token("admin", "StrongPass123!", None),
            Err(AuthError::Unauthorized(_))
        ));
        assert!(matches!(
            auth.setup_with_token("admin", "StrongPass123!", Some(&"0".repeat(64))),
            Err(AuthError::Unauthorized(_))
        ));
        assert!(auth.needs_setup().unwrap());
        let session = auth
            .setup_with_token("admin", "StrongPass123!", Some(&token))
            .unwrap();
        assert!(!auth.setup_token_required());
        assert!(!token_path.exists());
        assert!(
            auth.status(&cookie_headers(&session.token))
                .unwrap()
                .authenticated
        );
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
        let _ = std::fs::remove_file(&token_path);
    }

    #[test]
    fn credential_validation_rejects_weak_values() {
        let (auth, path) = temp_auth("validate");
        assert!(matches!(
            auth.setup("a", "StrongPass123!"),
            Err(AuthError::Invalid(_))
        ));
        assert!(matches!(
            auth.setup("admin", "short"),
            Err(AuthError::Invalid(_))
        ));
        assert!(matches!(
            auth.setup("bad user!", "StrongPass123!"),
            Err(AuthError::Invalid(_))
        ));
        assert!(auth.needs_setup().unwrap());
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn login_bounds_input_and_serializes_concurrent_lockout() {
        let (auth, path) = temp_auth("concurrent_lockout");
        auth.setup("admin", "StrongPass123!").unwrap();
        assert!(matches!(
            auth.login(&"x".repeat(2_000_000), "whatever"),
            Err(AuthError::Invalid(_))
        ));
        assert!(matches!(
            auth.login("admin", &"y".repeat(300)),
            Err(AuthError::Invalid(_))
        ));
        // 并发 12 次错误口令不得以 TOCTOU 绕过 5 次/分钟锁定。
        let handles: Vec<_> = (0..12)
            .map(|_| {
                let auth = auth.clone();
                std::thread::spawn(move || auth.login("admin", "WrongPass123!").is_err())
            })
            .collect();
        assert!(handles.into_iter().all(|h| h.join().unwrap()));
        let locked = auth.login("admin", "StrongPass123!");
        assert!(matches!(locked, Err(AuthError::Unauthorized(msg)) if msg.contains("频繁")));
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}
