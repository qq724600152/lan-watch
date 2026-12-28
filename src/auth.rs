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

struct HashLimiter {
    active: Mutex<usize>,
    ready: std::sync::Condvar,
}

struct HashPermit(Arc<HashLimiter>);

impl Drop for HashPermit {
    fn drop(&mut self) {
        if let Ok(mut active) = self.0.active.lock() {
            *active = active.saturating_sub(1);
            self.0.ready.notify_one();
        }
    }
}

impl HashLimiter {
    fn acquire(self: &Arc<Self>) -> HashPermit {
        let mut active = self.active.lock().unwrap_or_else(|err| err.into_inner());
        while *active >= MAX_CONCURRENT_HASHES {
            active = self
                .ready
                .wait(active)
                .unwrap_or_else(|err| err.into_inner());
        }
        *active += 1;
        HashPermit(self.clone())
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
    last_wall_ms: Arc<AtomicI64>,
    /// 登录失败计数（仅内存，不落库）：账号 -> 单账号门闩；条目数有上限。
    failures: Arc<Mutex<HashMap<String, Arc<Mutex<LoginGate>>>>>,
    hash_gate: Arc<HashLimiter>,
}

impl Auth {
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
        let auth = Self {
            conn: Arc::new(Mutex::new(conn)),
            dummy_hash,
            last_cleanup: Arc::new(AtomicI64::new(0)),
            last_ts: Arc::new(AtomicI64::new(max_session_ts)),
            last_wall_ms: Arc::new(AtomicI64::new(now_ms())),
            failures: Arc::new(Mutex::new(HashMap::new())),
            hash_gate: Arc::new(HashLimiter {
                active: Mutex::new(0),
                ready: std::sync::Condvar::new(),
            }),
        };
        let now = auth.now_monotonic();
        auth.cleanup_sessions(now)?;
        Ok(auth)
    }

    /// 会话时间戳单调递增且限制前跳步长，避免系统校时让会话失效或异常延期。
    pub fn now_monotonic(&self) -> i64 {
        let prev_wall = self.last_wall_ms.fetch_max(now_ms(), Ordering::SeqCst);
        let ceiling = prev_wall.saturating_add(MAX_CLOCK_STEP_MS);
        let bounded = now_ms().min(ceiling);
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
    pub fn setup(&self, username: &str, password: &str) -> Result<Session, AuthError> {
        validate_credentials(username, password).map_err(AuthError::Invalid)?;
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
        let _permit = self.hash_gate.acquire();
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
        self.create_session(username.trim(), now)
    }

    /// 取单账号门闩；失败表有条目上限，先清理过期项，仍超限时拒绝新账号以约束内存。
    fn gate_for(&self, user: &str) -> Result<Arc<Mutex<LoginGate>>, AuthError> {
        let mut failures = self
            .failures
            .lock()
            .map_err(|_| anyhow::anyhow!("登录失败计数锁被占用"))?;
        if let Some(gate) = failures.get(user) {
            return Ok(gate.clone());
        }
        failures.retain(|_, gate| {
            gate.lock()
                .map(|g| {
                    g.failures == 0
                        || g.last_failure
                            .is_some_and(|at| at.elapsed() < LOGIN_LOCKOUT)
                })
                .unwrap_or(false)
        });
        if failures.len() >= MAX_FAILURE_GATES {
            return Err(AuthError::Unauthorized(
                "登录尝试过于频繁，请稍后再试".into(),
            ));
        }
        let gate = Arc::new(Mutex::new(LoginGate::default()));
        failures.insert(user.to_string(), gate.clone());
        Ok(gate)
    }

    fn cleanup_failures(&self) {
        if let Ok(mut failures) = self.failures.lock() {
            failures.retain(|_, gate| {
                gate.lock()
                    .map(|g| {
                        g.failures == 0
                            || g.last_failure
                                .is_some_and(|at| at.elapsed() < LOGIN_LOCKOUT)
                    })
                    .unwrap_or(false)
            });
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
            let _permit = self.hash_gate.acquire();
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
        (Auth::open(&path).unwrap(), path)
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
        let reopened = Auth::open(&path).unwrap();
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
