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
use std::time::{SystemTime, UNIX_EPOCH};

pub const COOKIE_NAME: &str = "lw_session";
/// 会话空闲 30 天后失效；每次访问会滑动续期。
pub const SESSION_TTL_MS: i64 = 30 * 86_400_000;
/// 单账号最多保留的有效会话数，防止长期积累。
pub const MAX_SESSIONS_PER_USER: usize = 10;
/// 会话清理最短间隔（1 分钟），避免每次请求都写库。
const CLEANUP_INTERVAL_MS: i64 = 60_000;
const MIN_PASSWORD_LEN: usize = 8;
const MAX_PASSWORD_LEN: usize = 256;
/// 单个账号连续登录失败达到该次数后，锁定 LOGIN_LOCKOUT_MS。
const MAX_LOGIN_FAILURES: u32 = 5;
/// 登录失败锁定时长（毫秒）。
const LOGIN_LOCKOUT_MS: i64 = 60_000;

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

/// 账号与会话存储。与监控库分开存放，初始化/登录/清理均不触碰监控记录。
#[derive(Clone)]
pub struct Auth {
    conn: Arc<Mutex<Connection>>,
    dummy_hash: String,
    last_cleanup: Arc<AtomicI64>,
    /// 登录失败计数（仅内存，不落库）：账号 -> (连续失败次数, 最近失败时间)。
    failures: Arc<Mutex<HashMap<String, (u32, i64)>>>,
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
        let auth = Self {
            conn: Arc::new(Mutex::new(conn)),
            dummy_hash,
            last_cleanup: Arc::new(AtomicI64::new(0)),
            failures: Arc::new(Mutex::new(HashMap::new())),
        };
        auth.cleanup_sessions(now_ms())?;
        Ok(auth)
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
        let now = now_ms();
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
        // 滑动续期：每分钟最多刷新一次，避免高频请求反复写库。
        if now - last_seen_at >= CLEANUP_INTERVAL_MS {
            let new_expires = now + SESSION_TTL_MS;
            conn.execute(
                "UPDATE sessions SET last_seen_at = ?2, expires_at = ?3 WHERE token_hash = ?1",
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
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("认证库锁被占用"))?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))?;
        if count > 0 {
            return Err(AuthError::Invalid("管理员账号已存在，请直接登录".into()));
        }
        let hash = hash_password(password)?;
        let now = now_ms();
        conn.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?1, ?2, ?3)",
            params![username.trim(), hash, now],
        )?;
        drop(conn);
        self.create_session(username.trim(), now)
    }

    pub fn login(&self, username: &str, password: &str) -> Result<Session, AuthError> {
        let user = username.trim();
        let now = now_ms();
        // 失败限速：连续失败达上限后锁定一段时间，在线暴力破解时
        // 每账号最多每分钟尝试 5 次（锁定期间不做 Argon2 校验）。
        {
            let failures = self
                .failures
                .lock()
                .map_err(|_| anyhow::anyhow!("登录失败计数锁被占用"))?;
            if let Some((count, last)) = failures.get(user)
                && *count >= MAX_LOGIN_FAILURES
                && now - last < LOGIN_LOCKOUT_MS
            {
                return Err(AuthError::Unauthorized(
                    "登录尝试过于频繁，请 1 分钟后再试".into(),
                ));
            }
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("认证库锁被占用"))?;
        let stored: Option<String> = conn
            .query_row(
                "SELECT password_hash FROM users WHERE username = ?1",
                params![user],
                |row| row.get(0),
            )
            .optional()?;
        let hash = stored.as_deref().unwrap_or(&self.dummy_hash);
        let ok = verify_password(password, hash)?;
        drop(conn);
        if !ok || stored.is_none() {
            let mut failures = self
                .failures
                .lock()
                .map_err(|_| anyhow::anyhow!("登录失败计数锁被占用"))?;
            let entry = failures.entry(user.to_string()).or_insert((0, now));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = now;
            return Err(AuthError::Unauthorized("账号或密码错误".into()));
        }
        // 登录成功即清除该账号的失败计数。
        if let Ok(mut failures) = self.failures.lock() {
            failures.remove(user);
        }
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
        Ok(total)
    }

    fn maybe_cleanup(&self, now: i64) {
        let last = self.last_cleanup.load(Ordering::Relaxed);
        if now - last >= CLEANUP_INTERVAL_MS {
            if let Err(err) = self.cleanup_sessions(now) {
                tracing::warn!("登录会话清理失败: {err}");
            }
            // 顺带清理已过锁定窗口的失败计数，避免内存里长期残留。
            if let Ok(mut failures) = self.failures.lock() {
                failures.retain(|_, (_, last_at)| now - *last_at < LOGIN_LOCKOUT_MS);
            }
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
            Err(AuthError::Invalid(_))
        ));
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
            let mut failures = auth.failures.lock().unwrap();
            for (_, last) in failures.values_mut() {
                *last -= LOGIN_LOCKOUT_MS + 1;
            }
        }
        assert!(auth.login("admin", "StrongPass123!").is_ok());
        assert!(auth.failures.lock().unwrap().is_empty());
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
}
