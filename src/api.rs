use crate::auth::{self, Auth, AuthError, AuthStatus};
use crate::config::{Config, ConfigPatch};
use crate::monitor::{Monitor, Snapshot, WsMessage};
use crate::store::EventDto;
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State, WebSocketUpgrade};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;

#[derive(Clone)]
pub struct AppState {
    pub monitor: Arc<Monitor>,
    pub auth: Arc<Auth>,
    pub config_path: Arc<PathBuf>,
    /// 命令行临时覆盖的字段，Web 保存时不得写回 config.toml。
    pub cli_overrides: Arc<Vec<&'static str>>,
    /// 并发 WebSocket 连接上限，防止已登录会话恶意开连耗尽 FD/内存。
    pub ws_gate: Arc<tokio::sync::Semaphore>,
}

#[derive(Debug, Deserialize)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    pub setup_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct EventQuery {
    pub limit: Option<usize>,
    pub hours: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct UsageQuery {
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct OccupancyQuery {
    pub subnet: Option<String>,
    pub hours: Option<u32>,
    /// 优先使用：时间范围（分钟），支持 5 分钟到 7 天。
    pub minutes: Option<u32>,
    pub bucket: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct LabelPayload {
    pub ip: String,
    pub mac: Option<String>,
    pub note: Option<String>,
    pub status: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BatchLabelPayload {
    pub action: String,
    pub ips: Vec<String>,
    pub status: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AccessQuery {
    /// 接入类型判定窗口（分钟），支持 30 / 60 / 1440 / 10080，省略时用配置窗口。
    pub minutes: Option<u32>,
    /// 可选 CIDR 域过滤，与其他看板面板保持同一口径。
    pub subnet: Option<String>,
}

type ApiResult<T> = Result<T, ApiError>;

struct ApiError {
    status: StatusCode,
    message: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        // 内部错误只写日志，不把数据库路径等细节回显给未鉴权的 HTTP 客户端。
        tracing::error!("请求处理失败: {err:#}");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "内部错误，请查看服务日志".into(),
        }
    }
}

fn bad_request(message: impl Into<String>) -> ApiError {
    ApiError {
        status: StatusCode::BAD_REQUEST,
        message: message.into(),
    }
}

pub fn router(state: AppState) -> Router {
    let public_api = Router::new()
        .route("/auth/me", get(auth_me))
        .route("/setup", post(setup))
        .route("/login", post(login))
        .route("/logout", post(logout));

    let api = Router::new()
        .route("/snapshot", get(snapshot))
        .route("/devices", get(devices))
        .route("/events", get(events))
        .route("/devices/{ip}/history", get(device_history))
        .route("/devices/{ip}/usage", get(device_usage))
        .route("/config", put(update_config))
        .route("/scan", get(trigger_scan))
        .route("/occupancy", get(occupancy))
        .route("/access", get(access_classification))
        .route("/labels", get(list_labels).put(upsert_label))
        .route("/labels/batch", post(batch_labels))
        .route("/labels/{ip}", delete(delete_label))
        .route("/audit", get(audit))
        .route("/export/devices", get(export_devices))
        .route("/export/audit", get(export_audit))
        .route("/certs", get(list_certs).put(replace_certs))
        .route("/certs/check", post(check_certs));

    let guarded = Router::new()
        .nest("/api", public_api.merge(api))
        .route("/ws", get(ws_handler))
        .layer(from_fn_with_state(state.clone(), auth_and_csrf_guard));

    Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/style.css", get(style_css))
        .route("/echarts.min.js", get(echarts_js))
        .route("/wall", get(wall_html))
        .route("/wall.js", get(wall_js))
        .route("/wall.css", get(wall_css))
        .route("/labels.js", get(labels_js))
        .route("/labels.css", get(labels_css))
        .route("/audit.js", get(audit_js))
        .route("/audit.css", get(audit_css))
        .route("/certs", get(cert_page))
        .route("/cert.js", get(cert_js))
        .route("/cert.css", get(cert_css))
        .merge(guarded)
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(from_fn(security_headers))
        .with_state(state)
}

/// 基础安全响应头：禁止被嵌入 iframe、禁止 MIME 嗅探、限制 Referrer。
async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        header::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        header::HeaderValue::from_static("same-origin"),
    );
    // 前端全部为外链静态资源、无内联脚本/样式；收紧 CSP 作为 XSS 纵深防御。
    headers.insert(
        header::HeaderName::from_static("content-security-policy"),
        header::HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self'; \
             img-src 'self' data:; connect-src 'self' ws: wss:; \
             base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    response
}

fn auth_error(err: AuthError) -> ApiError {
    match err {
        AuthError::Invalid(msg) => bad_request(msg),
        AuthError::Unauthorized(msg) => ApiError {
            status: StatusCode::UNAUTHORIZED,
            message: msg,
        },
        AuthError::Conflict(msg) => ApiError {
            status: StatusCode::CONFLICT,
            message: msg,
        },
        AuthError::Busy(msg) => ApiError {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: msg,
        },
        AuthError::Internal(err) => ApiError::from(err),
    }
}

fn same_origin_authority(value: &str, host: &str) -> bool {
    let authority = value
        .split("://")
        .nth(1)
        .unwrap_or(value)
        .split('/')
        .next()
        .unwrap_or("");
    authority.eq_ignore_ascii_case(host)
}

/// CSRF 纵深防御：浏览器写请求必带 Origin / Referer / Sec-Fetch-Site 之一，
/// 三者全缺且 User-Agent 为浏览器时拒绝（覆盖代理剥离来源头的场景）；
/// 命令行 curl 等非浏览器客户端（无浏览器 UA）继续放行。
fn csrf_ok(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && site == "cross-site"
    {
        return false;
    }
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        return same_origin_authority(origin, host);
    }
    if let Some(referer) = headers.get(header::REFERER).and_then(|v| v.to_str().ok()) {
        return same_origin_authority(referer, host);
    }
    let browser_ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ua| ua.contains("Mozilla/"));
    !browser_ua
}

/// 除静态页面与认证入口外，所有 API 与 WebSocket 均需有效会话 Cookie；
/// 对写操作及触发扫描的 GET 做同源校验，防止跨站请求伪造。
async fn auth_and_csrf_guard(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let path = request.uri().path();
    let method = request.method();
    let public = matches!(path, "/api/auth/me" | "/api/setup" | "/api/login");
    if !public
        && state
            .auth
            .authenticate(request.headers())
            .map_err(ApiError::from)?
            .is_none()
    {
        return Err(ApiError {
            status: StatusCode::UNAUTHORIZED,
            message: "未登录或会话已过期".into(),
        });
    }
    if ((*method != Method::GET && *method != Method::HEAD && *method != Method::OPTIONS)
        || path == "/api/scan")
        && !csrf_ok(request.headers())
    {
        return Err(ApiError {
            status: StatusCode::FORBIDDEN,
            message: "跨站请求被拒绝".into(),
        });
    }
    Ok(next.run(request).await)
}

async fn auth_me(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<AuthStatus>> {
    Ok(Json(state.auth.status(&headers).map_err(ApiError::from)?))
}

async fn setup(
    State(state): State<AppState>,
    Json(body): Json<Credentials>,
) -> ApiResult<(StatusCode, [(header::HeaderName, String); 1], Json<Value>)> {
    // Argon2 与门闩等待放到 blocking 池，避免打满 Tokio worker 导致全站无响应。
    let auth = state.auth.clone();
    let username = body.username.clone();
    let password = body.password.clone();
    let setup_token = body.setup_token.clone();
    let session = tokio::task::spawn_blocking(move || {
        auth.setup_with_token(&username, &password, setup_token.as_deref())
    })
    .await
    .map_err(|err| anyhow::anyhow!("首装任务异常: {err}"))?
    .map_err(auth_error)?;
    Ok((
        StatusCode::CREATED,
        [(header::SET_COOKIE, auth::cookie_header(&session))],
        Json(json!({ "ok": true, "username": body.username.trim() })),
    ))
}

async fn login(
    State(state): State<AppState>,
    Json(body): Json<Credentials>,
) -> ApiResult<([(header::HeaderName, String); 1], Json<Value>)> {
    let auth = state.auth.clone();
    let username = body.username.clone();
    let password = body.password.clone();
    let session = tokio::task::spawn_blocking(move || auth.login(&username, &password))
        .await
        .map_err(|err| anyhow::anyhow!("登录任务异常: {err}"))?
        .map_err(auth_error)?;
    Ok((
        [(header::SET_COOKIE, auth::cookie_header(&session))],
        Json(json!({ "ok": true, "username": body.username.trim() })),
    ))
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<([(header::HeaderName, String); 1], Json<Value>)> {
    if let Some(token) = auth::cookie_token(&headers) {
        let auth = state.auth.clone();
        tokio::task::spawn_blocking(move || auth.logout(&token))
            .await
            .map_err(|err| anyhow::anyhow!("注销任务异常: {err}"))?
            .map_err(ApiError::from)?;
    }
    Ok((
        [(header::SET_COOKIE, auth::clear_cookie_header())],
        Json(json!({ "ok": true })),
    ))
}

async fn index() -> Response {
    html(include_str!("../web/index.html"))
}

async fn app_js() -> Response {
    js(include_str!("../web/app.js"))
}

async fn labels_js() -> Response {
    js(include_str!("../web/labels.js"))
}

async fn audit_js() -> Response {
    js(include_str!("../web/audit.js"))
}

async fn cert_page() -> Response {
    html(include_str!("../web/certs.html"))
}

async fn cert_js() -> Response {
    js(include_str!("../web/cert.js"))
}

async fn cert_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        include_str!("../web/cert.css"),
    )
        .into_response()
}

async fn audit_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        include_str!("../web/audit.css"),
    )
        .into_response()
}

async fn labels_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        include_str!("../web/labels.css"),
    )
        .into_response()
}

async fn style_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        include_str!("../web/style.css"),
    )
        .into_response()
}

async fn echarts_js() -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        include_str!("../web/echarts.min.js"),
    )
        .into_response()
}

async fn wall_html() -> Response {
    html(include_str!("../web/wall.html"))
}

async fn wall_js() -> Response {
    js(include_str!("../web/wall.js"))
}

async fn wall_css() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        include_str!("../web/wall.css"),
    )
        .into_response()
}

fn html(body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

fn js(body: &'static str) -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

async fn snapshot(State(state): State<AppState>) -> ApiResult<Json<Snapshot>> {
    Ok(Json(state.monitor.snapshot().await?))
}

async fn devices(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let store = state.monitor.store.clone();
    let devices = tokio::task::spawn_blocking(move || store.list_devices())
        .await
        .map_err(|err| anyhow::anyhow!("设备列表查询任务失败: {err}"))??;
    Ok(Json(json!({ "devices": devices })))
}

async fn events(
    State(state): State<AppState>,
    Query(query): Query<EventQuery>,
) -> ApiResult<Json<Value>> {
    let limit = query.limit.unwrap_or(200).clamp(1, 10_000);
    let hours = query.hours.unwrap_or(24).clamp(1, 24 * 365);
    let store = state.monitor.store.clone();
    let rows: Vec<EventDto> = tokio::task::spawn_blocking(move || {
        store.events(limit, store.now_monotonic() - hours as i64 * 3_600_000)
    })
    .await
    .map_err(|err| anyhow::anyhow!("事件查询任务失败: {err}"))??;
    Ok(Json(json!({ "events": rows })))
}

async fn device_history(
    State(state): State<AppState>,
    Path(ip): Path<String>,
    Query(query): Query<EventQuery>,
) -> ApiResult<Json<Value>> {
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err(bad_request("非法 IP 地址"));
    }
    let limit = query.limit.unwrap_or(500).clamp(1, 10_000);
    let store = state.monitor.store.clone();
    let ip_for_query = ip.clone();
    let rows = tokio::task::spawn_blocking(move || store.device_events(&ip_for_query, limit))
        .await
        .map_err(|err| anyhow::anyhow!("设备历史查询任务失败: {err}"))??;
    Ok(Json(json!({ "ip": ip, "events": rows })))
}

async fn device_usage(
    State(state): State<AppState>,
    Path(ip): Path<String>,
    Query(query): Query<UsageQuery>,
) -> ApiResult<Json<Value>> {
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err(bad_request("非法 IP 地址"));
    }
    let limit = query.limit.unwrap_or(200).clamp(1, 2000);
    let store = state.monitor.store.clone();
    let ip_for_query = ip.clone();
    let rows = tokio::task::spawn_blocking(move || store.device_usage(&ip_for_query, limit))
        .await
        .map_err(|err| anyhow::anyhow!("设备使用区间查询任务失败: {err}"))??;
    Ok(Json(json!({ "ip": ip, "usage": rows })))
}

async fn update_config(
    State(state): State<AppState>,
    Json(patch): Json<ConfigPatch>,
) -> ApiResult<Json<Value>> {
    if let Some(subnets) = &patch.subnets {
        for subnet in subnets {
            if subnet.trim().parse::<ipnet::IpNet>().is_err() {
                return Err(bad_request(format!("非法网段: {subnet}")));
            }
        }
    }
    patch
        .validate_bounds()
        .map_err(|err| bad_request(err.to_string()))?;
    let file_patch = patch.clone();
    let retention_changed = patch.history_retention_days.is_some();
    let mut cfg = state.monitor.config.write().await;
    // 先在副本上应用并校验，全部通过后才提交运行时并落盘。
    // 否则校验失败（如 enable_icmp/enable_tcp 同时为 false）时，
    // 运行时配置已被污染，下一轮扫描会把全网设备误判离线。
    let mut next = cfg.clone();
    patch.apply(&mut next);
    next.validate()
        .map_err(|err| bad_request(err.to_string()))?;
    Config::save_patch_filtered(&state.config_path, &next, &file_patch, &state.cli_overrides)?;
    *cfg = next;
    let retention = cfg.history_retention_days;
    drop(cfg);

    // 保留期是用户明确要求"实时清理"的参数：修改后立即执行，不等下一轮 60 周期。
    let prune_result = if retention_changed {
        match state.monitor.prune_now().await {
            Ok(stats) => format!(
                "，已按 {} 天立即清理：事件 {} 条 / 设备 {} 台 / 使用区间 {} 段",
                retention, stats.events, stats.devices, stats.usage
            ),
            Err(err) => {
                tracing::warn!("配置更新后立即清理失败: {err}");
                "，立即清理失败，请查看服务日志".to_string()
            }
        }
    } else {
        String::new()
    };

    // 参数保存后立即触发一轮扫描，不等当前扫描间隔结束；前端会收到 WS 新快照。
    state.monitor.trigger_scan();
    let snapshot = state.monitor.snapshot().await;
    match snapshot {
        Ok(data) => {
            let _ = state.monitor.tx.send(WsMessage::Snapshot {
                data: Box::new(data),
            });
        }
        Err(err) => tracing::warn!("更新配置后推送快照失败: {err}"),
    }
    Ok(Json(json!({
        "ok": true,
        "message": format!("配置已保存并即时生效，已立即触发扫描{prune_result}"),
    })))
}

async fn trigger_scan(State(state): State<AppState>) -> Json<Value> {
    state.monitor.trigger_scan();
    Json(json!({ "ok": true, "message": "已触发扫描" }))
}

async fn occupancy(
    State(state): State<AppState>,
    Query(query): Query<OccupancyQuery>,
) -> ApiResult<Json<crate::store::OccupancyDto>> {
    let subnet = query
        .subnet
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(domain) = subnet
        && domain != crate::store::UNCLASSIFIED_DOMAIN
        && domain.parse::<ipnet::IpNet>().is_err()
    {
        return Err(bad_request(format!("非法网段: {domain}")));
    }
    let cfg = state.monitor.config.read().await.clone();
    let span_secs = match query.minutes {
        Some(minutes) => minutes.clamp(5, 10_080) * 60,
        None => query.hours.unwrap_or(24).clamp(1, 720) * 3600,
    };
    let bucket = query.bucket.unwrap_or(1800);
    let subnet = subnet.map(str::to_string);
    let store = state.monitor.store.clone();
    // 同步 SQLite 窗口读取放进 blocking 池，且不持有 config 读锁，避免阻塞配置热更新。
    let data = tokio::task::spawn_blocking(move || {
        store.occupancy_for_domain(
            subnet.as_deref(),
            &cfg.subnets,
            span_secs,
            bucket,
            cfg.history_retention_days,
        )
    })
    .await
    .map_err(|err| anyhow::anyhow!("占用图查询任务失败: {err}"))??;
    Ok(Json(data))
}

async fn access_classification(
    State(state): State<AppState>,
    Query(query): Query<AccessQuery>,
) -> ApiResult<Json<crate::store::AccessDto>> {
    let cfg = state.monitor.config.read().await.clone();
    let mut thresholds = crate::store::AccessThresholds::from_config(&cfg);
    if let Some(minutes) = query.minutes {
        thresholds.window_minutes = minutes
            .clamp(30, 10_080)
            .min(cfg.history_retention_days * 1440);
    }
    let subnet = query
        .subnet
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(domain) = subnet
        && domain != crate::store::UNCLASSIFIED_DOMAIN
        && domain.parse::<ipnet::IpNet>().is_err()
    {
        return Err(bad_request(format!("非法网段: {domain}")));
    }
    let subnet = subnet.map(str::to_string);
    let store = state.monitor.store.clone();
    let data = tokio::task::spawn_blocking(move || {
        store.access_classification_for_domain(
            store.now_monotonic(),
            &thresholds,
            subnet.as_deref(),
            &cfg.subnets,
        )
    })
    .await
    .map_err(|err| anyhow::anyhow!("接入分类查询任务失败: {err}"))??;
    Ok(Json(data))
}

fn normalize_mac(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let text = raw.unwrap_or("").trim().replace('-', ":");
    if text.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 6
        || !parts
            .iter()
            .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(bad_request("MAC 格式应为 AA:BB:CC:DD:EE:FF"));
    }
    Ok(Some(text.to_uppercase()))
}

async fn list_labels(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let store = state.monitor.store.clone();
    let items = tokio::task::spawn_blocking(move || store.list_label_status())
        .await
        .map_err(|err| anyhow::anyhow!("读取 IP 备注任务失败: {err}"))??;
    Ok(Json(json!({ "items": items })))
}

async fn upsert_label(
    State(state): State<AppState>,
    Json(payload): Json<LabelPayload>,
) -> ApiResult<Json<Value>> {
    let ip = payload.ip.trim();
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err(bad_request(format!("非法 IP 地址: {ip}")));
    }
    let mac = normalize_mac(payload.mac.as_deref())?;
    let note = payload.note.unwrap_or_default().trim().to_string();
    let status = payload
        .status
        .as_deref()
        .map(crate::store::Store::normalize_status);
    if note.chars().count() > 64 || note.chars().any(|c| c.is_control()) {
        return Err(bad_request("备注需不超过 64 个字符且不含控制字符"));
    }
    if mac.is_none() && note.is_empty() && status.is_none() {
        return Err(bad_request("请至少填写 MAC、备注或规划状态之一"));
    }
    let store = state.monitor.store.clone();
    let ip = ip.to_string();
    tokio::task::spawn_blocking(move || store.upsert_label(&ip, mac.as_deref(), &note, status))
        .await
        .map_err(|err| anyhow::anyhow!("保存 IP 备注任务失败: {err}"))??;
    state.monitor.trigger_scan();
    Ok(Json(
        json!({ "ok": true, "message": "IP 规划与备注已保存" }),
    ))
}

async fn delete_label(
    State(state): State<AppState>,
    Path(ip): Path<String>,
) -> ApiResult<Json<Value>> {
    let ip = ip.trim();
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err(bad_request(format!("非法 IP 地址: {ip}")));
    }
    let store = state.monitor.store.clone();
    let ip = ip.to_string();
    tokio::task::spawn_blocking(move || store.delete_label(&ip))
        .await
        .map_err(|err| anyhow::anyhow!("删除 IP 备注任务失败: {err}"))??;
    state.monitor.trigger_scan();
    Ok(Json(json!({ "ok": true, "message": "IP 备注已删除" })))
}

async fn audit(State(state): State<AppState>) -> ApiResult<Json<crate::store::AuditDto>> {
    let store = state.monitor.store.clone();
    let data = tokio::task::spawn_blocking(move || store.audit())
        .await
        .map_err(|err| anyhow::anyhow!("规划审计查询任务失败: {err}"))??;
    Ok(Json(data))
}

#[derive(Debug, Deserialize)]
pub struct ExportQuery {
    pub format: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CertTargetsPayload {
    pub targets: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CertCheckPayload {
    pub host: Option<String>,
    pub port: Option<u16>,
}

async fn cert_state(state: &AppState) -> ApiResult<serde_json::Value> {
    let (warn, critical, interval) = {
        let cfg = state.monitor.config.read().await;
        (
            cfg.cert_warn_days,
            cfg.cert_critical_days,
            cfg.cert_check_interval_secs,
        )
    };
    let store = state.monitor.store.clone();
    let (statuses, summary) =
        tokio::task::spawn_blocking(move || store.list_cert_status(warn, critical))
            .await
            .map_err(|err| anyhow::anyhow!("证书状态查询任务失败: {err}"))??;
    let store2 = state.monitor.store.clone();
    let domains = tokio::task::spawn_blocking(move || store2.list_domain_status(warn, critical))
        .await
        .map_err(|err| anyhow::anyhow!("域名数据查询任务失败: {err}"))??;
    Ok(json!({
        "statuses": statuses,
        "domains": domains,
        "summary": summary,
        "thresholds": { "warn": warn, "critical": critical, "interval_secs": interval },
    }))
}

async fn list_certs(State(state): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let targets = {
        let store = state.monitor.store.clone();
        tokio::task::spawn_blocking(move || store.list_cert_targets())
            .await
            .map_err(|err| anyhow::anyhow!("证书目标查询任务失败: {err}"))??
    };
    let mut value = cert_state(&state).await?;
    value["targets"] = json!(targets);
    Ok(Json(value))
}

async fn replace_certs(
    State(state): State<AppState>,
    Json(payload): Json<CertTargetsPayload>,
) -> ApiResult<Json<Value>> {
    if payload.targets.len() > 256 {
        return Err(bad_request("证书监测目标最多 256 个"));
    }
    let mut parsed: Vec<(String, u16)> = Vec::new();
    for raw in &payload.targets {
        let (host, port) = crate::certs::parse_target(raw).map_err(ApiError::from)?;
        if !parsed.iter().any(|(h, p)| h == &host && p == &port) {
            parsed.push((host, port));
        }
    }
    let store = state.monitor.store.clone();
    let affected = tokio::task::spawn_blocking(move || store.replace_cert_targets(&parsed))
        .await
        .map_err(|err| anyhow::anyhow!("证书目标保存任务失败: {err}"))??;
    state.monitor.trigger_cert_check();
    Ok(Json(json!({
        "ok": true,
        "affected": affected,
        "message": format!("已保存 {affected} 个证书监测目标并立即开始检查"),
    })))
}

async fn check_certs(
    State(state): State<AppState>,
    body: Option<Json<CertCheckPayload>>,
) -> ApiResult<Json<Value>> {
    let payload = body.map(|Json(v)| v).unwrap_or(CertCheckPayload {
        host: None,
        port: None,
    });
    match (payload.host.as_deref(), payload.port) {
        (Some(host), _) => {
            let (host, port) = crate::certs::parse_target(host).map_err(ApiError::from)?;
            let port = payload.port.unwrap_or(port);
            let (warn, critical) = {
                let cfg = state.monitor.config.read().await;
                (cfg.cert_warn_days, cfg.cert_critical_days)
            };
            let info = tokio::time::timeout(
                std::time::Duration::from_secs(12),
                crate::certs::probe(&host, port, std::time::Duration::from_secs(8)),
            )
            .await
            .map_err(|_| anyhow::anyhow!("证书检查超时"))?;
            let severity = match info.days_left {
                Some(days) => crate::certs::severity(days, warn, critical).to_string(),
                None => "error".to_string(),
            };
            let store = state.monitor.store.clone();
            let info_for_db = info.clone();
            let severity_for_db = severity.clone();
            tokio::task::spawn_blocking(move || {
                store.upsert_cert_status(&host, port, &info_for_db, &severity_for_db)
            })
            .await
            .map_err(|err| anyhow::anyhow!("证书状态写入任务失败: {err}"))??;
            Ok(Json(
                json!({ "ok": true, "status": info, "severity": severity }),
            ))
        }
        _ => {
            state.monitor.trigger_cert_check();
            Ok(Json(json!({ "ok": true, "message": "已触发全量证书检查" })))
        }
    }
}

/// CSV 字段转义：包含逗号/引号/换行时加引号并双写引号；
/// 以 `=+-@` 开头的字段加 `'` 前缀，防止 Excel 当公式执行（公式注入）。
fn csv_field(value: &str) -> String {
    let needs_quote =
        value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r');
    let guarded = if matches!(value.chars().next(), Some('=' | '+' | '-' | '@')) {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if needs_quote {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn csv_line(fields: &[String]) -> String {
    fields
        .iter()
        .map(|f| csv_field(f))
        .collect::<Vec<_>>()
        .join(",")
}

fn iso_time(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| ms.to_string())
}

fn export_response(
    format: &str,
    kind: &str,
    body: String,
    json_fallback: String,
) -> Result<Response, ApiError> {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    match format {
        "csv" => Ok((
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    &format!("attachment; filename=\"lan-watch-{kind}-{stamp}.csv\"")[..],
                ),
            ],
            format!("\u{feff}{body}"),
        )
            .into_response()),
        "json" => Ok((
            [
                (header::CONTENT_TYPE, "application/json; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    &format!("attachment; filename=\"lan-watch-{kind}-{stamp}.json\"")[..],
                ),
            ],
            json_fallback,
        )
            .into_response()),
        _ => Err(bad_request("format 仅支持 csv 或 json")),
    }
}

async fn export_devices(
    State(state): State<AppState>,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let format = query.format.unwrap_or_else(|| "csv".into());
    let store = state.monitor.store.clone();
    let devices = tokio::task::spawn_blocking(move || store.list_devices())
        .await
        .map_err(|err| anyhow::anyhow!("设备导出任务失败: {err}"))??;
    let header = [
        "ip",
        "online",
        "mac",
        "observed_mac",
        "vendor",
        "hostname",
        "note",
        "plan_status",
        "first_seen",
        "last_seen",
        "total_online_ms",
        "sessions",
        "availability",
        "latency_ms",
        "method",
        "open_ports",
        "binding_warning",
    ]
    .join(",")
    .to_string();
    let rows: Vec<String> = devices
        .iter()
        .map(|d| {
            csv_line(&[
                d.ip.clone(),
                d.online.to_string(),
                d.mac.clone().unwrap_or_default(),
                d.observed_mac.clone().unwrap_or_default(),
                d.vendor.clone().unwrap_or_default(),
                d.hostname.clone().unwrap_or_default(),
                d.note.clone(),
                d.plan_status.to_string(),
                iso_time(d.first_seen),
                iso_time(d.last_seen),
                d.total_online_ms.to_string(),
                d.sessions.to_string(),
                format!("{:.4}", d.availability),
                d.latency_ms.map(|v| format!("{v:.2}")).unwrap_or_default(),
                d.method.clone().unwrap_or_default(),
                d.open_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(" "),
                d.binding_warning.clone().unwrap_or_default(),
            ])
        })
        .collect();
    let json = serde_json::to_string_pretty(&devices)
        .map_err(|err| anyhow::anyhow!("设备导出序列化失败: {err}"))?;
    export_response(
        &format,
        "devices",
        format!("{header}\n{}\n", rows.join("\n")),
        json,
    )
}

async fn export_audit(
    State(state): State<AppState>,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let format = query.format.unwrap_or_else(|| "csv".into());
    let store = state.monitor.store.clone();
    let audit = tokio::task::spawn_blocking(move || store.audit())
        .await
        .map_err(|err| anyhow::anyhow!("审计导出任务失败: {err}"))??;
    let header = [
        "ip",
        "kind",
        "severity",
        "plan_status",
        "label_mac",
        "label_note",
        "observed_mac",
        "online",
        "reason",
    ]
    .join(",")
    .to_string();
    let rows: Vec<String> = audit
        .items
        .iter()
        .map(|item| {
            csv_line(&[
                item.ip.clone(),
                item.kind.to_string(),
                item.severity.to_string(),
                item.plan_status.to_string(),
                item.label_mac.clone().unwrap_or_default(),
                item.label_note.clone(),
                item.observed_mac.clone().unwrap_or_default(),
                item.online.to_string(),
                item.reason.clone(),
            ])
        })
        .collect();
    let json = serde_json::to_string_pretty(&audit)
        .map_err(|err| anyhow::anyhow!("审计导出序列化失败: {err}"))?;
    export_response(
        &format,
        "audit",
        format!("{header}\n{}\n", rows.join("\n")),
        json,
    )
}

async fn batch_labels(
    State(state): State<AppState>,
    Json(payload): Json<BatchLabelPayload>,
) -> ApiResult<Json<Value>> {
    if !matches!(
        payload.action.as_str(),
        "adopt_mac" | "adopt_online" | "set_status" | "delete"
    ) {
        return Err(bad_request("不支持的批量操作"));
    }
    if payload.ips.is_empty() || payload.ips.len() > 1024 {
        return Err(bad_request("批量处理 IP 数量需在 1~1024 之间"));
    }
    for ip in &payload.ips {
        if ip.trim().parse::<std::net::IpAddr>().is_err() {
            return Err(bad_request(format!("非法 IP 地址: {ip}")));
        }
    }
    if payload
        .note
        .as_deref()
        .is_some_and(|n| n.chars().count() > 64 || n.chars().any(|c| c.is_control()))
    {
        return Err(bad_request("备注需不超过 64 个字符且不含控制字符"));
    }
    let store = state.monitor.store.clone();
    let ips = payload
        .ips
        .iter()
        .map(|s| s.trim().to_string())
        .collect::<Vec<_>>();
    let action = payload.action;
    let status = payload.status;
    let note = payload.note;
    let affected = tokio::task::spawn_blocking(move || {
        store.batch_labels(&action, &ips, status.as_deref(), note.as_deref())
    })
    .await
    .map_err(|err| anyhow::anyhow!("批量处理任务失败: {err}"))??;
    state.monitor.trigger_scan();
    Ok(Json(json!({
        "ok": true,
        "affected": affected,
        "message": format!("已处理 {affected} 个 IP"),
    })))
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Response {
    let Ok(permit) = state.ws_gate.clone().try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "实时连接数已达上限，请稍后重试" })),
        )
            .into_response();
    };
    // 握手时已由 auth_and_csrf_guard 鉴权；把请求头带给连接循环，
    // 用于会话过期 / 在别处登出后的周期性复核。
    ws.max_frame_size(64 * 1024)
        .max_message_size(256 * 1024)
        .on_upgrade(move |socket| handle_socket(socket, state, headers, permit))
}

async fn handle_socket(
    mut socket: WebSocket,
    state: AppState,
    headers: HeaderMap,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let mut rx = state.monitor.tx.subscribe();
    // 每 2 秒复核一次会话：升级后的 WebSocket 不能永久绕过登录态，
    // 注销/过期后最多 2 秒断开，不再有最长 30 秒的数据推送窗口。
    let mut auth_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + std::time::Duration::from_secs(2),
        std::time::Duration::from_secs(2),
    );
    let mut initial = state.monitor.snapshot().await;
    if initial.is_err() {
        // SQLite 短暂忙时重试一次，避免新建 WS 连接长期无初始快照。
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        initial = state.monitor.snapshot().await;
    }
    match initial {
        Ok(data) => {
            if send_text(
                &mut socket,
                &WsMessage::Snapshot {
                    data: Box::new(data),
                },
            )
            .await
            .is_err()
            {
                return;
            }
        }
        Err(err) => tracing::warn!("WebSocket 初始快照失败（重试后仍失败）: {err}"),
    }

    loop {
        tokio::select! {
            _ = auth_tick.tick() => {
                match state.auth.authenticate(&headers) {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        tracing::debug!("WebSocket 会话已过期或已注销，断开连接");
                        break;
                    }
                    Err(err) => {
                        tracing::warn!("WebSocket 会话复核失败，断开连接: {err:#}");
                        break;
                    }
                }
            }
            incoming = rx.recv() => {
                match incoming {
                    Ok(message) => {
                        if send_text(&mut socket, &message).await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(count)) => {
                        tracing::debug!("WebSocket 客户端落后 {count} 条消息，补发快照");
                        if let Ok(data) = state.monitor.snapshot().await
                            && send_text(&mut socket, &WsMessage::Snapshot { data: Box::new(data) })
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(frame))) => {
                        let _ = socket.send(Message::Close(frame)).await;
                        break;
                    }
                    None => break,
                    _ => {}
                }
            }
        }
    }
}

async fn send_text(socket: &mut WebSocket, message: &WsMessage) -> Result<(), ()> {
    let Ok(text) = serde_json::to_string(message) else {
        return Err(());
    };
    socket
        .send(Message::Text(text.into()))
        .await
        .map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_field_escapes_and_guards_formulas() {
        assert_eq!(csv_field("192.168.1.10"), "192.168.1.10");
        assert_eq!(csv_field("含,逗号"), "\"含,逗号\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(csv_field("=cmd|'/c calc'"), "'=cmd|'/c calc'");
        assert_eq!(csv_field("+1.5"), "'+1.5");
    }

    #[test]
    fn export_rejects_unknown_format() {
        // format 校验由 export_response 统一处理：非法值返回 400
        let err = export_response("xlsx", "devices", String::new(), String::new()).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }
}
