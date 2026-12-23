use crate::config::{Config, ConfigPatch};
use crate::monitor::{Monitor, Snapshot, WsMessage};
use crate::store::{EventDto, now_ms};
use axum::extract::ws::{Message, WebSocket};
use axum::extract::{Path, Query, State, WebSocketUpgrade};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;

#[derive(Clone)]
pub struct AppState {
    pub monitor: Arc<Monitor>,
    pub config_path: Arc<PathBuf>,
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
    let api = Router::new()
        .route("/snapshot", get(snapshot))
        .route("/devices", get(devices))
        .route("/events", get(events))
        .route("/devices/{ip}/history", get(device_history))
        .route("/devices/{ip}/usage", get(device_usage))
        .route("/config", put(update_config))
        .route("/scan", get(trigger_scan))
        .route("/occupancy", get(occupancy));

    Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/style.css", get(style_css))
        .route("/echarts.min.js", get(echarts_js))
        .nest("/api", api)
        .route("/ws", get(ws_handler))
        .with_state(state)
}

async fn index() -> Response {
    html(include_str!("../web/index.html"))
}

async fn app_js() -> Response {
    js(include_str!("../web/app.js"))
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
    let devices = state.monitor.store.list_devices()?;
    Ok(Json(json!({ "devices": devices })))
}

async fn events(
    State(state): State<AppState>,
    Query(query): Query<EventQuery>,
) -> ApiResult<Json<Value>> {
    let limit = query.limit.unwrap_or(200).clamp(1, 10_000);
    let hours = query.hours.unwrap_or(24).clamp(1, 24 * 365);
    let rows: Vec<EventDto> = state
        .monitor
        .store
        .events(limit, now_ms() - hours as i64 * 3_600_000)?;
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
    let rows = state.monitor.store.device_events(&ip, limit)?;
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
    let rows = state.monitor.store.device_usage(&ip, limit)?;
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
    let file_patch = patch.clone();
    let retention_changed = patch.history_retention_days.is_some();
    let mut cfg = state.monitor.config.write().await;
    patch.apply(&mut cfg);
    cfg.validate().map_err(|err| bad_request(err.to_string()))?;
    Config::save_patch(&state.config_path, &cfg, &file_patch)?;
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
                format!("，立即清理失败：{err}")
            }
        }
    } else {
        String::new()
    };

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
        "message": format!("配置已保存并即时生效{prune_result}"),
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
    if let Some(subnet) = &query.subnet
        && !subnet.trim().is_empty()
        && subnet.trim().parse::<ipnet::IpNet>().is_err()
    {
        return Err(bad_request(format!("非法网段: {subnet}")));
    }
    let subnet = query
        .subnet
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let span_secs = match query.minutes {
        Some(minutes) => minutes.clamp(5, 10_080) * 60,
        None => query.hours.unwrap_or(24).clamp(1, 720) * 3600,
    };
    let data = state
        .monitor
        .store
        .occupancy(subnet, span_secs, query.bucket.unwrap_or(1800))?;
    Ok(Json(data))
}

async fn ws_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(mut socket: WebSocket, state: AppState) {
    let mut rx = state.monitor.tx.subscribe();
    match state.monitor.snapshot().await {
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
        Err(err) => tracing::warn!("WebSocket 初始快照失败: {err}"),
    }

    loop {
        tokio::select! {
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
