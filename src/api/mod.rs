pub mod audit_api;
pub mod auth_api;
pub mod fail2ban_api;
pub mod rules_api;
pub mod system_api;
pub mod users_api;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::header::{HeaderValue, CACHE_CONTROL, CONTENT_SECURITY_POLICY};
use axum::http::Method;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;

use crate::error::AppError;
use crate::state::AppState;

/// 统一成功响应：{ success: true, data: ..., error: null }
pub fn ok<T: serde::Serialize>(data: T) -> Json<Value> {
    Json(json!({ "success": true, "data": data, "error": null }))
}

#[derive(Debug, Deserialize)]
pub struct ToggleReq {
    pub enabled: bool,
}

pub fn router(state: Arc<AppState>) -> Router {
    let api = Router::new()
        .route("/meta", get(system_api::meta))
        .route("/auth/login", post(auth_api::login))
        .route("/auth/logout", post(auth_api::logout))
        .route("/auth/me", get(auth_api::me))
        .route("/auth/change-password", post(auth_api::change_password))
        .route("/status", get(system_api::status))
        .route("/interfaces", get(system_api::interfaces))
        .route("/dashboard", get(system_api::dashboard))
        .route(
            "/settings",
            get(system_api::get_settings).put(system_api::update_settings),
        )
        .route("/firewall/toggle", post(system_api::toggle_firewall))
        .route(
            "/rules",
            get(rules_api::list_rules).post(rules_api::create_rule),
        )
        .route("/rules/export", get(rules_api::export_rules))
        .route("/rules/import", post(rules_api::import_rules))
        .route(
            "/rules/{id}",
            get(rules_api::get_rule)
                .put(rules_api::update_rule)
                .delete(rules_api::delete_rule),
        )
        .route("/rules/{id}/toggle", post(rules_api::toggle_rule))
        .route("/fail2ban", get(fail2ban_api::get_fail2ban))
        .route("/fail2ban/config", put(fail2ban_api::update_config))
        .route("/fail2ban/ban", post(fail2ban_api::manual_ban))
        .route("/fail2ban/unban", post(fail2ban_api::manual_unban))
        .route("/fail2ban/forget", post(fail2ban_api::forget))
        .route("/audit", get(audit_api::list_audit))
        .route(
            "/users",
            get(users_api::list_users).post(users_api::create_user),
        )
        .route(
            "/users/{id}",
            put(users_api::update_user).delete(users_api::delete_user),
        )
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(middleware::from_fn(api_guard))
        .with_state(state.clone());

    Router::new()
        .nest("/api", api)
        .fallback(crate::web::static_handler)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            resolve_client_ip,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// 反向代理适配：当连接对端属于受信任代理时，用 X-Forwarded-For / X-Real-IP 解析出的
/// 真实客户端 IP 覆盖 ConnectInfo，使审计日志、登录限流与客户端 IP 提取器拿到真实来源地址。
async fn resolve_client_ip(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    if let Some(peer) = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0)
    {
        let trusted = &state.config.trusted_proxies;
        if crate::auth::is_trusted_proxy(peer.ip(), trusted) {
            let xff = req
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok());
            let real_ip = req.headers().get("x-real-ip").and_then(|v| v.to_str().ok());
            if let Some(ip) = crate::auth::forwarded_client_ip(xff, real_ip, trusted) {
                req.extensions_mut()
                    .insert(ConnectInfo(SocketAddr::new(ip, peer.port())));
            }
        }
    }
    next.run(req).await
}

/// API 守卫：写操作必须携带 X-Requested-With 头（CSRF 防护），响应禁止缓存
async fn api_guard(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    if matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        let ok = req
            .headers()
            .get("x-requested-with")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.eq_ignore_ascii_case("XMLHttpRequest"))
            .unwrap_or(false);
        if !ok {
            return AppError::Forbidden("缺少 CSRF 校验头 X-Requested-With".into()).into_response();
        }
    }
    let mut res = next.run(req).await;
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// 通用安全响应头
async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=31536000"),
    );
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
             img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; \
             frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    res
}

/// 从 State 中解引用常用字段的辅助（测试使用）
#[allow(dead_code)]
pub fn state_ref(state: &Arc<AppState>) -> &AppState {
    state
}

#[allow(dead_code)]
fn _assert_state_used(_: State<Arc<AppState>>) {}
