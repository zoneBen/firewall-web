use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

use super::{ok, ToggleReq};
use crate::auth::AuthUser;
use crate::config::version;
use crate::error::AppResult;
use crate::models::{Rule, RuleView, Settings};
use crate::state::AppState;
use crate::util;

async fn backend_info(state: &AppState) -> Value {
    let running = state.firewall.is_running().await;
    let (inbound, outbound) = state.firewall.current_policies().await;
    json!({
        "name": state.firewall.name(),
        "display_name": state.firewall.display_name(),
        "running": running,
        "policies": {
            "inbound": inbound.map(|p| p.as_str()),
            "outbound": outbound.map(|p| p.as_str()),
        }
    })
}

/// 主机网卡接口列表（规则表单的「网卡接口」下拉选项，登录后可访问）
pub async fn interfaces(_user: AuthUser) -> AppResult<Json<Value>> {
    let items = tokio::task::spawn_blocking(crate::netif::list_interfaces)
        .await
        .unwrap_or_default();
    Ok(ok(json!({ "items": items })))
}

/// 公开元信息（登录页使用，不含敏感内容）
pub async fn meta() -> Json<Value> {
    ok(json!({
        "app": "firewalld-web",
        "version": version(),
        "https": true,
    }))
}

pub async fn status(State(state): State<Arc<AppState>>, _user: AuthUser) -> AppResult<Json<Value>> {
    let backend = backend_info(&state).await;
    let counts = state.rule_counts().await;
    let today_audit = state.audit.count_since(util::today_start_ts());
    Ok(ok(json!({
        "version": version(),
        "backend": backend,
        "https": true,
        "listen": state.config.listen_addr(),
        "started_at": state.started_at,
        "server_time": util::now(),
        "counts": counts,
        "today_audit": today_audit,
    })))
}

pub async fn dashboard(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> AppResult<Json<Value>> {
    let now = util::now();
    let backend = backend_info(&state).await;
    let counts = state.rule_counts().await;
    let today_audit = state.audit.count_since(util::today_start_ts());
    let recent = state.audit.recent(8);
    let expiring: Vec<RuleView> = {
        let store = state.rules.lock().await;
        let mut rules: Vec<Rule> = store
            .list()
            .into_iter()
            .filter(|r| matches!(r.expires_at, Some(t) if t > now))
            .collect();
        rules.sort_by_key(|r| r.expires_at);
        rules
            .into_iter()
            .take(6)
            .map(|r| RuleView::new(r, now))
            .collect()
    };
    Ok(ok(json!({
        "version": version(),
        "backend": backend,
        "https": true,
        "listen": state.config.listen_addr(),
        "started_at": state.started_at,
        "server_time": now,
        "counts": counts,
        "today_audit": today_audit,
        "total_audit": state.audit.count_all(),
        "recent_audit": recent,
        "expiring": expiring,
    })))
}

pub async fn get_settings(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> AppResult<Json<Value>> {
    let settings = {
        let s = state.settings.read().unwrap_or_else(|p| p.into_inner());
        s.clone()
    };
    let backend = backend_info(&state).await;
    let paths = &state.paths;
    Ok(ok(json!({
        "settings": settings,
        "backend": backend,
        "info": {
            "version": version(),
            "listen": state.config.listen_addr(),
            "home_dir": paths.home.display().to_string(),
            "config_dir": paths.config_dir().display().to_string(),
            "data_dir": paths.data_dir().display().to_string(),
            "logs_dir": paths.logs_dir().display().to_string(),
            "cert_file": paths.cert_file().display().to_string(),
            "key_file": paths.key_file().display().to_string(),
            "session_ttl_hours": state.config.session_ttl_hours,
            "sweep_interval_secs": state.config.sweep_interval_secs,
            "audit_retention_days": state.config.audit_retention_days,
            "trusted_proxies": state.config.trusted_proxies,
            "started_at": state.started_at,
            "server_time": util::now(),
        }
    })))
}

pub async fn update_settings(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(new_settings): Json<Settings>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let saved = state
        .update_settings(new_settings, &user.username, &user.ip)
        .await?;
    Ok(ok(json!({ "settings": saved })))
}

pub async fn toggle_firewall(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<ToggleReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    state
        .set_firewall_enabled(req.enabled, &user.username, &user.ip)
        .await?;
    let backend = backend_info(&state).await;
    Ok(ok(json!({ "backend": backend })))
}
