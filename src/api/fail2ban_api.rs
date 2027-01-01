use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use super::ok;
use crate::auth::AuthUser;
use crate::error::AppResult;
use crate::fail2ban::model::Fail2banConfig;
use crate::state::AppState;

/// 获取 fail2ban 状态（配置、风险 / 封禁列表、统计）
pub async fn get_fail2ban(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> AppResult<Json<Value>> {
    let snap = state.fail2ban_snapshot().await;
    Ok(ok(json!(snap)))
}

/// 修改 fail2ban 配置（管理员）
pub async fn update_config(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(cfg): Json<Fail2banConfig>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let saved = state
        .update_fail2ban_config(cfg, &user.username, &user.ip)
        .await?;
    Ok(ok(json!({ "config": saved })))
}

#[derive(Debug, Deserialize)]
pub struct ManualBanReq {
    pub ip: String,
    /// 封禁时长（秒）；省略或 null 表示永久封禁
    #[serde(default)]
    pub duration_secs: Option<u64>,
}

/// 手动封禁 IP（管理员）
pub async fn manual_ban(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<ManualBanReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let view = state
        .fail2ban_manual_ban(&req.ip, req.duration_secs, &user.username, &user.ip)
        .await?;
    Ok(ok(json!({ "record": view })))
}

#[derive(Debug, Deserialize)]
pub struct IpReq {
    pub ip: String,
}

/// 手动解封 IP（管理员；保留风险记录与累计封禁次数）
pub async fn manual_unban(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<IpReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let view = state
        .fail2ban_manual_unban(&req.ip, &user.username, &user.ip)
        .await?;
    Ok(ok(json!({ "record": view })))
}

/// 删除风险记录（管理员；清零累计封禁次数，若在封禁中先解封）
pub async fn forget(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<IpReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let ip = state
        .fail2ban_forget(&req.ip, &user.username, &user.ip)
        .await?;
    Ok(ok(json!({ "ip": ip, "message": "风险记录已删除" })))
}
