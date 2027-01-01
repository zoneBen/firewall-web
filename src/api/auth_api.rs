use axum::extract::State;
use axum::http::header::SET_COOKIE;
use axum::http::HeaderValue;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use super::ok;
use crate::audit::AuditField;
use crate::auth::{
    clear_cookie, hash_password, session_cookie, validate_password_strength, verify_password,
    AuthUser, ClientIp,
};
use crate::error::{AppError, AppResult};
use crate::models::UserView;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct LoginReq {
    pub username: String,
    pub password: String,
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    ClientIp(ip): ClientIp,
    Json(req): Json<LoginReq>,
) -> AppResult<Response> {
    let username = req.username.trim().to_string();
    if username.is_empty() || req.password.is_empty() {
        return Err(AppError::BadRequest("请输入用户名和密码".into()));
    }
    if let Err(secs) = state.limiter.check(&ip, &username) {
        state.audit.record(
            &username,
            &ip,
            "login_failed",
            "failure",
            format!("登录失败：尝试过于频繁，已锁定 {} 秒", secs),
            vec![AuditField::new("用户名", username.clone())],
        );
        return Err(AppError::TooManyRequests(format!(
            "登录失败次数过多，请 {} 秒后再试",
            secs
        )));
    }

    let user = {
        let users = state.users.read().unwrap_or_else(|p| p.into_inner());
        users.find_by_username(&username)
    };
    let Some(user) = user else {
        state.limiter.record_failure(&ip, &username);
        state.audit.record(
            &username,
            &ip,
            "login_failed",
            "failure",
            "登录失败：用户名或密码错误",
            vec![AuditField::new("用户名", username.clone())],
        );
        state.fail2ban_panel_failure(&ip).await;
        return Err(AppError::Unauthorized("用户名或密码错误".into()));
    };

    let hash = user.password_hash.clone();
    let password = req.password.clone();
    let valid = tokio::task::spawn_blocking(move || verify_password(&hash, &password))
        .await
        .unwrap_or(false);
    if !valid {
        state.limiter.record_failure(&ip, &username);
        state.audit.record(
            &user.username,
            &ip,
            "login_failed",
            "failure",
            "登录失败：用户名或密码错误",
            vec![AuditField::new("用户名", user.username.clone())],
        );
        state.fail2ban_panel_failure(&ip).await;
        return Err(AppError::Unauthorized("用户名或密码错误".into()));
    }

    state.limiter.reset(&ip, &username);
    let ttl = state.config.session_ttl_hours.clamp(1, 720) * 3600;
    let session = {
        let mut sessions = state.sessions.write().unwrap_or_else(|p| p.into_inner());
        sessions.create(&user, ttl)
    };
    {
        let mut users = state.users.write().unwrap_or_else(|p| p.into_inner());
        users.touch_login(user.id);
    }
    state.audit.record(
        &user.username,
        &ip,
        "login",
        "success",
        format!("用户 {} 登录成功", user.username),
        vec![
            AuditField::new("角色", user.role.label()),
            AuditField::new("客户端IP", ip.clone()),
        ],
    );

    let mut res = ok(json!({
        "user": UserView::from(&user),
        "expires_at": session.expires_at,
    }))
    .into_response();
    let cookie = HeaderValue::from_str(&session_cookie(&session.token, ttl))
        .map_err(|_| AppError::Internal("生成会话 Cookie 失败".into()))?;
    res.headers_mut().insert(SET_COOKIE, cookie);
    Ok(res)
}

pub async fn logout(State(state): State<Arc<AppState>>, user: AuthUser) -> AppResult<Response> {
    {
        let mut sessions = state.sessions.write().unwrap_or_else(|p| p.into_inner());
        sessions.remove(&user.token);
    }
    state.audit.record(
        &user.username,
        &user.ip,
        "logout",
        "success",
        format!("用户 {} 退出登录", user.username),
        vec![],
    );
    let mut res = ok(json!({ "message": "已退出登录" })).into_response();
    if let Ok(cookie) = HeaderValue::from_str(&clear_cookie()) {
        res.headers_mut().insert(SET_COOKIE, cookie);
    }
    Ok(res)
}

pub async fn me(State(state): State<Arc<AppState>>, user: AuthUser) -> AppResult<Json<Value>> {
    let view = {
        let users = state.users.read().unwrap_or_else(|p| p.into_inner());
        users.find_by_id(user.id).map(|u| UserView::from(&u))
    };
    let Some(view) = view else {
        return Err(AppError::Unauthorized("账号不存在".into()));
    };
    Ok(ok(json!({
        "user": view,
        "session_expires_at": user.session_expires_at,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordReq {
    pub old_password: String,
    pub new_password: String,
}

pub async fn change_password(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<ChangePasswordReq>,
) -> AppResult<Json<Value>> {
    if let Err(e) = validate_password_strength(&req.new_password) {
        state.audit.record(
            &user.username,
            &user.ip,
            "change_password",
            "failure",
            format!("修改密码失败：{}", e),
            vec![],
        );
        return Err(e);
    }
    if req.old_password == req.new_password {
        return Err(AppError::BadRequest("新密码不能与当前密码相同".into()));
    }

    let target = {
        let users = state.users.read().unwrap_or_else(|p| p.into_inner());
        users.find_by_id(user.id)
    };
    let Some(target) = target else {
        return Err(AppError::Unauthorized("账号不存在".into()));
    };

    let hash = target.password_hash.clone();
    let old = req.old_password.clone();
    let valid = tokio::task::spawn_blocking(move || verify_password(&hash, &old))
        .await
        .unwrap_or(false);
    if !valid {
        state.audit.record(
            &user.username,
            &user.ip,
            "change_password",
            "failure",
            "修改密码失败：当前密码不正确",
            vec![],
        );
        return Err(AppError::BadRequest("当前密码不正确".into()));
    }

    let new_password = req.new_password.clone();
    let new_hash = tokio::task::spawn_blocking(move || hash_password(&new_password))
        .await
        .map_err(|e| AppError::Internal(format!("密码计算失败: {}", e)))?
        .map_err(AppError::Internal)?;

    {
        let mut users = state.users.write().unwrap_or_else(|p| p.into_inner());
        users.set_password(user.id, new_hash)?;
    }
    // 使该用户的其他会话失效，保留当前会话
    {
        let mut sessions = state.sessions.write().unwrap_or_else(|p| p.into_inner());
        sessions.remove_user_sessions(user.id, Some(&user.token));
    }
    // 修改初始密码后删除初始密码文件
    let init_file = state.paths.initial_password_file();
    if init_file.exists() {
        let _ = std::fs::remove_file(&init_file);
    }
    state.audit.record(
        &user.username,
        &user.ip,
        "change_password",
        "success",
        "密码已更新",
        vec![
            AuditField::new("用户", user.username.clone()),
            AuditField::new("其他会话已注销", "是"),
            AuditField::new("初始密码文件", "已删除"),
        ],
    );
    Ok(ok(json!({ "message": "密码修改成功" })))
}
