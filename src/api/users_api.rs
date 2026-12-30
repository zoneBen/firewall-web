use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use super::ok;
use crate::audit::AuditField;
use crate::auth::{hash_password, validate_password_strength, AuthUser};
use crate::error::{AppError, AppResult};
use crate::models::{Role, UserView};
use crate::state::AppState;
use crate::users::validate_username;

async fn hash_async(password: String) -> AppResult<String> {
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| AppError::Internal(format!("密码计算失败: {}", e)))?
        .map_err(AppError::Internal)
}

pub async fn list_users(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let users = {
        let store = state.users.read().unwrap_or_else(|p| p.into_inner());
        store.list()
    };
    Ok(ok(json!({ "items": users })))
}

#[derive(Debug, Deserialize)]
pub struct CreateUserReq {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub role: Option<Role>,
}

pub async fn create_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<CreateUserReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let result = async {
        let username = validate_username(&req.username)?;
        validate_password_strength(&req.password)?;
        let role = req.role.unwrap_or(Role::Operator);
        let hash = hash_async(req.password.clone()).await?;
        let mut store = state.users.write().unwrap_or_else(|p| p.into_inner());
        store.create(&username, role, hash)
    }
    .await;

    match result {
        Ok(created) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "create_user",
                "success",
                format!("创建用户 {}（{}）", created.username, created.role.label()),
                vec![
                    AuditField::new("用户名", created.username.clone()),
                    AuditField::new("角色", created.role.label()),
                    AuditField::new("用户ID", created.id.to_string()),
                ],
            );
            Ok(ok(json!({ "user": UserView::from(&created) })))
        }
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "create_user",
                "failure",
                format!("创建用户失败：{}", e),
                vec![
                    AuditField::new("用户名", req.username.clone()),
                    AuditField::new("错误", e.to_string()),
                ],
            );
            Err(e)
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserReq {
    #[serde(default)]
    pub role: Option<Role>,
    #[serde(default)]
    pub password: Option<String>,
}

pub async fn update_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<u64>,
    Json(req): Json<UpdateUserReq>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    let result: AppResult<UserView> = async {
        if req.role.is_none() && req.password.is_none() {
            return Err(AppError::BadRequest("没有需要修改的内容".into()));
        }
        let target_name = {
            let store = state.users.read().unwrap_or_else(|p| p.into_inner());
            store
                .find_by_id(id)
                .map(|u| u.username)
                .ok_or_else(|| AppError::NotFound("用户不存在".into()))?
        };
        let mut new_hash: Option<String> = None;
        if let Some(pw) = &req.password {
            validate_password_strength(pw)?;
            new_hash = Some(hash_async(pw.clone()).await?);
        }
        let mut store = state.users.write().unwrap_or_else(|p| p.into_inner());
        if let Some(role) = req.role {
            if id == user.id && !role.is_admin() {
                return Err(AppError::BadRequest(
                    "不能修改当前登录账号自己的角色".into(),
                ));
            }
            store.set_role(id, role)?;
        }
        let mut pw_changed = false;
        if let Some(hash) = new_hash {
            store.set_password(id, hash)?;
            pw_changed = true;
        }
        let updated = store
            .find_by_id(id)
            .ok_or_else(|| AppError::NotFound("用户不存在".into()))?;
        drop(store);
        if pw_changed {
            let keep = if id == user.id {
                Some(user.token.as_str())
            } else {
                None
            };
            let mut sessions = state.sessions.write().unwrap_or_else(|p| p.into_inner());
            sessions.remove_user_sessions(id, keep);
        }
        let mut detail = vec![
            AuditField::new("目标用户", target_name.clone()),
            AuditField::new("用户ID", id.to_string()),
        ];
        if pw_changed {
            detail.push(AuditField::new("重置密码", "是"));
        }
        if let Some(role) = req.role {
            detail.push(AuditField::new("角色", role.label()));
        }
        let summary = if pw_changed {
            format!("重置用户 {} 的密码", target_name)
        } else {
            format!(
                "修改用户 {} 的角色为 {}",
                target_name,
                req.role.map(|r| r.label()).unwrap_or("-")
            )
        };
        let view = UserView::from(&updated);
        state.audit.record(
            &user.username,
            &user.ip,
            "update_user",
            "success",
            summary,
            detail,
        );
        Ok(view)
    }
    .await;

    match result {
        Ok(view) => Ok(ok(json!({ "user": view }))),
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "update_user",
                "failure",
                format!("修改用户 #{} 失败：{}", id, e),
                vec![
                    AuditField::new("用户ID", id.to_string()),
                    AuditField::new("错误", e.to_string()),
                ],
            );
            Err(e)
        }
    }
}

pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<u64>,
) -> AppResult<Json<Value>> {
    user.require_admin()?;
    if id == user.id {
        return Err(AppError::BadRequest("不能删除当前登录账号".into()));
    }
    let result = {
        let mut store = state.users.write().unwrap_or_else(|p| p.into_inner());
        store.delete(id)
    };
    match result {
        Ok(removed) => {
            {
                let mut sessions = state.sessions.write().unwrap_or_else(|p| p.into_inner());
                sessions.remove_user_sessions(id, None);
            }
            state.audit.record(
                &user.username,
                &user.ip,
                "delete_user",
                "success",
                format!("删除用户 {}（{}）", removed.username, removed.role.label()),
                vec![
                    AuditField::new("用户名", removed.username.clone()),
                    AuditField::new("用户ID", removed.id.to_string()),
                ],
            );
            Ok(ok(json!({ "id": removed.id, "message": "用户已删除" })))
        }
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "delete_user",
                "failure",
                format!("删除用户 #{} 失败：{}", id, e),
                vec![
                    AuditField::new("用户ID", id.to_string()),
                    AuditField::new("错误", e.to_string()),
                ],
            );
            Err(e)
        }
    }
}
