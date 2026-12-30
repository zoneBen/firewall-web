use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use super::{ok, ToggleReq};
use crate::auth::AuthUser;
use crate::error::{AppError, AppResult};
use crate::models::{Action, Direction, Protocol, RuleInput, RuleStatus, RuleView};
use crate::state::AppState;
use crate::util;

#[derive(Debug, Deserialize, Default)]
pub struct RulesQuery {
    pub direction: Option<String>,
    pub action: Option<String>,
    pub protocol: Option<String>,
    pub status: Option<String>,
    pub q: Option<String>,
}

pub async fn list_rules(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Query(q): Query<RulesQuery>,
) -> AppResult<Json<Value>> {
    let now = util::now();
    let mut rules: Vec<RuleView> = {
        let store = state.rules.lock().await;
        store
            .list()
            .into_iter()
            .map(|r| RuleView::new(r, now))
            .collect()
    };

    if let Some(d) = q
        .direction
        .as_deref()
        .filter(|s| !s.is_empty() && *s != "all")
    {
        let d: Direction = d.parse().map_err(AppError::BadRequest)?;
        rules.retain(|r| r.rule.direction == d);
    }
    if let Some(a) = q.action.as_deref().filter(|s| !s.is_empty() && *s != "all") {
        let a: Action = a.parse().map_err(AppError::BadRequest)?;
        rules.retain(|r| r.rule.action == a);
    }
    if let Some(p) = q
        .protocol
        .as_deref()
        .filter(|s| !s.is_empty() && *s != "all")
    {
        let p: Protocol = p.parse().map_err(AppError::BadRequest)?;
        rules.retain(|r| r.rule.protocol == p);
    }
    if let Some(s) = q.status.as_deref().filter(|s| !s.is_empty() && *s != "all") {
        rules.retain(|r| match s {
            "enabled" => r.status == RuleStatus::Enabled,
            "disabled" => r.status == RuleStatus::Disabled,
            "expired" => r.status == RuleStatus::Expired,
            "temporary" => r.rule.is_temporary(),
            "permanent" => !r.rule.is_temporary(),
            _ => true,
        });
    }
    if let Some(kw) =
        q.q.as_deref()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
    {
        rules.retain(|r| {
            let ru = &r.rule;
            ru.id.to_string() == kw
                || ru.source.to_lowercase().contains(&kw)
                || ru.destination.to_lowercase().contains(&kw)
                || ru.comment.to_lowercase().contains(&kw)
                || r.ports_display.contains(&kw)
                || ru
                    .interface
                    .as_deref()
                    .map(|i| i.to_lowercase().contains(&kw))
                    .unwrap_or(false)
        });
    }

    Ok(ok(json!({
        "items": rules,
        "total": rules.len(),
        "server_time": now,
    })))
}

pub async fn get_rule(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(id): Path<u64>,
) -> AppResult<Json<Value>> {
    let rule = {
        let store = state.rules.lock().await;
        store.get(id)
    };
    let rule = rule.ok_or_else(|| AppError::NotFound(format!("规则 #{} 不存在", id)))?;
    Ok(ok(json!({ "rule": RuleView::new(rule, util::now()) })))
}

pub async fn create_rule(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(input): Json<RuleInput>,
) -> AppResult<Json<Value>> {
    let rule = state.create_rule(input, &user.username, &user.ip).await?;
    Ok(ok(json!({ "rule": RuleView::new(rule, util::now()) })))
}

pub async fn update_rule(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<u64>,
    Json(input): Json<RuleInput>,
) -> AppResult<Json<Value>> {
    let rule = state
        .update_rule(id, input, &user.username, &user.ip)
        .await?;
    Ok(ok(json!({ "rule": RuleView::new(rule, util::now()) })))
}

pub async fn delete_rule(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<u64>,
) -> AppResult<Json<Value>> {
    let rule = state.delete_rule(id, &user.username, &user.ip).await?;
    Ok(ok(json!({ "id": rule.id, "message": "规则已删除" })))
}

pub async fn toggle_rule(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<u64>,
    Json(req): Json<ToggleReq>,
) -> AppResult<Json<Value>> {
    let rule = state
        .toggle_rule(id, req.enabled, &user.username, &user.ip)
        .await?;
    Ok(ok(json!({ "rule": RuleView::new(rule, util::now()) })))
}
