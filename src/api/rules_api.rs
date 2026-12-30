use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use super::{ok, ToggleReq};
use crate::audit::AuditField;
use crate::auth::AuthUser;
use crate::error::{AppError, AppResult};
use crate::models::{Action, Direction, Protocol, RuleInput, RuleStatus, RuleView};
use crate::state::AppState;
use crate::transfer;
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

// ---------------------------------------------------------------------------
// 规则批量导出 / 导入
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, Default)]
pub struct ExportQuery {
    pub direction: Option<String>,
}

/// 导出规则（JSON 文件下载）。`direction` 缺省或 all 时导出全部入站与出站规则
pub async fn export_rules(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(q): Query<ExportQuery>,
) -> AppResult<Response> {
    let direction = match q
        .direction
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        None | Some("") | Some("all") => None,
        Some("inbound") | Some("in") => Some(Direction::Inbound),
        Some("outbound") | Some("out") => Some(Direction::Outbound),
        Some(other) => {
            return Err(AppError::BadRequest(format!(
                "未知的方向筛选: {}（可选 all / inbound / outbound）",
                other
            )));
        }
    };
    let doc = state
        .export_rules_document(direction, &user.username, &user.ip, "web")
        .await;
    let body = transfer::export_to_json(&doc)?;
    let filename = format!(
        "firewalld-web-rules-{}.json",
        chrono::Local::now().format("%Y%m%d-%H%M%S")
    );
    let headers = [
        (
            header::CONTENT_TYPE,
            "application/json; charset=utf-8".to_string(),
        ),
        (
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", filename),
        ),
        (header::CACHE_CONTROL, "no-store".to_string()),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
    ];
    Ok((headers, body).into_response())
}

#[derive(Debug, Deserialize)]
pub struct ImportReq {
    /// 规则文件内容（JSON 文本）
    pub content: String,
    #[serde(default)]
    pub filename: Option<String>,
}

fn sanitize_source(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "网页上传".to_string()
    } else {
        trimmed.to_string()
    }
}

/// 批量导入规则：解析文件 → 校验/去重/跳过过期 → 应用后端 → 返回导入结果
pub async fn import_rules(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<ImportReq>,
) -> AppResult<Json<Value>> {
    let source = sanitize_source(req.filename.as_deref());
    let inputs = match transfer::parse_import_json(&req.content) {
        Ok(v) => v,
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "import_rules",
                "failure",
                format!("导入规则失败：{}", e),
                vec![
                    AuditField::new("来源", source),
                    AuditField::new("操作方式", "网页"),
                    AuditField::new("错误", e.to_string()),
                ],
            );
            return Err(e);
        }
    };
    let outcome = state
        .import_rules(inputs, &source, &user.username, &user.ip, "web")
        .await?;
    Ok(ok(json!(outcome)))
}
