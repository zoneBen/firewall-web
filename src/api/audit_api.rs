use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use super::ok;
use crate::audit::{AuditQuery, ACTION_LABELS};
use crate::auth::AuthUser;
use crate::error::AppResult;
use crate::state::AppState;
use crate::util;

#[derive(Debug, Deserialize, Default)]
pub struct AuditParams {
    /// today | 7d | 30d | all
    pub range: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub action: Option<String>,
    pub q: Option<String>,
    pub page: Option<usize>,
    pub page_size: Option<usize>,
}

pub async fn list_audit(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Query(p): Query<AuditParams>,
) -> AppResult<Json<Value>> {
    let now = util::now();
    let from = match p.range.as_deref() {
        Some("today") => Some(util::today_start_ts()),
        Some("7d") => Some(util::days_ago_start_ts(7)),
        Some("30d") => Some(util::days_ago_start_ts(30)),
        _ => p.from,
    };
    let page = p.page.unwrap_or(1).max(1);
    let page_size = p.page_size.unwrap_or(20).clamp(1, 200);
    let query = AuditQuery {
        from,
        to: p.to.or(Some(now)),
        action: p.action.clone(),
        keyword: p.q.clone(),
        page,
        page_size,
    };
    let (items, total) = state.audit.query(&query);
    let total_pages = total.div_ceil(page_size).max(1);
    Ok(ok(json!({
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "server_time": now,
        "actions": ACTION_LABELS
            .iter()
            .map(|(code, label)| json!({ "code": code, "label": label }))
            .collect::<Vec<_>>(),
    })))
}
