use crate::audit::AuditField;
use crate::error::{AppError, AppResult};
use crate::logging;
use crate::models::{Direction, Rule, RuleInput, Settings};
use crate::rules::validate_rule_input;
use crate::state::{save_settings, AppState};
use crate::transfer::{self, ExportDocument, ImportIssue, ImportOutcome, ImportPlan};
use crate::util;

/// 规则的简短中文摘要，用于审计 summary
pub fn rule_summary(rule: &Rule) -> String {
    let mut parts = vec![
        rule.action.label().to_string(),
        rule.direction.label().to_string(),
        rule.protocol.label().to_string(),
    ];
    if rule.has_ports() {
        parts.push(format!("端口 {}", rule.ports_display()));
    }
    parts.push(format!("源 {}", rule.source));
    parts.push(format!("目的 {}", rule.destination));
    if let Some(iface) = &rule.interface {
        parts.push(format!("网卡 {}", iface));
    }
    parts.push(
        if rule.is_temporary() {
            "临时"
        } else {
            "永久"
        }
        .to_string(),
    );
    parts.join(" ")
}

pub fn expiry_text(expires_at: Option<i64>) -> String {
    match expires_at {
        None => "永久".to_string(),
        Some(t) => format!("至 {}", util::format_local(t)),
    }
}

/// 规则详情字段（审计详情面板展示）
pub fn rule_fields(rule: &Rule) -> Vec<AuditField> {
    vec![
        AuditField::new("规则ID", rule.id.to_string()),
        AuditField::new("方向", rule.direction.label()),
        AuditField::new("动作", rule.action.label()),
        AuditField::new("协议", rule.protocol.label()),
        AuditField::new("源地址", rule.source.clone()),
        AuditField::new("目的地址", rule.destination.clone()),
        AuditField::new("端口", rule.ports_display()),
        AuditField::new(
            "网卡接口",
            rule.interface.clone().unwrap_or_else(|| "不限".to_string()),
        ),
        AuditField::new("有效期", expiry_text(rule.expires_at)),
        AuditField::new("状态", if rule.enabled { "启用" } else { "已禁用" }),
        AuditField::new(
            "备注",
            if rule.comment.is_empty() {
                "-".to_string()
            } else {
                rule.comment.clone()
            },
        ),
    ]
}

/// 规则统计
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct RuleCounts {
    pub total: usize,
    pub inbound: usize,
    pub outbound: usize,
    pub temporary: usize,
    pub expiring_soon: usize,
}

impl AppState {
    pub async fn rule_counts(&self) -> RuleCounts {
        let now = util::now();
        let store = self.rules.lock().await;
        let mut c = RuleCounts::default();
        for rule in store.list() {
            c.total += 1;
            match rule.direction {
                Direction::Inbound => c.inbound += 1,
                Direction::Outbound => c.outbound += 1,
            }
            if let Some(t) = rule.expires_at {
                c.temporary += 1;
                if t > now && t <= now + 86_400 {
                    c.expiring_soon += 1;
                }
            }
        }
        c
    }

    /// 新增规则：校验 → 应用到后端 → 持久化 → 记审计
    pub async fn create_rule(&self, input: RuleInput, actor: &str, ip: &str) -> AppResult<Rule> {
        let _guard = self.fw_lock.lock().await;
        let now = util::now();
        let fields = match validate_rule_input(&input, now) {
            Ok(f) => f,
            Err(e) => {
                self.audit.record(
                    actor,
                    ip,
                    "create_rule",
                    "failure",
                    format!("创建规则失败：{}", e),
                    vec![AuditField::new("错误", e.to_string())],
                );
                return Err(e);
            }
        };
        let enabled = input.enabled.unwrap_or(true);
        let mut store = self.rules.lock().await;
        let id = store.allocate_id();
        let rule = Rule {
            id,
            direction: fields.direction,
            action: fields.action,
            protocol: fields.protocol,
            source: fields.source,
            destination: fields.destination,
            port_start: fields.port_start,
            port_end: fields.port_end,
            interface: fields.interface,
            comment: fields.comment,
            expires_at: fields.expires_at,
            enabled,
            created_at: now,
            created_by: actor.to_string(),
            updated_at: now,
            updated_by: actor.to_string(),
        };
        if enabled {
            if let Err(e) = self.firewall.apply_add(&rule).await {
                let mut detail = rule_fields(&rule);
                detail.push(AuditField::new("错误", e.to_string()));
                detail.push(AuditField::new("后端引擎", self.firewall.display_name()));
                self.audit.record(
                    actor,
                    ip,
                    "create_rule",
                    "failure",
                    format!("创建规则 #{} 失败：后端应用失败", rule.id),
                    detail,
                );
                return Err(AppError::Backend(format!(
                    "应用规则到防火墙后端失败: {}",
                    e
                )));
            }
        }
        store.insert(rule.clone());
        if let Err(e) = store.save() {
            // 回滚后端
            if enabled {
                let _ = self.firewall.apply_remove(&rule).await;
            }
            store.remove(rule.id);
            return Err(e);
        }
        let mut detail = rule_fields(&rule);
        detail.push(AuditField::new("后端引擎", self.firewall.display_name()));
        self.audit.record(
            actor,
            ip,
            "create_rule",
            "success",
            format!("创建规则 #{}：{}", rule.id, rule_summary(&rule)),
            detail,
        );
        Ok(rule)
    }

    /// 修改规则
    pub async fn update_rule(
        &self,
        id: u64,
        input: RuleInput,
        actor: &str,
        ip: &str,
    ) -> AppResult<Rule> {
        let _guard = self.fw_lock.lock().await;
        let now = util::now();
        let fields = match validate_rule_input(&input, now) {
            Ok(f) => f,
            Err(e) => {
                self.audit.record(
                    actor,
                    ip,
                    "update_rule",
                    "failure",
                    format!("修改规则 #{} 失败：{}", id, e),
                    vec![
                        AuditField::new("规则ID", id.to_string()),
                        AuditField::new("错误", e.to_string()),
                    ],
                );
                return Err(e);
            }
        };
        let mut store = self.rules.lock().await;
        let Some(old) = store.get(id) else {
            return Err(AppError::NotFound(format!("规则 #{} 不存在", id)));
        };
        let enabled = input.enabled.unwrap_or(old.enabled);
        let new_rule = Rule {
            id,
            direction: fields.direction,
            action: fields.action,
            protocol: fields.protocol,
            source: fields.source,
            destination: fields.destination,
            port_start: fields.port_start,
            port_end: fields.port_end,
            interface: fields.interface,
            comment: fields.comment,
            expires_at: fields.expires_at,
            enabled,
            created_at: old.created_at,
            created_by: old.created_by.clone(),
            updated_at: now,
            updated_by: actor.to_string(),
        };

        if old.enabled {
            if let Err(e) = self.firewall.apply_remove(&old).await {
                logging::warn(format!("修改规则 #{} 时移除旧规则失败: {}", id, e));
            }
        }
        if enabled {
            if let Err(e) = self.firewall.apply_add(&new_rule).await {
                // 回滚旧规则
                if old.enabled {
                    let _ = self.firewall.apply_add(&old).await;
                }
                let mut detail = rule_fields(&new_rule);
                detail.push(AuditField::new("错误", e.to_string()));
                self.audit.record(
                    actor,
                    ip,
                    "update_rule",
                    "failure",
                    format!("修改规则 #{} 失败：后端应用失败", id),
                    detail,
                );
                return Err(AppError::Backend(format!(
                    "应用规则到防火墙后端失败: {}",
                    e
                )));
            }
        }
        store.replace(new_rule.clone());
        if let Err(e) = store.save() {
            // 持久化失败：将后端与内存状态回滚到修改前
            store.replace(old.clone());
            if enabled {
                let _ = self.firewall.apply_remove(&new_rule).await;
            }
            if old.enabled {
                let _ = self.firewall.apply_add(&old).await;
            }
            return Err(e);
        }
        let mut detail = rule_fields(&new_rule);
        detail.push(AuditField::new("变更前", rule_summary(&old)));
        detail.push(AuditField::new("后端引擎", self.firewall.display_name()));
        self.audit.record(
            actor,
            ip,
            "update_rule",
            "success",
            format!("修改规则 #{}：{}", id, rule_summary(&new_rule)),
            detail,
        );
        Ok(new_rule)
    }

    /// 删除规则
    pub async fn delete_rule(&self, id: u64, actor: &str, ip: &str) -> AppResult<Rule> {
        let _guard = self.fw_lock.lock().await;
        let mut store = self.rules.lock().await;
        let Some(rule) = store.get(id) else {
            return Err(AppError::NotFound(format!("规则 #{} 不存在", id)));
        };
        if rule.enabled {
            if let Err(e) = self.firewall.apply_remove(&rule).await {
                let mut detail = rule_fields(&rule);
                detail.push(AuditField::new("错误", e.to_string()));
                self.audit.record(
                    actor,
                    ip,
                    "delete_rule",
                    "failure",
                    format!("删除规则 #{} 失败：后端移除失败", id),
                    detail,
                );
                return Err(AppError::Backend(format!(
                    "从防火墙后端移除规则失败: {}",
                    e
                )));
            }
        }
        store.remove(id);
        store.save()?;
        let mut detail = rule_fields(&rule);
        detail.push(AuditField::new("后端引擎", self.firewall.display_name()));
        self.audit.record(
            actor,
            ip,
            "delete_rule",
            "success",
            format!("删除规则 #{}：{}", id, rule_summary(&rule)),
            detail,
        );
        Ok(rule)
    }

    /// 启用 / 禁用规则
    pub async fn toggle_rule(
        &self,
        id: u64,
        enabled: bool,
        actor: &str,
        ip: &str,
    ) -> AppResult<Rule> {
        let _guard = self.fw_lock.lock().await;
        let now = util::now();
        let mut store = self.rules.lock().await;
        let Some(mut rule) = store.get(id) else {
            return Err(AppError::NotFound(format!("规则 #{} 不存在", id)));
        };
        if enabled && rule.is_expired(now) {
            return Err(AppError::BadRequest("规则已过期，无法启用".into()));
        }
        if enabled {
            if let Err(e) = self.firewall.apply_add(&rule).await {
                self.audit.record(
                    actor,
                    ip,
                    "toggle_rule",
                    "failure",
                    format!("启用规则 #{} 失败", id),
                    vec![
                        AuditField::new("规则ID", id.to_string()),
                        AuditField::new("错误", e.to_string()),
                    ],
                );
                return Err(AppError::Backend(format!("启用规则失败: {}", e)));
            }
        } else if let Err(e) = self.firewall.apply_remove(&rule).await {
            self.audit.record(
                actor,
                ip,
                "toggle_rule",
                "failure",
                format!("禁用规则 #{} 失败", id),
                vec![
                    AuditField::new("规则ID", id.to_string()),
                    AuditField::new("错误", e.to_string()),
                ],
            );
            return Err(AppError::Backend(format!("禁用规则失败: {}", e)));
        }
        rule.enabled = enabled;
        rule.updated_at = now;
        rule.updated_by = actor.to_string();
        store.replace(rule.clone());
        store.save()?;
        let action_text = if enabled { "启用" } else { "禁用" };
        let mut detail = rule_fields(&rule);
        detail.push(AuditField::new("操作", action_text));
        self.audit.record(
            actor,
            ip,
            "toggle_rule",
            "success",
            format!("{}规则 #{}：{}", action_text, id, rule_summary(&rule)),
            detail,
        );
        Ok(rule)
    }

    /// 清理已到期的临时规则（调用方需持有 fw_lock）
    async fn expire_due_locked(&self) -> usize {
        let now = util::now();
        let mut store = self.rules.lock().await;
        let due = store.due_rules(now);
        let mut removed = 0usize;
        for rule in due {
            if rule.enabled {
                if let Err(e) = self.firewall.apply_remove(&rule).await {
                    logging::warn(format!("临时规则 #{} 到期移除失败，将重试: {}", rule.id, e));
                    self.audit.record(
                        "system",
                        "scheduler",
                        "expire_rule",
                        "failure",
                        format!("临时规则 #{} 到期自动移除失败，将稍后重试", rule.id),
                        vec![
                            AuditField::new("规则ID", rule.id.to_string()),
                            AuditField::new("错误", e.to_string()),
                        ],
                    );
                    continue;
                }
            }
            store.remove(rule.id);
            let _ = store.save();
            removed += 1;
            let mut detail = rule_fields(&rule);
            detail.push(AuditField::new(
                "到期时间",
                util::format_local(rule.expires_at.unwrap_or(now)),
            ));
            self.audit.record(
                "system",
                "scheduler",
                "expire_rule",
                "success",
                format!(
                    "临时规则 #{} 到期，已自动禁用并删除：{}",
                    rule.id,
                    rule_summary(&rule)
                ),
                detail,
            );
        }
        removed
    }

    /// 后台定时调用：清理到期规则，返回清理数量
    pub async fn expire_due_rules(&self) -> usize {
        let _guard = self.fw_lock.lock().await;
        self.expire_due_locked().await
    }

    /// 启动时将本地规则同步到后端（iptables 需要重建链）
    pub async fn sync_backend(&self) {
        let _guard = self.fw_lock.lock().await;
        let expired = self.expire_due_locked().await;
        if expired > 0 {
            logging::info(format!("启动时清理了 {} 条已到期规则", expired));
        }
        let rules: Vec<Rule> = {
            let store = self.rules.lock().await;
            store.list()
        };
        match self.firewall.sync(&rules).await {
            Ok(()) => logging::info(format!(
                "防火墙后端已就绪: {}（{} 条启用规则）",
                self.firewall.display_name(),
                rules.iter().filter(|r| r.enabled).count()
            )),
            Err(e) => logging::error(format!("同步规则到防火墙后端失败: {}", e)),
        }
        self.sync_fail2ban_locked().await;
    }

    /// 修改默认策略并应用到后端
    pub async fn update_settings(
        &self,
        new_settings: Settings,
        actor: &str,
        ip: &str,
    ) -> AppResult<Settings> {
        let _guard = self.fw_lock.lock().await;
        let old = {
            let s = self.settings.read().unwrap_or_else(|p| p.into_inner());
            s.clone()
        };
        for (direction, policy) in [
            (Direction::Inbound, new_settings.default_inbound),
            (Direction::Outbound, new_settings.default_outbound),
        ] {
            if let Err(e) = self.firewall.set_policy(direction, policy).await {
                let mut detail = vec![
                    AuditField::new("方向", direction.label()),
                    AuditField::new("目标策略", policy.label()),
                    AuditField::new("错误", e.to_string()),
                ];
                detail.push(AuditField::new("后端引擎", self.firewall.display_name()));
                self.audit.record(
                    actor,
                    ip,
                    "update_settings",
                    "failure",
                    format!("修改{}默认策略失败：{}", direction.label(), e),
                    detail,
                );
                return Err(AppError::Backend(format!(
                    "设置{}默认策略失败: {}",
                    direction.label(),
                    e
                )));
            }
        }
        save_settings(&self.paths, &new_settings)?;
        {
            let mut s = self.settings.write().unwrap_or_else(|p| p.into_inner());
            *s = new_settings.clone();
        }
        self.audit.record(
            actor,
            ip,
            "update_settings",
            "success",
            format!(
                "修改默认策略：入站 {}，出站 {}",
                new_settings.default_inbound.label(),
                new_settings.default_outbound.label()
            ),
            vec![
                AuditField::new("变更前入站策略", old.default_inbound.label()),
                AuditField::new("变更后入站策略", new_settings.default_inbound.label()),
                AuditField::new("变更前出站策略", old.default_outbound.label()),
                AuditField::new("变更后出站策略", new_settings.default_outbound.label()),
                AuditField::new("后端引擎", self.firewall.display_name()),
            ],
        );
        Ok(new_settings)
    }

    /// 启用 / 停用防火墙后端
    pub async fn set_firewall_enabled(
        &self,
        enabled: bool,
        actor: &str,
        ip: &str,
    ) -> AppResult<()> {
        let _guard = self.fw_lock.lock().await;
        let action = if enabled {
            "firewall_enable"
        } else {
            "firewall_disable"
        };
        let text = if enabled { "启用" } else { "停用" };
        if let Err(e) = self.firewall.set_enabled(enabled).await {
            self.audit.record(
                actor,
                ip,
                action,
                "failure",
                format!("{}防火墙失败：{}", text, e),
                vec![
                    AuditField::new("后端引擎", self.firewall.display_name()),
                    AuditField::new("错误", e.to_string()),
                ],
            );
            return Err(AppError::Backend(format!("{}防火墙失败: {}", text, e)));
        }
        // 启用后重新同步已启用规则（对 iptables 重建链尤其重要）
        if enabled {
            let rules: Vec<Rule> = {
                let store = self.rules.lock().await;
                store.list()
            };
            if let Err(e) = self.firewall.sync(&rules).await {
                logging::warn(format!("启用防火墙后同步规则失败: {}", e));
            }
            self.sync_fail2ban_locked().await;
        }
        self.audit.record(
            actor,
            ip,
            action,
            "success",
            format!("{}防火墙后端（{}）", text, self.firewall.display_name()),
            vec![AuditField::new("后端引擎", self.firewall.display_name())],
        );
        Ok(())
    }

    /// 导出规则文档（`direction = None` 表示全部规则），并记录导出审计
    pub async fn export_rules_document(
        &self,
        direction: Option<Direction>,
        actor: &str,
        ip: &str,
        channel: &str,
    ) -> ExportDocument {
        let now = util::now();
        let rules: Vec<Rule> = {
            let store = self.rules.lock().await;
            store
                .list()
                .into_iter()
                .filter(|r| direction.is_none_or(|d| r.direction == d))
                .collect()
        };
        let doc = transfer::build_export_document(&rules, actor, now);
        let inbound = doc
            .rules
            .iter()
            .filter(|r| r.direction == Direction::Inbound)
            .count();
        let outbound = doc.rules.len() - inbound;
        let temporary = doc.rules.iter().filter(|r| r.expires_at.is_some()).count();
        let scope = match direction {
            None => "全部规则",
            Some(Direction::Inbound) => "入站规则",
            Some(Direction::Outbound) => "出站规则",
        };
        self.audit.record(
            actor,
            ip,
            "export_rules",
            "success",
            format!(
                "导出{} {} 条（入站 {} 条，出站 {} 条）",
                scope,
                doc.rules.len(),
                inbound,
                outbound
            ),
            vec![
                AuditField::new("导出范围", scope),
                AuditField::new("导出条数", doc.rules.len().to_string()),
                AuditField::new("入站条数", inbound.to_string()),
                AuditField::new("出站条数", outbound.to_string()),
                AuditField::new("临时规则", temporary.to_string()),
                AuditField::new("操作方式", channel_label(channel)),
            ],
        );
        doc
    }

    /// 批量导入规则：
    /// 校验 → 跳过已过期与重复规则 → 逐条应用到防火墙后端 → 持久化 → 写一条汇总审计。
    /// 单条规则失败不影响其他规则，失败原因在返回结果的 errors 中给出。
    pub async fn import_rules(
        &self,
        inputs: Vec<RuleInput>,
        source: &str,
        actor: &str,
        ip: &str,
        channel: &str,
    ) -> AppResult<ImportOutcome> {
        let _guard = self.fw_lock.lock().await;
        // 先清理已到期的临时规则，避免干扰去重与统计
        let _ = self.expire_due_locked().await;
        let now = util::now();
        let mut store = self.rules.lock().await;
        let existing = store.list();
        let plan = transfer::plan_import(&inputs, &existing, now);

        let mut outcome = ImportOutcome {
            total: plan.total,
            skipped_duplicate: plan.skipped_duplicate,
            skipped_expired: plan.skipped_expired,
            errors: plan.errors,
            ..Default::default()
        };
        let mut new_rules: Vec<Rule> = Vec::new();
        for planned in plan.planned {
            let id = store.allocate_id();
            let f = planned.fields;
            let rule = Rule {
                id,
                direction: f.direction,
                action: f.action,
                protocol: f.protocol,
                source: f.source,
                destination: f.destination,
                port_start: f.port_start,
                port_end: f.port_end,
                interface: f.interface,
                comment: f.comment,
                expires_at: f.expires_at,
                enabled: planned.enabled,
                created_at: now,
                created_by: actor.to_string(),
                updated_at: now,
                updated_by: actor.to_string(),
            };
            if rule.enabled {
                if let Err(e) = self.firewall.apply_add(&rule).await {
                    outcome.errors.push(ImportIssue {
                        index: planned.index,
                        message: format!("应用到防火墙后端失败: {}", e),
                    });
                    continue;
                }
            }
            store.insert(rule.clone());
            new_rules.push(rule);
        }

        outcome.errors.sort_by_key(|e| e.index);
        outcome.imported = new_rules.len();
        outcome.failed = outcome.errors.len();
        outcome.created_ids = new_rules.iter().map(|r| r.id).collect();

        if !new_rules.is_empty() {
            if let Err(e) = store.save() {
                // 持久化失败：回滚本次新增，保持后端与规则库一致
                for rule in &new_rules {
                    if rule.enabled {
                        let _ = self.firewall.apply_remove(rule).await;
                    }
                    store.remove(rule.id);
                }
                return Err(e);
            }
        }
        drop(store);

        let mut detail = vec![
            AuditField::new("来源", source.to_string()),
            AuditField::new("操作方式", channel_label(channel)),
            AuditField::new("共解析", outcome.total.to_string()),
            AuditField::new("新增", outcome.imported.to_string()),
            AuditField::new("跳过（重复）", outcome.skipped_duplicate.to_string()),
            AuditField::new("跳过（已过期）", outcome.skipped_expired.to_string()),
            AuditField::new("失败", outcome.failed.to_string()),
            AuditField::new("后端引擎", self.firewall.display_name()),
        ];
        if !outcome.created_ids.is_empty() {
            detail.push(AuditField::new(
                "新增规则ID",
                transfer::format_id_list(&outcome.created_ids),
            ));
        }
        if !outcome.errors.is_empty() {
            detail.push(AuditField::new(
                "错误",
                transfer::format_issues(&outcome.errors),
            ));
        }
        self.audit.record(
            actor,
            ip,
            "import_rules",
            outcome.audit_result(),
            outcome.summary(),
            detail,
        );
        Ok(outcome)
    }

    /// 仅计算导入计划（dry-run：不校验后端、不修改规则库、不写审计）
    pub async fn dry_run_import(&self, inputs: &[RuleInput]) -> ImportPlan {
        let now = util::now();
        let store = self.rules.lock().await;
        let existing = store.list();
        transfer::plan_import(inputs, &existing, now)
    }
}

fn channel_label(channel: &str) -> &'static str {
    if channel == "cli" {
        "命令行"
    } else {
        "网页"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use crate::config::{AppConfig, Paths};
    use crate::firewall::mock::MockFirewall;
    use crate::models::{Action, Direction, Policy, Protocol, Role};
    use crate::rules::RuleStore;
    use crate::users::UserStore;
    use std::sync::Arc;

    fn test_state() -> (tempfile::TempDir, AppState) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        paths.ensure_dirs().unwrap();
        let (users, _) = UserStore::load_or_create(&paths, false).unwrap();
        let rules = RuleStore::load(paths.rules_file());
        let audit = AuditLog::load(paths.audit_file());
        let state = AppState::new(
            paths,
            AppConfig::default(),
            users,
            rules,
            audit,
            Arc::new(MockFirewall::new()),
        );
        (dir, state)
    }

    fn input(port: u16, expires_at: Option<i64>) -> RuleInput {
        RuleInput {
            direction: Direction::Inbound,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            source: Some("192.168.1.0/24".into()),
            destination: Some("any".into()),
            port_start: Some(port),
            port_end: None,
            interface: None,
            comment: Some("测试".into()),
            expires_at,
            enabled: None,
        }
    }

    #[tokio::test]
    async fn create_update_toggle_delete_flow() {
        let (_dir, state) = test_state();
        let rule = state
            .create_rule(input(22, None), "admin", "127.0.0.1")
            .await
            .unwrap();
        assert_eq!(rule.id, 1);
        assert!(rule.enabled);
        assert_eq!(state.rule_counts().await.total, 1);

        // 重复端口更新
        let updated = state
            .update_rule(1, input(2222, None), "admin", "127.0.0.1")
            .await
            .unwrap();
        assert_eq!(updated.port_start, Some(2222));

        // 禁用
        let t = state
            .toggle_rule(1, false, "admin", "127.0.0.1")
            .await
            .unwrap();
        assert!(!t.enabled);
        // 启用
        let t = state
            .toggle_rule(1, true, "admin", "127.0.0.1")
            .await
            .unwrap();
        assert!(t.enabled);

        // 删除
        state.delete_rule(1, "admin", "127.0.0.1").await.unwrap();
        assert_eq!(state.rule_counts().await.total, 0);
        assert!(matches!(
            state.delete_rule(1, "admin", "127.0.0.1").await,
            Err(AppError::NotFound(_))
        ));

        // 审计记录了全部成功操作
        assert_eq!(state.audit.count_all(), 5);
    }

    #[tokio::test]
    async fn invalid_input_is_audited_as_failure() {
        let (_dir, state) = test_state();
        let mut bad = input(22, None);
        bad.source = Some("not-an-ip".into());
        assert!(matches!(
            state.create_rule(bad, "admin", "127.0.0.1").await,
            Err(AppError::BadRequest(_))
        ));
        let (entries, _) = state.audit.query(&crate::audit::AuditQuery {
            page: 1,
            page_size: 10,
            ..Default::default()
        });
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].result, "failure");
    }

    #[tokio::test]
    async fn expired_rules_are_removed_with_audit() {
        let (_dir, state) = test_state();
        let now = util::now();
        state
            .create_rule(input(22, Some(now + 3600)), "admin", "127.0.0.1")
            .await
            .unwrap();
        state
            .create_rule(input(80, None), "admin", "127.0.0.1")
            .await
            .unwrap();
        // 尚未到期
        assert_eq!(state.expire_due_rules().await, 0);
        assert_eq!(state.rule_counts().await.total, 2);

        // 手动把第一条改成过期
        {
            let mut store = state.rules.lock().await;
            let mut r = store.get(1).unwrap();
            r.expires_at = Some(now - 1);
            store.replace(r);
        }
        assert_eq!(state.expire_due_rules().await, 1);
        assert_eq!(state.rule_counts().await.total, 1);
        assert_eq!(state.rule_counts().await.temporary, 0);
        let (entries, _) = state.audit.query(&crate::audit::AuditQuery {
            action: Some("expire_rule".into()),
            page: 1,
            page_size: 10,
            ..Default::default()
        });
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].user, "system");
        assert_eq!(entries[0].result, "success");
    }

    #[tokio::test]
    async fn settings_update_applies_and_persists() {
        let (_dir, state) = test_state();
        let new = Settings {
            default_inbound: Policy::Allow,
            default_outbound: Policy::Deny,
        };
        let saved = state
            .update_settings(new, "admin", "127.0.0.1")
            .await
            .unwrap();
        assert_eq!(saved.default_inbound, Policy::Allow);
        let (inb, outb) = state.firewall.current_policies().await;
        assert_eq!(inb, Some(Policy::Allow));
        assert_eq!(outb, Some(Policy::Deny));
        assert_eq!(
            crate::state::load_settings(&state.paths).default_inbound,
            Policy::Allow
        );
    }

    #[tokio::test]
    async fn firewall_toggle_is_supported() {
        let (_dir, state) = test_state();
        state
            .set_firewall_enabled(false, "admin", "127.0.0.1")
            .await
            .unwrap();
        assert!(!state.firewall.is_running().await);
        state
            .set_firewall_enabled(true, "admin", "127.0.0.1")
            .await
            .unwrap();
        assert!(state.firewall.is_running().await);
    }

    #[test]
    fn summary_text_is_readable() {
        let rule = Rule {
            id: 1,
            direction: Direction::Inbound,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            source: "192.168.1.0/24".into(),
            destination: "any".into(),
            port_start: Some(22),
            port_end: Some(22),
            interface: None,
            comment: String::new(),
            expires_at: Some(2_000),
            enabled: true,
            created_at: 0,
            created_by: "admin".into(),
            updated_at: 0,
            updated_by: "admin".into(),
        };
        assert_eq!(
            rule_summary(&rule),
            "允许 入站 TCP 端口 22 源 192.168.1.0/24 目的 any 临时"
        );
        assert_eq!(expiry_text(None), "永久");
        let _ = Role::Admin;
    }

    fn import_input(
        direction: Direction,
        protocol: Protocol,
        port: Option<u16>,
        source: &str,
        comment: &str,
        expires_at: Option<i64>,
    ) -> RuleInput {
        RuleInput {
            direction,
            action: Action::Allow,
            protocol,
            source: Some(source.into()),
            destination: Some("any".into()),
            port_start: port,
            port_end: port,
            interface: None,
            comment: Some(comment.into()),
            expires_at,
            enabled: Some(true),
        }
    }

    #[tokio::test]
    async fn import_export_round_trip_with_dedupe_and_expiry() {
        let (_dir, state) = test_state();
        let now = util::now();

        // 1) 导入：2 条有效 + 1 条（批内重复） + 1 条已过期 + 1 条无效
        let inputs = vec![
            import_input(
                Direction::Inbound,
                Protocol::Tcp,
                Some(22),
                "192.168.1.0/24",
                "ssh",
                None,
            ),
            import_input(
                Direction::Outbound,
                Protocol::Udp,
                Some(53),
                "any",
                "dns",
                Some(now + 3600),
            ),
            import_input(
                Direction::Inbound,
                Protocol::Tcp,
                Some(22),
                "192.168.1.0/24",
                "ssh",
                None,
            ),
            import_input(
                Direction::Inbound,
                Protocol::Tcp,
                Some(80),
                "any",
                "expired",
                Some(now - 10),
            ),
            RuleInput {
                port_start: Some(100),
                port_end: Some(50),
                ..import_input(
                    Direction::Inbound,
                    Protocol::Tcp,
                    Some(100),
                    "any",
                    "bad range",
                    None,
                )
            },
        ];
        let out = state
            .import_rules(inputs.clone(), "rules.json", "admin", "127.0.0.1", "web")
            .await
            .unwrap();
        assert_eq!(out.total, 5);
        assert_eq!(out.imported, 2);
        assert_eq!(out.skipped_duplicate, 1);
        assert_eq!(out.skipped_expired, 1);
        assert_eq!(out.failed, 1);
        assert_eq!(out.errors[0].index, 5);
        assert_eq!(out.audit_result(), "partial");
        assert_eq!(out.created_ids, vec![1, 2]);
        assert_eq!(state.rule_counts().await.total, 2);
        assert_eq!(state.rule_counts().await.temporary, 1);

        // 2) 再次导入同一批：有效规则成为重复项，过期仍被跳过，无效仍失败
        let again = state
            .import_rules(inputs, "rules.json", "admin", "127.0.0.1", "web")
            .await
            .unwrap();
        assert_eq!(again.imported, 0);
        assert_eq!(again.skipped_duplicate, 3);
        assert_eq!(again.skipped_expired, 1);
        assert_eq!(again.failed, 1);
        assert_eq!(again.audit_result(), "failure");
        assert_eq!(state.rule_counts().await.total, 2);

        // 3) 导出全部 → 解析 → 在一台全新实例上导入，应得到相同的两条规则
        let doc = state
            .export_rules_document(None, "admin", "127.0.0.1", "web")
            .await;
        assert_eq!(doc.format, transfer::EXPORT_FORMAT);
        assert_eq!(doc.rules.len(), 2);
        let json = transfer::export_to_json(&doc).unwrap();
        let parsed = transfer::parse_import_json(&json).unwrap();

        let (_dir2, state2) = test_state();
        let imported = state2
            .import_rules(parsed, "export.json", "admin", "127.0.0.1", "web")
            .await
            .unwrap();
        assert_eq!(imported.imported, 2);
        assert_eq!(imported.failed, 0);
        assert_eq!(imported.audit_result(), "success");
        let rules2 = state2.rules.lock().await.list();
        assert_eq!(rules2[0].source, "192.168.1.0/24");
        assert_eq!(rules2[1].direction, Direction::Outbound);
        assert!(rules2[1].expires_at.is_some());

        // 4) 导出可按方向筛选，并记录审计
        let only_in = state
            .export_rules_document(Some(Direction::Inbound), "ops", "10.0.0.8", "cli")
            .await;
        assert_eq!(only_in.rules.len(), 1);
        assert_eq!(only_in.rules[0].direction, Direction::Inbound);
        assert_eq!(only_in.exported_by, "ops");

        let (exports, _) = state.audit.query(&crate::audit::AuditQuery {
            action: Some("export_rules".into()),
            page: 1,
            page_size: 10,
            ..Default::default()
        });
        assert_eq!(exports.len(), 2);
        assert!(exports.iter().all(|e| e.result == "success"));
        let (imports, _) = state.audit.query(&crate::audit::AuditQuery {
            action: Some("import_rules".into()),
            page: 1,
            page_size: 10,
            ..Default::default()
        });
        assert_eq!(imports.len(), 2);
        assert!(imports.iter().any(|e| e.result == "partial"));
    }

    #[tokio::test]
    async fn dry_run_import_has_no_side_effects() {
        let (_dir, state) = test_state();
        let inputs = vec![
            import_input(
                Direction::Inbound,
                Protocol::Tcp,
                Some(22),
                "any",
                "ssh",
                None,
            ),
            import_input(
                Direction::Inbound,
                Protocol::Tcp,
                Some(80),
                "any",
                "web",
                None,
            ),
        ];
        let plan = state.dry_run_import(&inputs).await;
        assert_eq!(plan.total, 2);
        assert_eq!(plan.planned.len(), 2);
        assert!(plan.errors.is_empty());
        // 规则库与审计均未变化
        assert_eq!(state.rule_counts().await.total, 0);
        assert_eq!(state.audit.count_all(), 0);

        // 真正导入后，dry-run 这 2 条均应识别为重复
        state
            .import_rules(inputs.clone(), "rules.json", "admin", "127.0.0.1", "web")
            .await
            .unwrap();
        let plan2 = state.dry_run_import(&inputs).await;
        assert!(plan2.planned.is_empty());
        assert_eq!(plan2.skipped_duplicate, 2);
    }
}
