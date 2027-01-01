use std::net::IpAddr;
use std::str::FromStr;

use serde::Serialize;

use crate::audit::AuditField;
use crate::error::{AppError, AppResult};
use crate::logging;
use crate::models::BanAction;
use crate::state::AppState;
use crate::util;

use super::engine::{self, FailureOutcome};
use super::model::{BanState, Fail2banConfig, RiskRecord, RiskSource, RiskView};
use super::store;

/// 自动操作在审计中的操作人 / 来源（与到期规则清理的 system / scheduler 风格一致）
pub const SYSTEM_USER: &str = "system";
pub const SYSTEM_IP: &str = "fail2ban";

/// 自动解封失败后的重试间隔（秒）
const UNBAN_RETRY_SECS: i64 = 30;

/// fail2ban 统计
#[derive(Debug, Clone, Serialize)]
pub struct Fail2banStats {
    pub total_risk: usize,
    pub banned: usize,
    pub permanent: usize,
    pub idle: usize,
}

/// 返回给前端 / API 的完整快照
#[derive(Debug, Clone, Serialize)]
pub struct Fail2banSnapshot {
    pub config: Fail2banConfig,
    pub records: Vec<RiskView>,
    pub stats: Fail2banStats,
    pub server_time: i64,
}

fn normalize_ip(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("请输入 IP 地址".into()));
    }
    IpAddr::from_str(trimmed)
        .map(|ip| ip.to_string())
        .map_err(|_| AppError::BadRequest(format!("IP 地址格式无效: {}", trimmed)))
}

fn sources_text(cfg: &Fail2banConfig) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if cfg.ssh_enabled {
        parts.push("SSH 日志");
    }
    if cfg.web_enabled {
        parts.push("Web 日志");
    }
    if cfg.panel_login_enabled {
        parts.push("面板登录");
    }
    if parts.is_empty() {
        "无".to_string()
    } else {
        parts.join(" / ")
    }
}

/// 封禁动作的审计详情
fn ban_detail(record: &RiskRecord, cfg: &Fail2banConfig, mode: &str) -> Vec<AuditField> {
    let duration = record
        .ban_expires_at
        .map(|t| t.saturating_sub(record.ban_started_at.unwrap_or(t)).max(0) as u64);
    vec![
        AuditField::new("IP", record.ip.clone()),
        AuditField::new("操作方式", mode),
        AuditField::new("累计封禁次数", format!("第 {} 次", record.offense_count)),
        AuditField::new("封禁时长", engine::ban_duration_text(duration)),
        AuditField::new(
            "到期时间",
            match record.ban_expires_at {
                Some(t) => util::format_local(t),
                None => "永久".to_string(),
            },
        ),
        AuditField::new("封禁动作", record.ban_action_or(cfg).label()),
        AuditField::new("来源", record.last_source.label()),
    ]
}

impl AppState {
    /// 构造 fail2ban 状态快照（配置 + 风险 / 封禁列表 + 统计）
    pub async fn fail2ban_snapshot(&self) -> Fail2banSnapshot {
        let now = util::now();
        let fb = self.fail2ban.lock().await;
        let cfg = fb.config.clone();
        let records: Vec<RiskView> = fb
            .store
            .list()
            .into_iter()
            .map(|r| RiskView::new(r, &cfg, now))
            .collect();
        let banned = records
            .iter()
            .filter(|v| v.state == BanState::Banned)
            .count();
        let permanent = records
            .iter()
            .filter(|v| v.state == BanState::Permanent)
            .count();
        let stats = Fail2banStats {
            total_risk: records.len(),
            banned,
            permanent,
            idle: records.len() - banned - permanent,
        };
        Fail2banSnapshot {
            config: cfg,
            records,
            stats,
            server_time: now,
        }
    }

    /// 修改 fail2ban 配置（校验 → 落盘 → 生效并重建日志读取器 → 审计）
    pub async fn update_fail2ban_config(
        &self,
        cfg: Fail2banConfig,
        actor: &str,
        ip: &str,
    ) -> AppResult<Fail2banConfig> {
        let new_cfg = match cfg.normalize_and_validate() {
            Ok(c) => c,
            Err(e) => {
                self.audit.record(
                    actor,
                    ip,
                    "update_fail2ban",
                    "failure",
                    format!("修改入侵防护设置失败：{}", e),
                    vec![AuditField::new("错误", e.to_string())],
                );
                return Err(e);
            }
        };
        let mut fb = self.fail2ban.lock().await;
        let old = fb.config.clone();
        if let Err(e) = store::save_fail2ban_config(&self.paths, &new_cfg) {
            self.audit.record(
                actor,
                ip,
                "update_fail2ban",
                "failure",
                format!("保存入侵防护设置失败：{}", e),
                vec![AuditField::new("错误", e.to_string())],
            );
            return Err(e);
        }
        fb.config = new_cfg.clone();
        fb.reconcile_tails();
        let detail = vec![
            AuditField::new("启用", if new_cfg.enabled { "是" } else { "否" }),
            AuditField::new("监控来源", sources_text(&new_cfg)),
            AuditField::new(
                "统计阈值",
                format!(
                    "{} 次 / {}",
                    new_cfg.max_retry,
                    engine::format_duration_secs(new_cfg.find_time_secs)
                ),
            ),
            AuditField::new(
                "首次封禁时长",
                engine::format_duration_secs(new_cfg.base_bantime_secs),
            ),
            AuditField::new(
                "封禁倍率",
                format!(
                    "{} 倍（第 {} 次封禁起永久）",
                    new_cfg.ban_multiplier, new_cfg.permanent_after_offenses
                ),
            ),
            AuditField::new("封禁动作", new_cfg.ban_action.label()),
            AuditField::new(
                "白名单",
                if new_cfg.ignore_cidrs.is_empty() {
                    "-".to_string()
                } else {
                    new_cfg.ignore_cidrs.join(", ")
                },
            ),
            AuditField::new(
                "变更前",
                format!(
                    "阈值 {} 次 / {} 秒；首次 {} 秒 × {} 倍；永久阈值 {} 次",
                    old.max_retry,
                    old.find_time_secs,
                    old.base_bantime_secs,
                    old.ban_multiplier,
                    old.permanent_after_offenses
                ),
            ),
        ];
        self.audit.record(
            actor,
            ip,
            "update_fail2ban",
            "success",
            format!(
                "修改入侵防护设置：{} 次 / {} 内封禁，首次 {}，{} 倍递增，第 {} 次封禁起永久",
                new_cfg.max_retry,
                engine::format_duration_secs(new_cfg.find_time_secs),
                engine::format_duration_secs(new_cfg.base_bantime_secs),
                new_cfg.ban_multiplier,
                new_cfg.permanent_after_offenses
            ),
            detail,
        );
        Ok(new_cfg)
    }

    /// 管理员手动封禁 IP（`duration_secs = None` 表示永久封禁）
    pub async fn fail2ban_manual_ban(
        &self,
        raw_ip: &str,
        duration_secs: Option<u64>,
        actor: &str,
        ip: &str,
    ) -> AppResult<RiskView> {
        let key = normalize_ip(raw_ip)?;
        if let Some(secs) = duration_secs {
            if secs == 0 || secs > 365 * 86_400 {
                return Err(AppError::BadRequest(
                    "封禁时长需在 1 秒至 365 天之间".into(),
                ));
            }
        }
        let _guard = self.fw_lock.lock().await;
        let mut fb = self.fail2ban.lock().await;
        let now = util::now();
        let cfg = fb.config.clone();
        let old = fb.store.get(&key).cloned();
        if old.as_ref().is_some_and(|r| r.is_banned()) {
            return Err(AppError::Conflict(format!(
                "IP {} 已处于封禁状态，请先解封",
                key
            )));
        }
        let action = cfg.ban_action;
        let mut record = old
            .clone()
            .unwrap_or_else(|| RiskRecord::new(key.clone(), RiskSource::Manual, now));
        record.ban_started_at = Some(now);
        record.ban_expires_at = duration_secs.map(|s| now + s as i64);
        record.ban_action = Some(action);
        record.last_seen_at = now;
        record.last_source = RiskSource::Manual;

        if let Err(e) = self.firewall.apply_ban(&key, action).await {
            self.audit.record(
                actor,
                ip,
                "ban_ip",
                "failure",
                format!("手动封禁 IP {} 失败：后端应用失败", key),
                vec![
                    AuditField::new("IP", key.clone()),
                    AuditField::new("操作方式", "手动"),
                    AuditField::new("错误", e.to_string()),
                    AuditField::new("后端引擎", self.firewall.display_name()),
                ],
            );
            return Err(AppError::Backend(format!("封禁 IP 失败: {}", e)));
        }
        fb.store.insert(record.clone());
        if let Err(e) = fb.store.save() {
            // 回滚：撤销后端封禁并恢复原记录
            let _ = self.firewall.remove_ban(&key, action).await;
            match old {
                Some(o) => fb.store.insert(o),
                None => {
                    fb.store.remove(&key);
                }
            }
            self.audit.record(
                actor,
                ip,
                "ban_ip",
                "failure",
                format!("手动封禁 IP {} 失败：保存记录失败", key),
                vec![
                    AuditField::new("IP", key.clone()),
                    AuditField::new("操作方式", "手动"),
                    AuditField::new("错误", e.to_string()),
                ],
            );
            return Err(e);
        }
        let detail = ban_detail(&record, &cfg, "手动");
        self.audit.record(
            actor,
            ip,
            "ban_ip",
            "success",
            format!(
                "手动封禁 IP {}：{}",
                key,
                engine::ban_duration_text(duration_secs)
            ),
            detail,
        );
        Ok(RiskView::new(record, &cfg, now))
    }

    /// 管理员手动解封 IP（保留风险记录与累计封禁次数）
    pub async fn fail2ban_manual_unban(
        &self,
        raw_ip: &str,
        actor: &str,
        ip: &str,
    ) -> AppResult<RiskView> {
        let key = normalize_ip(raw_ip)?;
        let _guard = self.fw_lock.lock().await;
        let mut fb = self.fail2ban.lock().await;
        let now = util::now();
        let cfg = fb.config.clone();
        let Some(previous) = fb.store.get(&key).cloned() else {
            return Err(AppError::NotFound(format!("IP {} 不存在风险记录", key)));
        };
        if !previous.is_banned() {
            return Err(AppError::BadRequest(format!(
                "IP {} 当前未处于封禁状态",
                key
            )));
        }
        let action = previous.ban_action_or(&cfg);
        if let Err(e) = self.firewall.remove_ban(&key, action).await {
            self.audit.record(
                actor,
                ip,
                "unban_ip",
                "failure",
                format!("手动解封 IP {} 失败：后端移除失败", key),
                vec![
                    AuditField::new("IP", key.clone()),
                    AuditField::new("操作方式", "手动"),
                    AuditField::new("错误", e.to_string()),
                    AuditField::new("后端引擎", self.firewall.display_name()),
                ],
            );
            return Err(AppError::Backend(format!("解封 IP 失败: {}", e)));
        }
        let mut record = previous.clone();
        let was_permanent = record.is_permanent_ban();
        record.clear_ban(now);
        fb.store.insert(record.clone());
        fb.unban_retry_at.remove(&key);
        if let Err(e) = fb.store.save() {
            fb.store.insert(previous.clone());
            let _ = self.firewall.apply_ban(&key, action).await;
            self.audit.record(
                actor,
                ip,
                "unban_ip",
                "failure",
                format!("手动解封 IP {} 失败：保存记录失败", key),
                vec![
                    AuditField::new("IP", key.clone()),
                    AuditField::new("操作方式", "手动"),
                    AuditField::new("错误", e.to_string()),
                ],
            );
            return Err(e);
        }
        let detail = vec![
            AuditField::new("IP", key.clone()),
            AuditField::new("操作方式", "手动"),
            AuditField::new("原封禁类型", if was_permanent { "永久" } else { "临时" }),
            AuditField::new("累计封禁次数", format!("{} 次", record.offense_count)),
            AuditField::new(
                "备注",
                "风险记录与累计封禁次数保留，下次再犯封禁时长继续递增",
            ),
            AuditField::new("后端引擎", self.firewall.display_name()),
        ];
        self.audit.record(
            actor,
            ip,
            "unban_ip",
            "success",
            format!(
                "手动解封 IP {}（风险记录与累计封禁 {} 次保留）",
                key, record.offense_count
            ),
            detail,
        );
        Ok(RiskView::new(record, &cfg, now))
    }

    /// 管理员删除风险记录（清零累计封禁次数；若在封禁中先解封）
    pub async fn fail2ban_forget(&self, raw_ip: &str, actor: &str, ip: &str) -> AppResult<String> {
        let key = normalize_ip(raw_ip)?;
        let _guard = self.fw_lock.lock().await;
        let mut fb = self.fail2ban.lock().await;
        let cfg = fb.config.clone();
        let Some(record) = fb.store.get(&key).cloned() else {
            return Err(AppError::NotFound(format!("IP {} 不存在风险记录", key)));
        };
        let was_banned = record.is_banned();
        if was_banned {
            let action = record.ban_action_or(&cfg);
            if let Err(e) = self.firewall.remove_ban(&key, action).await {
                self.audit.record(
                    actor,
                    ip,
                    "forget_ip",
                    "failure",
                    format!("删除风险记录 IP {} 失败：解除封禁失败", key),
                    vec![
                        AuditField::new("IP", key.clone()),
                        AuditField::new("错误", e.to_string()),
                        AuditField::new("后端引擎", self.firewall.display_name()),
                    ],
                );
                return Err(AppError::Backend(format!("解除封禁失败: {}", e)));
            }
        }
        fb.store.remove(&key);
        fb.unban_retry_at.remove(&key);
        if let Err(e) = fb.store.save() {
            if was_banned {
                let action = record.ban_action_or(&cfg);
                let _ = self.firewall.apply_ban(&key, action).await;
            }
            fb.store.insert(record);
            self.audit.record(
                actor,
                ip,
                "forget_ip",
                "failure",
                format!("删除风险记录 IP {} 失败：保存记录失败", key),
                vec![
                    AuditField::new("IP", key.clone()),
                    AuditField::new("错误", e.to_string()),
                ],
            );
            return Err(e);
        }
        let detail = vec![
            AuditField::new("IP", key.clone()),
            AuditField::new(
                "累计封禁次数",
                format!("{} 次（已清零）", record.offense_count),
            ),
            AuditField::new("原状态", if was_banned { "封禁中" } else { "未封禁" }),
            AuditField::new("备注", "风险记录已永久删除，下次再犯将重新从首次封禁开始"),
        ];
        self.audit.record(
            actor,
            ip,
            "forget_ip",
            "success",
            format!(
                "删除风险记录 IP {}：累计封禁 {} 次已清零",
                key, record.offense_count
            ),
            detail,
        );
        Ok(key)
    }

    /// 面板登录失败计入风险（由登录接口调用）
    pub async fn fail2ban_panel_failure(&self, raw_ip: &str) {
        let Ok(addr) = IpAddr::from_str(raw_ip.trim()) else {
            return;
        };
        {
            let fb = self.fail2ban.lock().await;
            if !fb.config.enabled || !fb.config.panel_login_enabled || fb.config.is_ignored(addr) {
                return;
            }
        }
        self.process_fail2ban_failures(vec![(addr, RiskSource::PanelLogin)])
            .await;
    }

    /// 后台定时任务：扫描日志 + 到期自动解封 + 处理失败计数（可能触发封禁）
    pub async fn fail2ban_tick(&self) {
        let events = {
            let mut fb = self.fail2ban.lock().await;
            fb.scan_logs()
        };
        self.expire_fail2ban_bans().await;
        if !events.is_empty() {
            self.process_fail2ban_failures(events).await;
        }
    }

    /// 处理失败事件：统计计数，达到阈值时自动封禁并审计（失败的封禁会回滚计数以便下次重试）
    pub(crate) async fn process_fail2ban_failures(&self, events: Vec<(IpAddr, RiskSource)>) {
        if events.is_empty() {
            return;
        }
        let _guard = self.fw_lock.lock().await;
        let mut fb = self.fail2ban.lock().await;
        if !fb.config.enabled {
            return;
        }
        let now = util::now();
        let cfg = fb.config.clone();
        let mut dirty = false;
        for (addr, source) in events {
            if !cfg.source_enabled(source) || cfg.is_ignored(addr) {
                continue;
            }
            let key = addr.to_string();
            let old = fb.store.get(&key).cloned();
            let mut record = old
                .clone()
                .unwrap_or_else(|| RiskRecord::new(key.clone(), source, now));
            match engine::register_failure(&mut record, &cfg, source, now) {
                FailureOutcome::Ignored => continue,
                FailureOutcome::Counted => {
                    fb.store.insert(record);
                    dirty = true;
                }
                FailureOutcome::Ban { offense_count, .. } => {
                    let action = cfg.ban_action;
                    match self.firewall.apply_ban(&key, action).await {
                        Ok(()) => {
                            fb.store.insert(record.clone());
                            fb.unban_retry_at.remove(&key);
                            dirty = false;
                            if let Err(e) = fb.store.save() {
                                logging::warn(format!("保存风险 IP 记录失败: {}", e));
                            }
                            let detail = ban_detail(&record, &cfg, "自动");
                            let duration = record
                                .ban_expires_at
                                .map(|t| t.saturating_sub(now).max(0) as u64);
                            self.audit.record(
                                SYSTEM_USER,
                                SYSTEM_IP,
                                "ban_ip",
                                "success",
                                format!(
                                    "自动封禁 IP {}：{} 内失败达到 {} 次，第 {} 次封禁，时长 {}",
                                    key,
                                    engine::format_duration_secs(cfg.find_time_secs),
                                    cfg.max_retry,
                                    offense_count,
                                    engine::ban_duration_text(duration)
                                ),
                                detail,
                            );
                        }
                        Err(e) => {
                            // 回滚风险记录，后续失败可再次触发封禁
                            match old {
                                Some(o) => fb.store.insert(o),
                                None => {
                                    fb.store.remove(&key);
                                }
                            }
                            self.audit.record(
                                SYSTEM_USER,
                                SYSTEM_IP,
                                "ban_ip",
                                "failure",
                                format!("自动封禁 IP {} 失败：后端应用失败", key),
                                vec![
                                    AuditField::new("IP", key.clone()),
                                    AuditField::new("操作方式", "自动"),
                                    AuditField::new("错误", e.to_string()),
                                    AuditField::new("后端引擎", self.firewall.display_name()),
                                ],
                            );
                            logging::warn(format!("自动封禁 IP {} 失败: {}", key, e));
                        }
                    }
                }
            }
        }
        if dirty {
            if let Err(e) = fb.store.save() {
                logging::warn(format!("保存风险 IP 记录失败: {}", e));
            }
        }
    }

    /// 到期临时封禁自动解封（保留风险记录与累计封禁次数）
    pub async fn expire_fail2ban_bans(&self) {
        let _guard = self.fw_lock.lock().await;
        let mut fb = self.fail2ban.lock().await;
        let now = util::now();
        let cfg = fb.config.clone();
        let due: Vec<RiskRecord> = fb
            .store
            .list()
            .into_iter()
            .filter(|r| r.ban_expired(now))
            .collect();
        if due.is_empty() {
            return;
        }
        let mut changed = false;
        for record in due {
            let key = record.ip.clone();
            if let Some(retry) = fb.unban_retry_at.get(&key) {
                if *retry > now {
                    continue;
                }
            }
            let action = record.ban_action_or(&cfg);
            match self.firewall.remove_ban(&key, action).await {
                Ok(()) => {
                    let mut updated = record.clone();
                    updated.clear_ban(now);
                    fb.store.insert(updated);
                    fb.unban_retry_at.remove(&key);
                    changed = true;
                    self.audit.record(
                        SYSTEM_USER,
                        SYSTEM_IP,
                        "unban_ip",
                        "success",
                        format!(
                            "封禁到期，自动解封 IP {}（累计封禁 {} 次保留）",
                            key, record.offense_count
                        ),
                        vec![
                            AuditField::new("IP", key.clone()),
                            AuditField::new("操作方式", "到期"),
                            AuditField::new("累计封禁次数", format!("{} 次", record.offense_count)),
                            AuditField::new(
                                "备注",
                                "风险记录与累计封禁次数保留，下次再犯封禁时长继续递增",
                            ),
                            AuditField::new("后端引擎", self.firewall.display_name()),
                        ],
                    );
                }
                Err(e) => {
                    fb.unban_retry_at
                        .insert(key.clone(), now + UNBAN_RETRY_SECS);
                    self.audit.record(
                        SYSTEM_USER,
                        SYSTEM_IP,
                        "unban_ip",
                        "failure",
                        format!("封禁到期自动解封 IP {} 失败，将稍后重试", key),
                        vec![
                            AuditField::new("IP", key.clone()),
                            AuditField::new("操作方式", "到期"),
                            AuditField::new("错误", e.to_string()),
                            AuditField::new("后端引擎", self.firewall.display_name()),
                        ],
                    );
                    logging::warn(format!("封禁到期自动解封 IP {} 失败: {}", key, e));
                }
            }
        }
        if changed {
            if let Err(e) = fb.store.save() {
                logging::warn(format!("保存风险 IP 记录失败: {}", e));
            }
        }
    }

    /// 启动 / 启用防火墙后重建封禁状态：清理已到期封禁，把活跃封禁同步到后端。
    /// 调用方需已持有 `fw_lock`。
    pub(crate) async fn sync_fail2ban_locked(&self) {
        let mut fb = self.fail2ban.lock().await;
        let now = util::now();
        let cfg = fb.config.clone();
        let mut changed = false;
        let due: Vec<String> = fb
            .store
            .list()
            .iter()
            .filter(|r| r.ban_expired(now))
            .map(|r| r.ip.clone())
            .collect();
        for key in due {
            if let Some(previous) = fb.store.get(&key).cloned() {
                let mut record = previous.clone();
                record.clear_ban(now);
                fb.store.insert(record.clone());
                changed = true;
                self.audit.record(
                    SYSTEM_USER,
                    SYSTEM_IP,
                    "unban_ip",
                    "success",
                    format!(
                        "封禁到期，自动解封 IP {}（累计封禁 {} 次保留）",
                        key, record.offense_count
                    ),
                    vec![
                        AuditField::new("IP", key.clone()),
                        AuditField::new("操作方式", "到期"),
                        AuditField::new("累计封禁次数", format!("{} 次", record.offense_count)),
                    ],
                );
            }
        }
        let active: Vec<(String, BanAction)> = fb
            .store
            .list()
            .into_iter()
            .filter(|r| r.is_banned())
            .map(|r| {
                let action = r.ban_action_or(&cfg);
                (r.ip, action)
            })
            .collect();
        if !active.is_empty() {
            match self.firewall.sync_bans(&active).await {
                Ok(()) => logging::info(format!("已同步 {} 条活跃封禁到防火墙后端", active.len())),
                Err(e) => {
                    logging::error(format!("同步封禁到防火墙后端失败: {}", e));
                    self.audit.record(
                        SYSTEM_USER,
                        SYSTEM_IP,
                        "ban_ip",
                        "failure",
                        format!("同步 {} 条活跃封禁到防火墙后端失败", active.len()),
                        vec![
                            AuditField::new("错误", e.to_string()),
                            AuditField::new("后端引擎", self.firewall.display_name()),
                        ],
                    );
                }
            }
        }
        if changed {
            if let Err(e) = fb.store.save() {
                logging::warn(format!("保存风险 IP 记录失败: {}", e));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditLog;
    use crate::config::{AppConfig, Paths};
    use crate::firewall::mock::MockFirewall;
    use crate::rules::RuleStore;
    use crate::users::UserStore;
    use std::sync::Arc;

    fn test_state_with_fw() -> (tempfile::TempDir, AppState, Arc<MockFirewall>) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        paths.ensure_dirs().unwrap();
        let (users, _) = UserStore::load_or_create(&paths, false).unwrap();
        let rules = RuleStore::load(paths.rules_file());
        let audit = AuditLog::load(paths.audit_file());
        let fw = Arc::new(MockFirewall::new());
        let state = AppState::new(paths, AppConfig::default(), users, rules, audit, fw.clone());
        (dir, state, fw)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    async fn failures(state: &AppState, addr: &str, count: usize, source: RiskSource) {
        for _ in 0..count {
            state
                .process_fail2ban_failures(vec![(ip(addr), source)])
                .await;
        }
    }

    #[tokio::test]
    async fn failures_ban_with_exponential_durations_and_permanent_cap() {
        let (_dir, state, fw) = test_state_with_fw();
        let mut durations = Vec::new();
        for offense in 1..=6u32 {
            // 每次解封前先等封禁到期（直接改记录到期时间模拟到期）
            failures(&state, "203.0.113.9", 5, RiskSource::Ssh).await;
            {
                let mut fb = state.fail2ban.lock().await;
                let record = fb.store.get("203.0.113.9").unwrap().clone();
                assert!(record.is_banned());
                assert_eq!(record.offense_count, offense);
                durations.push(
                    record
                        .ban_expires_at
                        .map(|t| (t - record.ban_started_at.unwrap()) as u64),
                );
                // 模拟到期：把到期时间改到过去，随后由到期清理自动解封
                let mut expired = record;
                if expired.ban_expires_at.is_some() {
                    expired.ban_expires_at = Some(util::now() - 1);
                    fb.store.insert(expired);
                }
            }
            if offense < 6 {
                state.expire_fail2ban_bans().await;
                assert!(!fw.active_bans().contains_key("203.0.113.9"));
                let fb = state.fail2ban.lock().await;
                let record = fb.store.get("203.0.113.9").unwrap().clone();
                assert!(!record.is_banned());
                // 解除封禁后累计次数与风险记录保留
                assert_eq!(record.offense_count, offense);
            }
        }
        // 10m、20m、40m、80m、160m，第 6 次永久
        assert_eq!(
            durations,
            vec![
                Some(600),
                Some(1200),
                Some(2400),
                Some(4800),
                Some(9600),
                None
            ]
        );
        assert!(fw.active_bans().contains_key("203.0.113.9"));
        let fb = state.fail2ban.lock().await;
        let record = fb.store.get("203.0.113.9").unwrap();
        assert!(record.is_permanent_ban());
        assert_eq!(record.offense_count, 6);
    }

    #[tokio::test]
    async fn failure_counting_ignores_whitelisted_and_banned_ips() {
        let (_dir, state, fw) = test_state_with_fw();
        // 白名单（默认含回环）
        failures(&state, "127.0.0.1", 10, RiskSource::Ssh).await;
        assert!(state.fail2ban_snapshot().await.records.is_empty());
        assert!(fw.active_bans().is_empty());

        // 面板登录与 Web 来源按配置开关控制
        state
            .update_fail2ban_config(
                Fail2banConfig {
                    panel_login_enabled: false,
                    web_enabled: false,
                    ..Fail2banConfig::default()
                },
                "admin",
                "127.0.0.1",
            )
            .await
            .unwrap();
        state.fail2ban_panel_failure("203.0.113.20").await;
        failures(&state, "203.0.113.21", 5, RiskSource::Web).await;
        assert!(state.fail2ban_snapshot().await.records.is_empty());

        // 达到阈值后封禁，封禁期间的新失败不重复计数（不延长封禁）
        failures(&state, "203.0.113.9", 5, RiskSource::Ssh).await;
        let snap = state.fail2ban_snapshot().await;
        let view = snap
            .records
            .iter()
            .find(|r| r.record.ip == "203.0.113.9")
            .unwrap();
        assert_eq!(view.state, BanState::Banned);
        let expires = view.record.ban_expires_at;
        failures(&state, "203.0.113.9", 3, RiskSource::Ssh).await;
        let snap2 = state.fail2ban_snapshot().await;
        let view2 = snap2
            .records
            .iter()
            .find(|r| r.record.ip == "203.0.113.9")
            .unwrap();
        assert_eq!(view2.record.ban_expires_at, expires);
        assert_eq!(view2.record.offense_count, 1);
        assert_eq!(view2.record.failure_count, 0);
    }

    #[tokio::test]
    async fn panel_login_failures_are_counted_and_banned() {
        let (_dir, state, fw) = test_state_with_fw();
        for _ in 0..5 {
            state.fail2ban_panel_failure("198.51.100.7").await;
        }
        assert_eq!(fw.active_bans().get("198.51.100.7"), Some(&BanAction::Drop));
        let snap = state.fail2ban_snapshot().await;
        assert_eq!(snap.stats.banned, 1);
        let view = &snap.records[0];
        assert_eq!(view.record.last_source, RiskSource::PanelLogin);
    }

    #[tokio::test]
    async fn manual_ban_unban_and_forget_lifecycle() {
        let (_dir, state, fw) = test_state_with_fw();
        let current = util::now();

        // 手动永久封禁
        let view = state
            .fail2ban_manual_ban("203.0.113.30", None, "admin", "10.0.0.2")
            .await
            .unwrap();
        assert_eq!(view.state, BanState::Permanent);
        assert!(fw.active_bans().contains_key("203.0.113.30"));
        // 重复封禁报冲突
        assert!(matches!(
            state
                .fail2ban_manual_ban("203.0.113.30", Some(60), "admin", "10.0.0.2")
                .await,
            Err(AppError::Conflict(_))
        ));
        // 非法 IP / 时长
        assert!(matches!(
            state
                .fail2ban_manual_ban("not-ip", None, "admin", "10.0.0.2")
                .await,
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            state
                .fail2ban_manual_ban("203.0.113.30", Some(0), "admin", "10.0.0.2")
                .await,
            Err(AppError::BadRequest(_))
        ));

        // 手动解封：保留风险记录与累计封禁次数
        let unban = state
            .fail2ban_manual_unban("203.0.113.30", "admin", "10.0.0.2")
            .await
            .unwrap();
        assert_eq!(unban.state, BanState::Idle);
        assert!(unban.record.last_unbanned_at.unwrap() >= current);
        assert!(!fw.active_bans().contains_key("203.0.113.30"));
        // 未封禁再次解封报错
        assert!(matches!(
            state
                .fail2ban_manual_unban("203.0.113.30", "admin", "10.0.0.2")
                .await,
            Err(AppError::BadRequest(_))
        ));

        // 手动临时封禁（1 小时）
        let view = state
            .fail2ban_manual_ban("203.0.113.30", Some(3600), "admin", "10.0.0.2")
            .await
            .unwrap();
        assert_eq!(view.state, BanState::Banned);
        assert!((view.remaining_secs.unwrap() - 3600).abs() <= 2);

        // 删除风险记录：同时解除封禁并清零
        let key = state
            .fail2ban_forget("203.0.113.30", "admin", "10.0.0.2")
            .await
            .unwrap();
        assert_eq!(key, "203.0.113.30");
        assert!(fw.active_bans().is_empty());
        let snap = state.fail2ban_snapshot().await;
        assert!(snap.records.is_empty());
        assert_eq!(snap.stats.total_risk, 0);

        // 不存在的记录
        assert!(matches!(
            state
                .fail2ban_forget("203.0.113.30", "admin", "10.0.0.2")
                .await,
            Err(AppError::NotFound(_))
        ));
        assert!(matches!(
            state
                .fail2ban_manual_unban("203.0.113.30", "admin", "10.0.0.2")
                .await,
            Err(AppError::NotFound(_))
        ));

        // 所有操作均已写入审计
        let (entries, _) = state.audit.query(&crate::audit::AuditQuery {
            page: 1,
            page_size: 100,
            ..Default::default()
        });
        let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
        assert!(actions.contains(&"ban_ip"));
        assert!(actions.contains(&"unban_ip"));
        assert!(actions.contains(&"forget_ip"));
    }

    #[tokio::test]
    async fn forget_banned_ip_removes_backend_ban() {
        let (_dir, state, fw) = test_state_with_fw();
        failures(&state, "203.0.113.40", 5, RiskSource::Web).await;
        assert!(fw.active_bans().contains_key("203.0.113.40"));
        state
            .fail2ban_forget("203.0.113.40", "admin", "10.0.0.2")
            .await
            .unwrap();
        assert!(!fw.active_bans().contains_key("203.0.113.40"));
        // 清零后再次达到阈值重新从第 1 次封禁开始
        failures(&state, "203.0.113.40", 5, RiskSource::Web).await;
        let snap = state.fail2ban_snapshot().await;
        let view = snap
            .records
            .iter()
            .find(|r| r.record.ip == "203.0.113.40")
            .unwrap();
        assert_eq!(view.record.offense_count, 1);
    }

    #[tokio::test]
    async fn persistence_and_restart_restores_risk_and_bans() {
        let (dir, state, fw) = test_state_with_fw();
        failures(&state, "203.0.113.50", 5, RiskSource::Ssh).await;
        let first_expiry = {
            let fb = state.fail2ban.lock().await;
            fb.store.get("203.0.113.50").unwrap().ban_expires_at
        };
        assert!(first_expiry.is_some());
        assert!(fw.active_bans().contains_key("203.0.113.50"));
        // 持久化文件存在
        assert!(state.paths.fail2ban_risk_file().exists());

        // 模拟重启：用同一目录重新构造状态与新的 mock 后端
        let paths = Paths::new(dir.path());
        let (users, _) = UserStore::load_or_create(&paths, false).unwrap();
        let rules = RuleStore::load(paths.rules_file());
        let audit = AuditLog::load(paths.audit_file());
        let fw2 = Arc::new(MockFirewall::new());
        let state2 = AppState::new(
            paths,
            AppConfig::default(),
            users,
            rules,
            audit,
            fw2.clone(),
        );
        {
            let fb = state2.fail2ban.lock().await;
            assert_eq!(fb.store.len(), 1);
            let record = fb.store.get("203.0.113.50").unwrap();
            assert_eq!(record.offense_count, 1);
            assert!(record.is_banned());
        }
        // 启动同步后活跃封禁重新应用到新后端
        let _guard = state2.fw_lock.lock().await;
        state2.sync_fail2ban_locked().await;
        drop(_guard);
        assert_eq!(
            fw2.active_bans().get("203.0.113.50"),
            Some(&BanAction::Drop)
        );
    }

    #[tokio::test]
    async fn expired_bans_are_cleaned_on_startup_sync() {
        let (dir, state, fw) = test_state_with_fw();
        failures(&state, "203.0.113.60", 5, RiskSource::Ssh).await;
        {
            let mut fb = state.fail2ban.lock().await;
            let mut record = fb.store.get("203.0.113.60").unwrap().clone();
            record.ban_expires_at = Some(util::now() - 10);
            fb.store.insert(record);
            fb.store.save().unwrap();
        }
        let paths = Paths::new(dir.path());
        let (users, _) = UserStore::load_or_create(&paths, false).unwrap();
        let rules = RuleStore::load(paths.rules_file());
        let audit = AuditLog::load(paths.audit_file());
        let fw2 = Arc::new(MockFirewall::new());
        let state2 = AppState::new(
            paths,
            AppConfig::default(),
            users,
            rules,
            audit,
            fw2.clone(),
        );
        let _guard = state2.fw_lock.lock().await;
        state2.sync_fail2ban_locked().await;
        drop(_guard);
        // 已到期封禁不应用到后端，且状态被清理（累计次数保留）
        assert!(fw2.active_bans().is_empty());
        let fb = state2.fail2ban.lock().await;
        let record = fb.store.get("203.0.113.60").unwrap();
        assert!(!record.is_banned());
        assert_eq!(record.offense_count, 1);
        let _ = fw;
    }

    #[tokio::test]
    async fn update_config_validates_persists_and_audits() {
        let (_dir, state, _fw) = test_state_with_fw();
        let cfg = Fail2banConfig {
            max_retry: 3,
            base_bantime_secs: 300,
            ignore_cidrs: vec!["10.1.2.3".into()],
            ..Fail2banConfig::default()
        };
        let saved = state
            .update_fail2ban_config(cfg.clone(), "admin", "10.0.0.2")
            .await
            .unwrap();
        assert_eq!(saved.max_retry, 3);
        assert_eq!(saved.ignore_cidrs, vec!["10.1.2.3/32"]);

        // 重新加载配置读取到新值
        let reloaded = store::load_fail2ban_config(&state.paths);
        assert_eq!(reloaded.max_retry, 3);

        // 白名单生效：3 次即封禁但白名单 IP 不封禁
        let small = Fail2banConfig {
            ignore_cidrs: vec!["10.1.2.3/32".into()],
            ..saved.clone()
        };
        state
            .update_fail2ban_config(small, "admin", "10.0.0.2")
            .await
            .unwrap();
        state
            .process_fail2ban_failures(vec![(ip("10.1.2.3"), RiskSource::Ssh)])
            .await;
        assert!(state.fail2ban_snapshot().await.records.is_empty());

        // 非法配置被拒绝并记失败审计
        let bad = Fail2banConfig {
            ban_multiplier: 1,
            ..Fail2banConfig::default()
        };
        assert!(matches!(
            state.update_fail2ban_config(bad, "admin", "10.0.0.2").await,
            Err(AppError::BadRequest(_))
        ));
        let (entries, _) = state.audit.query(&crate::audit::AuditQuery {
            action: Some("update_fail2ban".into()),
            page: 1,
            page_size: 20,
            ..Default::default()
        });
        assert_eq!(entries.len(), 3);
        assert!(entries.iter().any(|e| e.result == "failure"));
    }

    #[tokio::test]
    async fn log_scan_end_to_end_through_tick() {
        let (dir, state, fw) = test_state_with_fw();
        let log = dir.path().join("auth.log");
        std::fs::write(&log, "history\n").unwrap();
        let cfg = Fail2banConfig {
            ssh_logs: vec![log.to_string_lossy().to_string()],
            web_logs: vec![],
            max_retry: 2,
            ..Fail2banConfig::default()
        };
        state
            .update_fail2ban_config(cfg, "admin", "10.0.0.2")
            .await
            .unwrap();
        // 第一次 tick 只初始化日志游标（跳过历史）
        state.fail2ban_tick().await;
        assert!(state.fail2ban_snapshot().await.records.is_empty());

        // 追加两行失败日志，下一次 tick 达到阈值并封禁
        let content = concat!(
            "Jan 1 10:00:00 web sshd[1]: Failed password for root from 203.0.113.77 port 22 ssh2\n",
            "Jan 1 10:00:01 web sshd[1]: Failed password for root from 203.0.113.77 port 23 ssh2\n",
        );
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        use std::io::Write;
        f.write_all(content.as_bytes()).unwrap();
        state.fail2ban_tick().await;
        assert!(fw.active_bans().contains_key("203.0.113.77"));
        let snap = state.fail2ban_snapshot().await;
        assert_eq!(snap.stats.banned, 1);
        assert_eq!(snap.records[0].record.last_source, RiskSource::Ssh);
    }
}
