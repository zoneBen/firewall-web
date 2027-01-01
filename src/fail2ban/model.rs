use std::net::IpAddr;
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};
use crate::models::BanAction;

pub const DEFAULT_SSH_LOGS: &[&str] = &["/var/log/auth.log", "/var/log/secure"];
pub const DEFAULT_WEB_LOGS: &[&str] = &[
    "/var/log/nginx/access.log",
    "/var/log/apache2/access.log",
    "/var/log/httpd/access_log",
];
pub const DEFAULT_IGNORE_CIDRS: &[&str] = &["127.0.0.0/8", "::1/128"];

const MAX_LOG_PATHS: usize = 16;
const MAX_LOG_PATH_LEN: usize = 256;
const MAX_IGNORE_CIDRS: usize = 64;

/// 内置 fail2ban 配置（config/fail2ban.json）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fail2banConfig {
    /// 总开关
    pub enabled: bool,
    /// 监控 SSH 登录失败日志
    pub ssh_enabled: bool,
    /// 监控 Web 访问日志（401 / 403）
    pub web_enabled: bool,
    /// 面板自身登录失败也计入风险
    pub panel_login_enabled: bool,
    /// SSH 日志路径（如 /var/log/auth.log、/var/log/secure）
    pub ssh_logs: Vec<String>,
    /// Web 访问日志路径（Nginx / Apache access log）
    pub web_logs: Vec<String>,
    /// 统计窗口内允许的最大失败次数，达到即封禁
    pub max_retry: u32,
    /// 统计窗口（秒）
    pub find_time_secs: u64,
    /// 首次封禁时长（秒），之后每次再犯乘以 `ban_multiplier`
    pub base_bantime_secs: u64,
    /// 每次再犯的封禁时长倍率（指数增长）
    pub ban_multiplier: u32,
    /// 累计封禁次数达到该值后永久封禁
    pub permanent_after_offenses: u32,
    /// 封禁动作：丢弃 / 拒绝
    pub ban_action: BanAction,
    /// 白名单（IP 或 CIDR），永不自动封禁
    pub ignore_cidrs: Vec<String>,
}

impl Default for Fail2banConfig {
    fn default() -> Self {
        Fail2banConfig {
            enabled: true,
            ssh_enabled: true,
            web_enabled: true,
            panel_login_enabled: true,
            ssh_logs: DEFAULT_SSH_LOGS.iter().map(|s| s.to_string()).collect(),
            web_logs: DEFAULT_WEB_LOGS.iter().map(|s| s.to_string()).collect(),
            max_retry: 5,
            find_time_secs: 600,
            base_bantime_secs: 600,
            ban_multiplier: 2,
            permanent_after_offenses: 6,
            ban_action: BanAction::Drop,
            ignore_cidrs: DEFAULT_IGNORE_CIDRS.iter().map(|s| s.to_string()).collect(),
        }
    }
}

fn normalize_log_paths(paths: Vec<String>, label: &str) -> AppResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in paths {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        if value.chars().count() > MAX_LOG_PATH_LEN || value.chars().any(|c| c.is_control()) {
            return Err(AppError::BadRequest(format!(
                "{}过长或包含非法字符（最多 {} 个字符）",
                label, MAX_LOG_PATH_LEN
            )));
        }
        if !out.iter().any(|p| p == value) {
            out.push(value.to_string());
        }
    }
    if out.len() > MAX_LOG_PATHS {
        return Err(AppError::BadRequest(format!(
            "{}最多 {} 条",
            label, MAX_LOG_PATHS
        )));
    }
    Ok(out)
}

fn parse_cidr(raw: &str) -> Option<IpNet> {
    if raw.contains('/') {
        return IpNet::from_str(raw).ok().map(|n| n.trunc());
    }
    let ip = IpAddr::from_str(raw).ok()?;
    Some(match ip {
        IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 32).ok()?),
        IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, 128).ok()?),
    })
}

fn normalize_ignore_cidrs(list: Vec<String>) -> AppResult<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        let net = parse_cidr(value)
            .ok_or_else(|| AppError::BadRequest(format!("白名单地址格式无效: {}", value)))?;
        let text = net.to_string();
        if !out.iter().any(|p| p == &text) {
            out.push(text);
        }
    }
    if out.len() > MAX_IGNORE_CIDRS {
        return Err(AppError::BadRequest(format!(
            "白名单最多 {} 条",
            MAX_IGNORE_CIDRS
        )));
    }
    Ok(out)
}

impl Fail2banConfig {
    /// 归一化并校验配置（去掉空路径/重复项，规范化白名单为 CIDR）
    pub fn normalize_and_validate(mut self) -> AppResult<Self> {
        self.ssh_logs = normalize_log_paths(self.ssh_logs, "SSH 日志路径")?;
        self.web_logs = normalize_log_paths(self.web_logs, "Web 日志路径")?;
        if self.max_retry == 0 || self.max_retry > 1000 {
            return Err(AppError::BadRequest("统计阈值需在 1-1000 次之间".into()));
        }
        if self.find_time_secs == 0 || self.find_time_secs > 30 * 86_400 {
            return Err(AppError::BadRequest("统计窗口需在 1 秒至 30 天之间".into()));
        }
        if self.base_bantime_secs == 0 || self.base_bantime_secs > 365 * 86_400 {
            return Err(AppError::BadRequest(
                "首次封禁时长需在 1 秒至 365 天之间".into(),
            ));
        }
        if !(2..=10).contains(&self.ban_multiplier) {
            return Err(AppError::BadRequest(
                "封禁时长倍率需在 2-10 之间（指数增长）".into(),
            ));
        }
        if !(2..=1000).contains(&self.permanent_after_offenses) {
            return Err(AppError::BadRequest(
                "永久封禁阈值需在 2-1000 次之间".into(),
            ));
        }
        self.ignore_cidrs = normalize_ignore_cidrs(self.ignore_cidrs)?;
        Ok(self)
    }

    /// IP 是否在白名单（永不自动封禁）
    pub fn is_ignored(&self, ip: IpAddr) -> bool {
        self.ignore_cidrs.iter().any(|text| {
            IpNet::from_str(text)
                .map(|net| net.contains(&ip))
                .unwrap_or(false)
        })
    }

    /// 该来源是否启用
    pub fn source_enabled(&self, source: RiskSource) -> bool {
        match source {
            RiskSource::Ssh => self.ssh_enabled,
            RiskSource::Web => self.web_enabled,
            RiskSource::PanelLogin => self.panel_login_enabled,
            RiskSource::Manual => true,
        }
    }
}

/// 风险来源
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskSource {
    Ssh,
    Web,
    PanelLogin,
    Manual,
}

impl RiskSource {
    pub fn label(&self) -> &'static str {
        match self {
            RiskSource::Ssh => "SSH 日志",
            RiskSource::Web => "Web 日志",
            RiskSource::PanelLogin => "面板登录",
            RiskSource::Manual => "手动封禁",
        }
    }
}

/// 风险 IP 记录（data/fail2ban/risk.json，永久保留直到管理员删除）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskRecord {
    pub ip: String,
    /// 累计触发封禁的次数（决定下次封禁时长；永久保留，仅删除风险记录时清零）
    #[serde(default)]
    pub offense_count: u32,
    /// 当前统计窗口内的失败次数
    #[serde(default)]
    pub failure_count: u32,
    /// 当前统计窗口起始时间（Unix 秒）
    #[serde(default)]
    pub window_started_at: i64,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub last_source: RiskSource,
    /// 当前封禁开始时间；None 表示当前未处于封禁中
    #[serde(default)]
    pub ban_started_at: Option<i64>,
    /// 封禁到期时间；None 且 `ban_started_at` 为 Some 表示永久封禁
    #[serde(default)]
    pub ban_expires_at: Option<i64>,
    /// 本次封禁生效时使用的动作（解封/重建时必须与封禁时一致）
    #[serde(default)]
    pub ban_action: Option<BanAction>,
    /// 最近一次解封 / 封禁到期时间
    #[serde(default)]
    pub last_unbanned_at: Option<i64>,
}

impl RiskRecord {
    pub fn new(ip: String, source: RiskSource, now: i64) -> Self {
        RiskRecord {
            ip,
            offense_count: 0,
            failure_count: 0,
            window_started_at: 0,
            first_seen_at: now,
            last_seen_at: now,
            last_source: source,
            ban_started_at: None,
            ban_expires_at: None,
            ban_action: None,
            last_unbanned_at: None,
        }
    }

    pub fn is_banned(&self) -> bool {
        self.ban_started_at.is_some()
    }

    pub fn is_permanent_ban(&self) -> bool {
        self.ban_started_at.is_some() && self.ban_expires_at.is_none()
    }

    /// 临时封禁是否已到期（永久封禁恒为 false）
    pub fn ban_expired(&self, now: i64) -> bool {
        self.is_banned() && matches!(self.ban_expires_at, Some(t) if t <= now)
    }

    /// 剩余封禁秒数；永久封禁与未封禁返回 None
    pub fn ban_remaining_secs(&self, now: i64) -> Option<i64> {
        if !self.is_banned() {
            return None;
        }
        self.ban_expires_at.map(|t| (t - now).max(0))
    }

    /// 本次封禁使用的动作（记录缺失时回退到当前配置）
    pub fn ban_action_or(&self, cfg: &Fail2banConfig) -> BanAction {
        self.ban_action.unwrap_or(cfg.ban_action)
    }

    /// 清除封禁状态（保留风险记录与累计封禁次数）
    pub fn clear_ban(&mut self, now: i64) {
        self.ban_started_at = None;
        self.ban_expires_at = None;
        self.ban_action = None;
        self.last_unbanned_at = Some(now);
    }
}

/// 封禁状态（返回给前端展示）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BanState {
    /// 当前未封禁（仅保留风险记录）
    Idle,
    /// 临时封禁中
    Banned,
    /// 永久封禁中
    Permanent,
}

/// 返回给前端的风险 IP 视图（附带派生状态与下次封禁预览）
#[derive(Debug, Clone, Serialize)]
pub struct RiskView {
    #[serde(flatten)]
    pub record: RiskRecord,
    pub state: BanState,
    /// 临时封禁剩余秒数（永久封禁为 None）
    pub remaining_secs: Option<i64>,
    /// 下一次再犯对应的封禁序号（已累计次数 + 1）
    pub next_offense: u32,
    /// 下一次再犯的封禁时长（秒）；None 表示将永久封禁
    pub next_ban_secs: Option<u64>,
}

impl RiskView {
    pub fn new(record: RiskRecord, cfg: &Fail2banConfig, now: i64) -> Self {
        let state = if record.is_banned() && !record.ban_expired(now) {
            if record.is_permanent_ban() {
                BanState::Permanent
            } else {
                BanState::Banned
            }
        } else {
            BanState::Idle
        };
        let remaining_secs = if state == BanState::Banned {
            record.ban_remaining_secs(now)
        } else {
            None
        };
        let next_offense = record.offense_count.saturating_add(1);
        let next_ban_secs = super::engine::ban_duration_secs(cfg, next_offense);
        RiskView {
            record,
            state,
            remaining_secs,
            next_offense,
            next_ban_secs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = Fail2banConfig::default().normalize_and_validate().unwrap();
        assert_eq!(cfg.max_retry, 5);
        assert_eq!(cfg.base_bantime_secs, 600);
        assert_eq!(cfg.ban_multiplier, 2);
        assert_eq!(cfg.permanent_after_offenses, 6);
        assert!(cfg.is_ignored("127.0.0.1".parse().unwrap()));
        assert!(cfg.is_ignored("::1".parse().unwrap()));
        assert!(!cfg.is_ignored("203.0.113.9".parse().unwrap()));
    }

    #[test]
    fn normalizes_paths_and_whitelist() {
        let cfg = Fail2banConfig {
            ssh_logs: vec![
                "  /var/log/auth.log ".into(),
                "".into(),
                "/var/log/auth.log".into(),
                "/var/log/secure".into(),
            ],
            ignore_cidrs: vec![
                "10.0.0.5".into(),
                "192.168.1.7/24".into(),
                "10.0.0.5/32".into(),
                "".into(),
            ],
            ..Fail2banConfig::default()
        };
        let cfg = cfg.normalize_and_validate().unwrap();
        assert_eq!(cfg.ssh_logs, vec!["/var/log/auth.log", "/var/log/secure"]);
        assert_eq!(cfg.ignore_cidrs, vec!["10.0.0.5/32", "192.168.1.0/24"]);
        assert!(cfg.is_ignored("10.0.0.5".parse().unwrap()));
        assert!(cfg.is_ignored("192.168.1.200".parse().unwrap()));
        assert!(!cfg.is_ignored("192.168.2.1".parse().unwrap()));
        assert!(!cfg.is_ignored("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn rejects_out_of_range_values_and_bad_input() {
        let bad = Fail2banConfig {
            max_retry: 0,
            ..Fail2banConfig::default()
        };
        assert!(bad.normalize_and_validate().is_err());

        let bad = Fail2banConfig {
            ban_multiplier: 1,
            ..Fail2banConfig::default()
        };
        assert!(bad.normalize_and_validate().is_err());

        let bad = Fail2banConfig {
            permanent_after_offenses: 1,
            ..Fail2banConfig::default()
        };
        assert!(bad.normalize_and_validate().is_err());

        let bad = Fail2banConfig {
            find_time_secs: 31 * 86_400,
            ..Fail2banConfig::default()
        };
        assert!(bad.normalize_and_validate().is_err());

        let bad = Fail2banConfig {
            ignore_cidrs: vec!["not-an-ip".into()],
            ..Fail2banConfig::default()
        };
        assert!(bad.normalize_and_validate().is_err());

        let bad = Fail2banConfig {
            ssh_logs: vec!["/var/log/bad\npath".into()],
            ..Fail2banConfig::default()
        };
        assert!(bad.normalize_and_validate().is_err());
    }

    #[test]
    fn partial_json_fills_defaults() {
        let cfg: Fail2banConfig = serde_json::from_str(r#"{"max_retry": 3}"#).unwrap();
        assert_eq!(cfg.max_retry, 3);
        assert_eq!(cfg.ssh_logs.len(), 2);
        assert_eq!(cfg.ban_action, BanAction::Drop);
        assert!(cfg.enabled);
    }

    #[test]
    fn risk_record_ban_state_helpers() {
        let cfg = Fail2banConfig::default();
        let mut r = RiskRecord::new("203.0.113.9".into(), RiskSource::Ssh, 100);
        assert!(!r.is_banned());
        assert!(!r.ban_expired(200));
        assert_eq!(r.ban_remaining_secs(200), None);

        r.ban_started_at = Some(100);
        r.ban_expires_at = Some(700);
        r.ban_action = Some(BanAction::Drop);
        assert!(r.is_banned());
        assert!(!r.is_permanent_ban());
        assert!(!r.ban_expired(699));
        assert!(r.ban_expired(700));
        assert_eq!(r.ban_remaining_secs(400), Some(300));
        assert_eq!(r.ban_action_or(&cfg), BanAction::Drop);

        r.ban_expires_at = None;
        assert!(r.is_permanent_ban());
        assert!(!r.ban_expired(10_000));
        assert_eq!(r.ban_remaining_secs(400), None);

        r.clear_ban(800);
        assert!(!r.is_banned());
        assert_eq!(r.last_unbanned_at, Some(800));
        assert_eq!(r.ban_action, None);
    }

    #[test]
    fn risk_view_derives_state_and_next_ban() {
        let cfg = Fail2banConfig::default();
        let mut r = RiskRecord::new("203.0.113.9".into(), RiskSource::Ssh, 100);
        r.offense_count = 2;
        let view = RiskView::new(r.clone(), &cfg, 100);
        assert_eq!(view.state, BanState::Idle);
        assert_eq!(view.next_offense, 3);
        // 第 3 次封禁：10 分钟 * 2^(3-1) = 40 分钟
        assert_eq!(view.next_ban_secs, Some(2400));

        r.ban_started_at = Some(100);
        r.ban_expires_at = Some(400);
        let view = RiskView::new(r.clone(), &cfg, 150);
        assert_eq!(view.state, BanState::Banned);
        assert_eq!(view.remaining_secs, Some(250));
        // 到期后视为未封禁
        let view = RiskView::new(r.clone(), &cfg, 400);
        assert_eq!(view.state, BanState::Idle);
        assert_eq!(view.remaining_secs, None);

        r.ban_expires_at = None;
        let view = RiskView::new(r, &cfg, 500);
        assert_eq!(view.state, BanState::Permanent);
        assert_eq!(view.remaining_secs, None);
    }
}
