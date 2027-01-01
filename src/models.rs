use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Inbound,
    Outbound,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::Inbound => "inbound",
            Direction::Outbound => "outbound",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Direction::Inbound => "入站",
            Direction::Outbound => "出站",
        }
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for Direction {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "inbound" | "in" => Ok(Direction::Inbound),
            "outbound" | "out" => Ok(Direction::Outbound),
            other => Err(format!("未知方向: {}", other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Reject,
    Drop,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Reject => "reject",
            Action::Drop => "drop",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Action::Allow => "允许",
            Action::Reject => "拒绝",
            Action::Drop => "丢弃",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for Action {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "allow" | "accept" => Ok(Action::Allow),
            "reject" => Ok(Action::Reject),
            "drop" | "deny" => Ok(Action::Drop),
            other => Err(format!("未知动作: {}", other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    All,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
            Protocol::Icmp => "icmp",
            Protocol::All => "all",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Icmp => "ICMP",
            Protocol::All => "全部",
        }
    }

    /// 是否支持端口匹配
    pub fn supports_ports(&self) -> bool {
        matches!(self, Protocol::Tcp | Protocol::Udp)
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for Protocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Protocol::Tcp),
            "udp" => Ok(Protocol::Udp),
            "icmp" => Ok(Protocol::Icmp),
            "all" | "any" => Ok(Protocol::All),
            other => Err(format!("未知协议: {}", other)),
        }
    }
}

/// 封禁动作（fail2ban 类功能使用）：丢弃（静默）或拒绝
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BanAction {
    #[default]
    Drop,
    Reject,
}

impl BanAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            BanAction::Drop => "drop",
            BanAction::Reject => "reject",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            BanAction::Drop => "丢弃",
            BanAction::Reject => "拒绝",
        }
    }
}

impl fmt::Display for BanAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

impl FromStr for BanAction {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "drop" | "deny" => Ok(BanAction::Drop),
            "reject" => Ok(BanAction::Reject),
            other => Err(format!("未知封禁动作: {}", other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    Allow,
    Deny,
}

impl Policy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Policy::Allow => "allow",
            Policy::Deny => "deny",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Policy::Allow => "允许",
            Policy::Deny => "拒绝",
        }
    }
}

impl FromStr for Policy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "allow" | "accept" => Ok(Policy::Allow),
            "deny" | "drop" | "reject" => Ok(Policy::Deny),
            other => Err(format!("未知策略: {}", other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Operator,
}

impl Role {
    pub fn label(&self) -> &'static str {
        match self {
            Role::Admin => "管理员",
            Role::Operator => "操作员",
        }
    }

    pub fn is_admin(&self) -> bool {
        matches!(self, Role::Admin)
    }
}

impl FromStr for Role {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "admin" => Ok(Role::Admin),
            "operator" => Ok(Role::Operator),
            other => Err(format!("未知角色: {}", other)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: u64,
    pub username: String,
    pub role: Role,
    pub password_hash: String,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub last_login_at: Option<i64>,
}

/// 返回给前端的用户信息（不含密码哈希）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserView {
    pub id: u64,
    pub username: String,
    pub role: Role,
    pub created_at: i64,
    #[serde(default)]
    pub last_login_at: Option<i64>,
}

impl From<&User> for UserView {
    fn from(u: &User) -> Self {
        UserView {
            id: u.id,
            username: u.username.clone(),
            role: u.role,
            created_at: u.created_at,
            last_login_at: u.last_login_at,
        }
    }
}

/// 防火墙规则（持久化模型）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: u64,
    pub direction: Direction,
    pub action: Action,
    pub protocol: Protocol,
    /// "any" 表示任意地址，否则为 IP 或 CIDR
    pub source: String,
    pub destination: String,
    #[serde(default)]
    pub port_start: Option<u16>,
    #[serde(default)]
    pub port_end: Option<u16>,
    /// 可选网卡接口（入站为入口网卡，出站为出口网卡）
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub comment: String,
    /// 过期时间（Unix 秒），None 表示永久有效
    #[serde(default)]
    pub expires_at: Option<i64>,
    pub enabled: bool,
    pub created_at: i64,
    pub created_by: String,
    pub updated_at: i64,
    pub updated_by: String,
}

impl Rule {
    pub fn has_ports(&self) -> bool {
        self.port_start.is_some()
    }

    /// 端口范围展示："22" / "6000-6100" / "全部"
    pub fn ports_display(&self) -> String {
        match (self.port_start, self.port_end) {
            (Some(s), Some(e)) if s != e => format!("{}-{}", s, e),
            (Some(s), _) => s.to_string(),
            _ => "全部".to_string(),
        }
    }

    pub fn is_temporary(&self) -> bool {
        self.expires_at.is_some()
    }

    pub fn is_expired(&self, now: i64) -> bool {
        matches!(self.expires_at, Some(t) if t <= now)
    }

    pub fn status(&self, now: i64) -> RuleStatus {
        if self.is_expired(now) {
            RuleStatus::Expired
        } else if self.enabled {
            RuleStatus::Enabled
        } else {
            RuleStatus::Disabled
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleStatus {
    Enabled,
    Disabled,
    Expired,
}

/// 返回给前端的规则视图（附带派生状态与展示字段）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleView {
    #[serde(flatten)]
    pub rule: Rule,
    pub status: RuleStatus,
    /// 端口范围展示："22" / "6000-6100" / "全部"
    pub ports_display: String,
}

impl RuleView {
    pub fn new(rule: Rule, now: i64) -> Self {
        RuleView {
            status: rule.status(now),
            ports_display: rule.ports_display(),
            rule,
        }
    }
}

/// 创建 / 更新规则的输入
#[derive(Debug, Clone, Deserialize)]
pub struct RuleInput {
    pub direction: Direction,
    pub action: Action,
    pub protocol: Protocol,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default)]
    pub port_start: Option<u16>,
    #[serde(default)]
    pub port_end: Option<u16>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

/// 默认策略设置（可在界面上修改）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub default_inbound: Policy,
    pub default_outbound: Policy,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            default_inbound: Policy::Deny,
            default_outbound: Policy::Allow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rule() -> Rule {
        Rule {
            id: 1,
            direction: Direction::Inbound,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            source: "192.168.1.0/24".into(),
            destination: "any".into(),
            port_start: Some(6000),
            port_end: Some(6100),
            interface: None,
            comment: String::new(),
            expires_at: None,
            enabled: true,
            created_at: 0,
            created_by: "admin".into(),
            updated_at: 0,
            updated_by: "admin".into(),
        }
    }

    #[test]
    fn ports_display_formats_ranges_and_single_ports() {
        let mut r = sample_rule();
        assert_eq!(r.ports_display(), "6000-6100");
        r.port_end = Some(6000);
        assert_eq!(r.ports_display(), "6000");
        r.port_start = None;
        r.port_end = None;
        assert_eq!(r.ports_display(), "全部");
    }

    #[test]
    fn expired_rule_reports_expired_status() {
        let mut r = sample_rule();
        r.expires_at = Some(100);
        assert!(r.is_expired(101));
        assert_eq!(r.status(101), RuleStatus::Expired);
        assert_eq!(r.status(50), RuleStatus::Enabled);
        r.enabled = false;
        assert_eq!(r.status(50), RuleStatus::Disabled);
    }

    #[test]
    fn action_and_protocol_parse() {
        assert_eq!("allow".parse::<Action>().unwrap(), Action::Allow);
        assert_eq!("drop".parse::<Action>().unwrap(), Action::Drop);
        assert_eq!("udp".parse::<Protocol>().unwrap(), Protocol::Udp);
        assert!("foo".parse::<Protocol>().is_err());
    }
}
