use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use crate::error::{AppError, AppResult};
use crate::models::{Direction, Protocol, Rule, RuleInput};
use crate::store;

#[derive(Debug, Serialize, Deserialize, Default)]
struct PersistedRules {
    #[serde(default)]
    next_id: u64,
    #[serde(default)]
    rules: Vec<Rule>,
}

/// 经过校验和归一化的规则字段
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFields {
    pub direction: Direction,
    pub action: crate::models::Action,
    pub protocol: Protocol,
    pub source: String,
    pub destination: String,
    pub port_start: Option<u16>,
    pub port_end: Option<u16>,
    pub interface: Option<String>,
    pub comment: String,
    pub expires_at: Option<i64>,
}

/// 校验地址：空 / any / * → "any"，否则必须为合法 IP 或 CIDR
pub fn validate_address(raw: Option<&str>, label: &str) -> AppResult<String> {
    let value = raw.unwrap_or("").trim();
    if value.is_empty() || value.eq_ignore_ascii_case("any") || value == "*" {
        return Ok("any".to_string());
    }
    if value.len() > 64 {
        return Err(AppError::BadRequest(format!("{}过长", label)));
    }
    if value.contains('/') {
        let net = ipnet::IpNet::from_str(value).map_err(|_| {
            AppError::BadRequest(format!(
                "{}格式无效，应为 IP 或 CIDR（如 192.168.1.0/24）",
                label
            ))
        })?;
        // 保留主机位形式但规范化为网络地址（如 192.168.1.5/24 → 192.168.1.0/24）
        Ok(net.trunc().to_string())
    } else {
        let ip = IpAddr::from_str(value).map_err(|_| {
            AppError::BadRequest(format!(
                "{}格式无效，应为 IP 或 CIDR（如 10.0.0.5 或 192.168.1.0/24）",
                label
            ))
        })?;
        Ok(ip.to_string())
    }
}

fn ip_version(addr: &str) -> Option<u8> {
    if addr == "any" {
        return None;
    }
    let ip = match addr.split_once('/') {
        Some((ip, _)) => ip,
        None => addr,
    };
    IpAddr::from_str(ip).ok().map(|ip| match ip {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    })
}

fn validate_interface(raw: Option<&str>) -> AppResult<Option<String>> {
    let value = raw.unwrap_or("").trim();
    if value.is_empty() {
        return Ok(None);
    }
    let valid = value.len() <= 15
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '@' | '-'));
    if !valid {
        return Err(AppError::BadRequest(
            "网卡接口名称无效（最多 15 位字母、数字或 _ . : @ -）".into(),
        ));
    }
    Ok(Some(value.to_string()))
}

fn sanitize_comment(raw: Option<&str>) -> AppResult<String> {
    let cleaned: String = raw
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control() || *c == ' ' || *c == '\t')
        .collect();
    let trimmed = cleaned.trim();
    // 多行压缩为单行
    let single: String = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() > 200 {
        return Err(AppError::BadRequest("备注不能超过 200 个字符".into()));
    }
    Ok(single)
}

/// 校验并归一化规则输入
pub fn validate_rule_input(input: &RuleInput, now: i64) -> AppResult<RuleFields> {
    let source = validate_address(input.source.as_deref(), "源地址")?;
    let destination = validate_address(input.destination.as_deref(), "目的地址")?;

    if let (Some(s), Some(d)) = (ip_version(&source), ip_version(&destination)) {
        if s != d {
            return Err(AppError::BadRequest(
                "源地址与目的地址的 IP 版本不一致".into(),
            ));
        }
    }

    let (port_start, port_end) = match (input.port_start, input.port_end) {
        (None, None) => (None, None),
        (None, Some(_)) => {
            return Err(AppError::BadRequest(
                "填写端口范围时必须同时提供起始端口".into(),
            ));
        }
        (Some(s), maybe_e) => {
            let e = maybe_e.unwrap_or(s);
            if s == 0 || e == 0 {
                return Err(AppError::BadRequest("端口号必须在 1-65535 之间".into()));
            }
            if s > e {
                return Err(AppError::BadRequest("起始端口不能大于结束端口".into()));
            }
            (Some(s), Some(e))
        }
    };

    if port_start.is_some() && !input.protocol.supports_ports() {
        return Err(AppError::BadRequest(
            "仅 TCP / UDP 协议支持指定端口范围".into(),
        ));
    }

    if let Some(t) = input.expires_at {
        if t <= now {
            return Err(AppError::BadRequest("有效期必须晚于当前时间".into()));
        }
    }

    Ok(RuleFields {
        direction: input.direction,
        action: input.action,
        protocol: input.protocol,
        source,
        destination,
        port_start,
        port_end,
        interface: validate_interface(input.interface.as_deref())?,
        comment: sanitize_comment(input.comment.as_deref())?,
        expires_at: input.expires_at,
    })
}

/// 规则持久化存储（data/rules.json）
pub struct RuleStore {
    path: PathBuf,
    rules: Vec<Rule>,
    next_id: u64,
}

impl RuleStore {
    pub fn load(path: PathBuf) -> Self {
        let persisted: PersistedRules = store::read_json(&path).unwrap_or_default();
        let max_id = persisted.rules.iter().map(|r| r.id).max().unwrap_or(0);
        let next_id = persisted.next_id.max(max_id + 1).max(1);
        RuleStore {
            path,
            rules: persisted.rules,
            next_id,
        }
    }

    pub fn save(&self) -> AppResult<()> {
        let persisted = PersistedRules {
            next_id: self.next_id,
            rules: self.rules.clone(),
        };
        store::write_json_atomic(&self.path, &persisted)?;
        Ok(())
    }

    /// 按 ID 升序返回所有规则
    pub fn list(&self) -> Vec<Rule> {
        let mut rules = self.rules.clone();
        rules.sort_by_key(|r| r.id);
        rules
    }

    pub fn get(&self, id: u64) -> Option<Rule> {
        self.rules.iter().find(|r| r.id == id).cloned()
    }

    pub fn allocate_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn insert(&mut self, rule: Rule) {
        self.rules.push(rule);
    }

    /// 替换已有规则，返回是否找到
    pub fn replace(&mut self, rule: Rule) -> bool {
        match self.rules.iter_mut().find(|r| r.id == rule.id) {
            Some(existing) => {
                *existing = rule;
                true
            }
            None => false,
        }
    }

    pub fn remove(&mut self, id: u64) -> Option<Rule> {
        let pos = self.rules.iter().position(|r| r.id == id)?;
        Some(self.rules.remove(pos))
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// 已到期的规则（按到期时间升序）
    pub fn due_rules(&self, now: i64) -> Vec<Rule> {
        let mut due: Vec<Rule> = self
            .rules
            .iter()
            .filter(|r| r.is_expired(now))
            .cloned()
            .collect();
        due.sort_by_key(|r| r.expires_at.unwrap_or(0));
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Action, Direction, Protocol};

    fn base_input() -> RuleInput {
        RuleInput {
            direction: Direction::Inbound,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            source: Some("192.168.1.0/24".into()),
            destination: Some("any".into()),
            port_start: Some(22),
            port_end: None,
            interface: None,
            comment: Some("  ssh  ".into()),
            expires_at: None,
            enabled: None,
        }
    }

    #[test]
    fn validates_and_normalizes_input() {
        let now = 1_000;
        let f = validate_rule_input(&base_input(), now).unwrap();
        assert_eq!(f.source, "192.168.1.0/24");
        assert_eq!(f.destination, "any");
        assert_eq!(f.port_start, Some(22));
        assert_eq!(f.port_end, Some(22));
        assert_eq!(f.comment, "ssh");

        // 主机位规范化
        let mut i = base_input();
        i.source = Some("192.168.1.5/24".into());
        let f = validate_rule_input(&i, now).unwrap();
        assert_eq!(f.source, "192.168.1.0/24");

        // 裸 IP + 空地址
        let mut i = base_input();
        i.source = Some("10.0.0.5".into());
        i.destination = Some("".into());
        let f = validate_rule_input(&i, now).unwrap();
        assert_eq!(f.source, "10.0.0.5");
        assert_eq!(f.destination, "any");
    }

    #[test]
    fn rejects_bad_inputs() {
        let now = 1_000;
        let mut i = base_input();
        i.source = Some("999.1.1.1".into());
        assert!(validate_rule_input(&i, now).is_err());

        let mut i = base_input();
        i.source = Some("::1".into());
        i.destination = Some("10.0.0.1".into());
        assert!(validate_rule_input(&i, now).is_err(), "v4 与 v6 混用应报错");
        // 目的地址为 any 时允许 IPv6 源地址
        i.destination = Some("any".into());
        assert!(validate_rule_input(&i, now).is_ok());

        let mut i = base_input();
        i.port_start = Some(100);
        i.port_end = Some(50);
        assert!(validate_rule_input(&i, now).is_err());

        let mut i = base_input();
        i.protocol = Protocol::Icmp;
        assert!(validate_rule_input(&i, now).is_err());

        let mut i = base_input();
        i.port_start = None;
        i.port_end = Some(80);
        assert!(validate_rule_input(&i, now).is_err());

        let mut i = base_input();
        i.expires_at = Some(500);
        assert!(validate_rule_input(&i, now).is_err());

        let mut i = base_input();
        i.interface = Some("bad iface!".into());
        assert!(validate_rule_input(&i, now).is_err());

        let mut i = base_input();
        i.comment = Some("x".repeat(201));
        assert!(validate_rule_input(&i, now).is_err());
    }

    #[test]
    fn store_crud_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rules.json");
        let mut store = RuleStore::load(path.clone());
        assert!(store.is_empty());

        let f = validate_rule_input(&base_input(), 1_000).unwrap();
        let id = store.allocate_id();
        assert_eq!(id, 1);
        store.insert(Rule {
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
            expires_at: Some(2_000),
            enabled: true,
            created_at: 1_000,
            created_by: "admin".into(),
            updated_at: 1_000,
            updated_by: "admin".into(),
        });
        store.save().unwrap();

        let mut reloaded = RuleStore::load(path);
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded.allocate_id(), 2);
        assert_eq!(reloaded.due_rules(1_500).len(), 0);
        assert_eq!(reloaded.due_rules(2_000).len(), 1);

        let mut r = reloaded.get(1).unwrap();
        r.comment = "updated".into();
        assert!(reloaded.replace(r.clone()));
        assert_eq!(reloaded.get(1).unwrap().comment, "updated");
        assert!(reloaded.remove(1).is_some());
        assert!(reloaded.remove(1).is_none());
    }
}
