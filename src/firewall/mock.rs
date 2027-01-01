use async_trait::async_trait;
use std::collections::BTreeMap;
use std::sync::Mutex;

use super::{Firewall, FirewallResult};
use crate::logging;
use crate::models::{BanAction, Direction, Policy, Protocol, Rule};

struct MockInner {
    enabled: bool,
    rules: BTreeMap<u64, Rule>,
    bans: BTreeMap<String, BanAction>,
    policy_in: Policy,
    policy_out: Policy,
}

/// 模拟后端：不调用系统防火墙，用于本地开发与演示
pub struct MockFirewall {
    inner: Mutex<MockInner>,
}

impl MockFirewall {
    pub fn new() -> Self {
        MockFirewall {
            inner: Mutex::new(MockInner {
                enabled: true,
                rules: BTreeMap::new(),
                bans: BTreeMap::new(),
                policy_in: Policy::Deny,
                policy_out: Policy::Allow,
            }),
        }
    }

    /// 当前生效的封禁 IP 及其动作（测试使用）
    #[cfg(test)]
    pub fn active_bans(&self) -> BTreeMap<String, BanAction> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .bans
            .clone()
    }

    /// 生成一条可读的模拟命令，用于审计详情与调试
    pub fn describe(rule: &Rule) -> String {
        let dir = match rule.direction {
            Direction::Inbound => "in",
            Direction::Outbound => "out",
        };
        let proto = match rule.protocol {
            Protocol::All => "all".to_string(),
            p => p.as_str().to_string(),
        };
        let ports = match (rule.port_start, rule.port_end) {
            (Some(s), Some(e)) if s != e => format!("{}:{}", s, e),
            (Some(s), _) => s.to_string(),
            _ => "*".to_string(),
        };
        format!(
            "mock-fw {} {} {} {}:{} -> {}:{} [id={}]",
            dir,
            rule.action.as_str(),
            proto,
            rule.source,
            ports,
            rule.destination,
            ports,
            rule.id
        )
    }
}

impl Default for MockFirewall {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Firewall for MockFirewall {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn display_name(&self) -> &'static str {
        "mock（模拟模式）"
    }

    async fn is_running(&self) -> bool {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).enabled
    }

    async fn apply_add(&self, rule: &Rule) -> FirewallResult<()> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if !inner.enabled {
            return Err(super::FirewallError::Other("模拟防火墙未启用".into()));
        }
        logging::info(format!("[mock] add: {}", Self::describe(rule)));
        inner.rules.insert(rule.id, rule.clone());
        Ok(())
    }

    async fn apply_remove(&self, rule: &Rule) -> FirewallResult<()> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        logging::info(format!("[mock] remove: {}", Self::describe(rule)));
        inner.rules.remove(&rule.id);
        Ok(())
    }

    async fn set_policy(&self, direction: Direction, policy: Policy) -> FirewallResult<()> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        logging::info(format!(
            "[mock] policy {} -> {}",
            direction.as_str(),
            policy.as_str()
        ));
        match direction {
            Direction::Inbound => inner.policy_in = policy,
            Direction::Outbound => inner.policy_out = policy,
        }
        Ok(())
    }

    async fn current_policies(&self) -> (Option<Policy>, Option<Policy>) {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        (Some(inner.policy_in), Some(inner.policy_out))
    }

    async fn set_enabled(&self, enabled: bool) -> FirewallResult<()> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        logging::info(format!("[mock] set_enabled({})", enabled));
        inner.enabled = enabled;
        Ok(())
    }

    async fn sync(&self, rules: &[Rule]) -> FirewallResult<()> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.rules.clear();
        for rule in rules.iter().filter(|r| r.enabled) {
            inner.rules.insert(rule.id, rule.clone());
        }
        logging::info(format!("[mock] sync {} 条规则", inner.rules.len()));
        Ok(())
    }

    async fn apply_ban(&self, ip: &str, action: BanAction) -> FirewallResult<()> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if !inner.enabled {
            return Err(super::FirewallError::Other("模拟防火墙未启用".into()));
        }
        logging::info(format!("[mock] ban: {} ({})", ip, action.as_str()));
        inner.bans.insert(ip.to_string(), action);
        Ok(())
    }

    async fn remove_ban(&self, ip: &str, action: BanAction) -> FirewallResult<()> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        logging::info(format!("[mock] unban: {} ({})", ip, action.as_str()));
        inner.bans.remove(ip);
        Ok(())
    }

    async fn sync_bans(&self, bans: &[(String, BanAction)]) -> FirewallResult<()> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.bans.clear();
        for (ip, action) in bans {
            inner.bans.insert(ip.clone(), *action);
        }
        logging::info(format!("[mock] sync {} 条封禁", inner.bans.len()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Action;

    fn rule() -> Rule {
        Rule {
            id: 3,
            direction: Direction::Inbound,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            source: "192.168.1.0/24".into(),
            destination: "any".into(),
            port_start: Some(22),
            port_end: Some(22),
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

    #[tokio::test]
    async fn mock_add_remove_policy_toggle() {
        let fw = MockFirewall::new();
        assert!(fw.is_running().await);
        assert_eq!(fw.display_name(), "mock（模拟模式）");
        fw.apply_add(&rule()).await.unwrap();
        assert_eq!(fw.inner.lock().unwrap().rules.len(), 1);
        fw.apply_remove(&rule()).await.unwrap();
        assert_eq!(fw.inner.lock().unwrap().rules.len(), 0);
        fw.set_policy(Direction::Inbound, Policy::Allow)
            .await
            .unwrap();
        assert_eq!(fw.current_policies().await.0, Some(Policy::Allow));
        fw.set_enabled(false).await.unwrap();
        assert!(!fw.is_running().await);
        assert!(fw.apply_add(&rule()).await.is_err());
        fw.set_enabled(true).await.unwrap();
        fw.sync(&[rule()]).await.unwrap();
        assert_eq!(fw.inner.lock().unwrap().rules.len(), 1);
        assert!(MockFirewall::describe(&rule()).contains("in allow tcp 192.168.1.0/24:22"));
    }

    #[tokio::test]
    async fn mock_ban_lifecycle() {
        let fw = MockFirewall::new();
        fw.apply_ban("203.0.113.9", BanAction::Drop).await.unwrap();
        assert_eq!(fw.active_bans().get("203.0.113.9"), Some(&BanAction::Drop));
        // 幂等
        fw.apply_ban("203.0.113.9", BanAction::Drop).await.unwrap();
        assert_eq!(fw.active_bans().len(), 1);

        fw.sync_bans(&[
            ("203.0.113.9".to_string(), BanAction::Reject),
            ("2001:db8::1".to_string(), BanAction::Drop),
        ])
        .await
        .unwrap();
        assert_eq!(
            fw.active_bans().get("203.0.113.9"),
            Some(&BanAction::Reject)
        );
        assert_eq!(fw.active_bans().get("2001:db8::1"), Some(&BanAction::Drop));

        fw.remove_ban("203.0.113.9", BanAction::Reject)
            .await
            .unwrap();
        assert!(!fw.active_bans().contains_key("203.0.113.9"));
        // 重复解封视为成功
        fw.remove_ban("203.0.113.9", BanAction::Reject)
            .await
            .unwrap();

        fw.set_enabled(false).await.unwrap();
        assert!(fw.apply_ban("203.0.113.10", BanAction::Drop).await.is_err());
    }
}
