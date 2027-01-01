use async_trait::async_trait;

use super::{run, Firewall, FirewallResult};
use crate::logging;
use crate::models::{Action, BanAction, Direction, Policy, Protocol, Rule};

/// UFW 后端：通过 `ufw` 命令行管理规则
pub struct UfwFirewall;

fn ban_word(action: BanAction) -> &'static str {
    match action {
        // ufw 的 deny 表示静默丢弃
        BanAction::Drop => "deny",
        BanAction::Reject => "reject",
    }
}

/// 构造封禁参数：插入到规则最前，保证封禁优先于已有放行规则
/// 形如：`insert 1 deny from 203.0.113.9 comment fweb-ban:203.0.113.9`
pub fn ban_args(ip: &str, action: BanAction) -> Vec<String> {
    vec![
        "insert".to_string(),
        "1".to_string(),
        ban_word(action).to_string(),
        "from".to_string(),
        ip.to_string(),
        "comment".to_string(),
        format!("fweb-ban:{}", ip),
    ]
}

/// 构造解封参数：`--force delete deny from 203.0.113.9`
pub fn ban_delete_args(ip: &str, action: BanAction) -> Vec<String> {
    vec![
        "--force".to_string(),
        "delete".to_string(),
        ban_word(action).to_string(),
        "from".to_string(),
        ip.to_string(),
    ]
}

fn is_missing_rule_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("could not delete non-existent rule") || m.contains("not found")
}

fn action_word(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Reject => "reject",
        // ufw 的 deny 表示静默丢弃
        Action::Drop => "deny",
    }
}

/// 构造 ufw 规则参数（不含 `ufw` 本身）
/// 形如：`allow in on eth0 proto tcp from 192.168.1.0/24 to any port 22 comment "ssh"`
pub fn rule_args(rule: &Rule, include_comment: bool) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    args.push(action_word(rule.action).to_string());
    args.push(
        match rule.direction {
            Direction::Inbound => "in",
            Direction::Outbound => "out",
        }
        .to_string(),
    );
    if let Some(iface) = &rule.interface {
        args.push("on".to_string());
        args.push(iface.clone());
    }
    if rule.protocol != Protocol::All {
        args.push("proto".to_string());
        args.push(rule.protocol.as_str().to_string());
    }
    args.push("from".to_string());
    args.push(rule.source.clone());
    args.push("to".to_string());
    args.push(rule.destination.clone());
    if let (Some(s), Some(e)) = (rule.port_start, rule.port_end) {
        args.push("port".to_string());
        args.push(if s == e {
            s.to_string()
        } else {
            format!("{}:{}", s, e)
        });
    }
    if include_comment && !rule.comment.is_empty() {
        args.push("comment".to_string());
        args.push(rule.comment.clone());
    }
    args
}

/// 解析 `ufw status verbose` 中的 `Default: deny (incoming), allow (outgoing), disabled (routed)`
pub fn parse_policies(output: &str) -> (Option<Policy>, Option<Policy>) {
    let mut inbound = None;
    let mut outbound = None;
    for line in output.lines() {
        let Some(rest) = line.trim().strip_prefix("Default:") else {
            continue;
        };
        for part in rest.split(',') {
            let p = part.trim().to_ascii_lowercase();
            let policy = if p.contains("allow") {
                Some(Policy::Allow)
            } else if p.contains("deny") || p.contains("reject") || p.contains("drop") {
                Some(Policy::Deny)
            } else {
                None
            };
            if p.contains("incoming") {
                inbound = policy;
            } else if p.contains("outgoing") {
                outbound = policy;
            }
        }
    }
    (inbound, outbound)
}

#[async_trait]
impl Firewall for UfwFirewall {
    fn name(&self) -> &'static str {
        "ufw"
    }

    fn display_name(&self) -> &'static str {
        "ufw"
    }

    async fn is_running(&self) -> bool {
        match run("ufw", &["status".to_string()]).await {
            Ok(out) => out.starts_with("Status: active"),
            Err(_) => false,
        }
    }

    async fn apply_add(&self, rule: &Rule) -> FirewallResult<()> {
        let args = rule_args(rule, true);
        logging::info(format!("[ufw] add: ufw {}", args.join(" ")));
        run("ufw", &args).await.map(|_| ())
    }

    async fn apply_remove(&self, rule: &Rule) -> FirewallResult<()> {
        let mut args = vec!["--force".to_string(), "delete".to_string()];
        args.extend(rule_args(rule, false));
        logging::info(format!("[ufw] remove: ufw {}", args.join(" ")));
        match run("ufw", &args).await {
            Ok(_) => Ok(()),
            Err(e) if is_missing_rule_error(&e.to_string()) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn set_policy(&self, direction: Direction, policy: Policy) -> FirewallResult<()> {
        let dir = match direction {
            Direction::Inbound => "incoming",
            Direction::Outbound => "outgoing",
        };
        let args = vec![
            "default".to_string(),
            policy.as_str().to_string(),
            dir.to_string(),
        ];
        logging::info(format!("[ufw] policy: ufw {}", args.join(" ")));
        run("ufw", &args).await.map(|_| ())
    }

    async fn current_policies(&self) -> (Option<Policy>, Option<Policy>) {
        match run("ufw", &["status".to_string(), "verbose".to_string()]).await {
            Ok(out) => parse_policies(&out),
            Err(_) => (None, None),
        }
    }

    async fn set_enabled(&self, enabled: bool) -> FirewallResult<()> {
        let action = if enabled { "enable" } else { "disable" };
        let args = vec!["--force".to_string(), action.to_string()];
        logging::info(format!("[ufw] set_enabled: ufw {}", args.join(" ")));
        run("ufw", &args).await.map(|_| ())
    }

    async fn apply_ban(&self, ip: &str, action: BanAction) -> FirewallResult<()> {
        let args = ban_args(ip, action);
        logging::info(format!("[ufw] ban: ufw {}", args.join(" ")));
        run("ufw", &args).await.map(|_| ())
    }

    async fn remove_ban(&self, ip: &str, action: BanAction) -> FirewallResult<()> {
        let args = ban_delete_args(ip, action);
        logging::info(format!("[ufw] unban: ufw {}", args.join(" ")));
        match run("ufw", &args).await {
            Ok(_) => Ok(()),
            Err(e) if is_missing_rule_error(&e.to_string()) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn sync_bans(&self, bans: &[(String, BanAction)]) -> FirewallResult<()> {
        for (ip, action) in bans {
            self.apply_ban(ip, *action).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> Rule {
        Rule {
            id: 1,
            direction: Direction::Inbound,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            source: "192.168.1.0/24".into(),
            destination: "any".into(),
            port_start: Some(22),
            port_end: Some(22),
            interface: None,
            comment: "临时调试 SSH 来源".into(),
            expires_at: None,
            enabled: true,
            created_at: 0,
            created_by: "admin".into(),
            updated_at: 0,
            updated_by: "admin".into(),
        }
    }

    #[test]
    fn builds_basic_inbound_rule() {
        let args = rule_args(&rule(), true);
        assert_eq!(
            args,
            vec![
                "allow",
                "in",
                "proto",
                "tcp",
                "from",
                "192.168.1.0/24",
                "to",
                "any",
                "port",
                "22",
                "comment",
                "临时调试 SSH 来源"
            ]
        );
    }

    #[test]
    fn builds_outbound_range_without_comment() {
        let mut r = rule();
        r.direction = Direction::Outbound;
        r.action = Action::Drop;
        r.protocol = Protocol::Udp;
        r.source = "any".into();
        r.destination = "10.0.0.5".into();
        r.port_start = Some(6000);
        r.port_end = Some(6100);
        r.interface = Some("eth0".into());
        let args = rule_args(&r, false);
        assert_eq!(
            args,
            vec![
                "deny",
                "out",
                "on",
                "eth0",
                "proto",
                "udp",
                "from",
                "any",
                "to",
                "10.0.0.5",
                "port",
                "6000:6100"
            ]
        );
    }

    #[test]
    fn builds_icmp_rule_without_port() {
        let mut r = rule();
        r.protocol = Protocol::Icmp;
        r.port_start = None;
        r.port_end = None;
        let args = rule_args(&r, false);
        assert_eq!(
            args,
            vec![
                "allow",
                "in",
                "proto",
                "icmp",
                "from",
                "192.168.1.0/24",
                "to",
                "any"
            ]
        );
    }

    #[test]
    fn parses_default_policies() {
        let out = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip";
        assert_eq!(
            parse_policies(out),
            (Some(Policy::Deny), Some(Policy::Allow))
        );
        let out2 = "Default: allow (incoming), deny (outgoing), reject (routed)";
        assert_eq!(
            parse_policies(out2),
            (Some(Policy::Allow), Some(Policy::Deny))
        );
        assert_eq!(parse_policies("no default here"), (None, None));
    }

    #[test]
    fn builds_ban_and_unban_args() {
        assert_eq!(
            ban_args("203.0.113.9", BanAction::Drop),
            vec![
                "insert",
                "1",
                "deny",
                "from",
                "203.0.113.9",
                "comment",
                "fweb-ban:203.0.113.9"
            ]
        );
        assert_eq!(
            ban_args("2001:db8::1", BanAction::Reject),
            vec![
                "insert",
                "1",
                "reject",
                "from",
                "2001:db8::1",
                "comment",
                "fweb-ban:2001:db8::1"
            ]
        );
        assert_eq!(
            ban_delete_args("203.0.113.9", BanAction::Drop),
            vec!["--force", "delete", "deny", "from", "203.0.113.9"]
        );
        assert!(is_missing_rule_error(
            "ERROR: Could not delete non-existent rule"
        ));
        assert!(!is_missing_rule_error("ERROR: Permission denied"));
    }
}
