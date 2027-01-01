use async_trait::async_trait;

use super::{run, Firewall, FirewallError, FirewallResult};
use crate::logging;
use crate::models::{Action, BanAction, Direction, Policy, Protocol, Rule};

/// firewalld 后端：通过 `firewall-cmd` 富规则（rich rule）管理规则
pub struct FirewalldFirewall;

fn action_word(action: Action) -> &'static str {
    match action {
        Action::Allow => "accept",
        Action::Reject => "reject",
        Action::Drop => "drop",
    }
}

fn is_ipv6(addr: &str) -> bool {
    addr != "any" && addr.contains(':')
}

fn family(rule: &Rule) -> &'static str {
    if is_ipv6(&rule.source) || is_ipv6(&rule.destination) {
        "ipv6"
    } else {
        "ipv4"
    }
}

/// 构造富规则字符串，例如：
/// `rule family="ipv4" source address="192.168.1.0/24" port port="22" protocol="tcp" accept`
pub fn rich_rule(rule: &Rule) -> String {
    let mut parts: Vec<String> = Vec::new();
    parts.push(format!("rule family=\"{}\"", family(rule)));
    if rule.source != "any" {
        parts.push(format!("source address=\"{}\"", rule.source));
    }
    if rule.destination != "any" {
        parts.push(format!("destination address=\"{}\"", rule.destination));
    }
    match rule.protocol {
        Protocol::Tcp | Protocol::Udp => match (rule.port_start, rule.port_end) {
            (Some(s), Some(e)) => {
                let port = if s == e {
                    s.to_string()
                } else {
                    format!("{}-{}", s, e)
                };
                parts.push(format!(
                    "port port=\"{}\" protocol=\"{}\"",
                    port,
                    rule.protocol.as_str()
                ));
            }
            _ => parts.push(format!("protocol value=\"{}\"", rule.protocol.as_str())),
        },
        Protocol::Icmp => parts.push("protocol value=\"icmp\"".to_string()),
        Protocol::All => {}
    }
    parts.push(action_word(rule.action).to_string());
    parts.join(" ")
}

fn is_not_enabled_error(msg: &str) -> bool {
    let m = msg.to_ascii_uppercase();
    m.contains("NOT_ENABLED") || m.contains("NOT ENABLED")
}

fn is_already_enabled_error(msg: &str) -> bool {
    msg.to_ascii_uppercase().contains("ALREADY_ENABLED")
}

/// 构造封禁富规则：高优先级（priority=-100）确保排在普通规则之前
/// 形如：`rule priority="-100" family="ipv4" source address="203.0.113.9" drop`
pub fn ban_rich_rule(ip: &str, action: BanAction) -> String {
    let family = if is_ipv6(ip) { "ipv6" } else { "ipv4" };
    let word = match action {
        BanAction::Drop => "drop",
        BanAction::Reject => "reject",
    };
    format!(
        "rule priority=\"-100\" family=\"{}\" source address=\"{}\" {}",
        family, ip, word
    )
}

async fn reload() -> FirewallResult<()> {
    run("firewall-cmd", &["--reload".to_string()])
        .await
        .map(|_| ())
}

#[async_trait]
impl Firewall for FirewalldFirewall {
    fn name(&self) -> &'static str {
        "firewalld"
    }

    fn display_name(&self) -> &'static str {
        "firewalld"
    }

    async fn is_running(&self) -> bool {
        match run("firewall-cmd", &["--state".to_string()]).await {
            Ok(out) => out.trim() == "running",
            Err(_) => false,
        }
    }

    async fn apply_add(&self, rule: &Rule) -> FirewallResult<()> {
        let spec = rich_rule(rule);
        logging::info(format!("[firewalld] add: {}", spec));
        run(
            "firewall-cmd",
            &[
                "--permanent".to_string(),
                format!("--add-rich-rule={}", spec),
            ],
        )
        .await?;
        run("firewall-cmd", &["--reload".to_string()])
            .await
            .map(|_| ())
    }

    async fn apply_remove(&self, rule: &Rule) -> FirewallResult<()> {
        let spec = rich_rule(rule);
        logging::info(format!("[firewalld] remove: {}", spec));
        match run(
            "firewall-cmd",
            &[
                "--permanent".to_string(),
                format!("--remove-rich-rule={}", spec),
            ],
        )
        .await
        {
            Ok(_) => run("firewall-cmd", &["--reload".to_string()])
                .await
                .map(|_| ()),
            Err(e) if is_not_enabled_error(&e.to_string()) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn set_policy(&self, direction: Direction, policy: Policy) -> FirewallResult<()> {
        // firewalld 通过 zone target 控制默认策略：DROP = 拒绝，ACCEPT = 允许
        let target = match policy {
            Policy::Allow => "ACCEPT",
            Policy::Deny => "DROP",
        };
        let args = vec![
            "--permanent".to_string(),
            "--zone=public".to_string(),
            format!("--set-target={}", target),
        ];
        logging::info(format!(
            "[firewalld] policy {} -> {}",
            direction.as_str(),
            target
        ));
        run("firewall-cmd", &args).await?;
        run("firewall-cmd", &["--reload".to_string()])
            .await
            .map(|_| ())
    }

    async fn current_policies(&self) -> (Option<Policy>, Option<Policy>) {
        let args = vec![
            "--permanent".to_string(),
            "--zone=public".to_string(),
            "--get-target".to_string(),
        ];
        match run("firewall-cmd", &args).await {
            Ok(out) => {
                let policy = parse_target(&out);
                (policy, policy)
            }
            Err(_) => (None, None),
        }
    }

    async fn set_enabled(&self, enabled: bool) -> FirewallResult<()> {
        let action = if enabled { "start" } else { "stop" };
        logging::info(format!("[firewalld] systemctl {} firewalld", action));
        run("systemctl", &[action.to_string(), "firewalld".to_string()])
            .await
            .map(|_| ())
            .map_err(|e| match e {
                FirewallError::Command { program, message } => FirewallError::Command {
                    program,
                    message: format!("{}（需要 systemd 环境）", message),
                },
                other => other,
            })
    }

    async fn apply_ban(&self, ip: &str, action: BanAction) -> FirewallResult<()> {
        let spec = ban_rich_rule(ip, action);
        logging::info(format!("[firewalld] ban: {}", spec));
        match run(
            "firewall-cmd",
            &[
                "--permanent".to_string(),
                format!("--add-rich-rule={}", spec),
            ],
        )
        .await
        {
            Ok(_) => reload().await,
            Err(e) if is_already_enabled_error(&e.to_string()) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn remove_ban(&self, ip: &str, action: BanAction) -> FirewallResult<()> {
        let spec = ban_rich_rule(ip, action);
        logging::info(format!("[firewalld] unban: {}", spec));
        match run(
            "firewall-cmd",
            &[
                "--permanent".to_string(),
                format!("--remove-rich-rule={}", spec),
            ],
        )
        .await
        {
            Ok(_) => reload().await,
            Err(e) if is_not_enabled_error(&e.to_string()) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn sync_bans(&self, bans: &[(String, BanAction)]) -> FirewallResult<()> {
        for (ip, action) in bans {
            let spec = ban_rich_rule(ip, *action);
            match run(
                "firewall-cmd",
                &[
                    "--permanent".to_string(),
                    format!("--add-rich-rule={}", spec),
                ],
            )
            .await
            {
                Ok(_) => {}
                Err(e) if is_already_enabled_error(&e.to_string()) => {}
                Err(e) => return Err(e),
            }
        }
        if !bans.is_empty() {
            reload().await?;
        }
        Ok(())
    }
}

pub fn parse_target(out: &str) -> Option<Policy> {
    match out.trim().to_ascii_uppercase().as_str() {
        "DROP" | "REJECT" | "%%REJECT%%" => Some(Policy::Deny),
        "ACCEPT" | "DEFAULT" => Some(Policy::Allow),
        _ => None,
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
    fn builds_single_port_rich_rule() {
        assert_eq!(
            rich_rule(&rule()),
            "rule family=\"ipv4\" source address=\"192.168.1.0/24\" port port=\"22\" protocol=\"tcp\" accept"
        );
    }

    #[test]
    fn builds_range_with_destination_and_reject() {
        let mut r = rule();
        r.action = Action::Reject;
        r.protocol = Protocol::Udp;
        r.source = "any".into();
        r.destination = "10.0.0.5".into();
        r.port_start = Some(6000);
        r.port_end = Some(6100);
        assert_eq!(
            rich_rule(&r),
            "rule family=\"ipv4\" destination address=\"10.0.0.5\" port port=\"6000-6100\" protocol=\"udp\" reject"
        );
    }

    #[test]
    fn builds_icmp_and_v6_and_sportless_tcp_rules() {
        let mut r = rule();
        r.protocol = Protocol::Icmp;
        r.port_start = None;
        r.port_end = None;
        r.source = "any".into();
        r.destination = "any".into();
        assert_eq!(
            rich_rule(&r),
            "rule family=\"ipv4\" protocol value=\"icmp\" accept"
        );

        let mut r6 = rule();
        r6.source = "2001:db8::/32".into();
        r6.port_start = None;
        r6.port_end = None;
        assert_eq!(
            rich_rule(&r6),
            "rule family=\"ipv6\" source address=\"2001:db8::/32\" protocol value=\"tcp\" accept"
        );
    }

    #[test]
    fn parses_targets() {
        assert_eq!(parse_target("DROP\n"), Some(Policy::Deny));
        assert_eq!(parse_target("ACCEPT"), Some(Policy::Allow));
        assert_eq!(parse_target("default"), Some(Policy::Allow));
        assert_eq!(parse_target("???"), None);
    }

    #[test]
    fn builds_ban_rich_rules() {
        assert_eq!(
            ban_rich_rule("203.0.113.9", BanAction::Drop),
            "rule priority=\"-100\" family=\"ipv4\" source address=\"203.0.113.9\" drop"
        );
        assert_eq!(
            ban_rich_rule("2001:db8::1", BanAction::Reject),
            "rule priority=\"-100\" family=\"ipv6\" source address=\"2001:db8::1\" reject"
        );
        assert!(is_already_enabled_error(
            "Error: ALREADY_ENABLED: rule already exists"
        ));
        assert!(!is_already_enabled_error("Error: INVALID_RULE"));
    }
}
