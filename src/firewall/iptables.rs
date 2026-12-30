use async_trait::async_trait;

use super::{command_exists, run, run_raw, Firewall, FirewallResult};
use crate::logging;
use crate::models::{Action, Direction, Policy, Protocol, Rule};

/// iptables / nftables 后端。
/// 在 INPUT / OUTPUT 上挂载自有链 `FWEB_IN` / `FWEB_OUT`，不影响系统已有规则；
/// 在 nftables 系统上 `iptables` 通常为 iptables-nft 兼容层，因此同样适用。
pub struct IptablesFirewall;

pub const CHAIN_IN: &str = "FWEB_IN";
pub const CHAIN_OUT: &str = "FWEB_OUT";

fn is_ipv6_rule(rule: &Rule) -> bool {
    (rule.source != "any" && rule.source.contains(':'))
        || (rule.destination != "any" && rule.destination.contains(':'))
}

fn binary_for(rule: &Rule) -> &'static str {
    if is_ipv6_rule(rule) {
        "ip6tables"
    } else {
        "iptables"
    }
}

fn chain_for(rule: &Rule) -> &'static str {
    match rule.direction {
        Direction::Inbound => CHAIN_IN,
        Direction::Outbound => CHAIN_OUT,
    }
}

fn target_for(action: Action) -> &'static str {
    match action {
        Action::Allow => "ACCEPT",
        Action::Reject => "REJECT",
        Action::Drop => "DROP",
    }
}

/// 构造 iptables 匹配与目标参数（不含 -A/-D/-C 与链名）
pub fn match_args(rule: &Rule) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    if rule.protocol != Protocol::All {
        args.push("-p".to_string());
        args.push(rule.protocol.as_str().to_string());
    }
    if rule.source != "any" {
        args.push("-s".to_string());
        args.push(rule.source.clone());
    }
    if rule.destination != "any" {
        args.push("-d".to_string());
        args.push(rule.destination.clone());
    }
    if let (Some(s), Some(e)) = (rule.port_start, rule.port_end) {
        args.push("--dport".to_string());
        args.push(if s == e {
            s.to_string()
        } else {
            format!("{}:{}", s, e)
        });
    }
    if let Some(iface) = &rule.interface {
        match rule.direction {
            Direction::Inbound => args.push("-i".to_string()),
            Direction::Outbound => args.push("-o".to_string()),
        }
        args.push(iface.clone());
    }
    args.push("-m".to_string());
    args.push("comment".to_string());
    args.push("--comment".to_string());
    args.push(format!("fweb:{}", rule.id));
    args.push("-j".to_string());
    args.push(target_for(rule.action).to_string());
    args
}

fn is_missing_rule_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("bad rule")
        || m.contains("does a matching rule exist")
        || m.contains("does not exist")
        || m.contains("no chain/target/match")
}

fn parents(chain: &str) -> (&'static str, &'static str) {
    if chain == CHAIN_IN {
        (CHAIN_IN, "INPUT")
    } else {
        (CHAIN_OUT, "OUTPUT")
    }
}

async fn ensure_chain(bin: &str, chain: &str) -> FirewallResult<()> {
    let (chain, parent) = parents(chain);
    // 创建链（已存在会失败，忽略）
    let _ = run_raw(bin, &["-N".to_string(), chain.to_string()]).await;
    // 检查跳转是否存在，不存在则插入到最前
    let (exists, _, _) = run_raw(
        bin,
        &[
            "-C".to_string(),
            parent.to_string(),
            "-j".to_string(),
            chain.to_string(),
        ],
    )
    .await?;
    if !exists {
        run(
            bin,
            &[
                "-I".to_string(),
                parent.to_string(),
                "1".to_string(),
                "-j".to_string(),
                chain.to_string(),
            ],
        )
        .await?;
    }
    Ok(())
}

async fn remove_jump(bin: &str, chain: &str) {
    let (chain, parent) = parents(chain);
    let _ = run_raw(
        bin,
        &[
            "-D".to_string(),
            parent.to_string(),
            "-j".to_string(),
            chain.to_string(),
        ],
    )
    .await;
}

/// 解析 `iptables -S INPUT` 的第一行：`-P INPUT DROP`
pub fn parse_policy(output: &str, chain: &str) -> Option<Policy> {
    for line in output.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && parts[0] == "-P" && parts[1] == chain {
            return match parts[2] {
                "ACCEPT" => Some(Policy::Allow),
                "DROP" => Some(Policy::Deny),
                _ => None,
            };
        }
    }
    None
}

#[async_trait]
impl Firewall for IptablesFirewall {
    fn name(&self) -> &'static str {
        "iptables"
    }

    fn display_name(&self) -> &'static str {
        "iptables / nftables"
    }

    async fn is_running(&self) -> bool {
        match run_raw("iptables", &["-S".to_string()]).await {
            Ok((ok, _, _)) => ok,
            Err(_) => false,
        }
    }

    async fn apply_add(&self, rule: &Rule) -> FirewallResult<()> {
        let bin = binary_for(rule);
        let chain = chain_for(rule);
        ensure_chain(bin, chain).await?;
        let spec = match_args(rule);
        let (exists, _, _) = run_raw(
            bin,
            &[vec!["-C".to_string(), chain.to_string()], spec.clone()].concat(),
        )
        .await?;
        if exists {
            return Ok(());
        }
        logging::info(format!(
            "[iptables] add: {} -A {} {}",
            bin,
            chain,
            spec.join(" ")
        ));
        run(
            bin,
            &[vec!["-A".to_string(), chain.to_string()], spec].concat(),
        )
        .await
        .map(|_| ())
    }

    async fn apply_remove(&self, rule: &Rule) -> FirewallResult<()> {
        let bin = binary_for(rule);
        let chain = chain_for(rule);
        let spec = match_args(rule);
        logging::info(format!(
            "[iptables] remove: {} -D {} {}",
            bin,
            chain,
            spec.join(" ")
        ));
        match run(
            bin,
            &[vec!["-D".to_string(), chain.to_string()], spec].concat(),
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_missing_rule_error(&e.to_string()) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn set_policy(&self, direction: Direction, policy: Policy) -> FirewallResult<()> {
        let chain = match direction {
            Direction::Inbound => "INPUT",
            Direction::Outbound => "OUTPUT",
        };
        let target = match policy {
            Policy::Allow => "ACCEPT",
            Policy::Deny => "DROP",
        };
        logging::info(format!(
            "[iptables] policy: iptables -P {} {}",
            chain, target
        ));
        run(
            "iptables",
            &["-P".to_string(), chain.to_string(), target.to_string()],
        )
        .await
        .map(|_| ())
    }

    async fn current_policies(&self) -> (Option<Policy>, Option<Policy>) {
        let inbound = match run("iptables", &["-S".to_string(), "INPUT".to_string()]).await {
            Ok(out) => parse_policy(&out, "INPUT"),
            Err(_) => None,
        };
        let outbound = match run("iptables", &["-S".to_string(), "OUTPUT".to_string()]).await {
            Ok(out) => parse_policy(&out, "OUTPUT"),
            Err(_) => None,
        };
        (inbound, outbound)
    }

    async fn set_enabled(&self, enabled: bool) -> FirewallResult<()> {
        let mut binaries: Vec<&str> = vec!["iptables"];
        if command_exists("ip6tables") {
            binaries.push("ip6tables");
        }
        for bin in binaries {
            if enabled {
                ensure_chain(bin, CHAIN_IN).await?;
                ensure_chain(bin, CHAIN_OUT).await?;
            } else {
                remove_jump(bin, CHAIN_IN).await;
                remove_jump(bin, CHAIN_OUT).await;
                let _ = run_raw(bin, &["-F".to_string(), CHAIN_IN.to_string()]).await;
                let _ = run_raw(bin, &["-F".to_string(), CHAIN_OUT.to_string()]).await;
            }
        }
        Ok(())
    }

    async fn sync(&self, rules: &[Rule]) -> FirewallResult<()> {
        let active: Vec<&Rule> = rules
            .iter()
            .filter(|r| r.enabled && !r.is_expired(crate::util::now()))
            .collect();
        if active.is_empty() {
            return Ok(());
        }
        for bin in ["iptables", "ip6tables"] {
            if !command_exists(bin) {
                continue;
            }
            let bin_rules: Vec<&&Rule> = active.iter().filter(|r| binary_for(r) == bin).collect();
            if bin_rules.is_empty() {
                continue;
            }
            ensure_chain(bin, CHAIN_IN).await?;
            ensure_chain(bin, CHAIN_OUT).await?;
            // 清空自有链后重建，保证与本地规则库一致
            let _ = run_raw(bin, &["-F".to_string(), CHAIN_IN.to_string()]).await;
            let _ = run_raw(bin, &["-F".to_string(), CHAIN_OUT.to_string()]).await;
            for rule in bin_rules {
                let chain = chain_for(rule);
                let spec = match_args(rule);
                run(
                    bin,
                    &[vec!["-A".to_string(), chain.to_string()], spec].concat(),
                )
                .await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> Rule {
        Rule {
            id: 9,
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
    fn builds_inbound_match() {
        assert_eq!(
            match_args(&rule()),
            vec![
                "-p",
                "tcp",
                "-s",
                "192.168.1.0/24",
                "--dport",
                "22",
                "-m",
                "comment",
                "--comment",
                "fweb:9",
                "-j",
                "ACCEPT"
            ]
        );
        assert_eq!(chain_for(&rule()), CHAIN_IN);
        assert_eq!(binary_for(&rule()), "iptables");
    }

    #[test]
    fn builds_outbound_range_with_interface() {
        let mut r = rule();
        r.id = 12;
        r.direction = Direction::Outbound;
        r.action = Action::Drop;
        r.protocol = Protocol::Udp;
        r.source = "any".into();
        r.destination = "10.0.0.5".into();
        r.port_start = Some(6000);
        r.port_end = Some(6100);
        r.interface = Some("eth0".into());
        assert_eq!(
            match_args(&r),
            vec![
                "-p",
                "udp",
                "-d",
                "10.0.0.5",
                "--dport",
                "6000:6100",
                "-o",
                "eth0",
                "-m",
                "comment",
                "--comment",
                "fweb:12",
                "-j",
                "DROP"
            ]
        );
        assert_eq!(chain_for(&r), CHAIN_OUT);
    }

    #[test]
    fn builds_icmp_and_ipv6_variants() {
        let mut r = rule();
        r.protocol = Protocol::Icmp;
        r.port_start = None;
        r.port_end = None;
        r.action = Action::Reject;
        r.source = "any".into();
        r.interface = Some("eth0".into());
        assert_eq!(
            match_args(&r),
            vec![
                "-p",
                "icmp",
                "-i",
                "eth0",
                "-m",
                "comment",
                "--comment",
                "fweb:9",
                "-j",
                "REJECT"
            ]
        );
        r.source = "2001:db8::/32".into();
        assert_eq!(binary_for(&r), "ip6tables");
    }

    #[test]
    fn parses_policy_and_missing_rule_errors() {
        let out = "-P INPUT DROP\n-A INPUT -j FWEB_IN\n-A INPUT -j REJECT --reject-with icmp-host-prohibited";
        assert_eq!(parse_policy(out, "INPUT"), Some(Policy::Deny));
        assert_eq!(
            parse_policy("-P OUTPUT ACCEPT", "OUTPUT"),
            Some(Policy::Allow)
        );
        assert!(is_missing_rule_error(
            "iptables: Bad rule (does a matching rule exist in that chain?)."
        ));
        assert!(!is_missing_rule_error("iptables: Permission denied"));
    }
}
