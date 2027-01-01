pub mod firewalld;
pub mod iptables;
pub mod mock;
pub mod ufw;

use async_trait::async_trait;
use std::path::Path;
use std::sync::Arc;

use crate::models::{BanAction, Direction, Policy, Rule};

#[derive(Debug, thiserror::Error)]
pub enum FirewallError {
    #[error("执行命令失败 ({program}): {message}")]
    Command { program: String, message: String },
    #[error("{0}")]
    Other(String),
}

impl From<FirewallError> for crate::error::AppError {
    fn from(err: FirewallError) -> Self {
        crate::error::AppError::Backend(err.to_string())
    }
}

pub type FirewallResult<T> = Result<T, FirewallError>;

/// 防火墙后端抽象：ufw / firewalld / iptables / mock
#[async_trait]
pub trait Firewall: Send + Sync {
    /// 简短标识，如 ufw
    fn name(&self) -> &'static str;
    /// 展示名称，如 "ufw"
    fn display_name(&self) -> &'static str;

    async fn is_running(&self) -> bool;
    async fn apply_add(&self, rule: &Rule) -> FirewallResult<()>;
    async fn apply_remove(&self, rule: &Rule) -> FirewallResult<()>;
    async fn set_policy(&self, direction: Direction, policy: Policy) -> FirewallResult<()>;
    /// 返回 (入站默认策略, 出站默认策略)
    async fn current_policies(&self) -> (Option<Policy>, Option<Policy>);
    async fn set_enabled(&self, enabled: bool) -> FirewallResult<()>;
    /// 启动时将已启用规则同步到后端（仅 iptables 等非持久化后端需要）
    async fn sync(&self, _rules: &[Rule]) -> FirewallResult<()> {
        Ok(())
    }
    /// 封禁一个 IP（自动封禁与手动封禁共用，需幂等）
    async fn apply_ban(&self, ip: &str, action: BanAction) -> FirewallResult<()>;
    /// 解除一个 IP 的封禁（封禁已不存在时视为成功）
    async fn remove_ban(&self, ip: &str, action: BanAction) -> FirewallResult<()>;
    /// 启动 / 启用防火墙后用活跃封禁列表重建封禁状态（幂等）
    async fn sync_bans(&self, bans: &[(String, BanAction)]) -> FirewallResult<()>;
}

/// 运行命令并返回标准输出（trim 后）；非零退出码视为错误
pub async fn run(program: &str, args: &[String]) -> FirewallResult<String> {
    let output = tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
        .map_err(|e| FirewallError::Command {
            program: program.to_string(),
            message: format!("无法执行命令: {}", e),
        })?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(cmd_error(program, args, &output))
    }
}

/// 运行命令，忽略退出码，返回 (是否成功, stdout, stderr)
pub async fn run_raw(program: &str, args: &[String]) -> FirewallResult<(bool, String, String)> {
    let output = tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
        .map_err(|e| FirewallError::Command {
            program: program.to_string(),
            message: format!("无法执行命令: {}", e),
        })?;
    Ok((
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).trim().to_string(),
        String::from_utf8_lossy(&output.stderr).trim().to_string(),
    ))
}

fn cmd_error(program: &str, args: &[String], output: &std::process::Output) -> FirewallError {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let message = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("退出码 {:?}", output.status.code())
    };
    FirewallError::Command {
        program: format!("{} {}", program, args.join(" ")),
        message,
    }
}

/// 在 PATH 中查找可执行文件
pub fn command_exists(bin: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| Path::new(&dir).join(bin).is_file())
}

/// 根据配置选择后端；"auto" 时依次探测 ufw → firewalld → iptables，找不到则使用 mock
pub fn detect(preferred: &str) -> Arc<dyn Firewall> {
    match preferred.trim().to_ascii_lowercase().as_str() {
        "ufw" => Arc::new(ufw::UfwFirewall),
        "firewalld" => Arc::new(firewalld::FirewalldFirewall),
        "iptables" | "nftables" | "nft" => Arc::new(iptables::IptablesFirewall),
        "mock" => Arc::new(mock::MockFirewall::new()),
        _ => auto_detect(),
    }
}

fn auto_detect() -> Arc<dyn Firewall> {
    if cfg!(target_os = "linux") {
        if command_exists("ufw") {
            return Arc::new(ufw::UfwFirewall);
        }
        if command_exists("firewall-cmd") {
            return Arc::new(firewalld::FirewalldFirewall);
        }
        if command_exists("iptables") {
            return Arc::new(iptables::IptablesFirewall);
        }
    }
    Arc::new(mock::MockFirewall::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_explicit_backends() {
        assert_eq!(detect("ufw").name(), "ufw");
        assert_eq!(detect("firewalld").name(), "firewalld");
        assert_eq!(detect("iptables").name(), "iptables");
        assert_eq!(detect("nftables").name(), "iptables");
        assert_eq!(detect("mock").name(), "mock");
        assert!(!detect("auto").name().is_empty());
    }
}
