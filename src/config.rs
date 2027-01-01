use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::error::AppResult;
use crate::store;

pub const DEFAULT_HOME_LINUX: &str = "/opt/apps/firewalld-web";

/// 运行期版本号：CI 构建时通过 FWEB_VERSION 注入，否则使用 Cargo.toml 版本
pub fn version() -> &'static str {
    option_env!("FWEB_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

/// 应用目录布局，默认全部位于 /opt/apps/firewalld-web 之下
#[derive(Clone, Debug)]
pub struct Paths {
    pub home: PathBuf,
}

impl Paths {
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Paths { home: home.into() }
    }

    pub fn default_home() -> PathBuf {
        if let Ok(home) = std::env::var("FWEB_HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home);
            }
        }
        if cfg!(windows) {
            PathBuf::from("dev-home")
        } else {
            PathBuf::from(DEFAULT_HOME_LINUX)
        }
    }

    pub fn config_dir(&self) -> PathBuf {
        self.home.join("config")
    }

    pub fn tls_dir(&self) -> PathBuf {
        self.config_dir().join("tls")
    }

    pub fn data_dir(&self) -> PathBuf {
        self.home.join("data")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.home.join("logs")
    }

    pub fn run_dir(&self) -> PathBuf {
        self.home.join("run")
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.home.join("bin")
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir().join("config.json")
    }

    pub fn users_file(&self) -> PathBuf {
        self.config_dir().join("users.json")
    }

    pub fn settings_file(&self) -> PathBuf {
        self.config_dir().join("settings.json")
    }

    pub fn initial_password_file(&self) -> PathBuf {
        self.config_dir().join("initial_admin_password")
    }

    pub fn rules_file(&self) -> PathBuf {
        self.data_dir().join("rules.json")
    }

    pub fn audit_file(&self) -> PathBuf {
        self.data_dir().join("audit").join("audit.jsonl")
    }

    /// fail2ban 配置（阈值、日志路径、白名单等）
    pub fn fail2ban_config_file(&self) -> PathBuf {
        self.config_dir().join("fail2ban.json")
    }

    /// 风险 IP 记录目录（永久保留的风险 IP 与封禁状态）
    pub fn fail2ban_dir(&self) -> PathBuf {
        self.data_dir().join("fail2ban")
    }

    pub fn fail2ban_risk_file(&self) -> PathBuf {
        self.fail2ban_dir().join("risk.json")
    }

    pub fn log_file(&self) -> PathBuf {
        self.logs_dir().join("app.log")
    }

    pub fn cert_file(&self) -> PathBuf {
        self.tls_dir().join("cert.pem")
    }

    pub fn key_file(&self) -> PathBuf {
        self.tls_dir().join("key.pem")
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        for dir in [
            self.home.clone(),
            self.bin_dir(),
            self.config_dir(),
            self.tls_dir(),
            self.data_dir(),
            self.data_dir().join("audit"),
            self.fail2ban_dir(),
            self.logs_dir(),
            self.run_dir(),
        ] {
            std::fs::create_dir_all(&dir)?;
        }
        Ok(())
    }
}

/// 应用配置（config/config.json）
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// 监听地址
    pub listen: String,
    /// HTTPS 监听端口
    pub https_port: u16,
    /// 会话有效期（小时）
    pub session_ttl_hours: i64,
    /// 临时规则到期扫描间隔（秒）
    pub sweep_interval_secs: u64,
    /// 审计日志保留天数
    pub audit_retention_days: i64,
    /// 防火墙后端：auto | ufw | firewalld | iptables | mock
    pub backend: String,
    /// 受信任的反向代理地址（IP 或 CIDR）。来自这些地址的 X-Forwarded-For / X-Real-IP
    /// 会被用于解析真实客户端 IP 并写入审计日志
    pub trusted_proxies: Vec<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        AppConfig {
            listen: "0.0.0.0".to_string(),
            https_port: 8443,
            session_ttl_hours: 12,
            sweep_interval_secs: 30,
            audit_retention_days: 365,
            backend: "auto".to_string(),
            trusted_proxies: vec!["127.0.0.1".to_string(), "::1".to_string()],
        }
    }
}

impl AppConfig {
    pub fn load_or_create(paths: &Paths) -> AppResult<Self> {
        let path = paths.config_file();
        let mut cfg: AppConfig = store::read_json(&path).unwrap_or_default();
        if !path.exists() {
            store::write_json_atomic(&path, &cfg)?;
        }
        if let Ok(port) = std::env::var("FWEB_PORT") {
            if let Ok(port) = port.trim().parse::<u16>() {
                cfg.https_port = port;
            }
        }
        if let Ok(bind) = std::env::var("FWEB_BIND") {
            if !bind.trim().is_empty() {
                cfg.listen = bind.trim().to_string();
            }
        }
        if let Ok(backend) = std::env::var("FWEB_BACKEND") {
            if !backend.trim().is_empty() {
                cfg.backend = backend.trim().to_string();
            }
        }
        Ok(cfg)
    }

    pub fn listen_addr(&self) -> String {
        format!("{}:{}", self.listen, self.https_port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_follow_required_layout() {
        let p = Paths::new("/opt/apps/firewalld-web");
        assert_eq!(
            p.config_file(),
            PathBuf::from("/opt/apps/firewalld-web/config/config.json")
        );
        assert_eq!(
            p.log_file(),
            PathBuf::from("/opt/apps/firewalld-web/logs/app.log")
        );
        assert_eq!(
            p.rules_file(),
            PathBuf::from("/opt/apps/firewalld-web/data/rules.json")
        );
        assert_eq!(
            p.cert_file(),
            PathBuf::from("/opt/apps/firewalld-web/config/tls/cert.pem")
        );
        assert_eq!(
            p.key_file(),
            PathBuf::from("/opt/apps/firewalld-web/config/tls/key.pem")
        );
    }

    #[test]
    fn ensure_dirs_creates_tree() {
        let dir = tempfile::tempdir().unwrap();
        let p = Paths::new(dir.path().join("app"));
        p.ensure_dirs().unwrap();
        assert!(p.tls_dir().is_dir());
        assert!(p.logs_dir().is_dir());
        assert!(p.data_dir().join("audit").is_dir());
    }

    #[test]
    fn partial_config_fills_missing_fields_with_defaults() {
        let cfg: AppConfig = serde_json::from_str(r#"{"https_port": 9443}"#).unwrap();
        assert_eq!(cfg.https_port, 9443);
        assert_eq!(cfg.listen, "0.0.0.0");
        assert_eq!(
            cfg.trusted_proxies,
            vec!["127.0.0.1".to_string(), "::1".to_string()]
        );
    }

    #[test]
    fn config_load_creates_default_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = Paths::new(dir.path());
        p.ensure_dirs().unwrap();
        let cfg = AppConfig::load_or_create(&p).unwrap();
        assert_eq!(cfg.https_port, 8443);
        assert_eq!(cfg.listen, "0.0.0.0");
        assert!(p.config_file().exists());
    }
}
