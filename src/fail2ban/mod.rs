pub mod engine;
pub mod filters;
pub mod model;
pub mod service;
pub mod store;
pub mod tail;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;

use model::{Fail2banConfig, RiskSource};
use store::RiskStore;
use tail::FileTail;

use crate::config::Paths;

/// 日志类别：SSH 认证日志 / Web 访问日志
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Ssh,
    Web,
}

struct LogTail {
    kind: LogKind,
    path: PathBuf,
    tail: FileTail,
}

/// fail2ban 运行期状态（受 `AppState.fail2ban` 互斥锁保护）
pub struct Fail2banRuntime {
    pub config: Fail2banConfig,
    pub store: RiskStore,
    tails: Vec<LogTail>,
    /// 自动解封失败后的重试时间（IP -> Unix 秒），避免每个 tick 都重试并刷审计
    pub unban_retry_at: HashMap<String, i64>,
}

impl Fail2banRuntime {
    pub fn load(paths: &Paths) -> Self {
        let config = store::load_fail2ban_config(paths);
        let store = RiskStore::load(paths.fail2ban_risk_file());
        let mut rt = Fail2banRuntime {
            config,
            store,
            tails: Vec::new(),
            unban_retry_at: HashMap::new(),
        };
        rt.reconcile_tails();
        rt
    }

    /// 根据当前配置同步日志尾部读取器（保留未变化日志文件的读取进度）
    pub fn reconcile_tails(&mut self) {
        let mut desired: Vec<(LogKind, PathBuf)> = Vec::new();
        if self.config.ssh_enabled {
            desired.extend(
                self.config
                    .ssh_logs
                    .iter()
                    .map(|p| (LogKind::Ssh, PathBuf::from(p))),
            );
        }
        if self.config.web_enabled {
            desired.extend(
                self.config
                    .web_logs
                    .iter()
                    .map(|p| (LogKind::Web, PathBuf::from(p))),
            );
        }
        let mut existing = std::mem::take(&mut self.tails);
        let mut next: Vec<LogTail> = Vec::new();
        for (kind, path) in desired {
            if next.iter().any(|t| t.kind == kind && t.path == path) {
                continue;
            }
            if let Some(pos) = existing
                .iter()
                .position(|t| t.kind == kind && t.path == path)
            {
                next.push(existing.remove(pos));
            } else {
                let tail = FileTail::new(&path);
                next.push(LogTail { kind, path, tail });
            }
        }
        self.tails = next;
    }

    /// 轮询所有日志，返回本次读到的新命中事件（来源 IP、来源类别）
    pub fn scan_logs(&mut self) -> Vec<(IpAddr, RiskSource)> {
        if !self.config.enabled {
            return Vec::new();
        }
        let mut events = Vec::new();
        for t in &mut self.tails {
            let source = match t.kind {
                LogKind::Ssh => RiskSource::Ssh,
                LogKind::Web => RiskSource::Web,
            };
            if !self.config.source_enabled(source) {
                continue;
            }
            for line in t.tail.poll() {
                let ip = match t.kind {
                    LogKind::Ssh => filters::extract_ssh_ip(&line),
                    LogKind::Web => filters::extract_web_ip(&line),
                };
                if let Some(ip) = ip {
                    events.push((ip, source));
                }
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write;

    #[test]
    fn runtime_scans_ssh_and_web_logs_and_respects_toggles() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        paths.ensure_dirs().unwrap();
        let ssh_log = dir.path().join("auth.log");
        let web_log = dir.path().join("access.log");
        std::fs::write(&ssh_log, "history\n").unwrap();
        std::fs::write(&web_log, "history\n").unwrap();

        let cfg = Fail2banConfig {
            ssh_logs: vec![ssh_log.to_string_lossy().to_string()],
            web_logs: vec![web_log.to_string_lossy().to_string()],
            ..Fail2banConfig::default()
        };
        store::save_fail2ban_config(&paths, &cfg).unwrap();

        let mut rt = Fail2banRuntime::load(&paths);
        assert!(rt.scan_logs().is_empty());

        let append = |path: &PathBuf, text: &str| {
            let mut f = OpenOptions::new().append(true).open(path).unwrap();
            f.write_all(text.as_bytes()).unwrap();
        };
        append(
            &ssh_log,
            "Jan 1 10:00:00 web sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n",
        );
        append(
            &web_log,
            "203.0.113.10 - - [01/Jan/2027:10:00:00 +0800] \"GET /admin HTTP/1.1\" 401 0\n",
        );
        let events = rt.scan_logs();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0.to_string(), "203.0.113.9");
        assert_eq!(events[0].1, RiskSource::Ssh);
        assert_eq!(events[1].0.to_string(), "203.0.113.10");
        assert_eq!(events[1].1, RiskSource::Web);

        // 关闭 Web 监控后不再解析 Web 日志（同时重建 tails）
        rt.config.web_enabled = false;
        rt.reconcile_tails();
        append(
            &ssh_log,
            "Jan 1 10:00:01 web sshd[1]: Failed password for root from 203.0.113.11 port 22 ssh2\n",
        );
        append(
            &web_log,
            "203.0.113.12 - - [01/Jan/2027:10:00:01 +0800] \"GET /admin HTTP/1.1\" 403 0\n",
        );
        let events = rt.scan_logs();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0.to_string(), "203.0.113.11");

        // 总开关关闭时不扫描
        rt.config.enabled = false;
        assert!(rt.scan_logs().is_empty());
    }

    #[test]
    fn reconcile_preserves_existing_tails() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        paths.ensure_dirs().unwrap();
        let log = dir.path().join("auth.log");
        std::fs::write(&log, "seed\n").unwrap();
        let cfg = Fail2banConfig {
            ssh_logs: vec![log.to_string_lossy().to_string()],
            web_logs: vec![],
            ..Fail2banConfig::default()
        };
        store::save_fail2ban_config(&paths, &cfg).unwrap();

        let mut rt = Fail2banRuntime::load(&paths);
        assert!(rt.scan_logs().is_empty());
        // 给日志追加内容，reconcile 后仍能从原位置继续读取（不会重新跳过）
        let mut f = OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(
            b"Jan 1 10:00:00 web sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n",
        )
        .unwrap();
        rt.reconcile_tails();
        assert_eq!(rt.scan_logs().len(), 1);
    }
}
