use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::logging;

/// 审计详情中的一条键值对
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditField {
    pub label: String,
    pub value: String,
}

impl AuditField {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        AuditField {
            label: label.into(),
            value: value.into(),
        }
    }
}

/// 审计日志条目
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: u64,
    /// Unix 时间戳（秒）
    pub ts: i64,
    pub user: String,
    pub ip: String,
    /// 动作代码，如 create_rule / login / change_password
    pub action: String,
    /// success | failure
    pub result: String,
    pub summary: String,
    #[serde(default)]
    pub detail: Vec<AuditField>,
}

/// 审计查询条件
#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub action: Option<String>,
    pub keyword: Option<String>,
    pub page: usize,
    pub page_size: usize,
}

struct Inner {
    entries: Vec<AuditEntry>,
    next_id: u64,
}

/// 审计日志存储：内存索引 + JSONL 追加写入
pub struct AuditLog {
    file: PathBuf,
    inner: Mutex<Inner>,
}

impl AuditLog {
    pub fn load(file: PathBuf) -> Self {
        let mut entries: Vec<AuditEntry> = Vec::new();
        if let Ok(text) = fs::read_to_string(&file) {
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                match serde_json::from_str::<AuditEntry>(line) {
                    Ok(e) => entries.push(e),
                    Err(err) => logging::warn(format!("忽略无法解析的审计记录: {}", err)),
                }
            }
        }
        if let Some(parent) = file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let next_id = entries.iter().map(|e| e.id).max().unwrap_or(0) + 1;
        AuditLog {
            file,
            inner: Mutex::new(Inner { entries, next_id }),
        }
    }

    /// 记录一条审计日志，并追加写入 JSONL 文件
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        user: &str,
        ip: &str,
        action: &str,
        result: &str,
        summary: impl Into<String>,
        detail: Vec<AuditField>,
    ) -> AuditEntry {
        let summary = summary.into();
        let entry = {
            let mut inner = match self.inner.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let id = inner.next_id;
            inner.next_id += 1;
            let entry = AuditEntry {
                id,
                ts: crate::util::now(),
                user: user.to_string(),
                ip: ip.to_string(),
                action: action.to_string(),
                result: result.to_string(),
                summary: summary.clone(),
                detail,
            };
            inner.entries.push(entry.clone());
            entry
        };
        self.append_line(&entry);
        if result == "failure" {
            logging::warn(format!(
                "审计[失败] user={} ip={} action={} summary={}",
                entry.user, entry.ip, entry.action, entry.summary
            ));
        } else {
            logging::info(format!(
                "审计 user={} ip={} action={} summary={}",
                entry.user, entry.ip, entry.action, entry.summary
            ));
        }
        entry
    }

    fn append_line(&self, entry: &AuditEntry) {
        match serde_json::to_string(entry) {
            Ok(line) => {
                let res = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.file)
                    .and_then(|mut f| writeln!(f, "{}", line));
                if let Err(err) = res {
                    logging::error(format!("写入审计日志失败: {}", err));
                }
            }
            Err(err) => logging::error(format!("序列化审计日志失败: {}", err)),
        }
    }

    /// 按条件查询（按时间倒序），返回 (当前页, 总数)
    pub fn query(&self, q: &AuditQuery) -> (Vec<AuditEntry>, usize) {
        let inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let keyword = q
            .keyword
            .as_deref()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        let action = q
            .action
            .as_deref()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty() && s != "all");

        let mut matched: Vec<&AuditEntry> = inner
            .entries
            .iter()
            .filter(|e| {
                if let Some(from) = q.from {
                    if e.ts < from {
                        return false;
                    }
                }
                if let Some(to) = q.to {
                    if e.ts > to {
                        return false;
                    }
                }
                if let Some(a) = &action {
                    if e.action != *a {
                        return false;
                    }
                }
                if let Some(k) = &keyword {
                    let hit = e.summary.to_lowercase().contains(k)
                        || e.user.to_lowercase().contains(k)
                        || e.ip.to_lowercase().contains(k)
                        || e.action.to_lowercase().contains(k)
                        || e.detail.iter().any(|f| {
                            f.value.to_lowercase().contains(k) || f.label.to_lowercase().contains(k)
                        });
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .collect();
        matched.sort_by(|a, b| b.ts.cmp(&a.ts).then(b.id.cmp(&a.id)));
        let total = matched.len();
        let page_size = q.page_size.clamp(1, 200);
        let page = q.page.max(1);
        let start = (page - 1).saturating_mul(page_size);
        let items: Vec<AuditEntry> = matched
            .into_iter()
            .skip(start)
            .take(page_size)
            .cloned()
            .collect();
        (items, total)
    }

    /// 统计指定时间之后（含）的记录数
    pub fn count_since(&self, ts: i64) -> usize {
        let inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.entries.iter().filter(|e| e.ts >= ts).count()
    }

    pub fn count_all(&self) -> usize {
        match self.inner.lock() {
            Ok(g) => g.entries.len(),
            Err(poisoned) => poisoned.into_inner().entries.len(),
        }
    }

    /// 最近 N 条记录（倒序）
    pub fn recent(&self, n: usize) -> Vec<AuditEntry> {
        let inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut all: Vec<&AuditEntry> = inner.entries.iter().collect();
        all.sort_by(|a, b| b.ts.cmp(&a.ts).then(b.id.cmp(&a.id)));
        all.into_iter().take(n).cloned().collect()
    }

    /// 清理早于 cutoff 的记录，返回删除条数
    pub fn prune_before(&self, cutoff_ts: i64) -> usize {
        let removed_lines: Vec<AuditEntry>;
        let removed_count;
        {
            let mut inner = match self.inner.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let before = inner.entries.len();
            inner.entries.retain(|e| e.ts >= cutoff_ts);
            removed_count = before - inner.entries.len();
            if removed_count == 0 {
                return 0;
            }
            removed_lines = inner.entries.clone();
        }
        // 重写文件
        let content: String = removed_lines
            .iter()
            .filter_map(|e| serde_json::to_string(e).ok())
            .map(|l| l + "\n")
            .collect();
        let tmp = self.file.with_extension("jsonl.tmp");
        if let Err(err) = fs::write(&tmp, content).and_then(|_| fs::rename(&tmp, &self.file)) {
            logging::error(format!("重写审计日志失败: {}", err));
            return 0;
        }
        logging::info(format!("已清理 {} 条过期审计日志", removed_count));
        removed_count
    }
}

pub const ACTION_LABELS: &[(&str, &str)] = &[
    ("create_rule", "创建规则"),
    ("update_rule", "修改规则"),
    ("delete_rule", "删除规则"),
    ("toggle_rule", "启停规则"),
    ("expire_rule", "规则到期"),
    ("import_rules", "导入规则"),
    ("export_rules", "导出规则"),
    ("login", "登录"),
    ("logout", "退出登录"),
    ("login_failed", "登录失败"),
    ("change_password", "修改密码"),
    ("create_user", "创建用户"),
    ("update_user", "修改用户"),
    ("delete_user", "删除用户"),
    ("update_settings", "修改设置"),
    ("firewall_enable", "启用防火墙"),
    ("firewall_disable", "停用防火墙"),
    ("update_fail2ban", "修改防护设置"),
    ("ban_ip", "封禁 IP"),
    ("unban_ip", "解封 IP"),
    ("forget_ip", "删除风险记录"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_query_filter_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("audit.jsonl");
        let log = AuditLog::load(file.clone());
        log.record("admin", "127.0.0.1", "login", "success", "登录成功", vec![]);
        log.record(
            "admin",
            "127.0.0.1",
            "create_rule",
            "success",
            "创建入站规则 #1",
            vec![AuditField::new("规则ID", "1")],
        );
        log.record(
            "bob",
            "10.0.0.2",
            "login_failed",
            "failure",
            "密码错误",
            vec![],
        );

        assert_eq!(log.count_all(), 3);
        let (items, total) = log.query(&AuditQuery {
            page: 1,
            page_size: 10,
            ..Default::default()
        });
        assert_eq!(total, 3);
        assert_eq!(items.len(), 3);
        // 倒序
        assert_eq!(items[0].action, "login_failed");

        // 按动作过滤
        let (items, total) = log.query(&AuditQuery {
            action: Some("create_rule".into()),
            page: 1,
            page_size: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);
        assert_eq!(items[0].summary, "创建入站规则 #1");

        // 关键字匹配详情
        let (_, total) = log.query(&AuditQuery {
            keyword: Some("规则id".into()),
            page: 1,
            page_size: 10,
            ..Default::default()
        });
        assert_eq!(total, 1);

        // 分页
        let (items, total) = log.query(&AuditQuery {
            page: 2,
            page_size: 2,
            ..Default::default()
        });
        assert_eq!(total, 3);
        assert_eq!(items.len(), 1);

        // 重新加载后记录仍在
        let reloaded = AuditLog::load(file);
        assert_eq!(reloaded.count_all(), 3);
        assert_eq!(
            reloaded
                .query(&AuditQuery {
                    page: 1,
                    page_size: 10,
                    ..Default::default()
                })
                .0[0]
                .id,
            3
        );
    }

    #[test]
    fn prune_removes_old_entries() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("audit.jsonl");
        let log = AuditLog::load(file.clone());
        log.record("admin", "ip", "login", "success", "old", vec![]);
        // 手动将第一条改旧
        {
            let mut inner = log.inner.lock().unwrap();
            inner.entries[0].ts = 1000;
        }
        log.record("admin", "ip", "logout", "success", "new", vec![]);
        assert_eq!(log.prune_before(2000), 1);
        assert_eq!(log.count_all(), 1);
        assert_eq!(AuditLog::load(file).count_all(), 1);
    }

    #[test]
    fn recent_returns_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::load(dir.path().join("a.jsonl"));
        log.record("a", "ip", "login", "success", "1", vec![]);
        log.record("a", "ip", "logout", "success", "2", vec![]);
        let recent = log.recent(5);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].summary, "2");
    }
}
