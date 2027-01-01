use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::Paths;
use crate::error::AppResult;
use crate::logging;
use crate::store as json_store;

use super::model::{Fail2banConfig, RiskRecord};

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedRisk {
    #[serde(default)]
    records: Vec<RiskRecord>,
}

/// 风险 IP 存储（data/fail2ban/risk.json）：永久保留直到管理员删除
pub struct RiskStore {
    path: PathBuf,
    records: BTreeMap<String, RiskRecord>,
}

impl RiskStore {
    pub fn load(path: PathBuf) -> Self {
        let persisted: PersistedRisk = json_store::read_json(&path).unwrap_or_default();
        let records = persisted
            .records
            .into_iter()
            .map(|r| (r.ip.clone(), r))
            .collect();
        RiskStore { path, records }
    }

    pub fn save(&self) -> AppResult<()> {
        let persisted = PersistedRisk {
            records: self.records.values().cloned().collect(),
        };
        json_store::write_json_atomic(&self.path, &persisted)?;
        Ok(())
    }

    pub fn get(&self, ip: &str) -> Option<&RiskRecord> {
        self.records.get(ip)
    }

    pub fn insert(&mut self, record: RiskRecord) {
        self.records.insert(record.ip.clone(), record);
    }

    pub fn remove(&mut self, ip: &str) -> Option<RiskRecord> {
        self.records.remove(ip)
    }

    /// 按 IP 排序返回全部风险记录
    pub fn list(&self) -> Vec<RiskRecord> {
        self.records.values().cloned().collect()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

/// 加载 fail2ban 配置；文件不存在时写入默认配置，非法字段回退默认值
pub fn load_fail2ban_config(paths: &Paths) -> Fail2banConfig {
    let path = paths.fail2ban_config_file();
    let raw: Fail2banConfig = json_store::read_json(&path).unwrap_or_default();
    if !path.exists() {
        let default_cfg = Fail2banConfig::default();
        if let Err(e) = json_store::write_json_atomic(&path, &default_cfg) {
            logging::warn(format!("写入默认 fail2ban 配置失败: {}", e));
        }
        return default_cfg;
    }
    match raw.normalize_and_validate() {
        Ok(cfg) => cfg,
        Err(e) => {
            logging::warn(format!("fail2ban 配置无效，已回退默认值: {}", e));
            Fail2banConfig::default()
        }
    }
}

pub fn save_fail2ban_config(paths: &Paths, cfg: &Fail2banConfig) -> AppResult<()> {
    json_store::write_json_atomic(&paths.fail2ban_config_file(), cfg)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fail2ban::model::RiskSource;

    #[test]
    fn risk_store_roundtrip_and_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("risk.json");
        let mut store = RiskStore::load(path.clone());
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);

        let mut r = RiskRecord::new("203.0.113.9".into(), RiskSource::Ssh, 100);
        r.offense_count = 2;
        r.ban_started_at = Some(100);
        r.ban_expires_at = Some(700);
        r.ban_action = Some(crate::models::BanAction::Reject);
        store.insert(r.clone());
        store.insert(RiskRecord::new("198.51.100.1".into(), RiskSource::Web, 50));
        store.save().unwrap();

        let reloaded = RiskStore::load(path);
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded.get("203.0.113.9"), Some(&r));
        assert_eq!(
            reloaded.get("198.51.100.1").unwrap().last_source,
            RiskSource::Web
        );
        // list 按 IP 排序
        let ips: Vec<String> = reloaded.list().into_iter().map(|r| r.ip).collect();
        assert_eq!(ips, vec!["198.51.100.1", "203.0.113.9"]);
        assert!(reloaded.get("10.0.0.1").is_none());

        let mut reloaded = reloaded;
        assert!(reloaded.remove("198.51.100.1").is_some());
        assert!(reloaded.remove("198.51.100.1").is_none());
        assert_eq!(reloaded.len(), 1);
    }

    #[test]
    fn config_load_creates_default_file_and_recovers_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        paths.ensure_dirs().unwrap();
        let cfg = load_fail2ban_config(&paths);
        assert_eq!(cfg, Fail2banConfig::default());
        assert!(paths.fail2ban_config_file().exists());

        // 修改后保存并重新加载
        let mut custom = cfg.clone();
        custom.max_retry = 3;
        save_fail2ban_config(&paths, &custom).unwrap();
        let loaded = load_fail2ban_config(&paths);
        assert_eq!(loaded.max_retry, 3);

        // 损坏的配置回退默认值
        std::fs::write(paths.fail2ban_config_file(), "{not-json").unwrap();
        let fallback = load_fail2ban_config(&paths);
        assert_eq!(fallback.max_retry, 5);
    }
}
