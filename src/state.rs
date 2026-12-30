use std::sync::{Arc, RwLock};
use tokio::sync::Mutex;

use crate::audit::AuditLog;
use crate::auth::{LoginLimiter, SessionStore};
use crate::config::{AppConfig, Paths};
use crate::firewall::Firewall;
use crate::models::Settings;
use crate::rules::RuleStore;
use crate::store;
use crate::users::UserStore;
use crate::util;

/// 全局共享状态
pub struct AppState {
    pub paths: Paths,
    pub config: AppConfig,
    pub users: RwLock<UserStore>,
    pub sessions: RwLock<SessionStore>,
    pub rules: Mutex<RuleStore>,
    /// 串行化所有防火墙变更操作，避免并发命令交错
    pub fw_lock: Mutex<()>,
    pub audit: AuditLog,
    pub firewall: Arc<dyn Firewall>,
    pub settings: RwLock<Settings>,
    pub limiter: LoginLimiter,
    pub started_at: i64,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        paths: Paths,
        config: AppConfig,
        users: UserStore,
        rules: RuleStore,
        audit: AuditLog,
        firewall: Arc<dyn Firewall>,
    ) -> Self {
        let settings = load_settings(&paths);
        AppState {
            paths,
            config,
            users: RwLock::new(users),
            sessions: RwLock::new(SessionStore::new()),
            rules: Mutex::new(rules),
            fw_lock: Mutex::new(()),
            audit,
            firewall,
            settings: RwLock::new(settings),
            limiter: LoginLimiter::new(),
            started_at: util::now(),
        }
    }
}

pub fn load_settings(paths: &Paths) -> Settings {
    store::read_json::<Settings>(&paths.settings_file()).unwrap_or_default()
}

pub fn save_settings(paths: &Paths, settings: &Settings) -> Result<(), crate::error::AppError> {
    store::write_json_atomic(&paths.settings_file(), settings)?;
    Ok(())
}
