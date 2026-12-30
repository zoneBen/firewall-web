use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::config::Paths;
use crate::error::{AppError, AppResult};
use crate::logging;
use crate::models::{Role, User, UserView};
use crate::store;
use crate::util;

#[derive(Debug, Serialize, Deserialize)]
struct PersistedUsers {
    #[serde(default)]
    next_id: u64,
    #[serde(default)]
    users: Vec<User>,
}

/// 用户存储（config/users.json）
pub struct UserStore {
    path: PathBuf,
    users: Vec<User>,
    next_id: u64,
}

impl UserStore {
    /// 仅加载已有用户；文件不存在时返回空存储（不创建管理员）。
    /// 供 CLI 等无需登录认证的场景使用。
    pub fn load_existing(paths: &Paths) -> AppResult<Self> {
        let path = paths.users_file();
        let persisted: PersistedUsers = store::read_json(&path).unwrap_or(PersistedUsers {
            next_id: 0,
            users: Vec::new(),
        });
        let max_user_id = persisted.users.iter().map(|u| u.id).max().unwrap_or(0);
        let next_id = persisted.next_id.max(max_user_id.saturating_add(1)).max(1);
        Ok(UserStore {
            path,
            users: persisted.users,
            next_id,
        })
    }

    /// 加载用户；若不存在任何用户则创建默认管理员账号。
    /// 返回 (存储, 初始管理员明文密码 Option)
    pub fn load_or_create(paths: &Paths, force_init: bool) -> AppResult<(Self, Option<String>)> {
        let mut store_ = Self::load_existing(paths)?;

        if store_.users.is_empty() {
            let (password, from_env) = match std::env::var("FWEB_ADMIN_PASSWORD") {
                Ok(p) if !p.is_empty() => (p, true),
                _ => (util::random_password(16), false),
            };
            let hash = crate::auth::hash_password(&password)
                .map_err(|e| AppError::Internal(format!("初始化管理员失败: {}", e)))?;
            let now = util::now();
            let admin = User {
                id: store_.next_id,
                username: "admin".to_string(),
                role: Role::Admin,
                password_hash: hash,
                created_at: now,
                updated_at: now,
                last_login_at: None,
            };
            store_.next_id += 1;
            store_.users.push(admin);
            store_.save()?;

            let init_file = paths.initial_password_file();
            let content = format!(
                "# firewalld-web 初始管理员账号\nusername=admin\npassword={}\n# 首次登录后请立即修改密码，修改后本文件会被自动删除\n",
                password
            );
            if let Err(err) = std::fs::write(&init_file, content) {
                logging::warn(format!("写入初始密码文件失败: {}", err));
            }
            store::restrict_permissions(&init_file, 0o600);
            if force_init || from_env {
                logging::info(format!(
                    "已创建初始管理员账号 admin（密码见 {}）",
                    init_file.display()
                ));
            } else {
                logging::info(format!(
                    "已创建初始管理员账号 admin，初始密码已保存到 {}",
                    init_file.display()
                ));
            }
            return Ok((store_, Some(password)));
        }

        Ok((store_, None))
    }

    fn save(&self) -> AppResult<()> {
        let persisted = PersistedUsers {
            next_id: self.next_id,
            users: self.users.clone(),
        };
        store::write_json_atomic(&self.path, &persisted)?;
        store::restrict_permissions(&self.path, 0o600);
        Ok(())
    }

    pub fn list(&self) -> Vec<UserView> {
        let mut users: Vec<&User> = self.users.iter().collect();
        users.sort_by_key(|u| u.id);
        users.into_iter().map(UserView::from).collect()
    }

    pub fn find_by_username(&self, username: &str) -> Option<User> {
        self.users
            .iter()
            .find(|u| u.username.eq_ignore_ascii_case(username))
            .cloned()
    }

    pub fn find_by_id(&self, id: u64) -> Option<User> {
        self.users.iter().find(|u| u.id == id).cloned()
    }

    pub fn count_admins(&self) -> usize {
        self.users.iter().filter(|u| u.role.is_admin()).count()
    }

    pub fn create(&mut self, username: &str, role: Role, password_hash: String) -> AppResult<User> {
        if self.find_by_username(username).is_some() {
            return Err(AppError::Conflict(format!("用户名 {} 已存在", username)));
        }
        let now = util::now();
        let user = User {
            id: self.next_id,
            username: username.to_string(),
            role,
            password_hash,
            created_at: now,
            updated_at: now,
            last_login_at: None,
        };
        self.next_id += 1;
        self.users.push(user.clone());
        self.save()?;
        Ok(user)
    }

    pub fn set_password(&mut self, id: u64, password_hash: String) -> AppResult<User> {
        let user = self
            .users
            .iter_mut()
            .find(|u| u.id == id)
            .ok_or_else(|| AppError::NotFound("用户不存在".into()))?;
        user.password_hash = password_hash;
        user.updated_at = util::now();
        let cloned = user.clone();
        self.save()?;
        Ok(cloned)
    }

    pub fn set_role(&mut self, id: u64, role: Role) -> AppResult<User> {
        let target_is_admin = self
            .users
            .iter()
            .find(|u| u.id == id)
            .map(|u| u.role.is_admin())
            .ok_or_else(|| AppError::NotFound("用户不存在".into()))?;
        if target_is_admin && !role.is_admin() && self.count_admins() <= 1 {
            return Err(AppError::BadRequest("不能降级最后一个管理员账号".into()));
        }
        let user = self.users.iter_mut().find(|u| u.id == id).unwrap();
        user.role = role;
        user.updated_at = util::now();
        let cloned = user.clone();
        self.save()?;
        Ok(cloned)
    }

    pub fn delete(&mut self, id: u64) -> AppResult<User> {
        let pos = self
            .users
            .iter()
            .position(|u| u.id == id)
            .ok_or_else(|| AppError::NotFound("用户不存在".into()))?;
        if self.users[pos].role.is_admin() && self.count_admins() <= 1 {
            return Err(AppError::BadRequest("不能删除最后一个管理员账号".into()));
        }
        let removed = self.users.remove(pos);
        self.save()?;
        Ok(removed)
    }

    pub fn touch_login(&mut self, id: u64) {
        if let Some(user) = self.users.iter_mut().find(|u| u.id == id) {
            user.last_login_at = Some(util::now());
            let _ = self.save();
        }
    }
}

/// 用户名规则：3-32 位字母、数字、下划线、点、短横线
pub fn validate_username(username: &str) -> AppResult<String> {
    let name = username.trim();
    let valid = (3..=32).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-');
    if !valid {
        return Err(AppError::BadRequest(
            "用户名需为 3-32 位字母、数字、下划线、点或短横线".into(),
        ));
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        paths.ensure_dirs().unwrap();
        (dir, paths)
    }

    #[test]
    fn creates_default_admin_and_persists() {
        let (_dir, paths) = temp_paths();
        let (mut store_, initial) = UserStore::load_or_create(&paths, false).unwrap();
        let pw = initial.expect("应返回初始密码");
        let admin = store_.find_by_username("admin").unwrap();
        assert!(admin.role.is_admin());
        assert!(crate::auth::verify_password(&admin.password_hash, &pw));
        assert!(paths.initial_password_file().exists());

        let u = store_
            .create("alice", Role::Operator, "hash".into())
            .unwrap();
        assert_eq!(u.id, 2);
        assert!(matches!(
            store_.create("alice", Role::Operator, "hash".into()),
            Err(AppError::Conflict(_))
        ));

        // 重载
        let (reloaded, initial2) = UserStore::load_or_create(&paths, false).unwrap();
        assert!(initial2.is_none());
        assert_eq!(reloaded.list().len(), 2);
    }

    #[test]
    fn load_existing_does_not_create_admin() {
        let (_dir, paths) = temp_paths();
        let store_ = UserStore::load_existing(&paths).unwrap();
        assert!(store_.list().is_empty());
        assert!(!paths.users_file().exists());
        // 不存在文件时不会像 load_or_create 那样创建管理员
        let (created, _) = UserStore::load_or_create(&paths, false).unwrap();
        assert_eq!(created.list().len(), 1);
    }

    #[test]
    fn protects_last_admin() {
        let (_dir, paths) = temp_paths();
        let (mut store_, _) = UserStore::load_or_create(&paths, false).unwrap();
        let admin_id = store_.find_by_username("admin").unwrap().id;
        assert!(matches!(
            store_.delete(admin_id),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            store_.set_role(admin_id, Role::Operator),
            Err(AppError::BadRequest(_))
        ));
        store_.create("bob", Role::Admin, "h".into()).unwrap();
        assert!(store_.set_role(admin_id, Role::Operator).is_ok());
    }

    #[test]
    fn username_validation() {
        assert!(validate_username("ab").is_err());
        assert!(validate_username("bad name").is_err());
        assert_eq!(validate_username(" ops_1 ").unwrap(), "ops_1");
        assert!(validate_username("alice-01").is_ok());
    }
}
