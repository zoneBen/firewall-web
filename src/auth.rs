use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::header::COOKIE;
use axum::http::request::Parts;
use axum::http::HeaderMap;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::error::{AppError, AppResult};
use crate::models::{Role, User};
use crate::state::AppState;
use crate::util;

pub const SESSION_COOKIE: &str = "fweb_session";

/// 使用 Argon2id 计算密码哈希
pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

/// 校验密码
pub fn verify_password(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// 密码强度校验：8-128 位，必须同时包含字母和数字
pub fn validate_password_strength(password: &str) -> AppResult<()> {
    if password.len() < 8 || password.len() > 128 {
        return Err(AppError::BadRequest("密码长度需为 8-128 位".into()));
    }
    let has_letter = password.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    if !has_letter || !has_digit {
        return Err(AppError::BadRequest("密码必须同时包含字母和数字".into()));
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct Session {
    pub token: String,
    pub user_id: u64,
    pub expires_at: i64,
}

/// 内存会话存储
#[derive(Default)]
pub struct SessionStore {
    sessions: HashMap<String, Session>,
}

impl SessionStore {
    pub fn new() -> Self {
        SessionStore::default()
    }

    pub fn create(&mut self, user: &User, ttl_secs: i64) -> Session {
        self.prune();
        let now = util::now();
        let session = Session {
            token: util::random_hex(32),
            user_id: user.id,
            expires_at: now + ttl_secs.max(60),
        };
        self.sessions.insert(session.token.clone(), session.clone());
        session
    }

    pub fn get(&mut self, token: &str) -> Option<Session> {
        let expired = self
            .sessions
            .get(token)
            .map(|s| s.expires_at <= util::now())
            .unwrap_or(true);
        if expired {
            self.sessions.remove(token);
            return None;
        }
        self.sessions.get(token).cloned()
    }

    pub fn remove(&mut self, token: &str) {
        self.sessions.remove(token);
    }

    /// 移除某用户的所有会话（可保留当前会话）
    pub fn remove_user_sessions(&mut self, user_id: u64, keep_token: Option<&str>) {
        self.sessions
            .retain(|t, s| s.user_id != user_id || Some(t.as_str()) == keep_token);
    }

    pub fn prune(&mut self) {
        let now = util::now();
        self.sessions.retain(|_, s| s.expires_at > now);
    }
}

/// 登录失败限流：同一 IP + 用户名连续失败 5 次后锁定 5 分钟
#[derive(Default)]
pub struct LoginLimiter {
    state: std::sync::Mutex<HashMap<String, FailState>>,
}

#[derive(Default, Clone, Copy)]
struct FailState {
    failures: u32,
    locked_until: i64,
}

pub const MAX_LOGIN_FAILURES: u32 = 5;
pub const LOGIN_LOCK_SECS: i64 = 300;

impl LoginLimiter {
    pub fn new() -> Self {
        LoginLimiter::default()
    }

    fn key(ip: &str, username: &str) -> String {
        format!("{}|{}", ip, username.to_lowercase())
    }

    /// 检查是否被锁定；被锁定返回剩余秒数
    pub fn check(&self, ip: &str, username: &str) -> Result<(), i64> {
        let now = util::now();
        let guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        match guard.get(&Self::key(ip, username)) {
            Some(s) if s.locked_until > now => Err(s.locked_until - now),
            _ => Ok(()),
        }
    }

    pub fn record_failure(&self, ip: &str, username: &str) {
        let now = util::now();
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let entry = guard.entry(Self::key(ip, username)).or_default();
        if entry.locked_until > 0 && entry.locked_until <= now {
            *entry = FailState::default();
        }
        entry.failures += 1;
        if entry.failures >= MAX_LOGIN_FAILURES {
            entry.locked_until = now + LOGIN_LOCK_SECS;
            entry.failures = 0;
        }
        // 防止 map 无限增长
        if guard.len() > 10_000 {
            guard.retain(|_, s| s.locked_until > now || s.failures > 0);
        }
    }

    pub fn reset(&self, ip: &str, username: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.remove(&Self::key(ip, username));
    }
}

/// 解析 Cookie 请求头
pub fn parse_cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for value in headers.get_all(COOKIE).iter() {
        let Ok(text) = value.to_str() else { continue };
        for pair in text.split(';') {
            let mut kv = pair.trim().splitn(2, '=');
            if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
                let k = k.trim();
                if !k.is_empty() {
                    out.insert(k.to_string(), v.trim().to_string());
                }
            }
        }
    }
    out
}

pub fn session_cookie(token: &str, max_age_secs: i64) -> String {
    format!(
        "{}={}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        SESSION_COOKIE,
        token,
        max_age_secs.max(0)
    )
}

pub fn clear_cookie() -> String {
    format!(
        "{}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
        SESSION_COOKIE
    )
}

/// 归一化客户端 IP（IPv4-mapped IPv6 转为 IPv4）
pub fn normalize_ip(addr: SocketAddr) -> String {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
    }
}

fn client_ip(parts: &Parts) -> String {
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| normalize_ip(ci.0))
        .unwrap_or_else(|| "unknown".to_string())
}

/// 判断地址是否属于受信任的反向代理列表（支持单个 IP 或 CIDR）
pub fn is_trusted_proxy(ip: IpAddr, trusted: &[String]) -> bool {
    // IPv4-mapped IPv6（::ffff:127.0.0.1）归一化为 IPv4 再比较
    let ip = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    };
    trusted.iter().any(|entry| {
        let entry = entry.trim();
        if let Ok(single) = entry.parse::<IpAddr>() {
            single == ip
        } else if let Ok(net) = entry.parse::<ipnet::IpNet>() {
            net.contains(&ip)
        } else {
            false
        }
    })
}

/// 从反向代理头中解析真实客户端 IP：
/// - `X-Forwarded-For` 从右向左跳过受信任代理，取第一个非受信任地址（避免信任客户端可伪造的最左侧条目）；
/// - 否则回退到 `X-Real-IP`；
/// - 都无效时返回 None，调用方沿用连接对端地址。
pub fn forwarded_client_ip(
    x_forwarded_for: Option<&str>,
    x_real_ip: Option<&str>,
    trusted: &[String],
) -> Option<IpAddr> {
    if let Some(xff) = x_forwarded_for {
        for part in xff.rsplit(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                if !is_trusted_proxy(ip, trusted) {
                    return Some(ip);
                }
            }
        }
    }
    x_real_ip.and_then(|v| v.trim().parse::<IpAddr>().ok())
}

/// 提取客户端 IP 的提取器
pub struct ClientIp(pub String);

impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(client_ip(parts)))
    }
}

/// 已登录用户提取器；未登录或会话失效返回 401
pub struct AuthUser {
    pub id: u64,
    pub username: String,
    pub role: Role,
    pub token: String,
    pub ip: String,
    pub session_expires_at: i64,
}

impl AuthUser {
    pub fn require_admin(&self) -> AppResult<()> {
        if self.role.is_admin() {
            Ok(())
        } else {
            Err(AppError::Forbidden("该操作需要管理员权限".into()))
        }
    }
}

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let ip = client_ip(parts);
        let token = parse_cookies(&parts.headers)
            .get(SESSION_COOKIE)
            .cloned()
            .ok_or_else(|| AppError::Unauthorized("未登录或会话已过期".into()))?;

        let session = {
            let mut sessions = state.sessions.write().unwrap_or_else(|p| p.into_inner());
            sessions.get(&token)
        }
        .ok_or_else(|| AppError::Unauthorized("未登录或会话已过期".into()))?;

        let user = {
            let users = state.users.read().unwrap_or_else(|p| p.into_inner());
            users.find_by_id(session.user_id)
        };
        let Some(user) = user else {
            state
                .sessions
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&token);
            return Err(AppError::Unauthorized("账号不存在或已被删除".into()));
        };

        Ok(AuthUser {
            id: user.id,
            username: user.username,
            role: user.role,
            token,
            ip,
            session_expires_at: session.expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_and_verify() {
        let hash = hash_password("Abcd1234").unwrap();
        assert!(verify_password(&hash, "Abcd1234"));
        assert!(!verify_password(&hash, "Abcd12345"));
        assert!(!verify_password("not-a-hash", "Abcd1234"));
    }

    #[test]
    fn password_strength_rules() {
        assert!(validate_password_strength("Abcd1234").is_ok());
        assert!(validate_password_strength("short1").is_err());
        assert!(validate_password_strength("allletters").is_err());
        assert!(validate_password_strength("12345678").is_err());
    }

    #[test]
    fn session_lifecycle() {
        let mut store = SessionStore::new();
        let now = util::now();
        let user = User {
            id: 7,
            username: "admin".into(),
            role: Role::Admin,
            password_hash: String::new(),
            created_at: now,
            updated_at: now,
            last_login_at: None,
        };
        let s1 = store.create(&user, 3600);
        let s2 = store.create(&user, 3600);
        assert!(store.get(&s1.token).is_some());
        store.remove_user_sessions(user.id, Some(&s1.token));
        assert!(store.get(&s1.token).is_some());
        assert!(store.get(&s2.token).is_none());
        store.remove(&s1.token);
        assert!(store.get(&s1.token).is_none());
    }

    #[test]
    fn limiter_locks_after_failures() {
        let limiter = LoginLimiter::new();
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(limiter.check("1.2.3.4", "admin").is_ok());
            limiter.record_failure("1.2.3.4", "admin");
        }
        assert!(limiter.check("1.2.3.4", "admin").is_err());
        assert!(limiter.check("1.2.3.4", "other").is_ok());
        limiter.reset("1.2.3.4", "admin");
        assert!(limiter.check("1.2.3.4", "admin").is_ok());
    }

    #[test]
    fn resolves_real_client_ip_behind_trusted_proxy() {
        let trusted: Vec<String> = ["127.0.0.1", "::1", "10.0.0.0/8"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(is_trusted_proxy("127.0.0.1".parse().unwrap(), &trusted));
        assert!(is_trusted_proxy(
            "::ffff:127.0.0.1".parse().unwrap(),
            &trusted
        ));
        assert!(is_trusted_proxy("10.1.2.3".parse().unwrap(), &trusted));
        assert!(!is_trusted_proxy("192.168.1.10".parse().unwrap(), &trusted));
        assert!(!is_trusted_proxy("1.1.1.1".parse().unwrap(), &trusted));
        // 配置项非法时忽略，不影响其他条目
        assert!(!is_trusted_proxy(
            "8.8.8.8".parse().unwrap(),
            &["not-an-ip".to_string()]
        ));

        // 客户端伪造的最左侧条目被忽略，取最右侧非受信任地址
        let ip = forwarded_client_ip(Some("1.1.1.1, 203.0.113.9"), None, &trusted).unwrap();
        assert_eq!(ip.to_string(), "203.0.113.9");
        // 多级代理：跳过受信任代理
        let ip = forwarded_client_ip(Some("198.51.100.7, 10.0.0.5"), None, &trusted).unwrap();
        assert_eq!(ip.to_string(), "198.51.100.7");
        // 全部为受信任地址时回退到 X-Real-IP
        let ip = forwarded_client_ip(Some("127.0.0.1"), Some("198.51.100.20"), &trusted).unwrap();
        assert_eq!(ip.to_string(), "198.51.100.20");
        // 无效头部
        assert!(forwarded_client_ip(Some("garbage"), None, &trusted).is_none());
        assert_eq!(
            forwarded_client_ip(None, Some("203.0.113.5"), &trusted)
                .unwrap()
                .to_string(),
            "203.0.113.5"
        );
        // IPv6 客户端
        assert_eq!(
            forwarded_client_ip(Some("2001:db8::1"), None, &trusted)
                .unwrap()
                .to_string(),
            "2001:db8::1"
        );
    }

    #[test]
    fn cookie_parsing_and_normalize_ip() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, "a=1; fweb_session=abc123; b=2".parse().unwrap());
        let cookies = parse_cookies(&headers);
        assert_eq!(
            cookies.get("fweb_session").map(String::as_str),
            Some("abc123")
        );
        assert_eq!(cookies.get("a").map(String::as_str), Some("1"));
        assert!(session_cookie("t", 60).contains("HttpOnly"));
        assert!(session_cookie("t", 60).contains("Secure"));
        assert_eq!(
            normalize_ip("192.168.1.10:8443".parse().unwrap()),
            "192.168.1.10"
        );
        assert_eq!(
            normalize_ip("[::ffff:10.0.0.7]:8443".parse().unwrap()),
            "10.0.0.7"
        );
        assert_eq!(normalize_ip("[::1]:8443".parse().unwrap()), "::1");
    }
}
