use chrono::{DateTime, Datelike, Local, TimeZone};
use rand::rngs::OsRng;
use rand::RngCore;

/// 当前 Unix 时间戳（秒）
pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// 生成十六进制随机串
pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// 生成便于人工输入的随机密码（去除易混淆字符）
pub fn random_password(len: usize) -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

/// 本地时间字符串 `YYYY-MM-DD HH:MM:SS`
pub fn format_local(ts: i64) -> String {
    DateTime::from_timestamp(ts, 0)
        .map(|dt| {
            dt.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| "-".to_string())
}

/// 本地时区今天 00:00:00 的时间戳
pub fn today_start_ts() -> i64 {
    let now_local = Local::now();
    Local
        .with_ymd_and_hms(
            now_local.year(),
            now_local.month(),
            now_local.day(),
            0,
            0,
            0,
        )
        .single()
        .map(|dt| dt.timestamp())
        .unwrap_or_else(now)
}

/// 本地时区 N 天前 00:00:00 的时间戳
pub fn days_ago_start_ts(days: i64) -> i64 {
    today_start_ts() - days * 86_400
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_password_has_requested_length_and_charset() {
        let pw = random_password(16);
        assert_eq!(pw.len(), 16);
        assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn random_hex_is_lowercase_hex() {
        let s = random_hex(16);
        assert_eq!(s.len(), 32);
        assert!(s
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    }

    #[test]
    fn today_start_is_not_in_the_future() {
        let start = today_start_ts();
        assert!(start <= now() + 1);
        assert!(now() - start < 90_000);
    }
}
