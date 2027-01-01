use std::net::IpAddr;
use std::str::FromStr;
use std::sync::OnceLock;

use regex::Regex;

/// SSH 登录失败：
/// - `Failed password|publickey|keyboard-interactive for [invalid user ]<user> from <ip> port <port>`
/// - `pam_unix(sshd:auth): authentication failure; ... rhost=<ip>`
fn ssh_patterns() -> &'static [Regex] {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            Regex::new(
                r"Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?\S+ from (\S+) port \d+",
            )
            .expect("sshd 过滤器正则无效"),
            Regex::new(r"pam_unix\(sshd:auth\): authentication failure;.*\brhost=(\S+)")
                .expect("sshd PAM 过滤器正则无效"),
        ]
    })
}

/// Web 访问日志（Nginx / Apache common & combined 格式）中状态码为 401 / 403 的请求：
/// `<ip> <ident> <user> [<time>] "<request>" <status> ...`
fn web_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(r#"^(\S+)\s+\S+\s+\S+\s+\[[^\]]*\]\s+"[^"]*"\s+(?:401|403)(?:\s|$)"#)
            .expect("web 过滤器正则无效")
    })
}

/// 解析并归一化 IP（忽略带方括号或端口等非法形式）
pub fn parse_ip(raw: &str) -> Option<IpAddr> {
    IpAddr::from_str(raw.trim()).ok()
}

/// 从一行 SSH 认证日志中提取失败登录的来源 IP
pub fn extract_ssh_ip(line: &str) -> Option<IpAddr> {
    for re in ssh_patterns() {
        if let Some(caps) = re.captures(line) {
            if let Some(ip) = caps.get(1).and_then(|m| parse_ip(m.as_str())) {
                return Some(ip);
            }
        }
    }
    None
}

/// 从一行 Web 访问日志中提取 401/403 请求的来源 IP
pub fn extract_web_ip(line: &str) -> Option<IpAddr> {
    let caps = web_pattern().captures(line)?;
    caps.get(1).and_then(|m| parse_ip(m.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn extracts_ssh_failures_from_auth_log() {
        let lines = [
            "Jan  1 10:00:00 web sshd[1234]: Failed password for root from 203.0.113.9 port 55812 ssh2",
            "Jan  1 10:00:01 web sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 40022 ssh2",
            "Jan  1 10:00:02 web sshd[1235]: Failed publickey for deploy from 2001:db8::1 port 22 ssh2",
            "Jan  1 10:00:03 web sshd[1236]: Failed keyboard-interactive/pam for bob from 198.51.100.7 port 22 ssh2",
            "Jan  1 10:00:04 web sshd[1237]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.8  user=root",
            "Jan  1 10:00:05 web sshd[1238]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser=host.example.com rhost=198.51.100.9  user=alice",
        ];
        assert_eq!(extract_ssh_ip(lines[0]), Some(ip("203.0.113.9")));
        assert_eq!(extract_ssh_ip(lines[1]), Some(ip("203.0.113.10")));
        assert_eq!(extract_ssh_ip(lines[2]), Some(ip("2001:db8::1")));
        assert_eq!(extract_ssh_ip(lines[3]), Some(ip("198.51.100.7")));
        assert_eq!(extract_ssh_ip(lines[4]), Some(ip("198.51.100.8")));
        assert_eq!(extract_ssh_ip(lines[5]), Some(ip("198.51.100.9")));
    }

    #[test]
    fn ignores_non_failure_and_malformed_ssh_lines() {
        let lines = [
            "Jan  1 10:00:00 web sshd[1234]: Accepted password for root from 203.0.113.9 port 55812 ssh2",
            "Jan  1 10:00:00 web sshd[1234]: Failed password for root from not-an-ip port 55812 ssh2",
            "Jan  1 10:00:00 web sshd[1234]: Server listening on 0.0.0.0 port 22.",
            "random noise",
        ];
        for line in lines {
            assert_eq!(extract_ssh_ip(line), None, "不应匹配: {}", line);
        }
    }

    #[test]
    fn extracts_web_401_403_from_access_logs() {
        let ok = [
            r#"203.0.113.9 - - [01/Jan/2027:10:00:00 +0800] "GET /admin HTTP/1.1" 401 153 "-" "curl/8.0""#,
            r#"203.0.113.10 - alice [01/Jan/2027:10:00:00 +0800] "POST /login HTTP/1.1" 403 576 "-" "Mozilla/5.0""#,
            r#"2001:db8::1 - - [01/Jan/2027:10:00:00 +0800] "GET /.env HTTP/1.1" 403 153"#,
            r#"198.51.100.7 - - [01/Jan/2027:10:00:00 +0800] "GET / HTTP/1.1" 403"#,
        ];
        assert_eq!(extract_web_ip(ok[0]), Some(ip("203.0.113.9")));
        assert_eq!(extract_web_ip(ok[1]), Some(ip("203.0.113.10")));
        assert_eq!(extract_web_ip(ok[2]), Some(ip("2001:db8::1")));
        assert_eq!(extract_web_ip(ok[3]), Some(ip("198.51.100.7")));
    }

    #[test]
    fn ignores_other_web_statuses_and_lines() {
        let no = [
            r#"203.0.113.9 - - [01/Jan/2027:10:00:00 +0800] "GET / HTTP/1.1" 200 612 "-" "curl/8.0""#,
            r#"203.0.113.9 - - [01/Jan/2027:10:00:00 +0800] "GET /missing HTTP/1.1" 404 153 "-" "curl/8.0""#,
            r#"203.0.113.9 - - [01/Jan/2027:10:00:00 +0800] "GET /err HTTP/1.1" 500 0 "-" "curl/8.0""#,
            "not an access log line",
            "",
        ];
        for line in no {
            assert_eq!(extract_web_ip(line), None, "不应匹配: {}", line);
        }
    }
}
