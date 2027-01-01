use super::model::{Fail2banConfig, RiskRecord, RiskSource};

/// 封禁时长上限（约 10 年），指数增长溢出时的兜底
pub const MAX_BANTIME_SECS: u64 = 10 * 365 * 86_400;

/// 根据累计封禁次数计算本次封禁时长（秒）：
/// 第 1 次为 `base_bantime_secs`，之后每次乘以 `ban_multiplier`（指数增长）；
/// 累计次数达到 `permanent_after_offenses` 后永久封禁（返回 `None`）。
pub fn ban_duration_secs(cfg: &Fail2banConfig, offense_count: u32) -> Option<u64> {
    if offense_count >= cfg.permanent_after_offenses {
        return None;
    }
    let exp = offense_count.saturating_sub(1);
    let mut secs = cfg.base_bantime_secs;
    for _ in 0..exp {
        secs = secs.saturating_mul(cfg.ban_multiplier as u64);
        if secs >= MAX_BANTIME_SECS {
            return Some(MAX_BANTIME_SECS);
        }
    }
    Some(secs.min(MAX_BANTIME_SECS))
}

/// 人类可读时长："30 秒" / "10 分钟" / "2 小时 40 分钟" / "1 天"
pub fn format_duration_secs(secs: u64) -> String {
    if secs >= 86_400 {
        let days = secs / 86_400;
        let hours = (secs % 86_400) / 3600;
        if hours == 0 {
            format!("{} 天", days)
        } else {
            format!("{} 天 {} 小时", days, hours)
        }
    } else if secs >= 3600 {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        if mins == 0 {
            format!("{} 小时", hours)
        } else {
            format!("{} 小时 {} 分钟", hours, mins)
        }
    } else if secs >= 60 {
        let mins = secs / 60;
        let rem = secs % 60;
        if rem == 0 {
            format!("{} 分钟", mins)
        } else {
            format!("{} 分 {} 秒", mins, rem)
        }
    } else {
        format!("{} 秒", secs)
    }
}

/// `None` 表示永久封禁
pub fn ban_duration_text(duration_secs: Option<u64>) -> String {
    match duration_secs {
        None => "永久".to_string(),
        Some(secs) => format_duration_secs(secs),
    }
}

/// 记录一次失败后的结果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureOutcome {
    /// 忽略（封禁中，不重复计数）
    Ignored,
    /// 已计数，尚未达到封禁阈值
    Counted,
    /// 达到阈值，触发自动封禁（调用方负责应用到防火墙后端并持久化）
    Ban {
        offense_count: u32,
        expires_at: Option<i64>,
    },
}

/// 记录一次失败并判断是否触发封禁（纯逻辑，不触碰防火墙与磁盘）：
/// - 已在封禁中的 IP 忽略新的失败（避免封禁被无限延长）；
/// - 统计窗口内失败次数达到 `max_retry` 时触发封禁，累加封禁次数并按指数规则计算时长；
/// - 达到永久封禁阈值后 `ban_expires_at` 为 `None`（永久）。
pub fn register_failure(
    record: &mut RiskRecord,
    cfg: &Fail2banConfig,
    source: RiskSource,
    now: i64,
) -> FailureOutcome {
    if record.is_banned() {
        return FailureOutcome::Ignored;
    }
    let window_expired = record.failure_count == 0
        || now.saturating_sub(record.window_started_at) > cfg.find_time_secs as i64;
    if window_expired {
        record.window_started_at = now;
        record.failure_count = 1;
    } else {
        record.failure_count = record.failure_count.saturating_add(1);
    }
    record.last_seen_at = now;
    record.last_source = source;
    if record.failure_count >= cfg.max_retry {
        record.offense_count = record.offense_count.saturating_add(1);
        record.failure_count = 0;
        record.window_started_at = 0;
        let duration = ban_duration_secs(cfg, record.offense_count);
        record.ban_started_at = Some(now);
        record.ban_expires_at = duration.map(|d| now + d as i64);
        record.ban_action = Some(cfg.ban_action);
        return FailureOutcome::Ban {
            offense_count: record.offense_count,
            expires_at: record.ban_expires_at,
        };
    }
    FailureOutcome::Counted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ban_duration_grows_exponentially_then_permanent() {
        let cfg = Fail2banConfig::default();
        // 第 1~5 次：10 分钟、20 分钟、40 分钟、80 分钟、160 分钟
        assert_eq!(ban_duration_secs(&cfg, 1), Some(600));
        assert_eq!(ban_duration_secs(&cfg, 2), Some(1200));
        assert_eq!(ban_duration_secs(&cfg, 3), Some(2400));
        assert_eq!(ban_duration_secs(&cfg, 4), Some(4800));
        assert_eq!(ban_duration_secs(&cfg, 5), Some(9600));
        // 第 6 次达到永久封禁阈值
        assert_eq!(ban_duration_secs(&cfg, 6), None);
        assert_eq!(ban_duration_secs(&cfg, 7), None);
    }

    #[test]
    fn ban_duration_respects_custom_multiplier_and_cap() {
        let mut cfg = Fail2banConfig {
            base_bantime_secs: 60,
            ban_multiplier: 3,
            permanent_after_offenses: 4,
            ..Fail2banConfig::default()
        };
        assert_eq!(ban_duration_secs(&cfg, 1), Some(60));
        assert_eq!(ban_duration_secs(&cfg, 2), Some(180));
        assert_eq!(ban_duration_secs(&cfg, 3), Some(540));
        assert_eq!(ban_duration_secs(&cfg, 4), None);

        // 极端参数不会溢出
        cfg.ban_multiplier = 10;
        cfg.permanent_after_offenses = 1000;
        assert_eq!(ban_duration_secs(&cfg, 999), Some(MAX_BANTIME_SECS));
    }

    #[test]
    fn formats_durations_readably() {
        assert_eq!(format_duration_secs(45), "45 秒");
        assert_eq!(format_duration_secs(600), "10 分钟");
        assert_eq!(format_duration_secs(9600), "2 小时 40 分钟");
        assert_eq!(format_duration_secs(86_400), "1 天");
        assert_eq!(format_duration_secs(86_400 + 7200), "1 天 2 小时");
        assert_eq!(ban_duration_text(None), "永久");
        assert_eq!(ban_duration_text(Some(1200)), "20 分钟");
    }

    #[test]
    fn failures_trigger_exponential_ban_then_permanent() {
        let cfg = Fail2banConfig::default();
        let mut r = RiskRecord::new("203.0.113.9".into(), RiskSource::Ssh, 1_000);
        // 前 4 次失败只计数
        for i in 0..4 {
            let out = register_failure(&mut r, &cfg, RiskSource::Ssh, 1_000 + i);
            assert_eq!(out, FailureOutcome::Counted);
            assert!(!r.is_banned());
        }
        assert_eq!(r.failure_count, 4);

        // 第 5 次达到阈值 → 第 1 次封禁（10 分钟）
        let out = register_failure(&mut r, &cfg, RiskSource::Ssh, 1_004);
        assert_eq!(
            out,
            FailureOutcome::Ban {
                offense_count: 1,
                expires_at: Some(1_604)
            }
        );
        assert!(r.is_banned());
        assert_eq!(r.offense_count, 1);
        assert_eq!(r.failure_count, 0);
        assert_eq!(r.ban_action, Some(cfg.ban_action));

        // 封禁中再失败被忽略，封禁不被延长
        let out = register_failure(&mut r, &cfg, RiskSource::Ssh, 1_100);
        assert_eq!(out, FailureOutcome::Ignored);
        assert_eq!(r.ban_expires_at, Some(1_604));

        // 解封后再犯满 5 次 → 第 2 次封禁，时长翻倍到 20 分钟
        r.clear_ban(1_700);
        for i in 0..4 {
            assert_eq!(
                register_failure(&mut r, &cfg, RiskSource::Ssh, 2_000 + i),
                FailureOutcome::Counted
            );
        }
        let out = register_failure(&mut r, &cfg, RiskSource::Ssh, 2_004);
        assert_eq!(
            out,
            FailureOutcome::Ban {
                offense_count: 2,
                expires_at: Some(2_004 + 1_200)
            }
        );
        assert_eq!(r.offense_count, 2);

        // 一路累计到第 6 次 → 永久封禁
        r.clear_ban(10_000);
        for offense in 3..=6u32 {
            for _ in 0..4 {
                assert_eq!(
                    register_failure(&mut r, &cfg, RiskSource::Ssh, 20_000),
                    FailureOutcome::Counted
                );
            }
            let out = register_failure(&mut r, &cfg, RiskSource::Ssh, 20_000);
            match out {
                FailureOutcome::Ban {
                    offense_count,
                    expires_at,
                } => {
                    assert_eq!(offense_count, offense);
                    if offense == 6 {
                        assert_eq!(expires_at, None);
                    } else {
                        assert!(expires_at.is_some());
                    }
                }
                other => panic!("应触发封禁，实际: {:?}", other),
            }
            r.clear_ban(30_000 + offense as i64);
        }
        assert_eq!(r.offense_count, 6);
    }

    #[test]
    fn window_expiry_resets_failure_count() {
        let cfg = Fail2banConfig::default();
        let mut r = RiskRecord::new("203.0.113.9".into(), RiskSource::Web, 1_000);
        for i in 0..4 {
            assert_eq!(
                register_failure(&mut r, &cfg, RiskSource::Web, 1_000 + i),
                FailureOutcome::Counted
            );
        }
        assert_eq!(r.failure_count, 4);
        // 超出统计窗口（600 秒）后重新计数
        let out = register_failure(&mut r, &cfg, RiskSource::Web, 1_601);
        assert_eq!(out, FailureOutcome::Counted);
        assert_eq!(r.failure_count, 1);
        assert_eq!(r.window_started_at, 1_601);
        assert!(!r.is_banned());
    }

    #[test]
    fn ignored_failures_do_not_extend_ban() {
        let cfg = Fail2banConfig::default();
        let mut r = RiskRecord::new("2001:db8::1".into(), RiskSource::PanelLogin, 100);
        r.offense_count = 5;
        // 第 6 次封禁为永久
        for _ in 0..4 {
            register_failure(&mut r, &cfg, RiskSource::PanelLogin, 100);
        }
        let out = register_failure(&mut r, &cfg, RiskSource::PanelLogin, 100);
        assert_eq!(
            out,
            FailureOutcome::Ban {
                offense_count: 6,
                expires_at: None
            }
        );
        assert!(r.is_permanent_ban());
        assert_eq!(
            register_failure(&mut r, &cfg, RiskSource::PanelLogin, 200),
            FailureOutcome::Ignored
        );
    }
}
