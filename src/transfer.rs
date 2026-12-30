//! 规则的批量导入 / 导出：可移植 JSON 文档格式、解析与导入计划计算。
//!
//! 导出格式（`format` + `version` + `rules`）不包含服务器内部的 ID、创建人等信息，
//! 便于在不同服务器之间迁移与批量部署；导入时也兼容直接给出规则数组。

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::error::{AppError, AppResult};
use crate::models::{Action, Direction, Protocol, Rule, RuleInput};
use crate::rules::{validate_rule_input, RuleFields};

pub const EXPORT_FORMAT: &str = "firewalld-web-rules";
pub const EXPORT_VERSION: u32 = 1;
/// 单次导入允许的最大规则条数
pub const MAX_IMPORT_RULES: usize = 2000;

fn default_true() -> bool {
    true
}

/// 可移植的规则结构（导出的每一条规则）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedRule {
    pub direction: Direction,
    pub action: Action,
    pub protocol: Protocol,
    pub source: String,
    pub destination: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_start: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_end: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default)]
    pub comment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl ExportedRule {
    pub fn from_rule(rule: &Rule) -> Self {
        ExportedRule {
            direction: rule.direction,
            action: rule.action,
            protocol: rule.protocol,
            source: rule.source.clone(),
            destination: rule.destination.clone(),
            port_start: rule.port_start,
            port_end: rule.port_end,
            interface: rule.interface.clone(),
            comment: rule.comment.clone(),
            expires_at: rule.expires_at,
            enabled: rule.enabled,
        }
    }
}

/// 导出文档
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportDocument {
    pub format: String,
    pub version: u32,
    pub exported_at: i64,
    pub exported_by: String,
    pub rules: Vec<ExportedRule>,
}

/// 由规则列表构造导出文档
pub fn build_export_document(rules: &[Rule], exported_by: &str, now: i64) -> ExportDocument {
    ExportDocument {
        format: EXPORT_FORMAT.to_string(),
        version: EXPORT_VERSION,
        exported_at: now,
        exported_by: exported_by.to_string(),
        rules: rules.iter().map(ExportedRule::from_rule).collect(),
    }
}

/// 序列化为带缩进的 JSON 文本
pub fn export_to_json(doc: &ExportDocument) -> AppResult<String> {
    serde_json::to_string_pretty(doc)
        .map(|mut s| {
            s.push('\n');
            s
        })
        .map_err(|e| AppError::Internal(format!("序列化导出文档失败: {}", e)))
}

/// 解析导入内容：支持导出文档 `{ "format", "version", "rules": [...] }` 或直接的规则数组 `[...]`
pub fn parse_import_json(raw: &str) -> AppResult<Vec<RuleInput>> {
    let text = raw.trim().trim_start_matches('\u{feff}');
    if text.is_empty() {
        return Err(AppError::BadRequest("导入内容为空".into()));
    }
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| AppError::BadRequest(format!("导入内容不是有效的 JSON: {}", e)))?;
    let rules_value = match value {
        serde_json::Value::Array(_) => value,
        serde_json::Value::Object(map) => {
            if let Some(fmt) = map.get("format").and_then(|v| v.as_str()) {
                if fmt != EXPORT_FORMAT {
                    return Err(AppError::BadRequest(format!(
                        "不支持的导出格式 \"{}\"（期望 {}）",
                        fmt, EXPORT_FORMAT
                    )));
                }
            }
            if let Some(ver) = map.get("version").and_then(|v| v.as_u64()) {
                if ver > EXPORT_VERSION as u64 {
                    return Err(AppError::BadRequest(format!(
                        "不支持的导出格式版本 {}（当前最高支持 {}）",
                        ver, EXPORT_VERSION
                    )));
                }
            }
            match map.get("rules") {
                Some(serde_json::Value::Array(items)) => serde_json::Value::Array(items.clone()),
                _ => {
                    return Err(AppError::BadRequest(
                        "导入文件格式无效：应为导出的 JSON 文档（含 rules 数组）或规则数组".into(),
                    ));
                }
            }
        }
        _ => {
            return Err(AppError::BadRequest(
                "导入文件格式无效：应为 JSON 对象或数组".into(),
            ));
        }
    };

    let items = rules_value.as_array().cloned().unwrap_or_default();
    if items.len() > MAX_IMPORT_RULES {
        return Err(AppError::BadRequest(format!(
            "单次最多导入 {} 条规则，当前文件包含 {} 条",
            MAX_IMPORT_RULES,
            items.len()
        )));
    }
    let mut inputs = Vec::with_capacity(items.len());
    for (i, item) in items.into_iter().enumerate() {
        let input: RuleInput = serde_json::from_value(item)
            .map_err(|e| AppError::BadRequest(format!("第 {} 条规则格式无效: {}", i + 1, e)))?;
        inputs.push(input);
    }
    Ok(inputs)
}

/// 规则语义标识：用于导入去重（方向、动作、协议、地址、端口、网卡、备注一致视为同一条规则）
pub type RuleIdentity = (
    Direction,
    Action,
    Protocol,
    String,
    String,
    Option<u16>,
    Option<u16>,
    Option<String>,
    String,
);

pub fn rule_identity(rule: &Rule) -> RuleIdentity {
    (
        rule.direction,
        rule.action,
        rule.protocol,
        rule.source.clone(),
        rule.destination.clone(),
        rule.port_start,
        rule.port_end,
        rule.interface.clone(),
        rule.comment.clone(),
    )
}

pub fn fields_identity(fields: &RuleFields) -> RuleIdentity {
    (
        fields.direction,
        fields.action,
        fields.protocol,
        fields.source.clone(),
        fields.destination.clone(),
        fields.port_start,
        fields.port_end,
        fields.interface.clone(),
        fields.comment.clone(),
    )
}

/// 单条规则的导入错误（index 为文件中的序号，从 1 开始）
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportIssue {
    pub index: usize,
    pub message: String,
}

/// 通过校验、准备写入的一条规则
#[derive(Debug, Clone)]
pub struct PlannedRule {
    pub index: usize,
    pub fields: RuleFields,
    pub enabled: bool,
}

/// 导入计划（不产生任何副作用；同时用于 dry-run 与实际导入）
#[derive(Debug, Default)]
pub struct ImportPlan {
    pub total: usize,
    pub planned: Vec<PlannedRule>,
    pub skipped_duplicate: usize,
    pub skipped_expired: usize,
    pub errors: Vec<ImportIssue>,
}

/// 根据现有规则与当前时间计算导入计划
pub fn plan_import(inputs: &[RuleInput], existing: &[Rule], now: i64) -> ImportPlan {
    let mut seen: HashSet<RuleIdentity> = existing.iter().map(rule_identity).collect();
    let mut plan = ImportPlan {
        total: inputs.len(),
        ..Default::default()
    };
    for (idx, input) in inputs.iter().enumerate() {
        let number = idx + 1;
        let enabled = input.enabled.unwrap_or(true);
        // 已过期的临时规则直接跳过（validate 会拒绝过去的到期时间）
        if let Some(t) = input.expires_at {
            if t <= now {
                plan.skipped_expired += 1;
                continue;
            }
        }
        let fields = match validate_rule_input(input, now) {
            Ok(f) => f,
            Err(e) => {
                plan.errors.push(ImportIssue {
                    index: number,
                    message: e.to_string(),
                });
                continue;
            }
        };
        let key = fields_identity(&fields);
        if !seen.insert(key) {
            plan.skipped_duplicate += 1;
            continue;
        }
        plan.planned.push(PlannedRule {
            index: number,
            fields,
            enabled,
        });
    }
    plan
}

/// 导入结果（返回给 API / CLI，并用于生成审计摘要）
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ImportOutcome {
    pub total: usize,
    pub imported: usize,
    pub skipped_duplicate: usize,
    pub skipped_expired: usize,
    pub failed: usize,
    pub created_ids: Vec<u64>,
    pub errors: Vec<ImportIssue>,
}

impl ImportOutcome {
    /// 审计结果：全部成功 → success；部分成功 → partial；无一成功且存在失败 → failure
    pub fn audit_result(&self) -> &'static str {
        if self.failed == 0 {
            "success"
        } else if self.imported > 0 {
            "partial"
        } else {
            "failure"
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "导入规则：共 {} 条，新增 {} 条，跳过重复 {} 条、过期 {} 条，失败 {} 条",
            self.total, self.imported, self.skipped_duplicate, self.skipped_expired, self.failed
        )
    }
}

/// 规则 ID 列表的紧凑文本（审计详情用）
pub fn format_id_list(ids: &[u64]) -> String {
    const LIMIT: usize = 30;
    let shown: Vec<String> = ids.iter().take(LIMIT).map(|id| id.to_string()).collect();
    let mut text = shown.join(", ");
    if ids.len() > LIMIT {
        text.push_str(&format!(" 等共 {} 条", ids.len()));
    }
    text
}

/// 错误列表的紧凑文本（审计详情用）
pub fn format_issues(issues: &[ImportIssue]) -> String {
    const LIMIT: usize = 5;
    let mut parts: Vec<String> = issues
        .iter()
        .take(LIMIT)
        .map(|e| format!("第 {} 条：{}", e.index, e.message))
        .collect();
    if issues.len() > LIMIT {
        parts.push(format!("等共 {} 条错误", issues.len()));
    }
    parts.join("；")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::validate_rule_input;

    fn sample_rule(id: u64) -> Rule {
        let input = RuleInput {
            direction: Direction::Inbound,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            source: Some("192.168.1.0/24".into()),
            destination: Some("any".into()),
            port_start: Some(22),
            port_end: Some(22),
            interface: None,
            comment: Some("ssh".into()),
            expires_at: Some(4_000),
            enabled: Some(true),
        };
        let f = validate_rule_input(&input, 1_000).unwrap();
        Rule {
            id,
            direction: f.direction,
            action: f.action,
            protocol: f.protocol,
            source: f.source,
            destination: f.destination,
            port_start: f.port_start,
            port_end: f.port_end,
            interface: f.interface,
            comment: f.comment,
            expires_at: f.expires_at,
            enabled: true,
            created_at: 1_000,
            created_by: "admin".into(),
            updated_at: 1_000,
            updated_by: "admin".into(),
        }
    }

    #[test]
    fn export_and_parse_round_trip() {
        let mut r2 = sample_rule(2);
        r2.direction = Direction::Outbound;
        r2.action = Action::Drop;
        r2.protocol = Protocol::Udp;
        r2.destination = "10.0.0.5".into();
        r2.port_start = Some(6000);
        r2.port_end = Some(6100);
        r2.interface = Some("eth0".into());
        r2.comment = String::new();
        r2.expires_at = None;
        r2.enabled = false;

        let doc = build_export_document(&[sample_rule(1), r2.clone()], "admin", 2_000);
        assert_eq!(doc.format, EXPORT_FORMAT);
        assert_eq!(doc.version, EXPORT_VERSION);
        assert_eq!(doc.rules.len(), 2);

        let json = export_to_json(&doc).unwrap();
        assert!(json.contains("\"format\": \"firewalld-web-rules\""));
        let inputs = parse_import_json(&json).unwrap();
        assert_eq!(inputs.len(), 2);
        assert_eq!(inputs[0].expires_at, Some(4_000));
        // enabled=false 需要被保留
        assert_eq!(inputs[1].enabled, Some(false));
        assert_eq!(inputs[1].interface.as_deref(), Some("eth0"));

        // 再次校验后应与原规则语义一致
        let fields = validate_rule_input(&inputs[1], 2_000).unwrap();
        assert_eq!(fields_identity(&fields), rule_identity(&r2));
    }

    #[test]
    fn parse_accepts_bare_array_and_rejects_bad_documents() {
        let arr = r#"[{"direction":"inbound","action":"allow","protocol":"tcp","port_start":22,"comment":"ssh"}]"#;
        let inputs = parse_import_json(arr).unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].source, None);

        // 带 BOM 也接受
        let with_bom = format!("\u{feff}{}", arr);
        assert_eq!(parse_import_json(&with_bom).unwrap().len(), 1);

        // 空内容
        assert!(parse_import_json("  ").is_err());
        // 非法 JSON
        assert!(parse_import_json("{bad").is_err());
        // 错误格式标识
        assert!(parse_import_json(r#"{"format":"other","rules":[]}"#).is_err());
        // 不支持的版本
        assert!(
            parse_import_json(r#"{"format":"firewalld-web-rules","version":99,"rules":[]}"#)
                .is_err()
        );
        // 缺少 rules 数组
        assert!(parse_import_json(r#"{"foo":1}"#).is_err());
        // 规则字段非法
        let bad = r#"[{"direction":"sideways","action":"allow","protocol":"tcp"}]"#;
        let err = parse_import_json(bad).unwrap_err().to_string();
        assert!(err.contains("第 1 条规则格式无效"), "{}", err);
    }

    #[test]
    fn plan_dedupes_and_skips_expired_and_invalid() {
        let existing = vec![sample_rule(1)];
        let now = 10_000;

        let mk = |port: u16, expires_at: Option<i64>, source: &str| RuleInput {
            direction: Direction::Inbound,
            action: Action::Allow,
            protocol: Protocol::Tcp,
            source: Some(source.into()),
            destination: Some("any".into()),
            port_start: Some(port),
            port_end: None,
            interface: None,
            comment: Some(if port == 22 {
                "ssh".into()
            } else {
                String::new()
            }),
            expires_at,
            enabled: None,
        };

        let inputs = vec![
            // 与已有规则语义一致（忽略到期时间）→ 重复
            mk(22, None, "192.168.1.0/24"),
            // 新规则
            mk(443, None, "any"),
            // 批内重复 → 第二次出现被跳过
            mk(443, None, "any"),
            // 已过期 → 跳过
            mk(8080, Some(now - 1), "any"),
            // 校验失败（端口范围非法）→ 记录错误
            RuleInput {
                port_start: Some(100),
                port_end: Some(50),
                ..mk(100, None, "any")
            },
        ];
        let plan = plan_import(&inputs, &existing, now);
        assert_eq!(plan.total, 5);
        assert_eq!(plan.planned.len(), 1);
        assert_eq!(plan.planned[0].index, 2);
        assert_eq!(plan.planned[0].fields.port_start, Some(443));
        assert_eq!(plan.skipped_duplicate, 2);
        assert_eq!(plan.skipped_expired, 1);
        assert_eq!(plan.errors.len(), 1);
        assert_eq!(plan.errors[0].index, 5);
    }

    #[test]
    fn outcome_result_and_text_helpers() {
        let mut o = ImportOutcome::default();
        assert_eq!(o.audit_result(), "success");
        o.failed = 1;
        assert_eq!(o.audit_result(), "failure");
        o.imported = 2;
        assert_eq!(o.audit_result(), "partial");
        assert!(o.summary().contains("新增 2 条"));

        let ids: Vec<u64> = (1..=35).collect();
        let text = format_id_list(&ids);
        assert!(text.starts_with("1, 2, 3"));
        assert!(text.contains("等共 35 条"));
        assert_eq!(format_id_list(&[1, 2]), "1, 2");

        let issues: Vec<ImportIssue> = (1..=7)
            .map(|i| ImportIssue {
                index: i,
                message: "x".into(),
            })
            .collect();
        let text = format_issues(&issues);
        assert!(text.contains("第 5 条：x"));
        assert!(!text.contains("第 6 条"));
        assert!(text.contains("等共 7 条错误"));
    }
}
