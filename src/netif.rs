//! 主机网卡接口枚举（供规则表单「网卡接口」下拉选择使用）

use crate::logging;

/// 判断名称是否为合法的网卡接口名（与 `rules::validate_interface` 的约束一致）
fn valid_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '@' | '-'))
}

/// 返回去重并排序的网卡名称列表（排除回环接口；枚举失败时返回空列表）
pub fn list_interfaces() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    match if_addrs::get_if_addrs() {
        Ok(ifaces) => {
            for iface in ifaces {
                if iface.is_loopback() {
                    continue;
                }
                let name = iface.name.trim();
                if !valid_interface_name(name) {
                    continue;
                }
                if !names.iter().any(|n| n == name) {
                    names.push(name.to_string());
                }
            }
        }
        Err(e) => logging::warn(format!("枚举网卡接口失败: {}", e)),
    }
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_interface_names() {
        assert!(valid_interface_name("eth0"));
        assert!(valid_interface_name("ens33.100"));
        assert!(valid_interface_name("br-1a2b3c"));
        assert!(!valid_interface_name(""));
        assert!(!valid_interface_name("bad name"));
        assert!(!valid_interface_name("a_very_long_interface_name"));
        assert!(!valid_interface_name("网卡"));
    }

    #[test]
    fn lists_sorted_unique_valid_interfaces_without_loopback() {
        let items = list_interfaces();
        let mut sorted = items.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(items, sorted);
        assert!(!items.iter().any(|n| n == "lo"));
        assert!(items.iter().all(|n| valid_interface_name(n)));
    }
}
