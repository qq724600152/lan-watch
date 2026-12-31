//! MAC 厂商（OUI）识别。
//!
//! 内置一组高置信度的常见虚拟化 / 嵌入式平台 OUI 前缀（前 24 位），
//! 并支持在数据目录放置 `oui.csv`（每行 `AA:BB:CC,厂商` 或完整
//! `AA:BB:CC:DD:EE:FF,厂商`）扩展覆盖范围；两者都查不到时返回 None，
//! 不做任何猜测。MAC 归一化为大写冒号分隔后按前 8 字符匹配。

use std::collections::HashMap;
use std::path::Path;
use std::sync::{OnceLock, RwLock};

/// 内置前缀表：仅收录可确证的常见平台，避免错误标注厂商。
const BUILTIN: &[(&str, &str)] = &[
    ("00:05:69", "VMware"),
    ("00:0C:29", "VMware"),
    ("00:1C:14", "VMware"),
    ("00:50:56", "VMware"),
    ("00:15:5D", "Microsoft Hyper-V"),
    ("08:00:27", "VirtualBox"),
    ("00:1C:42", "Parallels"),
    ("52:54:00", "QEMU / KVM"),
    ("00:16:3E", "Xen"),
    ("B8:27:EB", "Raspberry Pi"),
    ("DC:A6:32", "Raspberry Pi"),
    ("E4:5F:01", "Raspberry Pi"),
    ("D8:3A:DD", "Raspberry Pi"),
    ("00:E0:4C", "Realtek"),
];

fn extra_registry() -> &'static RwLock<HashMap<String, String>> {
    static EXTRA: OnceLock<RwLock<HashMap<String, String>>> = OnceLock::new();
    EXTRA.get_or_init(|| RwLock::new(HashMap::new()))
}

/// 归一化 MAC：大写、`-` 转 `:`；非法格式返回 None。
fn normalize(mac: &str) -> Option<String> {
    let mac = mac.trim().replace('-', ":").to_uppercase();
    let parts: Vec<&str> = mac.split(':').collect();
    if !(parts.len() == 3 || parts.len() == 6)
        || !parts
            .iter()
            .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(mac)
}

/// 加载用户扩展的 OUI 映射文件（`前缀或完整MAC,厂商`，`#` 开头为注释）。
/// 返回成功导入的条目数；重复前缀以最后一次为准。
/// 文件超过 8 MiB 拒绝加载，防止误放的巨型文件拖垮启动。
pub fn load_extra_file(path: &Path) -> anyhow::Result<usize> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > 8 * 1024 * 1024 {
        anyhow::bail!("oui.csv 超过 8 MiB 上限，拒绝加载");
    }
    let mut map = HashMap::new();
    let text = std::fs::read_to_string(path)?;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((mac, vendor)) = line.split_once(',') else {
            continue;
        };
        let Some(normalized) = normalize(mac) else {
            continue;
        };
        // 允许 3 段前缀或 6 段完整 MAC：统一截取前 3 段作为 OUI 键。
        let prefix = normalized.split(':').take(3).collect::<Vec<_>>().join(":");
        map.insert(prefix, vendor.trim().to_string());
    }
    let count = map.len();
    *extra_registry()
        .write()
        .map_err(|_| anyhow::anyhow!("OUI 扩展表锁被占用"))? = map;
    Ok(count)
}

/// 按 OUI 前缀查厂商；先查用户扩展表，再查内置表。
pub fn lookup(mac: &str) -> Option<String> {
    let mac = normalize(mac)?;
    let prefix: String = mac.split(':').take(3).collect::<Vec<_>>().join(":");
    if let Ok(extra) = extra_registry().read()
        && let Some(vendor) = extra.get(&prefix)
    {
        return Some(vendor.clone());
    }
    BUILTIN
        .iter()
        .find(|(known, _)| *known == prefix)
        .map(|(_, vendor)| vendor.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_matches_builtin_prefixes_case_insensitive() {
        assert_eq!(lookup("00:0C:29:AB:CD:EF").as_deref(), Some("VMware"));
        assert_eq!(lookup("00-0c-29-ab-cd-ef").as_deref(), Some("VMware"));
        assert_eq!(lookup("b8:27:eb:11:22:33").as_deref(), Some("Raspberry Pi"));
        assert_eq!(lookup("aa:bb:cc:dd:ee:ff"), None);
        assert_eq!(lookup("not-a-mac"), None);
    }

    #[test]
    fn oversized_extra_file_is_rejected() {
        let path =
            std::env::temp_dir().join(format!("lan-watch-oui-huge-{}.csv", std::process::id()));
        let line = "00:11:22,测试厂商\n";
        let content = line.repeat(900_000); // > 8 MiB
        std::fs::write(&path, content).unwrap();
        assert!(load_extra_file(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn extra_file_overrides_and_extends() {
        let path = std::env::temp_dir().join(format!("lan-watch-oui-{}.csv", std::process::id()));
        std::fs::write(
            &path,
            "# 注释\n00:11:22,测试厂商\nAA-BB-CC-D0-11-22,扩展厂商\n",
        )
        .unwrap();
        let count = load_extra_file(&path).unwrap();
        assert_eq!(count, 2);
        assert_eq!(lookup("00:11:22:44:55:66").as_deref(), Some("测试厂商"));
        assert_eq!(lookup("AA:BB:CC:00:11:22").as_deref(), Some("扩展厂商"));
        // 内置表仍然可用
        assert_eq!(lookup("00:0C:29:00:00:01").as_deref(), Some("VMware"));
        let _ = std::fs::remove_file(&path);
    }
}
