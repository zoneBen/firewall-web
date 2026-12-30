use std::fs;
use std::io;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::Serialize;

/// 读取 JSON 文件；不存在或解析失败返回 None
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// 原子写入 JSON 文件（先写临时文件再重命名）
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, text)?;
    replace_file(&tmp, path)
}

#[cfg(unix)]
fn replace_file(tmp: &Path, dest: &Path) -> io::Result<()> {
    fs::rename(tmp, dest)
}

#[cfg(not(unix))]
fn replace_file(tmp: &Path, dest: &Path) -> io::Result<()> {
    // Windows 上 rename 不能覆盖已存在的文件
    if dest.exists() {
        let _ = fs::remove_file(dest);
    }
    fs::rename(tmp, dest)
}

/// 在 Unix 上设置仅属主可读写权限
pub fn restrict_permissions(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Sample {
        a: u32,
        b: String,
    }

    #[test]
    fn roundtrip_json_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.json");
        assert!(read_json::<Sample>(&path).is_none());
        let s = Sample {
            a: 1,
            b: "x".into(),
        };
        write_json_atomic(&path, &s).unwrap();
        assert_eq!(read_json::<Sample>(&path).unwrap(), s);
        // 覆盖写入
        let s2 = Sample {
            a: 2,
            b: "y".into(),
        };
        write_json_atomic(&path, &s2).unwrap();
        assert_eq!(read_json::<Sample>(&path).unwrap(), s2);
    }
}
