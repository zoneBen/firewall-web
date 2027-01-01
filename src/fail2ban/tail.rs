use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

/// 单行最大字节数，超长行直接丢弃
const MAX_LINE_BYTES: usize = 4096;
/// 每次轮询单文件最多读取的字节数，避免大日志一次读取卡住事件循环
const MAX_READ_BYTES_PER_TICK: usize = 256 * 1024;

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn file_identity(_meta: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

struct Cursor {
    ident: (u64, u64),
    offset: u64,
}

/// 日志文件增量读取器：记录文件身份与读取偏移，处理轮转 / 截断与跨次读取的不完整行
pub struct FileTail {
    path: PathBuf,
    cursor: Option<Cursor>,
    partial: Vec<u8>,
    discarding: bool,
}

impl FileTail {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FileTail {
            path: path.into(),
            cursor: None,
            partial: Vec::new(),
            discarding: false,
        }
    }

    /// 轮询读取新增的完整行。
    /// 首次见到已存在的文件时从文件末尾开始（跳过历史日志）；
    /// 之后按偏移增量读取；检测到轮转（文件身份变化）或截断（长度小于已读偏移）时从头读取新内容。
    pub fn poll(&mut self) -> Vec<String> {
        let Ok(meta) = fs::metadata(&self.path) else {
            return Vec::new();
        };
        if !meta.is_file() {
            return Vec::new();
        }
        let ident = file_identity(&meta);
        let len = meta.len();
        match &self.cursor {
            None => {
                // 首次发现：跳过已有历史内容，从末尾开始跟踪
                self.cursor = Some(Cursor { ident, offset: len });
                self.partial.clear();
                self.discarding = false;
                return Vec::new();
            }
            Some(c) if c.ident != ident || len < c.offset => {
                // 轮转或截断：从头读取新文件内容
                self.cursor = Some(Cursor { ident, offset: 0 });
                self.partial.clear();
                self.discarding = false;
            }
            Some(_) => {}
        }
        let start = self.cursor.as_ref().map(|c| c.offset).unwrap_or(0);
        let to_read = (len.saturating_sub(start)).min(MAX_READ_BYTES_PER_TICK as u64) as usize;
        if to_read == 0 {
            return Vec::new();
        }
        let Ok(mut file) = File::open(&self.path) else {
            return Vec::new();
        };
        if file.seek(SeekFrom::Start(start)).is_err() {
            return Vec::new();
        }
        let mut buf = vec![0u8; to_read];
        let mut filled = 0usize;
        while filled < buf.len() {
            match file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(_) => return Vec::new(),
            }
        }
        buf.truncate(filled);
        if let Some(c) = self.cursor.as_mut() {
            c.offset = start + filled as u64;
        }
        self.take_lines(&buf)
    }

    fn take_lines(&mut self, data: &[u8]) -> Vec<String> {
        let mut lines = Vec::new();
        let mut chunk_start = 0usize;
        for (idx, byte) in data.iter().enumerate() {
            if *byte != b'\n' {
                continue;
            }
            let piece = &data[chunk_start..idx];
            chunk_start = idx + 1;
            if self.discarding {
                self.discarding = false;
                self.partial.clear();
                continue;
            }
            if self.partial.is_empty() {
                if piece.len() <= MAX_LINE_BYTES {
                    push_line(&mut lines, piece);
                }
            } else if self.partial.len() + piece.len() <= MAX_LINE_BYTES {
                self.partial.extend_from_slice(piece);
                push_line(&mut lines, &self.partial);
                self.partial.clear();
            } else {
                // 超长行：丢弃并等待下一个换行
                self.partial.clear();
            }
        }
        let rest = &data[chunk_start..];
        if !rest.is_empty() && !self.discarding {
            if self.partial.len() + rest.len() > MAX_LINE_BYTES {
                self.discarding = true;
                self.partial.clear();
            } else {
                self.partial.extend_from_slice(rest);
            }
        }
        lines
    }
}

fn push_line(out: &mut Vec<String>, raw: &[u8]) {
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    if raw.is_empty() {
        return;
    }
    out.push(String::from_utf8_lossy(raw).into_owned());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::path::Path;

    fn append(path: &Path, text: &str) {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    #[test]
    fn skips_history_then_reads_incrementally() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.log");
        fs::write(&path, "old line 1\nold line 2\n").unwrap();

        let mut tail = FileTail::new(&path);
        // 首次轮询跳过历史内容
        assert!(tail.poll().is_empty());

        append(&path, "new line 1\nnew line 2\n");
        assert_eq!(tail.poll(), vec!["new line 1", "new line 2"]);
        // 无新增
        assert!(tail.poll().is_empty());

        append(&path, "new line 3\n");
        assert_eq!(tail.poll(), vec!["new line 3"]);
    }

    #[test]
    fn joins_partial_lines_across_polls_and_handles_crlf() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.log");
        fs::write(&path, "start\n").unwrap();
        let mut tail = FileTail::new(&path);
        assert!(tail.poll().is_empty());

        append(&path, "partial ");
        assert!(tail.poll().is_empty());
        append(&path, "line\r\ncomplete\n");
        assert_eq!(tail.poll(), vec!["partial line", "complete"]);
    }

    #[test]
    fn detects_truncation_and_rereads_from_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        fs::write(&path, "aaaa\nbbbb\ncccc\n").unwrap();
        let mut tail = FileTail::new(&path);
        assert!(tail.poll().is_empty());
        append(&path, "dddd\n");
        assert_eq!(tail.poll(), vec!["dddd"]);

        // 截断并写入更短的新内容（模拟 logrotate 后新文件）
        fs::write(&path, "new\n").unwrap();
        assert_eq!(tail.poll(), vec!["new"]);
    }

    #[test]
    fn skips_overlong_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        fs::write(&path, "seed\n").unwrap();
        let mut tail = FileTail::new(&path);
        assert!(tail.poll().is_empty());

        let huge = "x".repeat(MAX_LINE_BYTES + 100);
        append(&path, &format!("{}\nok\n", huge));
        assert_eq!(tail.poll(), vec!["ok"]);

        // 跨多次轮询的超长行（不完整）同样被丢弃
        let huge2 = "y".repeat(MAX_LINE_BYTES + 100);
        append(&path, &huge2);
        assert!(tail.poll().is_empty());
        append(&path, "tail\nok2\n");
        assert_eq!(tail.poll(), vec!["ok2"]);
    }

    #[test]
    fn handles_missing_file_then_creation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("later.log");
        let mut tail = FileTail::new(&path);
        assert!(tail.poll().is_empty());

        // 首次出现：跳过已有内容
        fs::write(&path, "history\n").unwrap();
        assert!(tail.poll().is_empty());
        append(&path, "fresh\n");
        assert_eq!(tail.poll(), vec!["fresh"]);
    }

    #[cfg(unix)]
    #[test]
    fn detects_rotation_by_inode_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.log");
        fs::write(&path, "seed\n").unwrap();
        let mut tail = FileTail::new(&path);
        assert!(tail.poll().is_empty());
        append(&path, "before\n");
        assert_eq!(tail.poll(), vec!["before"]);

        // 轮转：旧文件改名，新文件内容比旧文件更长，但仍应从头读取
        let rotated = dir.path().join("auth.log.1");
        fs::rename(&path, &rotated).unwrap();
        fs::write(&path, "new-file-line-1\nnew-file-line-2\nnew-file-line-3\n").unwrap();
        assert_eq!(
            tail.poll(),
            vec!["new-file-line-1", "new-file-line-2", "new-file-line-3"]
        );
    }
}
