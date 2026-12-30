use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

static LOG_FILE: OnceLock<Mutex<File>> = OnceLock::new();
static QUIET_STDOUT: AtomicBool = AtomicBool::new(false);

/// CLI 子命令模式：日志只写入文件，不输出到标准输出（避免污染导出的 JSON 等机器可读输出）
pub fn set_quiet_stdout(quiet: bool) {
    QUIET_STDOUT.store(quiet, Ordering::Relaxed);
}

/// 初始化文件日志（同时输出到标准输出，便于 systemd journal 采集）
pub fn init(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    match OpenOptions::new().create(true).append(true).open(path) {
        Ok(file) => {
            let _ = LOG_FILE.set(Mutex::new(file));
        }
        Err(err) => {
            eprintln!("无法打开日志文件 {}: {}", path.display(), err);
        }
    }
}

fn write(level: &str, msg: &str) {
    let line = format!(
        "{} [{}] {}",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        level,
        msg
    );
    if !QUIET_STDOUT.load(Ordering::Relaxed) {
        println!("{}", line);
    }
    if let Some(file) = LOG_FILE.get() {
        if let Ok(mut f) = file.lock() {
            let _ = writeln!(f, "{}", line);
            let _ = f.flush();
        }
    }
}

pub fn info(msg: impl AsRef<str>) {
    write("INFO", msg.as_ref());
}

pub fn warn(msg: impl AsRef<str>) {
    write("WARN", msg.as_ref());
}

pub fn error(msg: impl AsRef<str>) {
    write("ERROR", msg.as_ref());
}
