use std::fs::{self, File};
use std::io::{BufReader, Write};
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;

use crate::error::{AppError, AppResult};
use crate::logging;
use crate::store;

/// 确保 TLS 证书存在：不存在时自动生成自签名证书（含 localhost / 主机名 / 127.0.0.1 / ::1）
pub fn ensure_cert(cert_path: &Path, key_path: &Path) -> AppResult<bool> {
    if cert_path.exists() && key_path.exists() {
        return Ok(false);
    }
    if let Some(parent) = cert_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if let Some(host) = hostname() {
        if !names.contains(&host) {
            names.push(host);
        }
    }

    let certified = rcgen::generate_simple_self_signed(names)
        .map_err(|e| AppError::Internal(format!("生成 TLS 证书失败: {}", e)))?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();

    write_private(key_path, &key_pem)?;
    fs::write(cert_path, cert_pem)?;
    store::restrict_permissions(cert_path, 0o644);
    logging::info(format!(
        "已生成自签名 TLS 证书: {} / {}",
        cert_path.display(),
        key_path.display()
    ));
    Ok(true)
}

fn write_private(path: &Path, content: &str) -> AppResult<()> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(content.as_bytes())?;
    store::restrict_permissions(path, 0o600);
    Ok(())
}

fn hostname() -> Option<String> {
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(v) = std::env::var(key) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// 加载证书和私钥，构造 rustls 服务端配置
#[allow(deprecated)] // ring provider 在 rustls 新版本被标记弃用（提示无后量子算法），此处有意选用 ring 以便交叉编译
pub fn load_server_config(cert_path: &Path, key_path: &Path) -> AppResult<ServerConfig> {
    let cert_file = File::open(cert_path)
        .map_err(|e| AppError::Internal(format!("无法读取证书 {}: {}", cert_path.display(), e)))?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(cert_file))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AppError::Internal(format!("证书解析失败: {}", e)))?;
    if certs.is_empty() {
        return Err(AppError::Internal("证书文件中没有有效证书".into()));
    }

    let key_file = File::open(key_path)
        .map_err(|e| AppError::Internal(format!("无法读取私钥 {}: {}", key_path.display(), e)))?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut BufReader::new(key_file))
        .map_err(|e| AppError::Internal(format!("私钥解析失败: {}", e)))?
        .ok_or_else(|| AppError::Internal("私钥文件中没有有效私钥".into()))?;

    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| AppError::Internal(format!("TLS 配置失败: {}", e)))?;
    // 优先协商 HTTP/2
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

pub fn acceptor(config: ServerConfig) -> tokio_rustls::TlsAcceptor {
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_cert_once_and_loads_config() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("tls/cert.pem");
        let key = dir.path().join("tls/key.pem");
        let generated = ensure_cert(&cert, &key).unwrap();
        assert!(generated);
        assert!(cert.exists() && key.exists());
        // 第二次不再重新生成
        assert!(!ensure_cert(&cert, &key).unwrap());

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cfg = load_server_config(&cert, &key).unwrap();
        assert_eq!(cfg.alpn_protocols.len(), 2);
    }
}
