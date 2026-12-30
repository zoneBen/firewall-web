mod api;
mod audit;
mod auth;
mod config;
mod error;
mod firewall;
mod logging;
mod models;
mod rules;
mod service;
mod state;
mod store;
mod tls;
mod users;
mod util;
mod web;

use axum::extract::ConnectInfo;
use axum::Router;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::audit::AuditLog;
use crate::config::{version, AppConfig, Paths};
use crate::error::{AppError, AppResult};
use crate::rules::RuleStore;
use crate::state::AppState;
use crate::users::UserStore;

#[derive(Debug, Default)]
struct CliArgs {
    home: Option<PathBuf>,
    port: Option<u16>,
    bind: Option<String>,
    init: bool,
    version: bool,
    help: bool,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut args = CliArgs::default();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--home" => {
                let v = it.next().ok_or("--home 需要指定目录")?;
                args.home = Some(PathBuf::from(v));
            }
            "--port" => {
                let v = it.next().ok_or("--port 需要指定端口")?;
                args.port = Some(v.parse::<u16>().map_err(|_| format!("无效端口: {}", v))?);
            }
            "--bind" => {
                let v = it.next().ok_or("--bind 需要指定监听地址")?;
                args.bind = Some(v);
            }
            "--init" => args.init = true,
            "--version" | "-V" => args.version = true,
            "--help" | "-h" => args.help = true,
            other => return Err(format!("未知参数: {}", other)),
        }
    }
    Ok(args)
}

fn print_help() {
    println!(
        "firewalld-web {} - 防火墙 Web 管理面板（ufw / firewalld / iptables·nftables）\n\n\
用法: firewalld-web [选项]\n\n\
选项:\n  \
--home <目录>    指定运行目录（默认 /opt/apps/firewalld-web，可用 FWEB_HOME 覆盖）\n  \
--port <端口>    HTTPS 监听端口（默认 8443，覆盖配置文件）\n  \
--bind <地址>    监听地址（默认 0.0.0.0）\n  \
--init           仅初始化目录、配置、TLS 证书与管理员账号后退出\n  \
--version, -V    显示版本号\n  \
--help, -h       显示此帮助\n",
        version()
    );
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("参数错误: {}", e);
            eprintln!("使用 --help 查看帮助");
            std::process::exit(2);
        }
    };
    if args.version {
        println!("firewalld-web {}", version());
        return;
    }
    if args.help {
        print_help();
        return;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("创建运行时失败: {}", e);
            std::process::exit(1);
        }
    };
    if let Err(e) = runtime.block_on(run(args)) {
        eprintln!("启动失败: {}", e);
        std::process::exit(1);
    }
}

async fn run(args: CliArgs) -> AppResult<()> {
    let home = args.home.unwrap_or_else(Paths::default_home);
    let paths = Paths::new(home);
    paths.ensure_dirs()?;
    logging::init(&paths.log_file());
    logging::info(format!(
        "firewalld-web {} 启动中，运行目录: {}",
        version(),
        paths.home.display()
    ));

    let mut config = AppConfig::load_or_create(&paths)?;
    if let Some(port) = args.port {
        config.https_port = port;
    }
    if let Some(bind) = args.bind {
        config.listen = bind;
    }

    // 安装 rustls 加密提供者（ring），后续 TLS 与证书生成均使用它
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    // 默认启用 HTTPS：证书不存在时自动生成自签名证书
    tls::ensure_cert(&paths.cert_file(), &paths.key_file())?;

    // 加载用户；首次运行时创建 admin 账号
    let (users, initial_password) = UserStore::load_or_create(&paths, args.init)?;
    let rules = RuleStore::load(paths.rules_file());
    let audit = AuditLog::load(paths.audit_file());
    let firewall = firewall::detect(&config.backend);
    logging::info(format!(
        "防火墙后端: {} ({})",
        firewall.name(),
        firewall.display_name()
    ));

    let listen = config.listen_addr();
    let state = Arc::new(AppState::new(
        paths.clone(),
        config.clone(),
        users,
        rules,
        audit,
        firewall,
    ));

    if args.init {
        state.sync_backend().await;
        println!("=== firewalld-web 初始化完成 ===");
        println!("运行目录: {}", paths.home.display());
        println!("防火墙后端: {}", state.firewall.display_name());
        println!("访问地址: https://<服务器IP>:{}", config.https_port);
        println!("管理员账号: admin");
        match initial_password {
            Some(pw) => {
                println!("初始密码: {}", pw);
                println!(
                    "初始密码同时保存在: {}（首次修改密码后自动删除）",
                    paths.initial_password_file().display()
                );
            }
            None => println!("管理员密码沿用已有配置（未重置）"),
        }
        return Ok(());
    }

    if let Some(pw) = &initial_password {
        logging::warn(format!(
            "首次启动已创建管理员 admin，初始密码: {} （请登录后立即修改）",
            pw
        ));
    }

    // 启动时同步规则到后端并清理到期规则
    state.sync_backend().await;

    // 后台任务：到期规则自动清理 + 会话清理 + 审计保留策略
    let sweep_state = state.clone();
    tokio::spawn(async move { sweep_loop(sweep_state).await });

    let server_config = tls::load_server_config(&paths.cert_file(), &paths.key_file())?;
    let acceptor = tls::acceptor(server_config);
    let listener = TcpListener::bind(&listen)
        .await
        .map_err(|e| AppError::Internal(format!("监听 {} 失败: {}", listen, e)))?;
    let app = api::router(state.clone());
    logging::info(format!("HTTPS 服务已启动: https://{}", listen));
    println!("firewalld-web {} 已启动: https://{}", version(), listen);

    serve_https(listener, acceptor, app).await;
    logging::info("服务已停止");
    Ok(())
}

/// HTTPS 主循环：每个连接 TLS 握手后交给 hyper 处理（支持 HTTP/1.1 与 HTTP/2）
async fn serve_https(listener: TcpListener, acceptor: TlsAcceptor, app: Router) {
    let mut shutdown = Box::pin(shutdown_signal());
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                logging::info("收到退出信号，停止接受新连接");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        logging::warn(format!("accept 失败: {}", e));
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let tls_stream = match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                        Ok(Ok(s)) => s,
                        _ => return, // 握手失败或超时，直接关闭
                    };
                    let io = hyper_util::rt::TokioIo::new(tls_stream);
                    let service = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                        req.extensions_mut().insert(ConnectInfo(peer));
                        let app = app.clone();
                        async move {
                            let res = app.oneshot(req.map(axum::body::Body::new)).await;
                            Ok::<_, std::convert::Infallible>(match res {
                                Ok(r) => r,
                                Err(never) => match never {},
                            })
                        }
                    });
                    let builder = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    );
                    if let Err(e) = builder.serve_connection_with_upgrades(io, service).await {
                        let msg = e.to_string();
                        let lower = msg.to_lowercase();
                        if !lower.contains("closed") && !lower.contains("reset") && !lower.contains("broken pipe") && !lower.contains("eof") {
                            logging::warn(format!("连接处理错误 ({}): {}", peer, msg));
                        }
                    }
                });
            }
        }
    }
}

/// 后台定时任务
async fn sweep_loop(state: Arc<AppState>) {
    let interval_secs = state.config.sweep_interval_secs.clamp(1, 3600);
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await; // 跳过启动时的立即触发
    let mut last_prune = util::now();
    loop {
        ticker.tick().await;
        let removed = state.expire_due_rules().await;
        if removed > 0 {
            logging::info(format!("已自动禁用并删除 {} 条到期临时规则", removed));
        }
        {
            let mut sessions = state.sessions.write().unwrap_or_else(|p| p.into_inner());
            sessions.prune();
        }
        let now = util::now();
        if now - last_prune >= 3600 {
            last_prune = now;
            let retention = state.config.audit_retention_days.max(1);
            state.audit.prune_before(now - retention * 86_400);
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
