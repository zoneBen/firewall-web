mod api;
mod audit;
mod auth;
mod config;
mod error;
mod fail2ban;
mod firewall;
mod logging;
mod models;
mod netif;
mod rules;
mod service;
mod state;
mod store;
mod tls;
mod transfer;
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

use crate::audit::{AuditField, AuditLog};
use crate::config::{version, AppConfig, Paths};
use crate::error::{AppError, AppResult};
use crate::models::Direction;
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
    command: Option<CliCommand>,
}

/// 规则批量导入 / 导出子命令（直接操作 --home 目录下的规则库与防火墙后端，无需登录）
#[derive(Debug)]
enum CliCommand {
    ExportRules {
        output: Option<PathBuf>,
        direction: Option<Direction>,
    },
    ImportRules {
        file: PathBuf,
        dry_run: bool,
    },
}

fn parse_direction_arg(value: &str) -> Result<Option<Direction>, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "all" | "" => Ok(None),
        "inbound" | "in" => Ok(Some(Direction::Inbound)),
        "outbound" | "out" => Ok(Some(Direction::Outbound)),
        other => Err(format!(
            "无效的方向: {}（可选 all / inbound / outbound）",
            other
        )),
    }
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
            "export-rules" | "export" => {
                if args.command.is_some() {
                    return Err("一次只能执行一个子命令".into());
                }
                args.command = Some(CliCommand::ExportRules {
                    output: None,
                    direction: None,
                });
            }
            "import-rules" | "import" => {
                if args.command.is_some() {
                    return Err("一次只能执行一个子命令".into());
                }
                let file = match it.next() {
                    Some(v) if !v.starts_with("--") => PathBuf::from(v),
                    _ => {
                        return Err(
                            "import-rules 需要指定规则文件，例如: firewalld-web import-rules rules.json"
                                .into(),
                        )
                    }
                };
                args.command = Some(CliCommand::ImportRules {
                    file,
                    dry_run: false,
                });
            }
            "--output" | "-o" => {
                let v = it.next().ok_or("--output 需要指定文件路径")?;
                match args.command.as_mut() {
                    Some(CliCommand::ExportRules { output, .. }) => {
                        *output = Some(PathBuf::from(v))
                    }
                    _ => return Err("--output 仅用于 export-rules 子命令".into()),
                }
            }
            "--direction" | "-d" => {
                let v = it
                    .next()
                    .ok_or("--direction 需要指定 all / inbound / outbound")?;
                let direction = parse_direction_arg(&v)?;
                match args.command.as_mut() {
                    Some(CliCommand::ExportRules { direction: d, .. }) => *d = direction,
                    _ => return Err("--direction 仅用于 export-rules 子命令".into()),
                }
            }
            "--dry-run" => match args.command.as_mut() {
                Some(CliCommand::ImportRules { dry_run, .. }) => *dry_run = true,
                _ => return Err("--dry-run 仅用于 import-rules 子命令".into()),
            },
            other => return Err(format!("未知参数: {}", other)),
        }
    }
    if args.init && args.command.is_some() {
        return Err("--init 不能与 export-rules / import-rules 同时使用".into());
    }
    Ok(args)
}

fn print_help() {
    println!(
        "firewalld-web {} - 防火墙 Web 管理面板（ufw / firewalld / iptables·nftables）\n\n\
服务选项:\n  \
--home <目录>    指定运行目录（默认 /opt/apps/firewalld-web，可用 FWEB_HOME 覆盖）\n  \
--port <端口>    HTTPS 监听端口（默认 8443，覆盖配置文件）\n  \
--bind <地址>    监听地址（默认 0.0.0.0）\n  \
--init           仅初始化目录、配置、TLS 证书与管理员账号后退出\n  \
--version, -V    显示版本号\n  \
--help, -h       显示此帮助\n\n\
规则批量导入 / 导出（CLI，直接操作 --home 目录，无需登录）:\n  \
export-rules [--output <文件>] [--direction all|inbound|outbound]\n      \
导出规则为 JSON 文档；未指定 --output 时输出到标准输出\n  \
import-rules <文件> [--dry-run]\n      \
批量导入规则：逐条校验、去重（已存在或批内重复自动跳过）、跳过已过期临时规则，\n      \
校验通过的规则立即应用到防火墙后端；--dry-run 仅预演并输出统计，不修改任何数据\n\n\
示例:\n  \
firewalld-web export-rules --output rules.json\n  \
firewalld-web export-rules --direction inbound > inbound.json\n  \
firewalld-web import-rules rules.json --dry-run\n  \
firewalld-web import-rules rules.json\n  \
firewalld-web --home /opt/apps/firewalld-web export-rules --output /root/rules.json\n",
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

async fn run(mut args: CliArgs) -> AppResult<()> {
    if args.command.is_some() {
        // CLI 子命令：日志只写文件，标准输出留给 JSON 等结果
        logging::set_quiet_stdout(true);
    }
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

    // CLI 子命令：规则导入 / 导出（无需 TLS 证书与登录账号）
    if let Some(command) = args.command.take() {
        return run_cli_command(command, &paths, &config).await;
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

    // 后台任务：内置 fail2ban 日志检测与封禁到期解封
    let fail2ban_state = state.clone();
    tokio::spawn(async move { fail2ban_loop(fail2ban_state).await });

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

/// CLI 子命令入口：导出 / 导入规则。
/// 审计记录的操作人固定为 `cli`，来源地址为 `local`。
async fn run_cli_command(command: CliCommand, paths: &Paths, config: &AppConfig) -> AppResult<()> {
    // CLI 场景无需登录认证，不创建默认管理员
    let users = UserStore::load_existing(paths)?;
    let rules = RuleStore::load(paths.rules_file());
    let audit = AuditLog::load(paths.audit_file());
    let firewall = firewall::detect(&config.backend);
    let state = Arc::new(AppState::new(
        paths.clone(),
        config.clone(),
        users,
        rules,
        audit,
        firewall,
    ));

    match command {
        CliCommand::ExportRules { output, direction } => {
            let doc = state
                .export_rules_document(direction, "cli", "local", "cli")
                .await;
            let json = transfer::export_to_json(&doc)?;
            match output {
                Some(path) => {
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent).map_err(|e| {
                                AppError::Internal(format!(
                                    "无法创建目录 {}: {}",
                                    parent.display(),
                                    e
                                ))
                            })?;
                        }
                    }
                    std::fs::write(&path, json.as_bytes()).map_err(|e| {
                        AppError::Internal(format!("写入 {} 失败: {}", path.display(), e))
                    })?;
                    let inbound = doc
                        .rules
                        .iter()
                        .filter(|r| r.direction == Direction::Inbound)
                        .count();
                    println!(
                        "已导出 {} 条规则（入站 {} 条，出站 {} 条）到 {}",
                        doc.rules.len(),
                        inbound,
                        doc.rules.len() - inbound,
                        path.display()
                    );
                }
                None => print!("{}", json),
            }
        }
        CliCommand::ImportRules { file, dry_run } => {
            let raw = std::fs::read_to_string(&file).map_err(|e| {
                AppError::BadRequest(format!("无法读取规则文件 {}: {}", file.display(), e))
            })?;
            let file_name = file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("rules.json")
                .to_string();
            let inputs = match transfer::parse_import_json(&raw) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("导入失败: {}", e);
                    state.audit.record(
                        "cli",
                        "local",
                        "import_rules",
                        "failure",
                        format!("导入规则失败：{}", e),
                        vec![
                            AuditField::new("来源", file_name),
                            AuditField::new("操作方式", "命令行"),
                            AuditField::new("错误", e.to_string()),
                        ],
                    );
                    std::process::exit(1);
                }
            };
            if dry_run {
                let plan = state.dry_run_import(&inputs).await;
                println!(
                    "[预演] 共解析 {} 条规则：将新增 {} 条，跳过重复 {} 条、已过期 {} 条，校验失败 {} 条",
                    plan.total,
                    plan.planned.len(),
                    plan.skipped_duplicate,
                    plan.skipped_expired,
                    plan.errors.len()
                );
                for issue in &plan.errors {
                    println!("  - 第 {} 条: {}", issue.index, issue.message);
                }
                if !plan.errors.is_empty() {
                    std::process::exit(1);
                }
                return Ok(());
            }
            let outcome = state
                .import_rules(inputs, &file_name, "cli", "local", "cli")
                .await?;
            println!("{}", outcome.summary());
            for issue in &outcome.errors {
                println!("  - 第 {} 条: {}", issue.index, issue.message);
            }
            if !outcome.created_ids.is_empty() {
                println!(
                    "新增规则 ID: {}",
                    transfer::format_id_list(&outcome.created_ids)
                );
            }
            if outcome.failed > 0 {
                std::process::exit(1);
            }
        }
    }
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

/// 内置 fail2ban 检测/解封轮询间隔（秒）
const FAIL2BAN_TICK_SECS: u64 = 2;

/// 后台任务：增量读取 SSH / Web 日志并处理失败计数与封禁到期
async fn fail2ban_loop(state: Arc<AppState>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(FAIL2BAN_TICK_SECS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        state.fail2ban_tick().await;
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
