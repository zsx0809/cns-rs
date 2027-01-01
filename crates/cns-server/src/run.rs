use crate::config::Config;
use crate::serve::{bind_listeners, run_listener, ServerCtx};
use cns_core::cli::{handle_exit, parse_args, CliExit, OptSpec, ParsedOpt};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;
use tracing::{error, info, warn};

#[derive(Debug)]
struct Args {
    config: String,
    allow_defaults: bool,
    listen: Vec<String>,
}

const SERVER_SPECS: &[OptSpec] = &[
    OptSpec::value(Some('c'), "config").with_aliases(&["json"]),
    OptSpec::flag(None, "allow-defaults"),
    OptSpec::value(Some('l'), "listen"),
];

const SERVER_HELP: &str = "\
Ultra-high-performance CuteBi Network Suite (CNS) server

用法: cns-server [OPTIONS]

选项:
  -c, --config <PATH>   JSON 配置文件路径 (默认 config.json；别名 --json)
      --allow-defaults  配置缺失或损坏时用内置默认值启动（明文调试，不安全）
  -l, --listen <ADDR>   覆盖监听地址（可重复，如 0.0.0.0:1254）
  -h, --help            打印帮助
  -V, --version         打印版本号";

fn parse_server_args(argv: Vec<std::ffi::OsString>) -> anyhow::Result<Args> {
    let rest = argv.get(1..).unwrap_or(&[]);
    let opts = match parse_args(rest, SERVER_SPECS) {
        Ok(v) => v,
        Err(e) => handle_exit(e, "cns-server", SERVER_HELP),
    };
    let mut a =
        Args { config: "config.json".to_string(), allow_defaults: false, listen: Vec::new() };
    for opt in opts {
        match opt {
            ParsedOpt::Flag("allow-defaults") => a.allow_defaults = true,
            ParsedOpt::Value("config", v) => a.config = v,
            ParsedOpt::Value("listen", v) => a.listen.push(v),
            _ => {}
        }
    }
    Ok(a)
}

/// 以服务端角色运行（由 `cns` 统一入口按文件名分派进来）。
///
/// `argv` 含程序名（`argv[0]`），语义同 `std::env::args_os()`。
#[tokio::main]
pub async fn run(argv: Vec<std::ffi::OsString>) -> anyhow::Result<()> {
    // 生产环境安全日志：默认 warn 以上，避免热路径刷爆 VPS 磁盘。
    //
    // RUST_LOG 只解析**纯级别名**（error/warn/info/debug/trace/off，或 0..5）：
    // 不开 env-filter 就省掉 matchers + regex-automata + regex-syntax +
    // aho-corasick 一整套正则栈。带 target 的 `foo=debug` 写法不再生效，
    // 解析失败时回落到 warn（默认级别）。
    let level = std::env::var("RUST_LOG")
        .ok()
        .and_then(|v| v.trim().parse::<tracing_subscriber::filter::LevelFilter>().ok())
        .unwrap_or(tracing_subscriber::filter::LevelFilter::WARN);
    tracing_subscriber::fmt().with_max_level(level).init();

    let args = parse_server_args(argv)?;

    // 关键修复：配置错误必须 fail-fast。
    // 旧实现解析失败后静默使用默认配置，而默认 encrypt_password 为空 = 明文开放代理。
    let mut config = match Config::from_file(&args.config) {
        Ok(cfg) => cfg,
        Err(e) if args.allow_defaults => {
            warn!("{e}");
            warn!("--allow-defaults given: starting with built-in defaults (UNSECURED).");
            Config::default()
        }
        Err(e) => {
            error!("{e}");
            return Err(e);
        }
    };

    if !args.listen.is_empty() {
        config.listen_addr = args.listen.clone();
    }

    if config.encrypt_password.is_empty() {
        warn!("encrypt_password is EMPTY — traffic is plain HTTP-visible. Set a password.");
    }
    if config.allow_private_targets {
        warn!("allow_private_targets=true — this server can reach private networks.");
    }

    info!(
        "cns-server {} starting (cipher={}, tfo={}, httpdns={}, per_ip_limit={})",
        env!("CARGO_PKG_VERSION"),
        !config.encrypt_password.is_empty(),
        config.enable_tfo,
        config.enable_httpdns,
        config.max_connections_per_ip
    );

    let ctx = Arc::new(ServerCtx::new(config));
    let listeners = bind_listeners(&ctx.config);
    if listeners.is_empty() {
        anyhow::bail!("no listener could be bound; check listen_addr and permissions");
    }

    let mut handles = Vec::new();
    for bound in listeners {
        let c = Arc::clone(&ctx);
        handles.push(tokio::spawn(run_listener(bound.listener, c)));
    }

    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            if let Err(e) = res {
                error!("signal handler error: {e}");
            }
        }
        _ = ctx.shutdown.notified() => {}
    }

    info!("shutdown requested, draining {} active sessions", ctx.active_sessions());
    ctx.shutdown.notify_waiters();

    // 给在途连接一个排水窗口，超时才硬收
    let drain = Duration::from_secs(3);
    let started = std::time::Instant::now();
    while ctx.active_sessions() > 0 && started.elapsed() < drain {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let left = ctx.active_sessions();
    if left > 0 {
        warn!("drain window elapsed with {left} sessions still open");
    }
    let join_all = async move {
        for h in handles {
            let _ = h.await;
        }
    };
    let _ = timeout(Duration::from_secs(1), join_all).await;

    info!("cns-server stopped (served {} sessions total)", ctx.total_sessions());
    Ok(())
}
