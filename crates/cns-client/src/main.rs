use clap::Parser;
use cns_client::config::ClientConfig;
use cns_client::ebpf::EbpfManager;
use cns_client::inbound::{
    apply_process_gid, get_original_dst_with_ebpf, register_associate, DnsCfg, Socks5Command,
    Socks5Handshake, UdpAssociates, UdpBridge, UdpRelay,
};
use cns_client::logutil::info_throttled;
use cns_client::outbound::{CnsClientTunnel, MuxPool, MuxTunnel};
use cns_core::crypto::CuteBiCipher;
use cns_core::transport::{create_tcp_listener, tune_tcp_stream, BufferPool, ListenOptions};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

/// 客户端本地最大并发保护上限，避免系统应用突发高并发吃光 Android 内存
const CLIENT_MAX_CONCURRENCY: usize = 2048;

#[derive(Parser, Debug)]
#[command(
    name = "cns-client",
    author = "CuteBi Modernizers",
    version = env!("CARGO_PKG_VERSION"),
    about = "Ultra-high-performance, modern CuteBi Network Client (CLNC) in pure Rust"
)]
struct Args {
    /// Path to JSON client configuration file
    #[arg(short = 'c', long = "config", default_value = "client.json")]
    config: String,

    /// Switch process GID to prevent routing loop (e.g. 3004)
    #[arg(short = 'g', long = "gid")]
    gid: Option<u32>,

    /// Override transparent proxy listen port (e.g. 7750)
    #[arg(short = 't', long = "tproxy-port")]
    tproxy_port: Option<u16>,

    /// Save PID to file (compatibility with legacy root scripts)
    #[arg(short = 'p', long = "pid-file")]
    pid_file: Option<String>,

    /// 覆盖服务端地址（如 163.177.17.189:443 或 10.0.0.200:80）
    #[arg(short = 's', long = "server")]
    server: Option<String>,

    /// 覆盖出站模式：cns | cx | bd
    #[arg(long = "outbound-mode")]
    outbound_mode: Option<String>,

    /// 覆盖 eBPF cgroup v2 挂载路径（默认自动检测）
    #[arg(long = "cgroup-path")]
    cgroup_path: Option<std::path::PathBuf>,

    /// 覆盖百度专属白名单域名（如 wx.tenpay.com）
    #[arg(long = "bd-whitelist")]
    bd_whitelist: Option<String>,

    /// 不启动 SOCKS5（只要透明代理时省一个监听口）
    #[arg(long)]
    no_socks5: bool,

    /// 周期性打印统计（秒，0 = 关闭）
    ///
    /// 默认 30 s 而不是 0（关闭）：这一行汇总 SOCKS/TCP 计数与活跃会话数，
    /// 是故障分诊的主要依据（socks_tcp=0 且 tproxy=0 说明钩子没劫持到流量）。
    /// 30 s 的写入量对手机存储可以忽略（每行约 120 B，一天不到 350 KB）。
    #[arg(long, default_value_t = 30)]
    stats_interval: u64,
}

/// 全局运行统计
#[derive(Default)]
struct Stats {
    socks_tcp: AtomicU64,
    socks_udp: AtomicU64,
    tproxy_tcp: AtomicU64,
    rejected: AtomicU64,
    active: std::sync::atomic::AtomicU64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 默认 warn 级别，避免长时间运行把手机存储写满
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();

    // 高频明细日志的总开关，由模块脚本按 `config.ini` 的 `log='0'/'1'` 传入。
    //
    // 只认 "1"：任何其它值（含空、未设、"0"）都按简略处理。默认简略是对的 ——
    // 忘了配、脚本没传、手敲命令启动，都不该把手机存储写满。
    cns_client::logutil::set_detailed(
        std::env::var("CNS_LOG_DETAIL").map(|v| v.trim() == "1").unwrap_or(false),
    );

    let args = Args::parse();

    if let Some(ref pid_path) = args.pid_file {
        let pid = std::process::id();
        fs::write(pid_path, format!("{pid}\n"))
            .map_err(|e| anyhow::anyhow!("failed to write pid file {pid_path}: {e}"))?;
    }

    // 关键修复：配置错误必须终止启动。旧实现回落到默认配置，而默认的
    // cns_server 是 127.0.0.1:1254、口令为空 —— 手机会对着自己疯狂失败并静默断网。
    let mut config = match ClientConfig::from_file(&args.config) {
        Ok(cfg) => cfg,
        Err(e) => {
            error!("{e}");
            return Err(e);
        }
    };

    if let Some(srv) = args.server {
        config.cns_server = srv;
    }
    if let Some(m) = args.outbound_mode {
        config.outbound_mode = m;
    }
    if let Some(bw) = args.bd_whitelist {
        config.bd_whitelist = Some(bw);
    }

    if config.outbound_mode.eq_ignore_ascii_case("cns") && config.cns_password.is_empty() {
        warn!("cns_password is EMPTY — traffic is unobfuscated. Set a password.");
    }
    let cipher = Arc::new(CuteBiCipher::new(config.cns_password.as_bytes()));
    let config = Arc::new(config);
    let pool = BufferPool::with_cap(config.buffer_pool_cap);
    let stats = Arc::new(Stats::default());
    // TCP mux 会话池：所有 TCP 会话共享一条隧道。
    //
    // 只有 cns 模式启用 —— cx / bd 是逐请求的 HTTP 宏改写，一条连接的目标
    // 写死在首包里，换不了目标，无法复用。非 cns 模式仍走逐连接握手。
    let tcp_mux = Arc::new(MuxPool::new(Arc::clone(&config), Arc::clone(&cipher)));
    // TC 侧计数器：在 3c 段被填入。`None` = UDP 未接管（配置关闭或 TC 挂载失败）。
    let mut udp_stats: Option<Arc<cns_client::inbound::UdpBridgeStats>> = None;
    let semaphore = Arc::new(Semaphore::new(CLIENT_MAX_CONCURRENCY));
    let shutdown = Arc::new(Notify::new());

    info!(
        "cns-client {} -> {} (hijack=ebpf, tfo={})",
        env!("CARGO_PKG_VERSION"),
        config.cns_server,
        config.enable_tfo
    );

    // 启动时把决定行为的关键配置一次性打全。
    //
    // 为什么值得占几行：现场排查时最耗时的就是「确认真机上跑的到底是哪套参数」——
    // modes/*.json 与 config.ini 都会覆盖，模块脚本还会再传一遍 CLI 参数。
    // 不知道实际生效值时，任何判断都是猜。
    info!(
        "effective config: tproxy={}, socks5={}, gid={}, udp_tunnel={}, outbound_mode={}",
        config.tproxy_listen.as_deref().unwrap_or("-"),
        config.socks5_listen,
        config.gid.map(|g| g.to_string()).unwrap_or_else(|| "-".into()),
        config.enable_udp_tunnel,
        config.outbound_mode,
    );

    // ---- 1. 先把所有监听 socket 建好，之后才改 GID ----
    // BPF 程序按 GID 放行 cns-client 自己的出站连接；监听 socket 不参与该判据，
    // 但顺序保持一致仍有意义：GID 切换不可逆，越晚切影响面越小。
    let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    let socks5_addr = if args.no_socks5 || config.socks5_listen.is_empty() {
        None
    } else {
        match config.socks5_listen.parse::<SocketAddr>() {
            Ok(a) => Some(a),
            Err(e) => {
                anyhow::bail!("invalid socks5_listen '{}': {e}", config.socks5_listen);
            }
        }
    };

    let socks5_listener = match socks5_addr {
        Some(addr) => {
            let l = TcpListener::bind(addr)
                .await
                .map_err(|e| anyhow::anyhow!("bind SOCKS5 {addr}: {e}"))?;
            info!("SOCKS5 listening on {addr}");
            Some(l)
        }
        None => None,
    };

    // SOCKS5 UDP relay 端口与 TCP 监听端口一致（BND.PORT 语义要求）
    let udp_bind = if !config.socks5_udp_listen.is_empty() {
        config
            .socks5_udp_listen
            .parse::<SocketAddr>()
            .map_err(|e| anyhow::anyhow!("invalid socks5_udp_listen: {e}"))?
    } else {
        SocketAddr::new(
            socks5_addr.map(|a| a.ip()).unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            socks5_addr.map(|a| a.port()).unwrap_or(1080),
        )
    };

    let tproxy_port: Option<u16> = args.tproxy_port.or_else(|| {
        config.tproxy_listen.as_ref().and_then(|addr| {
            if let Some(idx) = addr.rfind(':') {
                addr[idx + 1..].parse::<u16>().ok()
            } else {
                addr.parse::<u16>().ok()
            }
        })
    });

    let mut tproxy_listeners: Vec<(TcpListener, u16)> = Vec::new();
    if let Some(port) = tproxy_port {
        for addr in [
            format!("0.0.0.0:{port}").parse::<SocketAddr>().unwrap(),
            format!("[::]:{port}").parse::<SocketAddr>().unwrap(),
        ] {
            let opts = ListenOptions {
                enable_tfo: config.enable_tfo,
                ipv6_only: addr.is_ipv6(),
                // transparent=true 的实测含义是「关掉 SO_REUSEPORT」：eBPF 把目标统一
                // 改写成本机监听端口后，若开 SO_REUSEPORT，两个实例会轮转分连接，
                // 表现为「一半网页打不开 / 偶发连不上」，且两边日志都正常。
                // 顺带尝试的 IP_TRANSPARENT 在非 root 下静默失败，无害。
                transparent: true,
                ..Default::default()
            };
            match create_tcp_listener(addr, opts) {
                Ok(l) => {
                    let bound = l.local_addr().unwrap_or(addr);
                    tproxy_listeners.push((l, port));
                    info!("TCP transparent proxy listening on {bound} ({})", addr);
                }
                Err(e) => {
                    // IPv4 是出厂配置的主路径：端口被占 / 权限不足 / 上一个实例没退干净时，
                    // eBPF 仍然会把流量导到这个没人监听的端口 —— 用户看到的是
                    // 「进程活着但全站断网」。这种情况必须终止启动，不能带病常驻。
                    if addr.is_ipv4() {
                        anyhow::bail!(
                            "failed to bind IPv4 TCP transparent proxy on {addr}: {e}\n\
                             eBPF 仍会把流量导到这里，拒绝带病启动。请检查端口占用\
                             （ss -lntp | grep {port}）或上一个实例是否残留。"
                        );
                    } else {
                        // IPv6 常被禁用，属可容忍降级
                        debug!("IPv6 TCP transparent proxy unavailable on {addr}: {e}");
                    }
                }
            }
        }
    }

    // 至少要有一个 TCP 透明代理监听真正起来了，否则后面的规则就是把人往黑洞里导
    if tproxy_port.is_some() && tproxy_listeners.is_empty() {
        anyhow::bail!(
            "没有任何 TCP 透明代理监听成功（port={}），拒绝带病启动",
            tproxy_port.unwrap()
        );
    }

    // ---- 2. 现在才切 GID（防回环白名单）----
    let target_gid = args.gid.or(config.gid);
    if let Some(gid) = target_gid {
        match apply_process_gid(gid) {
            Ok(()) => info!("process GID switched to {gid} (eBPF anti-loop whitelist)"),
            Err(e) => warn!("failed to set GID {gid}: {e}; please check the eBPF gid whitelist"),
        }
    } else {
        warn!(
            "未设置 gid：cns-client 自己的出站连接会被 connect4/connect6 抓回自己（回环）。 \
             请用 -g 3004 或在配置里写 gid"
        );
    }

    // ---- 3. 初始化 eBPF（唯一劫持路径，失败即终止）----
    //
    // UDP 中继端口 = TCP 端口 + 1。两者是不同 5 元组空间，分开只为日志好查。
    // 定义在块外是因为启动 UDP 中继时（3c 段）还要用。
    let udp_relay_port = tproxy_port.unwrap_or(7750).wrapping_add(1);
    let ebpf_mgr: Arc<EbpfManager> = {
        let user_override = args
            .cgroup_path
            .as_deref()
            .or_else(|| config.cgroup_path.as_deref().map(std::path::Path::new));
        let cgroup_dir = match EbpfManager::detect_cgroup_v2_path(user_override) {
            Ok(p) => p,
            Err(e) => {
                anyhow::bail!("failed to resolve cgroup v2 path for eBPF mode: {e}");
            }
        };
        let p = tproxy_port.unwrap_or(7750);
        let g = target_gid.unwrap_or(3004);
        // BPF 侧的「服务端直连放行」白名单必须拿到**全部**解析地址 + 服务端端口。
        // 只写一个地址时，多 A 记录的域名会有其余地址的隧道连接被自己劫持回
        // 本地监听端口 —— 成环，CPU 100%、握手永远超时、日志一行 error 都没有。
        // 端口同样必需：白名单是 IP+端口 全匹配，缺端口就没法构造判据。
        let (srv_ips, srv_port) =
            resolve_server_endpoint(&config.cns_server).map_err(|e| anyhow::anyhow!(e))?;
        let my_pid = std::process::id();
        match EbpfManager::load_and_attach(
            &cgroup_dir,
            p,
            udp_relay_port,
            g,
            my_pid,
            &srv_ips,
            srv_port,
            config.enable_udp_tunnel,
        ) {
            Ok(mgr) => {
                info!(
                    "eBPF mode initialized on {cgroup_dir:?} (udp_hijack={})",
                    mgr.udp_hijack_active()
                );
                Arc::new(mgr)
            }
            Err(e) => {
                anyhow::bail!("failed to initialize eBPF mode: {e}");
            }
        }
    };
    // ---- 3b. （心跳已移除）----
    //
    // UDP 改走 cgroup 钩子，它们用 `bpf_link` 挂载，进程退出时内核自动
    // 解绑 —— 不需要 TC 那套「心跳 + fail-open」的死手开关。
    //

    // ---- 3c. cgroup 无感 UDP 中继 ----
    //
    // 【这一块不能省】cgroup 的 connect/sendmsg 钩子把 App 的 UDP 目标改写
    // 成 `<token>:bridge_port`。若用户态没有监听那个端口，内核会回 ICMP
    // port unreachable —— 全机 UDP（含 DNS）直接失效。
    //
    // 所以「挂钩子」与「起 relay」必须原子：只要 udp_hijack_active 为真，
    // 就必须把 relay 拉起来；relay 起不来就立刻关掉 UDP 接管。
    if ebpf_mgr.udp_hijack_active() {
        let bridge_port = udp_relay_port;
        // 走 httpUDP 隧道：开一条 mux，回包从 channel 出来
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        // DNS 走独立 TCP 会话：:53 交给服务端的 DnsTcpOverUdp，
        // 用公网 DNS 查询（DNS 报文不含服务器身份，换掉语义不变）。
        let dns_cfg = if config.dns_upstream.trim().is_empty() {
            None
        } else {
            Some(DnsCfg {
                upstream: config.dns_upstream.trim().to_string(),
                // `config` 在此处已是 `Arc<ClientConfig>`，解一次即可。
                config: (*config).clone(),
                cipher: Arc::clone(&cipher),
            })
        };
        match MuxTunnel::open(&config, &cipher, Some(tx.clone())).await {
            Ok(tunnel) => match UdpBridge::bind(bridge_port, Arc::clone(&ebpf_mgr), tx, dns_cfg).await {
                Ok(bridge) => {
                    info!("UDP bridge listening on 0.0.0.0:{bridge_port} + [::]:{bridge_port}");
                    let bridge = Arc::new(bridge);
                    udp_stats = Some(bridge.stats());

                    // 隧道回包 → 发给 App
                    let b2 = Arc::clone(&bridge);
                    let mut rx = rx;
                    handles.push(tokio::spawn(async move {
                        while let Some(pkt) = rx.recv().await {
                            let _ = b2.deliver_from_tunnel(&pkt);
                        }
                    }));

                    // 收包主循环
                    let b3 = Arc::clone(&bridge);
                    handles.push(tokio::spawn(async move {
                        if let Err(e) = b3.run().await {
                            warn!("UDP bridge exited: {e}");
                        }
                    }));

                    let _ = tunnel;
                }
                Err(e) => {
                    // 【关键】bridge 起不来必须立刻关掉 UDP 接管，
                    // 否则 UDP 会被改写到没人听的端口 —— 比不挂更糟。
                    warn!("UDP bridge 绑定失败：{e}；立即关闭 UDP 接管");
                    ebpf_mgr.disable_udp_hijack();
                }
            },
            Err(e) => {
                warn!("UDP bridge 隧道建立失败：{e}；关闭 UDP 接管");
                ebpf_mgr.disable_udp_hijack();
            }
        }
    }

    // ---- 4. 启动各 inbound ----
    if let Some(listener) = socks5_listener {
        let sem = Arc::clone(&semaphore);
        let st = Arc::clone(&stats);
        let assoc = UdpAssociates::new();
        let shutdown = Arc::clone(&shutdown);
        let rt = Runtime {
            config: Arc::clone(&config),
            cipher: Arc::clone(&cipher),
            stats: Arc::clone(&st),
            pool: pool.clone(),
            tcp_mux: Arc::clone(&tcp_mux),
        };

        // UDP relay 独立任务：与 SOCKS5 共享 allowlist
        let relay_cfg = Arc::clone(&config);
        let relay_cipher = Arc::clone(&cipher);
        let relay_assoc = assoc.clone();
        handles.push(tokio::spawn(async move {
            if !relay_cfg.enable_udp_tunnel {
                info!("httpUDP tunnel disabled (enable_udp_tunnel=false)");
                return;
            }
            let relay = UdpRelay::new(relay_cfg, relay_cipher, udp_bind, relay_assoc);
            if let Err(e) = relay.run().await {
                warn!("SOCKS5 UDP relay exited: {e}");
            }
        }));

        handles
            .push(tokio::spawn(run_socks5_listener(listener, rt, sem, assoc, udp_bind, shutdown)));
    }

    for (listener, port) in tproxy_listeners {
        let sem = Arc::clone(&semaphore);
        let st = Arc::clone(&stats);
        let shutdown = Arc::clone(&shutdown);
        let rt = Runtime {
            config: Arc::clone(&config),
            cipher: Arc::clone(&cipher),
            stats: st,
            // 每个监听器共享同一个底层池（BufferPool 内部是 Arc）
            pool: pool.clone(),
            tcp_mux: Arc::clone(&tcp_mux),
        };
        handles.push(tokio::spawn(run_tproxy_listener(
            listener,
            port,
            Arc::clone(&ebpf_mgr),
            rt,
            sem,
            shutdown,
        )));
    }

    // ---- 4. 统计 ----
    //
    // 只保留 TCP 侧计数。这一行直接指向「链路断在哪一段」：
    //   socks_tcp=0 且 tproxy=0  → 钩子没劫持到任何流量
    //   tproxy>0 但 active=0     → 流量进了本地监听但隧道建不起来
    if args.stats_interval > 0 {
        let st = Arc::clone(&stats);
        let cfg = Arc::clone(&config);
        let shutdown = Arc::clone(&shutdown);
        let udp = udp_stats.clone();
        // 先把值取出来：`async move` 里再读 `args.xxx` 会把 `args` 整体捕获，
        // 后面 `args.pid_file` 就用不了了。
        let stats_interval = args.stats_interval;
        handles.push(tokio::spawn(async move {
            let every = Duration::from_secs(stats_interval.max(5));
            loop {
                if tokio::time::timeout(every, shutdown.notified()).await.is_ok() {
                    return;
                }
                info!(
                    "stats socks_tcp={} socks_udp={} tproxy={} rejected={} active={} | server={}",
                    st.socks_tcp.load(Ordering::Relaxed),
                    st.socks_udp.load(Ordering::Relaxed),
                    st.tproxy_tcp.load(Ordering::Relaxed),
                    st.rejected.load(Ordering::Relaxed),
                    st.active.load(Ordering::Relaxed),
                    cfg.cns_server
                );
                // UDP 侧单独一行。这一行直接指向「卡在哪一段」：
                //   to_tunnel=0                     → 钩子没改写任何包（或 relay 没收到）
                //   unknown_token>0                 → 包到了但查不到 token（key 或端口对不上）
                //   to_tunnel>0 且 to_app=0         → 上行通了但会话表没匹配上原始目标
                //   send_failed>0                   → 回包 sendmsg 失败（v6 多半是没开 TRANSPARENT）
                //   reply_sock_failed 恒为 0        → 回包已改为复用上行 socket，不再建 socket；
                //                                     字段保留只为脚本解析兼容
                if let Some(t) = &udp {
                    info!(
                        "stats udp_bridge to_tunnel={} to_app={} unknown_token={} no_pktinfo={} send_failed={} reply_sock_failed={}",
                        t.to_tunnel.load(Ordering::Relaxed),
                        t.to_app.load(Ordering::Relaxed),
                        t.unknown_token.load(Ordering::Relaxed),
                        t.no_pktinfo.load(Ordering::Relaxed),
                        t.send_failed.load(Ordering::Relaxed),
                        t.reply_sock_failed.load(Ordering::Relaxed),
                    );
                }
            }
        }));
    }

    // 模块脚本用的是 `kill`（SIGTERM），只处理 ctrl_c() 等于永远走不到下面的
    // drain/删 pid 逻辑，还会让 KSU/Magisk 每 2 秒补一次 kill -9。
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                if let Err(e) = res {
                    error!("signal handler error: {e}");
                }
            }
            _ = sigterm.recv() => info!("SIGTERM received"),
            _ = sighup.recv() => info!("SIGHUP received (no live reload, shutting down)"),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.ok();
    }

    info!("shutdown signal received, draining sessions...");
    shutdown.notify_waiters();
    // 留一点时间让在途会话收尾（半关闭会自行结束）
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    for h in handles {
        h.abort();
    }
    drop(ebpf_mgr);

    if let Some(ref pid_path) = args.pid_file {
        let _ = fs::remove_file(pid_path);
    }
    info!("cns-client stopped");
    Ok(())
}

use std::time::Duration;

async fn run_socks5_listener(
    listener: TcpListener,
    rt: Runtime,
    semaphore: Arc<Semaphore>,
    associates: UdpAssociates,
    udp_bind: SocketAddr,
    shutdown: Arc<Notify>,
) {
    loop {
        let accept = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown.notified() => return,
        };
        match accept {
            Ok((stream, peer_addr)) => {
                tune_tcp_stream(&stream);
                let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        rt.stats.rejected.fetch_add(1, Ordering::Relaxed);
                        warn!("client concurrency limit reached, dropping SOCKS5 from {peer_addr}");
                        drop(stream);
                        continue;
                    }
                };

                let session_rt = rt.clone();
                let assoc = associates.clone();
                rt.stats.active.fetch_add(1, Ordering::Relaxed);

                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = ActiveGuard(Arc::clone(&session_rt.stats));
                    handle_socks5(stream, peer_addr, session_rt, assoc, udp_bind).await;
                });
            }
            Err(e) => {
                error!("SOCKS5 accept error: {e}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

async fn handle_socks5(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    rt: Runtime,
    associates: UdpAssociates,
    udp_bind: SocketAddr,
) {
    match Socks5Handshake::handle(&mut stream).await {
        Ok(Socks5Command::Connect { target }) => {
            rt.stats.socks_tcp.fetch_add(1, Ordering::Relaxed);
            let logged = target.clone();
            if let Err(e) =
                proxy_tcp_session(stream, target, &rt, Vec::new()).await
            {
                debug!("SOCKS5 CONNECT {logged} ended: {e}");
            }
        }
        Ok(Socks5Command::UdpAssociate { client_udp }) => {
            // 登记来源：UDP relay 只接受已登记地址的数据报。
            // 判定按 IP —— App 的 UDP 源端口与 TCP 控制端口必然不同。
            let src = client_udp.unwrap_or(peer_addr);
            register_associate(&associates, src);
            register_associate(&associates, peer_addr);
            rt.stats.socks_udp.fetch_add(1, Ordering::Relaxed);
            debug!("SOCKS5 UDP ASSOCIATE registered for {} (relay {udp_bind})", src.ip());

            // 保持控制连接打开：SOCKS5 语义是「控制连接关闭即解除关联」。
            // 不解除的话这个 IP 会被永久放行，等于留了一个开放 UDP 转发口子。
            let mut sink = [0u8; 64];
            loop {
                if stream.read(&mut sink).await.unwrap_or(0) == 0 {
                    break;
                }
            }
            associates.revoke(peer_addr);
            associates.revoke(src);
            debug!("SOCKS5 UDP ASSOCIATE ended, revoked {}", src.ip());
        }
        Err(e) => {
            debug!("SOCKS5 handshake error from {peer_addr}: {e}");
            // 明确回一个失败再关闭，别让客户端猜
            let _ = timeout(
                Duration::from_millis(500),
                stream.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]),
            )
            .await;
        }
    }
}

/// 解析 `cns_server`，返回 **(全部解析地址, 服务端端口)**，
/// 供 BPF 的「服务端直连放行」白名单使用。
///
/// 端口必须一起返回：白名单是「IP + 端口全匹配」，只给 IP 不知道端口就只能
/// 退化成「该 IP 任意端口直连」—— 免流场景下服务端上其他服务（面板、SSH、
/// 其他代理口）会以真实 IP 直连出去。
///
/// 为什么必须返回全量而不是「挑一个」：
/// * 一个域名可以解析出十几个 A/AAAA 记录（CDN、双栈、多线机房都这样）；
/// * 只登记第一个地址时，连到其余地址的隧道连接会被自己的 connect4/connect6
///   抓回本地监听端口 —— 成环，表现为 CPU 100% + 握手永远超时 + 日志无 error；
/// * 而且成环是**间歇性**的（DNS 轮转决定这次连到哪个地址），最难归因的那类故障。
///
/// 为什么必须硬失败：
/// 端口解析失败若静默退化成 0，判据被整个跳过；解析结果为空则白名单为空，
/// 等于完全没有防自连判据。两种情况都宁可启动失败，也不要跑起来后成环。
///
/// 支持 `host:port`、`[v6]:port`、裸 IPv6+端口（`2a10::1b4:13872`）三种写法，
/// 解析交给 `cns_core::net_addr::parse_endpoint`，与出站拨号用的是同一套规则。
fn resolve_server_endpoint(cns_server: &str) -> Result<(Vec<IpAddr>, u16), String> {
    let ep = cns_core::net_addr::parse_endpoint(cns_server, 0)
        .map_err(|e| format!("无法从 cns_server '{cns_server}' 解析出端口: {e}"))?;
    if ep.port == 0 {
        return Err(format!(
            "cns_server '{cns_server}' 未指定端口；eBPF 模式必须显式写出服务端端口\
             （例如 [2001:db8:1:13::1b4]:13872），否则无法构造隧道连接"
        ));
    }
    let port = ep.port;

    // 字面 IP：直接用，不走 getaddrinfo（避免 DNS 故障时自连白名单也挂掉）
    if let Ok(ip) = ep.host.parse::<IpAddr>() {
        return Ok((vec![normalize_v4_mapped(ip)], port));
    }

    use std::net::ToSocketAddrs;
    let addrs: Vec<SocketAddr> = (ep.host.as_str(), ep.port)
        .to_socket_addrs()
        .map_err(|e| format!("无法解析服务端域名 '{}': {e}", ep.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("服务端域名 '{}' 没有任何解析结果", ep.host));
    }

    // 去重：同一个地址可能同时由 A 与 AAAA 给出（如 v4-mapped 情形）
    let mut ips: Vec<IpAddr> = addrs.iter().map(|a| normalize_v4_mapped(a.ip())).collect();
    ips.sort();
    ips.dedup();
    if ips.len() > 1 {
        info!(
            "cns_server 域名 {} 解析出 {} 个地址，全部写入内核直连白名单：{}",
            ep.host,
            ips.len(),
            ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
        );
    }
    Ok((ips, port))
}

/// 把 `::ffff:a.b.c.d` 形态归一成 `IpAddr::V4`。
///
/// 归一必须在**进入白名单之前**做：BPF 表里 family 是判据的一部分，登记
/// `family=10 的 ::ffff:1.2.3.4` 而实际套接字是 AF_INET 时，查表永远 miss。
fn normalize_v4_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

async fn run_tproxy_listener(
    listener: TcpListener,
    listen_port: u16,
    ebpf_mgr: Arc<EbpfManager>,
    rt: Runtime,
    semaphore: Arc<Semaphore>,
    shutdown: Arc<Notify>,
) {
    loop {
        let accept = tokio::select! {
            res = listener.accept() => res,
            _ = shutdown.notified() => return,
        };
        match accept {
            Ok((stream, peer_addr)) => {
                tune_tcp_stream(&stream);
                let permit = match Arc::clone(&semaphore).try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        rt.stats.rejected.fetch_add(1, Ordering::Relaxed);
                        warn!("client concurrency limit reached, dropping tproxy from {peer_addr}");
                        drop(stream);
                        continue;
                    }
                };

                let session_rt = rt.clone();
                let session_ebpf = Arc::clone(&ebpf_mgr);
                rt.stats.active.fetch_add(1, Ordering::Relaxed);

                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = ActiveGuard(Arc::clone(&session_rt.stats));
                    match get_original_dst_with_ebpf(&stream, listen_port, Some(&session_ebpf)) {
                        Ok(target_addr) => {
                            // ⑨ TCP 透明代理收到连接 = connect4/6 钩子确实劫持到了。
                            // 没有这一行时，「HTTP/HTTPS 全 000」无法区分是钩子没
                            // 劫持（连接根本没来）还是劫持了但出站失败。
                            info_throttled(
                                "tproxy-accept",
                                1000,
                                || format!("tproxy accept {peer_addr} -> {target_addr}"),
                            );
                            session_rt.stats.tproxy_tcp.fetch_add(1, Ordering::Relaxed);

                            // 预读首包并嗅探真实域名（TLS SNI 或 HTTP Host），解决 CDN 节点漂移与多域名 IP 冲突
                            let mut stream = stream;
                            let peek_buf = match cns_core::sniff::read_peek_bounded(
                                &mut stream,
                                cns_core::sniff::PEEK_LIMIT,
                                cns_core::sniff::PEEK_TIMEOUT,
                            )
                            .await
                            {
                                Ok(buf) => buf,
                                Err(e) => {
                                    // 预读失败 = 这条连接直接放弃，属故障路径，
                                    // 简略模式下也要可见。
                                    cns_client::logutil::warn_throttled(
                                        "tproxy-peek-err",
                                        1000,
                                        || format!(
                                            "tproxy peek read FAILED from {peer_addr} -> {target_addr}: {e}"
                                        ),
                                    );
                                    return;
                                }
                            };

                            let sniff_res = cns_core::sniff::Sniffer::sniff(&peek_buf);
                            let target = match sniff_res {
                                cns_core::sniff::SniffResult::Tls { sni } => {
                                    if sni.parse::<std::net::Ipv6Addr>().is_ok() {
                                        format!("[{}]:{}", sni, target_addr.port())
                                    } else {
                                        format!("{}:{}", sni, target_addr.port())
                                    }
                                }
                                cns_core::sniff::SniffResult::Http { host, .. } => {
                                    cns_core::net_addr::parse_endpoint(&host, target_addr.port())
                                        .map(|ep| ep.display())
                                        .unwrap_or_else(|_| {
                                            if host.contains(':') && !host.ends_with(']') {
                                                host
                                            } else {
                                                format!("{}:{}", host, target_addr.port())
                                            }
                                        })
                                }
                                cns_core::sniff::SniffResult::Unknown => {
                                    cns_core::net_addr::canonicalize_addr(target_addr).to_string()
                                }
                            };

                            let logged = target.clone();
                            if let Err(e) =
                                proxy_tcp_session(stream, target, &session_rt, peek_buf).await
                            {
                                // 会话异常结束（隧道中途失败）属故障，简略模式保留。
                                cns_client::logutil::warn_throttled(
                                    "tproxy-ended",
                                    1000,
                                    || format!("tproxy {logged} ended: {e}"),
                                );
                            }
                        }
                        Err(e) => {
                            // 环路/非劫持连接：直接拒绝，绝不转发给自己。
                            // 这条以前是 debug，于是「所有 TCP 连接被拒绝」时
                            // 日志一片空白 —— 它是 connect4/6 判据失效的唯一症状。
                            //
                            // 用 warn：这是「钩子没挂上/判据失效」的**唯一**症状，
                            // 简略模式（log='0'）必须保留它，否则该故障彻底静默。
                            cns_client::logutil::warn_throttled(
                                "tproxy-no-origdst",
                                1000,
                                || format!("no original dst for {peer_addr}: {e}"),
                            );
                        }
                    }
                });
            }
            Err(e) => {
                error!("TProxy accept error: {e}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// 一条本地 TCP 会话的统一出口：cns 模式走 mux 隧道，其余走逐连接握手。
///
/// # 为什么在这里分流而不是在各 inbound 里
///
/// tproxy 与 SOCKS5 两条入站都要做同样的判断，散在两处就会出现「一条改了
/// 另一条忘了」。分流的唯一判据是 `outbound_mode`：`cx` / `bd` 的目标地址
/// 写死在每连接的 HTTP 宏首包里，无法复用同一条隧道。
async fn proxy_tcp_session<S>(
    local_stream: S,
    target: String,
    rt: &Runtime,
    client_prefill: Vec<u8>,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
{
    if rt.config.outbound_mode.eq_ignore_ascii_case("cns") {
        return rt
            .tcp_mux
            .proxy_tcp(local_stream, &target, rt.config.timeout(), &rt.pool, client_prefill)
            .await;
    }
    CnsClientTunnel::handle_tcp_proxy_with_prefill(
        local_stream,
        target,
        (*rt.config).clone(),
        (*rt.cipher).clone(),
        rt.pool.clone(),
        client_prefill,
    )
    .await
}

/// 每个入站会话共享的运行时上下文（避免 handler 参数爆炸）
#[derive(Clone)]
struct Runtime {
    config: Arc<ClientConfig>,
    cipher: Arc<CuteBiCipher>,
    stats: Arc<Stats>,
    pool: BufferPool,
    /// TCP 侧的 mux 会话池（共享一条隧道，只有 cns 模式有效）
    tcp_mux: Arc<MuxPool>,
}

/// 活跃会话计数守卫（持有 Arc 克隆，避免与闭包内的其它使用冲突）
struct ActiveGuard(Arc<Stats>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_server_ips_v4() {
        let (ips, port) = resolve_server_endpoint("1.2.3.4:1254").unwrap();
        assert_eq!(ips, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
        assert_eq!(port, 1254);
    }

    #[test]
    fn test_resolve_server_ips_v6_bracketed() {
        let (ips, port) = resolve_server_endpoint("[2001:db8:1:13::1b4]:13872").unwrap();
        assert_eq!(ips, vec!["2001:db8:1:13::1b4".parse::<IpAddr>().unwrap()]);
        assert_eq!(port, 13872, "服务端端口必须原样带出来，白名单要按 IP+端口匹配");
    }

    #[test]
    fn test_resolve_server_ips_v6_bare() {
        let (ips, port) = resolve_server_endpoint("2001:db8:1:13::1b4:13872").unwrap();
        assert_eq!(ips, vec!["2001:db8:1:13::1b4".parse::<IpAddr>().unwrap()]);
        assert_eq!(port, 13872);
    }

    /// 缺少端口必须硬失败：端口成 0 时判据整个失效，宁可启动不起来
    #[test]
    fn test_resolve_server_ips_requires_port() {
        assert!(resolve_server_endpoint("1.2.3.4").is_err());
        assert!(resolve_server_endpoint("[2001:db8:1:13::1b4]").is_err());
    }

    /// `::ffff:a.b.c.d` 字面量必须归一成 v4。
    /// 否则白名单里登记的是 family=10 记录，而实际套接字是 AF_INET，判据永不命中。
    #[test]
    fn test_resolve_server_ips_v4_mapped_normalized() {
        let (ips, port) = resolve_server_endpoint("[::ffff:1.2.3.4]:1254").unwrap();
        assert_eq!(ips, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
        assert_eq!(port, 1254);
    }
}
