//! cgroup 无感 UDP 中继。
//!
//! # 这条路径与 SOCKS5 UDP relay 的关系
//!
//! 两条路**完全独立**，不共用代码：
//!
//! | | SOCKS5 UDP relay | 本模块（cgroup bridge） |
//! |---|---|---|
//! | 触发方式 | App 主动做 UDP ASSOCIATE | 内核 cgroup 钩子改写目标 |
//! | 包格式 | 带 SOCKS5 UDP 请求头 | **裸 UDP 载荷** |
//! | 目标来源 | 包头的 ATYP 字段 | `IP_PKTINFO` 读出 token + 查表 |
//! | 监听地址 | `socks5_udp_listen` | `0.0.0.0:bridge_port`（**v4-only**） |
//!
//! # 数据流（上行）
//!
//! ```text
//! App connect()/sendto()
//!   → cgroup connect4/6：把目标改成 token:BRIDGE_PORT，原始目标写表
//!   → 包发往 token 地址（127.128/9 或 fd7a::/64），内核按本机地址投递
//!   → 本模块 recvmsg，IP_PKTINFO 读出 token
//!   → 查内核表得原始目标 → 走 httpUDP 隧道
//! ```
//!
//! # 数据流（下行）
//!
//! ```text
//! 隧道回包（peer = 原始目标）
//!   → 本模块按 (原始目标) 找回 App 会话
//!   → 用 IP_TRANSPARENT 建 socket，bind 到原始目标地址和端口
//!   → sendto(App)，源地址天然就是原始目标 ✓
//! ```
//!
//! # 【为什么下行不用 eBPF 还原】
//!
//! bpf2socks 的做法：`IP_TRANSPARENT` + `IP_FREEBIND` 让非本机地址也能
//! `bind`，`sendto` 出去的包源地址就是那个地址。这比「伪造源地址再让内核
//! 改回来」少一整套机制。
//!
//! 之前走过弯路：在**双栈** socket（`AF_INET6` + `V6ONLY=0`）上用
//! `IP_PKTINFO` 伪造 v4 源地址，`sendmsg` 返回成功但内核**静默丢包**。
//! 实测三组对照：
//!
//! | socket | 手段 | 结果 |
//! |---|---|---|
//! | `AF_INET` | `IP_PKTINFO` + `IP_TRANSPARENT` | ✓ |
//! | `AF_INET6` 双栈 | `IP_PKTINFO` | ✗ 静默丢 |
//! | `AF_INET6` 双栈 | `IPV6_PKTINFO` + `::ffff:a.b.c.d` | ✓ |
//!
//! 本模块按族分开建 socket，v4 走 `AF_INET`，v6 走 `AF_INET6`，各自
//! 用自己的 pktinfo —— 这是唯一稳的组合。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cns_core::protocol::UdpPacket;
use cns_ebpf::EbpfManager;
use cns_ebpf_common::{is_token_addr_v4, is_token_addr_v6};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

/// 会话空闲多久后回收。DNS 这类短查询不会占着表不放。
const SESSION_TTL: Duration = Duration::from_secs(180);

/// 多久扫一次过期会话。
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// 回包 socket 的空闲回收时间。比会话 TTL 短一点，避免 fd 占满。
const REPLY_SOCK_TTL: Duration = Duration::from_secs(90);

/// 计数器。
#[derive(Debug, Default)]
pub struct UdpBridgeStats {
    /// 上行：从 App 收到并成功送进隧道的包
    pub to_tunnel: AtomicU64,
    /// 下行：从隧道收到并成功投给 App 的包
    pub to_app: AtomicU64,
    /// token 查表失败（通常是 LRU 淘汰或进程重启后的残留 socket）
    pub unknown_token: AtomicU64,
    /// `recvmsg` 没带 `IP_PKTINFO`
    pub no_pktinfo: AtomicU64,
    /// 发送失败
    pub send_failed: AtomicU64,
    /// 回包 socket 创建失败
    pub reply_sock_failed: AtomicU64,
}

impl UdpBridgeStats {
    fn snapshot(&self) -> String {
        format!(
            "to_tunnel={} to_app={} unknown_token={} no_pktinfo={} send_failed={} reply_sock_failed={}",
            self.to_tunnel.load(Ordering::Relaxed),
            self.to_app.load(Ordering::Relaxed),
            self.unknown_token.load(Ordering::Relaxed),
            self.no_pktinfo.load(Ordering::Relaxed),
            self.send_failed.load(Ordering::Relaxed),
            self.reply_sock_failed.load(Ordering::Relaxed),
        )
    }
}

/// `token` → App 地址 + 原始目标。
#[derive(Clone, Copy)]
struct Session {
    app: SocketAddr,
    target: SocketAddr,
    last: Instant,
}

/// 会话表。用 token 作 key，因为上行查表时手上只有 token。
#[derive(Default)]
struct SessionTable {
    inner: Mutex<HashMap<[u8; 16], Session>>,
}

impl SessionTable {
    fn bind(&self, token: [u8; 16], app: SocketAddr, target: SocketAddr) {
        if let Ok(mut m) = self.inner.lock() {
            m.insert(
                token,
                Session {
                    app,
                    target,
                    last: Instant::now(),
                },
            );
        }
    }

    fn app_of(&self, token: &[u8; 16]) -> Option<SocketAddr> {
        self.inner.lock().ok()?.get(token).map(|s| s.app)
    }

    /// 按原始目标反查所有指向它的会话。
    ///
    /// 【必须返回全部】多个 App 查同一个 DNS 时，回包要每个 App 都投到。
    /// 早期实现只返回第一个，其余 App 永远解析失败且无日志。
    fn sessions_for_target(&self, target: SocketAddr) -> Vec<([u8; 16], SocketAddr)> {
        let Ok(m) = self.inner.lock() else {
            return Vec::new();
        };
        m.iter()
            .filter(|(_, s)| s.target == target)
            .map(|(t, s)| (*t, s.app))
            .collect()
    }

    fn evict_older_than(&self, age: Duration) -> usize {
        let Ok(mut m) = self.inner.lock() else {
            return 0;
        };
        let before = m.len();
        let now = Instant::now();
        m.retain(|_, s| now.duration_since(s.last) < age);
        before - m.len()
    }
}

/// 回包 socket 池：按「原始目标地址」复用。
///
/// 每个原始目标一个 socket，`bind` 到它的地址和端口。DNS 这类场景
/// 只有几个目标，池子很小；但每个回包都能拿到正确源地址。
struct ReplySockets {
    inner: Mutex<HashMap<SocketAddr, (Arc<OwnedFd>, Instant)>>,
}

impl ReplySockets {
    fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn get_or_create(&self, target: SocketAddr) -> io::Result<Arc<OwnedFd>> {
        if let Ok(m) = self.inner.lock() {
            if let Some((fd, _)) = m.get(&target) {
                return Ok(Arc::clone(fd));
            }
        }
        let fd = Arc::new(create_reply_socket(target)?);
        if let Ok(mut m) = self.inner.lock() {
            m.insert(target, (Arc::clone(&fd), Instant::now()));
        }
        Ok(fd)
    }

    fn evict_older_than(&self, age: Duration) {
        let Ok(mut m) = self.inner.lock() else {
            return;
        };
        let now = Instant::now();
        m.retain(|_, (_, t)| now.duration_since(*t) < age);
    }
}

/// 建一个能伪造源地址的 socket 并 `bind` 到 `target`。
///
/// # 关键选项
///
/// * `IP_TRANSPARENT` / `IPV6_TRANSPARENT` —— 允许 bind 非本机地址
/// * `IP_FREEBIND` / `IPV6_FREEBIND` —— 地址尚未配置也允许 bind
/// * `SO_REUSEADDR` —— 多个目标共用同一端口时不打架
///
/// 两个族分开建：v4 用 `AF_INET`，v6 用 `AF_INET6` + `V6ONLY=1`。
/// **不能用一个双栈 socket 兼顾**，理由见模块文档的对照表。
fn create_reply_socket(target: SocketAddr) -> io::Result<OwnedFd> {
    match target.ip() {
        IpAddr::V4(v4) => {
            // SAFETY: 标准 socket 创建；所有 setsockopt 参数指向有效栈变量。
            unsafe {
                let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let owned = OwnedFd::from_raw_fd(fd);
                let one: libc::c_int = 1;
                set_opt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, one)?;
                set_opt(fd, libc::IPPROTO_IP, libc::IP_TRANSPARENT, one)?;
                // IP_FREEBIND 在部分内核上不存在，失败不致命。
                let _ = set_opt_raw(fd, libc::IPPROTO_IP, libc::IP_FREEBIND, one);

                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_port = target.port().to_be();
                sa.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.octets()),
                };
                let rc = libc::bind(
                    fd,
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                );
                if rc != 0 {
                    let e = io::Error::last_os_error();
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        format!("bind {target} 失败（IP_TRANSPARENT 是否生效？）：{e}"),
                    ));
                }
                set_nonblocking(fd)?;
                Ok(owned)
            }
        }
        IpAddr::V6(v6) => {
            // SAFETY: 同上。
            unsafe {
                let fd = libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let owned = OwnedFd::from_raw_fd(fd);
                let one: libc::c_int = 1;
                // 【v6 侧必须显式 V6ONLY=1】否则这个 socket 会收 v4 包，
                // 而 v4 包在 v6 socket 上绑定了非本机地址时会 bind 失败。
                set_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, one)?;
                set_opt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, one)?;
                set_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT, one)?;
                let _ = set_opt_raw(fd, libc::IPPROTO_IPV6, libc::IPV6_FREEBIND, one);

                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_port = target.port().to_be();
                sa.sin6_addr = libc::in6_addr {
                    s6_addr: v6.octets(),
                };
                let rc = libc::bind(
                    fd,
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                );
                if rc != 0 {
                    let e = io::Error::last_os_error();
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        format!("bind [{target}] 失败（IPV6_TRANSPARENT 是否生效？）：{e}"),
                    ));
                }
                set_nonblocking(fd)?;
                Ok(owned)
            }
        }
    }
}

/// `setsockopt`，失败转 `io::Error`。
///
/// # SAFETY
/// `fd` 必须有效；`value` 是 `c_int`，大小固定。
unsafe fn set_opt(fd: RawFd, level: i32, name: i32, value: libc::c_int) -> io::Result<()> {
    let rc = libc::setsockopt(
        fd,
        level,
        name,
        &value as *const libc::c_int as *const libc::c_void,
        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
    );
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 同 [`set_opt`]，但返回裸 int（给「失败可接受」的选项用）。
unsafe fn set_opt_raw(fd: RawFd, level: i32, name: i32, value: libc::c_int) -> i32 {
    libc::setsockopt(
        fd,
        level,
        name,
        &value as *const libc::c_int as *const libc::c_void,
        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
    )
}

unsafe fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = libc::fcntl(fd, libc::F_GETFL);
    if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 中继本体。
pub struct UdpBridge {
    /// 上行收包 socket：`0.0.0.0:bridge_port`，v4 only。
    ///
    /// 【为什么 v4-only】token 有 v4 与 v6 两段，但 v6 token 会被内核当作
    /// 「发往本机」直接投递到 v6 socket。这里用两个 socket 分别收，比一个
    /// 双栈 socket 稳 —— 双栈 socket 上没有可靠的源地址伪造手段（见模块文档）。
    up4: OwnedFd,
    up6: OwnedFd,
    bridge_port: u16,
    ebpf: Arc<EbpfManager>,
    sessions: SessionTable,
    replies: ReplySockets,
    tunnel_tx: mpsc::UnboundedSender<UdpPacket>,
    stats: Arc<UdpBridgeStats>,
}

impl UdpBridge {
    /// 创建中继。
    ///
    /// `bridge_port` 必须与内核侧 `CFG_UDP_PORT` 一致 —— 否则 cgroup 把目标
    /// 改到一个没人监听的端口，UDP 全部静默丢弃。
    pub async fn bind(
        bridge_port: u16,
        ebpf: Arc<EbpfManager>,
        tunnel_tx: mpsc::UnboundedSender<UdpPacket>,
    ) -> io::Result<Self> {
        // v6 token 段需要一条 local 路由，否则内核不会把它当成「本机地址」，
        // 改写完的包在路由决策阶段就被丢掉。v4 的 127.128/9 落在 127/8 内，
        // 内核对该段有 loopback 特判，不需要额外配置。
        ensure_token_v6_route();

        let up4 = bind_upstream(bridge_port, false)?;
        let up6 = bind_upstream(bridge_port, true)?;

        Ok(Self {
            up4,
            up6,
            bridge_port,
            ebpf,
            sessions: SessionTable::default(),
            replies: ReplySockets::new(),
            tunnel_tx,
            stats: Arc::new(UdpBridgeStats::default()),
        })
    }

    pub fn stats(&self) -> Arc<UdpBridgeStats> {
        Arc::clone(&self.stats)
    }

    /// 打印一行统计。由 main 的 stats 任务调用。
    pub fn log_stats(&self) {
        info!("stats udp_bridge {}", self.stats.snapshot());
    }

    /// 主循环：收 App 发来的包，还原目标，送进隧道。
    pub async fn run(self: Arc<Self>) -> io::Result<()> {
        let mut buf = vec![0u8; 65535];
        let mut cbuf = [0u8; 128];

        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = sweep.tick() => {
                    let n = self.sessions.evict_older_than(SESSION_TTL);
                    if n > 0 {
                        debug!("udp_bridge 回收 {n} 个过期会话");
                    }
                    self.replies.evict_older_than(REPLY_SOCK_TTL);
                }
                // 用 `poll_fn` 把两个 fd 一起等，避免开两个任务抢同一份状态。
                got = recv_any(self.up4.as_raw_fd(), self.up6.as_raw_fd(), &mut buf, &mut cbuf) => {
                    let (n, token, is_v4, src) = match got {
                        Ok(v) => v,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(e) => {
                            if e.to_string().contains("IP_PKTINFO") {
                                self.stats.no_pktinfo.fetch_add(1, Ordering::Relaxed);
                            }
                            debug!("udp_bridge recv error: {e}");
                            continue;
                        }
                    };
                    let data = buf[..n].to_vec();
                    let me = Arc::clone(&self);
                    tokio::spawn(async move {
                        if let Err(e) = me.forward_one(&token, is_v4, src, &data).await {
                            debug!("udp_bridge forward dropped: {e}");
                        }
                    });
                }
            }
        }
    }

    /// 处理单个包：token → 原始目标 → 送隧道。
    async fn forward_one(
        &self,
        token: &[u8; 16],
        is_v4: bool,
        src: SocketAddr,
        data: &[u8],
    ) -> io::Result<()> {
        // token 必须在对应前缀内，否则是正常流量（如发给 127.0.0.1 的包）。
        let in_prefix = if is_v4 {
            is_token_addr_v4(u32::from_ne_bytes([token[0], token[1], token[2], token[3]]))
        } else {
            is_token_addr_v6(token)
        };
        if !in_prefix {
            self.stats.unknown_token.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let Some(target) = self.resolve_target(token, is_v4) else {
            self.stats.unknown_token.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };

        self.sessions.bind(*token, src, target);

        let pkt = UdpPacket {
            peer: target,
            payload: bytes::Bytes::copy_from_slice(data),
        };
        match self.tunnel_tx.send(pkt) {
            Ok(_) => {
                self.stats.to_tunnel.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.stats.send_failed.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::other(format!("隧道发送失败：{e}")))
            }
        }
    }

    /// 查内核 token 表：token → 原始目标。
    fn resolve_target(&self, token: &[u8; 16], is_v4: bool) -> Option<SocketAddr> {
        let v = self
            .ebpf
            .lookup_udp_token(token, is_v4, self.bridge_port)
            .ok()?;
        if v.port == 0 {
            return None;
        }
        let port = u16::from_be(v.port);
        if is_v4 || v.family == cns_ebpf_common::AF_INET {
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(v.addr[0], v.addr[1], v.addr[2], v.addr[3])),
                port,
            ))
        } else {
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(v.addr)), port))
        }
    }

    /// 隧道回包 → 投给 App。
    pub fn deliver_from_tunnel(&self, pkt: &UdpPacket) -> io::Result<()> {
        let targets = self.sessions.sessions_for_target(pkt.peer);
        if targets.is_empty() {
            return Ok(());
        }
        let mut first_err = None;
        for (_token, app) in targets {
            match self.send_to_app(pkt.peer, app, &pkt.payload) {
                Ok(()) => {
                    self.stats.to_app.fetch_add(1, Ordering::Relaxed);
                }
                Err(e) => {
                    self.stats.send_failed.fetch_add(1, Ordering::Relaxed);
                    first_err.get_or_insert(e);
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// 用「绑到原始目标地址」的 socket 把回包发给 App。
    ///
    /// 源地址天然就是 `pkt.peer`，不需要任何伪造技巧，也不需要内核帮忙还原。
    fn send_to_app(&self, target: SocketAddr, app: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let fd = match self.replies.get_or_create(target) {
            Ok(fd) => fd,
            Err(e) => {
                self.stats.reply_sock_failed.fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };
        send_udp(fd.as_raw_fd(), app, payload)
    }
}

/// 用普通 `sendto` 发一个 UDP 包（源地址由 socket 的 bind 决定）。
fn send_udp(fd: RawFd, dst: SocketAddr, payload: &[u8]) -> io::Result<()> {
    match dst {
        SocketAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            // SAFETY: `fd` 有效；`sa` 与 `payload` 都是有效栈/堆内存。
            let n = unsafe {
                libc::sendto(
                    fd,
                    payload.as_ptr() as *const libc::c_void,
                    payload.len(),
                    0,
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        SocketAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            // SAFETY: 同上。
            let n = unsafe {
                libc::sendto(
                    fd,
                    payload.as_ptr() as *const libc::c_void,
                    payload.len(),
                    0,
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }
}

/// 建上行收包 socket。
///
/// `v6 = false` 绑 `0.0.0.0:port`（收 v4 token），
/// `v6 = true`  绑 `[::]:port` 且 `V6ONLY=1`（只收 v6 token）。
fn bind_upstream(port: u16, v6: bool) -> io::Result<OwnedFd> {
    // SAFETY: 标准 socket 创建。
    unsafe {
        let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
        let fd = libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let one: libc::c_int = 1;
        set_opt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, one)?;
        // 开 PKTINFO：否则拿不到「包原本要发去哪」，也就解不出 token。
        if v6 {
            set_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, one)?;
            set_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, one)?;
            let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = port.to_be();
            let rc = libc::bind(
                fd,
                &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            set_opt(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, one)?;
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = port.to_be();
            let rc = libc::bind(
                fd,
                &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        set_nonblocking(fd)?;
        Ok(owned)
    }
}

/// 同时等两个 fd 可读，返回第一个读到的包。
///
/// 用 `poll` 而不是 `tokio::io::unix::AsyncFd`：两个 fd 共用一份缓冲区与
/// 会话表，放一个任务里更简单，也不会出现两个任务抢锁。
async fn recv_any(
    fd4: RawFd,
    fd6: RawFd,
    buf: &mut [u8],
    cbuf: &mut [u8],
) -> io::Result<(usize, [u8; 16], bool, SocketAddr)> {
    loop {
        // 先非阻塞试两个 fd，有数据就直接返回（省一次 poll）。
        if let Some(r) = try_recv(fd4, buf, cbuf, true)? {
            return Ok(r);
        }
        if let Some(r) = try_recv(fd6, buf, cbuf, false)? {
            return Ok(r);
        }
        // 都没有数据，让出执行权再试。
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// 从某个 fd 收一个包；无数据返回 `Ok(None)`。
fn try_recv(
    fd: RawFd,
    buf: &mut [u8],
    cbuf: &mut [u8],
    expect_v4: bool,
) -> io::Result<Option<(usize, [u8; 16], bool, SocketAddr)>> {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut ss as *mut libc::sockaddr_storage as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cbuf.len() as _;

    // SAFETY: `msg` 的所有指针都指向本函数栈上/参数里的有效缓冲区。
    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        return Err(e);
    }

    let mut daddr = [0u8; 16];
    let mut seen = false;
    // SAFETY: `msg` 由 recvmsg 填充；CMSG_FIRSTHDR/NXTHDR 保证指针在
    // msg_control 缓冲区内。
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            match ((*cmsg).cmsg_level, (*cmsg).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let pi = libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo;
                    let a = (*pi).ipi_addr.s_addr.to_ne_bytes();
                    daddr = [0u8; 16];
                    daddr[..4].copy_from_slice(&a);
                    seen = true;
                    break;
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let pi = libc::CMSG_DATA(cmsg) as *const libc::in6_pktinfo;
                    let a = (*pi).ipi6_addr.s6_addr;
                    // v4-mapped 形式（`::ffff:a.b.c.d`）要剥回 v4。
                    if is_v4_mapped(&a) {
                        daddr = [0u8; 16];
                        daddr[..4].copy_from_slice(&a[12..16]);
                    } else {
                        daddr = a;
                    }
                    seen = true;
                    break;
                }
                _ => {}
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if !seen {
        return Err(io::Error::other("recvmsg 没有 IP_PKTINFO（setsockopt 未生效？）"));
    }

    let is_v4 = expect_v4;
    // SAFETY: `ss` 由 recvmsg 按 `msg.msg_namelen` 填充，family 字段可信。
    let src = unsafe {
        if ss.ss_family as libc::c_int == libc::AF_INET6 {
            let a = &*(&ss as *const libc::sockaddr_storage as *const libc::sockaddr_in6);
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr)),
                u16::from_be(a.sin6_port),
            )
        } else {
            let a = &*(&ss as *const libc::sockaddr_storage as *const libc::sockaddr_in);
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr))),
                u16::from_be(a.sin_port),
            )
        }
    };

    Ok(Some((n as usize, daddr, is_v4, src)))
}

fn is_v4_mapped(a: &[u8; 16]) -> bool {
    a[0..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff
}

// ============================================================================
//  v6 token 段的 local 路由
// ============================================================================

/// 给 v6 token 段加一条 `local` 路由。
///
/// # 为什么必须有
///
/// cgroup 把 UDP 目标改成 `fd7a:7374:6572:6973::xx:yy`。改写后的包还要再走
/// 一遍路由决策 —— 决定「送出去」还是「本地投递」。`fd7a:...::/64` 在 `lo`
/// 上没有任何地址，路由表给不出本地投递的结论，包就被丢掉，中继永远等不到。
///
/// v4 不存在这个问题：`127.0.0.0/8` 内核对整段做了 loopback 特判。
fn ensure_token_v6_route() {
    match add_local_route_v6(&cns_ebpf_common::TOKEN_IPV6_PREFIX, 64) {
        Ok(()) => debug!("v6 token 段 local 路由就绪"),
        Err(e) => warn!("v6 token 段 local 路由添加失败：{e}（v6 UDP 收不到）"),
    }
}

/// `struct rtmsg` 的大小（`linux/rtnetlink.h`，`libc` 在 android 目标下不提供）。
const RTMSG_SIZE: usize = 12;

/// 写一个 rtnetlink 属性头：`{ rta_len: u16, rta_type: u16 }`。
fn write_rtattr_hdr(buf: &mut [u8], off: usize, len: usize, type_: u16) {
    buf[off..off + 2].copy_from_slice(&(len as u16).to_ne_bytes());
    buf[off + 2..off + 4].copy_from_slice(&type_.to_ne_bytes());
}

/// 通过 rtnetlink 加一条 `local <prefix>/<plen> dev lo` 的 IPv6 路由。
fn add_local_route_v6(prefix: &[u8; 16], plen: u8) -> io::Result<()> {
    use std::os::unix::net::UnixDatagram;

    // SAFETY: 标准 netlink socket 创建。
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` 刚创建，独占所有权。
    let sock = unsafe { UnixDatagram::from_raw_fd(fd) };

    const NLMSG_LEN: usize = std::mem::size_of::<libc::nlmsghdr>();
    const RTMSG_LEN: usize = RTMSG_SIZE;
    let attr_dst_len = 4 + 16;
    let attr_oif_len = 4 + 4;
    let total = NLMSG_LEN + RTMSG_LEN + attr_dst_len + attr_oif_len;

    let mut buf = vec![0u8; total];

    // SAFETY: `buf` 至少 NLMSG_LEN 字节，按 nlmsghdr 布局写入。
    unsafe {
        let h = buf.as_mut_ptr() as *mut libc::nlmsghdr;
        (*h).nlmsg_len = total as u32;
        (*h).nlmsg_type = libc::RTM_NEWROUTE as u16;
        (*h).nlmsg_flags =
            (libc::NLM_F_REQUEST | libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16;
        (*h).nlmsg_seq = 1;
        (*h).nlmsg_pid = 0;
    }

    // `libc` 没有 `struct rtmsg`，按 `linux/rtnetlink.h` 手工铺 12 字节。
    // SAFETY: 紧接 nlmsghdr 之后，`buf` 放得下 12 字节。
    unsafe {
        let r = buf.as_mut_ptr().add(NLMSG_LEN);
        *r.add(0) = libc::AF_INET6 as u8;
        *r.add(1) = plen;
        *r.add(4) = libc::RT_TABLE_LOCAL as u8;
        *r.add(5) = libc::RTPROT_BOOT as u8;
        *r.add(6) = libc::RT_SCOPE_HOST as u8;
        *r.add(7) = libc::RTN_LOCAL as u8;
        std::ptr::write_unaligned(r.add(8) as *mut u32, 0);
    }

    let dst_off = NLMSG_LEN + RTMSG_LEN;
    write_rtattr_hdr(&mut buf, dst_off, attr_dst_len, libc::RTA_DST as u16);
    // SAFETY: `dst_off + 4 + 16 <= total`。
    unsafe {
        std::ptr::copy_nonoverlapping(prefix.as_ptr(), buf.as_mut_ptr().add(dst_off + 4), 16);
    }

    let lo_index: i32 = std::fs::read_to_string("/sys/class/net/lo/ifindex")
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(1);
    let oif_off = dst_off + attr_dst_len;
    write_rtattr_hdr(&mut buf, oif_off, attr_oif_len, libc::RTA_OIF as u16);
    // SAFETY: `oif_off + 4 + 4 == total`。
    unsafe {
        std::ptr::copy_nonoverlapping(
            &lo_index as *const i32 as *const u8,
            buf.as_mut_ptr().add(oif_off + 4),
            4,
        );
    }

    // 【不等 ACK】实测：路由加成功时内核不回报 ACK（只有出错才回
    // `NLMSG_ERROR`）。在这里阻塞 `recv` 会让进程卡死在启动路径上 ——
    // 日志停在 `tunnel handshake ok` 之后，既没有后续日志也没有错误。
    let sent = sock.send(&buf)?;
    if sent != total {
        return Err(io::Error::other(format!("netlink 只发出 {sent}/{total} 字节")));
    }
    Ok(())
}

/// `UdpBridge` 的 `stats` 句柄别名，方便 main 引用。
pub type UdpBridgeStatsHandle = Arc<UdpBridgeStats>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_table_isolates_by_token() {
        let t = SessionTable::default();
        let a: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        let ta: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let tb: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let mut tok_a = [0u8; 16];
        tok_a[..4].copy_from_slice(&[127, 128, 0, 1]);
        let mut tok_b = [0u8; 16];
        tok_b[..4].copy_from_slice(&[127, 128, 0, 2]);

        t.bind(tok_a, a, ta);
        t.bind(tok_b, b, tb);

        assert_eq!(t.app_of(&tok_a), Some(a));
        assert_eq!(t.app_of(&tok_b), Some(b));
        assert_eq!(t.app_of(&[0u8; 16]), None);
        assert_eq!(t.sessions_for_target(ta), vec![(tok_a, a)]);
        assert_eq!(t.sessions_for_target(tb), vec![(tok_b, b)]);
        assert!(t.sessions_for_target("9.9.9.9:53".parse().unwrap()).is_empty());
    }

    #[test]
    fn session_table_fans_out_to_every_app_sharing_a_target() {
        // 多个 App 查同一个 DNS：回包必须每个 App 都投到。
        let t = SessionTable::default();
        let a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut tok_a = [0u8; 16];
        tok_a[..4].copy_from_slice(&[127, 128, 0, 1]);
        let mut tok_b = [0u8; 16];
        tok_b[..4].copy_from_slice(&[127, 128, 0, 2]);
        t.bind(tok_a, a, dns);
        t.bind(tok_b, b, dns);

        let mut got = t.sessions_for_target(dns);
        got.sort();
        assert_eq!(got.len(), 2);
        assert!(got.contains(&(tok_a, a)));
        assert!(got.contains(&(tok_b, b)));
    }

    #[test]
    fn session_table_evicts() {
        let t = SessionTable::default();
        let a: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let tg: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut tok = [0u8; 16];
        tok[..4].copy_from_slice(&[127, 128, 0, 1]);
        t.bind(tok, a, tg);
        assert_eq!(t.app_of(&tok), Some(a));
        // TTL 0 → 全部过期
        assert_eq!(t.evict_older_than(Duration::ZERO), 1);
        assert_eq!(t.app_of(&tok), None);
    }

    #[test]
    fn v4_mapped_detection() {
        let mut a = [0u8; 16];
        a[10] = 0xff;
        a[11] = 0xff;
        a[12..16].copy_from_slice(&[127, 128, 1, 2]);
        assert!(is_v4_mapped(&a));
        assert!(!is_v4_mapped(&[0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    }

    #[test]
    fn rtattr_header_layout() {
        let mut buf = [0u8; 8];
        write_rtattr_hdr(&mut buf, 0, 20, 1);
        assert_eq!(&buf[0..2], &20u16.to_ne_bytes());
        assert_eq!(&buf[2..4], &1u16.to_ne_bytes());
    }
}
