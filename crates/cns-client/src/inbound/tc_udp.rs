//! TC 劫持的 UDP 中继。
//!
//! # 这条路径与 SOCKS5 UDP relay 的关系
//!
//! 两条路**完全独立**，不共用代码：
//!
//! | | SOCKS5 UDP relay | 本模块（TC relay） |
//! |---|---|---|
//! | 触发方式 | App 主动做 UDP ASSOCIATE | 内核 TC ingress 改写目的地址 |
//! | 包格式 | 带 SOCKS5 UDP 请求头 | **裸 UDP 载荷** |
//! | 目标来源 | 包头的 ATYP 字段 | `IPV6_PKTINFO` 读出 token 地址 + 反表 |
//! | 监听地址 | `socks5_udp_listen` | `0.0.0.0:udp_relay_port` |
//!
//! # 数据流（上行）
//!
//! ```text
//! App sendto(8.8.8.8:53, ...)
//!   → TC ingress: dst 改成 127.128.x.y:RELAY_PORT（v4）
//!                 或 fd7a:7374:6572:6973::xx:yy:zz:ww:RELAY_PORT（v6）
//!   → 本机协议栈本地投递（token 地址都在本机可达段内）
//!   → 本模块 recvmsg，IPV6_PKTINFO 读出 ipi6_addr = token 地址（v4 为 v4-mapped）
//!   → 查内核反表 TOKEN_REV 得原始目标 8.8.8.8:53
//!   → 走 httpUDP 隧道发出
//! ```
//!
//! # 数据流（下行）
//!
//! ```text
//! 隧道回包（peer = 原始目标）
//!   → 本模块按 (原始目标) 找回 App 会话，拿到 token
//!   → sendmsg 带 IPV6_PKTINFO，源地址写成 token，源端口写 RELAY_PORT
//!   → TC egress: src 是 token 且 src_port == RELAY_PORT → 查反表还原
//!   → App 看到 src = 8.8.8.8:53 ✓
//! ```
//!
//! # 为什么下行必须由 TC 还原，不能在用户态直接伪造
//!
//! 源地址能伪造（`IPV6_PKTINFO.ipi6_addr`），源端口也能伪造（bind 到固定
//! 端口）。但**伪造完的包会被自己的 TC ingress 再抓一次** —— 它的 dst 是
//! App 的真实地址、不是 token，会被判成「App 发出的新包」再改写一遍，
//! 形成环路。
//!
//! 所以下行统一走「用户态只写 token 标记 → 内核 egress 还原」这条对称路径，
//! 与 bpf2socks 的做法一致。两个钩子的判据互斥，不需要给中继开洞。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cns_core::protocol::UdpPacket;
use cns_ebpf::EbpfManager;
use cns_ebpf_common::{is_token_addr_v4, is_token_addr_v6, TOKEN_IPV6_PREFIX};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::debug;

/// 会话空闲多久后回收。
///
/// DNS 通常几十毫秒就结束，但 QUIC 连接会持续数分钟。180 秒与 SOCKS5
/// relay 的 `SESSION_TTL` 保持一致。
const SESSION_TTL: Duration = Duration::from_secs(180);

/// 清扫周期。
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// 单条 App 会话。
struct AppSession {
    /// App 的地址（回包目标）
    app: SocketAddr,
    /// 原始目标（隧道对端）。回包按它匹配。
    target: SocketAddr,
    /// token 地址（网络序字节），回包时写进 `IPV6_PKTINFO` 让内核还原
    token: [u8; 16],
    /// 最近一次发数据报的时刻
    last: Instant,
}

/// 会话表：`token → App 会话`。
///
/// # 为什么 key 是 token 而不是 App 地址
///
/// 同一个 App 可能同时向多个目标发包（DNS 的 A/AAAA 并发、QUIC 多路复用）。
/// 按 App 地址做 key 会让这些流互相覆盖，表现为「DNS 响应串到别的查询上」。
/// token 由内核按 `(ifindex, family, client, target)` hash 得出，天然隔离。
#[derive(Default)]
struct SlotTable {
    inner: Mutex<HashMap<[u8; 16], AppSession>>,
}

impl SlotTable {
    fn bind(&self, token: [u8; 16], app: SocketAddr, target: SocketAddr) {
        if let Ok(mut m) = self.inner.lock() {
            m.insert(
                token,
                AppSession {
                    app,
                    target,
                    token,
                    last: Instant::now(),
                },
            );
        }
    }

    fn app_of(&self, token: &[u8; 16]) -> Option<SocketAddr> {
        if let Ok(mut m) = self.inner.lock() {
            if let Some(s) = m.get_mut(token) {
                s.last = Instant::now();
                return Some(s.app);
            }
        }
        None
    }

    /// 按原始目标找**每个 App 各一条**会话（隧道回包用）。
    ///
    /// 同一个 target 可能对应多个 App（多个进程查同一个 DNS）。只投第一个
    /// 的话其余会话永远收不到回包。同一 App 到同一目标只会有一条 token
    /// （内核 hash 幂等），所以这里天然不需要按 App 再去重。
    fn sessions_for_target(&self, target: SocketAddr) -> Vec<([u8; 16], SocketAddr)> {
        let Ok(mut m) = self.inner.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        let mut out = Vec::new();
        for (token, s) in m.iter_mut() {
            if s.target == target {
                s.last = now;
                out.push((*token, s.app));
            }
        }
        out
    }

    fn evict_older_than(&self, age: Duration) -> usize {
        let cutoff = Instant::now() - age;
        match self.inner.lock() {
            Ok(mut m) => {
                let before = m.len();
                m.retain(|_, s| s.last > cutoff);
                before - m.len()
            }
            Err(_) => 0,
        }
    }
}

/// TC 劫持的 UDP 中继。
pub struct TcUdpRelay {
    /// 中继监听 socket（绑 `0.0.0.0:relay_port`）
    sock: Arc<UdpSocket>,
    /// eBPF 管理器（查 token 反表）
    ebpf: Arc<EbpfManager>,
    /// token → App 会话
    slots: SlotTable,
    /// 发往隧道的出口
    tunnel_tx: mpsc::UnboundedSender<UdpPacket>,
    stats: Arc<TcUdpStats>,
}

/// 计数器。日志与诊断用。
///
/// # 为什么这几个数必须在 stats 行里打出来
///
/// 排查「UDP 到底有没有被改写」时，此前这组数从来没被打印过，只能靠猜。
/// 现在每个分支都有计数：
///
/// * `to_tunnel=0` 且 `unknown_slot=0` → TC 一个包都没送来（钩子/偏移问题）
/// * `unknown_slot>0` → 包到了但解不出 token（前缀不匹配或反表 miss）
/// * `to_tunnel>0` 但 `to_app=0` → 上行通了，回包没回来
#[derive(Default)]
pub struct TcUdpStats {
    pub to_tunnel: AtomicU64,
    pub to_app: AtomicU64,
    pub unknown_slot: AtomicU64,
    pub no_pktinfo: AtomicU64,
    pub send_failed: AtomicU64,
}

impl TcUdpRelay {
    /// 创建中继。
    ///
    /// `relay_port` 必须与 BPF 侧 `CFG_UDP_PORT` 一致 —— 否则 TC 改写到
    /// 一个没人监听的端口，UDP 全部静默丢弃。
    pub async fn bind(
        relay_port: u16,
        ebpf: Arc<EbpfManager>,
        tunnel_tx: mpsc::UnboundedSender<UdpPacket>,
    ) -> io::Result<Self> {
        // 【必须绑 0.0.0.0】TC 把目的地址改成 token 地址（v4 在 127.128/9 内，
        // v6 在 fd7a:... 内）。绑 127.0.0.1 只能收到发往 127.0.0.1 的包。
        //
        // 【v4 与 v6 都要收】开双栈 socket：绑 `::` 并显式关闭 IPV6_V6ONLY，
        // 这样一个 socket 同时收 127.128/9（v4 token）与 fd7a:...（v6 token）。
        // 绑 0.0.0.0 只能收 v4，v6 的 UDP 会全部漏掉 —— 那正是 DNS 被投毒的
        // 根因（这台机器 v6 优先）。
        // 【v6 token 段必须先加 local 路由，否则 v6 UDP 全部收不到】
        //
        // v4 的 token 落在 `127.128.0.0/9` 里 —— `127.0.0.0/8` 本来就被内核
        // 当作 loopback 处理，任何 127.x.x.x 都本地可达，不需要额外配置。
        //
        // v6 没有这个特权：`fd7a:7374:6572:6973::/64` 在 `lo` 上没有地址，
        // 没配 local 路由时发往它的包会被路由表判为「不可达」，TC 改写后的
        // 包在协议栈里直接被丢掉。实测：不加路由 sendto 能过（TC 一侧不
        // 校验），但 relay 永远收不到；加 `ip -6 route add local ...` 后立通。
        //
        // 用 `local` 而不是给 `lo` 加地址：`local` 只影响本地投递判据，
        // 不给网卡加一个假的 /64 全局地址，避免影响源地址选择。
        ensure_token_v6_route();

        let sock = bind_dual_stack(relay_port)?;
        // 【只开 `IPV6_RECVPKTINFO` 就够，不要开 `IP_PKTINFO`】
        //
        // 双栈 socket 收到的所有包（含 v4）都走 v6 协议栈，`recvmsg` 只带
        // `IPPROTO_IPV6 / IPV6_PKTINFO`，地址是 v4-mapped 形式。实测：仅开
        // `IPV6_RECVPKTINFO` 时，发往 127.0.0.1 的 v4 包 cmsg 是
        // `(41, 50, len=20, 0000..ffff7f000001 ...)` 这一条，没有 v4 层的。
        //
        // 多开 `IP_PKTINFO` 在部分内核上会额外冒出一条 v4 层 cmsg，两条
        // 内容等价；留着只是多一次 setsockopt，且容易误导后来人以为 v4
        // 走的是 v4 分支。
        set_pktinfo6(&sock)?;

        Ok(Self {
            sock: Arc::new(sock),
            ebpf,
            slots: SlotTable::default(),
            tunnel_tx,
            stats: Arc::new(TcUdpStats::default()),
        })
    }

    /// 计数器句柄。
    pub fn stats(&self) -> Arc<TcUdpStats> {
        Arc::clone(&self.stats)
    }

    /// 主循环：收 TC 改写过的包，还原目标，送进隧道。
    pub async fn run(self: Arc<Self>) -> io::Result<()> {
        let fd = self.sock.as_raw_fd();
        let sock = Arc::clone(&self.sock);

        let mut buf = vec![0u8; 65535];
        let mut cbuf = [0u8; 128];

        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = sweep.tick() => {
                    let n = self.slots.evict_older_than(SESSION_TTL);
                    if n > 0 {
                        debug!("tc udp relay evicted {n} idle sessions");
                    }
                }
                ready = sock.readable() => {
                    if ready.is_err() {
                        return Err(io::Error::other("udp socket 关闭"));
                    }
                    loop {
                        match recv_with_pktinfo(fd, &mut buf, &mut cbuf) {
                            Ok(Some((n, token, is_v4, src))) => {
                                let relay = Arc::clone(&self);
                                let data = buf[..n].to_vec();
                                tokio::spawn(async move {
                                    if let Err(e) =
                                        relay.forward_one(&token, is_v4, src, &data).await
                                    {
                                        debug!("tc udp forward dropped: {e}");
                                    }
                                });
                            }
                            Ok(None) => break,
                            Err(e) => {
                                if e.kind() == io::ErrorKind::WouldBlock {
                                    break;
                                }
                                // 「没有 IPV6_PKTINFO」是配置级故障（setsockopt
                                // 未生效），每个包都会失败。单独计数，否则现场
                                // 只看到 UDP 全灭、日志里一条错误都没有。
                                if e.to_string().contains("IPV6_PKTINFO") {
                                    self.stats.no_pktinfo.fetch_add(1, Ordering::Relaxed);
                                }
                                debug!("tc udp recv error: {e}");
                                break;
                            }
                        }
                    }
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
        // token 地址必须在对应前缀内，否则是正常流量（如 127.0.0.1）。
        let in_prefix = if is_v4 {
            is_token_addr_v4(u32::from_ne_bytes([token[0], token[1], token[2], token[3]]))
        } else {
            is_token_addr_v6(token)
        };
        if !in_prefix {
            self.stats.unknown_slot.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let Some(target) = self.resolve_target(token, is_v4) else {
            self.stats.unknown_slot.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };

        self.slots.bind(*token, src, target);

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

    /// 查内核反表：token → 原始目标。
    ///
    /// `ifindex` 传 0 是因为用户态不知道包从哪块网卡进来；反表的 key 里
    /// ifindex 参与 hash，但回查时我们只用 token 地址 + 端口匹配。
    /// `cns-ebpf` 侧的查询会遍历所有可能的 ifindex 组合，或者直接用
    /// token 地址段反推 —— 见 `lookup_token_rev`。
    fn resolve_target(&self, token: &[u8; 16], is_v4: bool) -> Option<SocketAddr> {
        let v = self.ebpf.lookup_token_rev(token, is_v4).ok()?;
        if v.original_port == 0 {
            return None;
        }
        let port = u16::from_be(v.original_port);
        if is_v4 {
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(
                    v.original_addr[0],
                    v.original_addr[1],
                    v.original_addr[2],
                    v.original_addr[3],
                )),
                port,
            ))
        } else {
            let mut o = [0u8; 16];
            o.copy_from_slice(&v.original_addr);
            Some(SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from(o)), port))
        }
    }

    /// 从隧道回包 → 发给 App。
    pub fn deliver_from_tunnel(&self, pkt: &UdpPacket) -> io::Result<()> {
        let targets = self.slots.sessions_for_target(pkt.peer);
        if targets.is_empty() {
            return Ok(());
        }

        let mut first_err = None;
        for (token, app) in targets {
            if let Err(e) = self.send_to_app(&token, app, &pkt.payload) {
                self.stats.send_failed.fetch_add(1, Ordering::Relaxed);
                first_err.get_or_insert(e);
            } else {
                self.stats.to_app.fetch_add(1, Ordering::Relaxed);
            }
        }

        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// 用带 `IPV6_PKTINFO` 的 `sendmsg` 把回包交给 App。
    ///
    /// 源地址写 token、源端口写中继端口 —— 内核 TC egress 会把两者一起
    /// 还原成原始目标。见模块文档「为什么下行必须由 TC 还原」。
    fn send_to_app(&self, token: &[u8; 16], app: SocketAddr, payload: &[u8]) -> io::Result<()> {
        // 源地址一律用 token 走 `IPV6_PKTINFO`；App 是 v4 时把目标地址
        // 也转成 v4-mapped。理由见 `send_to_app_raw` 的文档。
        let dst = match app.ip() {
            IpAddr::V4(v4) => v4_to_mapped(v4),
            IpAddr::V6(v6) => v6.octets(),
        };
        send_to_app_raw(self.sock.as_raw_fd(), token, &dst, app.port(), payload)
    }
}

/// 建一个 v4/v6 双栈 UDP socket 并绑到 `[::]:port`。
///
/// # 为什么必须手搓，不能直接 `UdpSocket::bind("[::]:port")`
///
/// Linux 的 `net.ipv6.bindv6only` 默认是 0，看起来双栈已经开着；但
/// Rust 标准库 / tokio 在创建 v6 socket 时**不保证**不动这个选项，而
/// 一旦被设成 1，发往 `127.128.x.y` 的 v4 包就再也收不到 ——
/// 表现是「v4 DNS 全灭，v6 正常」，与内核改写是否正确无关。
///
/// 所以显式 `setsockopt(IPV6_V6ONLY, 0)`。顺序也重要：**先设选项再 bind**，
/// 绑完再改在某些内核上不生效。
fn bind_dual_stack(port: u16) -> io::Result<UdpSocket> {
    // SAFETY: 标准 socket 创建；所有 setsockopt 参数都指向有效栈变量。
    unsafe {
        let fd = libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let zero: libc::c_int = 0;
        if libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            &zero as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) != 0
        {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }

        // 允许复用：进程重启时上一个 socket 可能还在 TIME_WAIT。
        let on: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &on as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );

        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = port.to_be();
        addr.sin6_addr = libc::in6_addr { s6_addr: [0u8; 16] };
        if libc::bind(
            fd,
            &addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        ) != 0
        {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }

        // 转成非阻塞，交给 tokio 驱动。
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0
            || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0
        {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }

        use std::os::fd::FromRawFd;
        Ok(UdpSocket::from_std(std::net::UdpSocket::from_raw_fd(fd))?)
    }
}

/// `::ffff:a.b.c.d` 形式的 v4-mapped 地址。
///
/// 双栈 socket 收 v4 包时，`IPV6_PKTINFO` 给的就是这种形式 —— 内核在 v6
/// 栈里把 v4 地址映射成 v6 表示。判据是前 10 字节全 0 + 后 2 字节 `ff`。
fn is_v4_mapped(a: &[u8; 16]) -> bool {
    a[0..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff
}

/// 给 v6 token 段加一条 `local` 路由，让本机协议栈把发往它的包投给本机 socket。
///
/// # 为什么必须有这一步
///
/// TC ingress 把出站 UDP 的目的地址改写成 `fd7a:7374:6572:6973::xx:yy`。
/// 改写完成后这个包还要再走一遍本机路由决策 —— 决定「送出去」还是
/// 「本地投递」。`fd7a:...::/64` 在 `lo` 上没有任何地址，也没人宣告它，
/// 路由表给不出本地投递的结论，包就在这一步被丢掉，relay 永远等不到。
///
/// v4 不存在这个问题：`127.0.0.0/8` 内核对整段做了 loopback 特判。
///
/// # 为什么用 netlink 而不是调 `ip` 命令
///
/// 这里直接写 rtnetlink 报文：不依赖系统里有没有 `ip`，也不用处理
/// `su -c` 的引号与 PATH。失败只打警告 —— 路由加不上意味着 v6 UDP
/// 收不到，不该连累 v4 与 TCP。
///
/// # 幂等
///
/// `NLM_F_CREATE | NLM_F_REPLACE` 下重复加同一条路由不会报错，
/// 所以不需要先查再删。路由已存在时内核回 `EEXIST`，按成功处理。
///
/// # 需要 root
///
/// 改路由表要 `CAP_NET_ADMIN`。守护进程本来就以 root 跑（挂 cgroup / TC
/// 都要），所以这里不做额外降级处理；拿不到权限时只打警告。
fn ensure_token_v6_route() {
    let ret = add_local_route_v6(&TOKEN_IPV6_PREFIX, 64);
    match ret {
        Ok(()) => tracing::debug!("v6 token 段 local 路由就绪"),
        Err(e) => tracing::warn!("v6 token 段 local 路由添加失败：{e}（v6 UDP 收不到）"),
    }
}

/// `struct rtmsg` 的大小（`linux/rtnetlink.h`，`libc` 在 android 目标下不提供）。
const RTMSG_SIZE: usize = 12;

/// 写一个 rtnetlink 属性头：`{ rta_len: u16, rta_type: u16 }`。
///
/// `len` 含头部自身的 4 字节。调用方负责随后写入净荷。
fn write_rtattr_hdr(buf: &mut [u8], off: usize, len: usize, type_: u16) {
    buf[off..off + 2].copy_from_slice(&(len as u16).to_ne_bytes());
    buf[off + 2..off + 4].copy_from_slice(&type_.to_ne_bytes());
}

/// 通过 rtnetlink 加一条 `local <prefix>/<plen> dev lo` 的 IPv6 路由。
fn add_local_route_v6(prefix: &[u8; 16], plen: u8) -> io::Result<()> {
    use std::os::fd::FromRawFd;
    use std::os::unix::net::UnixDatagram;

    // AF_NETLINK / SOCK_RAW；协议号 NETLINK_ROUTE = 0。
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

    // 报文布局（rtnetlink）：
    //   nlmsghdr | rtmsg | rtattr(RTA_DST) | rtattr(RTA_OIF)
    //
    // `rtm_type = RTN_LOCAL(2)` + `rtm_table = RT_TABLE_LOCAL(255)` + proto
    // 任意 —— 这套组合等价于 `ip -6 route add local <p>/64 dev lo`。
    const NLMSG_LEN: usize = std::mem::size_of::<libc::nlmsghdr>();
    const RTMSG_LEN: usize = RTMSG_SIZE;
    // RTA_DST 的净荷是 16 字节地址（4 字节对齐，无需 padding）
    let attr_dst_len = 4 + 16;
    // RTA_OIF 的净荷是 4 字节 ifindex
    let attr_oif_len = 4 + 4;
    let total = NLMSG_LEN + RTMSG_LEN + attr_dst_len + attr_oif_len;

    let mut buf = vec![0u8; total];

    // ---- nlmsghdr ----
    // SAFETY: `buf` 至少 NLMSG_LEN 字节，按 nlmsghdr 布局写入。
    unsafe {
        let h = buf.as_mut_ptr() as *mut libc::nlmsghdr;
        (*h).nlmsg_len = total as u32;
        (*h).nlmsg_type = libc::RTM_NEWROUTE as u16;
        (*h).nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16;
        (*h).nlmsg_seq = 1;
        (*h).nlmsg_pid = 0;
    }

    // ---- rtmsg ----
    //
    // 【`libc` 没有 `struct rtmsg`】只有 `in6_rtmsg`（那是 1990 年代的
    // `AF_INET6` ioctl 结构，与 rtnetlink 无关）。所以按 `linux/rtnetlink.h`
    // 手工铺 12 字节：family, dst_len, src_len, tos, table, protocol,
    // scope, type, flags(u32)。
    //
    // SAFETY: 紧接 nlmsghdr 之后，`buf` 放得下 12 字节。
    unsafe {
        let r = buf.as_mut_ptr().add(NLMSG_LEN);
        *r.add(0) = libc::AF_INET6 as u8;          // rtm_family
        *r.add(1) = plen;                          // rtm_dst_len
        *r.add(2) = 0;                             // rtm_src_len
        *r.add(3) = 0;                             // rtm_tos
        *r.add(4) = libc::RT_TABLE_LOCAL as u8;    // rtm_table
        *r.add(5) = libc::RTPROT_BOOT as u8;       // rtm_protocol
        *r.add(6) = libc::RT_SCOPE_HOST as u8;     // rtm_scope
        *r.add(7) = libc::RTN_LOCAL as u8;         // rtm_type
        std::ptr::write_unaligned(r.add(8) as *mut u32, 0); // rtm_flags
    }

    // ---- RTA_DST ----
    //
    // 【不用 `libc::rtattr`】它只在非 android 的 linux 模块下导出，
    // 编到 `aarch64-linux-android` 时报 `cannot find type rtattr in libc`。
    // 属性头是 `{ rta_len: u16, rta_type: u16 }`，4 字节，直接按字节写。
    let dst_off = NLMSG_LEN + RTMSG_LEN;
    write_rtattr_hdr(&mut buf, dst_off, attr_dst_len, libc::RTA_DST as u16);
    // SAFETY: `dst_off + 4 + 16 <= total`。
    unsafe {
        std::ptr::copy_nonoverlapping(prefix.as_ptr(), buf.as_mut_ptr().add(dst_off + 4), 16);
    }

    // ---- RTA_OIF：lo 的 ifindex ----
    // 直接读 `/sys/class/net/lo/ifindex`：比 ioctl 简单，且 lo 一定存在。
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

    // ---- 发送并等 ACK ----
    let sent = sock.send(&buf)?;
    if sent != total {
        return Err(io::Error::other(format!("netlink 只发出 {sent}/{total} 字节")));
    }

    // 读 ACK：错误码在 nlmsgerr.error。路由已存在会返回 EEXIST —— 视为成功。
    let mut rbuf = [0u8; 512];
    let n = match sock.recv(&mut rbuf) {
        Ok(n) => n,
        // 没有 ACK 就当作成功（部分内核配置下不回报）
        Err(_) => return Ok(()),
    };
    if n < NLMSG_LEN + std::mem::size_of::<libc::nlmsgerr>() {
        return Ok(());
    }
    // SAFETY: `rbuf` 至少含 nlmsghdr + nlmsgerr。
    let err = unsafe {
        let h = rbuf.as_ptr() as *const libc::nlmsghdr;
        if (*h).nlmsg_type != libc::NLMSG_ERROR as u16 {
            return Ok(());
        }
        (*(rbuf.as_ptr().add(NLMSG_LEN) as *const libc::nlmsgerr)).error
    };
    if err == 0 || err == -libc::EEXIST {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(-err))
    }
}

/// 让 socket 在 `recvmsg` 时带回 v6 的 `IPV6_PKTINFO`。
///
/// # 【不能用 `IPV6_PKTINFO` 当 setsockopt 的选项】
///
/// Linux 把「接收哪个地址的包」这件事拆成两个常量：
///
/// * `IPV6_RECVPKTINFO`（49）—— **setsockopt 选项**，开启随包带回 pktinfo；
/// * `IPV6_PKTINFO`（50）—— **cmsg 类型**，只在 `recvmsg` 的控制消息里出现。
///
/// 把 50 传给 `setsockopt` 会返回 `EINVAL`。实测本机就是这么失败的：
/// `TC UDP relay 绑定失败：Invalid argument (os error 22)`，
/// 于是 UDP 接管被立刻关闭，DNS 全部走直连。
///
/// 对照 v4：`IP_PKTINFO` 恰好两者同值（都是 8），所以只有 v6 会踩这个坑。
fn set_pktinfo6(sock: &UdpSocket) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    let on: libc::c_int = 1;
    // SAFETY: `fd` 有效；`on` 是有效栈变量。
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVPKTINFO,
            &on as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 一次 `recvmsg`，同时取出「真实目的地址」与「发送方地址」。
///
/// 返回 `Ok(None)` 表示 `EAGAIN`（本轮已读完）。
///
/// 用 `sockaddr_storage` 收发送方地址，v4 / v6 共用一个 socket 也能正确解析。
fn recv_with_pktinfo(
    fd: libc::c_int,
    buf: &mut [u8],
    cbuf: &mut [u8],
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
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        return Err(e);
    }

    // 遍历控制消息，取真实目的地址。
    //
    // 【优先 v6 层的 cmsg】双栈 socket（绑 `::` 且 `IPV6_V6ONLY=0`）收到的
    // **所有**包都走 v6 协议栈，包括 v4 包 —— 那时 cmsg 只带
    // `IPPROTO_IPV6 / IPV6_PKTINFO`，地址是 v4-mapped 形式
    // `::ffff:127.128.1.2`。实测：仅开 `IPV6_RECVPKTINFO` 时 v4 包的
    // cmsg 全是 `(41, 50, len=20, 0000...ffff 7f80 0102...)`。
    //
    // 所以不能「按 cmsg 的 level 判断地址族」，必须先看地址本身是不是
    // v4-mapped，是则剥出后 4 字节当 v4 处理。否则 `is_token_addr_v6`
    // 对 `::ffff:127.128.1.2` 判假，token 查表必失败。
    let mut daddr = [0u8; 16];
    let mut is_v4 = false;
    let mut seen = false;
    // SAFETY: `msg` 由 recvmsg 填充；CMSG_FIRSTHDR/NXTHDR 保证指针在
    // msg_control 缓冲区内。
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            match ((*cmsg).cmsg_level, (*cmsg).cmsg_type) {
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let pi = libc::CMSG_DATA(cmsg) as *const libc::in6_pktinfo;
                    let mapped = (*pi).ipi6_addr.s6_addr;
                    daddr = mapped;
                    // `::ffff:a.b.c.d` → 取出后 4 字节，按 v4 走。
                    if is_v4_mapped(&daddr) {
                        // 只保留后 4 字节，与 BPF 侧 token 的 v4 布局一致
                        // （前 4 字节有值，其余补 0）。
                        daddr = [0u8; 16];
                        daddr[..4].copy_from_slice(&mapped[12..16]);
                        is_v4 = true;
                    } else {
                        is_v4 = false;
                    }
                    seen = true;
                    break;
                }
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let pi = libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo;
                    let a = (*pi).ipi_addr.s_addr.to_ne_bytes();
                    daddr = [0u8; 16];
                    daddr[..4].copy_from_slice(&a);
                    is_v4 = true;
                    seen = true;
                    break;
                }
                _ => {}
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if !seen {
        return Err(io::Error::other("recvmsg 没有 IPV6_PKTINFO（setsockopt 未生效？）"));
    }

    // 解析发送方地址。
    // SAFETY: `ss` 由 recvmsg 按 `msg.msg_namelen` 填充，family 字段可信。
    let src = unsafe {
        if ss.ss_family as libc::c_int == libc::AF_INET6 {
            let a = &*(&ss as *const libc::sockaddr_storage as *const libc::sockaddr_in6);
            SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(a.sin6_addr.s6_addr)),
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

/// 用 `IPV6_PKTINFO` 伪造源地址发一个数据报（v4 / v6 共用这一条路）。
///
/// # 为什么 v4 也必须走 v6 层的 `IPV6_PKTINFO`
///
/// relay 是**双栈** socket（`AF_INET6` + `IPV6_V6ONLY=0`，绑 `[::]`）。
/// 在这种 socket 上用 `IP_PKTINFO` 指定 v4 源地址，`sendmsg` 返回成功，
/// 但内核会**静默丢弃**这个包 —— 接收方永远收不到。实测三组对照：
///
/// | socket | setsockopt | 伪造手段 | 结果 |
/// |---|---|---|---|
/// | `AF_INET` | `IP_PKTINFO` | `in_pktinfo.ipi_spec_dst` | ✓ 源地址正确 |
/// | `AF_INET6` 双栈 | `IP_PKTINFO` | `in_pktinfo.ipi_spec_dst` | ✗ 包被丢，无报错 |
/// | `AF_INET6` 双栈 | `IPV6_RECVPKTINFO` | `in6_pktinfo` + `::ffff:a.b.c.d` | ✓ 源地址正确 |
///
/// 双栈 socket 上所有包都经过 v6 协议栈，源地址必须在 v6 层指定。
/// 所以 v4 的回包把 token 拼成 `::ffff:<token v4>` 交给 `IPV6_PKTINFO`，
/// 目标地址同样用 v4-mapped 形式。
///
/// # 源端口
///
/// `IPV6_PKTINFO` 改不了源端口，实际发出的是 socket 绑定的中继端口 ——
/// 这正好是内核 TC egress 的判据之一（`src_port == RELAY_PORT`），
/// egress 会把源端口一并还原成原始目标端口。
fn send_to_app_raw(
    fd: libc::c_int,
    token: &[u8; 16],
    dst: &[u8; 16],
    dst_port: u16,
    payload: &[u8],
) -> io::Result<()> {
    let pktinfo = libc::in6_pktinfo {
        ipi6_addr: libc::in6_addr { s6_addr: *token },
        ipi6_ifindex: 0,
    };

    let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    sa.sin6_port = dst_port.to_be();
    sa.sin6_addr = libc::in6_addr { s6_addr: *dst };

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cbuf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut sa as *mut libc::sockaddr_in6 as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    // SAFETY: `cbuf` 足够容纳 cmsghdr + in6_pktinfo；`msg` 指针全部有效。
    unsafe {
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;

        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR 返回空"));
        }
        (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
        (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &pktinfo as *const libc::in6_pktinfo as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<libc::in6_pktinfo>(),
        );
    }

    // SAFETY: `msg` 已完整初始化，fd 有效。
    let n = unsafe { libc::sendmsg(fd, &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 把 v4 地址拼成 v4-mapped v6 形式 `::ffff:a.b.c.d`。
fn v4_to_mapped(a: Ipv4Addr) -> [u8; 16] {
    let o = a.octets();
    let mut out = [0u8; 16];
    out[10] = 0xff;
    out[11] = 0xff;
    out[12] = o[0];
    out[13] = o[1];
    out[14] = o[2];
    out[15] = o[3];
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_table_isolates_by_token() {
        let t = SlotTable::default();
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
        // 按原始目标反查（隧道回包路径）
        assert_eq!(t.sessions_for_target(ta), vec![(tok_a, a)]);
        assert_eq!(t.sessions_for_target(tb), vec![(tok_b, b)]);
        assert!(t.sessions_for_target("9.9.9.9:53".parse().unwrap()).is_empty());
    }

    #[test]
    fn slot_table_fans_out_to_every_app_sharing_a_target() {
        // 多个 App 查同一个 DNS：回包必须每个 App 都投到。
        // 旧实现 `break` 只返回一个，其余 App 永远解析失败且无日志。
        let t = SlotTable::default();
        let a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let mut tok_a = [0u8; 16];
        tok_a[..4].copy_from_slice(&[127, 128, 1, 1]);
        let mut tok_b = [0u8; 16];
        tok_b[..4].copy_from_slice(&[127, 128, 1, 2]);
        t.bind(tok_a, a, dns);
        t.bind(tok_b, b, dns);

        let mut got = t.sessions_for_target(dns);
        got.sort_by_key(|(tok, _)| *tok);
        assert_eq!(got, vec![(tok_a, a), (tok_b, b)]);
    }

    #[test]
    fn slot_table_evicts() {
        let t = SlotTable::default();
        let a: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let mut tok = [0u8; 16];
        tok[..4].copy_from_slice(&[127, 128, 0, 1]);
        t.bind(tok, a, "8.8.8.8:53".parse().unwrap());
        assert_eq!(t.evict_older_than(Duration::from_secs(60)), 0);
    }

    #[test]
    fn plain_loopback_is_not_a_token() {
        // 127.0.0.1 不在 127.128.0.0/9 内，绝不能被当成 token 去查表。
        assert!(!is_token_addr_v4(u32::from_ne_bytes([127, 0, 0, 1])));
        assert!(!is_token_addr_v4(u32::from_ne_bytes([8, 8, 8, 8])));
    }

    #[test]
    fn token_prefix_is_recognized() {
        assert!(is_token_addr_v4(u32::from_ne_bytes([127, 128, 0, 1])));
        assert!(is_token_addr_v4(u32::from_ne_bytes([127, 200, 1, 2])));
        // 边界：127.127.x.x 不属于 /9
        assert!(!is_token_addr_v4(u32::from_ne_bytes([127, 127, 255, 255])));
    }

    #[test]
    fn v6_token_is_recognized() {
        let t = cns_ebpf_common::token_addr_v6(0x1234_5678, 0x9abc_def0);
        assert!(is_token_addr_v6(&t));
        // 链路本地与全局单播都不能被误判
        let mut lla = [0u8; 16];
        lla[0] = 0xfe;
        lla[1] = 0x80;
        assert!(!is_token_addr_v6(&lla));
    }
}
