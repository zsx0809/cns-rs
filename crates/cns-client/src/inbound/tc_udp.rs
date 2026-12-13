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
//! | 目标来源 | 包头的 ATYP 字段 | `IP_PKTINFO` 读出 token 地址 + 反表 |
//! | 监听地址 | `socks5_udp_listen` | `0.0.0.0:udp_relay_port` |
//!
//! # 数据流（上行）
//!
//! ```text
//! App sendto(8.8.8.8:53, ...)
//!   → TC ingress: dst 改成 127.128.x.y:RELAY_PORT（v4）
//!                 或 fd7a:7374:6572:6973::xx:yy:zz:ww:RELAY_PORT（v6）
//!   → 本机协议栈本地投递（token 地址都在本机可达段内）
//!   → 本模块 recvmsg，IP_PKTINFO 读出 ipi_addr = token 地址
//!   → 查内核反表 TOKEN_REV 得原始目标 8.8.8.8:53
//!   → 走 httpUDP 隧道发出
//! ```
//!
//! # 数据流（下行）
//!
//! ```text
//! 隧道回包（peer = 原始目标）
//!   → 本模块按 (原始目标) 找回 App 会话，拿到 token
//!   → sendmsg 带 IP_PKTINFO，源地址写成 token，源端口写 RELAY_PORT
//!   → TC egress: src 是 token 且 src_port == RELAY_PORT → 查反表还原
//!   → App 看到 src = 8.8.8.8:53 ✓
//! ```
//!
//! # 为什么下行必须由 TC 还原，不能在用户态直接伪造
//!
//! 源地址能伪造（`IP_PKTINFO.ipi_spec_dst`），源端口也能伪造（bind 到固定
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
use cns_ebpf_common::{is_token_addr_v4, is_token_addr_v6};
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
    /// token 地址（网络序字节），回包时写进 `IP_PKTINFO` 让内核还原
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
        let sock = bind_dual_stack(relay_port)?;
        // 两个 PKTINFO 都要开：v4 的 `IP_PKTINFO` 与 v6 的 `IPV6_PKTINFO`，
        // 否则对应族拿不到「包原本要发去哪」，也就解不出 token。
        set_pktinfo(&sock)?;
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
                                // 「没有 IP_PKTINFO」是配置级故障（setsockopt
                                // 未生效），每个包都会失败。单独计数，否则现场
                                // 只看到 UDP 全灭、日志里一条错误都没有。
                                if e.to_string().contains("IP_PKTINFO") {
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

    /// 用带 `IP_PKTINFO` 的 `sendmsg` 把回包交给 App。
    ///
    /// 源地址写 token、源端口写中继端口 —— 内核 TC egress 会把两者一起
    /// 还原成原始目标。见模块文档「为什么下行必须由 TC 还原」。
    fn send_to_app(&self, token: &[u8; 16], app: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let relay_port = self.sock.local_addr()?.port();
        match app.ip() {
            IpAddr::V4(v4) => {
                let mut ti = token;
                // v4 token 在 127.128.0.0/9 内，必须落在 IPv4 分支。
                let _ = &mut ti;
                send_via_pktinfo_v4(self.sock.as_raw_fd(), token, relay_port, v4, app.port(), payload)
            }
            IpAddr::V6(v6) => send_via_pktinfo_v6(
                self.sock.as_raw_fd(),
                token,
                relay_port,
                v6,
                app.port(),
                payload,
            ),
        }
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

/// 给 socket 开 `IPV6_PKTINFO`（v6 侧，与 v4 的 `IP_PKTINFO` 对应）。
fn set_pktinfo6(sock: &UdpSocket) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    let on: libc::c_int = 1;
    // SAFETY: `fd` 有效；`on` 是有效栈变量。
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_PKTINFO,
            &on as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 给 socket 开 `IP_PKTINFO`。
fn set_pktinfo(sock: &UdpSocket) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    let on: libc::c_int = 1;
    // SAFETY: `fd` 有效；`on` 是有效栈变量。
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_PKTINFO,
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

    // 遍历控制消息，按 family 取对应的 pktinfo。
    let mut daddr4 = 0u32;
    let mut daddr6 = [0u8; 16];
    let mut is_v4 = true;
    let mut seen = false;
    // SAFETY: `msg` 由 recvmsg 填充；CMSG_FIRSTHDR/NXTHDR 保证指针在
    // msg_control 缓冲区内。
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            match ((*cmsg).cmsg_level, (*cmsg).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let pi = libc::CMSG_DATA(cmsg) as *const libc::in_pktinfo;
                    daddr4 = (*pi).ipi_addr.s_addr;
                    is_v4 = true;
                    seen = true;
                    break;
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let pi = libc::CMSG_DATA(cmsg) as *const libc::in6_pktinfo;
                    daddr6 = (*pi).ipi6_addr.s6_addr;
                    is_v4 = false;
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

    let token = if is_v4 {
        let mut t = [0u8; 16];
        t[..4].copy_from_slice(&daddr4.to_ne_bytes());
        t
    } else {
        daddr6
    };
    Ok(Some((n as usize, token, is_v4, src)))
}

/// 用 `IP_PKTINFO` 指定源地址发一个 v4 数据报。
fn send_via_pktinfo_v4(
    fd: libc::c_int,
    token: &[u8; 16],
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> io::Result<()> {
    // token 的前 4 字节就是网络序地址的内存表示，直接透传。
    let marker = u32::from_ne_bytes([token[0], token[1], token[2], token[3]]);
    let pktinfo = libc::in_pktinfo {
        ipi_ifindex: 0,
        ipi_spec_dst: libc::in_addr { s_addr: marker },
        ipi_addr: libc::in_addr { s_addr: 0 },
    };

    let mut dst: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    dst.sin_family = libc::AF_INET as libc::sa_family_t;
    dst.sin_port = dst_port.to_be();
    dst.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(dst_ip.octets()) };

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cbuf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut dst as *mut libc::sockaddr_in as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    // SAFETY: `cbuf` 足够容纳 cmsghdr + in_pktinfo；`msg` 指针全部有效。
    unsafe {
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;

        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR 返回空"));
        }
        (*cmsg).cmsg_level = libc::IPPROTO_IP;
        (*cmsg).cmsg_type = libc::IP_PKTINFO;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &pktinfo as *const libc::in_pktinfo as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<libc::in_pktinfo>(),
        );
    }

    // 源端口：`IP_PKTINFO` 改不了源端口，但内核 TC egress 会把它改成
    // 原始目标端口，所以这里用中继端口即可（它也是 egress 的判据之一）。
    let _ = src_port;

    // SAFETY: `msg` 已完整初始化，fd 有效。
    let n = unsafe { libc::sendmsg(fd, &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 用 `IPV6_PKTINFO` 指定源地址发一个 v6 数据报。
fn send_via_pktinfo_v6(
    fd: libc::c_int,
    token: &[u8; 16],
    _src_port: u16,
    dst_ip: std::net::Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> io::Result<()> {
    let pktinfo = libc::in6_pktinfo {
        ipi6_addr: libc::in6_addr { s6_addr: *token },
        ipi6_ifindex: 0,
    };

    let mut dst: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    dst.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    dst.sin6_port = dst_port.to_be();
    dst.sin6_addr = libc::in6_addr { s6_addr: dst_ip.octets() };

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut cbuf = [0u8; 64];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut dst as *mut libc::sockaddr_in6 as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    // SAFETY: 同 v4 分支。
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
