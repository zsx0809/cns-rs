//! TC 劫持的 UDP 中继。
//!
//! # 这条路径与 SOCKS5 UDP relay 的关系
//!
//! 两条路**完全独立**，不共用代码：
//!
//! | | SOCKS5 UDP relay | 本模块（TC relay） |
//! |---|---|---|
//! | 触发方式 | App 主动做 UDP ASSOCIATE | 内核 TC 程序改写目的地址 |
//! | 包格式 | 带 SOCKS5 UDP 请求头 | **裸 UDP 载荷** |
//! | 目标来源 | 包头的 ATYP 字段 | `IP_PKTINFO` + slot map |
//! | 监听地址 | `socks5_udp_listen` | `0.0.0.0:udp_relay_port` |
//!
//! 之所以不复用：SOCKS5 路径要先剥头才知道目标，而 TC 路径的目标在
//! **IP 头里**（被改成了 `127.a.b.c`），包头反而是裸载荷。混在一起会让
//! 两边都变得难读。
//!
//! # 数据流
//!
//! ```text
//! App sendto(8.8.8.8:53, ...)
//!   → TC egress: 改写成 127.a.b.c:RELAY_PORT，记 slot → 原始目标
//!   → bpf_redirect(lo) 塞回本机
//!   → 本模块 recvmsg 收到，IP_PKTINFO 读出 ipi_addr = 127.a.b.c
//!   → 解出 slot → 查 map 得原始目标 8.8.8.8:53
//!   → 走 httpUDP 隧道发出
//!   → 回包用 sendto 直接发给 App 的原始地址
//! ```
//!
//! # 回包为什么能直接 `sendto`
//!
//! 关键点：**回包不经过 BPF**。App 的 socket 从未 `connect()` 到 `127.a.b.c`
//! —— TC 改的是 IP 头，不是 socket 的目标。所以 App 看到的回包源地址由
//! 我们 `sendto` 时决定，只要写成原始目标地址（8.8.8.8:53）就完全正确。
//!
//! 这绕开了「recvmsg 钩子读不到 `msg_src_ip4`」的限制 —— 那个限制只影响
//! 「用 BPF 改回包源地址」的思路，不影响用户态伪造。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cns_core::protocol::UdpPacket;
use cns_ebpf::EbpfManager;
use cns_ebpf_common::{udp_addr_slot, udp_slot_addr, OrigDst, UDP_SLOT_MIN};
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

/// 单条 App 会话：记录「App 的地址」与「原始目标」与「最近活跃时刻」。
struct AppSession {
    /// App 的原始 UDP 地址（回包目标）
    app: SocketAddr,
    /// 原始目标（隧道对端）。回包按它匹配。
    target: SocketAddr,
    /// 最近一次发数据报的时刻
    last: Instant,
}

/// 会话表：`slot → App 会话`。
///
/// # 为什么 key 是 slot 而不是 App 地址
///
/// 同一个 App 可能同时向多个目标发包（DNS 的 A/AAAA 并发查询、QUIC 的
/// 多路复用）。按 App 地址做 key 会让这些流互相覆盖，表现为「DNS 响应
/// 串到别的查询上」。slot 是内核按 (目标IP, 目标端口) 分配的，天然隔离。
#[derive(Default)]
struct SlotTable {
    inner: Mutex<HashMap<u32, AppSession>>,
}

impl SlotTable {
    fn bind(&self, slot: u32, app: SocketAddr, target: SocketAddr) {
        if let Ok(mut m) = self.inner.lock() {
            m.insert(
                slot,
                AppSession {
                    app,
                    target,
                    last: Instant::now(),
                },
            );
        }
    }

    fn app_of(&self, slot: u32) -> Option<SocketAddr> {
        if let Ok(mut m) = self.inner.lock() {
            if let Some(s) = m.get_mut(&slot) {
                s.last = Instant::now();
                return Some(s.app);
            }
        }
        None
    }

    /// 按原始目标找会话（隧道回包用）。
    ///
    /// 按原始目标找**每个 App 各一条**会话（隧道回包用）。
    ///
    /// # 为什么返回 Vec 而不是第一个
    ///
    /// 同一个 target 可能对应多个 App：多个进程同时查同一个 DNS。只投
    /// 第一个的话，其余会话永远收不到回包，表现为「只有最先发包的那个
    /// App 能解析域名」，而且完全没有报错。
    ///
    /// # 为什么还要按 App 去重
    ///
    /// 内核给**每一个**出站包分配新 slot，所以同一 App 连发 3 个查询会有
    /// 3 条记录指向同一个 target。不去重就会把同一条回包给这个 App 发 3
    /// 遍。按 App 归并、取最近活跃的那条 slot，每个 App 恰好收一份。
    ///
    /// 返回的 slot 用于回包源地址还原（见 [`Self::deliver_from_tunnel`]）。
    fn apps_for_target(&self, target: SocketAddr) -> Vec<(u32, SocketAddr)> {
        let Ok(mut m) = self.inner.lock() else {
            return Vec::new();
        };
        let now = Instant::now();
        // app → (最近活跃时刻, slot)
        let mut best: HashMap<SocketAddr, (Instant, u32)> = HashMap::new();
        for (slot, s) in m.iter_mut() {
            if s.target != target {
                continue;
            }
            // 先拿原始 last 比较，再刷新 —— 反过来会让所有条目「同样新」，
            // 去重退化成「最后遍历到的那条赢」。
            let last = s.last;
            s.last = now;
            match best.get(&s.app) {
                Some((seen, _)) if *seen >= last => {}
                _ => {
                    best.insert(s.app, (last, *slot));
                }
            }
        }
        best.into_iter().map(|(app, (_, slot))| (slot, app)).collect()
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
    /// eBPF 管理器（查 slot → 原始目标）
    ebpf: Arc<EbpfManager>,
    /// slot → App 会话
    slots: SlotTable,
    /// 发往隧道的出口
    tunnel_tx: mpsc::UnboundedSender<UdpPacket>,
    stats: Arc<TcUdpStats>,
}

/// 计数器。日志与诊断用。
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
        // 必须绑 0.0.0.0：TC 把目的地址改成 127.a.b.c，包被 redirect 到 lo 后
        // 由本地协议栈投递。绑 127.0.0.1 只能收到发往 127.0.0.1 的包，
        // 收不到 127.a.b.c。
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), relay_port);
        let sock = UdpSocket::bind(addr).await?;
        // 必须开 IP_PKTINFO，否则拿不到「包原本要发去哪」，也就解不出 slot。
        set_pktinfo(&sock)?;

        Ok(Self {
            sock: Arc::new(sock),
            ebpf,
            slots: SlotTable::default(),
            tunnel_tx,
            stats: Arc::new(TcUdpStats::default()),
        })
    }

    /// 计数器句柄。主循环把它们汇进全局 stats 行 —— 这三个数是判断
    /// 「TC 有没有真的在改写包」的唯一依据，不打出来排查全靠猜。
    pub fn stats(&self) -> Arc<TcUdpStats> {
        Arc::clone(&self.stats)
    }

    /// 主循环：收 TC 改写过的包，还原目标，送进隧道。
    pub async fn run(self: Arc<Self>) -> io::Result<()> {
        let fd = self.sock.as_raw_fd();
        // 转成阻塞 fd 的读，但用 tokio 的 readable 驱动，避免独占线程。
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
                        debug!("tc udp relay evicted {n} idle slots");
                    }
                }
                ready = sock.readable() => {
                    if ready.is_err() {
                        return Err(io::Error::other("udp socket 关闭"));
                    }
                    // 一次把缓冲区里的包全读完（可读事件可能对应多个包）
                    loop {
                        match recv_with_pktinfo(fd, &mut buf, &mut cbuf) {
                            Ok(Some((n, daddr_net, src))) => {
                                let relay = Arc::clone(&self);
                                let data = buf[..n].to_vec();
                                tokio::spawn(async move {
                                    if let Err(e) = relay.forward_one(daddr_net, src, &data).await {
                                        debug!("tc udp forward dropped: {e}");
                                    }
                                });
                            }
                            // EAGAIN：本轮读完
                            Ok(None) => break,
                            Err(e) => {
                                if e.kind() == io::ErrorKind::WouldBlock {
                                    break;
                                }
                                // 「没有 IP_PKTINFO」是配置级故障（setsockopt
                                // 未生效），每一个包都会失败。单独计数，否则
                                // 现场只看到 UDP 全灭、日志里一条错误都没有。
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

    /// 处理单个包：解 slot → 查原始目标 → 送隧道。
    async fn forward_one(&self, daddr_net: u32, src: SocketAddr, data: &[u8]) -> io::Result<()> {
        let Some(dst) = resolve_slot(&self.ebpf, daddr_net) else {
            // 不是我们改写的包（正常回环流量），丢弃。
            self.stats.unknown_slot.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        let Some(target) = orig_dst_to_addr(&dst) else {
            self.stats.unknown_slot.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };

        // 记下 slot → App，回包时按 slot 找回
        let slot = udp_addr_slot(daddr_net).unwrap_or(0);
        self.slots.bind(slot, src, target);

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

    /// 从隧道回包 → 发给 App。
    ///
    /// # 源地址的分工：用户态只写标记，内核负责还原
    ///
    /// App 的 socket 发往的是原始目标（8.8.8.8:53），回包源地址必须
    /// 恰好是它，否则 `connect()` 过的 UDP socket 会静默丢弃 —— 实测确认
    /// （源地址不匹配时 `recvfrom` 永远超时，抓包能看到包已到达）。
    ///
    /// 但源地址**不能在这里伪造完整**：
    ///
    /// * 源端口由 socket bind 决定，一个 relay socket 只有一个源端口，
    ///   伪造不出 DNS 需要的 53。
    /// * relay 发出的回包 `dst` 是 App 真实地址，会被挂在物理网卡 egress
    ///   的 TC 程序再次改写成 `127.slot:UDP_PORT` 送回自己 —— 死循环。
    ///
    /// 所以这里只用 `IP_PKTINFO` 把源 **IP** 写成标记地址 `127.a.b.c`
    /// （不需要 `IP_TRANSPARENT`，那个是用来 bind 非本机地址的），
    /// 由内核 TC 的 egress 钩子按 slot 还原成原始目标的地址**与端口**。
    pub fn deliver_from_tunnel(&self, pkt: &UdpPacket) -> io::Result<()> {
        // `pkt.peer` 是**原始目标**（隧道对端），按它找回发过包的 App。
        let targets = self.slots.apps_for_target(pkt.peer);
        if targets.is_empty() {
            // 没有对应会话：App 可能已经关了。丢弃即可。
            return Ok(());
        }

        let mut first_err = None;
        for (slot, app) in targets {
            if let Err(e) = self.send_to_app(slot, app, &pkt.payload) {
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

    /// 用带 `IP_PKTINFO` 的 `sendmsg` 发一个还原用的回包。
    ///
    /// 源 IP 写 `127.a.b.c`（slot 标记），内核 TC 出站钩子会把它连同
    /// 源端口一起改回原始目标。
    fn send_to_app(&self, slot: u32, app: SocketAddr, payload: &[u8]) -> io::Result<()> {
        // TC 只接管 IPv4 回包（v6 目标没有 127/8 标记可用）。v6 会话退回
        // 普通 sendto —— 源地址不对会被丢弃，但至少不会串到别的会话。
        let IpAddr::V4(app_ip) = app.ip() else {
            self.sock.try_send_to(payload, app)?;
            return Ok(());
        };

        // `udp_slot_addr` 返回的是**内存里就是** [127, a, b, c] 的 u32
        // （它与内核 `bpf_sock_addr.user_ip4` 的 `__be32` 语义对齐）。
        // `in_addr.s_addr` 也按内存字节解释，所以直接透传，不做换序 ——
        // 中间任何一次 swap 都会得到 `69.35.1.127` 这种反向地址。
        let marker = udp_slot_addr(slot);
        let pktinfo = libc::in_pktinfo {
            ipi_ifindex: 0,
            ipi_spec_dst: libc::in_addr { s_addr: marker },
            ipi_addr: libc::in_addr { s_addr: 0 },
        };

        let mut dst: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        dst.sin_family = libc::AF_INET as libc::sa_family_t;
        dst.sin_port = app.port().to_be();
        dst.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(app_ip.octets()) };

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

        // SAFETY: `cbuf` 足够容纳一个 cmsghdr + in_pktinfo（各 16/12 字节，
        // 对齐后 32 字节以内）；`msg` 的所有指针都指向本函数栈上的有效缓冲区。
        unsafe {
            msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
            // `CMSG_SPACE` / `CMSG_LEN` 收 `c_uint`，返回 `c_uint`；而
            // `msg_controllen` 与 `cmsg_len` 的宽度随 target 变（android 是
            // u32、gnu 是 u64），一律 `as _` 让编译器按目标类型收敛。
            msg.msg_controllen =
                libc::CMSG_SPACE(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;

            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(io::Error::other("CMSG_FIRSTHDR 返回空"));
            }
            (*cmsg).cmsg_level = libc::IPPROTO_IP;
            (*cmsg).cmsg_type = libc::IP_PKTINFO;
            (*cmsg).cmsg_len =
                libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as _;
            std::ptr::copy_nonoverlapping(
                &pktinfo as *const libc::in_pktinfo as *const u8,
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<libc::in_pktinfo>(),
            );
        }

        // SAFETY: `msg` 已完整初始化，fd 有效。
        let n = unsafe { libc::sendmsg(self.sock.as_raw_fd(), &msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// 给 socket 开 `IP_PKTINFO`。
///
/// # 为什么必须要
///
/// TC 把目的地址改成 `127.a.b.c`，用户态靠 `IP_PKTINFO` 的 `ipi_addr`
/// 读回这个地址才能解出 slot。不开的话 `recvmsg` 拿不到控制消息，
/// 所有包都会被当成「未知 slot」丢弃。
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

/// 从 `IP_PKTINFO` 控制消息里取出真实目的地址（网络序 u32）。
pub fn parse_pktinfo(cmsg: &libc::cmsghdr) -> Option<u32> {
    // SAFETY: 调用方保证 `cmsg` 指向有效的控制消息，且 `cmsg_len` 覆盖数据。
    unsafe {
        if cmsg.cmsg_level != libc::IPPROTO_IP || cmsg.cmsg_type != libc::IP_PKTINFO {
            return None;
        }
        let data = (cmsg as *const libc::cmsghdr as *const u8)
            .add(std::mem::size_of::<libc::cmsghdr>());
        let pi = data as *const libc::in_pktinfo;
        Some((*pi).ipi_addr.s_addr)
    }
}

/// 一次 `recvmsg`，同时取出「真实目的地址」与「发送方地址」。
///
/// 返回 `Ok(None)` 表示 `EAGAIN`（本轮已读完）。
fn recv_with_pktinfo(
    fd: libc::c_int,
    buf: &mut [u8],
    cbuf: &mut [u8],
) -> io::Result<Option<(usize, u32, SocketAddr)>> {
    let mut src: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut src as *mut libc::sockaddr_in as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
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

    // 遍历控制消息找 IP_PKTINFO
    let mut daddr = 0u32;
    // SAFETY: `msg` 由 recvmsg 填充；CMSG_FIRSTHDR/NXTHDR 保证指针在
    // msg_control 缓冲区内。
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if let Some(a) = parse_pktinfo(&*cmsg) {
                daddr = a;
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    if daddr == 0 {
        return Err(io::Error::other("recvmsg 没有 IP_PKTINFO（setsockopt 未生效？）"));
    }

    // SAFETY: `src` 由 recvmsg 填充为 AF_INET sockaddr_in。
    let ip = Ipv4Addr::from(u32::from_be(src.sin_addr.s_addr));
    let port = u16::from_be(src.sin_port);
    Ok(Some((n as usize, daddr, SocketAddr::new(IpAddr::V4(ip), port))))
}

/// 从目的地址解出 slot，并查原始目标。
pub fn resolve_slot(ebpf: &EbpfManager, daddr_net: u32) -> Option<OrigDst> {
    let slot = udp_addr_slot(daddr_net)?;
    // 低于 UDP_SLOT_MIN 的值（如 127.0.0.1）不是 slot，是正常回环流量
    if slot < UDP_SLOT_MIN {
        return None;
    }
    ebpf.lookup_udp_target(slot).ok()
}

/// `OrigDst` → `SocketAddr`。
pub fn orig_dst_to_addr(dst: &OrigDst) -> Option<SocketAddr> {
    let port = u16::from_be(dst.port);
    match dst.family {
        2 => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(
                dst.ip_raw[0],
                dst.ip_raw[1],
                dst.ip_raw[2],
                dst.ip_raw[3],
            )),
            port,
        )),
        10 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&dst.ip_raw);
            let v6 = std::net::Ipv6Addr::from(o);
            match v6.to_ipv4_mapped() {
                Some(v4) => Some(SocketAddr::new(IpAddr::V4(v4), port)),
                None => Some(SocketAddr::new(IpAddr::V6(v6), port)),
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_table_isolates_by_slot() {
        let t = SlotTable::default();
        let a: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        let ta: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let tb: SocketAddr = "1.1.1.1:53".parse().unwrap();
        t.bind(0x0001_0001, a, ta);
        t.bind(0x0002_0002, b, tb);

        assert_eq!(t.app_of(0x0001_0001), Some(a));
        assert_eq!(t.app_of(0x0002_0002), Some(b));
        assert_eq!(t.app_of(0x0003_0003), None);
        // 按原始目标反查（隧道回包路径）
        assert_eq!(t.apps_for_target(ta), vec![(0x0001_0001, a)]);
        assert_eq!(t.apps_for_target(tb), vec![(0x0002_0002, b)]);
        assert!(t.apps_for_target("9.9.9.9:53".parse().unwrap()).is_empty());
    }

    #[test]
    fn slot_table_fans_out_to_every_app_sharing_a_target() {
        // 多个 App 查同一个 DNS：回包必须每个 App 都投到，不能只投第一个。
        // 旧实现 `break` 只返回一个，其余 App 永远解析失败且无任何日志。
        let t = SlotTable::default();
        let a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:2000".parse().unwrap();
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        t.bind(0x0001_0001, a, dns);
        t.bind(0x0002_0002, b, dns);

        let mut got = t.apps_for_target(dns);
        got.sort_by_key(|(slot, _)| *slot);
        assert_eq!(got, vec![(0x0001_0001, a), (0x0002_0002, b)]);
    }

    #[test]
    fn slot_table_dedups_repeated_queries_from_one_app() {
        // 同一个 App 连发 3 个查询 → 3 个 slot，但回包只能给这个 App 发 1 份。
        // 内核每个出站包都分配新 slot，不去重就会重复投递。
        let t = SlotTable::default();
        let a: SocketAddr = "10.0.0.1:1000".parse().unwrap();
        let dns: SocketAddr = "8.8.8.8:53".parse().unwrap();
        t.bind(0x0001_0001, a, dns);
        t.bind(0x0002_0002, a, dns);
        t.bind(0x0003_0003, a, dns);

        let got = t.apps_for_target(dns);
        assert_eq!(got.len(), 1, "同一 App 只该收一份，实际 {got:?}");
        assert_eq!(got[0].1, a);
    }

    #[test]
    fn slot_table_evicts() {
        let t = SlotTable::default();
        let a: SocketAddr = "127.0.0.1:1000".parse().unwrap();
        t.bind(0x0001_0001, a, "8.8.8.8:53".parse().unwrap());
        assert_eq!(t.evict_older_than(Duration::from_secs(60)), 0);
    }

    #[test]
    fn slot_min_excludes_plain_loopback() {
        // 127.0.0.1 解出的值低于 UDP_SLOT_MIN，必须被排除
        let plain = u32::from_ne_bytes([127, 0, 0, 1]);
        let slot = udp_addr_slot(plain).unwrap();
        assert!(slot < UDP_SLOT_MIN, "127.0.0.1 不该被当成 slot");
    }

    #[test]
    fn orig_dst_v4_to_addr() {
        let dst = OrigDst::from_v4(u32::from_ne_bytes([8, 8, 8, 8]), 53u16.to_be());
        let sa = orig_dst_to_addr(&dst).unwrap();
        assert_eq!(sa, "8.8.8.8:53".parse().unwrap());
    }

    #[test]
    fn orig_dst_v6_mapped_normalized() {
        let v6: std::net::Ipv6Addr = "::ffff:8.8.8.8".parse().unwrap();
        let o = v6.octets();
        let words = [
            u32::from_ne_bytes([o[0], o[1], o[2], o[3]]),
            u32::from_ne_bytes([o[4], o[5], o[6], o[7]]),
            u32::from_ne_bytes([o[8], o[9], o[10], o[11]]),
            u32::from_ne_bytes([o[12], o[13], o[14], o[15]]),
        ];
        let dst = OrigDst::from_v6(words, 53u16.to_be());
        let sa = orig_dst_to_addr(&dst).unwrap();
        assert_eq!(sa, "8.8.8.8:53".parse().unwrap());
        assert!(sa.is_ipv4());
    }

    #[test]
    fn bad_family_rejected() {
        let dst = OrigDst {
            family: 99,
            port: 0,
            ip_raw: [0u8; 16],
        };
        assert!(orig_dst_to_addr(&dst).is_none());
    }
}
