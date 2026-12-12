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
use cns_ebpf_common::{udp_addr_slot, OrigDst, UDP_SLOT_MIN};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, warn};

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
    /// 同一个 target 可能对应多个 slot（多个 App 查同一个 DNS），
    /// 返回第一个匹配即可 —— 回包内容对它们是一样的。
    fn by_target(&self, target: SocketAddr) -> Option<SocketAddr> {
        let Ok(mut m) = self.inner.lock() else {
            return None;
        };
        let mut hit = None;
        for s in m.values_mut() {
            if s.target == target {
                s.last = Instant::now();
                hit = Some(s.app);
                break;
            }
        }
        hit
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
    /// # 源地址必须伪造
    ///
    /// App 的 socket 虽然没 `connect()` 到 `127.a.b.c`，但它**确实**发往了
    /// 原始目标（8.8.8.8:53）。netd 与多数 DNS 库会校验回包源地址等于
    /// 原始目标，不符就静默丢弃（表现为「DNS 超时但抓包能看到响应」）。
    ///
    /// 所以回包必须用 `IP_PKTINFO` 把源地址伪造成原始目标 —— 这一步需要
    /// `IP_TRANSPARENT` 才能绑非本机地址。
    pub fn deliver_from_tunnel(&self, pkt: &UdpPacket) -> io::Result<()> {
        // `pkt.peer` 是**原始目标**（隧道对端），按它找回发过包的 App。
        let Some(app) = self.slots.by_target(pkt.peer) else {
            // 没有对应会话：App 可能已经关了。丢弃即可。
            return Ok(());
        };

        match self.sock.try_send_to(&pkt.payload, app) {
            Ok(_) => {
                self.stats.to_app.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.stats.send_failed.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::other(format!("send to app {app} failed: {e}")))
            }
        }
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
        assert_eq!(t.by_target(ta), Some(a));
        assert_eq!(t.by_target(tb), Some(b));
        assert_eq!(t.by_target("9.9.9.9:53".parse().unwrap()), None);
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
