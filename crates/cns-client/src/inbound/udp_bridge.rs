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
//! | 监听地址 | `socks5_udp_listen` | `0.0.0.0:bridge_port` + `[::]:bridge_port` |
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
//!   → 本模块按原始目标找回所有订阅它的 token 会话
//!   → 用**上行那个 socket** sendmsg，IP_PKTINFO 把源地址指定成 token
//!   → 源端口天然是 socket bind 的 bridge_port ✓
//!   → App 的内核严格匹配 peer == token:bridge_port，收下
//!   → recvmsg / getpeername 钩子把地址还原成原始目标，App 看到 8.8.8.8:53
//! ```
//!
//! # 【为什么回包源地址必须是 token，而不是原始目标】
//!
//! App 在 `connect()` 时 `user_ip4` 已被钩子改成 `token:bridge_port`，
//! socket 记录的 peer 就是 token。connected UDP socket 收包先做严格匹配
//! （实测 IP 与端口都必须相等，差一项就丢）：
//!
//! | peer | 实际源 | 结果 |
//! |---|---|---|
//! | `token:port` | `token:port` | ✓ |
//! | `token:port` | `token:53` | ✗ 丢 |
//! | `token:port` | `8.8.8.8:port` | ✗ 丢 |
//!
//! 早期实现 `bind` 到原始目标（`8.8.8.8:53`）再 sendto，回包在到达
//! `recvmsg` 钩子**之前**就被内核丢掉 —— `to_app` 照涨，App 一个包都收不到。
//! 这就是「DNS 解析失败」的直接原因。
//!
//! bpf2socks 用 `IP_TRANSPARENT` bind 到原始目标，但它在 pktinfo 里同样把
//! 源地址设成 `binding->token_addr` —— 结论一致，源地址只能是 token。
//!
//! # 【为什么复用上行 socket，而不是每目标建一个】
//!
//! 复用同一个 socket 的附带结果是**源端口自动等于 bridge_port**，
//! 正好是 App 期待的 peer 端口。于是不需要 `IP_TRANSPARENT`（v4）、
//! 不需要 bind 到 token、也不需要回包 socket 池。
//!
//! | 族 | TRANSPARENT | 结果 |
//! |---|---|---|
//! | v4 | 否 | ✓ 源 = token:bridge_port（`127/8` 有 loopback 特判）|
//! | v6 | 否 | ✗ `sendmsg` EINVAL |
//! | v6 | 是 | ✓ 源 = token:bridge_port |
//!
//! 一个坑：不能用一个**双栈** socket 兼顾两族。`AF_INET6` + `V6ONLY=0` 上
//! 用 `IP_PKTINFO` 伪造 v4 源地址，`sendmsg` 返回成功但内核静默丢包。
//! 本模块按族分开建 socket，各自用自己的 pktinfo —— 这是唯一稳的组合。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;

use crate::outbound::MuxTunnel;
use cns_core::protocol::{UdpPacket, MAX_DNS_MSG, MAX_DNS_QUERIES_PER_SESSION};
use cns_ebpf::EbpfManager;
use cns_ebpf_common::{is_token_addr_v4, is_token_addr_v6};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, warn};

/// 会话空闲多久后回收。DNS 这类短查询不会占着表不放。
const SESSION_TTL: Duration = Duration::from_secs(180);

/// 多久扫一次过期会话。
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// DNS 端口。命中就走服务端的 `DnsTcpOverUdp`，不走 httpUDP。
const DNS_PORT: u16 = 53;

/// 单次 DNS 操作（建连 / 一问一答）的硬上限。
///
/// 【必须有】`exchange` 里的 `read_exact` 本身没有超时。TCP 一旦半开
/// （对端静默消失，既不发数据也不发 FIN/RST），那个 await 就永远 Pending，
/// 这条查询的任务永久挂住、连接也无法回收。
///
/// 取 5 秒：健康路径一条查询 1 个 RTT（约 280ms），新建连接再加 1 个 RTT
/// （约 850ms），5 秒已经是它们的 5 倍以上。
const DNS_OP_TIMEOUT: Duration = Duration::from_secs(5);

/// 池里最多留几条空闲连接。
///
/// 每条连接在服务端占一个并发名额（`conn_sem`）。8 条足够覆盖手机端的并发
/// 突发（实测 2~3 qps，突发时几十条），又不会长期占着服务端名额。
const DNS_POOL_MAX_IDLE: usize = 8;

/// 服务端一条 DNS 会话最多服务这么多查询后主动关闭（与 `cns-server` 同源）。
const DNS_MAX_QUERIES_PER_CONN: u32 = MAX_DNS_QUERIES_PER_SESSION;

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
    /// 发送失败（回包 `sendmsg` 出错；v6 多半是没开 `IPV6_TRANSPARENT`）
    pub send_failed: AtomicU64,
    /// 【已废弃，恒为 0】
    ///
    /// 回包已改为复用上行 socket，不再建 per-target socket。字段保留只为
    /// `cns_rules.sh` / 统计行的解析兼容 —— 删掉会让脚本取值为空。
    pub reply_sock_failed: AtomicU64,
}

/// `token` → App 地址 + 原始目标。
#[derive(Clone, Copy)]
struct Session {
    app: SocketAddr,
    target: SocketAddr,
    last: Instant,
}

/// 会话表：同时维护 `token -> (app, target)` 与 `target -> {token: app}` 双向索引。
///
/// 上行按 token 查原始目标 O(1)；隧道回包按目标地址查所有订阅它的 App 也是 O(1)，
/// 不再每次回包锁表全量扫描 + 堆分配 Vec（高并发 UDP 下省掉大量锁内遍历）。
#[derive(Default)]
struct SessionTable {
    inner: Mutex<SessionMaps>,
}

#[derive(Default)]
struct SessionMaps {
    by_token: HashMap<[u8; 16], Session>,
    by_target: HashMap<SocketAddr, HashMap<[u8; 16], SocketAddr>>,
}

impl SessionTable {
    fn bind(&self, token: [u8; 16], app: SocketAddr, target: SocketAddr) {
        let now = Instant::now();
        if let Ok(mut m) = self.inner.lock() {
            if let Some(old) = m.by_token.insert(token, Session { app, target, last: now }) {
                if old.target != target {
                    if let Some(apps) = m.by_target.get_mut(&old.target) {
                        apps.remove(&token);
                        if apps.is_empty() {
                            m.by_target.remove(&old.target);
                        }
                    }
                }
            }
            m.by_target.entry(target).or_default().insert(token, app);
        }
    }

    fn app_of(&self, token: &[u8; 16]) -> Option<SocketAddr> {
        self.inner.lock().ok()?.by_token.get(token).map(|s| s.app)
    }

    /// 按原始目标反查所有指向它的会话。返回条数通常极小（1~几条），只在小表上迭代。
    fn sessions_for_target(&self, target: SocketAddr) -> Vec<([u8; 16], SocketAddr)> {
        let Ok(m) = self.inner.lock() else {
            return Vec::new();
        };
        match m.by_target.get(&target) {
            Some(apps) => apps.iter().map(|(t, a)| (*t, *a)).collect(),
            None => Vec::new(),
        }
    }

    fn evict_older_than(&self, age: Duration) -> usize {
        let Ok(mut m) = self.inner.lock() else {
            return 0;
        };
        let now = Instant::now();
        let expired: Vec<([u8; 16], SocketAddr)> = m
            .by_token
            .iter()
            .filter(|(_, s)| now.saturating_duration_since(s.last) >= age)
            .map(|(t, s)| (*t, s.target))
            .collect();
        let n = expired.len();
        for (token, target) in expired {
            m.by_token.remove(&token);
            if let Some(apps) = m.by_target.get_mut(&target) {
                apps.remove(&token);
                if apps.is_empty() {
                    m.by_target.remove(&target);
                }
            }
        }
        n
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

unsafe fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = libc::fcntl(fd, libc::F_GETFL);
    if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// DNS 查询走「TCP 进隧道」所需的配置。
///
/// # 为什么 DNS 要走独立会话，而不是 httpUDP
///
/// 设备上的 DNS 服务器是运营商地址（中国移动 `120.80.80.80` 之类）。
/// 走 httpUDP 时服务端只是把包原样 `send_to(pkt.peer)`，而它在境外，
/// **够不到运营商内网 DNS** —— 查询有去无回，表现为「DNS 全挂、TCP 却正常」。
///
/// 服务端另有一条 `SessionType::DnsTcpOverUdp`：`CONNECT <dns>:53` 会把
/// TCP 流上的 `[2 字节大端长度][DNS 报文]` 拆开、转 UDP 发给它自己配置的
/// `dns_upstream`，再按同格式回写。客户端只需要把目标写成**公网 DNS** 即可 ——
/// DNS 报文里只有「查什么域名」，没有「问哪台服务器」，所以换成公网 DNS
/// 语义完全不变，回包照原样投回原 token 就行。
#[derive(Clone)]
pub struct DnsCfg {
    /// 公网 DNS 上游，形如 `8.8.8.8:53` / `[2001:4860:4860::8888]:53`。
    pub upstream: String,
    pub config: crate::config::ClientConfig,
    pub cipher: Arc<cns_core::crypto::CuteBiCipher>,
}

/// 一条复用的 DNS 会话。
///
/// 服务端 `handle_dns_tcp_over_udp` 本来就是**单连接多查询**（一问一答循环，
/// 满 `MAX_DNS_QUERIES_PER_SESSION` 条才关），双向密钥流游标跨查询连续推进。
/// 客户端以前每条查询都新开一条 TCP —— 每次多花一个建连 RTT + 一个握手 RTT。
struct DnsConn {
    stream: tokio::net::TcpStream,
    /// 客户端 → 服务端方向的累计密钥流游标（与服务端 `in_sub` 对称）
    out_sub: usize,
    /// 服务端 → 客户端方向的累计密钥流游标（与服务端 `out_sub` 对称）
    in_sub: usize,
    /// 已读出但尚未消费的字节（握手响应后的粘包）
    pending: VecDeque<u8>,
    /// 这条连接已经服务过多少条查询。
    ///
    /// 服务端满 `MAX_DNS_QUERIES_PER_SESSION` 条会主动关闭，客户端在同一个计数上
    /// 提前退役这条连接，避免第 65 条查询打到已关闭的连接上白等一个 RTT。
    served: u32,
}

impl DnsConn {
    async fn connect(dns: &DnsCfg) -> io::Result<Self> {
        let (stream, sticky) = crate::outbound::tunnel::CnsClientTunnel::open_dns_session(
            &dns.upstream,
            &dns.config,
            &dns.cipher,
        )
        .await?;
        Ok(Self { stream, out_sub: 0, in_sub: 0, pending: VecDeque::from(sticky), served: 0 })
    }

    /// 读满 `out`：先吃 `pending`，剩下的从流里一次性补齐。
    ///
    /// 不能逐字节 `read_exact(1)` —— 一条应答几百字节就是几百次 syscall。
    async fn read_exact_from(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut filled = 0usize;
        while filled < out.len() {
            let Some(b) = self.pending.pop_front() else { break };
            out[filled] = b;
            filled += 1;
        }
        if filled < out.len() {
            self.stream.read_exact(&mut out[filled..]).await?;
        }
        Ok(())
    }

    /// 一次完整往返：`[len][query]` → `[len][answer]`，游标跨查询连续。
    async fn exchange(&mut self, dns: &DnsCfg, query: &[u8]) -> io::Result<Vec<u8>> {
        // 【必须按服务端相反的顺序做 cipher】
        //
        // 服务端 `handle_dns_tcp_over_udp` 先用 `in_sub` 解密 2 字节长度前缀，
        // 再用同一个游标继续解密报文 —— 两段共用一条连续密钥流。所以客户端
        // 也必须把 `[长度][报文]` 当成**一整段连续数据**混淆。
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(query);
        self.out_sub = dns.cipher.crypt_in_place(&mut framed, self.out_sub);
        self.stream.write_all(&framed).await?;
        self.stream.flush().await?;

        let mut len_buf = [0u8; 2];
        self.read_exact_from(&mut len_buf).await?;

        // 【先解密长度前缀，再据此读报文】
        // 顺序写反会拿密文长度去分配缓冲区，得到天文数字或截断。
        self.in_sub = dns.cipher.crypt_in_place(&mut len_buf, self.in_sub);
        let answer_len = u16::from_be_bytes(len_buf) as usize;
        if answer_len == 0 || answer_len > MAX_DNS_MSG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("DNS 应答长度非法：{answer_len}"),
            ));
        }
        let mut answer = vec![0u8; answer_len];
        self.read_exact_from(&mut answer).await?;
        self.in_sub = dns.cipher.crypt_in_place(&mut answer, self.in_sub);
        Ok(answer)
    }
}

/// DNS 连接池。
///
/// # 为什么不再用「一把锁 + 一条连接」
///
/// 旧实现用 `Mutex<Option<DnsConn>>` 把**所有** DNS 查询串成一条线，理由是
/// 服务端那条连接是顺序处理查询的（读一条 → 查上游 → 回一条），串行化后
/// 「写一条、读一条」天然对齐，不需要应答匹配。
///
/// 但 DNS 是每设备每秒几十次的高频路径，串行化的代价是：**任何一条查询慢，
/// 后面全部排队**。现场实测 608 条失败全部是「等 DNS 会话锁超过 20s」——
/// 锁被一条半开连接长期占住，全机 DNS 停摆。加超时只是把排队变成失败，
/// 没解决「串行」这个结构性缺陷。
///
/// 现在改成池：每条查询独占一条连接，池里没空闲就新建。并发度由池的大小
/// 和查询速率决定，**任何一条慢查询只影响它自己**。
///
/// # 为什么每条连接只能串行用
///
/// 服务端那条连接仍然是顺序处理的，所以一条连接同一时刻只给一条查询用
/// （`DnsConn` 不实现 `Sync` 的并发访问）。这正是「池」而不是「多路复用」
/// 的原因 —— 并发靠多条连接，不靠一条连接上的多路复用。
struct DnsPool {
    idle: tokio::sync::Mutex<Vec<DnsConn>>,
}

impl DnsPool {
    fn new() -> Self {
        Self { idle: tokio::sync::Mutex::new(Vec::new()) }
    }

    /// 取一条连接：优先用池里的空闲连接，没有就新建。
    ///
    /// 只在这个极短的临界区里持锁 —— 锁内不做任何 IO，所以不会出现
    /// 「一条查询卡住把所有人堵死」的情况。
    async fn take(&self, dns: &DnsCfg) -> io::Result<DnsConn> {
        let reuse = {
            let mut idle = self.idle.lock().await;
            idle.pop()
        };
        match reuse {
            Some(c) => Ok(c),
            None => bounded_connect(dns).await,
        }
    }

    /// 归还一条连接。已退役或池满就丢弃（drop 即关连接）。
    async fn put(&self, conn: DnsConn) {
        if conn.served >= DNS_MAX_QUERIES_PER_CONN {
            return;
        }
        let mut idle = self.idle.lock().await;
        if idle.len() < DNS_POOL_MAX_IDLE {
            idle.push(conn);
        }
    }

    async fn query(&self, dns: &DnsCfg, query: &[u8]) -> io::Result<Vec<u8>> {
        if query.is_empty() || query.len() > MAX_DNS_MSG {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "DNS 报文长度非法"));
        }

        let mut conn = self.take(dns).await?;
        let reused = conn.served > 0;

        // 【超时必须转成 result 里的 Err，不能用 `?` 抛出函数】那样会让这条
        // 可能已半开的连接绕过下面的丢弃分支，被 `put` 回池里继续复用。
        let result = match timeout(DNS_OP_TIMEOUT, conn.exchange(dns, query)).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DNS 一问一答超过 {DNS_OP_TIMEOUT:?}（连接可能已半开）"),
            )),
        };

        match result {
            Ok(answer) => {
                conn.served += 1;
                self.put(conn).await;
                Ok(answer)
            }
            Err(e) => {
                // 游标可能已错位，这条连接不可再信 —— 直接 drop，绝不回池。
                drop(conn);
                if !reused {
                    return Err(e);
                }
                // 复用连接失败最常见的原因是服务端满
                // `MAX_DNS_QUERIES_PER_SESSION` 条后主动关闭（或连接被回收）。
                // 重建一条再试一次，避免丢包。
                let mut fresh = bounded_connect(dns).await?;
                let answer =
                    timeout(DNS_OP_TIMEOUT, fresh.exchange(dns, query)).await.map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("DNS 一问一答超过 {DNS_OP_TIMEOUT:?}（新建连接）"),
                        )
                    })??;
                fresh.served = 1;
                self.put(fresh).await;
                Ok(answer)
            }
        }
    }
}

/// 建连也必须有界。
///
/// `open_handshake` 里的握手读写超时用的是 `config.timeout()`（默认 60 秒，
/// 这台设备配的是 600 秒）。而这一步在会话锁内 —— 一次握手卡住就是持锁
/// 十分钟，全机 DNS 跟着停摆。
async fn bounded_connect(dns: &DnsCfg) -> io::Result<DnsConn> {
    timeout(DNS_OP_TIMEOUT, DnsConn::connect(dns)).await.map_err(|_| {
        io::Error::new(io::ErrorKind::TimedOut, format!("DNS 建连超过 {DNS_OP_TIMEOUT:?}"))
    })?
}

/// 中继本体。
pub struct UdpBridge {
    /// v4 收发共用 socket：`0.0.0.0:bridge_port`（epoll 托管，消灭 2ms 忙轮询）。
    up4: AsyncFd<OwnedFd>,
    /// v6 收发共用 socket：`[::]:bridge_port`，`V6ONLY=1` + `IPV6_TRANSPARENT`。
    up6: AsyncFd<OwnedFd>,
    bridge_port: u16,
    ebpf: Arc<EbpfManager>,
    sessions: SessionTable,
    /// httpUDP 隧道句柄：上行直接 `udp_send_vec` 进隧道，同时持有它保活隧道 driver。
    /// 当前活跃的 httpUDP 隧道（隧道死亡时由后台看门狗用同一下行队列重建）。
    tunnel: std::sync::RwLock<MuxTunnel>,
    down_tx: mpsc::UnboundedSender<UdpPacket>,
    cfg: Arc<crate::config::ClientConfig>,
    cipher: Arc<cns_core::crypto::CuteBiCipher>,
    reconnect_notify: tokio::sync::Notify,
    stats: Arc<UdpBridgeStats>,
    /// DNS 查询走独立 TCP 会话所需的配置与密码器。
    dns: Option<DnsCfg>,
    /// DNS 连接池：每条查询独占一条连接，池里没空闲就新建。
    dns_pool: Arc<DnsPool>,
}

impl UdpBridge {
    /// 创建中继。
    pub async fn bind(
        bridge_port: u16,
        ebpf: Arc<EbpfManager>,
        cfg: Arc<crate::config::ClientConfig>,
        cipher: Arc<cns_core::crypto::CuteBiCipher>,
        dns: Option<DnsCfg>,
    ) -> io::Result<Arc<Self>> {
        ensure_token_v6_route();

        // SAFETY: bind_upstream 返回新创建、由 OwnedFd 独占所有权且已设 O_NONBLOCK 的 UDP socket fd，
        // 在 AsyncFd 存活期间不会被关闭或替换所有权。
        let up4 = unsafe { AsyncFd::register(bind_upstream(bridge_port, false)?)? };
        let up6 = unsafe { AsyncFd::register(bind_upstream(bridge_port, true)?)? };

        // 下行 channel 由 UdpBridge 自己持有 tx：隧道重连时 clone 一份新 tx 给新 driver，
        // 下行接收端 down_rx 永不因某一条隧道断开而关闭。
        let (down_tx, mut down_rx) = mpsc::unbounded_channel::<UdpPacket>();
        let tunnel = MuxTunnel::open(&cfg, &cipher, Some(down_tx.clone())).await?;

        let bridge = Arc::new(Self {
            up4,
            up6,
            bridge_port,
            ebpf,
            sessions: SessionTable::default(),
            tunnel: std::sync::RwLock::new(tunnel),
            down_tx,
            cfg,
            cipher,
            reconnect_notify: tokio::sync::Notify::new(),
            stats: Arc::new(UdpBridgeStats::default()),
            dns,
            dns_pool: Arc::new(DnsPool::new()),
        });

        // 下行回包分发任务（生命周期跟 bridge 绑定）
        let b_down = Arc::clone(&bridge);
        tokio::spawn(async move {
            while let Some(pkt) = down_rx.recv().await {
                let _ = b_down.deliver_from_tunnel(&pkt);
            }
        });

        // 隧道自愈看门狗：死了立即重建（失败后 5s 退避，防断网期间疯狂重拨）
        let b_wd = Arc::clone(&bridge);
        tokio::spawn(async move {
            loop {
                // 已存活则等通知或 3s 周期巡检
                let alive_now = b_wd.tunnel.read().map(|t| t.is_alive()).unwrap_or(false);
                if alive_now {
                    tokio::select! {
                        _ = b_wd.reconnect_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                    }
                    continue;
                }
                warn!("httpUDP tunnel is dead, reconnecting...");
                let open_fut = MuxTunnel::open(&b_wd.cfg, &b_wd.cipher, Some(b_wd.down_tx.clone()));
                match timeout(Duration::from_secs(10), open_fut).await {
                    Ok(Ok(t)) => {
                        if let Ok(mut w) = b_wd.tunnel.write() {
                            *w = t;
                        }
                        crate::logutil::warn_throttled("udp-tunnel-reconnected", 10_000, || {
                            "httpUDP tunnel reconnected successfully".to_string()
                        });
                    }
                    Ok(Err(e)) => {
                        debug!("httpUDP reconnect failed: {e}");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                    Err(_) => {
                        debug!("httpUDP reconnect timed out");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            }
        });

        Ok(bridge)
    }

    pub fn stats(&self) -> Arc<UdpBridgeStats> {
        Arc::clone(&self.stats)
    }

    /// 主循环：epoll 等两个 socket 任一可读，非阻塞排空已就绪报文后**立即同步处理**。
    ///
    /// * 消灭旧实现 `sleep(2ms)` 忙轮询（空闲时每秒 500 次无效唤醒 + 1000 次 recvmsg 系统调用）；
    /// * 非 DNS 包全程纯同步（查表 + `tunnel.udp_send_vec`），零 spawn、零 task 调度开销；
    /// * 只有需要等网络往返的 DNS 查询才 spawn 任务去查连接池。
    pub async fn run(self: Arc<Self>) -> io::Result<()> {
        // v4 / v6 各一块独立复用缓冲（select! 两个分支需要分别借用）
        let mut buf4 = vec![0u8; 65535];
        let mut buf6 = vec![0u8; 65535];
        let mut cbuf4 = [0u8; 128];
        let mut cbuf6 = [0u8; 128];
        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = sweep.tick() => {
                    let n = self.sessions.evict_older_than(SESSION_TTL);
                    if n > 0 {
                        debug!("udp_bridge 回收 {n} 个过期会话");
                    }
                }
                r = Self::drain_ready(&self.up4, true, &mut buf4, &mut cbuf4, &self) => {
                    if let Err(e) = r { debug!("udp_bridge v4 recv error: {e}"); }
                }
                r = Self::drain_ready(&self.up6, false, &mut buf6, &mut cbuf6, &self) => {
                    if let Err(e) = r { debug!("udp_bridge v6 recv error: {e}"); }
                }
            }
        }
    }

    async fn drain_ready(
        fd: &AsyncFd<OwnedFd>,
        expect_v4: bool,
        buf: &mut [u8],
        cbuf: &mut [u8],
        me: &Arc<Self>,
    ) -> io::Result<()> {
        // 单次唤醒最多连续处理 128 个包：既把 socket 队列抽干（水平触发前减少唤醒），
        // 又留出让出执行权的机会防止饿死另一方向。
        let mut guard = fd.readable().await?;
        for _ in 0..128 {
            match try_recv(fd.as_raw_fd(), buf, cbuf, expect_v4) {
                Ok(Some((n, token, is_v4, src))) => {
                    me.forward_one(&token, is_v4, src, &buf[..n])?;
                }
                Ok(None) => {
                    // try_recv 返回 None 意味着 recvmsg 已收到 EAGAIN：必须清除 tokio 就绪位，
                    // 否则下一次 readable() 会立即返回并空转。
                    guard.clear_ready();
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    guard.clear_ready();
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// 处理单个包：token → 原始目标 → 送隧道。
    fn forward_one(
        self: &Arc<Self>,
        token: &[u8; 16],
        is_v4: bool,
        src: SocketAddr,
        data: &[u8],
    ) -> io::Result<()> {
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

        // DNS（:53）走独立 TCP 会话，交给服务端的 DnsTcpOverUdp。
        if target.port() == DNS_PORT && self.dns.is_some() {
            self.forward_dns(*token, data);
            return Ok(());
        }

        // 非 DNS：直接送进 httpUDP 隧道（句柄由 self.tunnel 持有保活，不再误投回 App）。
        let send_res = self.tunnel.read().ok().map(|t| t.udp_send_vec(target, data.to_vec()));
        match send_res {
            Some(Ok(())) => {
                self.stats.to_tunnel.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            other => {
                self.stats.send_failed.fetch_add(1, Ordering::Relaxed);
                // 触发看门狗立即重连
                self.reconnect_notify.notify_one();
                let msg = match other {
                    Some(Err(e)) => format!("{e}"),
                    _ => "tunnel lock poisoned".to_string(),
                };
                Err(io::Error::other(format!("隧道发送失败：{msg}")))
            }
        }
    }

    /// 把一条 DNS 查询送进连接池，收到应答后直接投回原 token（不进 httpUDP 下行 channel）。
    fn forward_dns(self: &Arc<Self>, token: [u8; 16], query: &[u8]) {
        let Some(dns) = self.dns.clone() else {
            return;
        };
        let Some(app) = self.sessions.app_of(&token) else {
            return;
        };
        let fd = match app {
            SocketAddr::V4(_) => self.up4.as_raw_fd(),
            SocketAddr::V6(_) => self.up6.as_raw_fd(),
        };
        let stats = Arc::clone(&self.stats);
        let query = query.to_vec();
        let pool = Arc::clone(&self.dns_pool);
        // clone Arc<Self> 保活 up4/up6 socket，任务结束时自动释放，无需 fcntl dup fd
        let me = Arc::clone(self);

        tokio::spawn(async move {
            let _me = me;
            match pool.query(&dns, &query).await {
                Ok(answer) => {
                    stats.to_tunnel.fetch_add(1, Ordering::Relaxed);
                    let sent = match app {
                        SocketAddr::V4(_) => send_udp_pktinfo4(fd, &token, app, &answer),
                        SocketAddr::V6(_) => send_udp_pktinfo6(fd, &token, app, &answer),
                    };
                    if sent.is_err() {
                        stats.send_failed.fetch_add(1, Ordering::Relaxed);
                    } else {
                        stats.to_app.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(e) => {
                    stats.send_failed.fetch_add(1, Ordering::Relaxed);
                    warn!("dns roundtrip FAILED (upstream={}): {e}", dns.upstream);
                }
            }
        });
    }

    /// 查内核 token 表：token → 原始目标。
    fn resolve_target(&self, token: &[u8; 16], is_v4: bool) -> Option<SocketAddr> {
        let v = self.ebpf.lookup_udp_token(token, is_v4, self.bridge_port).ok()?;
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
    ///
    /// # 源地址必须是 token，不是原始目标
    ///
    /// App 在 `connect()` 阶段的 `user_ip4` 已被内核钩子改成 `token:bridge_port`，
    /// 所以这个 socket 记录的 peer 就是 token。connected UDP socket 收包时
    /// 内核先做一次严格匹配（实测：IP 与端口**都必须**相等，差一项就丢）：
    ///
    /// | peer | 实际源 | 结果 |
    /// |---|---|---|
    /// | `token:port` | `token:port` | ✓ |
    /// | `token:port` | `token:53` | ✗ 丢 |
    /// | `token:port` | `8.8.8.8:port` | ✗ 丢 |
    ///
    /// 早期实现把源地址设成原始目标（`bind` 到 `8.8.8.8:53` 再 sendto），
    /// 回包在到达 `recvmsg` 钩子之前就被内核丢掉 —— `to_app` 照涨，
    /// App 却一个包都收不到。这正是「DNS 解析失败」的直接原因。
    pub fn deliver_from_tunnel(&self, pkt: &UdpPacket) -> io::Result<()> {
        let targets = self.sessions.sessions_for_target(pkt.peer);
        if targets.is_empty() {
            return Ok(());
        }
        let mut first_err = None;
        for (token, app) in targets {
            match self.send_to_app(&token, app, &pkt.payload) {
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

    /// 用上行收包 socket 直接把回包投给 App，源地址由 `pktinfo` 指定为 token。
    ///
    /// # 为什么复用 `up4` / `up6` 而不是新建 socket
    ///
    /// `IP_PKTINFO` 能指定源地址，`sendmsg` 走同一个 socket 时源**端口**就
    /// 是它 bind 的 `bridge_port` —— 正好等于 App 记录的 peer 端口。
    /// 于是不需要 `IP_TRANSPARENT`、不需要 bind 到 token、也不需要回包 socket 池。
    ///
    /// 实测对照（v4 无需 TRANSPARENT，落在 `127/8` 特判内；v6 必须显式打开）：
    ///
    /// | 族 | TRANSPARENT | 结果 |
    /// |---|---|---|
    /// | v4 | 否 | ✓ 源 = token:bridge_port |
    /// | v6 | 否 | ✗ `sendmsg` EINVAL |
    /// | v6 | 是 | ✓ 源 = token:bridge_port |
    fn send_to_app(&self, token: &[u8; 16], app: SocketAddr, payload: &[u8]) -> io::Result<()> {
        match app {
            SocketAddr::V4(_) => send_udp_pktinfo4(self.up4.as_raw_fd(), token, app, payload),
            SocketAddr::V6(_) => send_udp_pktinfo6(self.up6.as_raw_fd(), token, app, payload),
        }
    }
}

/// `sendmsg` + 一条 pktinfo 控制消息。`sa` 是目标，`pi` 是源地址描述符。
///
/// # `CMSG_SPACE` 与 `CMSG_LEN` 不能混用
///
/// `CMSG_SPACE` 是「含对齐填充」的总长，`CMSG_LEN` 是头 + 数据的实际长度。
/// 缓冲区必须按 `CMSG_SPACE` 给，否则内核按 `cmsg_len` 校验会 EINVAL。
///
/// # SAFETY
///
/// `sa` / `pi` / `payload` 必须指向调用期间存活的有效内存，`sa` 按 `sa_len`
/// 声明的大小可读，`pi` 按 `pi_len` 可读；`level` / `type_` 需与 `pi` 的实际
/// 类型匹配（`IPPROTO_IP` + `IP_PKTINFO` + `in_pktinfo`，或
/// `IPPROTO_IPV6` + `IPV6_PKTINFO` + `in6_pktinfo`）。
#[allow(clippy::too_many_arguments)]
fn sendmsg_pktinfo(
    fd: RawFd,
    sa: *const libc::sockaddr,
    sa_len: libc::socklen_t,
    level: libc::c_int,
    type_: libc::c_int,
    pi: *const libc::c_void,
    pi_len: usize,
    payload: &[u8],
) -> io::Result<()> {
    let mut iov =
        libc::iovec { iov_base: payload.as_ptr() as *mut libc::c_void, iov_len: payload.len() };
    // SAFETY: 纯长度计算，无副作用。
    let space = unsafe { libc::CMSG_SPACE(pi_len as u32) } as usize;
    // in6_pktinfo(20B) 在 64 位 Linux 上 CMSG_SPACE = 40B，32 位为 36B；64B 栈缓冲绰绰有余，
    // 消除每个下行数据报一次的堆分配。
    let mut cbuf_storage = [0u8; 64];
    if space > cbuf_storage.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "pktinfo cmsg too large"));
    }
    let cbuf = &mut cbuf_storage[..space];
    // SAFETY: `msghdr` 全零是合法初值（指针为空、长度为零）。
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = sa as *mut libc::c_void;
    msg.msg_namelen = sa_len;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = space as _;

    // SAFETY: `msg` 的指针都指向本函数内的有效内存，`cbuf` 按 `CMSG_SPACE` 分配。
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "cmsg 空间不足"));
        }
        (*cmsg).cmsg_level = level;
        (*cmsg).cmsg_type = type_;
        (*cmsg).cmsg_len = libc::CMSG_LEN(pi_len as u32) as _;
        std::ptr::copy_nonoverlapping(pi as *const u8, libc::CMSG_DATA(cmsg), pi_len);

        if libc::sendmsg(fd, &msg, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// 给 App 发回包，源地址由 `IP_PKTINFO` 指定为 token。
///
/// # `ipi_spec_dst` 而不是 `ipi_addr`
///
/// `struct in_pktinfo` 三个字段：`ipi_ifindex`、`ipi_spec_dst`（**源地址**）、
/// `ipi_addr`（收包时的目的地址）。`sendmsg` 只认 `ipi_spec_dst`，
/// 填 `ipi_addr` 会被忽略，源地址退回 socket 的 bind 地址 —— 那就不是 token
/// 了，App 会当垃圾包丢掉。
///
/// v4 落在 `127/8` 内，内核对该段有 loopback 特判，**不需要** `IP_TRANSPARENT`。
fn send_udp_pktinfo4(
    fd: RawFd,
    token: &[u8; 16],
    dst: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let SocketAddr::V4(v4) = dst else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "v6 包发给了 v4 socket"));
    };

    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_port = v4.port().to_be();
    sa.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(v4.ip().octets()) };

    let mut pi: libc::in_pktinfo = unsafe { std::mem::zeroed() };
    pi.ipi_spec_dst =
        libc::in_addr { s_addr: u32::from_ne_bytes([token[0], token[1], token[2], token[3]]) };

    sendmsg_pktinfo(
        fd,
        &sa as *const libc::sockaddr_in as *const libc::sockaddr,
        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        libc::IPPROTO_IP,
        libc::IP_PKTINFO,
        &pi as *const libc::in_pktinfo as *const libc::c_void,
        std::mem::size_of::<libc::in_pktinfo>(),
        payload,
    )
}

/// 给 App 发回包，源地址由 `IPV6_PKTINFO` 指定为 token。
///
/// # v6 必须开 `IPV6_TRANSPARENT`
///
/// 实测：不开时 `sendmsg` 直接返回 `EINVAL`（不是"悄悄退回 bind 地址"）。
/// `fd7a:7374:6572:6973::/64` 需要一条 `local` 路由才被内核认作本机地址，
/// 该路由由 [`ensure_token_v6_route`] 在启动时补齐。
fn send_udp_pktinfo6(
    fd: RawFd,
    token: &[u8; 16],
    dst: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let SocketAddr::V6(v6) = dst else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "v4 包发给了 v6 socket"));
    };

    let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    sa.sin6_port = v6.port().to_be();
    sa.sin6_addr = libc::in6_addr { s6_addr: v6.ip().octets() };

    let mut pi: libc::in6_pktinfo = unsafe { std::mem::zeroed() };
    pi.ipi6_addr = libc::in6_addr { s6_addr: *token };

    sendmsg_pktinfo(
        fd,
        &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        libc::IPPROTO_IPV6,
        libc::IPV6_PKTINFO,
        &pi as *const libc::in6_pktinfo as *const libc::c_void,
        std::mem::size_of::<libc::in6_pktinfo>(),
        payload,
    )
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
            // 回包也走这个 socket，源地址由 `IPV6_PKTINFO` 指定成 token。
            // 不开 TRANSPARENT 时 `sendmsg` 直接 EINVAL（实测），不是退回 bind 地址。
            set_opt(fd, libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT, one)?;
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

/// 从某个 fd 收一个包；无数据返回 `Ok(None)`。
fn try_recv(
    fd: RawFd,
    buf: &mut [u8],
    cbuf: &mut [u8],
    expect_v4: bool,
) -> io::Result<Option<(usize, [u8; 16], bool, SocketAddr)>> {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut iov =
        libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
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
                    daddr = match Ipv6Addr::from(a).to_ipv4_mapped() {
                        Some(v4) => {
                            let mut d = [0u8; 16];
                            d[..4].copy_from_slice(&v4.octets());
                            d
                        }
                        None => a,
                    };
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
        libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE)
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
        (*h).nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16;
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
        assert!(Ipv6Addr::from(a).to_ipv4_mapped().is_some());
        assert!(Ipv6Addr::from([0xfd, 0x7a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
            .to_ipv4_mapped()
            .is_none());
    }

    /// 回包源地址必须是 token，且源端口必须是 bridge_port —— 两者差一项
    /// App 的 connected socket 就把包丢掉（这是 DNS 全挂的直接原因）。
    ///
    /// 闭环验证：建一个 connect 到 `token:port` 的 socket 冒充 App，
    /// 用 `send_udp_pktinfo4` 回一个包，断言能收到且 source 完全匹配。
    #[test]
    fn reply_source_must_be_token_and_bridge_port() {
        const BRIDGE: u16 = 27759;
        let mut tok = [0u8; 16];
        tok[..4].copy_from_slice(&[127, 128, 7, 9]);
        let token_ip = Ipv4Addr::new(tok[0], tok[1], tok[2], tok[3]);

        // 冒充 App：connect 到 token:bridge_port（钩子改写后的 peer）
        let app_fd = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
            assert!(fd >= 0, "app socket");
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = 0;
            sa.sin_addr = libc::in_addr { s_addr: 0 };
            assert_eq!(
                libc::bind(
                    fd,
                    &sa as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
                ),
                0
            );
            let mut me: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            assert_eq!(
                libc::getsockname(fd, &mut me as *mut _ as *mut libc::sockaddr, &mut len),
                0
            );

            let mut peer: libc::sockaddr_in = std::mem::zeroed();
            peer.sin_family = libc::AF_INET as libc::sa_family_t;
            peer.sin_port = BRIDGE.to_be();
            peer.sin_addr =
                libc::in_addr { s_addr: u32::from_ne_bytes([tok[0], tok[1], tok[2], tok[3]]) };
            assert_eq!(
                libc::connect(
                    fd,
                    &peer as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
                ),
                0
            );
            OwnedFd::from_raw_fd(fd)
        };

        // 回包：走 bridge socket，pktinfo 指定源 = token
        let bridge = bind_upstream(BRIDGE, false).expect("bind_upstream");
        let app: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), {
            // App 的实际端口从 getsockname 拿；这里用 connect 后的本地端口
            let mut me: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            unsafe {
                libc::getsockname(
                    app_fd.as_raw_fd(),
                    &mut me as *mut _ as *mut libc::sockaddr,
                    &mut len,
                );
            }
            u16::from_be(me.sin_port)
        });
        send_udp_pktinfo4(bridge.as_raw_fd(), &tok, app, b"pong").expect("sendmsg");

        // App 必须收到，且 source 就是 token:BRIDGE
        let mut buf = [0u8; 16];
        let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                app_fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                &mut ss as *mut _ as *mut libc::sockaddr,
                &mut len,
            )
        };
        assert!(n > 0, "App 没收到回包 —— 源地址没设成 token（这就是 DNS 挂的原因）");
        let from = unsafe { &*(&ss as *const _ as *const libc::sockaddr_in) };
        // `s_addr` 的内存字节就是网络序地址。`Ipv4Addr::from([u8;4])` 直接把它
        // 当八位组 —— 不能再经 `u32::from_ne_bytes` 绕一圈，那会反转两次。
        let src_ip = Ipv4Addr::from(from.sin_addr.s_addr.to_ne_bytes());
        assert_eq!(src_ip, token_ip, "回包源地址必须是 token，不能是原始目标");
        assert_eq!(u16::from_be(from.sin_port), BRIDGE, "回包源端口必须是 bridge_port");
    }

    /// DNS 目标必须走独立会话，不能被当成普通 UDP 塞进 httpUDP。
    ///
    /// 走 httpUDP 时服务端只是 `send_to(pkt.peer)`，而运营商 DNS
    /// （如 `120.80.80.80`）对境外服务端不可达 —— 这就是「TCP 正常但
    /// DNS 全挂」的根因。这条钉住「:53 走 DnsTcpOverUdp」的分流条件。
    #[test]
    fn dns_target_is_detected_by_port_53() {
        assert_eq!(DNS_PORT, 53);
        let dns: SocketAddr = "120.80.80.80:53".parse().unwrap();
        let dns6: SocketAddr = "[2408:8888:0:8888::8]:53".parse().unwrap();
        let normal: SocketAddr = "1.2.3.4:443".parse().unwrap();
        assert_eq!(dns.port(), DNS_PORT, "运营商 v4 DNS 必须命中");
        assert_eq!(dns6.port(), DNS_PORT, "运营商 v6 DNS 必须命中");
        assert_ne!(normal.port(), DNS_PORT, "普通 UDP 不应命中");
    }

    /// 服务端靠 `formatted_host.ends_with(":53")` 分流，所以客户端拼出来的
    /// 目标串必须以 `:53` 结尾 —— v6 带方括号时也一样。
    #[test]
    fn dns_upstream_string_ends_with_port_53() {
        for up in ["8.8.8.8:53", "[2001:4860:4860::8888]:53"] {
            let parsed: SocketAddr = up.parse().expect("upstream 必须是合法 SocketAddr");
            assert_eq!(parsed.port(), 53);
            assert!(up.ends_with(":53"), "{up} 必须以 :53 结尾，否则服务端不认");
        }
    }

    #[test]
    fn rtattr_header_layout() {
        let mut buf = [0u8; 8];
        write_rtattr_hdr(&mut buf, 0, 20, 1);
        assert_eq!(&buf[0..2], &20u16.to_ne_bytes());
        assert_eq!(&buf[2..4], &1u16.to_ne_bytes());
    }

    /// 同一条 DNS 会话上连续两条查询，游标必须跨查询连续推进。
    ///
    /// 这是复用的全部正确性所在：服务端 `handle_dns_tcp_over_udp` 的
    /// `in_sub` / `out_sub` 是**跨查询累加**的，客户端游标只要错一位，
    /// 第二条的长度前缀就会解成天文数字。
    ///
    /// 用一个内存里的假服务端复刻同样的分帧与加密顺序，跑两条查询。
    #[tokio::test]
    async fn dns_conn_keeps_cursor_across_queries() {
        use cns_core::crypto::CuteBiCipher;
        use tokio::net::TcpListener;

        let cipher = CuteBiCipher::new(b"cursor-test-key");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 假服务端：按服务端的顺序解密/加密，游标跨查询累加。
        let server_cipher = cipher.clone();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut in_sub = 0usize;
            let mut out_sub = 0usize;
            for _ in 0..2 {
                let mut len_buf = [0u8; 2];
                sock.read_exact(&mut len_buf).await.unwrap();
                in_sub = server_cipher.crypt_in_place(&mut len_buf, in_sub);
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut query = vec![0u8; len];
                sock.read_exact(&mut query).await.unwrap();
                in_sub = server_cipher.crypt_in_place(&mut query, in_sub);

                // 应答 = 查询内容原样回显，前缀带一个标记字节
                let mut answer = vec![b'A'];
                answer.extend_from_slice(&query);
                let mut framed = Vec::with_capacity(2 + answer.len());
                framed.extend_from_slice(&(answer.len() as u16).to_be_bytes());
                framed.extend_from_slice(&answer);
                out_sub = server_cipher.crypt_in_place(&mut framed, out_sub);
                sock.write_all(&framed).await.unwrap();
            }
        });

        // 客户端：不经过真实握手，直接拿 TcpStream 建 DnsConn 验证游标逻辑。
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut conn =
            DnsConn { stream, out_sub: 0, in_sub: 0, pending: VecDeque::new(), served: 0 };
        let dns = DnsCfg {
            upstream: "8.8.8.8:53".to_string(),
            config: crate::config::ClientConfig::default(),
            cipher: Arc::new(cipher),
        };

        let a1 = conn.exchange(&dns, b"query-one").await.unwrap();
        assert_eq!(a1, b"Aquery-one", "第一条应答错位");
        let a2 = conn.exchange(&dns, b"query-two").await.unwrap();
        assert_eq!(a2, b"Aquery-two", "第二条应答错位 —— 游标没跨查询推进");

        server.await.unwrap();
    }

    /// 半开连接必须让查询超时返回错误，且坏连接绝不能回到池里。
    ///
    /// 现场故障：复用中的 TCP 半开（对端静默消失，既不发数据也不发
    /// FIN/RST）时 `read_exact` 永远 Pending。旧实现还叠了一层「全程持锁」，
    /// 于是后续每条查询都堵在 `lock()` 上 —— 全机 DNS 挂掉、重启即恢复。
    ///
    /// 现在两层都要钉住：超时要在上界内返回，坏连接不能留在池里。
    /// 用一个只收不回的假服务端模拟半开：它读走查询但永不写应答。
    #[tokio::test]
    async fn dns_query_times_out_on_half_open_connection() {
        use cns_core::crypto::CuteBiCipher;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // 假服务端：接受连接、读走数据，然后什么也不回（半开）
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        // served=1 表示「这是一条复用来的连接」：失败后要触发重建重试路径。
        let conn = DnsConn { stream, out_sub: 0, in_sub: 0, pending: VecDeque::new(), served: 1 };
        // cns_server 指向一个必然被拒的端口：超时后会走「重建再试一次」那条
        // 路径，这里让它立刻失败，测试耗时就只剩一次 DNS_OP_TIMEOUT。
        let mut cfg = crate::config::ClientConfig::default();
        cfg.cns_server = "127.0.0.1:1".to_string();
        let dns = DnsCfg {
            upstream: "8.8.8.8:53".to_string(),
            config: cfg,
            cipher: Arc::new(CuteBiCipher::new(b"k")),
        };

        // 预置一条已建立的连接，模拟「取到半开连接」的真实路径
        let pool = DnsPool { idle: tokio::sync::Mutex::new(vec![conn]) };

        let started = Instant::now();
        let res = pool.query(&dns, b"query").await;
        let elapsed = started.elapsed();

        assert!(res.is_err(), "半开连接必须报错，而不是返回应答");
        assert!(
            elapsed < Duration::from_secs(10),
            "超时保护没生效：花了 {elapsed:?}（应在上界内返回）"
        );
        // 坏连接必须已被丢弃，否则下一条查询还会复用它、继续卡住
        assert!(pool.idle.lock().await.is_empty(), "超时后必须丢弃那条半开连接，不能回池");
    }
}
