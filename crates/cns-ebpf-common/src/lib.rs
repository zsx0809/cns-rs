//! cns-rs · eBPF 内核侧与用户态共享的内存布局
//!
//! # 这个 crate 为什么存在
//!
//! eBPF map 的 key/value 是**裸内存**：内核按内核侧的偏移写，用户态按用户态的
//! 偏移读。两边差一个字节，得到的就是「偶尔能连、偶尔连到莫名其妙的地址」这种
//! 既不崩也不报错的故障。
//!
//! 两边共用同一份定义，字段偏移由编译期断言钉住 —— 改错了在编译时炸，
//! 而不是在手机上炸。
//!
//! # 为什么 `#![no_std]`
//!
//! `crates/cns-ebpf-kern` 编到 `bpfel-unknown-none`，连 `Vec` 都没有。
//! 但 no_std crate **可以被 std crate 正常依赖**，所以加载器 crate 直接用。
//!
//! # 布局铁律
//!
//! 所有结构体 `#[repr(C)]`，字段顺序就是 ABI。不要重排、不要改宽度。
//! 每条都有编译期断言守着。

#![no_std]

// ============================================================================
//  配置 map 的 key
// ============================================================================

/// 本地 TCP 监听端口（connect4/6 的改写目标）
pub const CFG_TCP_PORT: u32 = 0;

/// 本地 UDP 中继端口（TC 程序的改写目标）
///
/// TC 把 UDP 目的地址改写成 `<token 地址>:UDP_RELAY_PORT`，端口固定用这一个。
/// 不同目标之间靠 token 地址区分：v4 用 `127.128.0.0/9` 的主机位（见
/// [`token_addr_v4`]），v6 用 `fd7a:7374:6572:6973::/64` 的后 64 位（见
/// [`token_addr_v6`]）。
pub const CFG_UDP_PORT: u32 = 1;

/// 代理自身 TGID，命中即放行（防自回环主手段）
///
/// 【为什么 TGID 而不是 PID】TGID 在同一进程的所有线程里都一样，而 setgid
/// 只对执行那一刻的线程生效，之后新建的线程会回到原 GID。
pub const CFG_PROXY_TGID: u32 = 2;

/// 代理自身 GID（双保险，0 = 不启用）
///
/// 【0 必须表示「不启用」】root 代理的 GID 就是 0，拿它当判据会把全机流量
/// 都当成「自己的」。
pub const CFG_PROXY_GID: u32 = 3;

/// 热开关：0 = 全量放行（钩子已挂但未接管）
pub const CFG_ENABLED: u32 = 4;

/// IPv6 出站：1 = 正常劫持，0 = connect6 直接拒绝逼应用回落 IPv4
pub const CFG_IPV6: u32 = 5;

/// UDP 接管总开关：1 = TC 改写 UDP，0 = TC 只放行
pub const CFG_UDP_ON: u32 = 6;

/// 回环接口（lo）的 ifindex —— TC 程序 `bpf_redirect` 的目标
pub const CFG_LO_IFINDEX: u32 = 7;

/// 配置数组大小。**必须比最大的 key 大 1**，否则 `Array` 越界查不到。
pub const CFG_MAX: u32 = 8;

// ============================================================================
//  map 名与程序名
// ============================================================================
//
// 名字是 ABI 的一部分：用户态按字符串查 map / 程序。

pub const MAP_CONFIG: &str = "cns_config_map";
pub const MAP_ALLOW_IP: &str = "cns_allow_ip_map";
pub const MAP_COOKIE_DST: &str = "cns_cookie_dst_map";
pub const MAP_TUPLE_DST: &str = "cns_tuple_dst_map";
/// token 表：token → 原始目标。connect/sendmsg 写，recvmsg 与用户态读。
pub const MAP_TOKEN: &str = "cns_token_map";
/// connected UDP 的 peer 缓存：socket cookie → 原始目标 + 已分配 token。
///
/// Android 内核上 connected UDP 的 `send()` 可能不触发 `udp*_sendmsg`，
/// 所以 `connect` 时必须把目标存下来，`sendmsg` 时复用。
pub const MAP_UDP_PEER: &str = "cns_udp_peer_map";

pub const PROG_CONNECT4: &str = "cns_connect4";
pub const PROG_CONNECT6: &str = "cns_connect6";
pub const PROG_SOCKOPS: &str = "cns_sockops";
/// UDP 的 cgroup 钩子程序名。四个方向各一个：
///
/// * `udp4_sendmsg` / `udp6_sendmsg` —— App 发 UDP，改写目标为 token
/// * `udp4_recvmsg` / `udp6_recvmsg` —— 回包兜底，把 token 还原成原始目标
pub const PROG_UDP4_SENDMSG: &str = "cns_udp4_sendmsg";
pub const PROG_UDP6_SENDMSG: &str = "cns_udp6_sendmsg";
pub const PROG_UDP4_RECVMSG: &str = "cns_udp4_recvmsg";
pub const PROG_UDP6_RECVMSG: &str = "cns_udp6_recvmsg";
/// `getpeername` 钩子：把 peer 从 token 还原成原始目标。
///
/// TCP 与 UDP 共用：TCP 侧 `accept` 之后用户态要靠它拿原始目标，
/// UDP 侧 connected socket 的 `getpeername()` 也要看到原始目标。
pub const PROG_GETPEERNAME4: &str = "cns_getpeername4";
pub const PROG_GETPEERNAME6: &str = "cns_getpeername6";

/// 旧版 TC 程序名 —— **仅为摘除历史残留而保留**。
///
/// TC 过滤器挂在 qdisc 上不随进程退出解绑，升级上来的机器上可能还留着一份
/// （指向已释放的 map，会把 UDP 改写到没人监听的端口）。启动/退出时按这两个
/// 名字各摘一遍。新版本内核对象里已经没有这两个程序了。
pub const PROG_TC_INGRESS: &str = "cns_tc_ingress";
pub const PROG_TC_EGRESS: &str = "cns_tc_egress";

// ============================================================================
//  map 容量
// ============================================================================
//
// 内核侧 `#[map]` 直接从这些常量取值，所以只有一个真值源。

/// cookie → 原始目标。握手完成时被 sockops 消费并删除。
pub const ENTRIES_COOKIE_DST: u32 = 65536;

/// 客户端四元组 → 原始目标。用户态 accept 后反查，查到即删。
pub const ENTRIES_TUPLE_DST: u32 = 65536;

/// token 双向表的容量。两张表一一对应，容量必须一致。
pub const ENTRIES_TOKEN: u32 = 65536;
/// peer 缓存条目数。
pub const ENTRIES_UDP_PEER: u32 = 16384;

/// 服务端地址白名单。一个域名可能解析出十几个 A/AAAA 记录，逐个登记。
pub const ENTRIES_ALLOW_IP: u32 = 256;

// ============================================================================
//  结构体
// ============================================================================

/// 原始目标地址：**20 字节**。
///
/// 布局：`family(2) + port(2) + ip_raw(16)`
///
/// # 为什么 `ip_raw: [u8; 16]` 而不是 union
///
/// Rust 没有匿名 union 的可移植写法，`repr(C)` union 在 no_std 下读写都要
/// unsafe。用 `[u8; 16]` 覆盖两种情况：IPv4 只用前 4 字节，其余补 0。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OrigDst {
    /// AF_INET = 2, AF_INET6 = 10
    pub family: u16,
    /// 网络字节序
    pub port: u16,
    /// IPv4 用前 4 字节，IPv6 用全部 16 字节，其余位补 0
    pub ip_raw: [u8; 16],
}

impl OrigDst {
    /// IPv4 版本。`ip4_net` 是**网络字节序**的 u32。
    pub const fn from_v4(ip4_net: u32, port_net: u16) -> Self {
        // 【必须一次 `transmute` 出整 16 字节】
        //
        // 写成 `let mut ip_raw = [0u8; 16]` 再部分赋值，LLVM 会识别出
        // 「4 字节数据 + 12 字节连续零」，合成 `memset(p+4, 0, 12)` 内建调用。
        // 编到 BPF 后是 `call -0x1` + `R_BPF_64_32 memset`，其函数体里有
        // **变量偏移写栈**，verifier 会拒绝。
        //
        // 按 u32 粒度一次成型，LLVM 看到的是三个定长 store。
        Self {
            family: 2,
            port: port_net,
            // SAFETY: `[u32; 4]` 与 `[u8; 16]` 同大小同对齐，transmute 恒安全。
            ip_raw: unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>([ip4_net, 0, 0, 0]) },
        }
    }

    /// IPv6 版本。`w` 是 4 个网络字节序 u32。
    pub const fn from_v6(w: [u32; 4], port_net: u16) -> Self {
        Self {
            family: 10,
            port: port_net,
            // SAFETY: 同 `from_v4`。
            ip_raw: unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>(w) },
        }
    }

    /// IPv4 部分（网络字节序 u32）。仅当 `family == 2` 时有意义。
    pub const fn ip4_net(&self) -> u32 {
        u32::from_ne_bytes([
            self.ip_raw[0],
            self.ip_raw[1],
            self.ip_raw[2],
            self.ip_raw[3],
        ])
    }

    /// IPv6 部分（4 个网络字节序 u32）。仅当 `family == 10` 时有意义。
    pub const fn ip6_words(&self) -> [u32; 4] {
        [
            u32::from_ne_bytes([
                self.ip_raw[0],
                self.ip_raw[1],
                self.ip_raw[2],
                self.ip_raw[3],
            ]),
            u32::from_ne_bytes([
                self.ip_raw[4],
                self.ip_raw[5],
                self.ip_raw[6],
                self.ip_raw[7],
            ]),
            u32::from_ne_bytes([
                self.ip_raw[8],
                self.ip_raw[9],
                self.ip_raw[10],
                self.ip_raw[11],
            ]),
            u32::from_ne_bytes([
                self.ip_raw[12],
                self.ip_raw[13],
                self.ip_raw[14],
                self.ip_raw[15],
            ]),
        ]
    }
}

/// 客户端四元组 key：**20 字节**。
///
/// `port` 是**网络字节序**：内核侧 `skops.local_port` 是主机序，
/// 写入前必须换序。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientTuple {
    /// AF_INET = 2, AF_INET6 = 10
    pub family: u16,
    /// 网络字节序
    pub port: u16,
    /// IPv4 用前 4 字节，IPv6 用全部 16 字节
    pub ip_raw: [u8; 16],
}

impl ClientTuple {
    pub const fn new_v4(ip4_net: u32, port_net: u16) -> Self {
        Self {
            family: 2,
            port: port_net,
            // SAFETY: 同 `OrigDst::from_v4` —— 一次成型，不合成 memset。
            ip_raw: unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>([ip4_net, 0, 0, 0]) },
        }
    }

    pub const fn new_v6(w: [u32; 4], port_net: u16) -> Self {
        Self {
            family: 10,
            port: port_net,
            // SAFETY: 同 `OrigDst::from_v6`。
            ip_raw: unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>(w) },
        }
    }
}

/// 服务端「直连放行」白名单 key：**20 字节**。
///
/// 语义：命中 = 该目标 `(IP, 端口)` 完全绕过隧道，直接走系统网络栈。
///
/// # 为什么必须带端口
///
/// 只匹配 IP 时，任何发往服务端 IP 上**任意端口**的连接都直连。免流场景下
/// 这是泄漏面 —— 用户在同一个 VPS 上还跑着别的服务（面板、SSH、其他代理口）
/// 时，那些连接会以真实 IP 直连出去，而用户以为全部走了隧道。
///
/// `port == 0` 表示「该 IP 的任意端口」，Rust 侧显式写才生效。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AllowIpKey {
    /// AF_INET = 2, AF_INET6 = 10
    pub family: u16,
    /// 网络字节序；0 表示任意端口
    pub port: u16,
    /// IPv4 用前 4 字节，IPv6 用全部 16 字节
    pub ip_raw: [u8; 16],
}

impl AllowIpKey {
    pub const fn new_v4(ip4_net: u32, port_net: u16) -> Self {
        Self {
            family: 2,
            port: port_net,
            // SAFETY: 同 `OrigDst::from_v4`。
            ip_raw: unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>([ip4_net, 0, 0, 0]) },
        }
    }

    pub const fn new_v6(w: [u32; 4], port_net: u16) -> Self {
        Self {
            family: 10,
            port: port_net,
            // SAFETY: 同 `OrigDst::from_v6`。
            ip_raw: unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>(w) },
        }
    }
}

// ============================================================================
//  UDP token —— cgroup 层的「原始目标」载体
// ============================================================================
//
// # 为什么 UDP 需要 token，而 TCP 不需要
//
// TCP 有 `connect` 钩子，能用 `bpf_get_socket_cookie` 拿到稳定标识；
// `sockops` 在握手完成时把 cookie 转成 `(回环, 本地端口)`，用户态 `accept()`
// 后按 peer 反查。
//
// UDP 没有握手，`recvmsg` 里也拿不到 cookie。所以 UDP 必须换一条把
// 「原始目标」带出去的路。
//
// # 方案照抄 bpf2socks 的 cgroup 版（而不是它的 TC 版）
//
// 这是本项目最关键的一次方向纠正，前后在 TC 上耗了三轮：
//
// bpf2socks 的 UDP 有**两套**实现，用途完全不同：
//
// * **cgroup 版**（`connect*` / `*_sendmsg` / `*_recvmsg` / `getpeername`）
//   —— 服务**本机 App**。这是主力路径。
// * **TC 版**（`classifier/ingress` + `classifier/egress`）—— 只服务
//   **热点**（`hotspotInterfaces`）。它的开关是
//   `"tcRedirect": hotspot_policy && ...`，没有热点就是 false。
//
// 之前照着它的 TC 版实现，又去 `steer-android` 找补丁 —— 但那个项目
// README 明写 `IPv6 ❌ 未做`，等于朝一个已知的死胡同走。事实也是：
// TC 版在本机跑通了改写（打点显示 `written` 一直在涨），可包永远到不了
// relay；因为 **TC egress 之后不再有路由决策**，改完的 dst 直接随原
// 出接口发出去就丢了，而 `bpf_redirect` 到 lo 又要跨 L2/RAW-IP 边界。
//
// # 数据流（本机 App，v4 / v6 完全对称）
//
// ```text
// App connect()/sendto()
//   → cgroup connect4/6：UDP 走这里，分配 token、写表、把目标改成 token:port
//   → cgroup udp4/6_sendmsg：复用 connect 阶段算好的 token（connected 复用）
//   → 包发往 token 地址（127.128/9 或 fd7a::/64），内核按本机地址投递
//   → relay socket（bind 0.0.0.0:BRIDGE_PORT）收到，IP_PKTINFO 读出 token
//   → 查表得原始目标 → 走隧道
//
// 隧道回包
//   → relay 用 IP_TRANSPARENT + IP_FREEBIND 建 socket，bind 到原始目标地址
//   → 源地址天然就是原始目标，直接发给 App，**不经任何 eBPF**
//   → cgroup udp4/6_recvmsg：兜底，若 user_ip 落在 token 前缀内就还原
// ```
//
// # 为什么回包不用 eBPF 还原
//
// `IP_TRANSPARENT` 让非本机地址也能 `bind`，`sendto` 出去的包源地址就是
// 那个地址。这比「伪造源地址再让 TC 改回来」少一整套机制，也不会遇到
// 「TC egress 之后没有路由决策」的问题。
//
// `recvmsg` 钩子保留作兜底：某些 App 用 `recvfrom` 时内核会把 peer 填成
// token 地址，那个钩子能把它改回去。

/// IPv4 token 前缀：`127.128.0.0/9`（bpf2socks 的默认值，一字不差）。
///
/// 用 /9 而不是 /8 是刻意的：避开 `127.0.0.0/16`（`127.0.0.1` 这类常用回环）
/// 与 `127.255.255.255` 广播，留出一整段没人会用的地址做标记。
pub const TOKEN_IPV4_PREFIX: [u8; 4] = [127, 128, 0, 0];

/// IPv4 token 前缀位数。
pub const TOKEN_IPV4_PREFIX_BITS: u32 = 9;

/// IPv4 token 前缀掩码（主机序）。
pub const TOKEN_IPV4_MASK: u32 = 0xFF80_0000;

/// IPv4 token 的随机主机位掩码（主机序）。
pub const TOKEN_IPV4_HOST_MASK: u32 = 0x007F_FFFF;

/// IPv6 token 前缀：`fd7a:7374:6572:6973::/64`（与 bpf2socks 一致）。
///
/// `fd` 是 ULA + 本地标志，`fd00::/8` 公网不会路由，本机路由表天然可达。
pub const TOKEN_IPV6_PREFIX: [u8; 16] = [
    0xfd, 0x7a, 0x73, 0x74, 0x65, 0x72, 0x69, 0x73, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// IPv6 token 前缀位数。后 64 位放随机 token。
pub const TOKEN_IPV6_PREFIX_BITS: u32 = 64;

/// 地址族常量。
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

/// 协议号。
pub const IPPROTO_UDP: u8 = 17;

/// `sockaddr` 的 socket 类型（cgroup 钩子里用它区分 TCP / UDP）。
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_DGRAM: u32 = 2;

// ============================================================================
//  表结构（全部对齐 bpf2socks 的 cgroup 版）
// ============================================================================

/// token 表的 key。
///
/// # 与 TC 版的根本区别：**以 token 为主体**
///
/// TC 版的 key 是「身份」（client + original），token 由 hash 算出；
/// cgroup 版的 key 是 **token 地址本身**，client 只是附加信息。
///
/// 原因是 `recvmsg` 钩子只拿得到 `user_ip` / `user_port`（即 token），
/// 拿不到「这个包原本发给谁」。所以 key 必须能被 token 反查。
///
/// 布局与 `bpf2socks_token_key` 逐字节对齐（40 字节）。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenKey {
    /// AF_INET = 2, AF_INET6 = 10
    pub family: u8,
    /// IPPROTO_UDP = 17
    pub protocol: u8,
    /// token 的端口（网络序）
    pub token_port: u16,
    /// token 地址（v4 用前 4 字节，内存字节序与包里一致）
    pub token_addr: [u8; 16],
    /// 客户端端口（网络序）。cgroup 本地流量填 0 —— 见 `new_local`
    pub client_port: u16,
    pub reserved: u16,
    /// 客户端地址。cgroup 本地流量填全 0 —— 见 `new_local`
    pub client_addr: [u8; 16],
}

impl TokenKey {
    /// 本机 App 的 key：client 段全 0。
    ///
    /// # 为什么 client 填 0，不填 App 的真实地址
    ///
    /// `recvmsg` 钩子还原回包时，手上只有 token，**没有 client**。若 key 里
    /// 含真实 client 地址，回包那次查询必然 miss。
    ///
    /// 代价：同一 token 不能同时属于两个 client —— 但 token 是随机分配的，
    /// 且分配时先查表（`BPF_NOEXIST`），所以天然不会撞。
    pub const fn new_local(family: u8, token_port: u16, token_addr: [u8; 16]) -> Self {
        Self {
            family,
            protocol: IPPROTO_UDP,
            token_port,
            token_addr,
            client_port: 0,
            reserved: 0,
            client_addr: [0u8; 16],
        }
    }

    /// v4 便捷构造：`token_addr` 只取前 4 字节，其余补 0。
    pub const fn new_local_v4(token_port: u16, token_addr: u32) -> Self {
        // SAFETY: `[u32; 4]` 与 `[u8; 16]` 同大小同对齐。
        Self::new_local(
            AF_INET,
            token_port,
            unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>([token_addr, 0, 0, 0]) },
        )
    }
}

/// token 表的 value：原始目标。
///
/// 布局与 `bpf2socks_original_dst` 对齐（24 字节）。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OrigDstUdp {
    /// AF_INET = 2, AF_INET6 = 10
    pub family: u8,
    /// IPPROTO_UDP = 17
    pub protocol: u8,
    /// 原始目标端口（网络序）
    pub port: u16,
    /// 原始目标地址（v4 用前 4 字节）
    pub addr: [u8; 16],
    /// `ORIGINAL_DST_FLAG_CONNECTED_UDP` 等标志
    pub flags: u8,
    pub reserved: [u8; 3],
    /// 分配该 token 的进程 uid（策略用，0 = 未知）
    pub uid: u32,
}

/// `OrigDstUdp::flags`：该 token 属于一个 connected UDP socket。
///
/// `sendmsg` 看到这个标志时复用 `connect` 阶段算好的 token，而不是重新
/// 分配 —— 否则同一 socket 的每个 send 都会换一个 token。
pub const ORIGINAL_DST_FLAG_CONNECTED_UDP: u8 = 1;

impl OrigDstUdp {
    pub const fn new(family: u8, port: u16, addr: [u8; 16], flags: u8, uid: u32) -> Self {
        Self {
            family,
            protocol: IPPROTO_UDP,
            port,
            addr,
            flags,
            reserved: [0; 3],
            uid,
        }
    }

    pub const fn new_v4(port: u16, addr: u32, flags: u8, uid: u32) -> Self {
        // SAFETY: 同 `TokenKey::new_local_v4`。
        Self::new(
            AF_INET,
            port,
            unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>([addr, 0, 0, 0]) },
            flags,
            uid,
        )
    }

    /// v4 地址（网络序 u32）。
    pub const fn addr_v4(&self) -> u32 {
        u32::from_ne_bytes([self.addr[0], self.addr[1], self.addr[2], self.addr[3]])
    }
}

/// connected UDP 的 peer 缓存 key。
///
/// `connect()` 时把原始目标存进这张表（按 socket cookie），`sendmsg` 时
/// 取出复用 —— 因为 Android 内核上 **connected UDP 的 `send()` 可能根本
/// 不触发 `udp*_sendmsg`**（bpf2socks 的注释原话：
/// `Connected UDP send() may not hit UDP_SENDMSG on Android kernels`）。
///
/// 布局与 `bpf2socks_udp_peer_key` 对齐（16 字节）。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UdpPeerKey {
    pub cookie: u64,
    pub family: u8,
    pub reserved: [u8; 7],
}

/// peer 缓存的值：原始目标 + 已分配的 token。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UdpPeerValue {
    /// AF_INET = 2, AF_INET6 = 10
    pub family: u8,
    pub protocol: u8,
    /// 原始目标端口（网络序）
    pub port: u16,
    /// 原始目标地址
    pub addr: [u8; 16],
    /// 已分配的 token 端口（网络序）
    pub token_port: u16,
    pub reserved: [u8; 2],
    /// 已分配的 token 地址
    pub token_addr: [u8; 16],
}

impl UdpPeerKey {
    pub const fn new(cookie: u64, family: u8) -> Self {
        Self {
            cookie,
            family,
            reserved: [0; 7],
        }
    }
}

// ============================================================================
//  token 地址工具
// ============================================================================

/// 把 token（网络序 u32）转成「落在前缀内的地址」。
///
/// 只保留低 23 位主机位，再或上前缀。随机 token 由内核用
/// `bpf_get_prandom_u32` 生成后过这个函数，保证一定落在 `127.128/9` 内。
pub const fn token_addr_v4(token_host: u32) -> u32 {
    let host = token_host & TOKEN_IPV4_HOST_MASK;
    // 避开两个不可投递的边界：全 0（网段地址）与全 1（广播）。
    let host = if host == 0 || host == TOKEN_IPV4_HOST_MASK {
        (host ^ 0x0055_5555) & TOKEN_IPV4_HOST_MASK
    } else {
        host
    };
    let prefix = ((TOKEN_IPV4_PREFIX[0] as u32) << 24) | ((TOKEN_IPV4_PREFIX[1] as u32) << 16);
    u32::from_ne_bytes((prefix | host).to_be_bytes())
}

/// 地址（网络序 u32）是否落在 IPv4 token 前缀内。
pub const fn is_token_addr_v4(addr_net: u32) -> bool {
    (u32::from_be(addr_net) & TOKEN_IPV4_MASK) == (0x7F80_0000 & TOKEN_IPV4_MASK)
}

/// 两个 u32 → v6 token 地址（前 8 字节固定为前缀）。
pub const fn token_addr_v6(h1: u32, h2: u32) -> [u8; 16] {
    let mut out = TOKEN_IPV6_PREFIX;
    let a = h1.to_be_bytes();
    let b = h2.to_be_bytes();
    out[8] = a[0];
    out[9] = a[1];
    out[10] = a[2];
    out[11] = a[3];
    out[12] = b[0];
    out[13] = b[1];
    out[14] = b[2];
    out[15] = b[3];
    out
}

/// 地址是否落在 IPv6 token 前缀内（只比前 8 字节）。
pub const fn is_token_addr_v6(addr: &[u8; 16]) -> bool {
    addr[0] == TOKEN_IPV6_PREFIX[0]
        && addr[1] == TOKEN_IPV6_PREFIX[1]
        && addr[2] == TOKEN_IPV6_PREFIX[2]
        && addr[3] == TOKEN_IPV6_PREFIX[3]
        && addr[4] == TOKEN_IPV6_PREFIX[4]
        && addr[5] == TOKEN_IPV6_PREFIX[5]
        && addr[6] == TOKEN_IPV6_PREFIX[6]
        && addr[7] == TOKEN_IPV6_PREFIX[7]
}

// ============================================================================
//  用户态 `Pod` 实现（feature = "host"）
// ============================================================================
//
// 用户态 `aya::maps::HashMap<K, V>` 要求 `K: Pod` / `V: Pod`。`Pod` 是 aya
// 定义的 `unsafe trait`，按孤儿规则必须写在类型所在的 crate。
//
// # SAFETY 论证（三条都成立才能 impl）
//
// 1. **无 padding 且可任意位模式**：字段全是整数或整数数组，任意字节序列
//    都是合法值，没有 niche、没有引用、没有 bool/enum。
// 2. **Copy**：都已 derive `Copy`。
// 3. **'static**：无泛型参数、无生命周期。
#[cfg(feature = "host")]
unsafe impl aya::Pod for OrigDst {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for ClientTuple {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for AllowIpKey {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for TokenKey {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for OrigDstUdp {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for UdpPeerKey {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for UdpPeerValue {}

// ============================================================================
//  编译期断言
// ============================================================================
//
// 布局一旦被改动，构建直接失败，而不是等到真机上出现
// 「偶尔连到莫名其妙的地址」。

const _: () = assert!(core::mem::size_of::<OrigDst>() == 20);
const _: () = assert!(core::mem::align_of::<OrigDst>() == 2);
const _: () = assert!(core::mem::size_of::<ClientTuple>() == 20);
const _: () = assert!(core::mem::align_of::<ClientTuple>() == 2);
const _: () = assert!(core::mem::size_of::<AllowIpKey>() == 20);
const _: () = assert!(core::mem::align_of::<AllowIpKey>() == 2);

/// 字段偏移断言。只查总长度不够 —— 可能「总长相同但字段错位」。
const _: () = assert!(core::mem::offset_of!(OrigDst, family) == 0);
const _: () = assert!(core::mem::offset_of!(OrigDst, port) == 2);
const _: () = assert!(core::mem::offset_of!(OrigDst, ip_raw) == 4);

const _: () = assert!(core::mem::offset_of!(ClientTuple, family) == 0);
const _: () = assert!(core::mem::offset_of!(ClientTuple, port) == 2);
const _: () = assert!(core::mem::offset_of!(ClientTuple, ip_raw) == 4);

const _: () = assert!(core::mem::offset_of!(AllowIpKey, family) == 0);
const _: () = assert!(core::mem::offset_of!(AllowIpKey, port) == 2);
const _: () = assert!(core::mem::offset_of!(AllowIpKey, ip_raw) == 4);

/// token 地址必须真的落在前缀内 —— 否则内核改写完，包会发到公网去。
const _: () = assert!(is_token_addr_v4(token_addr_v4(0x1234_5678)));
const _: () = assert!(is_token_addr_v4(token_addr_v4(0)));
const _: () = assert!(is_token_addr_v4(token_addr_v4(0x007F_FFFF)));

/// 两个边界 host 段必须被避开：`x.x.x.0`（网段地址）与广播。
const fn _token_host_not_edge(hash: u32) -> bool {
    let a = u32::from_be(token_addr_v4(hash)) & 0x007F_FFFF;
    a != 0 && a != 0x007F_FFFF
}
const _: () = assert!(_token_host_not_edge(0));
const _: () = assert!(_token_host_not_edge(0x007F_FFFF));

/// 普通回环（`127.0.0.1`）绝不能落进 token 前缀。
const _: () = assert!(!is_token_addr_v4(u32::from_ne_bytes([127, 0, 0, 1])));
const _: () = assert!(!is_token_addr_v4(u32::from_ne_bytes([127, 127, 255, 255])));

/// v6 token 必须落在 ULA 前缀内。
const _: () = assert!(is_token_addr_v6(&token_addr_v6(1, 2)));
const _: () = assert!(!is_token_addr_v6(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orig_dst_roundtrip_v4() {
        let d = OrigDst::from_v4(u32::from_ne_bytes([1, 2, 3, 4]), 0x5000);
        assert_eq!(d.family, 2);
        assert_eq!(d.port, 0x5000);
        assert_eq!(d.ip4_net(), u32::from_ne_bytes([1, 2, 3, 4]));
        assert_eq!(&d.ip_raw[4..], &[0u8; 12]);
    }

    #[test]
    fn orig_dst_roundtrip_v6() {
        let w = [1u32, 2, 3, 4];
        let d = OrigDst::from_v6(w, 0x01bb);
        assert_eq!(d.family, 10);
        assert_eq!(d.ip6_words(), w);
    }

    #[test]
    fn token_v4_always_in_prefix() {
        // hash 空间里抽一批，全部必须落在 /9 前缀内 —— 否则包会发到公网。
        for h in [0u32, 1, 0x1234_5678, 0x7FFF_FFFF, 0xFFFF_FFFF] {
            let a = token_addr_v4(h);
            assert!(is_token_addr_v4(a), "hash {h:#x} 生成的 {a:#x} 不在 token 前缀内");
        }
    }

    #[test]
    fn token_v4_avoids_host_edges() {
        // 全 0 会变成网段地址、全 1 会变成广播，两者都不可投递。
        for h in [0u32, 0x007F_FFFF] {
            let host = u32::from_be(token_addr_v4(h)) & 0x007F_FFFF;
            assert_ne!(host, 0, "hash {h:#x} 落到网段地址");
            assert_ne!(host, 0x007F_FFFF, "hash {h:#x} 落到广播地址");
        }
    }

    #[test]
    fn plain_loopback_is_never_a_token() {
        // 正常回环流量（尤其 127.0.0.1）绝不能被当成 token 去查表。
        for ip in [[127u8, 0, 0, 1], [127, 0, 0, 0], [127, 127, 255, 255], [8, 8, 8, 8]] {
            assert!(
                !is_token_addr_v4(u32::from_ne_bytes(ip)),
                "{}.{}.{}.{} 被误判成 token",
                ip[0], ip[1], ip[2], ip[3]
            );
        }
    }

    #[test]
    fn token_key_layout_matches_bpf2socks() {
        // 与 `bpf2socks_token_key` 逐字节对齐 —— 布局错了内核和用户态
        // 就在同一张表里读写不同的字节，症状是「查表恒 miss」。
        assert_eq!(core::mem::size_of::<TokenKey>(), 40);
        assert_eq!(core::mem::offset_of!(TokenKey, family), 0);
        assert_eq!(core::mem::offset_of!(TokenKey, token_port), 2);
        assert_eq!(core::mem::offset_of!(TokenKey, token_addr), 4);
        assert_eq!(core::mem::offset_of!(TokenKey, client_port), 20);
        assert_eq!(core::mem::offset_of!(TokenKey, client_addr), 24);
    }

    #[test]
    fn orig_dst_udp_layout() {
        // family(1) + protocol(1) + port(2) + addr(16) + flags(1) + reserved(3)
        // + uid(4) = 28。reserved 那 3 字节不是 padding，是为了让 uid 落在
        // 4 字节对齐边界上 —— 内核侧 `stx` 32 位写要求对齐。
        assert_eq!(core::mem::size_of::<OrigDstUdp>(), 28);
        assert_eq!(core::mem::offset_of!(OrigDstUdp, family), 0);
        assert_eq!(core::mem::offset_of!(OrigDstUdp, port), 2);
        assert_eq!(core::mem::offset_of!(OrigDstUdp, addr), 4);
        assert_eq!(core::mem::offset_of!(OrigDstUdp, flags), 20);
        assert_eq!(core::mem::offset_of!(OrigDstUdp, uid), 24);
    }

    #[test]
    fn udp_peer_layout() {
        assert_eq!(core::mem::size_of::<UdpPeerKey>(), 16);
        assert_eq!(core::mem::size_of::<UdpPeerValue>(), 40);
        assert_eq!(core::mem::offset_of!(UdpPeerValue, token_port), 20);
        assert_eq!(core::mem::offset_of!(UdpPeerValue, token_addr), 24);
    }

    #[test]
    fn local_token_key_has_zero_client() {
        // 回包还原时手上只有 token，client 段必须是 0，否则查表必 miss。
        let k = TokenKey::new_local_v4(0x1e61, u32::from_ne_bytes([127, 128, 1, 2]));
        assert_eq!(k.client_port, 0);
        assert_eq!(k.client_addr, [0u8; 16]);
        assert_eq!(k.family, AF_INET);
        assert_eq!(k.protocol, IPPROTO_UDP);
        assert_eq!(&k.token_addr[..4], &[127, 128, 1, 2]);
    }

    #[test]
    fn token_v6_in_ula_prefix() {
        for (h1, h2) in [(0u32, 0u32), (1, 2), (0xFFFF_FFFF, 0x1234_5678)] {
            let a = token_addr_v6(h1, h2);
            assert!(is_token_addr_v6(&a), "v6 token 不在 ULA 前缀内");
            assert_eq!(a[0], 0xfd, "v6 token 不是 ULA（fd00::/8）");
        }
    }

    #[test]
    fn normal_v6_is_never_a_token() {
        // 链路本地、全局单播、回环都不能被误判成 v6 token。
        assert!(!is_token_addr_v6(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        assert!(!is_token_addr_v6(&[0x24, 0x08, 0x87, 0x56, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!is_token_addr_v6(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    }

    #[test]
    fn allow_ip_key_layout() {
        let k = AllowIpKey::new_v4(u32::from_ne_bytes([1, 2, 3, 4]), 0x0d0a);
        assert_eq!(k.family, 2);
        assert_eq!(k.port, 0x0d0a);
        assert_eq!(&k.ip_raw[..4], &[1, 2, 3, 4]);
        assert_eq!(&k.ip_raw[4..], &[0u8; 12]);
    }
}
