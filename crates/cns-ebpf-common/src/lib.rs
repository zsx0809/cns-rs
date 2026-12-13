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
/// token 表：token 地址 → 原始目标。出站写、回程与用户态读，双向唯一一张表。
pub const MAP_TOKEN_REV: &str = "cns_token_rev_map";
pub const MAP_HEARTBEAT: &str = "cns_heartbeat_map";

pub const PROG_CONNECT4: &str = "cns_connect4";
pub const PROG_CONNECT6: &str = "cns_connect6";
pub const PROG_SOCKOPS: &str = "cns_sockops";
/// TC ingress：**仅用于摘除旧版本残留**，当前不再挂载/加载。
///
/// 早期版本把「App 出站」的正向改写挂在这里，但本机进程发出的包只走
/// qdisc egress，永远不经过 ingress —— relay 一个包都收不到。正向已合并
/// 进 [`PROG_TC_EGRESS`]，这个常量只为 detach 旧残留而保留。
pub const PROG_TC_INGRESS: &str = "cns_tc_ingress";
/// TC egress：**两个方向都在这里** —— 回程还原 src，正向改写 dst。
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
//  UDP token —— 把「原始目标」从 TC 程序带出去的载体
// ============================================================================
//
// # 为什么 UDP 需要 token，而 TCP 不需要
//
// TCP 有 `connect` 钩子，能用 `bpf_get_socket_cookie` 拿到稳定标识；
// `sockops` 在握手完成时把 cookie 转成 `(回环, 本地端口)`，用户态 `accept()`
// 后按 peer 反查。
//
// UDP 没有握手。而且 **TC 在 IP 层看不到 socket cookie** —— skb 里只有
// 五元组。所以 UDP 必须换一条把原始目标带出去的路径。
//
// # 方案：把「原始目标的 hash」编进一个专用前缀地址
//
// 借鉴 bpf2socks 的做法（它跑通了 v4 + v6 双栈 UDP）：
//
// * **v4**：`127.128.0.0/9` + 23 位 hash。用 /9 而不是 /8 是刻意的 ——
//   避开了 `127.0.0.0/16`（`127.0.0.1` 这类常用回环）与 `127.255.255.255`
//   广播，留出一整段没人会用的地址做标记。
// * **v6**：`fd7a:7374:6572:6973::/64` + 后 64 位双 hash。ULA 段（`fd00::/8`）
//   按 RFC 4193 就是给私有用途的，公网不会路由，本机路由表天然可达。
//
// hash 输入的 `TokenKey` 含 `(ifindex, family, protocol, client, original)`，
// 所以**同一个 App 到同一个目标永远拿到同一个 token**，回包能稳定反查；
// 而不同 App / 不同目标几乎不可能撞。
//
// # 为什么不用自增 slot
//
// 自增会让每个包换一个地址：同一目标的连续数据报被拆成多份 token，
// 回包时得维护多份会话，且 TCP 重传 / QUIC 多帧会互相覆盖。
// hash 是纯函数，天然幂等，出站只需写一张 token 表。

/// IPv4 token 前缀：`127.128.0.0/9`。前 9 位固定，后 23 位放 hash。
pub const TOKEN_IPV4_PREFIX: [u8; 4] = [127, 128, 0, 0];

/// IPv4 token 前缀掩码（主机序）。
pub const TOKEN_IPV4_MASK: u32 = 0xFF80_0000;

/// IPv4 token 的 hash 位数。
pub const TOKEN_IPV4_HOST_BITS: u32 = 23;

/// IPv6 token 前缀：`fd7a:7374:6572:6973::/64`。
///
/// 这串不是随手编的 —— `fd` 是 ULA + 本地标志，后面 15 字节按 RFC 4193
/// 该是随机生成的 global ID。选一组固定值只是为了让日志好认。
pub const TOKEN_IPV6_PREFIX: [u8; 16] = [
    0xfd, 0x7a, 0x73, 0x74, 0x65, 0x72, 0x69, 0x73, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// 地址族常量。
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

/// 协议号。
pub const IPPROTO_UDP: u8 = 17;

/// 原始目标的身份：够唯一即可，不要求可逆。
///
/// 布局按「先放变化大的、后放变化小的」排，让 hash 输入的前缀尽量分散。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenKey {
    /// 出接口 ifindex（换网卡后同一目标要算不同 token，避免旧条目串用）
    pub ifindex: u32,
    /// AF_INET = 2, AF_INET6 = 10
    pub family: u8,
    /// IPPROTO_UDP = 17
    pub protocol: u8,
    pub _pad: [u8; 2],
    /// 客户端（App）地址：v4 用前 4 字节
    pub client_addr: [u8; 16],
    /// 客户端端口（网络序）
    pub client_port: u16,
    /// 原始目标端口（网络序）
    pub original_port: u16,
    /// 原始目标地址：v4 用前 4 字节
    pub original_addr: [u8; 16],
}

impl TokenKey {
    /// 构造一个 IPv4 的 key。
    pub const fn new_v4(
        ifindex: u32,
        client_addr: u32,
        client_port: u16,
        original_addr: u32,
        original_port: u16,
    ) -> Self {
        // SAFETY: `[u32; 4]` 与 `[u8; 16]` 同大小同对齐，transmute 恒安全。
        Self {
            ifindex,
            family: 2,
            protocol: 17,
            _pad: [0; 2],
            client_addr: unsafe {
                core::mem::transmute::<[u32; 4], [u8; 16]>([client_addr, 0, 0, 0])
            },
            client_port,
            original_port,
            original_addr: unsafe {
                core::mem::transmute::<[u32; 4], [u8; 16]>([original_addr, 0, 0, 0])
            },
        }
    }

    /// 构造一个 IPv6 的 key。地址按**内存字节**传入（与包里的字节序一致）。
    pub const fn new_v6(
        ifindex: u32,
        client_addr: [u8; 16],
        client_port: u16,
        original_addr: [u8; 16],
        original_port: u16,
    ) -> Self {
        Self {
            ifindex,
            family: 10,
            protocol: 17,
            _pad: [0; 2],
            client_addr,
            client_port,
            original_port,
            original_addr,
        }
    }
}

/// 反向表的 key：只有 token 地址有意义。
///
/// # 为什么单独一个结构体，不复用 [`TokenKey`]
///
/// [`TokenKey`] 是**正向**的「身份」，含 `ifindex` / `client` / `original`，
/// 用来算 hash。反向表要回答的是「这个 token 是谁的」，而查询方
/// （用户态 relay、内核 egress 钩子）手上**只有 token 地址**，拿不到
/// 原始身份。所以反向 key 必须只由 token 地址构成，否则查不到。
///
/// egress 钩子还能多给一个 `client_addr`（回包的 dst），但用户态 relay
/// 给不出 —— 两边必须用同一个 key，所以 client 也不参与。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenRevKey {
    /// AF_INET = 2, AF_INET6 = 10
    pub family: u8,
    pub protocol: u8,
    pub _pad: [u8; 2],
    /// token 地址（v4 用前 4 字节，内存字节序与包里一致）
    pub token_addr: [u8; 16],
}

impl TokenRevKey {
    pub const fn new(family: u8, token_addr: [u8; 16]) -> Self {
        Self { family, protocol: 17, _pad: [0; 2], token_addr }
    }

    pub const fn new_v4(token_addr: u32) -> Self {
        // SAFETY: 同 `TokenKey::new_v4`。
        Self {
            family: 2,
            protocol: 17,
            _pad: [0; 2],
            token_addr: unsafe {
                core::mem::transmute::<[u32; 4], [u8; 16]>([token_addr, 0, 0, 0])
            },
        }
    }

    pub const fn new_v6(token_addr: [u8; 16]) -> Self {
        Self { family: 10, protocol: 17, _pad: [0; 2], token_addr }
    }
}

/// 双向表的值：token 反查回来的原始目标。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenValue {
    /// AF_INET = 2, AF_INET6 = 10
    pub family: u8,
    pub protocol: u8,
    pub _pad: [u8; 2],
    /// 原始目标端口（网络序）
    pub original_port: u16,
    pub _pad2: [u8; 2],
    /// 原始目标地址：v4 用前 4 字节
    pub original_addr: [u8; 16],
    /// 会话代数：守护重启后旧条目自动失效，避免读到上一个进程的残留
    pub generation: u32,
}

/// FNV-1a + 两轮 mix 的 32 位 hash。
///
/// `const fn` 是必须的：内核程序在 verifier 侧要求全静态，运行时用不可变
/// 的常量参数折叠能省一次完整计算。
#[inline(always)]
pub const fn hash_token_key(key: &TokenKey, salt: u32) -> u32 {
    // 【按字段喂入，不对整个结构体做字节循环】
    //
    // `slice::from_raw_parts(key, size_of::<TokenKey>())` + `while i < len`
    // 在 BPF 后端是「运行时长度循环」，verifier 要证明每次下标都在界内，
    // 展开后还可能与其它路径叠加导致状态爆炸；实测栈深度会冲到 368 字节，
    // 之后 LLVM 在压栈时用错寄存器（r11 是只读帧指针）→ `R11 is invalid`。
    //
    // 这里把 key 拆成 u32 / u16 / u8 逐字段喂入，循环边界全是编译期常量。
    let mut hash = 2_166_136_261u32 ^ salt;

    // 标量字段
    hash = mix_u32(hash, key.ifindex);
    hash = mix_u32(hash, ((key.family as u32) << 8) | key.protocol as u32);
    hash = mix_u32(hash, 0); // _pad

    // client_addr（16 字节）
    hash = mix_addr16(hash, &key.client_addr);
    hash = mix_u32(hash, ((key.client_port as u32) << 16) | key.original_port as u32);
    // original_addr（16 字节）
    hash = mix_addr16(hash, &key.original_addr);

    // 收尾 avalanche
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(0x7feb_352d);
    hash ^= hash >> 15;
    hash = hash.wrapping_mul(0x846c_a68b);
    hash ^= hash >> 16;
    hash
}

/// FNV 步进一个 u32（4 字节，字面量展开）。
#[inline(always)]
const fn mix_u32(mut h: u32, v: u32) -> u32 {
    let b = v.to_ne_bytes();
    h ^= b[0] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= b[1] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= b[2] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= b[3] as u32;
    h.wrapping_mul(16_777_619)
}

/// FNV 步进 16 字节地址。16 步全部手写，绝不出现运行时循环。
#[inline(always)]
const fn mix_addr16(mut h: u32, a: &[u8; 16]) -> u32 {
    h ^= a[0] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[1] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[2] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[3] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[4] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[5] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[6] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[7] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[8] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[9] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[10] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[11] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[12] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[13] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[14] as u32;
    h = h.wrapping_mul(16_777_619);
    h ^= a[15] as u32;
    h = h.wrapping_mul(16_777_619);
    h
}

/// token hash → IPv4 标记地址（网络字节序 u32）。
///
/// hash 只取低 23 位塞进前缀主机位。**避开两个边界**：全 0（会撞 `x.x.x.0`
/// 网段地址）与全 1（会撞广播），退回 hash 置换后的另一段。
#[inline(always)]
pub const fn token_addr_v4(hash: u32) -> u32 {
    let host = hash & 0x007F_FFFF;
    let host = if host == 0 || host == 0x007F_FFFF {
        // 两个边界都不可用：xor 一个常量换一个位置，仍在 23 位内。
        (host ^ 0x0055_5555) & 0x007F_FFFF
    } else {
        host
    };
    let prefix = ((TOKEN_IPV4_PREFIX[0] as u32) << 24) | ((TOKEN_IPV4_PREFIX[1] as u32) << 16);
    u32::from_ne_bytes((prefix | host).to_be_bytes())
}

/// 地址（网络序 u32）是否落在 IPv4 token 前缀内。
#[inline(always)]
pub const fn is_token_addr_v4(addr_net: u32) -> bool {
    let host = u32::from_be(addr_net);
    (host & TOKEN_IPV4_MASK) == (0x7F80_0000 & TOKEN_IPV4_MASK)
}

/// 两个 hash → IPv6 标记地址。
#[inline(always)]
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
#[inline(always)]
pub const fn is_token_addr_v6(addr: &[u8; 16]) -> bool {
    // 【不写 `while i < 16`】verifier 对动态下标的栈访问要求可证明，
    // 循环虽然边界恒定，但展开后每条 `addr[i]` 都是常量偏移才最稳。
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
//  心跳 —— TC 的死手开关
// ============================================================================
//
// # 为什么 TC 必须有心跳，而 cgroup 程序不需要
//
// cgroup 程序用 `bpf_link` 挂载，进程退出时内核自动解绑。**TC 过滤器不会** ——
// 它挂在 qdisc 上，进程被强杀后依然生效。此时如果 TC 继续把系统 UDP 改写到
// 一个已经死掉的 relay 端口，全机 UDP（含 DNS）直接瘫痪。
//
// 所以 TC 程序每次执行都检查心跳时间戳，超过阈值就一律放行（fail-open）。

/// 心跳超时（纳秒）。10 秒没有心跳 = 守护已死，TC 一律放行。
pub const HEARTBEAT_DEAD_NS: u64 = 10_000_000_000;

// ============================================================================
//  用户态 `Pod` 实现（feature = "host"）
// ============================================================================
//
// # 为什么放在本 crate
//
// 用户态 `aya::maps::HashMap<K, V>` 要求 `K: Pod` / `V: Pod`。`Pod` 是 aya
// 定义的 `unsafe trait`，不在 std 里。按孤儿规则，`unsafe impl` 必须写在
// **类型所在的 crate**（本 crate），所以只能放这里。
//
// # 为什么藏在 feature 后面
//
// `aya` 依赖 std，而内核侧 crate 编到 `bpfel-unknown-none`（无 std）。
// 内核侧不启用 `host` feature，本 crate 对它就是纯 no_std。
//
// # SAFETY 论证（三条都成立才能 impl）
//
// 1. **无 padding 且可任意位模式**：三个结构体都是 `u16` + `u16` + `[u8; 16]`，
//    每个字段都是整数或整数数组，任意字节序列都是合法值，没有 niche、没有
//    引用、没有 bool/enum。`repr(C)` 下 2 字节对齐、20 字节无内部空洞
//    （2+2+16=20，偏移 0/2/4 由下方编译期断言钉住）。
// 2. **Copy**：三个都已 derive `Copy`。
// 3. **'static**：无泛型参数、无生命周期。
//
// 注意：内核侧写这些结构体时同样依赖「任意位模式合法」这一条 —— 它从
// `bpf_sock_addr` 直接拷网络序字节进来，不做任何转换。两边是同一个前提。
#[cfg(feature = "host")]
unsafe impl aya::Pod for OrigDst {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for ClientTuple {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for AllowIpKey {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for TokenKey {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for TokenRevKey {}
#[cfg(feature = "host")]
unsafe impl aya::Pod for TokenValue {}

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
    fn token_is_stable_for_same_key() {
        // 同一 App 到同一目标必须永远算出同一个 token，否则回包查不到。
        let k = TokenKey::new_v4(5, u32::from_ne_bytes([10, 0, 0, 1]), 0x1000, u32::from_ne_bytes([8, 8, 8, 8]), 0x3500);
        assert_eq!(hash_token_key(&k, 0), hash_token_key(&k, 0));
        assert_eq!(token_addr_v4(hash_token_key(&k, 0)), token_addr_v4(hash_token_key(&k, 0)));
    }

    #[test]
    fn different_keys_get_different_tokens() {
        // 不同目标 / 不同客户端不能撞同一个 token，否则回包会串。
        let a = TokenKey::new_v4(5, u32::from_ne_bytes([10, 0, 0, 1]), 0x1000, u32::from_ne_bytes([8, 8, 8, 8]), 0x3500);
        let b = TokenKey::new_v4(5, u32::from_ne_bytes([10, 0, 0, 1]), 0x1000, u32::from_ne_bytes([1, 1, 1, 1]), 0x3500);
        let c = TokenKey::new_v4(5, u32::from_ne_bytes([10, 0, 0, 2]), 0x1000, u32::from_ne_bytes([8, 8, 8, 8]), 0x3500);
        let ha = hash_token_key(&a, 0);
        assert_ne!(ha, hash_token_key(&b, 0), "不同目标撞 hash");
        assert_ne!(ha, hash_token_key(&c, 0), "不同客户端撞 hash");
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
