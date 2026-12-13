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
/// TC 把 UDP 目的地址改写成 `127.a.b.c:UDP_RELAY_PORT`，端口固定用这一个。
/// 不同目标之间靠 `127.a.b.c` 的 a/b/c 三个字节区分（见 [`udp_slot_addr`]）。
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
pub const MAP_UDP_TARGET: &str = "cns_udp_target_map";
pub const MAP_UDP_SEQ: &str = "cns_udp_seq_map";
pub const MAP_HEARTBEAT: &str = "cns_heartbeat_map";

pub const PROG_CONNECT4: &str = "cns_connect4";
pub const PROG_CONNECT6: &str = "cns_connect6";
pub const PROG_SOCKOPS: &str = "cns_sockops";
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

/// slot → 原始目标。用户态 relay 读出即删，LRU 兜底回收。
pub const ENTRIES_UDP_TARGET: u32 = 65536;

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
//  UDP slot —— 把「原始目标」从 TC 程序带出去的载体
// ============================================================================
//
// # 为什么 UDP 需要 slot，而 TCP 不需要
//
// TCP 有 `connect` 钩子，能用 `bpf_get_socket_cookie` 拿到稳定标识；
// `sockops` 在握手完成时把 cookie 转成 `(回环, 本地端口)`，用户态 `accept()`
// 后按 peer 反查。
//
// UDP 没有握手。而且 **TC 在 IP 层看不到 socket cookie** —— skb 里只有
// 五元组。所以 UDP 必须换一条把原始目标带出去的路径。
//
// # 方案：把 slot 编号编进环回目的地址
//
// TC 程序把目的地址改写成一个**只在 127/8 内**的地址（端口保持 CFG_UDP_PORT），
// 用户态 relay 用 `0.0.0.0:PORT` 绑定后能收到发往任意 `127.x.y.z` 的包，
// 再用 `IP_PKTINFO` 读回真实目的地址 → 解出 slot → 查 map 得到原始目标。
//
// # 为什么 slot 第一字节必须 ≥ 1
//
// 要避开 `127.0.0.0/16` —— `127.0.0.1` 是最常用的回环地址，把 slot 编进去
// 会和正常回环流量（DNS 转发、App 连 localhost）混淆。
//
// # 为什么第一字节最大 254
//
// `127.255.255.255` 是 127/8 的广播地址，`sendto` 返回 `EACCES`。

/// slot 编码后的最小值（对应 `127.1.0.0`）。
pub const UDP_SLOT_MIN: u32 = 0x0001_0000;

/// slot 编码后的最大值（对应 `127.254.255.255`）。
pub const UDP_SLOT_MAX: u32 = 0x00FE_FFFF;

/// slot 编码空间大小。
pub const UDP_SLOT_SPAN: u32 = UDP_SLOT_MAX - UDP_SLOT_MIN + 1;

/// 把自增计数器折叠进合法 slot 区间。
///
/// **不要用 [`udp_slot_addr`] 做钳位来代替它**：钳位会让超出区间的两个不同
/// 计数器落到同一个地址，表现为「偶尔发到错误的目标」，而且完全不报错。
#[inline]
pub const fn udp_slot_from_counter(counter: u32) -> u32 {
    UDP_SLOT_MIN + (counter % UDP_SLOT_SPAN)
}

/// slot 编号 → 标记地址（网络字节序 u32）。
///
/// 输入必须已在 `[UDP_SLOT_MIN, UDP_SLOT_MAX]` 内；越界时钳位，
/// 保证程序里永远能产出一个可投递的地址。
#[inline]
pub const fn udp_slot_addr(slot: u32) -> u32 {
    let s = if slot < UDP_SLOT_MIN {
        UDP_SLOT_MIN
    } else if slot > UDP_SLOT_MAX {
        UDP_SLOT_MAX
    } else {
        slot
    };
    // 127.a.b.c 在网络序 u32 里是 0x7F_aabbcc。用 `from_ne_bytes` 让它在内存里
    // 就是 [0x7F, a, b, c] —— 与 `bpf_sock_addr.user_ip4` 的 `__be32` 语义一致。
    u32::from_ne_bytes([127, (s >> 16) as u8, (s >> 8) as u8, s as u8])
}

/// 标记地址（网络字节序 u32）→ slot 编号。非 `127.x.y.z` 返回 `None`。
#[inline]
pub const fn udp_addr_slot(addr_net: u32) -> Option<u32> {
    let b = addr_net.to_ne_bytes();
    if b[0] != 127 {
        return None;
    }
    Some(((b[1] as u32) << 16) | ((b[2] as u32) << 8) | (b[3] as u32))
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

/// slot 编解码必须自洽，且覆盖区间两端。
const fn slot_roundtrip(slot: u32) -> bool {
    match udp_addr_slot(udp_slot_addr(slot)) {
        Some(v) => v == slot,
        None => false,
    }
}
const _: () = assert!(slot_roundtrip(UDP_SLOT_MIN));
const _: () = assert!(slot_roundtrip(UDP_SLOT_MAX));

/// 计数器折叠结果必须始终落在合法区间。
const _: () = assert!(udp_slot_from_counter(0) == UDP_SLOT_MIN);
const _: () = assert!(udp_slot_from_counter(UDP_SLOT_SPAN - 1) == UDP_SLOT_MAX);
const _: () = assert!(udp_slot_from_counter(UDP_SLOT_SPAN) == UDP_SLOT_MIN);
const _: () = assert!(udp_slot_from_counter(u32::MAX) <= UDP_SLOT_MAX);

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
    fn slot_encoding_roundtrip() {
        for slot in [UDP_SLOT_MIN, 0x0001_0001, 0x0080_8080, UDP_SLOT_MAX] {
            let a = udp_slot_addr(slot);
            assert_eq!(udp_addr_slot(a), Some(slot), "slot {slot:#x} 编解码不自洽");
        }
    }

    #[test]
    fn slot_addr_is_in_loopback() {
        for slot in [UDP_SLOT_MIN, 0x00AB_CDEF, UDP_SLOT_MAX] {
            let b = udp_slot_addr(slot).to_ne_bytes();
            assert_eq!(b[0], 127, "slot {slot:#x} 不在 127/8");
            assert!(b[1] >= 1, "slot {slot:#x} 落进 127.0.0.0/16");
            assert!(b[1] <= 254, "slot {slot:#x} 撞上广播 127.255.255.255");
        }
    }

    /// 计数器折叠必须覆盖整个区间且永不越界 —— 这是 slot 唯一不会被误用的保证。
    #[test]
    fn counter_folds_into_range() {
        assert_eq!(udp_slot_from_counter(0), UDP_SLOT_MIN);
        assert_eq!(udp_slot_from_counter(UDP_SLOT_SPAN - 1), UDP_SLOT_MAX);
        assert_eq!(udp_slot_from_counter(UDP_SLOT_SPAN), UDP_SLOT_MIN);
        for c in [1u32, 12345, 0x7FFF_FFFF, u32::MAX - 1, u32::MAX] {
            let s = udp_slot_from_counter(c);
            assert!(
                (UDP_SLOT_MIN..=UDP_SLOT_MAX).contains(&s),
                "counter {c} 折叠出非法 slot {s:#x}"
            );
        }
    }

    #[test]
    fn non_loopback_is_not_a_slot() {
        assert_eq!(udp_addr_slot(u32::from_ne_bytes([8, 8, 8, 8])), None);
        assert_eq!(udp_addr_slot(u32::from_ne_bytes([0, 0, 0, 0])), None);
    }

    /// `127.0.0.1` 解出的值低于 `UDP_SLOT_MIN`，relay 会当未知 slot 丢弃。
    /// 这保证正常回环流量不会被误认成隧道流量。
    #[test]
    fn plain_loopback_is_below_slot_min() {
        let s = udp_addr_slot(u32::from_ne_bytes([127, 0, 0, 1])).unwrap();
        assert!(s < UDP_SLOT_MIN, "127.0.0.1 解出 {s:#x}，不该落进 slot 区间");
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
