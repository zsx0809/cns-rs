//! cns-rs · eBPF 内核程序
//!
//! # 职责
//!
//! 只做一件事：**把出站目标改写到本地监听端口，并把原始目标带出去**。
//! 不做协议识别、不做 HTTP 嗅探、不做流量统计。
//!
//! # 钩子一览
//!
//! ```text
//! connect4 / connect6   TCP：记 cookie → 改写为 127.0.0.1:TCP_PORT
//!                       UDP：分配 token → 改写为 token:BRIDGE_PORT（真正的改写点）
//! sockops               TCP：握手完成时 cookie → (回环, 本地端口) 供 accept 反查
//! udp4/6_sendmsg        UDP：复用 connect 阶段算好的 token
//! udp4/6_recvmsg        UDP：回包兜底，token 还原成原始目标
//! getpeername4/6        UDP：connected socket 的 peer 还原成原始目标
//! ```
//!
//! # 【UDP 为什么不用 TC】
//!
//! 见本文件 `UDP —— cgroup 双向` 那一节的长注释。一句话：TC egress 之后
//! 没有路由决策了，改完 dst 的包照旧从原出接口发出去，必然被丢；而
//! `bpf_redirect` 到 lo 又要跨 L2 / RAW-IP 边界。bpf2socks 的 UDP 主力
//! 路径是 cgroup，它的 TC 版只服务热点（`tcRedirect` 开关）。
//!
//! # 顶掉 netd
//!
//! cgroup 钩子全部用 `flags=0`（独占）挂载，**不**用 `ALLOW_MULTI`。
//! 本机实测：`connect4/connect6` 上原本就有 netd 的程序，用 `flags=0` 顶掉
//! 它们之后系统网络照常工作 —— netd 那套 cgroup 程序在本机是摆设。
//!
//! 【不要在这里写「失败就回退 ALLOW_MULTI」】那会让 netd 的程序重新生效，
//! 而它的程序会把我们改写过的目标再改一遍，症状是「偶尔连到莫名其妙的地址」。
//! 顶掉就顶掉，独占才可预测。

#![no_std]
#![no_main]
#![no_builtins]

use aya_ebpf::{
    bindings::bpf_sock_addr,
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_get_prandom_u32,
        bpf_get_socket_cookie, bpf_ktime_get_ns,
    },
    macros::{cgroup_sock_addr, map, sock_ops},
    maps::{Array, LruHashMap},
    programs::{SockAddrContext, SockOpsContext},
    EbpfContext,
};

use cns_ebpf_common::{
    is_token_addr_v4, token_addr_v4, token_addr_v6, AllowIpKey, ClientTuple, OrigDst, OrigDstUdp,
    TokenKey, UdpPeerKey, UdpPeerValue, AF_INET, AF_INET6, CFG_ENABLED, CFG_IPV6, CFG_MAX,
    CFG_PROXY_GID, CFG_PROXY_TGID, CFG_TCP_PORT, CFG_UDP_ON, CFG_UDP_PORT, ENTRIES_ALLOW_IP,
    ENTRIES_COOKIE_DST, ENTRIES_TOKEN, ENTRIES_TUPLE_DST, ENTRIES_UDP_PEER, IPPROTO_UDP,
    ORIGINAL_DST_FLAG_CONNECTED_UDP, SOCK_DGRAM, TOKEN_IPV6_PREFIX,
};

// ============================================================================
//  map 定义
// ============================================================================
//
// 【全部用 `#[map]` 而不是 `#[btf_map]`】
//
// aya-obj 解析 `maps` 段时，若对象里没有 BTF 会报 `no BTF parsed for object`；
// 补 `-g` 生成 BTF 后，clang 的 BTF 又常与 aya-obj 不兼容，报
// `Unexpected BTF type id 0`。只有 legacy `SEC("maps")` 形态两边都认，
// `#[map]` 产出的正是它。

/// 配置数组，key = `CFG_*`
#[map(name = "cns_config_map")]
static CONFIG: Array<u32> = Array::with_max_entries(CFG_MAX, 0);

/// 服务端「直连放行」白名单：`(IP, 端口)` → 1。
///
/// 一个域名可能解析出十几个 A/AAAA 记录，全部登记。命中即放行，
/// 否则隧道自己的连接会被钩子抓回本地监听端口 —— 成环，CPU 100%，
/// 而且日志里一行 error 都没有。
#[map(name = "cns_allow_ip_map")]
static ALLOW_IP: LruHashMap<AllowIpKey, u8> =
    LruHashMap::with_max_entries(ENTRIES_ALLOW_IP, 0);

/// cookie → 原始目标（TCP）。sockops 消费后删除。
///
/// # 为什么用 LRU
///
/// 「被劫持但从没握手成功」的连接会留下孤儿条目。LRU 让它们自然淘汰，
/// 而不是等表满了让所有新连接都写不进去（表现为「用一段时间后随机连不上」）。
#[map(name = "cns_cookie_dst_map")]
static COOKIE_DST: LruHashMap<u64, OrigDst> = LruHashMap::with_max_entries(ENTRIES_COOKIE_DST, 0);

/// `(回环, 本地端口)` → 原始目标（TCP）。用户态 accept 后反查，查到即删。
#[map(name = "cns_tuple_dst_map")]
static TUPLE_DST: LruHashMap<ClientTuple, OrigDst> =
    LruHashMap::with_max_entries(ENTRIES_TUPLE_DST, 0);

// ============================================================================
//  配置读取
// ============================================================================
//
// 【缺失一律返回 None 让调用方放行，绝不拿 0 去改写】
// 把目标端口改成 0 会让连接直接失败，比「不劫持」更难查。

#[inline(always)]
fn cfg(key: u32) -> Option<u32> {
    CONFIG.get(key).copied()
}

#[inline(always)]
fn cfg_bool(key: u32) -> bool {
    matches!(cfg(key), Some(v) if v != 0)
}

#[inline(always)]
fn cfg_u16(key: u32) -> Option<u16> {
    match cfg(key) {
        Some(v) if v != 0 && v <= u16::MAX as u32 => Some(v as u16),
        _ => None,
    }
}

// ============================================================================
//  字节序
// ============================================================================
//
// eBPF 里没有 `bpf_htons` helper。两个字段的字节序**不同**：
//   · `bpf_sock_addr.user_port` 是**网络序**（低 16 位有效）
//   · `bpf_sock_ops.local_port` 是**主机序**
//
// 用 `swap_bytes` 而不是 `to_be`/`from_be`：后者在大端上是空操作，
// 而 BPF 目标恒为小端（bpfel）。明确写「换字节」语义更清楚。

#[inline(always)]
fn to_net16(host: u16) -> u16 {
    host.swap_bytes()
}

#[inline(always)]
fn to_host32(net: u32) -> u32 {
    net.swap_bytes()
}

/// 把 host 序的 32 位常量换成「IPv6 字」里的表示。
///
/// 【必须 32 位换序，不是 16 位】`bpf_sock_addr.user_ip6` 是 `__be32[4]`：
/// 内存里躺的是网络序字节，CPU 按小端读成 u32 就是一个整体反序的值。
/// 曾经写成 `to_net16(1) as u32`（16 位换序再零扩展 = `0x0000_0100`），
/// 正确的 `::1` 是 `0x0100_0000` —— 错整整 16 位，导致 `::1` 认不出来，
/// 所有本机回环连接都被当外部流量劫持。
#[inline(always)]
fn to_net32(host: u32) -> u32 {
    host.swap_bytes()
}

// ============================================================================
//  公共判定
// ============================================================================

/// 只处理 TCP。`bpf_sock_addr` 自身没有 protocol 字段，但 `sk` 指向的
/// `struct bpf_sock` 有（`IPPROTO_TCP = 6`）。
#[inline(always)]
fn is_tcp(sa: *mut bpf_sock_addr) -> bool {
    // SAFETY: `sa` 是内核传进来的 bpf_sock_addr ctx。
    let sk = unsafe { (*sa).__bindgen_anon_1.sk };
    if sk.is_null() {
        return false;
    }
    // SAFETY: 内核保证 `sk` 指向有效的 `struct bpf_sock`。
    unsafe { (*sk).protocol == 6 }
}

#[inline(always)]
fn is_v4_loopback(ip4_net: u32) -> bool {
    (to_host32(ip4_net) >> 24) == 127
}

#[inline(always)]
fn is_v4_linklocal(ip4_net: u32) -> bool {
    // 169.254.0.0/16
    (to_host32(ip4_net) & 0xFFFF_0000) == 0xA9FE_0000
}

#[inline(always)]
fn is_v6_loopback(w: [u32; 4]) -> bool {
    // ::1 —— 每个 u32 都是网络序，所以最后一个字是 1 换序后的值。
    w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == to_net32(1)
}

#[inline(always)]
fn is_v6_linklocal(w0: u32) -> bool {
    // fe80::/10
    (to_host32(w0) & 0xffc0_0000) == 0xfe80_0000
}

/// `[u8; 16]` 版本的回环判定（TC 侧从包里读出来的就是这个形态）。
#[inline(always)]
fn is_v6_loopback_bytes(a: &[u8; 16]) -> bool {
    let mut i = 0;
    while i < 15 {
        if a[i] != 0 {
            return false;
        }
        i += 1;
    }
    a[15] == 1
}

/// `[u8; 16]` 版本的链路本地判定（`fe80::/10`）。
#[inline(always)]
fn is_v6_linklocal_bytes(a: &[u8; 16]) -> bool {
    a[0] == 0xfe && (a[1] & 0xc0) == 0x80
}

/// `::ffff:a.b.c.d` —— 前 80 位全 0，接下来 16 位全 1。
#[inline(always)]
fn is_v4_mapped(w0: u32, w1: u32, w2: u32) -> bool {
    w0 == 0 && w1 == 0 && w2 == to_net32(0x0000_ffff)
}

/// 查服务端白名单。`true` = 放行（不改写）。
///
/// 先查精确 `(IP, port)`，再查通配 `(IP, 0)`。通配是为「服务端同一 IP 上有
/// 多个入口端口」预留的逃生门（Rust 侧显式写 port=0 才生效）。
#[inline(always)]
fn allow_ip4_hit(ip4: u32, port_net: u16) -> bool {
    let mut k = AllowIpKey::new_v4(ip4, port_net);
    // SAFETY: `ALLOW_IP` 是 LRU hash，`get` 返回借用指针；这里只判空不持有，
    // 借用在下一次 map 操作前就结束。
    if unsafe { ALLOW_IP.get(&k) }.is_some() {
        return true;
    }
    k.port = 0;
    // SAFETY: 同上。
    unsafe { ALLOW_IP.get(&k) }.is_some()
}

#[inline(always)]
fn allow_ip6_hit(w: [u32; 4], port_net: u16) -> bool {
    let mut k = AllowIpKey::new_v6(w, port_net);
    // SAFETY: 同 `allow_ip4_hit`。
    if unsafe { ALLOW_IP.get(&k) }.is_some() {
        return true;
    }
    k.port = 0;
    // SAFETY: 同上。
    unsafe { ALLOW_IP.get(&k) }.is_some()
}

/// 公共放行判定的「与上下文无关」部分：总开关 + 本地监听端口。
///
/// 拆成独立函数的原因见 [`should_pass_sock_addr`] 的注释 —— TC 上下文
/// 拿不到当前进程的 TGID/GID，只能用另一套判据。
#[inline(always)]
fn should_pass_port(dst_port_net: u16) -> bool {
    if !cfg_bool(CFG_ENABLED) {
        return true;
    }
    // 防二次拦截：目标是本地监听端口自身
    for key in [CFG_TCP_PORT, CFG_UDP_PORT] {
        if let Some(p) = cfg_u16(key) {
            if dst_port_net == to_net16(p) {
                return true;
            }
        }
    }
    false
}

/// `cgroup_sock_addr` 上下文的放行判定。`true` = 放行（不改写）。
///
/// # 三条放行条件
///
/// 1. 目标端口是本地监听端口 —— 防二次拦截
/// 2. 当前进程是 cns-client 自己（TGID）—— 防自回环
/// 3. 当前 GID 是运行 GID（3004）—— 双保险
///
/// # 为什么 TC 那边不能用这套
///
/// `bpf_get_current_pid_tgid` / `bpf_get_current_uid_gid` 是 **tracing 类**
/// helper，`sched_cls` 程序类型不允许调用。实机踩到：
///
/// ```text
/// unknown func bpf_get_current_pid_tgid#14
/// ```
///
/// TC 侧改用 `skb->sk` 上的 socket uid（见 [`should_pass_skb_uid`]）。
#[inline(always)]
fn should_pass_sock_addr(dst_port_net: u16) -> bool {
    if should_pass_port(dst_port_net) {
        return true;
    }

    // 2) 自身进程 TGID
    if let Some(t) = cfg(CFG_PROXY_TGID) {
        if t != 0 {
            // SAFETY: helper 无副作用。
            let cur = (unsafe { bpf_get_current_pid_tgid() } >> 32) as u32;
            if cur == t {
                return true;
            }
        }
    }

    // 3) 自身 GID（双保险）
    if let Some(g) = cfg(CFG_PROXY_GID) {
        if g != 0 {
            // SAFETY: helper 无副作用。
            let cur = (unsafe { bpf_get_current_uid_gid() } >> 32) as u32;
            if cur == g {
                return true;
            }
        }
    }

    false
}

/// TC（`sched_cls`）上下文的放行判定。
///
/// # 与 cgroup 版的差异
///
/// - **不能**调 `bpf_get_current_pid_tgid`（tracing helper，sched_cls 禁用）
/// - **能**读 `skb->sk->uid`（socket 属主 uid），这正是我们需要的
///
/// 注意 `uid` 是 **uid 不是 gid**：cns-client 用 `-g 3004` 切换的是 GID，
/// 它的 uid 仍是 root（0）。所以这里只能靠 `CFG_PROXY_GID` 那条兜底 ——
/// 但 socket uid 拿的是 uid，与 GID 判据对不上。
///
/// 因此 TC 侧的防回环**只依赖端口判据 + 服务端白名单**：
/// 隧道自身的 UDP 发往「服务端 IP:端口」，被 `allow_ip4_hit` 放行，
/// 不需要进程身份判据。这条已足够 —— 环路的充要条件是「隧道连接被自己的
/// 钩子抓回本地端口」，而白名单正是为此存在。
#[inline(always)]
fn should_pass_skb_uid(dst_port_net: u16, skb_uid: u32) -> bool {
    if should_pass_port(dst_port_net) {
        return true;
    }

    // 只按 GID 配置无法判（socket uid 是 uid），但仍保留这条：
    // 若用户把 gid 配成了与 uid 相同的值（例如 root 跑且 gid=0），
    // 这一条能正确命中。不配或配错时退回端口 + 白名单判据。
    if let Some(g) = cfg(CFG_PROXY_GID) {
        if g != 0 && skb_uid == g {
            return true;
        }
    }

    false
}

/// 只按端口判据的放行（TC 侧，拿不到 uid 时用）。
///
/// 中继自己的回程包端口是中继端口，`should_pass_port` 已覆盖；这条只是
/// 给「目标是本地监听端口」再兜一次。
#[inline(always)]
fn should_pass_skb_uid_by_port(dst_port_net: u16) -> bool {
    should_pass_port(dst_port_net)
}

// ============================================================================
//  connect4 / connect6 —— TCP
// ============================================================================

/// IPv4 出站 connect 钩子。
///
/// 顺序不能变：先判回环/放行（这些不该记 cookie），再记原始目标，最后改写。
/// **记 cookie 必须在改写之前** —— 改成 127.0.0.1 之后原始地址就没了。
#[cgroup_sock_addr(connect4)]
pub fn cns_connect4(ctx: SockAddrContext) -> i32 {
    let sa = ctx.sock_addr;

    // SAFETY: `sa` 是内核提供的有效 ctx。
    let (dst_ip4, dst_port) = unsafe { ((*sa).user_ip4, (*sa).user_port as u16) };

    // ---- UDP 走单独一条路 ----
    //
    // 【为什么 UDP 必须在 connect 阶段改写】
    //
    // `udp4_sendmsg` 对 connected UDP 可能根本不触发（bpf2socks 注释原话：
    // `Connected UDP send() may not hit UDP_SENDMSG on Android kernels`），
    // 而 Android 的 DNS resolver 与 QUIC 全是 `connect()` 过的 socket。
    // 所以真正的改写点在这里，`sendmsg` 只负责复用 token。
    if let Some(ret) = udp_connect4(sa, dst_ip4, dst_port) {
        return ret;
    }

    if !is_tcp(sa) {
        return 1;
    }

    // 0. 本地回环与链路本地无条件放行
    if is_v4_loopback(dst_ip4) || is_v4_linklocal(dst_ip4) {
        return 1;
    }

    // 1. 进程身份与本地端口
    if should_pass_sock_addr(dst_port) {
        return 1;
    }

    // 2. 服务端地址直连放行（IP + 端口全匹配）
    if allow_ip4_hit(dst_ip4, dst_port) {
        return 1;
    }

    // 3. 没有监听端口就别改 —— 改了就是对着一个没人监听的端口连
    let proxy_port = match cfg_u16(CFG_TCP_PORT) {
        Some(p) => p,
        None => return 1,
    };

    // 4. 先记录真实目标，再改写
    // SAFETY: helper 只读取当前 socket 上下文，无副作用。
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let val = OrigDst::from_v4(dst_ip4, dst_port);
    let _ = COOKIE_DST.insert(&cookie, &val, 0);

    // 5. 改写为 127.0.0.1:proxy_port
    //
    // 【`user_port` 是 u32，端口在网络序的低 16 位】写成
    // `u32::from(proxy).to_be()` 会把端口推到高 16 位，症状是连接被改写到
    // `127.0.0.1:14640`（12345 反序）然后 ConnectionRefused，
    // 而 COOKIE_DST 里却留着记录 —— 劫持确实发生了，只是端口错。
    //
    // SAFETY: 这两个字段对 connect4 可写。
    unsafe {
        (*sa).user_ip4 = u32::from_ne_bytes([127, 0, 0, 1]);
        (*sa).user_port = to_net16(proxy_port) as u32;
    }
    1
}

/// IPv6 出站 connect 钩子。
///
/// # 必须逐字量提取 `user_ip6`
///
/// 整体 `(*sa).user_ip6` 会被 LLVM 编成带变址的指针运算，verifier 报
/// `dereference of modified ctx ptr`。显式拆成四个标量并各自绑定独立变量。
#[cgroup_sock_addr(connect6)]
pub fn cns_connect6(ctx: SockAddrContext) -> i32 {
    let sa = ctx.sock_addr;

    // SAFETY: `sa` 有效；四个分量逐个读出到独立变量。
    let (w0, w1, w2, w3, dst_port) = unsafe {
        let ip = (*sa).user_ip6;
        (ip[0], ip[1], ip[2], ip[3], (*sa).user_port as u16)
    };

    // UDP 走单独一条路（理由见 `cns_connect4`）。
    if let Some(ret) = udp_connect6(sa, [w0, w1, w2, w3], dst_port) {
        return ret;
    }

    if !is_tcp(sa) {
        return 1;
    }

    // 1. 本地回环 (::1) 与链路本地 (fe80::/10)
    if is_v6_loopback([w0, w1, w2, w3]) || is_v6_linklocal(w0) {
        return 1;
    }

    // 2. 进程身份与本地端口
    if should_pass_sock_addr(dst_port) {
        return 1;
    }

    // 3. IPv4-mapped IPv6（::ffff:a.b.c.d）
    //
    // 现代 Android 应用（Java / OkHttp）访问 IPv4 网站默认走 AF_INET6 双栈
    // socket + mapped 地址。这属于 IPv4 业务流量，**绝不能被 IPv6=0 误杀**。
    let v4_mapped = is_v4_mapped(w0, w1, w2);
    if v4_mapped {
        if is_v4_loopback(w3) {
            return 1;
        }
        // 服务端出口：mapped 地址的真实目标就是 w3 里的 IPv4，
        // 按 v4 匹配，否则服务器用双栈拨号时会被自己的钩子抓回来。
        if allow_ip4_hit(w3, dst_port) {
            return 1;
        }
    } else {
        // 纯 v6 服务端出口
        if allow_ip6_hit([w0, w1, w2, w3], dst_port) {
            return 1;
        }
        // 4. 纯 IPv6：未开启 IPv6 出站时**拒绝连接**（返回 0），
        //    促使应用降级到 IPv4。
        if !cfg_bool(CFG_IPV6) {
            return 0;
        }
    }

    let proxy_port = match cfg_u16(CFG_TCP_PORT) {
        Some(p) => p,
        None => return 1,
    };

    // SAFETY: helper 只读取当前 socket 上下文。
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let val = OrigDst::from_v6([w0, w1, w2, w3], dst_port);
    let _ = COOKIE_DST.insert(&cookie, &val, 0);

    // 5. 改写为 [::1]:proxy_port
    // SAFETY: `user_ip6` 对 connect6 可写。
    unsafe {
        let ip = &mut (*sa).user_ip6;
        ip[0] = 0;
        ip[1] = 0;
        ip[2] = 0;
        ip[3] = to_net32(1);
        (*sa).user_port = to_net16(proxy_port) as u32;
    }
    1
}

// ============================================================================
//  sockops —— TCP 的 cookie → 四元组桥接
// ============================================================================

/// `BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB`（`include/uapi/linux/bpf.h`）。
const BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB: u32 = 2;

/// 三次握手完成时，把「cookie 索引」转成「客户端四元组索引」。
///
/// # 为什么必须要有这一步
///
/// `connect` 钩子跑在 `connect()` 系统调用里，此时客户端源端口**还没分配**
/// （要等内核真正建连）。用户态 `accept()` 只能看到 peer 的
/// `(地址, 端口)`，而这个端口在 connect 时刻并不存在。
///
/// 只有 `ACTIVE_ESTABLISHED` 这一刻，`skops.local_port` 才是真实值。
///
/// # 【不读 `local_ip` / `local_ip6`】
///
/// 踩过：`skops.local_ip6[i]` 被 LLVM 编成 `r4 = r6; r4 += 48;
/// r5 = *(u32 *)(r4 + 0)`，verifier 报
/// `dereference of modified ctx ptr R4 off=48 disallowed`。逐字量提取也没用
/// （LLVM 照样合并成基址 + 索引）。
///
/// 填常量回环是**语义等价**的：connect4 已把目标改成 127.0.0.1、
/// connect6 已改成 ::1，所以这条 socket 的本地地址必然是回环。
#[sock_ops]
pub fn cns_sockops(ctx: SockOpsContext) -> u32 {
    if ctx.op() != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB {
        return 1;
    }

    // SAFETY: helper 只读取当前 socket 上下文。
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    // SAFETY: cookie 刚由 helper 取出，是有效标量。
    let dst = unsafe { COOKIE_DST.get(&cookie) }.copied();
    let dst = match dst {
        Some(d) => d,
        // 未被劫持的连接（放行流量）本来就没有 cookie 记录，正常。
        None => return 1,
    };

    let family = ctx.family() as u16;
    let local_port_net = to_net16(ctx.local_port() as u16);

    let tuple = if family == 2 {
        ClientTuple::new_v4(u32::from_ne_bytes([127, 0, 0, 1]), local_port_net)
    } else if family == 10 {
        ClientTuple::new_v6([0, 0, 0, to_net32(1)], local_port_net)
    } else {
        return 1;
    };

    let _ = TUPLE_DST.insert(&tuple, &dst, 0);

    // cookie 记录用完即删，避免 LRU 表被「握手完成但用户态还没查」以外的
    // 条目占满。
    let _ = COOKIE_DST.remove(&cookie);
    1
}
// ============================================================================
//  UDP —— cgroup 双向（connect / sendmsg 改 dst，recvmsg 还原）
// ============================================================================
//
// # 【为什么不用 TC】
//
// 这是本项目走过的最大一个弯。前后三轮都在 TC 上，打点证明改写确实发生了
// （`written` 一直涨），但 relay 一个包都收不到。
//
// 根因：**TC egress 的执行时机在路由已选定之后**。内核早就按原始目标选好
// 出接口（`rmnet_data4`），我们在钩子里把 `dst` 改成 `127.128.x.y`，内核
// 不会重新路由，照旧把包从 `rmnet_data4` 发给基带 —— 一个目的地址是
// `127.128.x.y` 的包必然被丢。补 `bpf_redirect` 到 `lo` 又要跨 L2/RAW-IP
// 边界（`rmnet` 是 `link/[519]` 裸 IP，`lo` 是 `link/loopback` 带 14 字节
// 以太网头），头部错位，包还是进不去。
//
// 而 bpf2socks 的 UDP 有**两套**实现，用途完全不同：
//
// * **cgroup 版**（本节实现）—— 服务**本机 App**，这是主力路径。
// * **TC 版**（`classifier/ingress` + `classifier/egress`）—— 只服务**热点**。
//   开关是 `"tcRedirect": hotspot_policy && ...`，没有热点就是 false。
//
// 之前照着它的 TC 版实现，又去 `steer-android` 找补丁 —— 但那个项目
// README 明写 `IPv6 ❌ 未做`，等于朝一个已知的死胡同走。
//
// # 五个钩子怎么配合
//
// ```text
// connect4/connect6   UDP 走这里：分配 token、写 token 表、写 peer 缓存、
//                     把 user_ip/user_port 改成 token:BRIDGE_PORT
// udp4/6_sendmsg      connected 的包**可能压根不触发**（Android 内核），
//                     触发了就复用 connect 阶段算好的 token
// udp4/6_recvmsg      回包兜底：user_ip 落在 token 前缀内就还原成原始目标
// getpeername4/6      connected socket 的 getpeername() 要看到原始目标
// ```
//
// # 为什么回程不靠 eBPF
//
// relay 用 `IP_TRANSPARENT` + `IP_FREEBIND` 建 socket 并 `bind` 到**原始
// 目标地址**，`sendto` 出去的包源地址天然就是原始目标，直接发给 App。
// 这比「伪造源地址再让 TC 改回来」少一整套机制。
//
// `recvmsg` 钩子保留作兜底：某些 App 用 `recvfrom` 时内核会把 peer 填成
// token 地址，那个钩子能把它改回去。

/// token 表：token → 原始目标。
///
/// key 以 **token 地址** 为主体（不是「身份」），因为 `recvmsg` 钩子只拿得到
/// `user_ip` / `user_port`，拿不到「这个包原本发给谁」。
#[map(name = "cns_token_map")]
static TOKEN: LruHashMap<TokenKey, OrigDstUdp> = LruHashMap::with_max_entries(ENTRIES_TOKEN, 0);

/// connected UDP 的 peer 缓存：socket cookie → 原始目标 + 已分配 token。
///
/// # 为什么必须有这张表
///
/// bpf2socks 的注释原话：
/// `Connected UDP send() may not hit UDP_SENDMSG on Android kernels`。
/// 也就是说 `connect()` 之后调 `send()`，`udp4_sendmsg` 钩子可能一次都
/// 不触发 —— 而 Android 的 DNS resolver 与 QUIC 全是这种用法。
///
/// 所以真正的改写必须发生在 `connect()` 里，`sendmsg` 只负责「如果触发了
/// 就复用同一个 token」。这张表就是两者之间的交接。
#[map(name = "cns_udp_peer_map")]
static UDP_PEER: LruHashMap<UdpPeerKey, UdpPeerValue> =
    LruHashMap::with_max_entries(ENTRIES_UDP_PEER, 0);

// ============================================================================
//  UDP：公共判据
// ============================================================================

/// 这个 socket 该放行吗（自我 bypass、绑网卡、UID 策略）。
///
/// # 为什么「绑了非 lo 网卡」要放行
///
/// bpf2socks 的注释：绑定了设备的 socket 发出的报文到不了 loopback token
/// 地址，而且它的回包从 loopback 回来时源地址也对不上。这类 socket 改写
/// 了只会让它彻底不通，不如放行。
#[inline(always)]
fn udp_should_bypass(sa: *mut bpf_sock_addr) -> bool {
    // SAFETY: `sa` 由内核提供，字段只读。
    let (bound_dev, protocol) = unsafe {
        let sk = (*sa).__bindgen_anon_1.sk;
        if sk.is_null() {
            // 拿不到 socket 就不碰 —— 可能是内核内部调用。
            return true;
        }
        ((*sk).bound_dev_if, (*sa).protocol)
    };
    // 只处理 UDP。
    if protocol != IPPROTO_UDP as u32 {
        return true;
    }
    // 绑了非 lo 网卡的放行（见上）。
    if bound_dev != 0 && bound_dev != 1 {
        return true;
    }
    false
}

/// 拿当前进程 uid（策略与统计用）。
#[inline(always)]
fn current_uid() -> u32 {
    // SAFETY: helper 无副作用。
    unsafe { bpf_get_current_uid_gid() as u32 }
}

/// 这个 UDP 目标该放行吗（回环 / 链路本地 / 服务端白名单 / 自身端口）。
#[inline(always)]
fn udp_target_bypass_v4(dst_net: u32, dst_port_net: u16) -> bool {
    if is_v4_loopback(dst_net) || is_v4_linklocal(dst_net) {
        return true;
    }
    // 服务端直连（隧道自身的 UDP）。
    if allow_ip4_hit(dst_net, dst_port_net) {
        return true;
    }
    // 已经是 token 前缀内 = 中继自己的包，放行（防自环）。
    if is_token_addr_v4(dst_net) {
        return true;
    }
    should_pass_sock_addr(dst_port_net)
}

#[inline(always)]
fn udp_target_bypass_v6(w: [u32; 4], dst_port_net: u16) -> bool {
    if is_v6_loopback(w) || is_v6_linklocal(w[0]) {
        return true;
    }
    if allow_ip6_hit(w, dst_port_net) {
        return true;
    }
    if is_token_addr_v6_u32(w) {
        return true;
    }
    should_pass_sock_addr(dst_port_net)
}

/// `[u32; 4]` 形式的 v6 token 前缀判定（cgroup 上下文里地址就是 u32 数组）。
#[inline(always)]
fn is_token_addr_v6_u32(w: [u32; 4]) -> bool {
    // 前缀前 8 字节 = w0, w1（网络序）。
    let p0 = u32::from_be_bytes([
        TOKEN_IPV6_PREFIX[0],
        TOKEN_IPV6_PREFIX[1],
        TOKEN_IPV6_PREFIX[2],
        TOKEN_IPV6_PREFIX[3],
    ]);
    let p1 = u32::from_be_bytes([
        TOKEN_IPV6_PREFIX[4],
        TOKEN_IPV6_PREFIX[5],
        TOKEN_IPV6_PREFIX[6],
        TOKEN_IPV6_PREFIX[7],
    ]);
    w[0] == p0 && w[1] == p1
}

/// 分配一个落在 v4 token 前缀内的随机地址。
#[inline(always)]
fn random_token_v4() -> u32 {
    // SAFETY: helper 无副作用。
    let r = unsafe { bpf_get_prandom_u32() };
    token_addr_v4(r)
}

/// 分配一个落在 v6 token 前缀内的随机地址。
#[inline(always)]
fn random_token_v6() -> [u32; 4] {
    // SAFETY: helper 无副作用。
    let h1 = unsafe { bpf_get_prandom_u32() };
    // SAFETY: 同上。
    let h2 = unsafe { bpf_get_prandom_u32() };
    let bytes = token_addr_v6(h1, h2);
    [
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
    ]
}

// ============================================================================
//  UDP：connect 钩子（真正的改写点）
// ============================================================================

/// v4 的 UDP connect：分配 token、写表、改目标。
///
/// 返回 `Some(ret)` 表示已经处理（调用方直接返回 `ret`）；
/// `None` 表示不是 UDP 或该放行，交给 TCP 分支继续。
#[inline(always)]
fn udp_connect4(sa: *mut bpf_sock_addr, dst_ip4: u32, dst_port_net: u16) -> Option<i32> {
    if udp_should_bypass(sa) {
        return None;
    }
    // SAFETY: 字段只读。
    let is_dgram = unsafe { (*sa).type_ } == SOCK_DGRAM;
    if !is_dgram {
        return None;
    }
    if dst_port_net == 0 || udp_target_bypass_v4(dst_ip4, dst_port_net) {
        return None;
    }
    let bridge_port = cfg_u16(CFG_UDP_PORT)?;
    if !cfg_bool(CFG_UDP_ON) {
        return None;
    }

    // SAFETY: `user_ip4` / `user_port` 对 connect4 可写。
    let cookie = unsafe { bpf_get_socket_cookie(sa as *mut core::ffi::c_void) };
    let token_port_net = to_net16(bridge_port);

    // 先看 peer 缓存里有没有现成的 token（同一 socket 重连同一目标时复用）。
    let pk = UdpPeerKey::new(cookie, AF_INET);
    let mut token_net = 0u32;
    let mut reused = false;
    if let Some(peer) = unsafe { UDP_PEER.get(&pk) } {
        if peer.port == dst_port_net
            && peer.addr[0..4] == dst_ip4.to_ne_bytes()
            && is_token_addr_v4(peer_token_net_v4(peer))
        {
            token_net = peer_token_net_v4(peer);
            reused = true;
        }
    }
    if !reused {
        token_net = random_token_v4();
    }

    // 写 token 表：token → 原始目标。
    let key = TokenKey::new_local_v4(token_port_net, token_net);
    let val = OrigDstUdp::new_v4(
        dst_port_net,
        dst_ip4,
        ORIGINAL_DST_FLAG_CONNECTED_UDP,
        current_uid(),
    );
    // SAFETY: helper 只写 map。
    if unsafe { TOKEN.insert(&key, &val, 0) }.is_err() {
        // 写不进表就不要改写 —— 否则包会送到 relay 但查不到目标，等于静默丢包。
        return Some(1);
    }

    // 写 peer 缓存，供 sendmsg 复用与 getpeername 还原。
    let pv = UdpPeerValue {
        family: AF_INET,
        protocol: IPPROTO_UDP,
        port: dst_port_net,
        addr: val.addr,
        token_port: token_port_net,
        reserved: [0; 2],
        token_addr: key.token_addr,
    };
    let _ = unsafe { UDP_PEER.insert(&pk, &pv, 0) };

    // 改写目标为 token:BRIDGE_PORT。
    //
    // 【`user_port` 是 u32，端口在低 16 位】写成 `u32::from(port).to_be()`
    // 会把端口推到高 16 位，症状是连到一个反序端口。
    // SAFETY: 这两个字段对 connect4 可写。
    unsafe {
        (*sa).user_ip4 = token_net;
        (*sa).user_port = token_port_net as u32;
    }
    Some(1)
}

/// 从 peer 缓存值里取 v4 token（网络序）。
#[inline(always)]
fn peer_token_net_v4(p: &UdpPeerValue) -> u32 {
    u32::from_ne_bytes([p.token_addr[0], p.token_addr[1], p.token_addr[2], p.token_addr[3]])
}

/// v6 的 UDP connect。
#[inline(always)]
fn udp_connect6(sa: *mut bpf_sock_addr, w: [u32; 4], dst_port_net: u16) -> Option<i32> {
    if udp_should_bypass(sa) {
        return None;
    }
    // SAFETY: 字段只读。
    let is_dgram = unsafe { (*sa).type_ } == SOCK_DGRAM;
    if !is_dgram {
        return None;
    }
    if dst_port_net == 0 || udp_target_bypass_v6(w, dst_port_net) {
        return None;
    }
    let bridge_port = cfg_u16(CFG_UDP_PORT)?;
    if !cfg_bool(CFG_UDP_ON) {
        return None;
    }

    // SAFETY: helper 只读上下文。
    let cookie = unsafe { bpf_get_socket_cookie(sa as *mut core::ffi::c_void) };
    let token_port_net = to_net16(bridge_port);

    let pk = UdpPeerKey::new(cookie, AF_INET6);
    let mut token = [0u32; 4];
    let mut reused = false;
    if let Some(peer) = unsafe { UDP_PEER.get(&pk) } {
        if peer.port == dst_port_net && peer.addr[0..8] == token_addr_v6_bytes(w)[0..8] {
            token = peer_token_v6(peer);
            reused = true;
        }
    }
    if !reused {
        token = random_token_v6();
    }

    let token_bytes = token_v6_bytes(token);
    let key = TokenKey {
        family: AF_INET6,
        protocol: IPPROTO_UDP,
        token_port: token_port_net,
        token_addr: token_bytes,
        client_port: 0,
        reserved: 0,
        client_addr: [0u8; 16],
    };
    let val = OrigDstUdp::new(AF_INET6, dst_port_net, token_v6_bytes(w), ORIGINAL_DST_FLAG_CONNECTED_UDP, current_uid());
    if unsafe { TOKEN.insert(&key, &val, 0) }.is_err() {
        return Some(1);
    }

    let pv = UdpPeerValue {
        family: AF_INET6,
        protocol: IPPROTO_UDP,
        port: dst_port_net,
        addr: val.addr,
        token_port: token_port_net,
        reserved: [0; 2],
        token_addr: token_bytes,
    };
    let _ = unsafe { UDP_PEER.insert(&pk, &pv, 0) };
    let _ = reused;

    // SAFETY: `user_ip6` / `user_port` 对 connect6 可写。
    unsafe {
        (*sa).user_ip6 = token;
        (*sa).user_port = token_port_net as u32;
    }
    Some(1)
}

#[inline(always)]
fn token_addr_v6_bytes(w: [u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&w[0].to_be_bytes());
    out[4..8].copy_from_slice(&w[1].to_be_bytes());
    out[8..12].copy_from_slice(&w[2].to_be_bytes());
    out[12..16].copy_from_slice(&w[3].to_be_bytes());
    out
}

#[inline(always)]
fn token_v6_bytes(token: [u32; 4]) -> [u8; 16] {
    token_addr_v6_bytes(token)
}

#[inline(always)]
fn peer_token_v6(p: &UdpPeerValue) -> [u32; 4] {
    [
        u32::from_be_bytes([p.token_addr[0], p.token_addr[1], p.token_addr[2], p.token_addr[3]]),
        u32::from_be_bytes([p.token_addr[4], p.token_addr[5], p.token_addr[6], p.token_addr[7]]),
        u32::from_be_bytes([p.token_addr[8], p.token_addr[9], p.token_addr[10], p.token_addr[11]]),
        u32::from_be_bytes([p.token_addr[12], p.token_addr[13], p.token_addr[14], p.token_addr[15]]),
    ]
}

/// 两个族都在这里：App 发包时把目标改写成 token。
///
/// 与 TCP 的 connect4/connect6 共用一个钩子（内核只允许一个程序），
/// 所以必须按 `type_` 分流，不能只看 `protocol`。
macro_rules! udp_sendmsg_prog {
    ($name:ident, $hook:ident, $family:expr) => {
        #[cgroup_sock_addr($hook)]
        pub fn $name(ctx: SockAddrContext) -> i32 {
            let sa = ctx.sock_addr;
            if udp_should_bypass(sa) {
                return 1;
            }
            if !cfg_bool(CFG_ENABLED) || !cfg_bool(CFG_UDP_ON) {
                return 1;
            }
            // SAFETY: 字段只读。
            let (dst_port_net, cookie) = unsafe {
                (
                    (*sa).user_port as u16,
                    bpf_get_socket_cookie(sa as *mut core::ffi::c_void),
                )
            };
            if dst_port_net == 0 {
                return 1;
            }
            let bridge_port = match cfg_u16(CFG_UDP_PORT) {
                Some(p) => p,
                None => return 1,
            };
            let token_port_net = to_net16(bridge_port);
            // 已经是中继端口 = 中继自己的包。
            if dst_port_net == token_port_net {
                return 1;
            }
            let family = $family;
            // 从 peer 缓存取 connect 阶段算好的 token。
            let pk = UdpPeerKey::new(cookie, family);
            let Some(peer) = (unsafe { UDP_PEER.get(&pk) }) else {
                return 1;
            };
            if peer.port != dst_port_net {
                return 1;
            }
            // SAFETY: 字段对 sendmsg 可写。
            unsafe {
                if family == AF_INET {
                    (*sa).user_ip4 = peer_token_net_v4(peer);
                    (*sa).user_port = token_port_net as u32;
                } else {
                    (*sa).user_ip6 = peer_token_v6(peer);
                    (*sa).user_port = token_port_net as u32;
                }
            }
            1
        }
    };
}

udp_sendmsg_prog!(cns_udp4_sendmsg, udp4_sendmsg, AF_INET);
udp_sendmsg_prog!(cns_udp6_sendmsg, udp6_sendmsg, AF_INET6);

/// 回包兜底：`user_ip` 落在 token 前缀内就还原成原始目标。
///
/// # 为什么需要这个，而不是让 relay 直接发就好
///
/// relay 已经用 `IP_TRANSPARENT` 把源地址设成原始目标了，正常情况下 App
/// 看到的 peer 就是对的。但 **`recvmsg` 阶段内核填 `msg_name` 时用的是
/// socket 层记录的地址**，某些路径下仍是 token 地址。这个钩子把
/// `user_ip` / `user_port` 改回原始目标，`recvfrom` 才拿到正确 peer。
macro_rules! udp_recvmsg_prog {
    ($name:ident, $hook:ident, $is_v4:expr) => {
        #[cgroup_sock_addr($hook)]
        pub fn $name(ctx: SockAddrContext) -> i32 {
            let sa = ctx.sock_addr;
            if udp_should_bypass(sa) {
                return 1;
            }
            if !cfg_bool(CFG_ENABLED) || !cfg_bool(CFG_UDP_ON) {
                return 1;
            }
            let bridge_port = match cfg_u16(CFG_UDP_PORT) {
                Some(p) => p,
                None => return 1,
            };
            let token_port_net = to_net16(bridge_port);
            // SAFETY: 字段只读。
            let (ip4, ip6, port) = unsafe { ((*sa).user_ip4, (*sa).user_ip6, (*sa).user_port as u16) };
            if port != token_port_net {
                return 1;
            }
            let is_v4: bool = $is_v4;
            if is_v4 {
                if !is_token_addr_v4(ip4) {
                    return 1;
                }
                let key = TokenKey::new_local_v4(token_port_net, ip4);
                let Some(orig) = (unsafe { TOKEN.get(&key) }) else {
                    return 1;
                };
                if orig.family != AF_INET {
                    return 1;
                }
                // SAFETY: 字段对 recvmsg 可写。
                unsafe {
                    (*sa).user_ip4 = orig.addr_v4();
                    (*sa).user_port = orig.port as u32;
                }
            } else {
                if !is_token_addr_v6_u32(ip6) {
                    return 1;
                }
                let key = TokenKey {
                    family: AF_INET6,
                    protocol: IPPROTO_UDP,
                    token_port: token_port_net,
                    token_addr: token_addr_v6_bytes(ip6),
                    client_port: 0,
                    reserved: 0,
                    client_addr: [0u8; 16],
                };
                let Some(orig) = (unsafe { TOKEN.get(&key) }) else {
                    return 1;
                };
                if orig.family != AF_INET6 {
                    return 1;
                }
                // SAFETY: 字段对 recvmsg 可写。
                unsafe {
                    (*sa).user_ip6 = peer_token_v6_raw(&orig.addr);
                    (*sa).user_port = orig.port as u32;
                }
            }
            1
        }
    };
}

/// `[u8; 16]` → `[u32; 4]`（网络序）。
#[inline(always)]
fn peer_token_v6_raw(a: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_be_bytes([a[0], a[1], a[2], a[3]]),
        u32::from_be_bytes([a[4], a[5], a[6], a[7]]),
        u32::from_be_bytes([a[8], a[9], a[10], a[11]]),
        u32::from_be_bytes([a[12], a[13], a[14], a[15]]),
    ]
}

udp_recvmsg_prog!(cns_udp4_recvmsg, udp4_recvmsg, true);
udp_recvmsg_prog!(cns_udp6_recvmsg, udp6_recvmsg, false);

/// `getpeername`：connected UDP socket 的 peer 还原成原始目标。
macro_rules! getpeername_prog {
    ($name:ident, $hook:ident, $is_v4:expr) => {
        #[cgroup_sock_addr($hook)]
        pub fn $name(ctx: SockAddrContext) -> i32 {
            let sa = ctx.sock_addr;
            if udp_should_bypass(sa) {
                return 1;
            }
            let bridge_port = match cfg_u16(CFG_UDP_PORT) {
                Some(p) => p,
                None => return 1,
            };
            let token_port_net = to_net16(bridge_port);
            // SAFETY: 字段只读。
            let (ip4, ip6, port) = unsafe { ((*sa).user_ip4, (*sa).user_ip6, (*sa).user_port as u16) };
            if port != token_port_net {
                return 1;
            }
            let is_v4: bool = $is_v4;
            if is_v4 {
                if !is_token_addr_v4(ip4) {
                    return 1;
                }
                let key = TokenKey::new_local_v4(token_port_net, ip4);
                if let Some(orig) = unsafe { TOKEN.get(&key) } {
                    // SAFETY: 字段对 getpeername 可写。
                    unsafe {
                        (*sa).user_ip4 = orig.addr_v4();
                        (*sa).user_port = orig.port as u32;
                    }
                }
            } else {
                if !is_token_addr_v6_u32(ip6) {
                    return 1;
                }
                let key = TokenKey {
                    family: AF_INET6,
                    protocol: IPPROTO_UDP,
                    token_port: token_port_net,
                    token_addr: token_addr_v6_bytes(ip6),
                    client_port: 0,
                    reserved: 0,
                    client_addr: [0u8; 16],
                };
                if let Some(orig) = unsafe { TOKEN.get(&key) } {
                    // SAFETY: 字段对 getpeername 可写。
                    unsafe {
                        (*sa).user_ip6 = peer_token_v6_raw(&orig.addr);
                        (*sa).user_port = orig.port as u32;
                    }
                }
            }
            1
        }
    };
}

getpeername_prog!(cns_getpeername4, getpeername4, true);
getpeername_prog!(cns_getpeername6, getpeername6, false);

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // eBPF 里 panic 无处可去。用 `loop {}` 让 verifier 看到这条路径不可达，
    // 而不是生成一个 `exit`。
    loop {}
}

/// 内核按 `.license` section 判定可用的 helper 集合。
#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
static LICENSE: [u8; 4] = *b"GPL\0";
