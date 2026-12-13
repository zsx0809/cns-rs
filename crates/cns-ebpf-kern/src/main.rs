//! cns-rs · eBPF 内核程序
//!
//! # 职责
//!
//! 只做一件事：**把出站目标改写到本地监听端口，并把原始目标带出去**。
//! 不做协议识别、不做 HTTP 嗅探、不做流量统计。
//!
//! # 三个钩子
//!
//! ```text
//! connect4 / connect6   TCP：记 cookie → 改写为 127.0.0.1:TCP_PORT
//! sockops               TCP：握手完成时 cookie → (回环, 本地端口) 供 accept 反查
//! tc (clsact egress)    UDP：正向改 dst → token，回程还原 src
//! ```
//!
//! # 【UDP 只有 egress 一个 TC 钩子，两个方向都在里面】
//!
//! 早期版本把「App → 外网」的重写挂在 **ingress** 上，实测 relay 一个包都
//! 收不到（`stats tc_udp to_tunnel=0`），DNS 全灭 —— 因为**本机进程发出的
//! 包只经过 qdisc egress，永远不回到 ingress**。ingress 收的是「从对端进来」
//! 的包，本机 socket 发出的流量不经过它。
//!
//! 判据互斥，先判回程再判正向：
//!
//! | 方向 | 判据 |
//! |---|---|
//! | 回程 relay → App | `src` 在 token 前缀内 且 `src_port == RELAY_PORT` |
//! | 正向 App → 外网 | `dst` 不在 token 前缀内 且 `dst_port != RELAY_PORT` |
//!
//! 先判回程是必须的：回程包的 `dst` 是 App 地址，若先按正向算，会把回程包
//! 当成新流量再改写一次，回包永远到不了 App。
//!
//! # 为什么 UDP 必须走 TC，而不是 cgroup/sendmsg
//!
//! 这是本项目最关键的一条经验，前后踩过两次：
//!
//! 1. `cgroup/udp4_sendmsg` 对 **connected UDP 根本不触发**。内核
//!    `net/ipv4/udp.c:1167` 的条件是 `&& !connected` —— 而 Android 的 netd
//!    与各 App 的 DNS 库一律先 `connect()` 再 `send()`，QUIC 同理。
//!    实测挂上钩子后 `calls=0`，永远等不到调用。
//! 2. 即便改用 `cgroup/connect4` 处理 UDP，也走不通：`connect()` 一旦把目标
//!    改成 `127.0.0.1`，回包源地址就变成回环，与 connect 时约定的原始目标
//!    不符，**内核会静默丢弃**（实测：源地址或端口不对一律丢）。netd 校验
//!    `from == 原 DNS 地址`，回包被丢 → 超时 5s → 整机断网。
//!
//! TC 在 **IP 层**，`connected` 与否一视同仁，且改写的是每个 skb 的目的地址，
//! 不影响 socket 的 connect 语义。这是唯一可行的位置。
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
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_get_socket_cookie,
        bpf_ktime_get_ns, bpf_redirect,
    },
    macros::{cgroup_sock_addr, map, sock_ops},
    maps::{Array, LruHashMap, PerCpuArray},
    programs::{SockAddrContext, SockOpsContext, TcContext},
    EbpfContext,
};

use cns_ebpf_common::{
    hash_token_key, is_token_addr_v4, is_token_addr_v6, token_addr_v4, token_addr_v6, AllowIpKey,
    ClientTuple, OrigDst, TokenKey, TokenRevKey, TokenValue, CFG_ENABLED, CFG_IPV6, CFG_LO_IFINDEX,
    CFG_MAX, CFG_PROXY_GID, CFG_PROXY_TGID, CFG_TCP_PORT, CFG_UDP_ON, CFG_UDP_PORT,
    ENTRIES_ALLOW_IP, ENTRIES_COOKIE_DST, ENTRIES_TOKEN, ENTRIES_TUPLE_DST, HEARTBEAT_DEAD_NS,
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

/// 反向表：token 地址 → 原始目标。
///
/// # 为什么只有反向表，没有正向表
///
/// token 由 `hash(ifindex, family, proto, client, original)` 直接算出 ——
/// **纯函数，天然幂等**，同一个 App 到同一个目标永远得到同一个 token，
/// 不需要先查表确认。正向表（身份 → token）没有任何读取方：内核出站时
/// 直接算，用户态只按 token 反查目标。留着它等于每个出站包都多一次
/// `map_update`、多一次 44 字节 key 的栈拷贝。
///
/// 出站写本表，回程（egress）与用户态 relay 按 token 地址查本表还原目标。
#[map(name = "cns_token_rev_map")]
static TOKEN_REV: LruHashMap<TokenRevKey, TokenValue> =
    LruHashMap::with_max_entries(ENTRIES_TOKEN, 0);

/// 【临时调试】逐级打点计数器。定位「TC 到底执行到哪一步」。
///
/// 索引：
/// 0 = 进入 egress
/// 1 = 心跳+开关全过
/// 2 = parse_packet 认出 UDP
/// 3 = handle_egress 命中（回程）
/// 4 = handle_forward 命中（正向）
/// 5 = token 表写入成功
/// 6 = rewrite 完成（含 redirect）
/// 7 = 因 dst 是 token / 中继端口 / loopback 而放行
/// 8 = redirect_to_lo 拿到 lo ifindex 并调用 bpf_redirect
/// 9 = redirect_to_lo 拿不到 lo ifindex（走了 fallback）
/// 10 = 正向判据命中「dst 已在 token 前缀内」（说明第二次经过）
/// 11 = 正向判据命中「dst 是 loopback 但非 token」
#[map(name = "cns_dbg_cnt")]
static DBG: PerCpuArray<u64> = PerCpuArray::with_max_entries(12, 0);

/// 给调试计数器 +1。
#[inline(always)]
fn dbg_bump(i: u32) {
    if let Some(v) = DBG.get_ptr_mut(i) {
        // SAFETY: `get_ptr_mut` 返回本 CPU 的独占槽位。
        unsafe { *v += 1 };
    }
}

/// 心跳时间戳（CLOCK_MONOTONIC 纳秒），守护进程定期写入。
///
/// # 为什么 TC 必须有这个，而 cgroup 程序不需要
///
/// cgroup 程序用 `bpf_link` 挂载，进程退出时内核自动解绑。**TC 过滤器不会** ——
/// 它挂在 qdisc 上，进程被强杀后依然生效。此时如果 TC 继续把系统 UDP 改写到
/// 一个已经死掉的 relay 端口，全机 UDP（含 DNS）直接瘫痪。
///
/// 所以 TC 程序每次执行都检查这个时间戳，超过 [`HEARTBEAT_DEAD_NS`] 就
/// 一律放行（fail-open）。
#[map(name = "cns_heartbeat_map")]
static HEARTBEAT: Array<u64> = Array::with_max_entries(1, 0);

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

    if !is_tcp(sa) {
        return 1;
    }

    // SAFETY: `sa` 是内核提供的有效 ctx。
    let (dst_ip4, dst_port) = unsafe { ((*sa).user_ip4, (*sa).user_port as u16) };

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

    if !is_tcp(sa) {
        return 1;
    }

    // SAFETY: `sa` 有效；四个分量逐个读出到独立变量。
    let (w0, w1, w2, w3, dst_port) = unsafe {
        let ip = (*sa).user_ip6;
        (ip[0], ip[1], ip[2], ip[3], (*sa).user_port as u16)
    };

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
//  TC egress —— UDP
// ============================================================================
//
// # 为什么是 TC，不是 cgroup/sendmsg
//
// 见文件头部长注释。一句话：`sendmsg` 对 connected UDP 不触发，而 Android
// 的 DNS 与 QUIC 全是 connected UDP。TC 在 IP 层，一视同仁。

// ============================================================================
//  TC：UDP 双向改写（ingress 改 dst → token，egress 还原 src）
// ============================================================================
//
// # 为什么 UDP 必须走 TC，不走 cgroup
//
// `cgroup/sendmsg4` 对 **connected UDP** 根本不触发（`net/ipv4/udp.c` 里
// `&& !connected`），而 Android 的 DNS resolver 与 QUIC 全是 `connect()` 过的
// UDP socket。TC 在 IP 层，一视同仁。
//
// # 为什么是 ingress + egress 两个钩子
//
// 这是本项目第一版做错的地方，也是 UDP 一直不通的根因。
//
// 只挂 egress 的话：App 的 UDP 从**本机**发出，走的是 output 路径，
// 物理网卡 egress 上看到的已经是「要发出去的包」——改 dst 有效，但
// 中继回程的包（src=token，dst=App）同样会经过 egress，两者在同一个
// 钩子里混在一起，只能靠 src/dst 猜方向，而 src 是不是 token 无法在
// 改写前可靠判断（中继自己也可能发 127.x）。
//
// bpf2socks 的分法干净得多：
//
// * **ingress**（`tc filter ... ingress`）：只处理「App 发出」的包。
//   `dst` 是真实目标 → 查 hash 得 token → 改成 `token:RELAY_PORT`。
// * **egress**（`tc filter ... egress`）：只处理「中继回程」的包。
//   `src` 是 token 且 `src_port == RELAY_PORT` → 查反表还原成真实目标。
//
// 两个钩子的判据互斥，不需要猜。
//
// # token 地址怎么来
//
// 见 `cns-ebpf-common` 的 [`token_addr_v4`] / [`token_addr_v6`]：
// v4 用 `127.128.0.0/9` + 23 位 hash，v6 用 `fd7a:7374:6572:6973::/64`
// + 后 64 位双 hash。两边都是「前缀 + hash」，共用同一套双向表 ——
// **v4 与 v6 走完全相同的代码路径**，这是支持双栈的全部秘密。

/// IPv4 头内偏移（相对 L3 起点）。
const IPV4_PROTO_IN: usize = 9;
const IPV4_CHECK_IN: usize = 10;
const IPV4_SADDR_IN: usize = 12;
const IPV4_DADDR_IN: usize = 16;

/// IPv6 固定头长度与字段偏移（相对 L3 起点）。
const IPV6_LEN: usize = 40;
const IPV6_NEXTHDR_IN: usize = 6;
const IPV6_SADDR_IN: usize = 8;
const IPV6_DADDR_IN: usize = 24;

/// UDP 头内偏移（相对 L4 起点）。
const UDP_SPORT_IN: usize = 0;
const UDP_DPORT_IN: usize = 2;
const UDP_CHECK_IN: usize = 6;

/// 以太网头长度。
const ETH_HDR_LEN: usize = 14;

/// ihl 标准值（20 字节 IPv4 头，无选项）。
const IPV4_IHL_STD: u8 = 5;

const IPPROTO_UDP: u8 = 17;

/// `BPF_F_PSEUDO_HDR`：更新 L4 校验和时把伪头部里的地址也算进去。
const BPF_F_PSEUDO_HDR: u64 = 0x10;

/// 以太网类型。
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;

/// `bpf_skb_store_bytes` / `l*_csum_replace` 的 flags。
const STORE_F: u64 = 0;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// TC 动作。
const TC_ACT_OK: i32 = 0;

/// 把 skb 塞回 `lo`，让协议栈按新目的地址重新做本地投递。
///
/// # 【只改 dst 不够，必须 redirect】
///
/// TC egress 的执行时机在**路由已选定之后**：内核已经根据原始目标选好了
/// 出接口（比如 `rmnet_data4`），我们在钩子里把 `dst` 改成 `127.128.x.x`，
/// 内核不会重新路由，而是照旧把包从 `rmnet_data4` 发出去 —— 一个带着
/// `127.128.x.x` 目的地址的包发到基带上，必然被丢弃。
///
/// 实测症状：`dbg tc` 显示 `fwd`/`written` 一直在涨（改写确实发生了），
/// 但 relay 的 `to_tunnel` 恒为 0 —— 包改完就掉进了物理网卡。
///
/// 所以改写之后必须 `bpf_redirect(lo_ifindex, 0)`：把包重新注入协议栈，
/// 这次目的地址是 `127/8`（v4）或 `fd7a::/64` 的 local 路由（v6），
/// 内核会判定为本地投递并交给 relay 的 socket。
///
/// 对照 `steer-android`：它最后一行就是
/// `return bpf_redirect(lo_idx, rflags);`，注释写着「塞回本机」。
#[inline(always)]
fn redirect_to_lo() -> i32 {
    match cfg(CFG_LO_IFINDEX) {
        // flags = 0：从 egress 方向注入。`BPF_F_INGRESS` 是给 ingress 用的，
        // 在 egress 钩子里传它会失败。
        Some(lo) if lo != 0 => {
            dbg_bump(8);
            unsafe { bpf_redirect(lo, 0u64) as i32 }
        }
        // 拿不到 lo 的 ifindex 就保持原行为（包会被丢弃，但不至于改错方向）。
        _ => {
            dbg_bump(9);
            TC_ACT_REDIRECT_FALLBACK
        }
    }
}

/// `bpf_redirect` 不可用时的返回值。用 `TC_ACT_OK` 让包按原样继续，
/// 比返回 `TC_ACT_SHOT` 更安全 —— 至少不会主动丢包。
const TC_ACT_REDIRECT_FALLBACK: i32 = TC_ACT_OK;
/// 丢包。仅在「确认是本模块的包但反查失败」时用 —— 其余一律放行。
const TC_ACT_SHOT: i32 = 2;

/// 心跳还活着吗。`false` = 守护已死，TC 必须 fail-open。
#[inline(always)]
fn heartbeat_alive() -> bool {
    // SAFETY: helper 无副作用。
    let now = unsafe { bpf_ktime_get_ns() };
    match HEARTBEAT.get(0).copied() {
        // 心跳值为 0 = 从未写过（守护还没起来），按死亡处理更安全：
        // 宁可 UDP 直连，也不要把全机 UDP 指到一个不存在的 relay。
        Some(hb) if hb != 0 => now.wrapping_sub(hb) < HEARTBEAT_DEAD_NS,
        _ => false,
    }
}

// ============================================================================
//  包内读取
// ============================================================================
//
// # 三条弯路，都踩过
//
// 1. `ctx.load::<T>()`：aya 内部是 `MaybeUninit::<T>::uninit()` +
//    `bpf_skb_load_bytes` + `assume_init()`。`assume_init` 向 LLVM 断言
//    「内存已完全初始化」，与 helper 可能返回非 0 的事实冲突，内联后
//    LLVM 生成 `if r0 != 0 goto pc-1`（自跳转）→ verifier 判无限循环。
//
// 2. `ctx.load_bytes(off, &mut buf)`：aya 把 length 限制成
//    `min(buf.len(), skb->len - off)`，当 `skb->len == off` 时是 0，
//    helper 拒绝零长度读（`invalid zero-sized read`）。
//
// 3. 自己调 helper：`SkBuff` 的 `skb` 字段私有、`as_raw_ptr` 是
//    `pub(crate)`，从外部 crate 够不到。
//
// # 最终写法
//
// 只用 `ctx.load::<u8>()` —— 单字节，`size_of` 恒为 1：
//   · 没有对齐问题，LLVM 不会拆成逐字节写；
//   · 长度是常量 1，不会出现零长度；
//   · 多字节值由多次 `u8` 读手工拼接，编译期全展开。
//
// 代价是指令数变多（16 字节地址 = 16 次调用），但 ingress 实测才 1010 条，
// 距离 verifier 上限很远。

/// 读 1 字节。
#[inline(always)]
fn load_u8(ctx: &TcContext, off: usize) -> Option<u8> {
    match ctx.load::<u8>(off) {
        Ok(v) => Some(v),
        Err(_) => None,
    }
}

/// 读 2 字节（原样内存序）。
#[inline(always)]
fn load_u16(ctx: &TcContext, off: usize) -> Option<u16> {
    let a = match load_u8(ctx, off) {
        Some(v) => v,
        None => return None,
    };
    let b = match load_u8(ctx, off + 1) {
        Some(v) => v,
        None => return None,
    };
    Some(u16::from_ne_bytes([a, b]))
}

/// 读 4 字节（原样内存序）。
#[inline(always)]
fn load_u32(ctx: &TcContext, off: usize) -> Option<u32> {
    let a = match load_u8(ctx, off) {
        Some(v) => v,
        None => return None,
    };
    let b = match load_u8(ctx, off + 1) {
        Some(v) => v,
        None => return None,
    };
    let c = match load_u8(ctx, off + 2) {
        Some(v) => v,
        None => return None,
    };
    let d = match load_u8(ctx, off + 3) {
        Some(v) => v,
        None => return None,
    };
    Some(u32::from_ne_bytes([a, b, c, d]))
}

/// 读 16 字节地址。全部字面量展开（动态下标与 `?` 都会被 verifier 拒）。
#[inline(always)]
fn load_addr16(ctx: &TcContext, off: usize) -> Option<[u8; 16]> {
    let b0 = match load_u8(ctx, off + 0) {
        Some(v) => v,
        None => return None,
    };
    let b1 = match load_u8(ctx, off + 1) {
        Some(v) => v,
        None => return None,
    };
    let b2 = match load_u8(ctx, off + 2) {
        Some(v) => v,
        None => return None,
    };
    let b3 = match load_u8(ctx, off + 3) {
        Some(v) => v,
        None => return None,
    };
    let b4 = match load_u8(ctx, off + 4) {
        Some(v) => v,
        None => return None,
    };
    let b5 = match load_u8(ctx, off + 5) {
        Some(v) => v,
        None => return None,
    };
    let b6 = match load_u8(ctx, off + 6) {
        Some(v) => v,
        None => return None,
    };
    let b7 = match load_u8(ctx, off + 7) {
        Some(v) => v,
        None => return None,
    };
    let b8 = match load_u8(ctx, off + 8) {
        Some(v) => v,
        None => return None,
    };
    let b9 = match load_u8(ctx, off + 9) {
        Some(v) => v,
        None => return None,
    };
    let b10 = match load_u8(ctx, off + 10) {
        Some(v) => v,
        None => return None,
    };
    let b11 = match load_u8(ctx, off + 11) {
        Some(v) => v,
        None => return None,
    };
    let b12 = match load_u8(ctx, off + 12) {
        Some(v) => v,
        None => return None,
    };
    let b13 = match load_u8(ctx, off + 13) {
        Some(v) => v,
        None => return None,
    };
    let b14 = match load_u8(ctx, off + 14) {
        Some(v) => v,
        None => return None,
    };
    let b15 = match load_u8(ctx, off + 15) {
        Some(v) => v,
        None => return None,
    };
    Some([b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15])
}

/// 解析这个包：返回 `(l3 起点, family, 协议号, L4 起点)`。
///
/// # 为什么 L2 头长必须运行时判断
///
/// `ctx.data()` 的起点随钩子位置变化，两种硬编码都各自踩过一遍：
///
/// * 写死 14（以太网头）：`lo` 上被 redirect 回来的包没有真实以太网头，
///   偏移整体后移 14 字节，`load(9)` 读到的不是 protocol 字段。
/// * 写死 0：物理网卡上 `data` 指向以太网头，`load(9)` 读到的是
///   IP 头内的 `total_len` 高字节。
///
/// 两次错误的表现完全一样：`to_tunnel=0 unknown_slot=0`，UDP 静默直连、
/// DNS 照旧被投毒，日志里没有一行错。
///
/// 在 IPv4 上这条尤其要命：DNS 全是 UDP/53，而 `53 == 0x0035`，
/// `total_len` 高字节恰好常是 0x00 → 与 `IPPROTO_UDP` 判据擦肩而过。
///
/// 这里按「以太网头的 `protocol` 字段」判别（bpf2socks 的做法）：
/// `0x0800` → 有 L2，l3=14；`0x86dd` → 有 L2，l3=14；其余 → 无 L2，l3=0。
#[inline(always)]
fn parse_packet(ctx: &TcContext) -> Option<(usize, u8, u8, usize)> {
    // 先试「有以太网头」：读到的 u16 若正好是 0x0800 / 0x86dd 就用 14。
    if let Some(eth_proto) = load_u16(ctx, 12) {
        // 注意 `load` 是原样内存读，大端值需要换序才能和常量比较。
        let p = u16::from_be(eth_proto);
        if p == ETH_P_IP {
            return parse_l3(ctx, ETH_HDR_LEN, AF_INET);
        }
        if p == ETH_P_IPV6 {
            return parse_l3(ctx, ETH_HDR_LEN, AF_INET6);
        }
    }
    // 没有 L2（raw IP，rmnet / redirect 回来的包）：L3 从 0 开始。
    if let Some(r) = parse_l3(ctx, 0, AF_INET) {
        return Some(r);
    }
    parse_l3(ctx, 0, AF_INET6)
}

/// 在 `l3` 处解析 IPv4 / IPv6 头，确认是 UDP。
#[inline(always)]
fn parse_l3(ctx: &TcContext, l3: usize, family: u8) -> Option<(usize, u8, u8, usize)> {
    match family {
        AF_INET => {
            let vihl: u8 = match load_u8(ctx, l3) {
                Some(v) => v,
                None => return None,
            };
            if (vihl >> 4) != 4 || (vihl & 0x0f) != IPV4_IHL_STD {
                return None;
            }
            let proto: u8 = match load_u8(ctx, l3 + IPV4_PROTO_IN) {
                Some(v) => v,
                None => return None,
            };
            if proto != IPPROTO_UDP {
                return None;
            }
            // ihl=5 时 L4 从 l3+20 开始
            Some((l3, AF_INET, proto, l3 + 20))
        }
        _ => {
            // IPv6：高 4 位是 version。
            let vtf: u32 = match load_u32(ctx, l3) {
                Some(v) => v,
                None => return None,
            };
            if (u32::from_be(vtf) >> 28) != 6 {
                return None;
            }
            let proto: u8 = match load_u8(ctx, l3 + IPV6_NEXTHDR_IN) {
                Some(v) => v,
                None => return None,
            };
            if proto != IPPROTO_UDP {
                return None;
            }
            Some((l3, AF_INET6, proto, l3 + IPV6_LEN))
        }
    }
}

/// 从包里读出 `(源地址, 目的地址)` 的 16 字节表示。
///
/// v4 用前 4 字节，其余补 0 —— 与 [`TokenKey`] 的布局一致。
#[inline(always)]
fn read_addrs(ctx: &TcContext, l3: usize, family: u8) -> Option<([u8; 16], [u8; 16])> {
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    match family {
        AF_INET => {
            let s: u32 = match load_u32(ctx, l3 + IPV4_SADDR_IN) {
                Some(v) => v,
                None => return None,
            };
            let d: u32 = match load_u32(ctx, l3 + IPV4_DADDR_IN) {
                Some(v) => v,
                None => return None,
            };
            // 【不要用 `src[..4].copy_from_slice(...)`】那会被 LLVM 展开成
            // 逐字节写，而 verifier 无法证明栈数组下标有界，直接拒绝加载。
            // 用 `transmute` 让编译器生成单条 16 字节定长赋值。
            //
            // SAFETY: `[u32; 4]` 与 `[u8; 16]` 同大小、同对齐。
            src = unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>([s, 0, 0, 0]) };
            dst = unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>([d, 0, 0, 0]) };
        }
        _ => {
            src = match load_addr16(ctx, l3 + IPV6_SADDR_IN) {
                Some(v) => v,
                None => return None,
            };
            dst = match load_addr16(ctx, l3 + IPV6_DADDR_IN) {
                Some(v) => v,
                None => return None,
            };
        }
    }
    Some((src, dst))
}

/// 【`#[inline(always)]` 是必须的，不是优化】
///
/// 内核 BPF 的 `BPF-to-BPF` 调用**最多传 5 个参数**。第 6 个起 LLVM 会写到
/// `r11 - 8` 开始的 outgoing 参数区，而 `r11` 在 eBPF 里是只读帧指针，
/// verifier 直接报 `R11 is invalid`。实测出现在 `call pc+256` 之后，
/// `stack depth 368` 只是伴随现象，不是根因。
///
/// 这些函数收的地址/端口都是「已经在寄存器里的标量」，内联后没有任何
/// 真实调用，问题从根上消失。
///
/// **正向**：App 发出的 UDP → 改写目的地址为 token。
///
/// 只在 egress 钩子里调用 —— 本机出站流量不经过 ingress。
///
/// 判据：`dst` 不在 token 前缀内（是真实目标），且端口不是中继端口。
#[inline(always)]
fn handle_forward(ctx: &TcContext) -> i32 {
    let Some((l3, family, _proto, l4)) = parse_packet(ctx) else {
        return TC_ACT_OK;
    };
    dbg_bump(2);
    let Some((client_addr, original_addr)) = read_addrs(ctx, l3, family) else {
        return TC_ACT_OK;
    };
    let Some(client_port) = load_u16(ctx, l4 + UDP_SPORT_IN) else {
        return TC_ACT_OK;
    };
    let Some(original_port) = load_u16(ctx, l4 + UDP_DPORT_IN) else {
        return TC_ACT_OK;
    };
    if original_port == 0 {
        return TC_ACT_OK;
    }

    let relay_port = match cfg_u16(CFG_UDP_PORT) {
        Some(p) => p,
        None => return TC_ACT_OK,
    };
    // 目标已经是中继端口 = 中继自己的包，放行（防自回环）。
    if original_port == to_net16(relay_port) {
        return TC_ACT_OK;
    }
    // 目标已在 token 前缀内 = 已被改写过的包，放行。
    match family {
        AF_INET => {
            let d = u32::from_ne_bytes([
                original_addr[0],
                original_addr[1],
                original_addr[2],
                original_addr[3],
            ]);
            if is_token_addr_v4(d) {
                dbg_bump(10);
                return TC_ACT_OK;
            }
            if is_v4_loopback(d) || is_v4_linklocal(d) {
                dbg_bump(11);
                return TC_ACT_OK;
            }
        }
        _ => {
            if is_token_addr_v6(&original_addr) {
                return TC_ACT_OK;
            }
            if is_v6_loopback_bytes(&original_addr) || is_v6_linklocal_bytes(&original_addr) {
                return TC_ACT_OK;
            }
        }
    }
    // 服务端直连放行（隧道自身的 UDP）。
    if family == AF_INET {
        let d = u32::from_ne_bytes([
            original_addr[0],
            original_addr[1],
            original_addr[2],
            original_addr[3],
        ]);
        if allow_ip4_hit(d, original_port) {
            return TC_ACT_OK;
        }
    }
    if should_pass_skb_uid_by_port(original_port) {
        return TC_ACT_OK;
    }

    // ---- 算 token、写表、改写 ----
    //
    // 拆成独立函数只为可读性；整条路径现在全是 `#[inline(always)]`，
    // LLVM 会把它折叠回本函数，不产生任何 `BPF-to-BPF` 调用。
    dbg_bump(4);
    ingress_rewrite(ctx, l3, l4, family, &client_addr, &original_addr, client_port, original_port)
}

/// ingress 的后半段：算 token、写 token 表、改写包。
#[inline(always)]
fn ingress_rewrite(
    ctx: &TcContext,
    l3: usize,
    l4: usize,
    family: u8,
    client_addr: &[u8; 16],
    original_addr: &[u8; 16],
    client_port: u16,
    original_port: u16,
) -> i32 {
    let relay_port = match cfg_u16(CFG_UDP_PORT) {
        Some(p) => p,
        None => return TC_ACT_OK,
    };

    // 【ifindex 恒填 0】aya 0.3 的 `TcContext` 不暴露 `skb->ifindex`，也
    // 没有访问器。token 表 key 本来就不含 ifindex（查询方拿不到），让它
    // 参与 hash 只为「换网卡后重新分配 token」——收益抵不上拿不到值。
    // 填 0 的安全后果：同一 App 到同一目标在不同网卡共用同一 token，
    // 而 token 只标记 (client, target) 对，与出口网卡无关。
    let key = build_key(family, client_addr, client_port, original_addr, original_port);

    let token16 = build_token(&key, family);

    let val = TokenValue {
        family,
        protocol: IPPROTO_UDP,
        _pad: [0; 2],
        original_port,
        _pad2: [0; 2],
        original_addr: *original_addr,
        generation: 1,
    };

    // 反向表：token 地址 → 原始目标。key 只由 token 构成（查询方拿不到身份）。
    let rev_key = if family == AF_INET {
        TokenRevKey::new_v4(u32::from_ne_bytes([
            token16[0],
            token16[1],
            token16[2],
            token16[3],
        ]))
    } else {
        TokenRevKey::new_v6(token16)
    };
    if TOKEN_REV.insert(&rev_key, &val, 0).is_err() {
        return TC_ACT_OK;
    }
    dbg_bump(5);

    // 先改写，再 redirect —— 顺序不能反：`bpf_redirect` 之后 skb 就交给
    // 内核重新注入了，再改内容不会生效。
    let ret = rewrite_dst(
        ctx,
        l3,
        l4,
        family,
        original_addr,
        &token16,
        original_port,
        to_net16(relay_port),
    );
    if ret == TC_ACT_OK {
        dbg_bump(6);
        return redirect_to_lo();
    }
    ret
}

/// 构造 token hash 的输入 key。
#[inline(always)]
fn build_key(
    family: u8,
    client_addr: &[u8; 16],
    client_port: u16,
    original_addr: &[u8; 16],
    original_port: u16,
) -> TokenKey {
    if family == AF_INET {
        TokenKey::new_v4(
            0,
            u32::from_ne_bytes([
                client_addr[0],
                client_addr[1],
                client_addr[2],
                client_addr[3],
            ]),
            client_port,
            u32::from_ne_bytes([
                original_addr[0],
                original_addr[1],
                original_addr[2],
                original_addr[3],
            ]),
            original_port,
        )
    } else {
        TokenKey::new_v6(0, *client_addr, client_port, *original_addr, original_port)
    }
}

/// 由 key 算出 token 的 16 字节表示。
#[inline(always)]
fn build_token(key: &TokenKey, family: u8) -> [u8; 16] {
    let h1 = hash_token_key(key, 0);
    if family == AF_INET {
        let a = token_addr_v4(h1);
        // SAFETY: `[u32; 4]` 与 `[u8; 16]` 同大小、同对齐。
        unsafe { core::mem::transmute::<[u32; 4], [u8; 16]>([a, 0, 0, 0]) }
    } else {
        token_addr_v6(h1, hash_token_key(key, 0x85eb_ca6b))
    }
}

/// **回程**：中继 → App，把 token 源地址还原成原始目标。
///
/// 判据：`src` 在 token 前缀内，且 `src_port == 中继端口`。
///
/// # 返回值
///
/// * `Some(ret)` —— **确认**这是回程包（判据全中），`ret` 是最终 TC 动作。
///   调用方必须直接返回，不能再拿它去试正向改写。
/// * `None` —— 不是回程包。调用方继续走正向判据。
///
/// 用 `Option` 而不是「返回 TC_ACT_OK 表示没处理」，是因为「判据命中但
/// 查表失败」也必须算已处理 —— 否则那个包会被当成新流量再改写一次，
/// 症状是回程包永远到不了 App。
#[inline(always)]
fn handle_egress(ctx: &TcContext) -> Option<i32> {
    let (l3, family, _proto, l4) = match parse_packet(ctx) {
        Some(v) => v,
        None => return None,
    };
    // 只需要源地址（token），目的地址（App 地址）不参与判据。
    let (token_addr, _) = match read_addrs(ctx, l3, family) {
        Some(v) => v,
        None => return None,
    };
    let src_port = match load_u16(ctx, l4 + UDP_SPORT_IN) {
        Some(v) => v,
        None => return None,
    };
    let relay_port = match cfg_u16(CFG_UDP_PORT) {
        Some(p) => p,
        None => return None,
    };
    // 源端口必须正好是中继端口，否则可能是别的进程在用同一前缀段。
    if src_port != to_net16(relay_port) {
        return None;
    }

    // 源地址必须在 token 前缀内。
    let key = if family == AF_INET {
        let t = u32::from_ne_bytes([token_addr[0], token_addr[1], token_addr[2], token_addr[3]]);
        if !is_token_addr_v4(t) {
            return None;
        }
        TokenRevKey::new_v4(t)
    } else {
        if !is_token_addr_v6(&token_addr) {
            return None;
        }
        TokenRevKey::new_v6(token_addr)
    };

    // 【查不到也算「已处理」】src 已经在 token 前缀内且源端口正好是中继
    // 端口 —— 这个包只可能来自 relay。查不到条目通常是会话已过期被 LRU
    // 淘汰，此时放行（`TC_ACT_OK`）比拿它当新流量改写更安全：后者会给
    // 一个已经结束的会话重新算 token，进而把包送去 relay，形成幽灵流量。
    let original = match unsafe { TOKEN_REV.get(&key) } {
        Some(v) => *v,
        None => return Some(TC_ACT_OK),
    };
    if original.original_port == 0 {
        return Some(TC_ACT_OK);
    }

    // 走到这里说明确实是「中继 → App」的回程包，无论改写成功与否都算
    // 已处理，不再降级去走正向判据。
    dbg_bump(3);
    Some(rewrite_src(
        ctx,
        l3,
        l4,
        family,
        &token_addr,
        &original.original_addr,
        src_port,
        original.original_port,
    ))
}

/// 改写 IPv4/v6 的目的地址与端口，同步两个校验和。
///
/// # verifier 约束
///
/// 任何「可能改动 skb」的 helper 调用之后，直接包指针就失效。所以所有值
/// 必须**先读进标量**再调 helper，本函数只接收标量与数组。
#[inline(always)]
fn rewrite_dst(
    ctx: &TcContext,
    l3: usize,
    l4: usize,
    family: u8,
    old_addr: &[u8; 16],
    new_addr: &[u8; 16],
    old_port: u16,
    new_port: u16,
) -> i32 {
    if family == AF_INET {
        write_addr_v4(ctx, l3 + IPV4_DADDR_IN, l3, l4, old_addr, new_addr, old_port, new_port, true)
    } else {
        write_addr_v6(ctx, l3 + IPV6_DADDR_IN, l4, old_addr, new_addr, old_port, new_port, true)
    }
}

/// 改写源地址与端口。
#[inline(always)]
fn rewrite_src(
    ctx: &TcContext,
    l3: usize,
    l4: usize,
    family: u8,
    old_addr: &[u8; 16],
    new_addr: &[u8; 16],
    old_port: u16,
    new_port: u16,
) -> i32 {
    if family == AF_INET {
        write_addr_v4(ctx, l3 + IPV4_SADDR_IN, l3, l4, old_addr, new_addr, old_port, new_port, false)
    } else {
        write_addr_v6(ctx, l3 + IPV6_SADDR_IN, l4, old_addr, new_addr, old_port, new_port, false)
    }
}

/// v4 的地址+端口改写（4 字节地址）。
///
/// # 为什么 v4 / v6 拆成两个函数，而不是一个带 `addr_len` 参数的通用函数
///
/// verifier 要求所有栈访问的偏移可静态推导。`addr_len` 作为运行时参数传入
/// 时，`while i < addr_len { old_addr[i] .. }` 在 verifier 眼里是**动态栈
/// 索引**，直接拒绝加载（实测报 `Invalid argument (os error 22)`，反汇编
/// 停在 `r4 -= r2` 那一步）。
///
/// 拆成两个函数后，循环边界全是编译期常量，每个 `old_addr[N]` 都是常量
/// 偏移，verifier 一次通过。
#[inline(always)]
fn write_addr_v4(
    ctx: &TcContext,
    addr_off: usize,
    l3: usize,
    l4: usize,
    old_addr: &[u8; 16],
    new_addr: &[u8; 16],
    old_port: u16,
    new_port: u16,
    is_dst: bool,
) -> i32 {
    let from = u32::from_ne_bytes([old_addr[0], old_addr[1], old_addr[2], old_addr[3]]);
    let to = u32::from_ne_bytes([new_addr[0], new_addr[1], new_addr[2], new_addr[3]]);

    // L3 头校验和（v4 才有）。
    if ctx
        .l3_csum_replace(l3 + IPV4_CHECK_IN, from as u64, to as u64, 4)
        .is_err()
    {
        return TC_ACT_OK;
    }

    // L4 校验和：UDP 校验和为 0 = 发送方没算，不要动。
    let udp_csum = load_u16(ctx, l4 + UDP_CHECK_IN).unwrap_or(0);
    if udp_csum != 0 {
        if ctx
            .l4_csum_replace(
                l4 + UDP_CHECK_IN,
                from as u64,
                to as u64,
                4 | BPF_F_PSEUDO_HDR,
            )
            .is_err()
        {
            return TC_ACT_OK;
        }
        if ctx
            .l4_csum_replace(l4 + UDP_CHECK_IN, old_port as u64, new_port as u64, 2)
            .is_err()
        {
            return TC_ACT_OK;
        }
    }

    if ctx.store(addr_off, &to, STORE_F).is_err() {
        return TC_ACT_OK;
    }
    let port_off = if is_dst { l4 + UDP_DPORT_IN } else { l4 + UDP_SPORT_IN };
    if ctx.store(port_off, &new_port, STORE_F).is_err() {
        return TC_ACT_OK;
    }
    TC_ACT_OK
}

/// v6 的地址+端口改写（16 字节地址，4 段全部手写展开）。
///
/// 【必须完全展开，不能写 `while k < 4`】即使 `k` 的边界是常量，`k * 4`
/// 作为栈数组下标仍是 verifier 眼里的动态索引，会被拒绝。四个分段的
/// 偏移必须逐个写成字面量。
#[inline(always)]
fn write_addr_v6(
    ctx: &TcContext,
    addr_off: usize,
    l4: usize,
    old_addr: &[u8; 16],
    new_addr: &[u8; 16],
    old_port: u16,
    new_port: u16,
    is_dst: bool,
) -> i32 {
    let a0 = u32::from_ne_bytes([old_addr[0], old_addr[1], old_addr[2], old_addr[3]]);
    let a1 = u32::from_ne_bytes([old_addr[4], old_addr[5], old_addr[6], old_addr[7]]);
    let a2 = u32::from_ne_bytes([old_addr[8], old_addr[9], old_addr[10], old_addr[11]]);
    let a3 = u32::from_ne_bytes([old_addr[12], old_addr[13], old_addr[14], old_addr[15]]);
    let b0 = u32::from_ne_bytes([new_addr[0], new_addr[1], new_addr[2], new_addr[3]]);
    let b1 = u32::from_ne_bytes([new_addr[4], new_addr[5], new_addr[6], new_addr[7]]);
    let b2 = u32::from_ne_bytes([new_addr[8], new_addr[9], new_addr[10], new_addr[11]]);
    let b3 = u32::from_ne_bytes([new_addr[12], new_addr[13], new_addr[14], new_addr[15]]);

    // IPv6 头没有校验和，只改 L4。
    let udp_csum = load_u16(ctx, l4 + UDP_CHECK_IN).unwrap_or(0);
    if udp_csum != 0 {
        let c = l4 + UDP_CHECK_IN;
        let f = 4 | BPF_F_PSEUDO_HDR;
        if ctx.l4_csum_replace(c, a0 as u64, b0 as u64, f).is_err() {
            return TC_ACT_OK;
        }
        if ctx.l4_csum_replace(c, a1 as u64, b1 as u64, f).is_err() {
            return TC_ACT_OK;
        }
        if ctx.l4_csum_replace(c, a2 as u64, b2 as u64, f).is_err() {
            return TC_ACT_OK;
        }
        if ctx.l4_csum_replace(c, a3 as u64, b3 as u64, f).is_err() {
            return TC_ACT_OK;
        }
        if ctx
            .l4_csum_replace(c, old_port as u64, new_port as u64, 2)
            .is_err()
        {
            return TC_ACT_OK;
        }
    }

    if ctx.store(addr_off, &b0, STORE_F).is_err() {
        return TC_ACT_OK;
    }
    if ctx.store(addr_off + 4, &b1, STORE_F).is_err() {
        return TC_ACT_OK;
    }
    if ctx.store(addr_off + 8, &b2, STORE_F).is_err() {
        return TC_ACT_OK;
    }
    if ctx.store(addr_off + 12, &b3, STORE_F).is_err() {
        return TC_ACT_OK;
    }
    let port_off = if is_dst { l4 + UDP_DPORT_IN } else { l4 + UDP_SPORT_IN };
    if ctx.store(port_off, &new_port, STORE_F).is_err() {
        return TC_ACT_OK;
    }
    TC_ACT_OK
}

/// egress 钩子：**两个方向都在这里**。
///
/// # 【本机 App 的出站 UDP 只经过 egress，不经过 ingress】
///
/// 这是踩了整整一轮的坑：原来把「App → 外网」的正向改写挂在 ingress 上，
/// 结果 relay 一个包都收不到（`stats tc_udp to_tunnel=0`），DNS 全灭，
/// 而表面上 TC 明明挂上了（`ingress 26/26, egress 26/26`）。
///
/// 原因是本机进程发出的包走 `dev_queue_xmit` → qdisc **egress**，
/// 从来不会回到 ingress。ingress 只收「从网线/对端进来」的包。
///
/// 对照 `steer-android`：它的 UDP 正向处理就在 `steer_tc_egress` 里 ——
/// 它跑通了，因为它没把正向放到 ingress。
///
/// 两个方向的判据互斥，谁先看到谁处理，重复经过也幂等：
///
/// | 方向 | 判据 | 动作 |
/// |---|---|---|
/// | 回程（relay → App） | `src` 在 token 前缀内 且 `src_port == RELAY_PORT` | `src` 还原成原始目标 |
/// | 正向（App → 外网） | `dst` 不在 token 前缀内 且 `dst_port != RELAY_PORT` | `dst` 改成 token |
///
/// 先判回程：回程包的 `dst` 是 App 的地址，若先按正向判据算，会把回程
/// 包的 `dst`（App 地址）当成新目标再改写一次，回包就永远到不了 App。
///
/// # SAFETY
/// 由内核在 TC egress 处调用，`ctx` 指向有效的 `__sk_buff`。
#[unsafe(no_mangle)]
#[unsafe(link_section = "classifier/egress")]
pub fn cns_tc_egress(ctx: *mut aya_ebpf::bindings::__sk_buff) -> i32 {
    // SAFETY: 内核保证 `ctx` 有效。
    let ctx = unsafe { core::ptr::NonNull::new_unchecked(ctx) };
    let ctx = TcContext::new(ctx);
    dbg_bump(0);
    if !heartbeat_alive() || !cfg_bool(CFG_ENABLED) || !cfg_bool(CFG_UDP_ON) {
        return TC_ACT_OK;
    }
    dbg_bump(1);
    // 回程优先。`None` 表示「这不是中继回程包」，才继续往下试正向。
    if let Some(ret) = handle_egress(&ctx) {
        return ret;
    }
    // 正向内部会在「已是 token / 是中继端口 / 是 loopback」时直接放行，
    // 所以这里不需要再判断一次。
    handle_forward(&ctx)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // eBPF 里 panic 无处可去。用 `loop {}` 让 verifier 看到这条路径不可达，
    // 而不是生成一个 `exit`。
    //
    // 【不要换成 `unreachable_unchecked`】那会让 LLVM 直接删掉整条路径，
    // 一旦真的有 panic 条件成立，行为是 undefined 而不是「卡住」。
    loop {}
}

/// 内核按 `.license` section 判定可用的 helper 集合。
#[unsafe(no_mangle)]
#[unsafe(link_section = "license")]
static LICENSE: [u8; 4] = *b"GPL\0";
