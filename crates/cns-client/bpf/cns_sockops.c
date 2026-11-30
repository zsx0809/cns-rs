#include <linux/types.h>
#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))

#ifndef __uint
#define __uint(name, val) int (*name)[val]
#endif
#ifndef __type
#define __type(name, val) typeof(val) *name
#endif

// BPF helper prototypes
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *) 1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *) 2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *) 3;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *) 14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *) 15;
static __u64 (*bpf_get_socket_cookie)(void *ctx) = (void *) 46;

#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_ntohs(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#define bpf_ntohl(x) __builtin_bswap32(x)

// Socket Address Storage
struct orig_dst_val {
    __u16 family; // AF_INET = 2, AF_INET6 = 10
    __u16 port;   // network order
    union {
        __u32 ip4;    // network order
        __u32 ip6[4]; // network order
    };
};

// Client Tuple Key (Client Source IP + Port)
struct client_tuple_key {
    __u16 family;
    __u16 port;   // network order
    union {
        __u32 ip4;    // network order
        __u32 ip6[4]; // network order
    };
};

// Config map:
// key 0 -> proxy_port    (__u32)  TCP 透明代理监听端口（connect4/6 的改写目标）
// key 1 -> proxy_gid     (__u32)
// key 2 -> server_port   (__u32) 已废弃，无读者
// key 3 -> proxy_pid     (__u32)
// key 4 -> dns_port      (__u32) 本地 DNS 中继的 UDP 监听端口
// key 5 -> dns_v6_on     (__u32) 中继是否监听 IPv6（1 是 / 0 否）
//
// ⚠️ key 0 与 key 4 **不能混用**。这里踩过一次致命坑：
//   TCP 透明代理监听的是 tproxy_port（7750，只有 TCP），
//   DNS 中继监听的是 dns_listen（7753，UDP）。
//   sendmsg 钩子若读 key 0 当改写目标，所有 App 的 DNS 包会被送到
//   `127.0.0.1:7750` —— 那里没有 UDP 监听，包直接进黑洞。
//   表现是「DNS 全挂 → 全设备无网」，而日志里一行 error 都没有。
//
// key 6..15 预留（ARRAY 大小必须与 Rust 侧 `create_map(..., 16, ...)` 一致，
// 否则 BPF verifier 会以「map 大小不匹配」拒绝加载）。
//
// ⚠️ 这里**没有**服务端 IP 槽位。服务端地址是多值的（一个域名可以解析出十几个
// A/AAAA 记录），塞进固定 ARRAY 槽位只能放一个，其余地址的隧道连接会被自己抓回
// 本地监听端口 —— 成环，表现为 CPU 100% + 握手永远超时 + 日志里没有一行 error。
// 因此服务端地址走下面独立的 `allow_ip_map`。
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 16);
    __type(key, __u32);
    __type(value, __u32);
} cns_config_map SEC(".maps");

// 「直连放行」IP+端口 白名单。
//
// 语义：命中 = 该目标 (IP, 端口) 完全绕过隧道，直接走系统网络栈。
// 当前成员只有一类 —— 服务端自身的全部解析地址 + 服务端端口（13872）。
//
// v0.3.3 收紧：从「只匹配 IP」改为「IP + 端口全匹配」。
//
// 为什么加端口：只匹配 IP 时，任何发往服务端 IP 上**任意端口**的连接都直连。
// 免流场景下这是泄漏面 —— 用户在同一个 VPS 上还跑着别的服务（面板、SSH、
// 其他代理口）时，那些连接会以真实 IP 直连出去，而用户以为全部走了隧道。
// 收紧后只有 `[server_ip]:server_port` 这一条豁免，其余一律进隧道。
//
// 为什么不会成环：cns-client 自己访问服务端端口时命中白名单直连；
// 它的其他出站流量由 GID 3004 判据兜底放行。两条判据独立，任一生效即可。
//
// key 布局：family(2) + port(2) + ip[16] = 20 字节，无 padding。
// 必须与 Rust 侧 `AllowIpKey` 逐字节一致，差一字节就是查表恒 miss。
struct allow_ip_key {
    __u16 family;  // AF_INET = 2, AF_INET6 = 10
    __u16 port;    // network order；0 表示「该 IP 的任意端口」
    union {
        __u32 ip4;    // network order，仅在 family == 2 时有意义
        __u32 ip6[4]; // network order，仅在 family == 10 时有意义
    };
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 256);
    __type(key, struct allow_ip_key);
    __type(value, __u8);
} allow_ip_map SEC(".maps");

// 单条 (IP, 端口) 查表。存在即为放行（value 内容不参与判断）。
//
// `port` / `user_port` 都是**网络序**，两侧同为 `__be16`，直接比较即可，
// 不做 htons 转换 —— 多转一次就是永远 miss。
//
// 先查精确 (IP, port)，再查通配 (IP, 0)。通配是为「服务端同一 IP 上有多个
// 入口端口」预留的逃生门（Rust 侧显式写 port=0 才生效，默认不写）。
//
// `always_inline` 是必需的：BPF 子程序调用会额外消耗栈帧与指令预算，
// 而这两处判据都在 connect 热路径上。
static __attribute__((always_inline)) inline int allow_ip4_hit(__u32 ip4, __u16 port) {
    struct allow_ip_key k = {};
    k.family = 2;
    k.ip4 = ip4;
    k.port = port;
    if (bpf_map_lookup_elem(&allow_ip_map, &k) != 0) {
        return 1;
    }
    k.port = 0;
    return bpf_map_lookup_elem(&allow_ip_map, &k) != 0;
}

static __attribute__((always_inline)) inline int allow_ip6_hit(__u32 *ip6, __u16 port) {
    struct allow_ip_key k = {};
    k.family = 10;
    k.ip6[0] = ip6[0];
    k.ip6[1] = ip6[1];
    k.ip6[2] = ip6[2];
    k.ip6[3] = ip6[3];
    k.port = port;
    if (bpf_map_lookup_elem(&allow_ip_map, &k) != 0) {
        return 1;
    }
    k.port = 0;
    return bpf_map_lookup_elem(&allow_ip_map, &k) != 0;
}

// Map 1: cookie -> original dst
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct orig_dst_val);
} cookie_dst_map SEC(".maps");

// Map 2: client_tuple -> original dst
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct client_tuple_key);
    __type(value, struct orig_dst_val);
} tuple_dst_map SEC(".maps");

SEC("cgroup/connect4")
int cns_connect4(struct bpf_sock_addr *ctx) {
    // 1. 读取本地代理端口（本函数已不再用服务端端口做判据，故不查 key 2）
    __u32 k_port = 0;
    __u32 *pport = bpf_map_lookup_elem(&cns_config_map, &k_port);
    __u16 proxy_port = pport ? (__u16)*pport : 7750;

    // 2. 服务端地址直连放行（防死循环自连，放行健康检测）
    //
    // v0.3.2 修复：这里原先是 `ctx->user_port == bpf_htons(proxy_port) → return 1`
    // 的纯端口判据，它挡不住任何东西，反而把「任何主机上的 7750 端口」整类放行出去
    // —— 用户访问任意远端 7750 服务都会绕过隧道、暴露真实 IP。已删除。
    //
    // v0.3.3 再收紧：从「只匹配 IP」改为「IP + 端口全匹配」。
    // 只匹配 IP 时，服务端 IP 上的**任意端口**（面板、SSH、其他服务）都会绕过
    // 隧道直连 —— 免流场景下这是泄漏面。现在只有 `[server_ip]:server_port` 豁免。
    //
    // 自连防护就是这一条：目标 IP **且**端口都命中才直连，其余一律进隧道。
    // 判据见 allow_ip_map，由 Rust 侧在 attach 前灌入全部 A/AAAA 记录（不是只挑
    // 一个，否则多 A 域名会有一半连接成环）。
    if (allow_ip4_hit(ctx->user_ip4, ctx->user_port)) {
        return 1;
    }

    // 3. DNS (53) 直连放行已删除。
    //
    // v0.3.2：原判据 `ctx->user_port == bpf_htons(53) → return 1` 同样是纯端口判据，
    // 会把「任意 IP 的 TCP 53」放出去直连 —— 免流场景下这是最直接的泄漏面
    // （用户以为 DNS 走了隧道，实际上运营商看到的是明文直连）。
    // 服务端的 tcpDNS 快速通道按目标串 `:53` 结尾识别（`SessionType::DnsTcpOverUdp`），
    // TCP DNS 本来就走隧道并享受免流，不需要内核层豁免。

    // 4. 本地回环地址 (127.0.0.0/8) 直连放行（放行本地服务如 DeepSeek Harness、Termux WebUI 等）
    if ((bpf_ntohl(ctx->user_ip4) >> 24) == 127) {
        return 1;
    }

    // 5. 链路本地 (169.254.0.0/16) 直连放行
    //
    // 与 connect6 的 fe80::/10 判据对齐。没有这一条时，v4 链路本地目标会被劫持进
    // 隧道，而这类地址根本出不了本链路 —— 服务端回源必然失败，表现为「连接被静默
    // 吞掉」。双栈 App 也可能用 IPv4-mapped 形态访问链路本地对端。
    if ((bpf_ntohl(ctx->user_ip4) & 0xFFFF0000) == 0xA9FE0000) {
        return 1;
    }

    // 6. 放行自身 PID (TGID) 进程流量（无视多线程 setgid 差异，100% 免疫回环）
    __u32 k_pid = 3;
    __u32 *ppid = bpf_map_lookup_elem(&cns_config_map, &k_pid);
    if (ppid && *ppid != 0) {
        __u32 cur_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        if (cur_pid == *ppid) {
            return 1;
        }
    }

    // 7. 放行自身 GID 流量（双重保险）
    __u32 k_gid = 1;
    __u32 *pgid = bpf_map_lookup_elem(&cns_config_map, &k_gid);
    __u32 cns_gid = pgid ? *pgid : 3004;
    __u64 cur_gid = bpf_get_current_uid_gid() >> 32;
    if (cur_gid == cns_gid) {
        return 1;
    }

    // 8. 记录原始目标地址
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct orig_dst_val dst = {};
    dst.family = 2; // AF_INET
    dst.port = ctx->user_port;
    dst.ip4 = ctx->user_ip4;
    bpf_map_update_elem(&cookie_dst_map, &cookie, &dst, BPF_ANY);

    // 9. 重定向至 127.0.0.1:proxy_port
    ctx->user_ip4 = 0x0100007f;
    ctx->user_port = bpf_htons(proxy_port);
    return 1;
}

SEC("cgroup/connect6")
int cns_connect6(struct bpf_sock_addr *ctx) {
    // 1. 读取本地代理端口（本函数已不再用服务端端口做判据，故不查 key 2）
    __u32 k_port = 0;
    __u32 *pport = bpf_map_lookup_elem(&cns_config_map, &k_port);
    __u16 proxy_port = pport ? (__u16)*pport : 7750;

    // 2. 服务端 (IP, 端口) 直连放行（防死循环自连）
    //
    // 与 connect4 完全同构：查 IP + 端口全匹配表。
    // v4 服务端在表里同时登记了 `::ffff:a.b.c.d` 形态，所以 AF_INET6 socket
    // 连 v4 服务端时同样命中，不需要为「服务端是 v4」另开一条分支。
    if (allow_ip6_hit(ctx->user_ip6, ctx->user_port)) {
        return 1;
    }

    // 3. 代理自身监听端口放行（防二次拦截）与 DNS (53) 直连放行均已删除，
    //    理由同 connect4：纯端口判据会把「任何主机上的该端口」整类放行出去。
    //    IPv6 侧原先还多一条副作用 —— `user_port == 53` 的 v6 目标连隧道都不进。

    // 4. IPv6 本地回环 (::1) 直连放行
    if (ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 &&
        ctx->user_ip6[2] == 0 && ctx->user_ip6[3] == bpf_htonl(1)) {
        return 1;
    }

    // 5. IPv4-mapped 回环 (::ffff:127.0.0.0/8) 直连放行
    //     AF_INET6 socket 连 "::ffff:127.0.0.1" 时走的是 connect6 而不是 connect4，
    //     没有这一条就会被改写成 [::1]:proxy_port 劫持进隧道；而回环目标本身不出本机，
    //     隧道侧反查 orig_dst 后也连不回来，表现为「连接被静默吞掉、拿到空回包」。
    //     connect4 的 127/8 判据必须在这里有等价物，否则 v4/v6 两条路径行为不一致。
    if (ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 &&
        ctx->user_ip6[2] == bpf_htonl(0x0000FFFF) &&
        (bpf_ntohl(ctx->user_ip6[3]) >> 24) == 127) {
        return 1;
    }

    // 6. IPv6 链路本地 (fe80::/10) 直连放行
    if ((bpf_ntohl(ctx->user_ip6[0]) & 0xFFC00000) == 0xFE800000) {
        return 1;
    }

    // 6b. IPv4-mapped 链路本地 (::ffff:169.254.0.0/16) 直连放行
    //     connect4 的 A9FE/16 判据在这里的等价物，理由同 5。
    if (ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 &&
        ctx->user_ip6[2] == bpf_htonl(0x0000FFFF) &&
        (bpf_ntohl(ctx->user_ip6[3]) & 0xFFFF0000) == 0xA9FE0000) {
        return 1;
    }

    // 7. 放行自身 PID (TGID) 进程流量（无视多线程 setgid 差异，100% 免疫回环）
    __u32 k_pid = 3;
    __u32 *ppid = bpf_map_lookup_elem(&cns_config_map, &k_pid);
    if (ppid && *ppid != 0) {
        __u32 cur_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        if (cur_pid == *ppid) {
            return 1;
        }
    }

    // 8. 放行自身 GID 流量（双重保险）
    __u32 k_gid = 1;
    __u32 *pgid = bpf_map_lookup_elem(&cns_config_map, &k_gid);
    __u32 cns_gid = pgid ? *pgid : 3004;
    __u64 cur_gid = bpf_get_current_uid_gid() >> 32;
    if (cur_gid == cns_gid) {
        return 1;
    }

    // 9. 记录原始 IPv6 目标地址
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct orig_dst_val dst = {};
    dst.family = 10; // AF_INET6
    dst.port = ctx->user_port;
    dst.ip6[0] = ctx->user_ip6[0];
    dst.ip6[1] = ctx->user_ip6[1];
    dst.ip6[2] = ctx->user_ip6[2];
    dst.ip6[3] = ctx->user_ip6[3];
    bpf_map_update_elem(&cookie_dst_map, &cookie, &dst, BPF_ANY);

    // 10. 重定向至 [::1]:proxy_port
    ctx->user_ip6[0] = 0;
    ctx->user_ip6[1] = 0;
    ctx->user_ip6[2] = 0;
    ctx->user_ip6[3] = bpf_htonl(1);
    ctx->user_port = bpf_htons(proxy_port);
    return 1;
}

// ============================================================================
// UDP/53 透明劫持（模拟 tun 对 DNS 的接管）
// ============================================================================
//
// 为什么需要这一段：`cgroup/connect4/6` 只在 TCP 的 connect() 上触发，
// **UDP 完全不经过它**。老版 clnc 跑 tun 时，tun 网卡天然能看到所有发往 53 的
// UDP 包，那是它唯一的 DNS 入口；我们把 iptables 整体拆掉之后，这条入口就断了 ——
// 本地 DNS 中继（默认 127.0.0.1:7753）一个包都收不到。
//
// 这里用 cgroup 的 sendmsg/recvmsg 钩子把这条入口补回来，语义与 tun 等价：
//
//   发送：App 调 sendto(8.8.8.8:53)
//         → sendmsg 钩子把目标改写为 127.0.0.1:7753（或 [::1]:7753）
//         → 同时把「App 四元组 → 原始 DNS 目标」写进 udp_dst_map
//   回包：中继用普通 sendto 把应答发回 App（源是 127.0.0.1:7753）
//         → recvmsg 钩子在 App 侧把「来源」改写回 8.8.8.8:53
//         → App 认为这是原 DNS 服务器回的包
//
// 关键点：**不需要 IP_TRANSPARENT、不需要 raw socket、不需要 root 特权**。
// 源地址改写发生在 App 自己的 recvmsg 路径上，比 bind(orig_dst) 那套稳得多。
//
// 只拦 dport == 53 且 type == SOCK_DGRAM：TCP 53 走 connect 钩子，互不干扰。

// UDP 原目标表：key = App 的四元组（client_tuple_key），value = 原始 DNS 目标。
//
// 为什么 key 用四元组而不是 socket cookie：recvmsg 钩子拿不到 cookie 对应的
// 原 socket（`sk` 字段在 cgroup/recvmsg 上不可用于反查），但能直接拿到
// msg 的目标地址 + 当前进程的 socket 四元组，按四元组查表最直接。
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct client_tuple_key);
    __type(value, struct orig_dst_val);
} udp_dst_map SEC(".maps");

// ---------------------------------------------------------------------------
// 诊断计数器（BPF 侧）
// ---------------------------------------------------------------------------
//
// 为什么必须在**内核里**计数：UDP/53 钩子是否真的被调用，从用户态完全看不出来。
// 日志里没有 DNS 包时只有两种可能，而它们修法完全相反：
//   a) 钩子压根没被调用（attach 没生效 / 不在这条路径上）
//   b) 钩子被调用了，但被某条放行判据弹回
// 用户态日志区分不了这两者 —— 但一个内核计数器可以：只要总计数 > 0，
// 就证明内核确实进了我们的程序。
//
// 槽位（key）含义见下方宏定义。用 ARRAY 而非 per-cpu：这里只关心总值，
// 精度要求极低（被调用一次就是一次），per-cpu 的合并成本不值得。
#define STAT_UDP4_CALLS        0  // udp4_sendmsg 被调用总次数
#define STAT_UDP4_NOT53        1  // 非 53 端口（预期占绝大多数）
#define STAT_UDP4_NO_DNSPORT   2  // config key 4 为 0 / 读不到
#define STAT_UDP4_LOOPBACK     3  // 目标是 127/8（防环放行）
#define STAT_UDP4_SELF_PID     4  // 自身 PID 放行
#define STAT_UDP4_SELF_GID     5  // 自身 GID 放行
#define STAT_UDP4_HIJACKED     6  // **真正被劫持改写的次数**
#define STAT_UDP6_CALLS        7
#define STAT_UDP6_NOT53        8
#define STAT_UDP6_NO_DNSPORT   9
#define STAT_UDP6_LOOPBACK    10
#define STAT_UDP6_SELF_PID    11
#define STAT_UDP6_SELF_GID    12
#define STAT_UDP6_V6_OFF      13  // 中继不监听 v6，v6 钩子放行
#define STAT_UDP6_HIJACKED    14
#define STAT_MAX              16

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} cns_stats_map SEC(".maps");

// 无锁自增。ARRAY 元素在 map 生命周期内始终存在，查不到的概率为 0；
// 查不到就静默跳过 —— 诊断计数器绝不能影响主路径。
static __attribute__((always_inline)) inline void stat_inc(__u32 idx) {
    __u64 *p = bpf_map_lookup_elem(&cns_stats_map, &idx);
    if (p) {
        __sync_fetch_and_add(p, 1);
    }
}

// 构造「本地中继」的改写目标：127.0.0.1:proxy_port / [::1]:proxy_port
// 与 connect4/6 末尾的常量保持一致（0x0100007f 是 127.0.0.1 的小端宿主序写法）。

SEC("cgroup/udp4_sendmsg")
int cns_udp4_sendmsg(struct bpf_sock_addr *ctx) {
    // 1. DNS 中继端口（config key 4）
    //
    // ⚠️ 这里**绝不能**读 key 0。key 0 是 TCP 透明代理端口（7750，只有 TCP 监听），
    // 而 DNS 中继监听在 dns_listen（7753，UDP）。读错槽位时所有 App 的 DNS 包会被
    // 改写到 127.0.0.1:7750 —— 那里没有 UDP 监听，包直接进黑洞，
    // 表现为「DNS 全挂 = 全设备无网」，且日志里一行 error 都没有。
    //
    // 值为 0 或读取失败 → **不劫持**，直接放行。
    //
    // 为什么不兜底成 7753：dns_port==0 是 Rust 侧的显式信号（`--no-dns`，
    // 用户不希望本地中继接管 DNS）。此时劫持到任何一个端口都是错的 ——
    // 猜对了是越权，猜错了是全设备断网。放行让系统 DNS 正常工作才是对的语义。
    stat_inc(STAT_UDP4_CALLS);

    __u32 k_dns_port = 4;
    __u32 *pdport = bpf_map_lookup_elem(&cns_config_map, &k_dns_port);
    if (!pdport || *pdport == 0) {
        stat_inc(STAT_UDP4_NO_DNSPORT);
        return 1;
    }
    __u16 dns_port = (__u16)*pdport;

    // 2. 只处理 UDP/53
    if (ctx->user_port != bpf_htons(53)) {
        stat_inc(STAT_UDP4_NOT53);
        return 1;
    }

    // 3. 已经是发给本机中继的（例如中继自己向上游发查询），放行防环
    if ((bpf_ntohl(ctx->user_ip4) >> 24) == 127) {
        stat_inc(STAT_UDP4_LOOPBACK);
        return 1;
    }

    // 4. 放行自身 PID / GID（中继进程自己发的 DNS 查询不能再被劫持）
    __u32 k_pid = 3;
    __u32 *ppid = bpf_map_lookup_elem(&cns_config_map, &k_pid);
    if (ppid && *ppid != 0) {
        __u32 cur_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        if (cur_pid == *ppid) {
            stat_inc(STAT_UDP4_SELF_PID);
            return 1;
        }
    }
    __u32 k_gid = 1;
    __u32 *pgid = bpf_map_lookup_elem(&cns_config_map, &k_gid);
    __u32 cns_gid = pgid ? *pgid : 3004;
    __u64 cur_gid = bpf_get_current_uid_gid() >> 32;
    if (cur_gid == cns_gid) {
        stat_inc(STAT_UDP4_SELF_GID);
        return 1;
    }

    // 5. 记录原始 DNS 目标
    //
    // key 的选择踩过坑，记清楚：
    //
    // ❌ 原先想用 `ctx->sk->src_port` + `sk->src_ip4` 做键（本端四元组），
    //    但 **verifier 拒绝**：`ctx->sk` 在 cgroup/sock_addr 上只能当
    //    `struct bpf_sock *` 的不透明指针存在，直接解引用字段时 verifier
    //    按内核内部布局校验，而该布局与 uapi 头文件不一致（实测 src_ip4
    //    的偏移 0x18 落进了 src_ip6[] 区域），加载直接 EACCES。
    //
    // ✅ 改用 `msg_src_ip4`（bpf_sock_addr 自带的源地址字段）+ 目标二元组。
    //    语义上完全够用：recvmsg 侧拿到的也是同一对 (本端源IP, 远端DNS)，
    //    而「同一个 App 用同一个源 IP 查同一个 DNS」本来就是可以合并的
    //    —— DNS 查询幂等，重复查同一域名不会有副作用。
    //
    // 副作用（明确记下）：同一源 IP 并发查**不同** DNS 服务器时互不影响
    // （键里含目标）；并发查**同一个** DNS 时后写覆盖先写，但两者要的
    // 目标地址本来就相同，覆盖无害。
    struct client_tuple_key key = {};
    key.family = 2; // AF_INET
    key.ip4 = ctx->msg_src_ip4;
    key.port = 0; // 见上：源端口不可得，用 0 占位

    struct orig_dst_val dst = {};
    dst.family = 2;
    dst.port = ctx->user_port;
    dst.ip4 = ctx->user_ip4;

    // 写两次：
    //   1. 精确键 (msg_src_ip4, 0) —— 中继若能用同一个源 IP 反查就命中这条；
    //   2. 通配键 (0.0.0.0, 0)    —— msg_src_ip4 在多数内核上为 0，且中继侧
    //      看到的 peer.ip 是 127.0.0.1（目标已改写），与写表值对不上。
    //      没有这条通配兜底，中继永远查不到原目标 —— 症状是「解析能用但
    //      回包源地址错，App 丢弃回包」，比彻底失败更难查。
    //
    // 通配键的语义是「最近一次被劫持的 DNS 目标」。单 DNS 服务器场景（手机
    // 绝大多数情况）完全等价；多 DNS 并发时会互相覆盖，但那些查询要的
    // 目标地址本来就常是同一个，覆盖影响可忽略。
    bpf_map_update_elem(&udp_dst_map, &key, &dst, BPF_ANY);
    struct client_tuple_key wild = {};
    bpf_map_update_elem(&udp_dst_map, &wild, &dst, BPF_ANY);

    // 6. 改写目标为本地 DNS 中继
    ctx->user_ip4 = 0x0100007f;
    ctx->user_port = bpf_htons(dns_port);
    stat_inc(STAT_UDP4_HIJACKED);
    return 1;
}

SEC("cgroup/udp6_sendmsg")
int cns_udp6_sendmsg(struct bpf_sock_addr *ctx) {
    // 同 udp4：必须读 key 4（DNS 中继端口），不能读 key 0（TCP 代理端口）。
    stat_inc(STAT_UDP6_CALLS);

    __u32 k_dns_port = 4;
    __u32 *pdport = bpf_map_lookup_elem(&cns_config_map, &k_dns_port);
    if (!pdport || *pdport == 0) {
        stat_inc(STAT_UDP6_NO_DNSPORT);
        return 1;
    }
    __u16 dns_port = (__u16)*pdport;

    // key 5：中继是否真的在 IPv6 上监听。
    //
    // 默认 dns_listen 是 "0.0.0.0:7753" —— **纯 IPv4 绑定**，[::1]:7753 上没有
    // 任何 socket。此时若照旧把 v6 DNS 改写过去，包直接进黑洞，表现为
    // 「IPv6 网络下 DNS 全挂」。而 IPv6 DNS 走直连最多是泄漏，不会断网 ——
    // 两害相权，宁可放行也不要把包丢掉。
    //
    // Rust 侧据此写 1（监听 [::] 或 [::1]）或 0（监听 0.0.0.0 / 127.0.0.1）。
    __u32 k_dns_v6 = 5;
    __u32 *pv6 = bpf_map_lookup_elem(&cns_config_map, &k_dns_v6);
    if (!pv6 || *pv6 == 0) {
        stat_inc(STAT_UDP6_V6_OFF);
        return 1;
    }

    if (ctx->user_port != bpf_htons(53)) {
        stat_inc(STAT_UDP6_NOT53);
        return 1;
    }

    // ::1 放行防环
    if (ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 &&
        ctx->user_ip6[2] == 0 && ctx->user_ip6[3] == bpf_htonl(1)) {
        stat_inc(STAT_UDP6_LOOPBACK);
        return 1;
    }

    __u32 k_pid = 3;
    __u32 *ppid = bpf_map_lookup_elem(&cns_config_map, &k_pid);
    if (ppid && *ppid != 0) {
        __u32 cur_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        if (cur_pid == *ppid) {
            stat_inc(STAT_UDP6_SELF_PID);
            return 1;
        }
    }
    __u32 k_gid = 1;
    __u32 *pgid = bpf_map_lookup_elem(&cns_config_map, &k_gid);
    __u32 cns_gid = pgid ? *pgid : 3004;
    __u64 cur_gid = bpf_get_current_uid_gid() >> 32;
    if (cur_gid == cns_gid) {
        stat_inc(STAT_UDP6_SELF_GID);
        return 1;
    }

    // 同 udp4：不碰 ctx->sk（verifier 会拒），用 msg_src_ip6 + port=0。
    struct orig_dst_val dst = {};
    dst.family = 10;
    dst.port = ctx->user_port;
    dst.ip6[0] = ctx->user_ip6[0];
    dst.ip6[1] = ctx->user_ip6[1];
    dst.ip6[2] = ctx->user_ip6[2];
    dst.ip6[3] = ctx->user_ip6[3];

    struct client_tuple_key key = {};
    key.family = 10;
    key.port = 0;
    key.ip6[0] = ctx->msg_src_ip6[0];
    key.ip6[1] = ctx->msg_src_ip6[1];
    key.ip6[2] = ctx->msg_src_ip6[2];
    key.ip6[3] = ctx->msg_src_ip6[3];
    bpf_map_update_elem(&udp_dst_map, &key, &dst, BPF_ANY);

    // 通配键 (family=10, 全零) 兜底，理由同 udp4。
    struct client_tuple_key wild6 = {};
    wild6.family = 10;
    bpf_map_update_elem(&udp_dst_map, &wild6, &dst, BPF_ANY);

    ctx->user_ip6[0] = 0;
    ctx->user_ip6[1] = 0;
    ctx->user_ip6[2] = 0;
    ctx->user_ip6[3] = bpf_htonl(1);
    ctx->user_port = bpf_htons(dns_port);
    stat_inc(STAT_UDP6_HIJACKED);
    return 1;
}

// recvmsg 侧：**不做**。
//
// 原计划用 cgroup/udp4_recvmsg 把回包来源改写回原 DNS 服务器（这样中继只要普通
// send_to，非 root 也能跑）。实测这台设备的内核**不允许**在 recvmsg 钩子里读
// `ctx->msg_src_ip4`：只读该字段就 EACCES，连 verifier 日志都不给。
// 隔离测试结论（同一个 prog_type=18 / atype=19）：
//   x/a_read       读 ctx->msg_src_ip4   → ❌ EACCES
//   x/c_write_ip4  写 ctx->user_ip4      → ✅
//   x/d_write_port 写 ctx->user_port     → ✅
//   x/e_map        map lookup + 写       → ✅
// 也就是说 recvmsg 上「源地址」是只写的，拿不到「谁在收包」→ 无法按 socket
// 查表还原来源。留两个必然报错的 SEC 段只会污染加载日志，故整体移除。
//
// 回包改由 DNS 中继用 raw socket 伪造源地址（cns-client 以 root 运行，
// `inbound::dns::send_raw_dns_reply` 已有实现），不再依赖内核钩子。

SEC("sockops")
int cns_sockops(struct bpf_sock_ops *skops) {
    if (skops->op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB) {
        return 1;
    }

    __u64 cookie = bpf_get_socket_cookie(skops);
    struct orig_dst_val *pdst = bpf_map_lookup_elem(&cookie_dst_map, &cookie);
    if (!pdst) {
        return 1;
    }

    struct client_tuple_key tuple = {};
    tuple.family = (__u16)skops->family;
    tuple.port = bpf_htons((__u16)skops->local_port);

    if (skops->family == 2) { // AF_INET
        tuple.ip4 = skops->local_ip4;
    } else if (skops->family == 10) { // AF_INET6
        __u32 w0 = skops->local_ip6[0];
        __u32 w1 = skops->local_ip6[1];
        __u32 w2 = skops->local_ip6[2];
        __u32 w3 = skops->local_ip6[3];
        tuple.ip6[0] = w0;
        tuple.ip6[1] = w1;
        tuple.ip6[2] = w2;
        tuple.ip6[3] = w3;
    }

    bpf_map_update_elem(&tuple_dst_map, &tuple, pdst, BPF_ANY);
    bpf_map_delete_elem(&cookie_dst_map, &cookie);
    return 1;
}

char _license[] SEC("license") = "GPL";
