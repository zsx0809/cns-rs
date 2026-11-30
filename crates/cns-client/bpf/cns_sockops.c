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
// key 0 -> proxy_port    (__u32)
// key 1 -> proxy_gid     (__u32)
// key 2 -> server_port   (__u32)
// key 3 -> proxy_pid     (__u32)
//
// key 4..15 预留（ARRAY 大小必须与 Rust 侧 `create_map(..., 16, ...)` 一致，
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

// 「直连放行」IP 白名单。
//
// 语义：命中 = 该目标 IP 完全绕过隧道，直接走系统网络栈。
// 当前只有一类成员 —— 服务端自身的全部解析地址（由 Rust 侧在 attach 前灌入）。
//
// key 只含 family + 地址、**不含端口**，因此同一张表被 connect4 / connect6 共用，
// 且 v4 / v6 判据完全同构，不存在「某一族漏放行」的分支。
//
// v4 服务端会写两条：family=2 的原生地址，以及 family=10 的 `::ffff:a.b.c.d`。
// 后者不是冗余 —— AF_INET6 socket 连 v4-mapped 地址时走的是 cgroup/connect6，
// 没有这一条，双栈 App 连服务端同样会被劫持成环。
//
// 为什么用 LRU_HASH 而不是 ARRAY：成员数量取决于 DNS 应答，运行期才知道；
// 上限 256 远远够用（一个域名的 A+AAAA 通常不超过 16 条），LRU 保证不会溢出。
struct allow_ip_key {
    __u16 family; // AF_INET = 2, AF_INET6 = 10
    __u16 _pad;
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

// 单条地址查表。存在即为放行（value 内容不参与判断）。
//
// `always_inline` 是必需的：BPF 子程序调用会额外消耗栈帧与指令预算，
// 而这两处判据都在 connect 热路径上。
static __attribute__((always_inline)) inline int allow_ip4_hit(__u32 ip4) {
    struct allow_ip_key k = {};
    k.family = 2;
    k.ip4 = ip4;
    return bpf_map_lookup_elem(&allow_ip_map, &k) != 0;
}

static __attribute__((always_inline)) inline int allow_ip6_hit(__u32 *ip6) {
    struct allow_ip_key k = {};
    k.family = 10;
    k.ip6[0] = ip6[0];
    k.ip6[1] = ip6[1];
    k.ip6[2] = ip6[2];
    k.ip6[3] = ip6[3];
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
    // 真正的自连防护是「服务端地址白名单」：只有目标 IP 是服务端自己的解析地址时
    // 才直连，其余一律进隧道。判据见 allow_ip_map，由 Rust 侧在 attach 前灌入全部
    // A/AAAA 记录（不是只挑一个，否则多 A 域名会有一半连接成环）。
    if (allow_ip4_hit(ctx->user_ip4)) {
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

    // 2. 服务端地址直连放行（防死循环自连）
    //
    // 与 connect4 完全同构：只查 IP 白名单，不做端口比较。
    // v4 服务端在表里同时登记了 `::ffff:a.b.c.d` 形态，所以 AF_INET6 socket
    // 连 v4 服务端时同样命中，不需要为「服务端是 v4」另开一条分支。
    if (allow_ip6_hit(ctx->user_ip6)) {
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

// 构造「本地中继」的改写目标：127.0.0.1:proxy_port / [::1]:proxy_port
// 与 connect4/6 末尾的常量保持一致（0x0100007f 是 127.0.0.1 的小端宿主序写法）。

SEC("cgroup/udp4_sendmsg")
int cns_udp4_sendmsg(struct bpf_sock_addr *ctx) {
    // 1. 代理端口
    __u32 k_port = 0;
    __u32 *pport = bpf_map_lookup_elem(&cns_config_map, &k_port);
    __u16 proxy_port = pport ? (__u16)*pport : 7753;

    // 2. 只处理 UDP/53
    if (ctx->user_port != bpf_htons(53)) {
        return 1;
    }

    // 3. 已经是发给本机中继的（例如中继自己向上游发查询），放行防环
    if ((bpf_ntohl(ctx->user_ip4) >> 24) == 127) {
        return 1;
    }

    // 4. 放行自身 PID / GID（中继进程自己发的 DNS 查询不能再被劫持）
    __u32 k_pid = 3;
    __u32 *ppid = bpf_map_lookup_elem(&cns_config_map, &k_pid);
    if (ppid && *ppid != 0) {
        __u32 cur_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        if (cur_pid == *ppid) {
            return 1;
        }
    }
    __u32 k_gid = 1;
    __u32 *pgid = bpf_map_lookup_elem(&cns_config_map, &k_gid);
    __u32 cns_gid = pgid ? *pgid : 3004;
    __u64 cur_gid = bpf_get_current_uid_gid() >> 32;
    if (cur_gid == cns_gid) {
        return 1;
    }

    // 5. 记录原始 DNS 目标
    //
    // key = 本端 socket 的 (源IP, 源端口)。源端口必须取自 `ctx->sk->src_port`：
    // `bpf_sock_addr` 本身**没有**源端口字段（user_port 是目标端口），
    // 只有 `sk` 里才有。recvmsg 侧用同一 socket 的同一对值反查，天然配对。
    //
    // 为什么不能用 tgid 当 key：同一进程可以并发多个 DNS 查询（App 常同时发
    // A + AAAA，每次可能是不同 socket），用进程粒度会把它们互相覆盖，
    // 表现为「回包串台」——比丢包更难查。
    struct bpf_sock *sk = ctx->sk;
    __u32 src_port = 0;
    __u32 src_ip = ctx->msg_src_ip4;
    if (sk) {
        src_port = (__u16)sk->src_port; // 已是网络序
        src_ip = sk->src_ip4;
    }

    struct client_tuple_key key = {};
    key.family = 2; // AF_INET
    key.port = (__u16)src_port;
    key.ip4 = src_ip;

    struct orig_dst_val dst = {};
    dst.family = 2;
    dst.port = ctx->user_port;
    dst.ip4 = ctx->user_ip4;
    bpf_map_update_elem(&udp_dst_map, &key, &dst, BPF_ANY);

    // 6. 改写目标为本地中继
    ctx->user_ip4 = 0x0100007f;
    ctx->user_port = bpf_htons(proxy_port);
    return 1;
}

SEC("cgroup/udp6_sendmsg")
int cns_udp6_sendmsg(struct bpf_sock_addr *ctx) {
    __u32 k_port = 0;
    __u32 *pport = bpf_map_lookup_elem(&cns_config_map, &k_port);
    __u16 proxy_port = pport ? (__u16)*pport : 7753;

    if (ctx->user_port != bpf_htons(53)) {
        return 1;
    }

    // ::1 放行防环
    if (ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 &&
        ctx->user_ip6[2] == 0 && ctx->user_ip6[3] == bpf_htonl(1)) {
        return 1;
    }

    __u32 k_pid = 3;
    __u32 *ppid = bpf_map_lookup_elem(&cns_config_map, &k_pid);
    if (ppid && *ppid != 0) {
        __u32 cur_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        if (cur_pid == *ppid) {
            return 1;
        }
    }
    __u32 k_gid = 1;
    __u32 *pgid = bpf_map_lookup_elem(&cns_config_map, &k_gid);
    __u32 cns_gid = pgid ? *pgid : 3004;
    __u64 cur_gid = bpf_get_current_uid_gid() >> 32;
    if (cur_gid == cns_gid) {
        return 1;
    }

    struct bpf_sock *sk = ctx->sk;
    struct client_tuple_key key = {};
    key.family = 10;
    if (sk) {
        key.port = (__u16)sk->src_port;
        key.ip6[0] = sk->src_ip6[0];
        key.ip6[1] = sk->src_ip6[1];
        key.ip6[2] = sk->src_ip6[2];
        key.ip6[3] = sk->src_ip6[3];
    } else {
        key.port = 0;
        key.ip6[0] = ctx->msg_src_ip6[0];
        key.ip6[1] = ctx->msg_src_ip6[1];
        key.ip6[2] = ctx->msg_src_ip6[2];
        key.ip6[3] = ctx->msg_src_ip6[3];
    }

    struct orig_dst_val dst = {};
    dst.family = 10;
    dst.port = ctx->user_port;
    dst.ip6[0] = ctx->user_ip6[0];
    dst.ip6[1] = ctx->user_ip6[1];
    dst.ip6[2] = ctx->user_ip6[2];
    dst.ip6[3] = ctx->user_ip6[3];
    bpf_map_update_elem(&udp_dst_map, &key, &dst, BPF_ANY);

    ctx->user_ip6[0] = 0;
    ctx->user_ip6[1] = 0;
    ctx->user_ip6[2] = 0;
    ctx->user_ip6[3] = bpf_htonl(1);
    ctx->user_port = bpf_htons(proxy_port);
    return 1;
}

// recvmsg 侧：把「来源」从本地中继改回原始 DNS 服务器。
//
// 这一步是方案的关键 —— 有了它，中继端只需普通 sendto，不必 IP_TRANSPARENT
// 或 raw socket，非 root 也能工作。
SEC("cgroup/udp4_recvmsg")
int cns_udp4_recvmsg(struct bpf_sock_addr *ctx) {
    struct bpf_sock *sk = ctx->sk;
    if (!sk) {
        return 1;
    }
    struct client_tuple_key key = {};
    key.family = 2;
    key.port = (__u16)sk->src_port;
    key.ip4 = sk->src_ip4;

    struct orig_dst_val *dst = bpf_map_lookup_elem(&udp_dst_map, &key);
    if (!dst) {
        return 1;
    }
    ctx->user_ip4 = dst->ip4;
    ctx->user_port = dst->port;
    return 1;
}

SEC("cgroup/udp6_recvmsg")
int cns_udp6_recvmsg(struct bpf_sock_addr *ctx) {
    struct bpf_sock *sk = ctx->sk;
    if (!sk) {
        return 1;
    }
    struct client_tuple_key key = {};
    key.family = 10;
    key.port = (__u16)sk->src_port;
    key.ip6[0] = sk->src_ip6[0];
    key.ip6[1] = sk->src_ip6[1];
    key.ip6[2] = sk->src_ip6[2];
    key.ip6[3] = sk->src_ip6[3];

    struct orig_dst_val *dst = bpf_map_lookup_elem(&udp_dst_map, &key);
    if (!dst) {
        return 1;
    }
    ctx->user_ip6[0] = dst->ip6[0];
    ctx->user_ip6[1] = dst->ip6[1];
    ctx->user_ip6[2] = dst->ip6[2];
    ctx->user_ip6[3] = dst->ip6[3];
    ctx->user_port = dst->port;
    return 1;
}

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
