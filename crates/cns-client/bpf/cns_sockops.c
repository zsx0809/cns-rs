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
// key 4 -> dns_port      (__u32) 本地 DNS 中继端口（udp4/6_sendmsg 无连接发包的改写目标）
// key 5 -> dns_v6_on     (__u32) key 4 对应的中继是否监听 IPv6（1 是 / 0 否）
// key 6 -> dns_conn_port (__u32) 已连接 UDP/53（SOCK_DGRAM connect4/6）的改写目标端口
// key 7 -> dns_conn_v6_on(__u32) key 6 对应的中继是否监听 IPv6（1 是 / 0 否）
//
// ⚠️ key 0、key 4、key 6 **不能混用**：
//   - key 0（7750）只有 TCP 监听，仅用于 SOCK_STREAM；
//   - key 4（7753）用于无连接 sendto()，中继必须用 raw/IP_TRANSPARENT 伪造原 DNS 源地址回包；
//   - key 6（内部双栈 UDP 口）用于 Android netd 等先 connect() 再 send() 的 UDP/53：
//     内核已把该 socket 的对端钉死为 127.0.0.1:key6（或 [::1]:key6），伪造原源地址回包会被内核丢弃，
//     必须由 key 6 的中继 socket 直接 send_to 回包。
//
// key 8..15 预留（ARRAY 大小必须与 Rust 侧 `create_map(..., 16, ...)` 一致，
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

// UDP 原目标表：key = App 的四元组（client_tuple_key），value = 原始 DNS 目标。
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct client_tuple_key);
    __type(value, struct orig_dst_val);
} udp_dst_map SEC(".maps");

// ---------------------------------------------------------------------------
// 诊断计数器（BPF 侧）
// ---------------------------------------------------------------------------
#define STAT_UDP4_CALLS          0  // udp4_sendmsg 被调用总次数
#define STAT_UDP4_NOT53          1  // 非 53 端口（预期占绝大多数）
#define STAT_UDP4_NO_DNSPORT     2  // config key 4 为 0 / 读不到
#define STAT_UDP4_LOOPBACK       3  // 目标是 127/8（防环放行）
#define STAT_UDP4_SELF_PID       4  // 自身 PID 放行
#define STAT_UDP4_SELF_GID       5  // 自身 GID 放行
#define STAT_UDP4_HIJACKED       6  // udp4_sendmsg 被劫持改写的次数
#define STAT_UDP6_CALLS          7
#define STAT_UDP6_NOT53          8
#define STAT_UDP6_NO_DNSPORT     9
#define STAT_UDP6_LOOPBACK      10
#define STAT_UDP6_SELF_PID      11
#define STAT_UDP6_SELF_GID      12
#define STAT_UDP6_V6_OFF        13  // 中继不监听 v6，v6 钩子放行
#define STAT_UDP6_HIJACKED      14
#define STAT_UDP4_CONN_HIJACKED 15  // connect4 劫持已连接 UDP/53 的次数（netd 走这条）
#define STAT_UDP6_CONN_HIJACKED 16  // connect6 劫持已连接 UDP/53 的次数
#define STAT_DGRAM_CONNECT_PASS 17  // connect4/6 放行非 53 UDP（如 QUIC/443）的次数
#define STAT_MAX                24

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} cns_stats_map SEC(".maps");

static __attribute__((always_inline)) inline void stat_inc(__u32 idx) {
    __u64 *p = bpf_map_lookup_elem(&cns_stats_map, &idx);
    if (p) {
        __sync_fetch_and_add(p, 1);
    }
}

// 返回 0 = 非本进程，1 = 命中自身 PID，2 = 命中自身 GID
static __attribute__((always_inline)) inline int check_self_pid_gid(void) {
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
        return 2;
    }
    return 0;
}

static __attribute__((always_inline)) inline int is_v4_local(__u32 ip4) {
    __u32 h = bpf_ntohl(ip4);
    return (h >> 24) == 127 || (h & 0xFFFF0000) == 0xA9FE0000;
}

static __attribute__((always_inline)) inline int is_v6_local(__u32 *ip6) {
    // ::1
    if (ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0 && ip6[3] == bpf_htonl(1)) {
        return 1;
    }
    // ::ffff:127.0.0.0/8 or ::ffff:169.254.0.0/16
    if (ip6[0] == 0 && ip6[1] == 0 && ip6[2] == bpf_htonl(0x0000FFFF)) {
        __u32 h3 = bpf_ntohl(ip6[3]);
        if ((h3 >> 24) == 127 || (h3 & 0xFFFF0000) == 0xA9FE0000) {
            return 1;
        }
    }
    // fe80::/10
    if ((bpf_ntohl(ip6[0]) & 0xFFC00000) == 0xFE800000) {
        return 1;
    }
    return 0;
}

static __attribute__((always_inline)) inline void record_udp4_orig_dst(
    __u32 orig_ip4, __u16 orig_port, __u32 src_ip4
) {
    struct orig_dst_val dst = {};
    dst.family = 2;
    dst.port = orig_port;
    dst.ip4 = orig_ip4;

    if (src_ip4 != 0) {
        struct client_tuple_key key = {};
        key.family = 2;
        key.ip4 = src_ip4;
        key.port = 0;
        bpf_map_update_elem(&udp_dst_map, &key, &dst, BPF_ANY);
    }

    struct client_tuple_key wild = {};
    wild.family = 2;
    bpf_map_update_elem(&udp_dst_map, &wild, &dst, BPF_ANY);
}

static __attribute__((always_inline)) inline void record_udp6_orig_dst(
    __u32 *orig_ip6, __u16 orig_port, __u32 *src_ip6
) {
    struct orig_dst_val dst = {};
    dst.family = 10;
    dst.port = orig_port;
    dst.ip6[0] = orig_ip6[0];
    dst.ip6[1] = orig_ip6[1];
    dst.ip6[2] = orig_ip6[2];
    dst.ip6[3] = orig_ip6[3];

    if (src_ip6 && (src_ip6[0] | src_ip6[1] | src_ip6[2] | src_ip6[3]) != 0) {
        struct client_tuple_key key = {};
        key.family = 10;
        key.port = 0;
        key.ip6[0] = src_ip6[0];
        key.ip6[1] = src_ip6[1];
        key.ip6[2] = src_ip6[2];
        key.ip6[3] = src_ip6[3];
        bpf_map_update_elem(&udp_dst_map, &key, &dst, BPF_ANY);
    }

    struct client_tuple_key wild6 = {};
    wild6.family = 10;
    bpf_map_update_elem(&udp_dst_map, &wild6, &dst, BPF_ANY);
}

#define CNS_SOCK_STREAM 1
#define CNS_SOCK_DGRAM  2

SEC("cgroup/connect4")
int cns_connect4(struct bpf_sock_addr *ctx) {
    // 0. 必须按 socket 类型分流：cgroup/connect4 对 SOCK_STREAM (TCP) 与 SOCK_DGRAM (UDP)
    //    都会触发。之前未检查 ctx->type，导致 Android netd 对 UDP/53 调 connect()、
    //    Bilibili/Chrome 对 QUIC UDP/443 调 connect() 时全被改写成 127.0.0.1:7750（纯 TCP
    //    监听口），且已连接的 UDP socket 不会再触发 udp4_sendmsg，造成 DNS 全挂 + QUIC 异常。
    if (ctx->type == CNS_SOCK_DGRAM) {
        if (ctx->user_port != bpf_htons(53)) {
            stat_inc(STAT_DGRAM_CONNECT_PASS);
            return 1;
        }
        if (is_v4_local(ctx->user_ip4) || check_self_pid_gid() != 0) {
            return 1;
        }
        __u32 k_conn_port = 6;
        __u32 *pdport = bpf_map_lookup_elem(&cns_config_map, &k_conn_port);
        if (!pdport || *pdport == 0) {
            return 1;
        }
        record_udp4_orig_dst(ctx->user_ip4, ctx->user_port, 0);
        ctx->user_ip4 = 0x0100007f;
        ctx->user_port = bpf_htons((__u16)*pdport);
        stat_inc(STAT_UDP4_CONN_HIJACKED);
        return 1;
    }
    if (ctx->type != CNS_SOCK_STREAM) {
        return 1;
    }

    // 1. 读取本地 TCP 代理端口
    __u32 k_port = 0;
    __u32 *pport = bpf_map_lookup_elem(&cns_config_map, &k_port);
    __u16 proxy_port = pport ? (__u16)*pport : 7750;

    // 2. 服务端地址直连放行（IP + 端口全匹配）
    if (allow_ip4_hit(ctx->user_ip4, ctx->user_port)) {
        return 1;
    }

    // 3. 本地回环 (127.0.0.0/8) 与链路本地 (169.254.0.0/16) 直连放行
    if (is_v4_local(ctx->user_ip4)) {
        return 1;
    }

    // 4. 放行自身 PID / GID 流量（防自连成环）
    if (check_self_pid_gid() != 0) {
        return 1;
    }

    // 5. 记录原始目标地址
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct orig_dst_val dst = {};
    dst.family = 2; // AF_INET
    dst.port = ctx->user_port;
    dst.ip4 = ctx->user_ip4;
    bpf_map_update_elem(&cookie_dst_map, &cookie, &dst, BPF_ANY);

    // 6. 重定向至 127.0.0.1:proxy_port
    ctx->user_ip4 = 0x0100007f;
    ctx->user_port = bpf_htons(proxy_port);
    return 1;
}

SEC("cgroup/connect6")
int cns_connect6(struct bpf_sock_addr *ctx) {
    // 0. 同 connect4：仅 SOCK_STREAM 进 TCP 透明代理；SOCK_DGRAM:53 进连接态 DNS 中继。
    if (ctx->type == CNS_SOCK_DGRAM) {
        if (ctx->user_port != bpf_htons(53)) {
            stat_inc(STAT_DGRAM_CONNECT_PASS);
            return 1;
        }
        if (is_v6_local(ctx->user_ip6) || check_self_pid_gid() != 0) {
            return 1;
        }
        __u32 k_conn_v6 = 7;
        __u32 *pv6 = bpf_map_lookup_elem(&cns_config_map, &k_conn_v6);
        if (!pv6 || *pv6 == 0) {
            return 1;
        }
        __u32 k_conn_port = 6;
        __u32 *pdport = bpf_map_lookup_elem(&cns_config_map, &k_conn_port);
        if (!pdport || *pdport == 0) {
            return 1;
        }
        record_udp6_orig_dst(ctx->user_ip6, ctx->user_port, 0);
        ctx->user_ip6[0] = 0;
        ctx->user_ip6[1] = 0;
        ctx->user_ip6[2] = 0;
        ctx->user_ip6[3] = bpf_htonl(1);
        ctx->user_port = bpf_htons((__u16)*pdport);
        stat_inc(STAT_UDP6_CONN_HIJACKED);
        return 1;
    }
    if (ctx->type != CNS_SOCK_STREAM) {
        return 1;
    }

    // 1. 读取本地 TCP 代理端口
    __u32 k_port = 0;
    __u32 *pport = bpf_map_lookup_elem(&cns_config_map, &k_port);
    __u16 proxy_port = pport ? (__u16)*pport : 7750;

    // 2. 服务端 (IP, 端口) 直连放行
    if (allow_ip6_hit(ctx->user_ip6, ctx->user_port)) {
        return 1;
    }

    // 3. 回环 (::1 / ::ffff:127/8) 与链路本地 (fe80::/10 / ::ffff:169.254/16) 直连放行
    if (is_v6_local(ctx->user_ip6)) {
        return 1;
    }

    // 4. 放行自身 PID / GID 流量
    if (check_self_pid_gid() != 0) {
        return 1;
    }

    // 5. 记录原始 IPv6 目标地址
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct orig_dst_val dst = {};
    dst.family = 10; // AF_INET6
    dst.port = ctx->user_port;
    dst.ip6[0] = ctx->user_ip6[0];
    dst.ip6[1] = ctx->user_ip6[1];
    dst.ip6[2] = ctx->user_ip6[2];
    dst.ip6[3] = ctx->user_ip6[3];
    bpf_map_update_elem(&cookie_dst_map, &cookie, &dst, BPF_ANY);

    // 6. 重定向至 [::1]:proxy_port
    ctx->user_ip6[0] = 0;
    ctx->user_ip6[1] = 0;
    ctx->user_ip6[2] = 0;
    ctx->user_ip6[3] = bpf_htonl(1);
    ctx->user_port = bpf_htons(proxy_port);
    return 1;
}

// ============================================================================
// UDP/53 透明劫持（无连接 sendto/sendmsg 路径）
// ============================================================================

SEC("cgroup/udp4_sendmsg")
int cns_udp4_sendmsg(struct bpf_sock_addr *ctx) {
    stat_inc(STAT_UDP4_CALLS);

    __u32 k_dns_port = 4;
    __u32 *pdport = bpf_map_lookup_elem(&cns_config_map, &k_dns_port);
    if (!pdport || *pdport == 0) {
        stat_inc(STAT_UDP4_NO_DNSPORT);
        return 1;
    }
    __u16 dns_port = (__u16)*pdport;

    if (ctx->user_port != bpf_htons(53)) {
        stat_inc(STAT_UDP4_NOT53);
        return 1;
    }

    if (is_v4_local(ctx->user_ip4)) {
        stat_inc(STAT_UDP4_LOOPBACK);
        return 1;
    }

    int self = check_self_pid_gid();
    if (self == 1) {
        stat_inc(STAT_UDP4_SELF_PID);
        return 1;
    }
    if (self == 2) {
        stat_inc(STAT_UDP4_SELF_GID);
        return 1;
    }

    record_udp4_orig_dst(ctx->user_ip4, ctx->user_port, ctx->msg_src_ip4);

    ctx->user_ip4 = 0x0100007f;
    ctx->user_port = bpf_htons(dns_port);
    stat_inc(STAT_UDP4_HIJACKED);
    return 1;
}

SEC("cgroup/udp6_sendmsg")
int cns_udp6_sendmsg(struct bpf_sock_addr *ctx) {
    stat_inc(STAT_UDP6_CALLS);

    __u32 k_dns_port = 4;
    __u32 *pdport = bpf_map_lookup_elem(&cns_config_map, &k_dns_port);
    if (!pdport || *pdport == 0) {
        stat_inc(STAT_UDP6_NO_DNSPORT);
        return 1;
    }
    __u16 dns_port = (__u16)*pdport;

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

    if (is_v6_local(ctx->user_ip6)) {
        stat_inc(STAT_UDP6_LOOPBACK);
        return 1;
    }

    int self = check_self_pid_gid();
    if (self == 1) {
        stat_inc(STAT_UDP6_SELF_PID);
        return 1;
    }
    if (self == 2) {
        stat_inc(STAT_UDP6_SELF_GID);
        return 1;
    }

    record_udp6_orig_dst(ctx->user_ip6, ctx->user_port, ctx->msg_src_ip6);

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
