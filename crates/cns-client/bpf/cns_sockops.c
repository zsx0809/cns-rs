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
// 仅用于 TCP：sockops 建立连接后把 (client_ip, client_port) -> orig_dst 存进
// tuple_dst_map，用户态 tproxy 用它还原 App 原本要连的目标。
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
//
// key 4..15 预留（ARRAY 大小必须与 Rust 侧 `create_map(..., 16, ...)` 一致，
// 否则 BPF verifier 会以「map 大小不匹配」拒绝加载）。
//
// ⚠️ 本程序**只管 TCP**。
//   历史上曾有 cgroup/udp4_sendmsg / udp6_sendmsg 钩子把 UDP/53 改写到本地 DNS
//    中继，实测在这台设备上 `calls=0` —— Android 的 netd 与各 App 的 DNS 库
//    一律先 `connect()` 再 `send()`，走的是 connect4/connect6，sendmsg 钩子
//    永远等不到调用。UDP/53 现已完全直连（见下面 connect4/connect6 的注释），
//    UDP 侧无任何钩子。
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

#define CNS_SOCK_STREAM 1

SEC("cgroup/connect4")
int cns_connect4(struct bpf_sock_addr *ctx) {
    // 0. 只拦 SOCK_STREAM (TCP)。UDP 一律直连：
    //    - Android netd 的 DNS 走 connect(UDP/53) + send() + recvfrom(&from)，且校验
    //      from == 原 DNS 地址。若改写到 127.0.0.1，回包会被内核按源地址不符丢弃，
    //      netd 超时 5s 后整机断网。本内核又不允许 recvmsg 钩子读 msg_src_ip4
    //      （见文件末尾注释），无法在收包侧还原来源，故只能直连。
    //    - QUIC (UDP/443) 同样直连；运营商若封 UDP/443，应用会自行回退 TCP/TLS。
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
    // 0. 同 connect4：只拦 SOCK_STREAM，UDP 全部直连。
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
// UDP：**不做任何处理**（既无 sendmsg 钩子，也无 recvmsg 钩子）
//
// 曾经尝试过两条路，都在这台设备上走不通：
//
// 1) cgroup/udp4_sendmsg + udp6_sendmsg 把 UDP/53 改写到本地 DNS 中继。
//    实测 `calls=0` —— 钩子挂上了但**从未被调用**：Android 的 netd 与各 App 的
//    DNS 库一律先 connect() 再 send()，走的是 connect4/connect6，不是 sendmsg。
//    唯一会走 sendmsg 的是裸 sendto()，现实里几乎不存在。
//
// 2) cgroup/udp4_recvmsg + udp6_recvmsg 把回包来源改回原 DNS 服务器。
//    本内核**不允许**在 recvmsg 钩子里读 `ctx->msg_src_ip4`：只读该字段就 EACCES，
//    连 verifier 日志都不给。隔离测试结论（同一个 prog_type=18 / atype=19）：
//      x/a_read       读 ctx->msg_src_ip4   -> EACCES
//      x/c_write_ip4  写 ctx->user_ip4      -> OK
//      x/d_write_port 写 ctx->user_port     -> OK
//      x/e_map        map lookup + 写       -> OK
//    也就是说 recvmsg 上「源地址」是只写的，拿不到「谁在收包」，无法按 socket
//    查表还原来源。
//
// 结论：UDP/53 完全直连运营商 DNS（~30ms），UDP/443 (QUIC) 同样直连。
// 免流只覆盖 TCP，这与 v0.3.1 的行为一致。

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
