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
// key 4 -> server_ip6[0] (__u32)
// key 5 -> server_ip6[1] (__u32)
// key 6 -> server_ip6[2] (__u32)
// key 7 -> server_ip6[3] (__u32)
// key 8 -> server_ip4    (__u32；服务端是纯 IPv6 时为 0)
//
// ⚠️ key 4..8 存的是「与 ctx->user_ip4 / ctx->user_ip6[] 完全同构的 __u32」。
// 内核把 sockaddr 里的 IP 字节原样摆进内存，BPF 侧按宿主序读出这 4 个字节，
// 所以这里的数值 = 网络序四字节按本机字节序读出的结果（小端机上等于反过来的数）。
// 举例：127.0.0.1 的 user_ip4 == 0x0100007f（见下面第 9 步的赋值），不是 0x7f000001。
// Rust 侧必须用 u32::from_ne_bytes(网络序四字节)，用 from_be_bytes 会整体反掉。
//
// 为什么要服务端 IP 而不只是端口：只按端口放行，等于把「任何主机的这个端口」都当
// 服务端直连放出去 —— 用户访问别人同端口的服务会绕过隧道，既不透明也泄露真实 IP。
// 反过来只按 IP 不放行端口，客户端连服务端的隧道连接又会被自己劫持成环
// （CPU 100% 且永远握手超时）。必须 IP + 端口同时匹配。
//
// user_ip6[] 的每一项在内存里都是「网络字节序的 4 字节」，所以：
//   ::1            -> ip6[3] == bpf_htonl(1)
//   ::ffff:a.b.c.d -> ip6[2] == bpf_htonl(0x0000FFFF)，ip6[3] == a.b.c.d 网络序读出的 u32
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 16);
    __type(key, __u32);
    __type(value, __u32);
} cns_config_map SEC(".maps");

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
    // 1. 读取本地代理端口与服务端地址
    __u32 k_port = 0;
    __u32 *pport = bpf_map_lookup_elem(&cns_config_map, &k_port);
    __u16 proxy_port = pport ? (__u16)*pport : 7750;

    __u32 k_srv = 2;
    __u32 *psrv = bpf_map_lookup_elem(&cns_config_map, &k_srv);
    __u16 server_port = psrv ? (__u16)*psrv : 0;

    __u32 k_srv_ip4 = 8;
    __u32 *psrv_ip4 = bpf_map_lookup_elem(&cns_config_map, &k_srv_ip4);
    __u32 server_ip4 = psrv_ip4 ? *psrv_ip4 : 0;

    // 2. 服务端地址直连放行（防死循环自连，放行健康检测）
    //    必须 IP + 端口同时匹配：只匹配端口会把「任何主机的该端口」都放出去。
    //    纯 IPv6 服务端时 server_ip4 == 0，此条永不成立，v4 流量照常走隧道。
    if (server_port != 0 && server_ip4 != 0 && ctx->user_port == bpf_htons(server_port) &&
        ctx->user_ip4 == server_ip4) {
        return 1;
    }

    // 3. 代理自身监听端口放行（防二次拦截）
    if (ctx->user_port == bpf_htons(proxy_port)) {
        return 1;
    }

    // 4. DNS (53) 直连放行铁律
    if (ctx->user_port == bpf_htons(53)) {
        return 1;
    }

    // 5. 本地回环地址 (127.0.0.0/8) 直连放行（放行本地服务如 DeepSeek Harness、Termux WebUI 等）
    if ((bpf_ntohl(ctx->user_ip4) >> 24) == 127) {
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
    // 1. 读取本地代理端口与服务端地址
    __u32 k_port = 0;
    __u32 *pport = bpf_map_lookup_elem(&cns_config_map, &k_port);
    __u16 proxy_port = pport ? (__u16)*pport : 7750;

    __u32 k_srv = 2;
    __u32 *psrv = bpf_map_lookup_elem(&cns_config_map, &k_srv);
    __u16 server_port = psrv ? (__u16)*psrv : 0;

    __u32 k_srv_ip6_0 = 4;
    __u32 *psrv_ip6_0 = bpf_map_lookup_elem(&cns_config_map, &k_srv_ip6_0);
    __u32 k_srv_ip6_1 = 5;
    __u32 *psrv_ip6_1 = bpf_map_lookup_elem(&cns_config_map, &k_srv_ip6_1);
    __u32 k_srv_ip6_2 = 6;
    __u32 *psrv_ip6_2 = bpf_map_lookup_elem(&cns_config_map, &k_srv_ip6_2);
    __u32 k_srv_ip6_3 = 7;
    __u32 *psrv_ip6_3 = bpf_map_lookup_elem(&cns_config_map, &k_srv_ip6_3);

    // 服务端是 v4 时 Rust 侧会把地址写成 ::ffff:a.b.c.d 这种映射形式填进 ip6[]，
    // 所以这里不需要为 v4 服务端另开一条判据 —— AF_INET6 socket 连 ::ffff:a.b.c.d
    // 与连真实 v6 走的是同一个 cgroup/connect6 钩子，两边判据完全同构。
    //
    // 2. 服务端地址直连放行（防死循环自连）
    //    必须 IP + 端口同时匹配：只匹配端口会把「任何主机的该端口」都放出去。
    if (server_port != 0 && psrv_ip6_0 && psrv_ip6_1 && psrv_ip6_2 && psrv_ip6_3 &&
        ctx->user_port == bpf_htons(server_port) && ctx->user_ip6[0] == *psrv_ip6_0 &&
        ctx->user_ip6[1] == *psrv_ip6_1 && ctx->user_ip6[2] == *psrv_ip6_2 &&
        ctx->user_ip6[3] == *psrv_ip6_3) {
        return 1;
    }

    // 3. 代理自身监听端口放行（防二次拦截）
    if (ctx->user_port == bpf_htons(proxy_port)) {
        return 1;
    }

    // 4. DNS (53) 直连放行
    if (ctx->user_port == bpf_htons(53)) {
        return 1;
    }

    // 5. IPv6 本地回环 (::1) 直连放行
    if (ctx->user_ip6[0] == 0 && ctx->user_ip6[1] == 0 &&
        ctx->user_ip6[2] == 0 && ctx->user_ip6[3] == bpf_htonl(1)) {
        return 1;
    }

    // 5b. IPv4-mapped 回环 (::ffff:127.0.0.0/8) 直连放行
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
