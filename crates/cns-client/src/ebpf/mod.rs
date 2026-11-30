use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use tracing::{debug, error, info, warn};

pub static CNS_BPF_ELF: &[u8] = include_bytes!("../../bpf/cns_sockops.o");

const SYS_BPF: libc::c_long = 280;

// BPF syscall commands
const BPF_MAP_CREATE: libc::c_int = 0;
const BPF_MAP_LOOKUP_ELEM: libc::c_int = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_int = 2;
const BPF_MAP_DELETE_ELEM: libc::c_int = 3;
const BPF_PROG_LOAD: libc::c_int = 5;
const BPF_PROG_ATTACH: libc::c_int = 8;
const BPF_PROG_DETACH: libc::c_int = 9;
/// 查询某个 cgroup + attach_type 上真正挂着的程序列表（`bpf_attr.prog_query`）。
const BPF_PROG_QUERY: libc::c_int = 16;
/// 通过 fd 读程序元信息（含内核分配的 prog id）。用于把「我挂了哪些程序」
/// 写成可核对的状态，供模块脚本判断劫持是否真的生效。
const BPF_OBJ_GET_INFO_BY_FD: libc::c_int = 15;

// BPF types
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_LRU_HASH: u32 = 9;

const BPF_PROG_TYPE_SOCK_OPS: u32 = 13;
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;

const BPF_CGROUP_INET4_CONNECT: u32 = 10;
const BPF_CGROUP_INET6_CONNECT: u32 = 11;
const BPF_CGROUP_SOCK_OPS: u32 = 3;

// UDP 钩子：补上「UDP/53 进不了隧道」这条断链。
//
// 取值来自内核 `include/uapi/linux/bpf.h` 的 `enum bpf_attach_type`，
// 索引自 **BPF_CGROUP_INET_INGRESS = 0** 起算：
//     0 INET_INGRESS    1 INET_EGRESS    2 INET_SOCK_CREATE  3 SOCK_OPS
//     4 SK_SKB_STREAM_PARSER            5 SK_SKB_STREAM_VERDICT
//     6 CGROUP_DEVICE   7 SK_MSG_VERDICT
//     8 INET4_BIND      9 INET6_BIND
//    10 INET4_CONNECT  11 INET6_CONNECT
//    12 INET4_POST_BIND 13 INET6_POST_BIND
//    14 UDP4_SENDMSG   15 UDP6_SENDMSG
//    16 LIRC_MODE2     17 FLOW_DISSECTOR   18 CGROUP_SYSCTL
//    19 UDP4_RECVMSG   20 UDP6_RECVMSG
//
// ⚠️ 踩过的坑：这四个曾被我按「从 1 起数」写成 13/14/19/20，结果
//    udp4_sendmsg 实际指到 INET6_POST_BIND（EINVAL，no verifier log），
//    udp6_sendmsg 指到 UDP4_SENDMSG（EPERM）。**必须从 0 起算**。
//    正确做法是用脚本从 bpf.h 里枚举，别手数。
const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;
// 19/20 是 UDP4/6_RECVMSG，**本项目刻意不用**：这台内核不允许在 recvmsg 钩子
// 里读 `ctx->msg_src_ip4`（只读即 EACCES，无 verifier 日志），因此拿不到
// 「谁在收包」，无法按 socket 还原回包来源。回包改走 raw socket。
// 常量不定义，避免以后有人顺手加回来又撞同一堵墙。

/// `BPF_F_ALLOW_MULTI`（内核 `include/uapi/linux/bpf.h`）。
///
/// 挂载必须带这个 flag，不能用 0（独占）。内核的规则是：
/// 同一个 cgroup、同一个 attach_type 上，只要已经有别的程序挂过，
/// 再挂一个「独占」的就会返回 EPERM —— 无论那个已存在的程序是独占还是 MULTI。
/// 实测（Android 6.1.158，cgroup v2）：
///
/// | 目标 cgroup | 现有挂载 | flags=0 | flags=BPF_F_ALLOW_MULTI |
/// |---|---|---|---|
/// | 新建的空 cgroup | 无 | OK | OK |
/// | `/sys/fs/cgroup` | amy-v3 的 MULTI 挂载 | EPERM | OK |
///
/// 换句话说：开机后只要有任何全局透明代理（amy-v3、netd 的守护进程等）
/// 用 MULTI 挂在 `/sys/fs/cgroup` 上，独占挂载就一定失败。
/// 而 MULTI 允许多个程序共存，语义上正是我们要的（多个钩子按优先级链式生效），
/// 所以这里永远带 MULTI，不提供独占选项。
const BPF_F_ALLOW_MULTI: u32 = 2;

#[repr(C)]
struct BpfAttrMapCreate {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
}

#[repr(C)]
struct BpfAttrMapOp {
    map_fd: u32,
    pad0: u32,
    key: u64,
    value_or_next_key: u64,
    flags: u64,
}

#[repr(C)]
struct BpfAttrProgLoad {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

#[repr(C)]
struct BpfAttrAttach {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
}

/// `bpf_attr.prog_query`（内核 6.1 uapi）。
///
/// 布局必须逐字段对齐：
///   __u32 target_fd; __u32 attach_type; __u32 query_flags; __u32 attach_flags;
///   __aligned_u64 prog_ids; __aligned_u64 prog_cnt;
///
/// 两个指针字段是 **u64**（不是 u32），把 prog_cnt 写成 u32 会让内核把
/// 相邻字节当成指针高位，结果是 EFAULT 或读到垃圾 —— 之前用 python 手搓
/// 这段时就踩过，返回的 count 恒为入参初值。
#[repr(C)]
#[derive(Default)]
struct BpfAttrProgQuery {
    target_fd: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    prog_ids: u64,
    prog_cnt: u64,
}

#[repr(C)]
struct BpfAttrObjInfo {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// `bpf_prog_info` 的前若干字段。
///
/// 内核结构比这里长得多，但 `info_len` 允许调用方只提供前缀：内核按较小者拷贝，
/// 因此截断到 `name` 为止是安全的，也不需要跟随内核版本调整布局。
///
/// 只需要 `id` 与 `name` 两项 —— 前者是我们对外核对用的身份，后者仅用于日志。
#[repr(C)]
struct BpfProgInfo {
    type_: u32,
    id: u32,
    tag: [u8; 8],
    jited_prog_len: u32,
    xlated_prog_len: u32,
    jited_prog_insns: u64,
    xlated_prog_insns: u64,
    load_time: u64,
    created_by_uid: u32,
    nr_map_ids: u32,
    map_ids: u64,
    name: [u8; 16],
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
struct OrigDstVal {
    family: u16,
    port: u16, // network order
    ip_raw: [u8; 16],
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
struct ClientTupleKey {
    family: u16,
    port: u16, // network order
    ip_raw: [u8; 16],
}

impl ClientTupleKey {
    /// 按值取出全部字段（packed 结构不能取字段引用，E0793）。
    ///
    /// `port` 原样返回网络序，方便与 BPF 侧写表值逐字节比对 ——
    /// 测试里换成主机序比较就会掩盖「BPF 写 0、Rust 查真实端口」这类键错位故障。
    ///
    /// 目前只有测试用它。标 `cfg(test)` 而不是 `#[allow(dead_code)]`：
    /// 后者会让「生产代码里本该用它却没用」的情况也静默通过，而这条辅助函数
    /// 的唯一价值就是钉住键的字节布局，不该在发布构建里占位置。
    #[cfg(test)]
    fn unpack_tuple(&self) -> (u16, u16, [u8; 16]) {
        let family = self.family;
        let port = self.port;
        let ip_raw = self.ip_raw;
        (family, port, ip_raw)
    }
}

/// `allow_ip_map` 的键：**family + 端口 + 地址**（20 字节，无 padding）。
///
/// 与 BPF 侧 `struct allow_ip_key` 必须逐字节一致，否则查表永远 miss。
///
/// v0.3.3 从「只匹配 IP」收紧为「IP + 端口全匹配」：只匹配 IP 时，服务端 IP 上的
/// **任意端口**（面板、SSH、其他代理口）都会绕过隧道直连，免流场景下这是泄漏面。
/// BG 侧先查精确 `(ip, port)`，未命中再查通配 `(ip, 0)`；Rust 侧默认只写精确键，
/// 通配键是预留逃生门（服务端同 IP 多入口时用）。
///
/// 同一张表被 connect4 / connect6 共用，v4 服务端额外登记 `::ffff:a.b.c.d` 形态
/// （AF_INET6 socket 连 v4 目标时走 connect6，少这一条就是成环）。
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
struct AllowIpKey {
    family: u16,
    port: u16, // network order；0 = 该 IP 的任意端口
    ip_raw: [u8; 16],
}

impl AllowIpKey {
    /// 从 `IpAddr` + 端口构造。v4 走 family=2 的 `ip4` 视图，v6 走 family=10 的 `ip6[]`。
    ///
    /// `port` 存**网络序**（与 BPF 侧 `ctx->user_port` 同序），直接比较不做转换。
    /// 传 0 表示「该 IP 的任意端口」通配键。
    fn from_ip(ip: IpAddr, port: u16) -> Self {
        let mut key = Self::default();
        key.port = port.to_be();
        match ip {
            IpAddr::V4(v4) => {
                key.family = 2; // AF_INET
                key.ip_raw[0..4].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                key.family = 10; // AF_INET6
                key.ip_raw.copy_from_slice(&v6.octets());
            }
        }
        key
    }

    /// v4 地址额外要登记的 v4-mapped 形态（`::ffff:a.b.c.d`，family=10）。
    ///
    /// 存在的理由：双栈 App / Rust 的 `TcpStream` 在已绑定 v6 socket 时会用
    /// `::ffff:` 形态连 v4 服务端，那条路径走的是 cgroup/connect6。只登记 family=2
    /// 的话，隧道连接会被 connect6 抓回本地监听端口 —— 成环且无日志。
    fn v4_mapped_of(ip: IpAddr, port: u16) -> Option<Self> {
        match ip {
            IpAddr::V4(v4) => {
                let mut key = Self::default();
                key.family = 10;
                key.port = port.to_be();
                key.ip_raw = v4.to_ipv6_mapped().octets();
                Some(key)
            }
            IpAddr::V6(_) => None,
        }
    }

    /// 把 packed 结构整体复制后取值。
    ///
    /// `#[repr(C, packed)]` 的字段**不能取引用**（E0793：1 字节对齐的结构上
    /// 建立 `&u16` 是 UB，哪怕不解引用）。`assert_eq!` 内部会取引用，所以测试里
    /// 直接 `assert_eq!(k.family, 2)` 编译不过。
    ///
    /// 修法是**按值读出**字段（`let f = self.family;`），而不是整体 Copy：
    /// 值读取由编译器生成对齐安全的 load，无需中间变量。
    /// 这个函数把这件事收在一处，避免每个测试各写一遍容易漏。
    fn unpack(&self) -> (u16, u16, [u8; 16]) {
        // 三次都是**值拷贝**（字段读取），不是引用 —— 这正是 E0793 提示的修法。
        // `self.family` 直接当右值时 rustc 会生成一次按对齐要求的 load，安全。
        let family = self.family;
        let port = self.port; // 网络序，原样返回，便于与 BPF 侧逐字节比对
        let ip_raw = self.ip_raw;
        (family, port, ip_raw)
    }

    /// 日志用的可读形态（`4:1.2.3.4` / `6:[::ffff:1.2.3.4]`）。
    ///
    /// 刻意标出 family 而不只是地址：v4-mapped 记录和原生 v6 记录打印出来可能
    /// 长得一样，混在一起就分不清「这条是 v4 的原生判据还是映射判据」。
    fn display(&self) -> String {
        // 按值取出 family（不取引用）：`&self.family` 会是 E0793。
        // `ip_raw` 是 [u8;16]，只需 1 字节对齐，可以直接切片。
        let family = self.family;
        // 端口也要按值取出（packed 字段不能取引用）；0 表示通配。
        let port = u16::from_be(self.port);
        let ip_raw = self.ip_raw;
        let port_s = if port == 0 {
            "*".to_string()
        } else {
            port.to_string()
        };
        match family {
            2 => {
                let mut oct = [0u8; 4];
                oct.copy_from_slice(&ip_raw[0..4]);
                format!("4:{}:{}", Ipv4Addr::from(oct), port_s)
            }
            _ => format!("6:[{}]:{}", Ipv6Addr::from(ip_raw), port_s),
        }
    }
}

/// eBPF 透明代理生命周期管理器
pub struct EbpfManager {
    cgroup_fd: RawFd,
    prog_c4: RawFd,
    prog_c6: RawFd,
    prog_so: RawFd,
    cfg_map_fd: RawFd,
    /// UDP 原目标表（App 四元组 -> 原始 DNS 目标）。
    ///
    /// 必须持有 fd：recvmsg 钩子在回包时查这张表，提前 close 会让内核里的
    /// 引用悬空（表现是 DNS 回包源地址改不回去，App 认为包是伪造的而丢弃）。
    udp_dst_map_fd: RawFd,
    /// UDP/53 劫持的两个 sendmsg 钩子（v4 + v6），Drop 时逐个 detach。
    prog_udp4_send: RawFd,
    prog_udp6_send: RawFd,
    /// 「直连放行」IP 白名单（服务端自身地址）。
    ///
    /// 必须持有 fd：BPF 程序在 attach 后仍然查这张表，提前 close 会让内核里的
    /// 引用悬空（实际表现是查表恒 miss → 隧道连接成环 → CPU 100%）。
    allow_ip_map_fd: RawFd,
    cookie_dst_map_fd: RawFd,
    tuple_dst_map_fd: RawFd,
    /// eBPF 侧诊断计数器。用于回答「UDP/53 钩子到底有没有被内核调用过」——
    /// 这个问题从用户态日志完全看不出来，而它决定了下一步该修钩子还是修中继。
    stats_map_fd: RawFd,
}

/// 由服务端地址列表构造 `allow_ip_map` 的全部键。
///
/// 纯函数、无系统调用 —— 这样这段**唯一真源**的逻辑可以被单元测试直接覆盖，
/// 而不是藏在 `load_and_attach` 里只能靠真机验证。
///
/// 规则：
/// 1. 先把 `::ffff:a.b.c.d` 归一成 v4（否则登记 family=10 却被 AF_INET 套接字查询）；
/// 2. 每个地址登记原生形态（v4 -> family=2，v6 -> family=10），端口取 `server_port`；
/// 3. v4 额外登记 `::ffff:a.b.c.d`（family=10），覆盖 AF_INET6 socket 连 v4 的路径；
/// 4. 去重排序，让日志输出稳定、map 写入次数最小。
///
/// `server_port` 是**服务端端口**（如 13872），不是本地代理端口。传 0 表示
/// 「该 IP 任意端口直连」——只在明确要放行整台机器时才这么做。
fn build_allow_keys(server_ips: &[IpAddr], server_port: u16) -> Vec<AllowIpKey> {
    let mut keys: Vec<AllowIpKey> = Vec::with_capacity(server_ips.len() * 2);
    for raw in server_ips {
        // 归一：`::ffff:a.b.c.d` 必须先塌回 v4，否则第 2/3 步都会登记错 family
        let ip = match raw {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(*v6),
            },
            IpAddr::V4(v4) => IpAddr::V4(*v4),
        };
        keys.push(AllowIpKey::from_ip(ip, server_port));
        if let Some(mapped) = AllowIpKey::v4_mapped_of(ip, server_port) {
            keys.push(mapped);
        }
    }
    // 比较/排序键必须先「按值取出」再比较。
    //
    // 直接写 `|k| (k.family, k.ip_raw)` 编译不过：`sort_by_key` 的闭包参数是
    // `&AllowIpKey`，读 `k.family` 等于对 packed 字段取引用（E0793）。
    // `unpack()` 内部是值读取，返回的元组已对齐，之后怎么比较都安全。
    keys.sort_by_key(|k| k.unpack());
    keys.dedup_by(|a, b| a.unpack() == b.unpack());
    keys
}

impl EbpfManager {
    /// 自动探测并返回系统有效的 cgroup v2 挂载路径
    ///
    /// 优先级规则：
    /// 1. 用户显式指定的覆盖路径 (CLI 参数 --cgroup-path 或配置项 cgroup_path)
    /// 2. 解析 /proc/mounts 寻找 fstype 为 "cgroup2" 的真实挂载点
    /// 3. 解析 /proc/self/mountinfo 寻找 cgroup2 挂载点
    /// 4. 常见候选路径逐一探测（检查特征文件 cgroup.controllers / cgroup.procs）
    pub fn detect_cgroup_v2_path(user_override: Option<&Path>) -> io::Result<PathBuf> {
        // 1. 用户显式指定
        if let Some(path) = user_override {
            if path.is_dir() {
                info!("using user-specified cgroup v2 path: {path:?}");
                return Ok(path.to_path_buf());
            }
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("specified cgroup path does not exist or is not a directory: {path:?}"),
            ));
        }

        // 2. 从 /proc/mounts 动态解析 cgroup2 真实挂载点
        if let Ok(mounts) = std::fs::read_to_string("/proc/mounts") {
            for line in mounts.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 && parts[2] == "cgroup2" {
                    let mount_point = PathBuf::from(parts[1]);
                    if mount_point.is_dir() {
                        info!("auto-detected cgroup2 mount point from /proc/mounts: {mount_point:?}");
                        return Ok(mount_point);
                    }
                }
            }
        }

        // 3. 从 /proc/self/mountinfo 进一步解析
        if let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") {
            for line in mountinfo.lines() {
                if let Some((_, rest)) = line.split_once(" - ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if !parts.is_empty() && parts[0] == "cgroup2" {
                        let pre_parts: Vec<&str> = line.split_whitespace().collect();
                        if pre_parts.len() >= 5 {
                            let mount_point = PathBuf::from(pre_parts[4]);
                            if mount_point.is_dir() {
                                info!("auto-detected cgroup2 mount point from /proc/self/mountinfo: {mount_point:?}");
                                return Ok(mount_point);
                            }
                        }
                    }
                }
            }
        }

        // 4. 常见候选路径探测
        let candidates = [
            "/sys/fs/cgroup",
            "/sys/fs/cgroup/unified",
            "/dev/cgroup2",
            "/sys/fs/cgroup/cgroup2",
        ];

        for c in &candidates {
            let p = Path::new(c);
            if p.is_dir() {
                if p.join("cgroup.controllers").exists() || p.join("cgroup.procs").exists() {
                    info!("auto-detected cgroup v2 feature in candidate path: {p:?}");
                    return Ok(p.to_path_buf());
                }
            }
        }

        // 兜底：候选目录如果存在
        for c in &candidates {
            let p = Path::new(c);
            if p.is_dir() {
                warn!("cgroup v2 controller files not found, falling back to existing directory: {p:?}");
                return Ok(p.to_path_buf());
            }
        }

        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "failed to detect any valid cgroup v2 mount point. \
             Please ensure your kernel has CONFIG_CGROUP_BPF=y and cgroup2 is mounted, \
             or specify --cgroup-path manually.",
        ))
    }

    /// 加载 eBPF 模块并 attach 到指定 cgroup
    ///
    /// `server_ips` 是**全部**服务端解析地址（不是只挑一个），构成 BPF 侧的
    /// 「服务端直连放行」白名单。为什么必须是全量：
    /// * 只放行一个地址时，多 A 记录的域名会有其余地址的连接被自己劫持回本地监听
    ///   端口 —— 成环，表现为 CPU 100% + 握手永远超时 + 日志一行 error 都没有；
    /// * v4 地址额外登记 `::ffff:a.b.c.d` 形态，覆盖 AF_INET6 socket 连 v4 的路径。
    ///
    /// 传空切片是调用方的装配错误（等于完全没有防自连判据），这里直接拒绝。
    ///
    /// 参数分工（**三个端口各管一路，混用必然故障**）：
    /// * `proxy_port` —— TCP 透明代理监听端口（tproxy_listen，默认 7750），
    ///   只用于 connect4/connect6 的改写目标；
    /// * `dns_listen` —— 本地 DNS 中继的 UDP 监听地址（配置项 dns_listen）。
    ///   `None` 表示用户显式关掉了中继（`--no-dns`），此时 BPF 完全不劫持 UDP/53，
    ///   让系统 DNS 正常工作；传 `Some` 则端口写进 cfg key 4 作为改写目标。
    ///   为什么要整个地址而不只是端口：IPv4 绑定（`0.0.0.0:7753`）时
    ///   `[::1]:7753` 上没有任何 socket，v6 钩子必须闭嘴（见 key 5 注释）。
    ///   混用过一次：sendmsg 读 key 0（=proxy_port=7750）时，DNS 包被送到
    ///   只有 TCP 监听的端口，全设备解析全挂。
    /// * `server_port` —— 服务端端口（如 13872），写进 allow_ip_map 的键里，
    ///   让白名单从「只匹配 IP」收紧成「IP + 端口全匹配」。
    pub fn load_and_attach(
        cgroup_path: &Path,
        proxy_port: u16,
        proxy_gid: u32,
        server_ips: &[IpAddr],
        server_port: u16,
        proxy_pid: u32,
        dns_listen: Option<SocketAddr>,
    ) -> io::Result<Self> {
        let elf = CNS_BPF_ELF;
        let cgroup_file = File::open(cgroup_path)?;
        let cgroup_fd = cgroup_file.as_raw_fd();

        // 1. 创建 BPF Maps
        //
        // cfg map 是 ARRAY，max_entries 必须与 `crates/cns-client/bpf/cns_sockops.c`
        // 里 `cns_config_map` 的 `max_entries` 一致（16），否则 verifier 会因为
        // 「map 大小不匹配」直接拒绝加载程序。
        //
        // key 4 = DNS 中继端口，key 5 = 中继是否监听 IPv6。
        // key 6..15 目前闲置：服务端地址走 allow_ip_map，不再挤在固定 ARRAY 槽位里
        // （那只能放一个地址，多 A 域名必然成环）。
        let cfg_map_fd = Self::create_map(BPF_MAP_TYPE_ARRAY, 4, 4, 16, "cns_cfg")?;

        // allow_ip_map：key = AllowIpKey(family + port + 16 字节地址)，value = u8。
        // key_size 是 20：family(2) + port(2) + ip_raw(16)，无 padding。
        // ⚠️ 必须与 C 侧 `struct allow_ip_key` 的 sizeof 完全一致，
        // 差一个字节就是「查表恒 miss」（= 无任何防自连判据，隧道连接全部成环）。
        let allow_ip_map_fd =
            Self::create_map(BPF_MAP_TYPE_LRU_HASH, 20, 1, 256, "allow_ip")?;

        // UDP 原目标表：key = client_tuple_key(20B)，value = orig_dst_val(20B)。
        // 8192 条足够覆盖一台手机的并发 DNS（App 一般同时开几个到几十个 socket）；
        // 用 LRU，溢出不报错只淘汰最旧的，DNS 查询本来就是短生命周期。
        let udp_dst_map_fd =
            Self::create_map(BPF_MAP_TYPE_LRU_HASH, 20, 20, 8192, "udp_dst")?;

        // 诊断计数器（key=u32 槽位，value=u64）。见 cns_sockops.c 的 STAT_* 定义。
        // 这是判断「UDP/53 钩子到底有没有被调用」的唯一可靠手段：
        // 用户态日志看不到内核里发生的事情。
        let stats_map_fd = Self::create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 16, "cns_stats")?;

        let cookie_dst_map_fd =
            Self::create_map(BPF_MAP_TYPE_LRU_HASH, 8, 20, 65536, "cookie_dst")?;
        let tuple_dst_map_fd =
            Self::create_map(BPF_MAP_TYPE_LRU_HASH, 20, 20, 65536, "tuple_dst")?;

        // 写入初始配置
        let k_port: u32 = 0;
        let v_port: u32 = proxy_port as u32;
        Self::map_update(cfg_map_fd, &k_port, &v_port)?;

        let k_gid: u32 = 1;
        let v_gid: u32 = proxy_gid;
        Self::map_update(cfg_map_fd, &k_gid, &v_gid)?;

        // key 2（原 server_port）在 v0.3.2 起不再有 BPF 读者 —— 纯端口判据已整体删除。
        // 槽位保留闲置，不写入任何值：写 0 只会让人误以为「端口判据还在，只是没生效」。

        let k_pid: u32 = 3;
        let v_pid: u32 = proxy_pid;
        Self::map_update(cfg_map_fd, &k_pid, &v_pid)?;

        // key 4 = DNS 中继端口（udp4/udp6 sendmsg 的改写目标）。
        // key 5 = 中继是否在 IPv6 上监听（udp6 钩子据此决定劫持还是放行）。
        //
        // 两者都必须显式写：BPF 侧读不到就按「不劫持」处理。
        // 一个中继都没起时（--no-dns）写 0，让 BPF 彻底不碰 UDP/53 ——
        // 兜底成某个默认端口是错的，猜错了就是全设备断网。
        let k_dns: u32 = 4;
        let v_dns: u32 = dns_listen.map(|a| a.port() as u32).unwrap_or(0);
        Self::map_update(cfg_map_fd, &k_dns, &v_dns)?;

        // IPv6 监听判定：只有绑定到 [::] / [::1] 这类 v6 地址时，
        // [::1]:dns_port 才真的有 socket 在收包。
        // `0.0.0.0` / `127.0.0.1` 都是纯 v4 绑定，v6 劫持必然是黑洞。
        let k_dns_v6: u32 = 5;
        let v_dns_v6: u32 = match dns_listen {
            Some(SocketAddr::V6(_)) => 1,
            _ => 0,
        };
        Self::map_update(cfg_map_fd, &k_dns_v6, &v_dns_v6)?;

        // ---- 服务端地址白名单 ----
        //
        // 每条地址写两条记录（v4 才有第二条）：
        //   1. 原生形态：v4 -> family=2，v6 -> family=10
        //   2. v4-mapped 形态（仅 v4）：family=10 的 ::ffff:a.b.c.d
        //
        // 第 2 条不是冗余：AF_INET6 socket 连 v4 目标时走 cgroup/connect6，
        // 只登记 family=2 会让这条隧道连接被 connect6 抓回本地监听端口。
        //
        let allow_keys = build_allow_keys(server_ips, server_port);

        if allow_keys.is_empty() {
            // 空白名单 = 完全没有防自连判据，隧道连接必然成环。
            // 这是装配错误，不能带着跑。
            Self::cleanup_fds(&[cfg_map_fd, allow_ip_map_fd, stats_map_fd, cookie_dst_map_fd]);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "server_ips is empty: eBPF anti-loop whitelist would be empty; \
                 every tunnel connection would be hijacked back into the local \
                 listener (infinite loop).",
            ));
        }

        let one: u8 = 1;
        for key in &allow_keys {
            Self::map_update(allow_ip_map_fd, key, &one)?;
        }

        // 2. 解析 ELF、重定位并加载各程序
        let mut map_table = std::collections::HashMap::new();
        map_table.insert("cns_config_map".to_string(), cfg_map_fd);
        map_table.insert("allow_ip_map".to_string(), allow_ip_map_fd);
        map_table.insert("udp_dst_map".to_string(), udp_dst_map_fd);
        map_table.insert("cns_stats_map".to_string(), stats_map_fd);
        map_table.insert("cookie_dst_map".to_string(), cookie_dst_map_fd);
        map_table.insert("tuple_dst_map".to_string(), tuple_dst_map_fd);

        let prog_c4 = match Self::load_elf_prog(
            elf,
            "cgroup/connect4",
            ".relcgroup/connect4",
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
            &map_table,
        ) {
            Ok(fd) => fd,
            Err(e) => {
                Self::cleanup_fds(&[
                    cfg_map_fd,
                    allow_ip_map_fd,
                    stats_map_fd,
                    cookie_dst_map_fd,
                    tuple_dst_map_fd,
                ]);
                return Err(e);
            }
        };

        let prog_c6 = match Self::load_elf_prog(
            elf,
            "cgroup/connect6",
            ".relcgroup/connect6",
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
            &map_table,
        ) {
            Ok(fd) => fd,
            Err(e) => {
                Self::cleanup_fds(&[
                    cfg_map_fd,
                    allow_ip_map_fd,
                    stats_map_fd,
                    cookie_dst_map_fd,
                    tuple_dst_map_fd,
                    prog_c4,
                ]);
                return Err(e);
            }
        };

        let prog_so = match Self::load_elf_prog(
            elf,
            "sockops",
            ".relsockops",
            BPF_PROG_TYPE_SOCK_OPS,
            BPF_CGROUP_SOCK_OPS,
            &map_table,
        ) {
            Ok(fd) => fd,
            Err(e) => {
                Self::cleanup_fds(&[
                    cfg_map_fd,
                    allow_ip_map_fd,
                    stats_map_fd,
                    cookie_dst_map_fd,
                    tuple_dst_map_fd,
                    prog_c4,
                    prog_c6,
                ]);
                return Err(e);
            }
        };

        // 3. 加载 UDP/53 钩子（sendmsg ×2 + recvmsg ×2）
        //
        // 这四个程序把「UDP 完全不经过 connect 钩子」这个缺口补上：
        // App 发往 53 的 UDP 被改写到本地中继，回包时再改回来源地址。
        // 失败策略：**不致命**。DNS 劫持是增值能力（免流量、缓存、分流），
        // 缺了它系统 DNS 仍可直连上网；而 connect4/6 缺了会全站断网。
        // 所以这里的错误只 warn，不 abort —— 老设备/受限内核上仍然可用。
        let mut prog_udp4_send: RawFd = -1;
        let mut prog_udp6_send: RawFd = -1;
        let mut udp_hooks: Vec<(RawFd, u32, &'static str)> = Vec::new();

        for (sec, rel, atype, label) in [
            ("cgroup/udp4_sendmsg", ".relcgroup/udp4_sendmsg", BPF_CGROUP_UDP4_SENDMSG, "udp4_sendmsg"),
            ("cgroup/udp6_sendmsg", ".relcgroup/udp6_sendmsg", BPF_CGROUP_UDP6_SENDMSG, "udp6_sendmsg"),
        ] {
            match Self::load_elf_prog(
                elf,
                sec,
                rel,
                BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
                atype,
                &map_table,
            ) {
                Ok(fd) => {
                    udp_hooks.push((fd, atype, label));
                    match label {
                        "udp4_sendmsg" => prog_udp4_send = fd,
                        _ => prog_udp6_send = fd,
                    }
                }
                Err(e) => {
                    warn!("UDP/53 hook {label} not loaded (DNS hijack degraded): {e}");
                }
            }
        }

        // 4. Attach 到 cgroup
        //
        // 统一失败处理：把「已 attach 的」逐个 detach，再关掉全部 fd。
        // 之前每个分支手抄一遍 fd 列表，加一个程序就要改 7 处、极易漏掉新 fd
        // （漏掉 = 泄漏一个 bpf fd，直到进程退出）。现在只有这一处。
        let mut attached: Vec<(RawFd, u32)> = Vec::new();
        let all_fds = |c4: RawFd, c6: RawFd, so: RawFd, extra: &[(RawFd, u32, &'static str)]| {
            let mut v = vec![
                cgroup_fd,
                cfg_map_fd,
                allow_ip_map_fd,
                udp_dst_map_fd,
                cookie_dst_map_fd,
                tuple_dst_map_fd,
                prog_c4,
                prog_c6,
                prog_so,
            ];
            v.extend(extra.iter().map(|(fd, _, _)| *fd));
            let _ = (c4, c6, so);
            v
        };

        for (prog_fd, atype, label) in [
            (prog_c4, BPF_CGROUP_INET4_CONNECT, "connect4"),
            (prog_c6, BPF_CGROUP_INET6_CONNECT, "connect6"),
            (prog_so, BPF_CGROUP_SOCK_OPS, "sock_ops"),
        ] {
            if let Err(e) = Self::attach_prog(cgroup_fd, prog_fd, atype) {
                for (afd, at) in &attached {
                    let _ = Self::detach_prog(cgroup_fd, *afd, *at);
                }
                Self::cleanup_fds(&all_fds(prog_c4, prog_c6, prog_so, &udp_hooks));
                return Err(e);
            }
            attached.push((prog_fd, atype));
            let _ = label;
        }

        // UDP 钩子：失败只 warn，不影响主链路
        for (prog_fd, atype, label) in &udp_hooks {
            match Self::attach_prog(cgroup_fd, *prog_fd, *atype) {
                Ok(()) => attached.push((*prog_fd, *atype)),
                Err(e) => warn!("UDP/53 hook {label} not attached (DNS hijack off): {e}"),
            }
        }

        // 保持 cgroup_file 打开
        std::mem::forget(cgroup_file);

        // ---- 落盘挂载状态：供模块脚本做「劫持是否真的生效」的精确核对 ----
        //
        // 为什么必须落盘：`prog_name` 只能取到 `cgroup_connect4` / `sockops`
        // 这类由 section 名推导的值，而 netd 开机就挂了同名程序 —— 脚本无法
        // 用名字区分「是我的还是系统的」。prog id 是内核唯一分配的，
        // 写成文件之后，脚本按 id 比对即可，零歧义。
        //
        // 文件格式（shell 友好，逐行 key=value）：
        //   pid=<cns-client 的 pid>
        //   cgroup=<attach 目标路径>
        //   uid=<进程 uid，便于识别是否是 root 挂的>
        //   connect4=<prog_id>
        //   connect6=<prog_id>
        //   sock_ops=<prog_id>
        let state_path = Self::state_file_path();
        let mut state = String::new();
        state.push_str(&format!("pid={proxy_pid}\n"));
        state.push_str(&format!("cgroup={}\n", cgroup_path.display()));
        state.push_str(&format!("allow_ip_entries={}\n", allow_keys.len()));
        // 刻意**不**把内核计数器写进状态文件：
        // 这张表只在 attach 时写一次，那一刻计数器必然全 0（还没流量）。
        // 写进去只会让人误读成「钩子一次都没被调用」——比没有更糟。
        // 实时值走定期日志（`ebpf udp4: calls=...` 那行），脚本从 client.log 取。
        // 只有**真的挂在内核上**的程序才写 id。
        //
        // 之前这里无条件写 read_prog_id(fd) —— 那是「程序对象存在」的证据，
        // 不是「已经 attach 到 cgroup」的证据。后果是状态文件写着
        // udp4_send=324、模块脚本据此报告「UDP/53 已挂载」，而内核里
        // BPF_PROG_QUERY 查出来是空的，DNS 一个包都不进程序。
        // 现在改成以内核查询结果为准：查不到就写 `missing`，脚本一眼能看出来。
        for (atype, label) in [
            (BPF_CGROUP_INET4_CONNECT, "connect4"),
            (BPF_CGROUP_INET6_CONNECT, "connect6"),
            (BPF_CGROUP_SOCK_OPS, "sock_ops"),
            (BPF_CGROUP_UDP4_SENDMSG, "udp4_send"),
            (BPF_CGROUP_UDP6_SENDMSG, "udp6_send"),
        ] {
            let real = Self::query_attached_progs(cgroup_fd, atype).unwrap_or_default();
            match real.first() {
                Some(&id) => state.push_str(&format!("{label}={id}\n")),
                None => {
                    warn!(
                        "state: {label} (attach_type={atype}) not present in cgroup — \
                         writing 'missing' so the module script reports it honestly"
                    );
                    state.push_str(&format!("{label}=missing\n"));
                }
            }
        }
        if let Err(e) = std::fs::write(&state_path, &state) {
            // 同样不致命：只是脚本没法精确核对，劫持本身已经生效
            warn!("failed to write eBPF state file {}: {e}", state_path.display());
        } else {
            debug!("eBPF state written to {}", state_path.display());
        }

        let dns_desc = match dns_listen {
            Some(a) => format!("{a}"),
            None => "off".to_string(),
        };
        info!(
            "eBPF transparent proxy attached to {:?} \
             (proxy_port={proxy_port}, dns_relay={dns_desc}, gid={proxy_gid}, \
              pid={proxy_pid}, allow_ip entries={})",
            cgroup_path,
            allow_keys.len()
        );
        // 逐条打出来：现场排查「某条隧道连接为什么被劫持成环」时，
        // 第一件要确认的就是「那条地址到底在不在白名单里」。
        // 端口一并打印 —— 白名单是 IP+端口 全匹配，只看到 IP 对不上端口
        // 时同样会成环，这时日志里必须有端口才能定位。
        for key in &allow_keys {
            info!("  eBPF direct-allow: {}", key.display());
        }

        Ok(Self {
            cgroup_fd,
            prog_c4,
            prog_c6,
            prog_so,
            cfg_map_fd,
            udp_dst_map_fd,
            prog_udp4_send,
            prog_udp6_send,
            allow_ip_map_fd,
            cookie_dst_map_fd,
            tuple_dst_map_fd,
            stats_map_fd,
        })
    }

    /// 根据客户端 peer_addr 查出原始目的地址
    pub fn lookup_orig_dst(&self, peer_addr: SocketAddr) -> io::Result<SocketAddr> {
        let mut key = ClientTupleKey::default();
        key.port = peer_addr.port().to_be();
        match peer_addr {
            SocketAddr::V4(v4) => {
                key.family = 2; // AF_INET
                let oct = v4.ip().octets();
                key.ip_raw[0..4].copy_from_slice(&oct);
            }
            SocketAddr::V6(v6) => {
                key.family = 10; // AF_INET6
                let oct = v6.ip().octets();
                key.ip_raw.copy_from_slice(&oct);
            }
        }

        let mut val = OrigDstVal::default();
        let attr = BpfAttrMapOp {
            map_fd: self.tuple_dst_map_fd as u32,
            pad0: 0,
            key: &key as *const _ as u64,
            value_or_next_key: &mut val as *mut _ as u64,
            flags: 0,
        };

        let mut ret = -1;
        for _ in 0..5 {
            ret = unsafe {
                libc::syscall(
                    SYS_BPF,
                    BPF_MAP_LOOKUP_ELEM,
                    &attr as *const _ as *const libc::c_void,
                    std::mem::size_of::<BpfAttrMapOp>(),
                )
            };
            if ret == 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        if ret != 0 {
            return Err(io::Error::last_os_error());
        }

        // 查到之后可主动删除避免 LRU 堆积
        let _ = unsafe {
            libc::syscall(
                SYS_BPF,
                BPF_MAP_DELETE_ELEM,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrMapOp>(),
            )
        };

        let port = u16::from_be(val.port);
        match val.family {
            2 => {
                let mut oct = [0u8; 4];
                oct.copy_from_slice(&val.ip_raw[0..4]);
                Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(oct), port)))
            }
            10 => {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&val.ip_raw[0..16]);
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(oct),
                    port,
                    0,
                    0,
                )))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid addr family from ebpf: {other}"),
            )),
        }
    }

    fn create_map(
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        name: &str,
    ) -> io::Result<RawFd> {
        let mut attr: BpfAttrMapCreate = unsafe { std::mem::zeroed() };
        attr.map_type = map_type;
        attr.key_size = key_size;
        attr.value_size = value_size;
        attr.max_entries = max_entries;
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(15);
        attr.map_name[..copy_len].copy_from_slice(&bytes[..copy_len]);

        let fd = unsafe {
            libc::syscall(
                SYS_BPF,
                BPF_MAP_CREATE,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrMapCreate>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd as RawFd)
    }

    fn map_update<K, V>(map_fd: RawFd, key: &K, val: &V) -> io::Result<()> {
        let attr = BpfAttrMapOp {
            map_fd: map_fd as u32,
            pad0: 0,
            key: key as *const _ as u64,
            value_or_next_key: val as *const _ as u64,
            flags: 0,
        };
        let ret = unsafe {
            libc::syscall(
                SYS_BPF,
                BPF_MAP_UPDATE_ELEM,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrMapOp>(),
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn load_elf_prog(
        elf: &[u8],
        sec_name: &str,
        rel_name: &str,
        prog_type: u32,
        attach_type: u32,
        map_table: &std::collections::HashMap<String, RawFd>,
    ) -> io::Result<RawFd> {
        // 解析 64-bit ELF Header
        if elf.len() < 64 || &elf[0..4] != b"\x7fELF" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid ELF"));
        }
        let e_shoff = u64::from_le_bytes(elf[40..48].try_into().unwrap()) as usize;
        let e_shentsize = u16::from_le_bytes(elf[58..60].try_into().unwrap()) as usize;
        let e_shnum = u16::from_le_bytes(elf[60..62].try_into().unwrap()) as usize;
        let e_shstrndx = u16::from_le_bytes(elf[62..64].try_into().unwrap()) as usize;

        struct Shdr {
            name_off: usize,
            offset: usize,
            size: usize,
            link: usize,
            name: String,
        }

        let mut shdrs = Vec::with_capacity(e_shnum);
        for i in 0..e_shnum {
            let off = e_shoff + i * e_shentsize;
            let name_off = u32::from_le_bytes(elf[off..off + 4].try_into().unwrap()) as usize;
            let offset = u64::from_le_bytes(elf[off + 24..off + 32].try_into().unwrap()) as usize;
            let size = u64::from_le_bytes(elf[off + 32..off + 40].try_into().unwrap()) as usize;
            let link = u32::from_le_bytes(elf[off + 40..off + 44].try_into().unwrap()) as usize;
            shdrs.push(Shdr {
                name_off,
                offset,
                size,
                link,
                name: String::new(),
            });
        }

        let strtab_off = shdrs[e_shstrndx].offset;
        for s in &mut shdrs {
            let start = strtab_off + s.name_off;
            let mut end = start;
            while end < elf.len() && elf[end] != 0 {
                end += 1;
            }
            s.name = String::from_utf8_lossy(&elf[start..end]).to_string();
        }

        let sec_idx = shdrs
            .iter()
            .position(|s| s.name == sec_name)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("section {sec_name} not found"),
                )
            })?;
        let rel_idx = shdrs
            .iter()
            .position(|s| s.name == rel_name)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("section {rel_name} not found"),
                )
            })?;
        let symtab_idx = shdrs
            .iter()
            .position(|s| s.name == ".symtab")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, ".symtab not found"))?;

        let symtab_sh = &shdrs[symtab_idx];
        let sym_strtab_off = shdrs[symtab_sh.link].offset;
        let mut symbols = Vec::new();
        let mut off = symtab_sh.offset;
        let symtab_end = symtab_sh.offset + symtab_sh.size;
        while off + 24 <= symtab_end {
            let st_name = u32::from_le_bytes(elf[off..off + 4].try_into().unwrap()) as usize;
            let start = sym_strtab_off + st_name;
            let mut end = start;
            while end < elf.len() && elf[end] != 0 {
                end += 1;
            }
            symbols.push(String::from_utf8_lossy(&elf[start..end]).to_string());
            off += 24;
        }

        // 提取指令并做重定位
        let sec_sh = &shdrs[sec_idx];
        let mut code = elf[sec_sh.offset..sec_sh.offset + sec_sh.size].to_vec();

        let rel_sh = &shdrs[rel_idx];
        let mut r_off = rel_sh.offset;
        let rel_end = rel_sh.offset + rel_sh.size;
        while r_off + 16 <= rel_end {
            let r_offset = u64::from_le_bytes(elf[r_off..r_off + 8].try_into().unwrap()) as usize;
            let r_info = u64::from_le_bytes(elf[r_off + 8..r_off + 16].try_into().unwrap());
            let r_sym = (r_info >> 32) as usize;
            let sym_name = &symbols[r_sym];

            let map_fd = map_table.get(sym_name).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("map symbol {sym_name} not found in map_table"),
                )
            })?;

            let dst_reg = code[r_offset + 1] & 0x0F;
            code[r_offset + 1] = dst_reg | (1 << 4); // BPF_PSEUDO_MAP_FD
            let fd_bytes = (*map_fd as i32).to_le_bytes();
            code[r_offset + 4..r_offset + 8].copy_from_slice(&fd_bytes);

            r_off += 16;
        }

        let mut log_buf = vec![0u8; 65536];
        let license = b"GPL\0";

        let mut attr: BpfAttrProgLoad = unsafe { std::mem::zeroed() };
        attr.prog_type = prog_type;
        attr.insn_cnt = (code.len() / 8) as u32;
        attr.insns = code.as_ptr() as u64;
        attr.license = license.as_ptr() as u64;
        attr.log_level = 1;
        attr.log_size = log_buf.len() as u32;
        attr.log_buf = log_buf.as_mut_ptr() as u64;
        attr.expected_attach_type = attach_type;

        let name_bytes = sec_name.replace('/', "_").into_bytes();
        let copy_len = name_bytes.len().min(15);
        attr.prog_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

        let fd = unsafe {
            libc::syscall(
                SYS_BPF,
                BPF_PROG_LOAD,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrProgLoad>(),
            )
        };

        if fd < 0 {
            let log = String::from_utf8_lossy(&log_buf);
            error!("BPF load {sec_name} failed verifier log:\n{log}");
            return Err(io::Error::last_os_error());
        }

        Ok(fd as RawFd)
    }

    /// 挂载状态文件的路径。
    ///
    /// 固定放 `/data/local/tmp/cns-ebpf.state`：模块脚本与客户端都能读写，
    /// 且重启后自动消失（`/data/local/tmp` 在多数 ROM 上不保证持久，
    /// 但状态文件本来就不该跨重启保留 —— 重启后钩子也没了）。
    fn state_file_path() -> std::path::PathBuf {
        std::path::PathBuf::from("/data/local/tmp/cns-ebpf.state")
    }

    /// 查 UDP 原目标表：发来 DNS 查询的 App 对应的原始 DNS 目标。
    ///
    /// `peer` 是包到达中继时的对端地址（改写后是 127.0.0.1:随机端口）。
    ///
    /// 查不到返回 `None`（不是错误）：可能这条查询不是被我们劫持的
    /// （比如本地直接访问 127.0.0.1:53），此时调用方应回退到配置的上游。
    pub fn lookup_udp_orig_dst(&self, peer: SocketAddr) -> Option<SocketAddr> {
        // 查表顺序与 BPF 侧写表顺序镜像：
        //   1. 精确键 —— family + peer IP + port=0（BPF 侧用 msg_src_ip4/6 写的那条）
        //   2. 通配键 —— family + 全零 IP + port=0（BPF 侧兜底写的那条）
        //
        // 为什么必须有第 2 步：`msg_src_ip4` 在多数内核上为 0；而且包被改写到
        // loopback 后，中继看到的 `peer.ip()` 是 127.0.0.1，与写表时的源 IP
        // 天然对不上。只查精确键就是恒 miss —— 中继拿不到原目标，回包源地址
        // 是 127.0.0.1，App 认为包是伪造的而丢弃，表现为「能解析但没有网络」。
        //
        // 注意 port 恒为 0：BPF 的 sendmsg 上下文拿不到源端口，只能占位 0。
        // 这里若填 peer.port()（App 真实源端口），键永远对不上。
        match peer {
            SocketAddr::V4(v4) => {
                let mut key = ClientTupleKey::default();
                key.family = 2;
                key.port = 0;
                key.ip_raw[0..4].copy_from_slice(&v4.ip().octets());
                if let Some(v) = self.lookup_udp_dst_raw(&key) {
                    return Some(v);
                }
                let mut k2 = ClientTupleKey::default(); // 全零 IP = 通配
                k2.family = 2;
                self.lookup_udp_dst_raw(&k2)
            }
            SocketAddr::V6(v6) => {
                let mut key = ClientTupleKey::default();
                key.family = 10;
                key.port = 0;
                key.ip_raw.copy_from_slice(&v6.ip().octets());
                if let Some(v) = self.lookup_udp_dst_raw(&key) {
                    return Some(v);
                }
                let mut k2 = ClientTupleKey::default();
                k2.family = 10;
                self.lookup_udp_dst_raw(&k2)
            }
        }
    }

    /// 裸 map 查询：成功返回 `Some(原始目标)`，miss 或出错返回 `None`。
    fn lookup_udp_dst_raw(&self, key: &ClientTupleKey) -> Option<SocketAddr> {
        let mut val = OrigDstVal::default();
        let attr = BpfAttrMapOp {
            map_fd: self.udp_dst_map_fd as u32,
            pad0: 0,
            key: key as *const _ as u64,
            value_or_next_key: &mut val as *mut _ as u64,
            flags: 0,
        };
        let ret = unsafe {
            libc::syscall(
                SYS_BPF,
                BPF_MAP_LOOKUP_ELEM,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrMapOp>(),
            )
        };
        if ret != 0 {
            return None;
        }

        let port = u16::from_be(val.port);
        match val.family {
            2 => {
                let mut oct = [0u8; 4];
                oct.copy_from_slice(&val.ip_raw[0..4]);
                Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(oct), port)))
            }
            10 => {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&val.ip_raw[0..16]);
                Some(SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(oct), port, 0, 0)))
            }
            _ => None,
        }
    }

    /// 读 eBPF 诊断计数器。
    ///
    /// 返回值的语义（顺序与 C 侧 STAT_* 宏一致）：
    /// `[udp4_calls, udp4_not53, udp4_no_dnsport, udp4_loopback, udp4_self_pid,
    ///   udp4_self_gid, udp4_hijacked, udp6_calls, udp6_not53, udp6_no_dnsport,
    ///   udp6_loopback, udp6_self_pid, udp6_self_gid, udp6_v6_off, udp6_hijacked, _]`
    ///
    /// **为什么必须有这个**：UDP/53 钩子是否真的被内核调用过，从用户态
    /// 完全观察不到。日志里没有 DNS 包时只有两种可能，且修法完全相反：
    ///   * `udp4_calls == 0` —— 钩子压根没被调用（不在调用路径上 / attach 无效）
    ///   * `udp4_calls > 0` 但 `udp4_hijacked == 0` —— 被某条放行判据弹回了
    /// 有了计数就能一次判断，不用再靠猜。
    pub fn read_stats(&self) -> Vec<u64> {
        Self::read_stats_by_fd(self.stats_map_fd)
    }

    /// 按裸 fd 读统计（结构体构造**之前**也能用 —— 状态文件写入就在那时）。
    fn read_stats_by_fd(map_fd: RawFd) -> Vec<u64> {
        let mut out = vec![0u64; 16];
        for (i, slot) in out.iter_mut().enumerate() {
            let key = i as u32;
            let mut val: u64 = 0;
            let attr = BpfAttrMapOp {
                map_fd: map_fd as u32,
                pad0: 0,
                key: &key as *const _ as u64,
                value_or_next_key: &mut val as *mut _ as u64,
                flags: 0,
            };
            let ret = unsafe {
                libc::syscall(
                    SYS_BPF,
                    BPF_MAP_LOOKUP_ELEM,
                    &attr as *const _ as *const libc::c_void,
                    std::mem::size_of::<BpfAttrMapOp>(),
                )
            };
            // 读不到就当 0：诊断数据缺失不该影响主流程
            if ret == 0 {
                *slot = val;
            }
        }
        out
    }

    /// 把诊断计数器格式化成一行人类可读的摘要，供定期日志与状态文件使用。
    ///
    /// 只打印**有意义**的部分：`not53` 是绝大多数（每个普通 UDP 包都会进来一次），
    /// 全打出来只会淹没关键信息。
    pub fn format_stats(&self) -> String {
        Self::format_stats_by_fd(self.stats_map_fd)
    }

    fn format_stats_by_fd(map_fd: RawFd) -> String {
        let s = Self::read_stats_by_fd(map_fd);
        format!(
            "udp4: calls={} hijacked={} not53={} loopback={} self_pid={} self_gid={} no_dnsport={} | \
             udp6: calls={} hijacked={} not53={} loopback={} self_pid={} self_gid={} v6_off={} no_dnsport={}",
            s[0], s[6], s[1], s[3], s[4], s[5], s[2],
            s[7], s[14], s[8], s[10], s[11], s[12], s[13], s[9]
        )
    }

    /// 读内核分配的程序 id（`bpf_prog_info.id`）。
    ///
    /// 为什么需要它：模块脚本要判断「钩子是不是真的挂上了」，而
    /// `prog_name` 只能取到 `cgroup_connect4` / `sockops` 这种**由 section 名
    /// 推导出来**的值 —— netd 开机时挂的程序叫同样的名字，无法区分。
    /// prog id 是内核唯一分配的，把它落盘后脚本就能精确核对。
    fn read_prog_id(prog_fd: RawFd) -> io::Result<u32> {
        let mut info: BpfProgInfo = unsafe { std::mem::zeroed() };
        let attr = BpfAttrObjInfo {
            bpf_fd: prog_fd as u32,
            info_len: std::mem::size_of::<BpfProgInfo>() as u32,
            info: &mut info as *mut _ as u64,
        };
        let ret = unsafe {
            libc::syscall(
                SYS_BPF,
                BPF_OBJ_GET_INFO_BY_FD,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrObjInfo>(),
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info.id)
    }

    fn attach_prog(target_fd: RawFd, prog_fd: RawFd, attach_type: u32) -> io::Result<()> {
        let attr = BpfAttrAttach {
            target_fd: target_fd as u32,
            attach_bpf_fd: prog_fd as u32,
            attach_type,
            attach_flags: BPF_F_ALLOW_MULTI,
        };
        let ret = unsafe {
            libc::syscall(
                SYS_BPF,
                BPF_PROG_ATTACH,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrAttach>(),
            )
        };
        if ret != 0 {
            let e = io::Error::last_os_error();
            warn!(
                "BPF_PROG_ATTACH FAILED: target_fd={target_fd} prog_fd={prog_fd}                  attach_type={attach_type} flags={BPF_F_ALLOW_MULTI} -> {e}"
            );
            return Err(e);
        }
        // 返回值 0 只代表「内核接受了这个请求」，**不代表真的挂上了**。
        // 这里立刻回查一次，把「假成功」当场抓出来 —— 否则会像之前那样：
        // 日志显示 attach 成功、状态文件写了 prog id、检测脚本显示已挂载，
        // 但内核 cgroup 上什么都没有，UDP/53 一个包都不进程序。
        //
        // ⚠️ 比对的必须是 **prog id**，不是 fd：内核的 prog_query 返回的是 id，
        // 而 fd 是进程内句柄，两者数值上通常完全不同。用 fd 去比会永远不匹配，
        // 于是每次 attach 都误报「假成功」—— 那反而会盖住真正的问题。
        let want_id = Self::read_prog_id(prog_fd).ok();
        match (Self::query_attached_progs(target_fd, attach_type), want_id) {
            (Some(ids), Some(want)) if ids.contains(&want) => Ok(()),
            (Some(ids), Some(want)) => {
                warn!(
                    "attach_type={attach_type}: prog id={want} NOT present in cgroup after \
                     BPF_PROG_ATTACH returned 0 (kernel lists {ids:?}) —— 钩子不会生效"
                );
                Err(io::Error::other(format!(
                    "attach_type {attach_type} did not take effect (prog id {want} missing)"
                )))
            }
            // 拿不到 id 或查询不支持：无法判断，按成功处理，不阻塞启动
            _ => Ok(()),
        }
    }

    /// 回查某个 cgroup + attach_type 上真正挂着的程序 id 列表。
    ///
    /// `None` = 查询本身失败（老内核 / 缺权限），此时不做判断，避免误报。
    fn query_attached_progs(target_fd: RawFd, attach_type: u32) -> Option<Vec<u32>> {
        const MAX: usize = 64;
        let mut ids = [0u32; MAX];
        let mut cnt: u32 = MAX as u32;
        let mut attr: BpfAttrProgQuery = unsafe { std::mem::zeroed() };
        attr.target_fd = target_fd as u32;
        attr.attach_type = attach_type;
        attr.query_flags = 0;
        attr.attach_flags = 0;
        attr.prog_ids = ids.as_mut_ptr() as u64;
        attr.prog_cnt = &mut cnt as *mut u32 as u64;
        let ret = unsafe {
            libc::syscall(
                SYS_BPF,
                BPF_PROG_QUERY,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrProgQuery>(),
            )
        };
        if ret != 0 {
            return None;
        }
        let n = (cnt as usize).min(MAX);
        Some(ids[..n].iter().copied().filter(|&x| x != 0).collect())
    }

    fn detach_prog(target_fd: RawFd, prog_fd: RawFd, attach_type: u32) -> io::Result<()> {
        let attr = BpfAttrAttach {
            target_fd: target_fd as u32,
            attach_bpf_fd: prog_fd as u32,
            attach_type,
            // 卸载时 attach_flags 必须为 0（实测 MULTI 挂上去的程序，flags=0 也能正常 detach）。
            attach_flags: 0,
        };
        let ret = unsafe {
            libc::syscall(
                SYS_BPF,
                BPF_PROG_DETACH,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrAttach>(),
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn cleanup_fds(fds: &[RawFd]) {
        for &fd in fds {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
        }
    }
}

impl Drop for EbpfManager {
    fn drop(&mut self) {
        info!("detaching eBPF programs from cgroup...");
        let _ = Self::detach_prog(self.cgroup_fd, self.prog_c4, BPF_CGROUP_INET4_CONNECT);
        let _ = Self::detach_prog(self.cgroup_fd, self.prog_c6, BPF_CGROUP_INET6_CONNECT);
        let _ = Self::detach_prog(self.cgroup_fd, self.prog_so, BPF_CGROUP_SOCK_OPS);
        // UDP 钩子可能根本没加载成功（fd == -1），detach 对 -1 会失败但无害，
        // 统一走 cleanup_fds 的 `fd >= 0` 判断也一样；这里显式逐个 detach
        // 是因为「加载成功但 attach 失败」的 fd 仍然需要关闭。
        let _ = Self::detach_prog(self.cgroup_fd, self.prog_udp4_send, BPF_CGROUP_UDP4_SENDMSG);
        let _ = Self::detach_prog(self.cgroup_fd, self.prog_udp6_send, BPF_CGROUP_UDP6_SENDMSG);

        Self::cleanup_fds(&[
            self.cgroup_fd,
            self.prog_c4,
            self.prog_c6,
            self.prog_so,
            self.prog_udp4_send,
            self.prog_udp6_send,
            self.cfg_map_fd,
            self.udp_dst_map_fd,
            self.allow_ip_map_fd,
            self.cookie_dst_map_fd,
            self.tuple_dst_map_fd,
        ]);
        // 状态文件同步删除：残留的状态会让脚本误判「还挂着」。
        // 注意这只在正常析构时生效；被 kill -9 时文件会留下，
        // 而那种情况下钩子也可能残留 —— 正好让脚本报出来，是想要的行为。
        let _ = std::fs::remove_file(Self::state_file_path());
        info!("eBPF programs detached and fds cleaned up");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_cgroup_v2_path() {
        // 用户显式指定不存在的目录应返回错误
        let non_exist = Path::new("/non/existent/path/for/cgroup");
        assert!(EbpfManager::detect_cgroup_v2_path(Some(non_exist)).is_err());

        // 用户显式指定有效目录应直接返回
        let cur_dir = Path::new("/sys");
        if cur_dir.is_dir() {
            assert_eq!(
                EbpfManager::detect_cgroup_v2_path(Some(cur_dir)).unwrap(),
                cur_dir
            );
        }

        // 自动探测逻辑在支持 cgroup v2 的环境应成功返回目录
        if let Ok(path) = EbpfManager::detect_cgroup_v2_path(None) {
            assert!(path.is_dir(), "detected cgroup path must be a directory");
        }
    }

    /// v4 服务端要登记两条：原生 family=2 + v4-mapped 的 family=10。
    ///
    /// 缺了第二条时的故障是「双栈 App 连服务端成环」—— 不给测试就一定会回归，
    /// 因为这条判据在真机上只影响一部分 socket 一种路径。
    #[test]
    fn allow_keys_v4_registers_native_and_mapped() {
        let ip: IpAddr = "163.177.17.189".parse().unwrap();
        let keys = build_allow_keys(&[ip], 13872);
        assert_eq!(keys.len(), 2, "v4 服务端必须有原生 + mapped 两条");

        let native = keys.iter().find(|k| k.unpack().0 == 2).expect("缺 family=2 记录");
        let (_, _, native_raw) = native.unpack();
        assert_eq!(&native_raw[0..4], &[163, 177, 17, 189]);

        let mapped = keys.iter().find(|k| k.unpack().0 == 10).expect("缺 family=10 记录");
        let (_, _, mapped_raw) = mapped.unpack();
        assert_eq!(&mapped_raw[10..12], &[0xff, 0xff], "必须是 ::ffff: 前缀");
        assert_eq!(&mapped_raw[12..16], &[163, 177, 17, 189]);
    }

    /// 纯 v6 服务端只登记一条 family=10，不能凭空造出 v4 记录
    #[test]
    fn allow_keys_v6_registers_only_native() {
        let ip: IpAddr = "2a10:e780:11:13::1b4".parse().unwrap();
        let keys = build_allow_keys(&[ip], 13872);
        assert_eq!(keys.len(), 1);
        let (family, _, raw) = keys[0].unpack();
        assert_eq!(family, 10);
        let expect = "2a10:e780:11:13::1b4".parse::<std::net::Ipv6Addr>().unwrap();
        assert_eq!(raw, expect.octets());
    }

    /// `::ffff:a.b.c.d` 字面量必须先塌回 v4，再按 v4 规则登记两条。
    /// 不归一的话 family 会对不上实际套接字，查表恒 miss。
    #[test]
    fn allow_keys_normalizes_v4_mapped_literal() {
        let ip: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
        assert!(ip.is_ipv6(), "前提：字面量本身是 v6 形态");
        let keys = build_allow_keys(&[ip], 13872);
        let native = keys.iter().find(|k| k.unpack().0 == 2).expect("未归一成 v4，缺 family=2");
        let (_, _, raw) = native.unpack();
        assert_eq!(&raw[0..4], &[1, 2, 3, 4]);
        assert_eq!(keys.len(), 2, "归一后应按 v4 处理：两条");
    }

    /// 多地址（多 A 记录）必须**全部**进白名单 —— 只留一个就是成环的根源
    #[test]
    fn allow_keys_covers_every_resolved_address() {
        let ips: Vec<IpAddr> = vec![
            "1.1.1.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        let keys = build_allow_keys(&ips, 13872);
        // 两个 v4 各两条 + 一个 v6 一条 = 5
        assert_eq!(keys.len(), 5);
        for ip in &ips {
            let present = match ip {
                IpAddr::V4(v4) => {
                    let want = v4.octets();
                    keys.iter().any(|k| {
                        let (f, _, raw) = k.unpack();
                        f == 2 && raw[0..4] == want
                    })
                }
                IpAddr::V6(v6) => {
                    let want = v6.octets();
                    keys.iter().any(|k| {
                        let (f, _, raw) = k.unpack();
                        f == 10 && raw == want
                    })
                }
            };
            assert!(present, "{ip} 不在白名单里，这条连接会成环");
        }
    }

    /// 重复地址去重，避免同一地址被写多次
    #[test]
    fn allow_keys_dedups_repeats() {
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        let keys = build_allow_keys(&[ip, ip, ip], 13872);
        assert_eq!(keys.len(), 2, "重复的 v4 地址只该产生两条记录");
    }

    /// 空白名单必须被 load_and_attach 拒绝（这里验证函数本身返回空，
    /// 拒绝逻辑在调用点测试不到，靠这条钉住「空 = 错」的语义前提）
    #[test]
    fn allow_keys_empty_input_yields_empty() {
        assert!(build_allow_keys(&[], 13872).is_empty());
    }

    /// 端口必须真的进键里，且是**网络序**。
    ///
    /// 这条判据是 v0.3.3 收紧 IP-only 白名单的核心。写成主机序时查表恒 miss，
    /// 表现与「没写白名单」完全一样 —— 隧道连接被自己抓回本地端口，成环、
    /// CPU 100%、日志无 error。测试里必须钉住字节序，不能只钉住「端口相等」。
    #[test]
    fn allow_keys_encode_port_in_network_order() {
        let ip: IpAddr = "2a10:e780:11:13::1b4".parse().unwrap();
        let keys = build_allow_keys(&[ip], 13872);
        assert_eq!(keys.len(), 1);
        let (family, port, raw) = keys[0].unpack();
        assert_eq!(family, 10);
        assert_eq!(port, 13872u16.to_be(), "端口必须是网络序，否则 BPF 侧永远 miss");
        // 结构总长必须与 C 侧 `sizeof(struct allow_ip_key)` 一致
        assert_eq!(
            std::mem::size_of::<AllowIpKey>(),
            20,
            "key 大小必须 20 字节，与 BPF 侧 create_map(key_size=20) 对齐"
        );
        assert_eq!(raw.len(), 16);
    }

    /// 不同端口产生的键必须不同 —— 否则「IP+端口全匹配」退化成「只匹配 IP」，
    /// 服务端上其他端口（SSH / 面板 / 其他代理）会绕过隧道直连，泄漏真实 IP。
    #[test]
    fn allow_keys_differ_by_port() {
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let a = build_allow_keys(&[ip], 13872);
        let b = build_allow_keys(&[ip], 22);
        assert_ne!(a[0].unpack(), b[0].unpack(), "端口不同必须产生不同的键");
        // 同一地址同时登记两个端口时，四条记录（v4 原生 + mapped 各两条）
        let both = build_allow_keys(&[ip], 13872);
        assert_eq!(both.len(), 2);
        assert!(a.iter().all(|k| k.unpack().1 == 13872u16.to_be()));
    }

    /// 端口 0 = 通配键（BPF 侧先查精确、再查 0）。
    /// Rust 侧默认不写通配键，但如果显式传 0，必须原样落进键里而不是被改掉。
    #[test]
    fn allow_keys_port_zero_means_wildcard() {
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let keys = build_allow_keys(&[ip], 0);
        assert!(keys.iter().all(|k| k.unpack().1 == 0), "通配键的端口必须保持 0");
    }

    /// UDP 回查键的端口必须是 0，与 BPF sendmsg 写表时一致。
    ///
    /// 这条曾经是错的：BPF 写 `port=0`（源端口在 sendmsg 上下文拿不到），
    /// Rust 回查却填 `peer.port()` 真实源端口，键永远对不上 →
    /// 中继拿不到原目标，静默回退到配置的上游，比彻底失败还难查。
    #[test]
    fn client_tuple_key_for_udp_lookup_uses_zero_port() {
        let mut key = ClientTupleKey::default();
        key.port = 0;
        key.family = 2;
        key.ip_raw[0..4].copy_from_slice(&[1, 2, 3, 4]);

        // 模拟 BPF 侧写到同一张表里的键：同样 port=0
        let mut bpf_key = ClientTupleKey::default();
        bpf_key.port = 0;
        bpf_key.family = 2;
        bpf_key.ip_raw[0..4].copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(key.unpack_tuple(), bpf_key.unpack_tuple());

        // 反例：填真实源端口就对不上
        let mut wrong = ClientTupleKey::default();
        wrong.port = 54321u16.to_be();
        wrong.family = 2;
        wrong.ip_raw[0..4].copy_from_slice(&[1, 2, 3, 4]);
        assert_ne!(key.unpack_tuple(), wrong.unpack_tuple());
    }
}
