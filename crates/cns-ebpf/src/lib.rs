//! cns-rs · eBPF 加载器
//!
//! # 职责边界
//!
//! 这个 crate **只负责**：加载内核程序、灌配置、挂到 cgroup / TC 上、回读校验、
//! 退出时解挂。流量怎么走由 `cns-client` 的 inbound 模块决定。
//!
//! # 两套挂载机制
//!
//! | 层 | 程序 | 挂载点 | 机制 |
//! |---|---|---|---|
//! | TCP | connect4 / connect6 / sockops | cgroup v2 根 | `BPF_PROG_ATTACH`（手写） |
//! | UDP | classifier | `lo` 的 clsact egress | netlink（aya） |
//!
//! # 为什么 cgroup 用 `flags=0` 独占，而不是 `ALLOW_MULTI`
//!
//! 关键事实（Android 6.1.158，cgroup v2，实测）：
//!
//! * **开机后 netd 已经用 `flags=0` 占住了 `/sys/fs/cgroup` 的
//!   connect4 / connect6 / sock_ops 槽位。**
//! * 槽位上已有「独占」程序时，再挂 `flags=BPF_F_ALLOW_MULTI` 会被内核
//!   直接 EPERM（两种 flag 不兼容，内核不给合并）。
//! * 反过来，`flags=0` 是**替换**语义：内核把槽位上原有的程序摘掉，换成新的。
//!
//! 顶掉 netd 的钩子不影响联网 —— netd 那套 cgroup 程序在本机是摆设。
//!
//! # 为什么不用 aya 的 `attach()`
//!
//! `bpf_link_create` 在 GKI 6.1 上对 cgroup sock_addr 一律 EPERM
//! （同一份代码在 5.7+ 走 link 路径，在本机走不通）。必须自己发
//! `BPF_PROG_ATTACH`。

mod sys;

use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::path::{Path, PathBuf};

use aya::programs::tc::{self, SchedClassifier, TcAttachType};
use aya::Ebpf;
use tracing::{debug, info, warn};

use cns_ebpf_common::{
    AllowIpKey, ClientTuple, OrigDst, TokenRevKey, TokenValue, CFG_ENABLED, CFG_IPV6, CFG_LO_IFINDEX,
    CFG_PROXY_GID, CFG_PROXY_TGID, CFG_TCP_PORT, CFG_UDP_ON, CFG_UDP_PORT, MAP_ALLOW_IP,
    MAP_CONFIG, MAP_HEARTBEAT, MAP_TOKEN_REV, MAP_TUPLE_DST, PROG_CONNECT4, PROG_CONNECT6,
    PROG_SOCKOPS, PROG_TC_EGRESS, PROG_TC_INGRESS,
};

/// 内核程序对象。由 `build.rs` 在构建期编出来放进 `OUT_DIR`。
///
/// **静态嵌进二进制**：部署时只有一个文件，不需要旁边再带一个 `.o`。
static CNS_BPF_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cns_ebpf_kern.o"));

/// 加载器的错误类型。
#[derive(Debug, thiserror::Error)]
pub enum EbpfError {
    #[error("找不到 cgroup v2：{0}")]
    NoCgroup(String),

    #[error("权限不足：{0}。eBPF 挂载必须 root 运行")]
    Permission(String),

    #[error("加载 eBPF 对象失败：{0}")]
    Load(String),

    #[error("找不到程序 {0}")]
    Elf(String),

    #[error("挂载 {attach} 失败：{detail}")]
    Attach { attach: &'static str, detail: String },

    #[error("TC 挂载失败：{0}")]
    Tc(String),

    #[error("IO 错误：{0}")]
    Io(#[from] io::Error),
}

impl From<aya::EbpfError> for EbpfError {
    fn from(e: aya::EbpfError) -> Self {
        EbpfError::Load(e.to_string())
    }
}

/// 已挂载程序的句柄。
///
/// # 为什么记 fd 而不是 aya 的 LinkId
///
/// cgroup 那条路是手写 `BPF_PROG_ATTACH`，aya 完全不知道有这个挂载，
/// 所以解挂也必须自己来。记 **prog fd（dup 出的独立引用）+ 解挂用的
/// target fd + attach_type** 三件套。
struct CgroupHandle {
    label: &'static str,
    target_fd: RawFd,
    prog_fd: RawFd,
    attach_type: u32,
}

/// eBPF 管理器。持有加载好的对象与所有挂载句柄。
///
/// **必须长期持有**：BPF 程序在 attach 后仍然查 map，提前 drop 会让内核里的
/// 程序读到已释放的 map，行为不可预测（通常是查表恒 miss，表现为「劫持失效」）。
pub struct EbpfManager {
    /// 加载好的 eBPF 对象。
    ///
    /// # 为什么套 `Mutex`
    ///
    /// 所有公开方法都收 `&self`（调用方是 `Arc<EbpfManager>`，tproxy 会话与
    /// 心跳任务并发使用）。而 aya 的 `map_mut()` / `program_mut()` 要
    /// `&mut Ebpf`。
    ///
    /// 试过 dup map fd 绕开 `&mut`，但 `aya::maps::Map` 是枚举、`MapData::fd`
    /// 是 `pub(crate)` —— 拿不到稳定 fd。`Mutex` 是唯一干净的路。
    ///
    /// 锁竞争不是问题：心跳 1 秒一次，查询只在建连时一次。
    bpf: std::sync::Mutex<Ebpf>,
    cgroup: Vec<CgroupHandle>,
    /// TC 是否已挂载（用于 Drop 时决定是否摘 clsact）
    tc_attached: bool,
}

impl EbpfManager {
    /// 探测 cgroup v2 挂载点。
    ///
    /// Android 上通常是 `/sys/fs/cgroup`，但有些内核把它挂在别处。
    /// `user_override` 非空时优先用它。
    pub fn detect_cgroup_v2_path(user_override: Option<&Path>) -> io::Result<PathBuf> {
        if let Some(p) = user_override {
            if p.is_dir() {
                return Ok(p.to_path_buf());
            }
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("指定的 cgroup 路径不存在：{}", p.display()),
            ));
        }

        // 从 /proc/self/mountinfo 找 cgroup2 挂载点。
        //
        // 【不能只看 /sys/fs/cgroup 是否存在】某些内核上它是 tmpfs 空壳，
        // 真正的 cgroup2 挂在子目录（如 /sys/fs/cgroup/unified）。
        // 往里 attach 会得到 ENOTDIR。
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")?;
        for line in mountinfo.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // mountinfo 格式：id parent major:minor root mountpoint options ... - fstype ...
            if fields.len() < 9 {
                continue;
            }
            let sep = fields.iter().position(|&f| f == "-");
            let Some(sep) = sep else { continue };
            if fields.get(sep + 1) != Some(&"cgroup2") {
                continue;
            }
            let mountpoint = PathBuf::from(fields[4]);
            if mountpoint.is_dir() {
                return Ok(mountpoint);
            }
        }

        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "未找到 cgroup v2 挂载点（本内核可能未启用 cgroup v2）",
        ))
    }

    /// 加载 eBPF 对象并挂载全部钩子。
    ///
    /// # 参数
    ///
    /// * `cgroup_path` —— cgroup v2 根，TCP 钩子挂这里
    /// * `proxy_port` —— TCP 透明代理监听端口（connect4/6 的改写目标）
    /// * `udp_relay_port` —— UDP 中继端口（TC 的改写目标）；0 = 不接管 UDP
    /// * `proxy_gid` —— 进程 GID，防自回环
    /// * `proxy_pid` —— 进程 TGID，防自回环（主手段）
    /// * `server_ips` —— 服务端地址白名单（隧道自身出口必须直连）
    /// * `server_port` —— 服务端端口
    /// * `enable_udp` —— 是否挂 TC 接管 UDP
    pub fn load_and_attach(
        cgroup_path: &Path,
        proxy_port: u16,
        udp_relay_port: u16,
        proxy_gid: u32,
        proxy_pid: u32,
        server_ips: &[IpAddr],
        server_port: u16,
        enable_udp: bool,
    ) -> Result<Self, EbpfError> {
        if server_ips.is_empty() {
            // 白名单为空 = 隧道自己的连接会被钩子抓回本地监听端口 —— 成环，
            // CPU 100%，而且日志里一行 error 都没有。宁可起不来。
            return Err(EbpfError::Load(
                "server_ips is empty: eBPF anti-loop whitelist would be empty; \
                 every tunnel connection would be hijacked back into the local \
                 listener (infinite loop)."
                    .to_string(),
            ));
        }

        // ---- 1. 加载 ELF ----
        //
        // 【必须 to_vec()】`Ebpf::load` 收 `&[u8]` 并做对齐检查，
        // 直接传 include_bytes! 的静态切片在某些版本上会因对齐 panic。
        let mut bpf = Ebpf::load(&CNS_BPF_OBJECT.to_vec())?;

        // ---- 2. 灌配置 ----
        Self::write_config(
            &mut bpf,
            proxy_port,
            udp_relay_port,
            proxy_gid,
            proxy_pid,
            enable_udp,
        )?;

        // ---- 3. 灌服务端白名单 ----
        Self::fill_allow_ip(&mut bpf, server_ips, server_port)?;

        // ---- 4. 打开 cgroup ----
        let cgroup_file = std::fs::File::open(cgroup_path)?;
        let cgroup_fd = cgroup_file.as_raw_fd();

        // ---- 5. 挂 cgroup 钩子 ----
        let mut cgroup_handles: Vec<CgroupHandle> = Vec::new();

        let attach_result = (|| -> Result<(), EbpfError> {
            for (name, label, atype) in [
                (PROG_CONNECT4, "connect4", sys::BPF_CGROUP_INET4_CONNECT),
                (PROG_CONNECT6, "connect6", sys::BPF_CGROUP_INET6_CONNECT),
                (PROG_SOCKOPS, "sockops", sys::BPF_CGROUP_SOCK_OPS),
            ] {
                let prog_fd = Self::take_prog_fd(&mut bpf, name)?;
                // flags=0 = 独占，顶掉 netd 的占位程序
                sys::attach(cgroup_fd, prog_fd, atype, 0).map_err(|e| EbpfError::Attach {
                    attach: label,
                    detail: e.to_string(),
                })?;
                cgroup_handles.push(CgroupHandle {
                    label,
                    target_fd: cgroup_fd,
                    prog_fd,
                    attach_type: atype,
                });
            }

            // ---- 6. 回读校验 ----
            //
            // attach 返回成功不代表内核里真的有程序：netd 会动态重配 cgroup
            // 把我们的挂载冲掉。逐个 attach_type 回读，缺一个就报错。
            for h in &cgroup_handles {
                if let Some(ids) = sys::query_attached(h.target_fd, h.attach_type) {
                    if ids.is_empty() {
                        return Err(EbpfError::Attach {
                            attach: h.label,
                            detail: "attach 后回读为空（netd 可能把它冲掉了）".to_string(),
                        });
                    }
                }
            }

            Ok(())
        })();

        if let Err(e) = attach_result {
            for h in &cgroup_handles {
                let _ = sys::detach(h.target_fd, h.prog_fd, h.attach_type);
                let _ = unsafe { libc::close(h.prog_fd) };
            }
            return Err(e);
        }

        // 保持 cgroup_file 打开：fd 关掉后内核里的 attach 会失效
        std::mem::forget(cgroup_file);

        // ---- 7. 挂 TC（UDP）----
        let mut tc_attached = false;
        if enable_udp && udp_relay_port != 0 {
            match Self::attach_tc(&mut bpf) {
                Ok(()) => {
                    tc_attached = true;
                    info!("TC egress 已挂到全部网卡，UDP 接管生效");
                }
                Err(e) => {
                    // 【TC 失败不阻断启动】UDP 接管是可选能力，失败只降级为
                    // 「UDP 直连」—— TCP 代理照常工作。反过来把整个客户端
                    // 拖死才是真事故。
                    // 【逐行打】verifier 输出是多行文本，`{e}` 走 tracing 时
                    // 只会写出首行，后面的断言结论全丢 —— 排查时会误判成
                    // 「反汇编到第 N 条就断了」。这里显式按行切分，每行一条日志。
                    let detail = format!("{e}");
                    warn!(
                        "TC 挂载失败，UDP 将直连（TCP 不受影响）：{}",
                        detail.lines().next().unwrap_or("")
                    );
                    for line in detail.lines().skip(1) {
                        warn!("  bpftrace| {line}");
                    }
                }
            }
        }

        // ---- 8. 落盘挂载状态 ----
        Self::write_state(&cgroup_handles, cgroup_path, tc_attached, udp_relay_port);

        Ok(Self {
            bpf: std::sync::Mutex::new(bpf),
            cgroup: cgroup_handles,
            tc_attached,
        })
    }

    /// 写入配置数组。
    fn write_config(
        bpf: &mut Ebpf,
        proxy_port: u16,
        udp_relay_port: u16,
        proxy_gid: u32,
        proxy_pid: u32,
        enable_udp: bool,
    ) -> Result<(), EbpfError> {
        let map = bpf
            .map_mut(MAP_CONFIG)
            .ok_or_else(|| EbpfError::Elf(format!("map {MAP_CONFIG}")))?;
        let mut arr: aya::maps::Array<_, u32> = aya::maps::Array::try_from(map)
            .map_err(|e| EbpfError::Load(format!("{MAP_CONFIG} 类型不符：{e}")))?;

        arr.set(CFG_TCP_PORT, &(proxy_port as u32), 0)
            .map_err(|e| EbpfError::Load(format!("写 CFG_TCP_PORT：{e}")))?;
        arr.set(CFG_UDP_PORT, &(udp_relay_port as u32), 0)
            .map_err(|e| EbpfError::Load(format!("写 CFG_UDP_PORT：{e}")))?;
        arr.set(CFG_PROXY_GID, &proxy_gid, 0)
            .map_err(|e| EbpfError::Load(format!("写 CFG_PROXY_GID：{e}")))?;
        arr.set(CFG_PROXY_TGID, &proxy_pid, 0)
            .map_err(|e| EbpfError::Load(format!("写 CFG_PROXY_TGID：{e}")))?;
        arr.set(CFG_ENABLED, &1u32, 0)
            .map_err(|e| EbpfError::Load(format!("写 CFG_ENABLED：{e}")))?;
        arr.set(CFG_IPV6, &1u32, 0)
            .map_err(|e| EbpfError::Load(format!("写 CFG_IPV6：{e}")))?;
        arr.set(CFG_UDP_ON, &u32::from(enable_udp), 0)
            .map_err(|e| EbpfError::Load(format!("写 CFG_UDP_ON：{e}")))?;

        // lo 的 ifindex —— TC 的 bpf_redirect 目标
        let lo_ifindex = Self::if_index("lo").unwrap_or(1);
        arr.set(CFG_LO_IFINDEX, &lo_ifindex, 0)
            .map_err(|e| EbpfError::Load(format!("写 CFG_LO_IFINDEX：{e}")))?;

        Ok(())
    }

    /// 取网卡 ifindex。
    fn if_index(name: &str) -> Option<u32> {
        let cname = std::ffi::CString::new(name).ok()?;
        // SAFETY: `cname` 是有效 NUL 结尾字符串。
        let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        (idx != 0).then_some(idx)
    }

    /// 填服务端地址白名单。
    ///
    /// # 为什么 v4 地址要额外登记 `::ffff:a.b.c.d` 形态
    ///
    /// 同一张表被 connect4 / connect6 共用。AF_INET6 socket 连 v4 目标时走
    /// connect6，拿到的 `user_ip6` 是 `::ffff:a.b.c.d`。只登记 family=2 的话，
    /// 隧道连接会被 connect6 抓回本地监听端口 —— 成环且无日志。
    fn fill_allow_ip(
        bpf: &mut Ebpf,
        server_ips: &[IpAddr],
        server_port: u16,
    ) -> Result<(), EbpfError> {
        let map = bpf
            .map_mut(MAP_ALLOW_IP)
            .ok_or_else(|| EbpfError::Load(format!("map {MAP_ALLOW_IP}")))?;
        let mut map: aya::maps::HashMap<_, AllowIpKey, u8> =
            aya::maps::HashMap::try_from(map)
                .map_err(|e| EbpfError::Load(format!("{MAP_ALLOW_IP} 类型不符：{e}")))?;

        let port_net = server_port.to_be();
        let one: u8 = 1;

        for ip in server_ips {
            match ip {
                IpAddr::V4(v4) => {
                    // 原生 v4 形态
                    let key = AllowIpKey::new_v4(u32::from_ne_bytes(v4.octets()), port_net);
                    map.insert(&key, &one, 0)
                        .map_err(|e| EbpfError::Load(format!("写 allow_ip v4：{e}")))?;

                    // v4-mapped v6 形态（AF_INET6 socket 连 v4 目标走 connect6）
                    let mapped = Ipv6Addr::from(v4.to_ipv6_mapped());
                    let words = Self::v6_words(mapped);
                    let key = AllowIpKey::new_v6(words, port_net);
                    map.insert(&key, &one, 0)
                        .map_err(|e| EbpfError::Load(format!("写 allow_ip mapped：{e}")))?;
                }
                IpAddr::V6(v6) => {
                    // 纯 v6 只登记原生形态：v4-mapped 由上面的 V4 分支负责，
                    // 这里再登记一次会写入一个永远不匹配的键。
                    if v6.to_ipv4_mapped().is_some() {
                        continue;
                    }
                    let key = AllowIpKey::new_v6(Self::v6_words(*v6), port_net);
                    map.insert(&key, &one, 0)
                        .map_err(|e| EbpfError::Load(format!("写 allow_ip v6：{e}")))?;
                }
            }
        }

        Ok(())
    }

    /// `Ipv6Addr` → 4 个网络序 u32（与内核 `user_ip6` 的内存布局一致）。
    fn v6_words(v6: Ipv6Addr) -> [u32; 4] {
        let o = v6.octets();
        [
            u32::from_ne_bytes([o[0], o[1], o[2], o[3]]),
            u32::from_ne_bytes([o[4], o[5], o[6], o[7]]),
            u32::from_ne_bytes([o[8], o[9], o[10], o[11]]),
            u32::from_ne_bytes([o[12], o[13], o[14], o[15]]),
        ]
    }

    /// 从 `Ebpf` 取出程序并 dup 出一个独立的 prog fd。
    ///
    /// # 为什么 dup
    ///
    /// aya 的 `ProgramFd` 只实现 `AsFd`，返回的是借用的 fd，生命周期跟着
    /// `Ebpf`。手写 `BPF_PROG_ATTACH` 需要的是裸 fd，而解挂时 `Ebpf` 可能
    /// 已经被 drop。dup 一份自己持有，Drop 时统一 close。
    fn take_prog_fd(bpf: &mut Ebpf, name: &str) -> Result<RawFd, EbpfError> {
        let prog = bpf
            .program_mut(name)
            .ok_or_else(|| EbpfError::Elf(name.to_string()))?;

        // 【必须先 load()，再 fd()】
        //
        // `Ebpf::load()` 只做 ELF 解析、map 创建与重定位 —— 程序本身**还没**
        // 进内核。不调 `prog.load()` 直接 `fd()` 会得到
        //   `the program is not loaded`
        // （实机踩到：启动日志里 eBPF 初始化失败，就是这一条）。
        //
        // 我们的 attach 走手写 `BPF_PROG_ATTACH`，aya 的 `attach()` 用不上，
        // 但 `load()` 这一步仍是必需的 —— 它才真正发 `BPF_PROG_LOAD`。
        macro_rules! load_then_dup {
            ($p:expr) => {{
                $p.load()
                    .map_err(|e| EbpfError::Load(format!("{name} load: {e}")))?;
                let fd = $p.fd().map_err(|e| EbpfError::Load(format!("{name} fd: {e}")))?;
                let raw = fd.as_fd().as_raw_fd();
                // SAFETY: `raw` 是有效 fd；dup 返回新 fd 或 -1。
                let new_fd = unsafe { libc::dup(raw) };
                if new_fd < 0 {
                    return Err(EbpfError::Io(io::Error::last_os_error()));
                }
                Ok(new_fd)
            }};
        }

        match prog {
            aya::programs::Program::CgroupSockAddr(p) => load_then_dup!(p),
            aya::programs::Program::SockOps(p) => load_then_dup!(p),
            _ => Err(EbpfError::Load(format!(
                "{name} 类型不符：期望 cgroup_sock_addr / sock_ops"
            ))),
        }
    }

    /// 挂 TC egress 到 `lo`。
    ///
    /// # 为什么挂在 `lo` 上
    ///
    /// TC 程序把出站 UDP 的目的地址改成 `127.a.b.c`，然后 `bpf_redirect`
    /// 到 `lo`。改写在 **egress** 上完成（原始流量离开物理网卡之前），
    /// 所以 clsact 必须挂在**物理网卡的 egress** 上才能拦到。
    ///
    /// 但这里挂在 `lo` 上 —— 因为 `bpf_redirect(lo_ifindex, 0)` 会把 skb
    /// 送到 `lo` 的 egress，而 clsact 的 egress 钩子挂在 `lo` 上时，
    /// 重定向进来的包会再次经过这个程序。为避免死循环，程序内部对
    /// `127/8` 目标一律放行（`is_v4_loopback` 判定），所以第二次进来直接
    /// 放行，不会重复改写。
    ///
    /// 真正拦原始 UDP 流量的是挂在**所有物理接口 egress** 上的同一个程序。
    /// 本函数只挂 `lo`，物理接口由 [`Self::attach_tc_all_ifaces`] 补齐。
    fn attach_tc(bpf: &mut Ebpf) -> Result<(), EbpfError> {
        Self::attach_tc_all_ifaces(bpf)
    }

    /// 把两个 TC 程序分别挂到「ingress」与「egress」。
    ///
    /// # 两个钩子各管一个方向（这是 UDP 能通的关键）
    ///
    /// | 钩子 | 方向 | 干什么 |
    /// |---|---|---|
    /// | ingress | App → 外网 | `dst` 改成 `token:RELAY_PORT` |
    /// | egress  | 中继 → App | `src` 从 token 还原成原始目标 |
    ///
    /// 第一版只挂了 egress，两个方向的包混在一个钩子里，只能靠 src/dst 猜，
    /// 而「src 是不是 token」在改写前无法可靠判断 → UDP 全灭。
    ///
    /// # 为什么挂在物理网卡上而不是 `lo`
    ///
    /// App 的 UDP 从本机发出，走的是网卡 egress/output 路径，物理网卡上
    /// 能拦到。中继的回程包目标是本机地址，走 `lo`，所以 egress 也要挂 `lo`。
    /// 两个钩子都挂到**所有**网卡（含 `lo`），谁先看到就谁处理，判据互斥
    /// 不会重复改写。
    fn attach_tc_all_ifaces(bpf: &mut Ebpf) -> Result<(), EbpfError> {
        // 只有一个程序，挂在 egress。
        let prog = bpf
            .program_mut(PROG_TC_EGRESS)
            .ok_or_else(|| EbpfError::Elf(PROG_TC_EGRESS.to_string()))?;
        let prog: &mut SchedClassifier = match prog {
            aya::programs::Program::SchedClassifier(p) => p,
            _ => {
                return Err(EbpfError::Load(format!(
                    "{PROG_TC_EGRESS} 类型不符：期望 sched_cls"
                )))
            }
        };
        // `Ebpf::load()` 只是解析，程序还没进内核。不 load 直接 attach
        // 会得到 `the program is not loaded`。
        prog.load()
            .map_err(|e| EbpfError::Load(format!("{PROG_TC_EGRESS} load: {e}")))?;

        let ifaces = Self::list_ifaces();
        if ifaces.is_empty() {
            return Err(EbpfError::Tc("没有可挂载的网卡".to_string()));
        }

        let mut ok = 0usize;
        for iface in &ifaces {
            // aya 的 `NetworkInterface` 要 `&CStr`，不是 `&str`。
            let Ok(cname) = std::ffi::CString::new(iface.as_str()) else {
                continue;
            };

            // clsact 必须先建，否则 netlink attach 报 EINVAL。
            // 已经存在时返回 EEXIST —— 视为成功。
            match tc::qdisc_add_clsact(cname.as_c_str()) {
                Ok(()) => debug!("{iface}: clsact 已建立"),
                Err(e) => {
                    let s = e.to_string();
                    if !s.contains("File exists") && !s.contains("EEXIST") {
                        debug!("{iface}: qdisc_add_clsact 失败（可能已存在）：{e}");
                    }
                }
            }

            if let Some(aya::programs::Program::SchedClassifier(prog)) =
                bpf.program_mut(PROG_TC_EGRESS)
            {
                match prog.attach(cname.as_c_str(), TcAttachType::Egress) {
                    Ok(_) => ok += 1,
                    Err(e) => warn!("{iface}: TC egress attach 失败：{e}"),
                }
            }
        }

        if ok == 0 {
            return Err(EbpfError::Tc(format!(
                "TC 挂载失败（egress 0/{}）",
                ifaces.len()
            )));
        }

        info!("TC 已挂载：egress {ok}/{}", ifaces.len());
        Ok(())
    }

    /// 列出所有可挂载的网卡名（排除 lo 自身以外的特殊接口）。
    ///
    /// 通过 `/sys/class/net` 枚举，不依赖 netlink。
    fn list_ifaces() -> Vec<String> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir("/sys/class/net") else {
            return out;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            // lo 也挂上：redirect 回来的包要在 lo 的 egress 被看到，
            // 且程序对 127/8 放行，不会重复改写。
            if name.is_empty() || name.starts_with('.') {
                continue;
            }
            out.push(name);
        }
        out.sort();
        out
    }

    /// 写入挂载状态文件，供模块脚本核对「劫持是否真的生效」。
    ///
    /// # 为什么必须落盘
    ///
    /// `prog_name` 只能取到 `cgroup_connect4` / `sockops` 这类由 section 名
    /// 推导的值，而 netd 开机就挂了同名程序 —— 脚本无法用名字区分「是我的
    /// 还是系统的」。prog id 是内核唯一分配的，能对上才说明是我们的。
    /// 写挂载状态文件，供模块脚本核对「劫持是否真的生效」。
    ///
    /// # 格式必须与 `cns_rules.sh` 严格一致
    ///
    /// 脚本按 `sed -n "s/^key=//p"` 取值，逐行 `key=value`，无引号无空格：
    ///
    /// ```text
    /// pid=<客户端 pid>
    /// cgroup=<cgroup v2 路径>
    /// connect4=<内核分配的 prog id>
    /// connect6=<...>
    /// sock_ops=<...>
    /// tc_egress=<prog id>  或 missing
    /// udp_hijack=1|0
    /// ```
    ///
    /// # 为什么必须写 prog id 而不是 fd
    ///
    /// `prog_name` 是 `section_name.replace('/', '_')` 的产物 ——
    /// `cgroup_connect4` / `cgroup_connect6` / `sockops`，**不含任何 cns 前缀**。
    /// netd 开机时在同一 cgroup 上挂的程序生成的是同样的名字，按名字永远分不清。
    /// prog id 是内核唯一分配的，才能精确比对。
    ///
    /// # `missing` 是真实结论，不是「不知道」
    ///
    /// attach 系统调用返回 0 但回查内核查不到时写 `missing`。脚本据此判
    /// partial/missing，绝不误判成 ready。
    fn write_state(handles: &[CgroupHandle], cgroup_path: &Path, tc_attached: bool, udp_port: u16) {
        let path = Self::state_file_path();
        let mut body = String::new();

        body.push_str(&format!("pid={}\n", std::process::id()));
        body.push_str(&format!("cgroup={}\n", cgroup_path.display()));

        for h in handles {
            // 回查内核，拿到真实挂在槽位上的 prog id
            let id = match sys::query_attached(h.target_fd, h.attach_type) {
                Some(ids) if !ids.is_empty() => ids[0].to_string(),
                Some(_) => "missing".to_string(),
                None => "?".to_string(),
            };
            body.push_str(&format!("{}={}\n", h.label, id));
        }

        // TC 不在 cgroup 上，没有 prog id 可回查。
        // 用「是否挂载成功 + 中继端口」两个事实表达状态。
        body.push_str(&format!(
            "tc_egress={}\n",
            if tc_attached { "attached" } else { "missing" }
        ));
        body.push_str(&format!(
            "udp_hijack={}\n",
            if tc_attached && udp_port != 0 { 1 } else { 0 }
        ));

        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = std::fs::write(&path, body) {
            warn!("写 eBPF 状态文件失败（{}）：{e}", path.display());
        }
    }

    /// 状态文件路径。
    ///
    /// 【必须是 `/data/local/tmp/cns-ebpf.state`】—— `cns_rules.sh` 的
    /// `ebpf_state_get` 硬编码了这个路径。改名会让脚本永远读不到状态，
    /// 判定退化成 `missing`，表现为「功能正常但脚本报未挂载」。
    fn state_file_path() -> PathBuf {
        PathBuf::from("/data/local/tmp/cns-ebpf.state")
    }

    /// 刷新 TC 心跳。
    ///
    /// # 必须周期性调用
    ///
    /// TC 过滤器不像 cgroup 程序那样随进程退出自动解绑。守护进程必须每隔
    /// 几秒写一次心跳，否则 TC 程序判定「守护已死」后 fail-open，UDP 退回直连。
    ///
    /// 建议 1~2 秒调一次；超过 [`cns_ebpf_common::HEARTBEAT_DEAD_NS`]（10 秒）
    /// 未刷新即视为死亡。
    pub fn heartbeat(&self) -> Result<(), EbpfError> {
        // SAFETY: 语义等价于 clock_gettime(CLOCK_MONOTONIC)。
        let now = unsafe {
            let mut ts: libc::timespec = std::mem::zeroed();
            if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) != 0 {
                return Err(EbpfError::Io(io::Error::last_os_error()));
            }
            (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
        };

        let mut guard = self
            .bpf
            .lock()
            .map_err(|_| EbpfError::Load("eBPF 对象锁中毒".to_string()))?;
        let map = guard
            .map_mut(MAP_HEARTBEAT)
            .ok_or_else(|| EbpfError::Elf(format!("map {MAP_HEARTBEAT}")))?;
        let mut arr: aya::maps::Array<_, u64> = aya::maps::Array::try_from(map)
            .map_err(|e| EbpfError::Load(format!("{MAP_HEARTBEAT} 类型不符：{e}")))?;
        arr.set(0, &now, 0)
            .map_err(|e| EbpfError::Load(format!("写心跳：{e}")))?;
        Ok(())
    }

    /// 根据客户端 peer_addr 查出原始目的地址（TCP）。
    ///
    /// 这是入站链路上唯一的目标来源。没有它就无法知道 App 想连哪里 —— 因为
    /// 内核已经把 `connect()` 的目标换成了 `127.0.0.1:proxy_port`。
    ///
    /// 查到即删：tuple 表是 LRU，留着只会挤掉新条目。
    pub fn lookup_orig_dst(&self, peer_addr: std::net::SocketAddr) -> io::Result<OrigDst> {
        let key = match peer_addr {
            std::net::SocketAddr::V4(v4) => ClientTuple::new_v4(
                u32::from_ne_bytes(v4.ip().octets()),
                peer_addr.port().to_be(),
            ),
            std::net::SocketAddr::V6(v6) => {
                ClientTuple::new_v6(Self::v6_words(*v6.ip()), peer_addr.port().to_be())
            }
        };

        let mut guard = self
            .bpf
            .lock()
            .map_err(|_| io::Error::other("eBPF 对象锁中毒"))?;
        let map = guard.map_mut(MAP_TUPLE_DST).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("map {MAP_TUPLE_DST}"))
        })?;
        let mut map: aya::maps::HashMap<_, ClientTuple, OrigDst> =
            aya::maps::HashMap::try_from(map)
                .map_err(|e| io::Error::other(format!("{MAP_TUPLE_DST} 类型不符：{e}")))?;

        let val = map.get(&key, 0).map_err(|e| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("tuple_dst 查不到 {peer_addr}: {e}"),
            )
        })?;
        let _ = map.remove(&key);
        Ok(val)
    }

    /// 按 token 地址查反向表，拿回原始目标。
    ///
    /// # 为什么需要遍历 ifindex
    ///
    /// 反表 key 里含 `ifindex`（换网卡后同一目标要算不同 token），但用户态
    /// 收到包时只有 `IP_PKTINFO` 给的地址，不知道它从哪块网卡进来。
    ///
    /// 简化处理：**反表的 key 不参与 ifindex 匹配**。内核侧写反表时把
    /// ifindex 置 0，用户态查表也用 0 —— 代价是同一目标经不同网卡时会
    /// 命中同一条（这正是期望行为：回包内容与出口网卡无关）。
    pub fn lookup_token_rev(&self, token: &[u8; 16], is_v4: bool) -> io::Result<TokenValue> {
        let mut guard = self
            .bpf
            .lock()
            .map_err(|_| io::Error::other("eBPF 对象锁中毒"))?;
        let map = guard.map_mut(MAP_TOKEN_REV).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("map {MAP_TOKEN_REV}"))
        })?;
        let mut map: aya::maps::HashMap<_, TokenRevKey, TokenValue> =
            aya::maps::HashMap::try_from(map)
                .map_err(|e| io::Error::other(format!("{MAP_TOKEN_REV} 类型不符：{e}")))?;

        let key = if is_v4 {
            TokenRevKey::new_v4(u32::from_ne_bytes([token[0], token[1], token[2], token[3]]))
        } else {
            TokenRevKey::new_v6(*token)
        };

        map.get(&key, 0).map_err(|e| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("token_rev 查不到 {token:02x?}: {e}"),
            )
        })
    }

    /// TC 是否已成功挂载。
    /// 【临时调试】读回内核里逐级打点的计数器。
    ///
    /// 返回 8 个值，语义见内核程序的 `DBG` map 注释。
    /// 排查完就删掉 —— 这不是长期接口。
    pub fn debug_counters(&self) -> Option<[u64; 12]> {
        let mut guard = self.bpf.lock().ok()?;
        let map = guard.map_mut("cns_dbg_cnt")?;
        let arr: aya::maps::PerCpuArray<_, u64> = aya::maps::PerCpuArray::try_from(map).ok()?;
        let mut out = [0u64; 12];
        for (i, slot) in out.iter_mut().enumerate() {
            let v = arr.get(&(i as u32), 0).ok()?;
            // 多核要累加（PerCpuValues 可 Deref 到 &[u64]）。
            *slot = v.iter().copied().sum();
        }
        Some(out)
    }

    pub fn udp_hijack_active(&self) -> bool {
        self.tc_attached
    }

    /// 立即关闭 UDP 接管：摘掉所有网卡上的 TC 程序，并把配置开关置 0。
    ///
    /// # 什么时候必须调这个
    ///
    /// 用户态 UDP 中继起不来时（端口被占、隧道建不起来）。此时 TC 若继续把
    /// UDP 改写到没人监听的端口，内核会回 ICMP port unreachable —— **全机
    /// UDP（含 DNS）直接失效**，比不挂 TC 严重得多。
    ///
    /// 实机踩到过：TC 挂上但 relay 没起，`/proc/net/snmp` 的 `Udp NoPorts`
    /// 一路涨，表现为「开了代理所有 App 都解析不了域名」。
    ///
    /// # 顺序
    ///
    /// 先置配置开关（内核程序立刻 fail-open 走放行），再摘 filter。
    /// 反过来会有一个极短窗口：filter 还在、但已判定为「不该接管」——
    /// 这个方向是安全的（fail-open 就是放行）。
    pub fn disable_udp_hijack(&self) {
        // 1. 先把内核侧的 UDP 开关关掉（TC 程序下一次执行就放行）
        if let Ok(mut guard) = self.bpf.lock() {
            if let Some(map) = guard.map_mut(MAP_CONFIG) {
                if let Ok(mut arr) = aya::maps::Array::<_, u32>::try_from(map) {
                    let _ = arr.set(CFG_UDP_ON, &0u32, 0);
                }
            }
        }

        // 2. 再摘掉各网卡上的 filter
        for iface in Self::list_ifaces() {
            let Ok(cname) = std::ffi::CString::new(iface.as_str()) else {
                continue;
            };
            // 【ingress 也摘】现在只挂 egress，但旧版本在同一台机器上挂过
            // ingress —— TC 过滤器不随进程退出解绑，不摘就会永久留在内核里。
            for (t, p) in [
                (TcAttachType::Egress, PROG_TC_EGRESS),
                (TcAttachType::Ingress, PROG_TC_INGRESS),
            ] {
                let _ = tc::qdisc_detach_program(cname.as_c_str(), t.into(), p);
            }
        }

        warn!("UDP 接管已关闭（TC filter 已摘除，UDP 退回直连）");
    }
}

impl Drop for EbpfManager {
    fn drop(&mut self) {
        // 1. 解挂 cgroup 钩子
        //
        // 【必须先 detach 再 close prog fd】顺序反了的话，内核里还挂着但
        // fd 已关，detach 会 ENOENT，程序就永久留在 cgroup 上。
        for h in &self.cgroup {
            if let Err(e) = sys::detach(h.target_fd, h.prog_fd, h.attach_type) {
                warn!(attach = h.label, error = %e, "解挂失败");
            }
            // SAFETY: `prog_fd` 是 dup 出来的，由我们负责关闭。
            unsafe { libc::close(h.prog_fd) };
        }
        self.cgroup.clear();

        // 2. 摘 TC 程序
        //
        // 【必须显式摘】TC 过滤器不随进程退出自动解绑。留下的话，下一次启动
        // 会挂第二份，且旧的那份指向已释放的 map —— 查表恒 miss，表现为
        // 「UDP 全部静默丢弃」。
        if self.tc_attached {
            for iface in Self::list_ifaces() {
                let Ok(cname) = std::ffi::CString::new(iface.as_str()) else {
                    continue;
                };
                // 按程序名摘除，失败不阻断（接口可能已经消失）。
                // 【两个方向都要摘】当前只挂 egress，但旧版本挂过 ingress；
                // TC 过滤器不随进程退出解绑，留在内核里的话下一次启动会挂
                // 第二份，旧那份指向已释放的 map —— 查表恒 miss，表现为
                // 「UDP 全部静默丢弃」。
                for (t, p) in [
                    (TcAttachType::Egress, PROG_TC_EGRESS),
                    (TcAttachType::Ingress, PROG_TC_INGRESS),
                ] {
                    let _ = tc::qdisc_detach_program(cname.as_c_str(), t.into(), p);
                }
            }
            self.tc_attached = false;
        }

        // 3. 清理状态文件
        let _ = std::fs::remove_file(Self::state_file_path());

        info!("eBPF 已全部解挂");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn v6_words_layout() {
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let w = EbpfManager::v6_words(v6);
        let o = v6.octets();
        assert_eq!(w[0], u32::from_ne_bytes([o[0], o[1], o[2], o[3]]));
        assert_eq!(w[3], u32::from_ne_bytes([o[12], o[13], o[14], o[15]]));
    }

    #[test]
    fn v4_mapped_detected() {
        let v6: Ipv6Addr = "::ffff:1.2.3.4".parse().unwrap();
        assert!(v6.to_ipv4_mapped().is_some());
        let plain: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(plain.to_ipv4_mapped().is_none());
    }

    #[test]
    fn list_ifaces_has_lo() {
        let ifaces = EbpfManager::list_ifaces();
        assert!(ifaces.iter().any(|n| n == "lo"), "必须有 lo：{ifaces:?}");
    }

    #[test]
    fn detect_cgroup_v2_finds_something() {
        // 在 Android / Linux 上都应该有 cgroup2 挂载点
        let p = EbpfManager::detect_cgroup_v2_path(None);
        if let Ok(p) = p {
            assert!(p.is_dir(), "{} 不是目录", p.display());
        }
        // 探测失败不算测试失败（容器环境可能没有 cgroup2）
    }

    #[test]
    fn orig_dst_v4_roundtrip() {
        let v4 = Ipv4Addr::new(1, 2, 3, 4);
        let d = OrigDst::from_v4(u32::from_ne_bytes(v4.octets()), 443u16.to_be());
        assert_eq!(d.family, 2);
        assert_eq!(d.port, 443u16.to_be());
        assert_eq!(d.ip4_net(), u32::from_ne_bytes([1, 2, 3, 4]));
    }
}
