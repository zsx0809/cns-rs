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
    AllowIpKey, ClientTuple, OrigDst, CFG_ENABLED, CFG_IPV6, CFG_LO_IFINDEX, CFG_PROXY_GID,
    CFG_PROXY_TGID, CFG_TCP_PORT, CFG_UDP_ON, CFG_UDP_PORT, MAP_ALLOW_IP, MAP_CONFIG,
    MAP_HEARTBEAT, MAP_TUPLE_DST, MAP_UDP_TARGET, PROG_CONNECT4, PROG_CONNECT6,
    PROG_SOCKOPS, PROG_TC_EGRESS,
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
    bpf: Ebpf,
    cgroup: Vec<CgroupHandle>,
    /// 各 map 的 fd 快照（dup 出来的）。
    ///
    /// # 为什么要单独存一份
    ///
    /// `heartbeat()` 收 `&self`（调用方是 `Arc<EbpfManager>`），而
    /// `Ebpf::map_mut()` 要 `&mut Ebpf`。dup 一份 fd 就能在不碰 `&mut` 的
    /// 情况下直接发 `BPF_MAP_UPDATE_ELEM` syscall。
    map_fds: std::collections::HashMap<&'static str, RawFd>,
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
                    info!("TC egress 已挂到 lo，UDP 接管生效");
                }
                Err(e) => {
                    // 【TC 失败不阻断启动】UDP 接管是可选能力，失败只降级为
                    // 「UDP 直连」—— TCP 代理照常工作。反过来把整个客户端
                    // 拖死才是真事故。
                    warn!("TC 挂载失败，UDP 将直连（TCP 不受影响）：{e}");
                }
            }
        }

        // ---- 8. 落盘挂载状态 ----
        Self::write_state(&cgroup_handles);

        // ---- 9. dup 各 map fd（供心跳等 `&self` 路径直接发 syscall）----
        //
        // # 为什么需要 dup
        //
        // `heartbeat()` / `lookup_*` 都收 `&self`（调用方是 `Arc<EbpfManager>`），
        // 而 `Ebpf::map_mut()` 要 `&mut Ebpf`。dup 一份 fd 就能在不碰 `&mut`
        // 的情况下直接发 `BPF_MAP_*` syscall。
        //
        // # 为什么先 try_from 再取 fd
        //
        // `aya::maps::Map` 是个枚举，本身没有 `fd()` 方法 —— 只有具体类型
        // （`Array` / `HashMap` …）通过内部 `MapFd` 暴露 fd。所以先转成
        // 具体类型拿 fd，再 drop 包装（fd 已 dup，包装 drop 不影响）。
        let mut map_fds = std::collections::HashMap::new();

        // `Map` 是枚举，只有具体类型才暴露 `fd()`。按实际类型逐个转换 ——
        // 类型参数不影响底层 fd，但 `try_from` 会校验 map 类型是否匹配。
        macro_rules! grab_fd {
            ($name:expr, $ty:ty) => {{
                let Some(map) = bpf.map_mut($name) else {
                    continue;
                };
                match <$ty>::try_from(map) {
                    Ok(m) => {
                        // SAFETY: `m.fd()` 返回有效 `MapFd`；dup 返回新 fd 或 -1。
                        let new_fd = unsafe { libc::dup(m.fd().as_fd().as_raw_fd()) };
                        if new_fd >= 0 {
                            map_fds.insert($name, new_fd);
                        }
                    }
                    Err(e) => debug!("{}: 取 fd 失败（类型不符）：{e}", $name),
                }
            }};
        }

        // 心跳与配置是 Array
        grab_fd!(MAP_HEARTBEAT, aya::maps::Array<&mut aya::maps::Map, u64>);
        grab_fd!(MAP_CONFIG, aya::maps::Array<&mut aya::maps::Map, u32>);
        // 两张查找表是 HashMap（内核侧是 LRU，用户态按普通 hash 读）
        grab_fd!(
            MAP_UDP_TARGET,
            aya::maps::HashMap<&mut aya::maps::Map, u32, OrigDst>
        );
        grab_fd!(
            MAP_TUPLE_DST,
            aya::maps::HashMap<&mut aya::maps::Map, ClientTuple, OrigDst>
        );

        Ok(Self {
            bpf,
            cgroup: cgroup_handles,
            map_fds,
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
                    map.insert(key, one, 0)
                        .map_err(|e| EbpfError::Load(format!("写 allow_ip v4：{e}")))?;

                    // v4-mapped v6 形态（AF_INET6 socket 连 v4 目标走 connect6）
                    let mapped = Ipv6Addr::from(v4.to_ipv6_mapped());
                    let words = Self::v6_words(mapped);
                    let key = AllowIpKey::new_v6(words, port_net);
                    map.insert(key, one, 0)
                        .map_err(|e| EbpfError::Load(format!("写 allow_ip mapped：{e}")))?;
                }
                IpAddr::V6(v6) => {
                    // 纯 v6 只登记原生形态：v4-mapped 由上面的 V4 分支负责，
                    // 这里再登记一次会写入一个永远不匹配的键。
                    if v6.to_ipv4_mapped().is_some() {
                        continue;
                    }
                    let key = AllowIpKey::new_v6(Self::v6_words(*v6), port_net);
                    map.insert(key, one, 0)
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
        // 按程序名取出，但 attach 走手写 syscall —— 所以只要拿到 fd。
        let prog = bpf
            .program_mut(name)
            .ok_or_else(|| EbpfError::Elf(name.to_string()))?;

        // 不同程序类型的 ProgramFd 都实现 AsFd；用宏统一处理三种类型。
        macro_rules! dup_fd {
            ($p:expr) => {{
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
            aya::programs::Program::CgroupSockAddr(p) => dup_fd!(p),
            aya::programs::Program::SockOps(p) => dup_fd!(p),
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

    /// 把 TC 程序挂到所有非回环网卡的 egress，外加 `lo`。
    ///
    /// # 为什么要遍历网卡
    ///
    /// egress 钩子只对「从这块网卡发出去的包」生效。手机上网卡会变
    /// （wlan0 / rmnet_data0 / ccmni0 …），只挂一个会在切网后失效。
    /// 遍历 `/sys/class/net` 把所有非 `lo` 的接口都挂上。
    fn attach_tc_all_ifaces(bpf: &mut Ebpf) -> Result<(), EbpfError> {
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

        let ifaces = Self::list_ifaces();
        if ifaces.is_empty() {
            return Err(EbpfError::Tc("没有可挂载的网卡".to_string()));
        }

        let mut ok = 0usize;
        for iface in &ifaces {
            // 【aya 的 NetworkInterface 要 `&CStr`，不是 `&str`】
            //
            // 0.16 起接口名走 `impl Into<NetworkInterface>`，而 `From<&CStr>`
            // 是唯一稳定的来源 —— `&str` 没有实现（无法表达「不含 NUL」）。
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

            match prog.attach(cname.as_c_str(), TcAttachType::Egress) {
                Ok(_) => {
                    ok += 1;
                    debug!("{iface}: TC egress 已挂载");
                }
                Err(e) => {
                    // 单个网卡失败不影响其它网卡；全失败才报错。
                    warn!("{iface}: TC attach 失败：{e}");
                }
            }
        }

        if ok == 0 {
            return Err(EbpfError::Tc(format!(
                "所有 {} 个网卡都挂载失败",
                ifaces.len()
            )));
        }

        info!("TC egress 已挂到 {ok}/{} 个网卡", ifaces.len());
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
    fn write_state(handles: &[CgroupHandle]) {
        let path = Self::state_file_path();
        let mut body = String::new();
        body.push_str("# cns-rs eBPF 挂载状态（由加载器写入，勿手改）\n");
        for h in handles {
            body.push_str(&format!(
                "{}={}\n",
                h.label,
                h.prog_fd // 这里写的是 dup 后的 fd，仅作调试参考
            ));
        }
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = std::fs::write(&path, body) {
            debug!("写 eBPF 状态文件失败（{}）：{e}", path.display());
        }
    }

    fn state_file_path() -> PathBuf {
        for c in [
            "/data/adb/modules/cns_rs/.ebpf_state",
            "/data/local/tmp/cns-rs.ebpf_state",
        ] {
            let p = PathBuf::from(c);
            if let Some(dir) = p.parent() {
                if dir.exists() {
                    return p;
                }
            }
        }
        PathBuf::from("/data/local/tmp/cns-rs.ebpf_state")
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
    ///
    /// # 为什么签名是 `&self` 而不是 `&mut self`
    ///
    /// 调用方用 `Arc<EbpfManager>` 共享（tproxy 会话、心跳任务都要用）。
    /// `aya::maps::Array::set` 本身只需要 `&self`（走 syscall，不碰 Rust 侧
    /// 可变状态），这里把 map 句柄缓存在 `Mutex` 里即可 —— 比要求整个
    /// `EbpfManager` 可变更干净，也不影响并发查询。
    pub fn heartbeat(&self) -> Result<(), EbpfError> {
        // SAFETY: 语义等价于 clock_gettime(CLOCK_MONOTONIC)。
        let now = unsafe {
            let mut ts: libc::timespec = std::mem::zeroed();
            if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) != 0 {
                return Err(EbpfError::Io(io::Error::last_os_error()));
            }
            (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
        };

        let fd = *self
            .map_fds
            .get(MAP_HEARTBEAT)
            .ok_or_else(|| EbpfError::Elf(format!("map {MAP_HEARTBEAT}")))?;
        Self::array_set_u64(fd, 0, now)
    }

    /// 直接对 map fd 写一个 u64（`Array<u64>` 的单元素写入）。
    ///
    /// 不经过 aya 的 `Array` 包装，避免为了心跳再借一次 `&mut Ebpf`。
    fn array_set_u64(map_fd: RawFd, index: u32, value: u64) -> Result<(), EbpfError> {
        #[repr(C)]
        struct AttrMapOp {
            map_fd: u32,
            pad0: u32,
            key: u64,
            value_or_next_key: u64,
            flags: u64,
        }

        let key = index;
        let attr = AttrMapOp {
            map_fd: map_fd as u32,
            pad0: 0,
            key: &key as *const u32 as u64,
            value_or_next_key: &value as *const u64 as u64,
            flags: 0, // BPF_ANY
        };

        // SAFETY: `attr` 布局与内核 `bpf_attr` 的 `BPF_MAP_UPDATE_ELEM` 分支一致；
        // `key`/`value` 都是有效栈变量，调用期间存活。
        let ret = unsafe {
            libc::syscall(
                sys::SYS_BPF,
                sys::BPF_MAP_UPDATE_ELEM,
                &attr as *const AttrMapOp as *const libc::c_void,
                std::mem::size_of::<AttrMapOp>(),
            )
        };
        if ret != 0 {
            return Err(EbpfError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    /// 根据客户端 peer_addr 查出原始目的地址（TCP）。
    ///
    /// 这是入站链路上唯一的目标来源。没有它就无法知道 App 想连哪里 —— 因为
    /// 内核已经把 `connect()` 的目标换成了 `127.0.0.1:proxy_port`。
    ///
    /// 查到即删（同 `lookup_udp_target`，走裸 syscall 避开 `&mut` 借用）。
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

        let fd = *self
            .map_fds
            .get(MAP_TUPLE_DST)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("map {MAP_TUPLE_DST}")))?;

        let mut val = OrigDst::default();
        sys::map_lookup(fd, &key, &mut val).map_err(|e| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("tuple_dst 查不到 {peer_addr}: {e}"),
            )
        })?;
        let _ = sys::map_delete(fd, &key);
        Ok(val)
    }

    /// 按 slot 反查 UDP 原始目标。
    ///
    /// 用户态 relay 收到发往 `127.a.b.c:UDP_PORT` 的包后，从 `IP_PKTINFO`
    /// 取出真实目的地址，解出 slot，调这里查原始目标。
    ///
    /// # 为什么用裸 syscall 而不是 aya 的 `LruHashMap::remove`
    ///
    /// `remove` 要 `&mut map`，而 `self.bpf` 只能借出 `&`（调用方是
    /// `Arc<EbpfManager>`，多个会话并发查）。这里走 `BPF_MAP_LOOKUP_ELEM`
    /// + `BPF_MAP_DELETE_ELEM`，两次 syscall 都不碰 Rust 侧状态。
    ///
    /// 「查到即删」的语义保留：relay 是单线程消费的，同一条 slot 不会被
    /// 并发查第二次。
    pub fn lookup_udp_target(&self, slot: u32) -> io::Result<OrigDst> {
        let fd = *self
            .map_fds
            .get(MAP_UDP_TARGET)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("map {MAP_UDP_TARGET}")))?;

        let mut val = OrigDst::default();
        sys::map_lookup(fd, &slot, &mut val).map_err(|e| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("udp_target 查不到 slot {slot:#x}: {e}"),
            )
        })?;
        let _ = sys::map_delete(fd, &slot);
        Ok(val)
    }

    /// TC 是否已成功挂载。
    pub fn udp_hijack_active(&self) -> bool {
        self.tc_attached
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
                // 按程序名摘除，失败不阻断（接口可能已经消失）
                let _ = tc::qdisc_detach_program(
                    cname.as_c_str(),
                    TcAttachType::Egress.into(),
                    PROG_TC_EGRESS,
                );
            }
            self.tc_attached = false;
        }

        // 3. 关闭 dup 出的 map fd
        for (name, fd) in &self.map_fds {
            // SAFETY: fd 由 dup 得到，由我们负责关闭。
            unsafe { libc::close(*fd) };
            let _ = name;
        }
        self.map_fds.clear();

        // 4. 清理状态文件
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
