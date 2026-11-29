use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use tracing::{error, info, warn};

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

// BPF types
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_LRU_HASH: u32 = 9;

const BPF_PROG_TYPE_SOCK_OPS: u32 = 13;
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;

const BPF_CGROUP_INET4_CONNECT: u32 = 10;
const BPF_CGROUP_INET6_CONNECT: u32 = 11;
const BPF_CGROUP_SOCK_OPS: u32 = 3;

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

/// eBPF 透明代理生命周期管理器
pub struct EbpfManager {
    cgroup_fd: RawFd,
    prog_c4: RawFd,
    prog_c6: RawFd,
    prog_so: RawFd,
    cfg_map_fd: RawFd,
    cookie_dst_map_fd: RawFd,
    tuple_dst_map_fd: RawFd,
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
    /// `server_addr` + `server_port` 一起构成 BPF 侧的「服务端直连放行」判据。
    /// 只按端口放行是不够的：那等于放行「任何主机上的这个端口」，用户的正常访问会
    /// 绕过隧道直连出去；只按 IP 放行又不够：客户端连服务端的隧道连接会被自己劫持
    /// 成环。两者必须同时匹配。
    pub fn load_and_attach(
        cgroup_path: &Path,
        proxy_port: u16,
        proxy_gid: u32,
        server_addr: IpAddr,
        server_port: u16,
        proxy_pid: u32,
    ) -> io::Result<Self> {
        let elf = CNS_BPF_ELF;
        let cgroup_file = File::open(cgroup_path)?;
        let cgroup_fd = cgroup_file.as_raw_fd();

        // 1. 创建 BPF Maps
        //
        // cfg map 是 ARRAY，max_entries 从 4 扩到 16（只用前 9 个 key）。
        // 必须与 `crates/cns-client/bpf/cns_sockops.c` 里 `cns_config_map` 的
        // `max_entries` 一致，否则 BPF_MAP_CREATE 后 BPF verifier 会因为
        // 「map 大小不匹配」直接拒绝加载程序。
        let cfg_map_fd = Self::create_map(BPF_MAP_TYPE_ARRAY, 4, 4, 16, "cns_cfg")?;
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

        let k_srv: u32 = 2;
        let v_srv: u32 = server_port as u32;
        Self::map_update(cfg_map_fd, &k_srv, &v_srv)?;

        let k_pid: u32 = 3;
        let v_pid: u32 = proxy_pid;
        Self::map_update(cfg_map_fd, &k_pid, &v_pid)?;

        // 服务端地址，写成 5 个 u32：
        //   key 4..7 = server_ip6[0..3]
        //   key 8    = server_ip4      （服务端是纯 v6 时为 0）
        //
        // ⚠️ 字节序是这里最容易错的地方：`bpf_sock_addr.user_ip4` / `user_ip6[]`
        // 里存的是「内存中按网络序排列的字节」，内核把它当 __u32 读出来时得到的是
        // 宿主序值（小端机上等于字节反转）。BPF 里的比较是 `ctx->user_ip4 == server_ip4`
        // 这种 __u32 直比，所以写进 map 的值必须让「内存字节 == 网络序字节」，
        // 也就是 `u32::from_ne_bytes(网络序四字节)` —— 不是 `from_be_bytes`。
        // 用 from_be_bytes 在小端机上会整体反掉，判据永远不成立，隧道连接被自己劫持成环。
        // 对照物：BPF 里把目标改写成 127.0.0.1 用的常量是 `0x0100007f`（小端宿主序），
        // 不是 `0x7f000001` —— 同一个道理。
        //
        // v4 服务端额外把地址填成 `::ffff:a.b.c.d` 的映射形式进 key 4..7：
        // AF_INET6 socket 连 `::ffff:a.b.c.d` 走的是 cgroup/connect6，如果
        // connect6 的判据里没有对应的 ip6 值，这条隧道连接同样会被自己劫持。
        // 反过来，纯 v6 服务端把 key 8 置 0，connect4 那条 IP+端口判据就永不成立，
        // 所有 v4 流量照常进隧道 —— 这正是我们要的。
        //
        // `cns_server` 写成 `::ffff:a.b.c.d` 这种 v4-mapped 字面量时归一成 v4，
        // 否则 key 8 会留 0、connect4 不放行，而实际连接的却是 AF_INET 套接字。
        let server_addr = match server_addr {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            other => other,
        };
        let (ip6_words, ip4_word): ([u32; 4], u32) = match server_addr {
            IpAddr::V4(v4) => {
                let o = v4.to_ipv6_mapped().octets();
                (
                    [
                        u32::from_ne_bytes([o[0], o[1], o[2], o[3]]),
                        u32::from_ne_bytes([o[4], o[5], o[6], o[7]]),
                        u32::from_ne_bytes([o[8], o[9], o[10], o[11]]),
                        u32::from_ne_bytes([o[12], o[13], o[14], o[15]]),
                    ],
                    u32::from_ne_bytes(v4.octets()),
                )
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                (
                    [
                        u32::from_ne_bytes([o[0], o[1], o[2], o[3]]),
                        u32::from_ne_bytes([o[4], o[5], o[6], o[7]]),
                        u32::from_ne_bytes([o[8], o[9], o[10], o[11]]),
                        u32::from_ne_bytes([o[12], o[13], o[14], o[15]]),
                    ],
                    0,
                )
            }
        };
        for (i, word) in ip6_words.iter().enumerate() {
            let k: u32 = 4 + i as u32;
            Self::map_update(cfg_map_fd, &k, word)?;
        }
        let k_srv_ip4: u32 = 8;
        Self::map_update(cfg_map_fd, &k_srv_ip4, &ip4_word)?;

        // 2. 解析 ELF、重定位并加载各程序
        let mut map_table = std::collections::HashMap::new();
        map_table.insert("cns_config_map".to_string(), cfg_map_fd);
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
                Self::cleanup_fds(&[cfg_map_fd, cookie_dst_map_fd, tuple_dst_map_fd]);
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
                Self::cleanup_fds(&[cfg_map_fd, cookie_dst_map_fd, tuple_dst_map_fd, prog_c4]);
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
                    cookie_dst_map_fd,
                    tuple_dst_map_fd,
                    prog_c4,
                    prog_c6,
                ]);
                return Err(e);
            }
        };

        // 3. Attach 到 cgroup
        if let Err(e) = Self::attach_prog(cgroup_fd, prog_c4, BPF_CGROUP_INET4_CONNECT) {
            Self::cleanup_fds(&[
                cfg_map_fd,
                cookie_dst_map_fd,
                tuple_dst_map_fd,
                prog_c4,
                prog_c6,
                prog_so,
            ]);
            return Err(e);
        }

        if let Err(e) = Self::attach_prog(cgroup_fd, prog_c6, BPF_CGROUP_INET6_CONNECT) {
            let _ = Self::detach_prog(cgroup_fd, prog_c4, BPF_CGROUP_INET4_CONNECT);
            Self::cleanup_fds(&[
                cfg_map_fd,
                cookie_dst_map_fd,
                tuple_dst_map_fd,
                prog_c4,
                prog_c6,
                prog_so,
            ]);
            return Err(e);
        }

        if let Err(e) = Self::attach_prog(cgroup_fd, prog_so, BPF_CGROUP_SOCK_OPS) {
            let _ = Self::detach_prog(cgroup_fd, prog_c4, BPF_CGROUP_INET4_CONNECT);
            let _ = Self::detach_prog(cgroup_fd, prog_c6, BPF_CGROUP_INET6_CONNECT);
            Self::cleanup_fds(&[
                cfg_map_fd,
                cookie_dst_map_fd,
                tuple_dst_map_fd,
                prog_c4,
                prog_c6,
                prog_so,
            ]);
            return Err(e);
        }

        // 保持 cgroup_file 打开
        std::mem::forget(cgroup_file);

        info!(
            "eBPF transparent proxy attached to {:?} \
             (proxy_port={proxy_port}, gid={proxy_gid}, server={server_addr}:{server_port}, pid={proxy_pid})",
            cgroup_path
        );

        Ok(Self {
            cgroup_fd,
            prog_c4,
            prog_c6,
            prog_so,
            cfg_map_fd,
            cookie_dst_map_fd,
            tuple_dst_map_fd,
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
            return Err(io::Error::last_os_error());
        }
        Ok(())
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

        Self::cleanup_fds(&[
            self.cgroup_fd,
            self.prog_c4,
            self.prog_c6,
            self.prog_so,
            self.cfg_map_fd,
            self.cookie_dst_map_fd,
            self.tuple_dst_map_fd,
        ]);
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
}
