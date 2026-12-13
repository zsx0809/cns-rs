//! 手写的 `BPF_PROG_ATTACH` / `BPF_PROG_DETACH` / `BPF_PROG_QUERY` 封装。
//!
//! # 为什么不直接用 aya 的 `attach()`
//!
//! aya 在 `KernelVersion::at_least(5, 7, 0)` 时走 `bpf_link_create`。这条路在
//! 普通 Linux 上没问题，但 **Android GKI 6.1 上对 cgroup sock_addr 一律 EPERM**
//! —— 实测（U53 项目同款内核）：
//!
//! ```text
//! bpf_link_create(prog_fd, LinkTarget::Fd(cgroup_fd), BPF_CGROUP_INET4_CONNECT)
//!   → EPERM
//! ```
//!
//! 连 verifier 日志都不给。所以必须退回老的 `BPF_PROG_ATTACH` 命令字。
//!
//! # `flags=0` 是替换语义，不是叠加
//!
//! Android 开机后 netd 已经用 `flags=0` 占住了这三个槽位。我们再挂 `flags=0`
//! 时内核会把它的程序摘掉换成我们的 —— 这正是我们要的效果（顶掉 netd）。
//!
//! 反过来用 `BPF_F_ALLOW_MULTI` 会失败：槽位上已有「独占」程序时，内核
//! 拒绝挂 MULTI 程序（两种 flag 不兼容，内核不给合并），返回 EPERM。

use std::io;

/// `SYS_BPF` 的 syscall 号。
///
/// 【arm64 是 280，不是 321】—— 这里踩过一次，实机报 `ENOSYS`（os error 38）：
///
/// ```text
/// Error: failed to initialize eBPF mode: 挂载 connect4 失败：Function not implemented (os error 38)
/// ```
///
/// 各架构的 `__NR_bpf` 不同：
///   · arm64 / aarch64: 280
///   · x86_64:          321
///
/// 本项目的目标平台只有 aarch64（Android），所以用 `cfg` 分开写，
/// 不用「统一 321」这种一厢情愿的常量。
#[cfg(target_arch = "aarch64")]
pub const SYS_BPF: libc::c_long = 280;
#[cfg(not(target_arch = "aarch64"))]
pub const SYS_BPF: libc::c_long = 321;

// BPF syscall 命令字
pub const BPF_MAP_LOOKUP_ELEM: libc::c_int = 1;
pub const BPF_MAP_UPDATE_ELEM: libc::c_int = 2;
pub const BPF_MAP_DELETE_ELEM: libc::c_int = 3;
pub const BPF_PROG_ATTACH: libc::c_int = 8;
pub const BPF_PROG_DETACH: libc::c_int = 9;
pub const BPF_PROG_QUERY: libc::c_int = 16;

// cgroup attach_type（`include/uapi/linux/bpf.h` 的 `enum bpf_attach_type`）
//
// 索引自 **BPF_CGROUP_INET_INGRESS = 0** 起算。踩过的坑：曾按「从 1 起数」
// 写成 13/14，结果实际指到别的类型，报 EINVAL 且没有 verifier 日志。
//
// 【UDP 的六个值必须照 `include/uapi/linux/bpf.h` 逐个核对，不能推算】
// 这个枚举中间夹着一堆无关类型（`BPF_LIRC_MODE2`、`BPF_FLOW_DISSECTOR`、
// `BPF_CGROUP_SYSCTL`、`BPF_TRACE_*` 等），序号完全不连续：
//
// ```text
//  3  BPF_CGROUP_SOCK_OPS
// 10  BPF_CGROUP_INET4_CONNECT
// 11  BPF_CGROUP_INET6_CONNECT
// 12  BPF_CGROUP_INET4_POST_BIND      ← 不是 UDP！
// 13  BPF_CGROUP_INET6_POST_BIND      ← 不是 UDP！
// 14  BPF_CGROUP_UDP4_SENDMSG
// 15  BPF_CGROUP_UDP6_SENDMSG
// 16  BPF_LIRC_MODE2
// 17  BPF_FLOW_DISSECTOR
// 18  BPF_CGROUP_SYSCTL
// 19  BPF_CGROUP_UDP4_RECVMSG
// 20  BPF_CGROUP_UDP6_RECVMSG
// 29  BPF_CGROUP_INET4_GETPEERNAME
// 30  BPF_CGROUP_INET6_GETPEERNAME
// ```
//
// 写错的表现是 attach 直接 `EINVAL (os error 22)`，且**没有 verifier 日志** ——
// 因为程序根本没被送到验证器，是 attach type 被内核拒了。
pub const BPF_CGROUP_SOCK_OPS: u32 = 3;
pub const BPF_CGROUP_INET4_CONNECT: u32 = 10;
pub const BPF_CGROUP_INET6_CONNECT: u32 = 11;
/// `BPF_CGROUP_UDP4_SENDMSG` —— App 发 UDP 时触发。
///
/// 【对 connected UDP 可能不触发】内核 `net/ipv4/udp.c` 里那条路径带
/// `&& !connected`。Android 的 DNS resolver 与 QUIC 全是先 `connect()`
/// 再 `send()`，所以这个钩子经常一次都不响 —— 真正的改写点必须放在
/// `connect4` 里，这个钩子只负责复用 token。
pub const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
pub const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;
/// `BPF_CGROUP_UDP4_RECVMSG` —— 收 UDP 时触发，回包还原的兜底。
pub const BPF_CGROUP_UDP4_RECVMSG: u32 = 19;
pub const BPF_CGROUP_UDP6_RECVMSG: u32 = 20;
/// `BPF_CGROUP_INET4_GETPEERNAME` / `INET6_GETPEERNAME` —— connected
/// UDP socket 的 `getpeername()`，要把 token 还原成原始目标。
pub const BPF_CGROUP_INET4_GETPEERNAME: u32 = 29;
pub const BPF_CGROUP_INET6_GETPEERNAME: u32 = 30;

/// `bpf_attr` 里 `{target_fd, attach_bpf_fd, attach_type, attach_flags}`
/// 这一段。四个字段都是 u32，共 16 字节。
#[repr(C)]
#[derive(Default)]
struct AttrAttach {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
}

/// `bpf_attr` 里 `{target_fd, attach_type, query_flags, attach_flags, ...}`。
///
/// 只用前 16 字节：`prog_ids` / `prog_cnt` 置空时，内核只回填 `prog_cnt`。
#[repr(C)]
#[derive(Default)]
struct AttrQuery {
    target_fd: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    prog_ids: u64,
    prog_cnt: u32,
    _pad: u32,
}

/// 发 `BPF_PROG_ATTACH`。
///
/// `flags = 0` 表示独占挂载（替换语义）；`BPF_F_ALLOW_MULTI = 2` 表示叠加。
/// 见模块注释 —— 本程序只用 0。
pub fn attach(target_fd: libc::c_int, prog_fd: libc::c_int, attach_type: u32, flags: u32) -> io::Result<()> {
    let attr = AttrAttach {
        target_fd: target_fd as u32,
        attach_bpf_fd: prog_fd as u32,
        attach_type,
        attach_flags: flags,
    };

    // SAFETY: `attr` 是 `#[repr(C)]` 且字段布局与内核 `bpf_attr` 的
    // `BPF_PROG_ATTACH` 分支完全一致（4 × u32 = 16 字节）。
    let ret = unsafe {
        libc::syscall(
            SYS_BPF,
            BPF_PROG_ATTACH,
            &attr as *const AttrAttach as *const libc::c_void,
            std::mem::size_of::<AttrAttach>(),
        )
    };

    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 发 `BPF_PROG_DETACH`。
///
/// 带 `attach_bpf_fd` 时只摘这一个程序，不影响同 cgroup 上其它 attach_type
/// 的程序。
pub fn detach(target_fd: libc::c_int, prog_fd: libc::c_int, attach_type: u32) -> io::Result<()> {
    let attr = AttrAttach {
        target_fd: target_fd as u32,
        attach_bpf_fd: prog_fd as u32,
        attach_type,
        attach_flags: 0,
    };

    // SAFETY: 同 `attach`。
    let ret = unsafe {
        libc::syscall(
            SYS_BPF,
            BPF_PROG_DETACH,
            &attr as *const AttrAttach as *const libc::c_void,
            std::mem::size_of::<AttrAttach>(),
        )
    };

    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 回读某个 cgroup + attach_type 上真正挂着的程序 id 列表。
///
/// # 为什么必须回读
///
/// `BPF_PROG_ATTACH` 返回 0 **不代表**内核里真的有程序：netd 会在网络切换
/// 时重配 cgroup，把我们的挂载冲掉。不回读的话，症状是「启动日志显示挂载成功，
/// 但流量完全没进隧道」。
///
/// 返回 `None` 表示查询本身失败（如内核不支持该 attach_type），调用方应
/// 视作「无法确认」而不是「确认失败」。
pub fn query_attached(target_fd: libc::c_int, attach_type: u32) -> Option<Vec<u32>> {
    // 先查数量
    let mut attr = AttrQuery {
        target_fd: target_fd as u32,
        attach_type,
        ..Default::default()
    };

    // SAFETY: `attr` 布局与 `bpf_attr` 的 `BPF_PROG_QUERY` 分支一致。
    let ret = unsafe {
        libc::syscall(
            SYS_BPF,
            BPF_PROG_QUERY,
            &mut attr as *mut AttrQuery as *mut libc::c_void,
            std::mem::size_of::<AttrQuery>(),
        )
    };
    if ret != 0 {
        return None;
    }

    let count = attr.prog_cnt as usize;
    if count == 0 {
        return Some(Vec::new());
    }

    // 再查 id 列表
    let mut ids = vec![0u32; count];
    let mut attr = AttrQuery {
        target_fd: target_fd as u32,
        attach_type,
        prog_ids: ids.as_mut_ptr() as u64,
        prog_cnt: count as u32,
        ..Default::default()
    };

    // SAFETY: `ids` 至少 `count` 个元素；`attr.prog_ids` 指向它。
    let ret = unsafe {
        libc::syscall(
            SYS_BPF,
            BPF_PROG_QUERY,
            &mut attr as *mut AttrQuery as *mut libc::c_void,
            std::mem::size_of::<AttrQuery>(),
        )
    };
    if ret != 0 {
        return None;
    }

    ids.truncate(attr.prog_cnt as usize);
    Some(ids)
}

/// `attach_type` 的人类可读名字（日志与状态文件用）。
pub fn attach_label(attach_type: u32) -> &'static str {
    match attach_type {
        BPF_CGROUP_INET4_CONNECT => "connect4",
        BPF_CGROUP_INET6_CONNECT => "connect6",
        BPF_CGROUP_SOCK_OPS => "sockops",
        BPF_CGROUP_UDP4_SENDMSG => "udp4_sendmsg",
        BPF_CGROUP_UDP6_SENDMSG => "udp6_sendmsg",
        BPF_CGROUP_UDP4_RECVMSG => "udp4_recvmsg",
        BPF_CGROUP_UDP6_RECVMSG => "udp6_recvmsg",
        BPF_CGROUP_INET4_GETPEERNAME => "getpeername4",
        BPF_CGROUP_INET6_GETPEERNAME => "getpeername6",
        _ => "unknown",
    }
}

/// `bpf_attr` 里 `{map_fd, key, value_or_next_key, flags}` 这一段。
///
/// 32 位对齐：`map_fd: u32` + `pad0: u32` + 两个 u64 = 24 字节。
#[repr(C)]
struct AttrMapOp {
    map_fd: u32,
    pad0: u32,
    key: u64,
    value_or_next_key: u64,
    flags: u64,
}

/// 读 map 里的一个元素，写到 `out`。
///
/// `out` 必须与 map 的 value 大小完全一致 —— 内核按 map 的 value_size
/// 拷贝，缓冲区小了就是栈溢出，大了则是读到未初始化内存。
pub fn map_lookup<K, V>(map_fd: libc::c_int, key: &K, out: &mut V) -> io::Result<()> {
    let attr = AttrMapOp {
        map_fd: map_fd as u32,
        pad0: 0,
        key: key as *const K as u64,
        value_or_next_key: out as *mut V as u64,
        flags: 0,
    };

    // SAFETY: `key` 与 `out` 都是有效栈变量，调用期间存活；`attr` 布局与内核
    // `bpf_attr` 的 `BPF_MAP_LOOKUP_ELEM` 分支一致。
    let ret = unsafe {
        libc::syscall(
            SYS_BPF,
            BPF_MAP_LOOKUP_ELEM,
            &attr as *const AttrMapOp as *const libc::c_void,
            std::mem::size_of::<AttrMapOp>(),
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 从 map 里删一个元素。
///
/// 失败通常是 ENOENT（本来就没有），调用方一般忽略。
pub fn map_delete<K>(map_fd: libc::c_int, key: &K) -> io::Result<()> {
    let attr = AttrMapOp {
        map_fd: map_fd as u32,
        pad0: 0,
        key: key as *const K as u64,
        value_or_next_key: 0,
        flags: 0,
    };

    // SAFETY: 同 `map_lookup`。
    let ret = unsafe {
        libc::syscall(
            SYS_BPF,
            BPF_MAP_DELETE_ELEM,
            &attr as *const AttrMapOp as *const libc::c_void,
            std::mem::size_of::<AttrMapOp>(),
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attr_sizes() {
        // 内核 `bpf_attr` 的这两个分支都是 4 × u32 = 16 字节
        assert_eq!(std::mem::size_of::<AttrAttach>(), 16);
        assert_eq!(std::mem::align_of::<AttrAttach>(), 4);
    }

    #[test]
    fn attach_type_constants() {
        // 钉住取值：写错就是 EINVAL 且没有 verifier 日志
        assert_eq!(BPF_CGROUP_SOCK_OPS, 3);
        assert_eq!(BPF_CGROUP_INET4_CONNECT, 10);
        assert_eq!(BPF_CGROUP_INET6_CONNECT, 11);
        // UDP 六个值照 linux/bpf.h 逐个核对，序号完全不连续
        assert_eq!(BPF_CGROUP_UDP4_SENDMSG, 14);
        assert_eq!(BPF_CGROUP_UDP6_SENDMSG, 15);
        assert_eq!(BPF_CGROUP_UDP4_RECVMSG, 19);
        assert_eq!(BPF_CGROUP_UDP6_RECVMSG, 20);
        assert_eq!(BPF_CGROUP_INET4_GETPEERNAME, 29);
        assert_eq!(BPF_CGROUP_INET6_GETPEERNAME, 30);
    }

    /// 回归：syscall 号必须按架构分开。写错就是 ENOSYS，而错误信息
    /// 「Function not implemented」完全指不到 syscall 号。
    #[test]
    fn syscall_number() {
        #[cfg(target_arch = "aarch64")]
        assert_eq!(SYS_BPF, 280, "aarch64 的 __NR_bpf 是 280");
        #[cfg(not(target_arch = "aarch64"))]
        assert_eq!(SYS_BPF, 321, "x86_64 的 __NR_bpf 是 321");
    }

    #[test]
    fn labels_roundtrip() {
        assert_eq!(attach_label(BPF_CGROUP_INET4_CONNECT), "connect4");
        assert_eq!(attach_label(BPF_CGROUP_INET6_CONNECT), "connect6");
        assert_eq!(attach_label(BPF_CGROUP_SOCK_OPS), "sockops");
        assert_eq!(attach_label(999), "unknown");
    }
}
