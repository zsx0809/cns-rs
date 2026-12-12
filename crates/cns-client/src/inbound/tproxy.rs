//! 透明代理入站：eBPF cgroup 拦截 + 原始目的地址还原。
//!
//! # 为什么这里没有 iptables REDIRECT / TPROXY 分支
//!
//! 旧实现同时支持三种 iptables 劫持（REDIRECT 的 `SO_ORIGINAL_DST`、TPROXY 的
//! `IP_TRANSPARENT` + 策略路由、以及两者混用的 AUTO），代价是：
//!
//! 1. **IPv6 基本不可用**。Android 内核普遍没有 `ip6table_nat`，`SO_ORIGINAL_DST`
//!    的 v6 版本因此永远取不到值；旧代码只能靠 `CNS_V6_OUT` 链把 v6 流量 0ms
//!    REJECT 掉，强迫双栈 App 回退 IPv4。V6-only 网络（部分联通/校园网）直接全断。
//! 2. **与 netd 抢 fwmark**。TPROXY 需要 `ip rule fwmark` + `ip route local 0/0`，
//!    而 Android 的 netd 自己就在用 fwmark 做多网卡选路，两者叠加出回包进
//!    PREROUTING 的死锁，表现为「开代理后 DNS 全挂但 ping 通」。
//! 3. **两套实现各写一半**。`allowApps` / `allowWifi` 只有 iptables 分支实现了，
//!    eBPF 分支完全没接 —— 同一个配置项在两种模式下语义不同，是反复踩坑的根源。
//!
//! 现在只剩一条路径：`cgroup/connect4` + `cgroup/connect6` 在内核里把目标改写为
//! `127.0.0.1:proxy_port`（或 `[::1]:proxy_port`），同时把「客户端四元组 → 真实目标」
//! 记进 BPF Map（`cookie_dst_map` 在 `sockops` 里转存到 `tuple_dst_map`）。用户态
//! accept 之后拿 `peer_addr()` 回查这张表就是原始目的地址。v4/v6 完全对称，不需要
//! 任何 iptables 规则，也不需要策略路由。
//!
//! 前端是否被劫持因此变成**唯一判据**：查不到 Map 条目就是「不是我们劫持的连接」，
//! 一律拒绝，绝不猜测、绝不回落 —— 猜测的代价是自连成环（把流量转发给自己），
//! 表现为 CPU 100% 且全站断网，比直接报错难查一百倍。

use std::io;
use std::net::SocketAddr;

/// 判断是否为本机自连回环。
///
/// `listen_port` 是本进程的透明代理监听端口。三种情况都算自连：
/// 目标是回环地址、目标是 `0.0.0.0`/`::` 通配地址、且端口正好是本进程在听的端口。
///
/// 注意「外部公网 IP + 端口恰好等于 listen_port」**不算**自连：那是一个真实存在的
/// 远端服务，只是端口号撞了。
#[inline]
fn is_loopback_self(addr: SocketAddr, listen_port: u16) -> bool {
    (addr.ip().is_loopback() || addr.ip().is_unspecified()) && addr.port() == listen_port
}

/// 取回被 eBPF 改写前的真实目标地址。
///
/// 这是入站链路上唯一的目标来源。没有它就无法知道 App 想连哪里 —— 因为内核
/// 已经把 `connect()` 的目标换成了 `127.0.0.1:proxy_port`，`peer_addr()` 只是
/// 发起连接的那个本地 App，`local_addr()` 是本进程的监听地址，两者都不含原目标。
///
/// 失败语义（全部返回 `ErrorKind::NotFound`，**不回落**）：
/// * `ebpf` 为 `None` —— 调用方没初始化 eBPF，这是启动期的装配错误；
/// * Map 里查不到 —— 这条连接不是被我们劫持的（例如 App 主动连 `127.0.0.1`
///   上的其它服务），必须拒绝而不是盲转；
/// * 查到的目标就是本进程监听端口 —— 潜在自连，拒绝。
pub fn get_original_dst_with_ebpf(
    stream: &tokio::net::TcpStream,
    listen_port: u16,
    ebpf: Option<&crate::ebpf::EbpfManager>,
) -> io::Result<SocketAddr> {
    let Some(mgr) = ebpf else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "eBPF manager not initialized; transparent proxying is unavailable",
        ));
    };

    let peer = stream.peer_addr()?;
    let dst = mgr.lookup_orig_dst(peer).map_err(|e| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("eBPF map lookup failed for peer {peer}: {e}"),
        )
    })?;
    let addr = crate::ebpf::orig_dst_to_socket_addr(&dst).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("eBPF map returned malformed OrigDst for peer {peer}: {e}"),
        )
    })?;

    if is_loopback_self(addr, listen_port) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("eBPF map returned own listen port {listen_port}"),
        ));
    }
    Ok(addr)
}

/// 切换进程 GID（配合 BPF 程序里的 GID 放行判据防回环）。
///
/// 必须同时降掉补充组，避免残留权限命中别的 owner 匹配规则（例如 dnsmasq 的
/// `--gid-owner`）。另外 GID 切换后**无法恢复**，所以要在建立任何监听 socket
/// **之后**、真正开始服务之前调用。
pub fn apply_process_gid(gid: u32) -> io::Result<()> {
    #[cfg(unix)]
    unsafe {
        let cur = libc::getgid();
        if cur == gid as libc::gid_t {
            return Ok(());
        }
        if libc::setgid(gid as libc::gid_t) != 0 {
            return Err(io::Error::last_os_error());
        }
        // 清空补充组，避免残留权限命中其它 owner 匹配规则。
        libc::setgroups(0, std::ptr::null::<libc::gid_t>());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gid_helper_is_call_safe() {
        #[cfg(unix)]
        unsafe {
            let my_gid = libc::getgid() as u32;
            let r = apply_process_gid(my_gid);
            assert!(r.is_ok());

            if libc::geteuid() == 0 {
                let r0 = apply_process_gid(0);
                assert!(r0.is_ok());
            }
        }
    }

    #[test]
    fn loopback_self_detection() {
        let listen_port = 7750;
        // 127.0.0.1:7750 是自连
        assert!(is_loopback_self("127.0.0.1:7750".parse().unwrap(), listen_port));
        // 0.0.0.0:7750 是自连
        assert!(is_loopback_self("0.0.0.0:7750".parse().unwrap(), listen_port));
        // [::1]:7750 是自连
        assert!(is_loopback_self("[::1]:7750".parse().unwrap(), listen_port));
        // [::]:7750 是自连
        assert!(is_loopback_self("[::]:7750".parse().unwrap(), listen_port));

        // 外部公网 IP：即使端口偶然等于 7750 也不算自连
        assert!(!is_loopback_self("1.2.3.4:7750".parse().unwrap(), listen_port));
        // 回环 IP 但端口不是 7750：算外部/其他服务
        assert!(!is_loopback_self("127.0.0.1:80".parse().unwrap(), listen_port));
    }

    /// 没有 eBPF manager 时必须拒绝，绝不能退化成「把 peer 当目标」盲转。
    #[tokio::test]
    async fn missing_ebpf_manager_is_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap();

        let err = get_original_dst_with_ebpf(&client, addr.port(), None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
