//! cns-client 侧的 eBPF 接入层。
//!
//! # 这里为什么只剩薄封装
//!
//! 真正的加载逻辑在 `cns-ebpf` crate 里（aya 加载器 + 手写 cgroup attach）。
//! 本模块只做三件事：
//!
//! 1. 把 `OrigDst`（内核侧的裸布局）转成 `SocketAddr`（用户态语义）；
//! 2. 重新导出 `EbpfManager`，让 `cns-client` 的调用方不必依赖 `cns-ebpf`；
//! 3. 提供 `lookup_orig_dst` 的兼容签名。
//!
//! # 为什么 `OrigDst` 不能直接用 `SocketAddr`
//!
//! `OrigDst` 是 `#[repr(C)]` 的 20 字节裸布局，与内核共享。它没有 `SocketAddr`
//! 的 `is_ipv6` 之类语义，也不能直接喂给 `TcpStream::connect`。转换必须在
//! 这一层做，且**只做一次** —— 两边各自转换迟早会出现「一边归一了 v4-mapped、
//! 另一边没有」这种不一致。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub use cns_ebpf::{EbpfError, EbpfManager};

use cns_ebpf_common::OrigDst;

/// 把内核侧 `OrigDst` 转成用户态 `SocketAddr`。
///
/// # 为什么 v4-mapped 要归一
///
/// 双栈 socket 连 v4 目标时，`connect6` 记下的 `OrigDst` 是 family=10、
/// 地址为 `::ffff:a.b.c.d`。如果原样转成 `SocketAddr::V6`，后续
/// `parse_endpoint` / 白名单匹配都会按 v6 处理，而实际业务目标是 v4 ——
/// 表现为「日志里目标地址带 `::ffff:` 前缀，且直连白名单不命中」。
pub fn orig_dst_to_socket_addr(dst: &OrigDst) -> io::Result<SocketAddr> {
    let port = u16::from_be(dst.port);
    match dst.family {
        2 => {
            let ip = Ipv4Addr::new(dst.ip_raw[0], dst.ip_raw[1], dst.ip_raw[2], dst.ip_raw[3]);
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        10 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&dst.ip_raw);
            let v6 = Ipv6Addr::from(o);
            // v4-mapped 归一成 V4，与 `net_addr::canonicalize_ip` 保持一致
            match v6.to_ipv4_mapped() {
                Some(v4) => Ok(SocketAddr::new(IpAddr::V4(v4), port)),
                None => Ok(SocketAddr::new(IpAddr::V6(v6), port)),
            }
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("OrigDst 的 family 非法：{other}（期望 2 或 10）"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_v4() {
        let dst = OrigDst::from_v4(u32::from_ne_bytes([1, 2, 3, 4]), 443u16.to_be());
        let sa = orig_dst_to_socket_addr(&dst).unwrap();
        assert_eq!(sa, "1.2.3.4:443".parse().unwrap());
    }

    #[test]
    fn converts_v6() {
        let v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let o = v6.octets();
        let words = [
            u32::from_ne_bytes([o[0], o[1], o[2], o[3]]),
            u32::from_ne_bytes([o[4], o[5], o[6], o[7]]),
            u32::from_ne_bytes([o[8], o[9], o[10], o[11]]),
            u32::from_ne_bytes([o[12], o[13], o[14], o[15]]),
        ];
        let dst = OrigDst::from_v6(words, 80u16.to_be());
        let sa = orig_dst_to_socket_addr(&dst).unwrap();
        assert_eq!(sa, "[2001:db8::1]:80".parse().unwrap());
    }

    /// 回归：v4-mapped 必须归一成 V4，否则白名单匹配与日志都会错。
    #[test]
    fn normalizes_v4_mapped() {
        let v6: Ipv6Addr = "::ffff:1.2.3.4".parse().unwrap();
        let o = v6.octets();
        let words = [
            u32::from_ne_bytes([o[0], o[1], o[2], o[3]]),
            u32::from_ne_bytes([o[4], o[5], o[6], o[7]]),
            u32::from_ne_bytes([o[8], o[9], o[10], o[11]]),
            u32::from_ne_bytes([o[12], o[13], o[14], o[15]]),
        ];
        let dst = OrigDst::from_v6(words, 443u16.to_be());
        let sa = orig_dst_to_socket_addr(&dst).unwrap();
        assert_eq!(sa, "1.2.3.4:443".parse().unwrap());
        assert!(sa.is_ipv4(), "v4-mapped 必须归一成 V4");
    }

    #[test]
    fn rejects_bad_family() {
        let dst = OrigDst {
            family: 99,
            port: 0,
            ip_raw: [0u8; 16],
        };
        assert!(orig_dst_to_socket_addr(&dst).is_err());
    }
}
