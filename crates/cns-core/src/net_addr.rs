//! 地址/端点解析的统一入口。
//!
//! 存在的理由有三条，每一条都是实测踩出来的：
//!
//! 1. **curl 与 getaddrinfo 对「裸 IPv6 + 端口」的宽容度不同。**
//!    Rust 的 `ToSocketAddrs` 走系统 `getaddrinfo`，`2a0c:…::12c:13872` 能被它猜出来；
//!    而 curl 严格按 RFC 3986 解析 URL，同一个串直接 `exit 3 / URL rejected`，
//!    于是模块的连通性检测把「脚本拼装 URL 的 bug」报成「服务端不可达」。
//!    结论：凡是要进 URL 的地址，**必须**先加方括号，绝不指望对端宽容。
//!
//! 2. **`getaddrinfo` 不认「完整 8 段、无端口」的裸 IPv6。**
//!    `2001:db8:0:1:2:3:4:5` 作为 `cns_server`（端口走默认）在 shell 侧能补成
//!    `:1254`，在 Rust 侧却 `Name or service not known`。同一个配置文件、两种命运，
//!    这是最难查的那类不一致。这里显式补默认端口，让两边行为对齐。
//!
//! 3. **歧义必须消歧，而不是留给运气。**
//!    `a:b:c:d` 这种四段短 IPv6 + 数字尾巴，语法上既像地址又像地址:端口。
//!    判定规则：末段若 >4 个十六进制字符，它**不可能**是 IPv6 分组（分组上限 4 位），
//!    必然是端口；反之若整串是合法 IPv6，则按纯地址解释并补默认端口。
//!    需要「完整 8 段地址 + 自定义端口」时，唯一正确写法是方括号。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// 配置里没写端口时使用的 CNS 服务端默认端口。
pub const DEFAULT_CNS_PORT: u16 = 1254;

/// 归一化后的端点，`host` 永不含方括号（便于喂 `iptables -d` / 日志对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// 字面 IP 或域名，**不含方括号、不含 zone id**
    pub host: String,
    pub port: u16,
    /// 字面 IPv6 地址
    pub is_ipv6: bool,
}

impl Endpoint {
    /// 展示/拼接形式：IPv6 自动带方括号。
    /// 任何进 URL 的 host 都应走这里，不要手写 `format!("{host}:{port}")`。
    pub fn display(&self) -> String {
        if self.is_ipv6 {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// 拼 URL（IPv6 加方括号）。`scheme` 例："http"。
    pub fn to_url(&self, scheme: &str) -> String {
        format!("{scheme}://{}/", self.display())
    }
}

/// 是否为字面 IPv4（严格：四段、每段 0-255、不允许前导零）。
pub fn is_ipv4_literal(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}

/// 是否为字面 IPv6（不含方括号；允许内嵌末段 IPv4，**不允许** zone id）。
pub fn is_ipv6_literal(s: &str) -> bool {
    s.parse::<std::net::Ipv6Addr>().is_ok()
}

/// 去掉 `%wlan0` 之类的 zone id。
///
/// 这里刻意**不**做宽容：链路本地地址的 zone id 对「连出去的服务端」毫无意义
/// （从手机去连 `fe80::1%wlan0` 基本不可能是用户本意），静默剥离只会把配错
/// 的地址变成另一条规则。因此两侧实现（shell 与 Rust）一律显式拒绝。
fn reject_zone(spec: &str) -> Result<(), String> {
    if spec.contains('%') {
        return Err(format!(
            "不支持 zone id（%…）: {spec}。链路本地地址无法作为公网服务端，\
             请填全局地址，例如 [2001:db8::1]:13872"
        ));
    }
    Ok(())
}

/// 解析配置里的 `cns_server` / 监听项 / 上游项。
///
/// 接受的全部写法：
/// * `1.2.3.4:1254`、`1.2.3.4`
/// * `example.com:443`、`example.com`
/// * `[2a0c::12c]:13872`、`[2a0c::12c]`（推荐）
/// * `2a0c::12c:13872`（裸 IPv6+端口，宽容支持）
/// * `2001:db8:0:1:2:3:4:5`（完整 8 段，补默认端口）
/// * `fe80::1%wlan0:1254`（zone id 自动剥离）
/// * `:1254` / `*:1254`（仅端口，host 为空——监听场景）
///
/// 错误信息必须具体：配置错是现场最常见的故障源，`invalid address` 这种话帮不了任何人。
pub fn parse_endpoint(spec: &str, default_port: u16) -> Result<Endpoint, String> {
    let raw = spec.trim();
    if raw.is_empty() {
        return Err("地址为空".to_string());
    }
    // 容忍误填的 scheme 与路径
    let mut s = raw;
    if let Some(pos) = s.find("://") {
        s = &s[pos + 3..];
    }
    if let Some(pos) = s.find('/') {
        s = &s[..pos];
    }
    reject_zone(s)?;

    // ---- 方括号形式 ----
    if s.starts_with('[') {
        let end = s.find(']').ok_or_else(|| format!("方括号不成对: {spec}"))?;
        let host = s[1..end].to_string();
        if host.is_empty() {
            return Err(format!("方括号内主机为空: {spec}"));
        }
        let rest = &s[end + 1..];
        let port = match rest {
            "" => default_port,
            other => {
                let p = other
                    .strip_prefix(':')
                    .ok_or_else(|| format!("方括号后必须是 :端口，实际是 {other}"))?;
                parse_port(p, spec)?
            }
        };
        // 括号里也可能是 IPv4（[1.2.3.4]:443 合法）
        let v6 = is_ipv6_literal(&host);
        if !v6 && !is_ipv4_literal(&host) && !is_domain(&host) {
            return Err(format!("方括号内不是合法地址: {host}"));
        }
        return Ok(Endpoint { host, port, is_ipv6: v6 });
    }
    if s.contains(']') {
        return Err(format!("方括号不成对: {spec}"));
    }

    // 分支顺序即优先级，写错就会串场景（实测踩过）：
    //   方括号 > 纯 IPv6 > 纯 IPv4/域名 > 裸 IPv6(+端口) > 单冒号(host:port / :port)
    // `:1254` 这种「只有端口」必须放到最后，否则 `::1:13899` 会被它抢走。

    // ---- 整串就是纯 IPv6（无端口）----
    if is_ipv6_literal(s) {
        return Ok(Endpoint { host: s.to_string(), port: default_port, is_ipv6: true });
    }

    // ---- 整串就是纯 IPv4 / 域名（无冒号）----
    if !s.contains(':') {
        let host = s.to_string();
        if !is_ipv4_literal(&host) && !is_domain(&host) {
            return Err(format!("既不是 IP 也不是合法域名: {host}"));
        }
        return Ok(Endpoint { host, port: default_port, is_ipv6: false });
    }

    // ---- 含冒号：裸 IPv6（可能带端口）----
    // 能走到这里，说明整串**不是**合法 IPv6（分支已在上一步排除）。
    if s.matches(':').count() >= 2 {
        let (head, tail) = s.rsplit_once(':').expect("含冒号");
        let tail_numeric = !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit());
        if tail_numeric && is_ipv6_literal(head) {
            return Ok(Endpoint {
                host: head.to_string(),
                port: parse_port(tail, spec)?,
                is_ipv6: true,
            });
        }
        return Err(format!(
            "无法解析裸 IPv6: {spec}。IPv6 与端口同时出现时必须用方括号，\
             例如 [{head}]:{tail}"
        ));
    }

    // ---- 恰好一个冒号：IPv4:端口 / 域名:端口 / 仅端口(:1254) ----
    let (host, port_s) = s.rsplit_once(':').expect("colon_count==1");
    let port = parse_port(port_s, spec)?;
    // 「只有端口」是服务端/客户端监听项的合法写法（`:1254`、`*:1254`），
    // 放在这里而不是开头，正是为了让 `::1:13899` 先被纯 IPv6/裸 IPv6 分支接住。
    if host.is_empty() || host == "*" {
        return Ok(Endpoint { host: String::new(), port, is_ipv6: false });
    }
    if is_ipv4_literal(host) {
        return Ok(Endpoint { host: host.to_string(), port, is_ipv6: false });
    }
    if !is_domain(host) {
        return Err(format!("主机部分非法: {host}"));
    }
    Ok(Endpoint { host: host.to_string(), port, is_ipv6: false })
}

fn parse_port(p: &str, spec: &str) -> Result<u16, String> {
    if p.is_empty() {
        return Err(format!("端口为空: {spec}"));
    }
    if !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("端口含非数字字符: {p}（来自 {spec}）"));
    }
    if p.len() > 1 && p.starts_with('0') {
        return Err(format!("端口不允许前导零: {p}（来自 {spec}）"));
    }
    let v: u32 = p.parse().map_err(|_| format!("端口越界: {p}（来自 {spec}）"))?;
    if v == 0 {
        return Err(format!("端口不能为 0: {spec}"));
    }
    if v > 65535 {
        return Err(format!("端口越界（>65535）: {p}（来自 {spec}）"));
    }
    Ok(v as u16)
}

/// 极宽松的域名校验（够用来挡住空格/斜杠/方括号这类误填）。
///
/// `pub(crate)` 是给 `sniff` 用的：嗅探到的 SNI / Host 来自**不可信的对端字节流**，
/// 会被拼进 `CONNECT {host} HTTP/1.1` 这类明文请求行。这条校验正好挡住空格、CRLF、
/// 冒号、斜杠 —— 也就是请求行注入需要的全部字符。
pub(crate) fn is_domain(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 2 || b.len() > 253 {
        return false;
    }
    if !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

/// 归一化任意地址写法为 `SocketAddr` 可解析的串（IPv6 补方括号、补默认端口）。
///
/// 用途：把用户写的 `2a0c::1:13872` / `223.5.5.5` 变成 `[2a0c::1]:13872` / `223.5.5.5:53`，
/// 这样 `parse::<SocketAddr>()` 与 `lookup_host()` 都稳定命中。
pub fn normalize_socket_str(spec: &str, default_port: u16) -> Result<String, String> {
    Ok(parse_endpoint(spec, default_port)?.display())
}

/// 把 IPv4-mapped IPv6 地址（`::ffff:a.b.c.d`）还原为纯 IPv4。
///
/// 为什么放在 net_addr 而不是 protocol：这是**地址规范化**，不是协议编解码。
/// 放在叶子模块里，`net_addr` 就不必反向依赖 `protocol` —— 否则
/// `scripts/addr_parity.sh` 那种「把 net_addr.rs 单独编成 harness」的隔离测试
/// 会直接编不过（真实踩过）。`protocol::udp_frame` 反过来 re-export 它。
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = ip {
        let o = v6.octets();
        if o[..10] == [0u8; 10] && o[10..12] == [0xff, 0xff] {
            return IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
        }
    }
    ip
}

/// `SocketAddr` 版本的 [`canonicalize_ip`]（端口原样保留）。
pub fn canonicalize_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonicalize_ip(addr.ip()), addr.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(spec: &str, host: &str, port: u16, v6: bool) {
        let ep = parse_endpoint(spec, DEFAULT_CNS_PORT)
            .unwrap_or_else(|e| panic!("{spec} 应解析成功，实际报错: {e}"));
        assert_eq!(ep.host, host, "{spec} host");
        assert_eq!(ep.port, port, "{spec} port");
        assert_eq!(ep.is_ipv6, v6, "{spec} 族判定");
    }

    fn bad(spec: &str) {
        assert!(parse_endpoint(spec, DEFAULT_CNS_PORT).is_err(), "{spec} 应该报错");
    }

    #[test]
    fn parses_ipv4_and_domain() {
        ok("1.2.3.4:1254", "1.2.3.4", 1254, false);
        ok("1.2.3.4", "1.2.3.4", DEFAULT_CNS_PORT, false);
        ok("example.com:443", "example.com", 443, false);
        ok("example.com", "example.com", DEFAULT_CNS_PORT, false);
        ok("[1.2.3.4]:8080", "1.2.3.4", 8080, false);
        assert!(is_ipv4_literal("10.0.0.200"));
        assert!(!is_ipv4_literal("1.2.3"));
        assert!(!is_ipv4_literal("300.1.1.1"));
        // 域名含点，绝不能被当成字面 IP
        assert!(!is_ipv4_literal("example.com"));
        assert!(!is_ipv4_literal("01.2.3.4"));
    }

    #[test]
    fn parses_bracketed_ipv6() {
        ok("[2001:db8::1]:13872", "2001:db8::1", 13872, true);
        ok("[2001:db8::1]", "2001:db8::1", DEFAULT_CNS_PORT, true);
        ok("[::1]:13899", "::1", 13899, true);
        ok("http://[2a0c::12c]:13872/", "2a0c::12c", 13872, true);
    }

    /// 回归：用户的原始写法。shell 与 Rust 必须给出同一个结果。
    #[test]
    fn parses_bare_ipv6_with_port() {
        ok("2001:db8::1:13872", "2001:db8::1", 13872, true);
        ok("::1:13899", "::1", 13899, true);
    }

    /// 回归：完整 8 段裸地址。getaddrinfo 会拒绝它，这里必须补默认端口。
    #[test]
    fn full_eight_group_ipv6_gets_default_port() {
        ok("2001:db8:0:1:2:3:4:5", "2001:db8:0:1:2:3:4:5", DEFAULT_CNS_PORT, true);
        assert_eq!(
            normalize_socket_str("2001:db8:0:1:2:3:4:5", DEFAULT_CNS_PORT).unwrap(),
            "[2001:db8:0:1:2:3:4:5]:1254"
        );
    }

    /// zone id 一律显式拒绝（shell 侧同规则）：静默 `fe80::1%wlan0` → `fe80::1`
    /// 会把一个连不上的地址变成一条看起来正确的放行规则，比直接报错更难查。
    #[test]
    fn rejects_zone_id() {
        bad("fe80::1%wlan0:1254");
        bad("[fe80::1%eth0]:8080");
        bad("fe80::1%wlan0");
    }

    #[test]
    fn rejects_malformed() {
        bad("");
        bad("1.2.3.4:0");
        bad("1.2.3.4:abc");
        bad("1.2.3.4:");
        bad("1.2.3.4:99999");
        bad("1.2.3.4:00123");
        bad("[2a0c::12c");
        bad("2a0c::12c]");
        bad("1.2.3.4:1254:77");
        bad("not a host:1254");
        bad("..:1254");
    }

    /// 这是最初那个 bug 的守门测试：URL 里 IPv6 必须带方括号。
    #[test]
    fn ipv6_url_always_bracketed() {
        let ep = parse_endpoint("2001:db8::1:13872", DEFAULT_CNS_PORT).unwrap();
        assert_eq!(ep.to_url("http"), "http://[2001:db8::1]:13872/");
        assert_eq!(
            parse_endpoint("1.2.3.4:1254", DEFAULT_CNS_PORT).unwrap().to_url("http"),
            "http://1.2.3.4:1254/"
        );
        assert_eq!(
            parse_endpoint("example.com:80", DEFAULT_CNS_PORT).unwrap().to_url("http"),
            "http://example.com:80/"
        );
    }

    #[test]
    fn port_only_for_listen() {
        ok(":1254", "", 1254, false);
        ok("*:1254", "", 1254, false);
    }

    #[test]
    fn dns_upstream_normalizes() {
        // 裸 IPv4 补 53
        assert_eq!(normalize_socket_str("223.5.5.5", 53).unwrap(), "223.5.5.5:53");
        // 裸 IPv6 补 53 且带括号
        assert_eq!(normalize_socket_str("2400:3200::1", 53).unwrap(), "[2400:3200::1]:53");
        // 歧义警示：`2400:3200::1:53` 语法上就是一个合法 IPv6（= 2400:3200:0:0:0:1:53），
        // 所以它被当作**纯地址**并补默认端口 53，而不是「2400:3200::1 的 53 端口」。
        // 想表达后者只有一种正确写法：方括号。shell 侧同规则，差分测试已锁死。
        assert_eq!(normalize_socket_str("2400:3200::1:53", 53).unwrap(), "[2400:3200::1:53]:53");
        assert_eq!(normalize_socket_str("[2400:3200::1]:53", 53).unwrap(), "[2400:3200::1]:53");
    }
}
