//! cns-rs · 流量首包嗅探模块（纯 Rust 零依赖）
//!
//! 职责：从入站 TCP 首包原始字节流中嗅探目标信息（TLS SNI 或 HTTP Host）。
//! 解决问题：当 Linux/Android 内核通过 REDIRECT 劫持连接后，套接字只能获取到目标 IP，
//! 缺少真实域名。对于 CDN/多域名共享 IP 节点，直连 IP 经常导致握手失败或无法访问。
//! 通过嗅探 TLS ClientHello 的 SNI 或 HTTP 的 Host，可以还原真实目标域名。

use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

/// 嗅探结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffResult {
    /// 嗅探到 TLS ClientHello 并提取出 SNI 域名
    Tls { sni: String },
    /// 嗅探到 HTTP 请求并提取出目标 Host
    Http { host: String, is_absolute_uri: bool },
    /// 未能嗅探出已知协议（纯二进制、非 HTTP/TLS 协议或首包长度不足）
    Unknown,
}

pub struct Sniffer;

impl Sniffer {
    /// 从原始字节切片中嗅探目标信息
    pub fn sniff(buf: &[u8]) -> SniffResult {
        if buf.is_empty() {
            return SniffResult::Unknown;
        }

        // 1. 优先尝试嗅探 TLS SNI
        if let Some(sni) = Self::sniff_tls_sni(buf) {
            return SniffResult::Tls { sni };
        }

        // 2. 尝试嗅探 HTTP Host
        if let Some((host, is_absolute_uri)) = Self::sniff_http_host(buf) {
            return SniffResult::Http {
                host,
                is_absolute_uri,
            };
        }

        SniffResult::Unknown
    }

    /// 嗅探结果的合法性校验。
    ///
    /// 校验放在这里而不是各分支内部：SNI 与 Host 是**两个独立入口**，只在其中一处
    /// 校验迟早会漏。嗅到的值会被拼进 `CONNECT {host} HTTP/1.1` 这类明文请求行，
    /// 而 `is_domain` 的字符集（字母数字 + `.`/`-`/`_`）恰好挡住了请求行注入
    /// 需要的全部字符：空格、CRLF、冒号、斜杠。IPv4 字面量由同一字符集天然覆盖。
    /// 纯 IPv6 字面量单独放行（`::1` 形态的 SNI 少见但合法）。
    fn accept_host(host: &str) -> Option<String> {
        let ok = crate::net_addr::is_domain(host) || crate::net_addr::is_ipv6_literal(host);
        ok.then(|| host.to_string())
    }

    /// HTTP 目标串的校验：白名单字符集，挡住请求行注入。
    ///
    /// 与 [`Self::accept_host`] 的分工：HTTP 的 Host 值可以合法地带端口
    /// （`example.com:8080`）或带方括号的 IPv6（`[::1]:8080`），所以这里比
    /// `is_domain` 多放行 `:` `[` `]`。形态判定与端口校验交给下游 `parse_endpoint`。
    ///
    /// 必须挡住的只有一件事：Host 里出现空格或 CRLF，就能把
    /// `CONNECT {host} HTTP/1.1` 拆成两条请求。`/` `\` 同理挡掉，避免拼出路径。
    fn accept_target(spec: &str) -> Option<String> {
        let ok = !spec.is_empty()
            && spec.len() <= 255
            && spec
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']'));
        ok.then(|| spec.to_string())
    }

    /// 解析 TLS ClientHello 并提取 Server Name Indication (SNI)
    pub fn sniff_tls_sni(buf: &[u8]) -> Option<String> {
        // TLS Record Header 至少 5 字节: [ContentType: 0x16][LegacyVersion: 0x03, 0x01/0x03][Length: 2B]
        if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 {
            return None;
        }

        let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        let mut pos = 5;
        if buf.len() < pos + record_len {
            return None;
        }

        // Handshake Header 至少 4 字节: [HandshakeType: 0x01 (ClientHello)][Length: 3B]
        if buf.len() <= pos || buf[pos] != 0x01 {
            return None;
        }
        pos += 4; // 跳过 HandshakeType(1) + Length(3)

        // ClientHello: [ClientVersion: 2B][Random: 32B]
        if buf.len() < pos + 34 {
            return None;
        }
        pos += 2; // 跳过 ClientVersion
        pos += 32; // 跳过 Random

        // Session ID: [SessionIDLen: 1B][SessionID: N]
        if buf.len() <= pos {
            return None;
        }
        let session_id_len = buf[pos] as usize;
        pos += 1 + session_id_len;

        // Cipher Suites: [CipherSuitesLen: 2B BE][CipherSuites: N]
        if buf.len() <= pos + 1 {
            return None;
        }
        let cipher_suites_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2 + cipher_suites_len;

        // Compression Methods: [CompMethodsLen: 1B][CompMethods: N]
        if buf.len() <= pos {
            return None;
        }
        let comp_len = buf[pos] as usize;
        pos += 1 + comp_len;

        // Extensions: [ExtensionsLen: 2B BE][Extensions: N]
        if buf.len() <= pos + 1 {
            return None;
        }
        let extensions_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;

        let extensions_end = pos + extensions_len;
        if buf.len() < extensions_end {
            return None;
        }

        // 遍历所有 TLS 扩展
        while pos + 4 <= extensions_end {
            let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
            pos += 4;

            // 0x0000 = server_name (SNI) 扩展
            if ext_type == 0x0000 {
                if pos + 2 > extensions_end || pos + ext_len > extensions_end {
                    return None;
                }
                // ServerNameList: [ListLen: 2B BE]
                let mut p = pos + 2;
                let ext_limit = pos + ext_len;
                while p + 3 <= ext_limit {
                    let name_type = buf[p];
                    let name_len = u16::from_be_bytes([buf[p + 1], buf[p + 2]]) as usize;
                    p += 3;
                    // name_type == 0x00 表示 host_name
                    if name_type == 0x00 && p + name_len <= ext_limit {
                        let sni_bytes = &buf[p..p + name_len];
                        // 只接受合法域名/IP：这段字节来自对端，会被拼进明文请求行。
                        if let Ok(sni) = std::str::from_utf8(sni_bytes) {
                            return Self::accept_host(sni);
                        }
                    }
                    p += name_len;
                }
            }
            pos += ext_len;
        }

        None
    }

    /// 纯字节级解析 HTTP 请求行与头部，提取 Host
    pub fn sniff_http_host(buf: &[u8]) -> Option<(String, bool)> {
        let trimmed = trim_start(buf);
        let methods: &[&[u8]] = &[
            b"GET ",
            b"POST ",
            b"HEAD ",
            b"PUT ",
            b"DELETE ",
            b"CONNECT ",
            b"OPTIONS ",
            b"PATCH ",
            b"TRACE ",
        ];

        if !methods.iter().any(|m| trimmed.starts_with(m)) {
            return None;
        }

        let mut lines = trimmed.split(|&b| b == b'\n');

        // 1. 检查首行请求行：绝对 URI（GET http://target:port/path）或
        //    CONNECT 的 authority（CONNECT example.com:443 HTTP/1.1）。
        //
        //    CONNECT 此前只有 Host 分支能命中，而真实的 CONNECT 请求**可以**不带
        //    Host 头（authority 已在请求行里）。少了这一条，转发型客户端发来的
        //    CONNECT 一律 Unknown，退回 IP 直连。
        let mut target_from_uri: Option<String> = None;
        if let Some(first_line_raw) = lines.next() {
            let line = trim_cr(first_line_raw);
            let mut parts = line.split(|&b| b == b' ').filter(|p| !p.is_empty());
            if let (Some(method), Some(authority)) = (parts.next(), parts.next()) {
                if method.eq_ignore_ascii_case(b"CONNECT") {
                    if let Ok(spec) = std::str::from_utf8(authority) {
                        target_from_uri = Self::accept_target(spec);
                    }
                } else if starts_with_ignore_ascii_case(authority, b"http://") {
                    let rest = &authority[7..];
                    let host_bytes = match rest.iter().position(|&b| b == b'/' || b == b'?' || b == b'#') {
                        Some(pos) => &rest[..pos],
                        None => rest,
                    };
                    let host_clean = trim_bytes(host_bytes);
                    if !host_clean.is_empty() {
                        target_from_uri = Self::accept_target(&String::from_utf8_lossy(host_clean));
                    }
                }
            }
        }

        // 2. 逐行查找 Host: xxx 头部
        let mut target_from_header: Option<String> = None;
        for line_raw in lines {
            let line = trim_cr(line_raw);
            if line.is_empty() {
                // Header 结束
                break;
            }
            if starts_with_ignore_ascii_case(line, b"host:") {
                let host_val = trim_bytes(&line[5..]);
                if !host_val.is_empty() {
                    target_from_header = Self::accept_target(&String::from_utf8_lossy(host_val));
                    break;
                }
            }
        }

        if let Some(uri_host) = target_from_uri {
            return Some((uri_host, true));
        }

        if let Some(header_host) = target_from_header {
            return Some((header_host, false));
        }

        None
    }
}

fn trim_start(buf: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < buf.len() && (buf[i] == b' ' || buf[i] == b'\r' || buf[i] == b'\n' || buf[i] == b'\t') {
        i += 1;
    }
    &buf[i..]
}

fn trim_cr(buf: &[u8]) -> &[u8] {
    if let Some(&b'\r') = buf.last() {
        &buf[..buf.len() - 1]
    } else {
        buf
    }
}

fn trim_bytes(mut buf: &[u8]) -> &[u8] {
    while let Some(&b) = buf.first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            buf = &buf[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = buf.last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            buf = &buf[..buf.len() - 1];
        } else {
            break;
        }
    }
    buf
}

fn starts_with_ignore_ascii_case(buf: &[u8], prefix: &[u8]) -> bool {
    if buf.len() < prefix.len() {
        return false;
    }
    buf[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// 首包预读的上限。
///
/// TLS 单条 record 的载荷上限是 16384（RFC 8446 §5.1），加上 5 字节记录头
/// 取 16389。旧值 8192 小于该上限：ClientHello 单 record 超过 8 KiB 时
/// `sniff_tls_sni` 的 `buf.len() < pos + record_len` 直接失败，嗅探必然落空
/// 还连带吃满超时 —— 现代后量子套件（X25519MLKEM768 的 key_share 就有 1216 字节）
/// 加上长证书列表，撞上这个上限并不罕见。
pub const PEEK_LIMIT: usize = 5 + 16384;

/// 首块读取的探针大小。
///
/// 目的只有一个：拿到足够字节做**协议指纹判定**，判定完才知道要不要继续读。
/// 首包通常只有几百字节（ClientHello 约 200~1500，HTTP 请求头同理），
/// 直接按 `PEEK_LIMIT` 开 16 KiB 等于每条连接白占 16 KiB。
const PROBE_SIZE: usize = 512;

/// 首包读取的总超时。
///
/// 正常路径下这个值**永远不生效**：App 连上后立刻 write，第一次 `read` 就返回
/// 完整首包（ClientHello 约 200~1500 字节、HTTP 头同理，都在一个 MSS 附近），
/// 循环一次即退出，嗅探开销是 0。
///
/// 它只兜「App 发了半截就停住」这一种罕见情况：连接已建立、数据只到一部分、
/// 剩下永远不来。旧值 2 秒意味着这类连接每条白等 2 秒 —— 而等 2 秒和等 200ms
/// 的结果一样（都拿不到 Host），纯属给网络加税。
///
/// 不能设 0：`deadline` 会立即过期，第一次 `timeout_at` 直接超时并返回空 buf，
/// 嗅探等于被关掉，所有连接退化成 IP 直连。200ms 覆盖跨 RTT 的分段重传，
/// 又不至于在死连接上拖时间。
pub const PEEK_TIMEOUT: Duration = Duration::from_millis(200);

/// 首块字节的协议判定结果。
///
/// 存在意义是**别让未知协议吃满超时**：旧实现只有「读满 limit / HTTP 头齐 /
/// TLS record 齐」三种退出条件，SSH（`SSH-2.0-…`）、MySQL、Redis、IMAP 以及
/// 一切私有二进制协议全都不满足，于是每条连接固定卡 2 秒才降级走 IP 直连。
/// 嗅探本是「顺手还原域名」，却给所有非 Web 流量加了一个固定延迟。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeekShape {
    /// TLS record（`0x16 0x03`），需读到整条 record 齐
    Tls,
    /// HTTP 请求方法前缀，需读到 `\r\n\r\n`
    Http,
    /// 已可判定不是 HTTP/TLS，立刻停止预读
    Opaque,
    /// 字节还不够判定，继续读
    Undecided,
}

/// 按首块字节判定协议形状。
///
/// `Undecided` 只在「已读字节仍是某个 HTTP 方法名的真前缀」时返回。任何方法名
/// 都在 8 字节内，所以一旦读超过 8 字节，`starts_with` 自然全部为假，判定自动
/// 落到 `Opaque` —— 不需要额外的「读满探针就算未知」判断。
fn peek_shape(buf: &[u8]) -> PeekShape {
    let Some(&first) = buf.first() else {
        return PeekShape::Undecided;
    };
    // TLS record 首字节固定 0x16（handshake）。只有 1 字节时也认它，继续等第 2 字节。
    if first == 0x16 {
        return if buf.len() >= 2 && buf[1] != 0x03 {
            PeekShape::Opaque
        } else {
            PeekShape::Tls
        };
    }
    if !first.is_ascii_uppercase() {
        return PeekShape::Opaque;
    }
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"CONNECT ", b"OPTIONS ",
        b"PATCH ", b"TRACE ",
    ];
    if METHODS.iter().any(|m| buf.starts_with(m)) {
        return PeekShape::Http;
    }
    // 还是某个方法的前缀？只有这种情况值得继续读。
    // 方法名最长 8 字节，一旦已读超过它，`m.starts_with(buf)` 自然为假。
    if METHODS.iter().any(|m| m.starts_with(buf)) {
        return PeekShape::Undecided;
    }
    PeekShape::Opaque
}

/// 判断预读是否可以结束。
///
/// `scan_from` 是上次扫到的位置，用来把 `\r\n\r\n` 的查找从 O(n²) 降到 O(n)：
/// 旧实现对每块新读入的数据都从头 `windows(4).any(...)` 重扫一遍。
fn peek_is_complete(buf: &[u8], limit: usize, shape: PeekShape, scan_from: &mut usize) -> bool {
    if buf.len() >= limit {
        return true;
    }
    match shape {
        PeekShape::Opaque => true,
        PeekShape::Undecided => false,
        PeekShape::Http => {
            // 回退 3 字节：分隔符可能跨块边界
            let start = scan_from.saturating_sub(3);
            if buf[start..].windows(4).any(|w| w == b"\r\n\r\n") {
                return true;
            }
            *scan_from = buf.len();
            false
        }
        PeekShape::Tls => {
            if buf.len() < 5 {
                return false;
            }
            let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            buf.len() >= 5 + record_len
        }
    }
}

/// 循环读取入站首包用于嗅探
pub async fn read_peek_bounded<R: AsyncRead + Unpin>(
    r: &mut R,
    limit: usize,
    total_timeout: Duration,
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(PROBE_SIZE.min(limit));
    let mut filled = 0usize;
    let mut shape = PeekShape::Undecided;
    let mut scan_from = 0usize;
    let deadline = tokio::time::Instant::now() + total_timeout;

    loop {
        if filled >= limit || peek_is_complete(&buf[..filled], limit, shape, &mut scan_from) {
            break;
        }
        // 扩容策略：TLS 一旦拿到 5 字节记录头就知道整条 record 有多长，直接一次要够；
        // 其余情况按 PROBE_SIZE 渐进扩。绝不能一上来就为 PEEK_LIMIT 买单 ——
        // 首包通常几百字节，一次开 16 KiB 等于每条连接白占 16 KiB。
        let want = match shape {
            PeekShape::Tls if filled >= 5 => {
                let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                (5 + record_len).saturating_sub(filled).min(limit - filled)
            }
            _ => PROBE_SIZE.min(limit - filled),
        };
        buf.resize(filled + want, 0);

        let step = tokio::time::timeout_at(deadline, r.read(&mut buf[filled..])).await;
        match step {
            Ok(Ok(0)) => break, // 对端 EOF
            Ok(Ok(n)) => {
                filled += n;
                shape = peek_shape(&buf[..filled]);
            }
            Ok(Err(e)) => {
                if filled == 0 {
                    return Err(e);
                }
                break;
            }
            Err(_) => break, // 超时：按已读内容降级决策
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 构造一条最小可解析的 TLS ClientHello record。
    ///
    /// `sni` 为 `None` 时不带 server_name 扩展；`pad` 在扩展区尾部追加一个
    /// padding 扩展（type 21），用来撑大 record 验证 [`PEEK_LIMIT`]。
    fn build_client_hello(sni: Option<&[u8]>, pad: usize) -> Vec<u8> {
        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]); // ClientVersion
        hello.extend_from_slice(&[0u8; 32]); // Random
        hello.push(0); // SessionID len = 0
        hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // CipherSuites
        hello.extend_from_slice(&[0x01, 0x00]); // CompressionMethods

        let mut exts: Vec<u8> = Vec::new();
        if let Some(name) = sni {
            let mut list = vec![0x00]; // name_type = host_name
            list.extend_from_slice(&(name.len() as u16).to_be_bytes());
            list.extend_from_slice(name);
            exts.extend_from_slice(&[0x00, 0x00]); // server_name
            exts.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
            exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
            exts.extend_from_slice(&list);
        }
        if pad > 0 {
            exts.extend_from_slice(&[0x00, 0x15]); // padding
            exts.extend_from_slice(&(pad as u16).to_be_bytes());
            exts.extend_from_slice(&vec![0u8; pad]);
        }
        hello.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hello.extend_from_slice(&exts);

        let mut hs = vec![0x01];
        let l = hello.len();
        hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        hs.extend_from_slice(&hello);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn tls_sni_extracted() {
        let hello = build_client_hello(Some(b"example.com"), 0);
        assert_eq!(
            Sniffer::sniff(&hello),
            SniffResult::Tls { sni: "example.com".to_string() }
        );
    }

    #[test]
    fn tls_without_sni_is_unknown() {
        let hello = build_client_hello(None, 0);
        assert_eq!(Sniffer::sniff(&hello), SniffResult::Unknown);
    }

    /// 回归：record 超过旧的 8192 上限时必须仍能嗅到 SNI。
    /// 旧实现在 `buf.len() < pos + record_len` 处直接返回 None。
    #[test]
    fn tls_hello_larger_than_old_limit() {
        let hello = build_client_hello(Some(b"big.example.com"), 9000);
        assert!(hello.len() > 8192, "构造失败，record 只有 {} 字节", hello.len());
        assert!(hello.len() <= PEEK_LIMIT, "record 超出 PEEK_LIMIT");
        assert_eq!(
            Sniffer::sniff(&hello),
            SniffResult::Tls { sni: "big.example.com".to_string() }
        );
    }

    /// SNI 来自不可信字节流，会被拼进 `CONNECT {host} HTTP/1.1`。
    /// 含空格/CRLF 的 SNI 必须被拒绝，否则就是请求行注入。
    #[test]
    fn tls_sni_rejects_injection() {
        for evil in [&b"a b.com"[..], &b"a\r\nHost: evil"[..], &b"a/b.com"[..], &b"a:b"[..]] {
            let hello = build_client_hello(Some(evil), 0);
            assert_eq!(
                Sniffer::sniff(&hello),
                SniffResult::Unknown,
                "恶意 SNI {:?} 必须被拒绝",
                String::from_utf8_lossy(evil)
            );
        }
    }

    #[test]
    fn http_host_header() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(
            Sniffer::sniff(req),
            SniffResult::Http { host: "example.com".to_string(), is_absolute_uri: false }
        );
    }

    #[test]
    fn http_absolute_uri_wins_over_host_header() {
        let req = b"GET http://uri.example.com/path HTTP/1.1\r\nHost: header.example.com\r\n\r\n";
        assert_eq!(
            Sniffer::sniff(req),
            SniffResult::Http { host: "uri.example.com".to_string(), is_absolute_uri: true }
        );
    }

    /// 回归：真实 CONNECT 可以不带 Host 头，authority 在请求行里。
    /// 旧实现只认 Host 头，这类请求一律 Unknown 退回 IP 直连。
    #[test]
    fn http_connect_authority_without_host_header() {
        let req = b"CONNECT example.com:443 HTTP/1.1\r\n\r\n";
        assert_eq!(
            Sniffer::sniff(req),
            SniffResult::Http { host: "example.com:443".to_string(), is_absolute_uri: true }
        );
    }

    #[test]
    fn http_connect_authority_with_host_header() {
        let req = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        assert_eq!(
            Sniffer::sniff(req),
            SniffResult::Http { host: "example.com:443".to_string(), is_absolute_uri: true }
        );
    }

    #[test]
    fn http_host_rejects_injection() {
        let req = b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n";
        assert_eq!(Sniffer::sniff(req), SniffResult::Unknown);
        let req = b"GET / HTTP/1.1\r\nHost: a\r\nX-Evil: 1\r\n\r\n";
        // 正常头部，不该被误杀
        assert_eq!(
            Sniffer::sniff(req),
            SniffResult::Http { host: "a".to_string(), is_absolute_uri: false }
        );
    }

    #[test]
    fn non_http_tls_protocols_are_unknown() {
        // SSH、MySQL 握手、Redis inline、纯二进制
        assert_eq!(Sniffer::sniff(b"SSH-2.0-OpenSSH_9.6\r\n"), SniffResult::Unknown);
        assert_eq!(Sniffer::sniff(&[0x0a, 0x00, 0x00, 0x00, 0x08]), SniffResult::Unknown);
        assert_eq!(Sniffer::sniff(b"PING\r\n"), SniffResult::Unknown);
        assert_eq!(Sniffer::sniff(&[0xff, 0xfe, 0xfd]), SniffResult::Unknown);
        assert_eq!(Sniffer::sniff(b""), SniffResult::Unknown);
    }

    #[test]
    fn peek_shape_classification() {
        assert_eq!(peek_shape(b""), PeekShape::Undecided);
        assert_eq!(peek_shape(&[0x16]), PeekShape::Tls);
        assert_eq!(peek_shape(&[0x16, 0x03, 0x01]), PeekShape::Tls);
        assert_eq!(peek_shape(&[0x16, 0x00]), PeekShape::Opaque);
        assert_eq!(peek_shape(b"GET / HTTP/1.1\r\n"), PeekShape::Http);
        assert_eq!(peek_shape(b"CONNECT a:1 HTTP/1.1\r\n"), PeekShape::Http);
        // 方法名前缀：值得继续读
        assert_eq!(peek_shape(b"GE"), PeekShape::Undecided);
        assert_eq!(peek_shape(b"POST"), PeekShape::Undecided);
        // 大写开头但不是任何方法前缀：私有协议
        assert_eq!(peek_shape(b"SSH-2.0-"), PeekShape::Opaque);
        // 小写开头：不可能
        assert_eq!(peek_shape(b"hello"), PeekShape::Opaque);
    }

    /// 回归（P0）：非 HTTP/TLS 首包必须立刻返回，不能吃满 PEEK_TIMEOUT。
    ///
    /// 用 duplex 保持连接打开（不 EOF），验证 read_peek_bounded 靠协议判定退出
    /// 而不是靠对端关闭或超时。断言只要求「很快返回且内容已可判为 Unknown」——
    /// 首字节 'S' 不是任何 HTTP 方法前缀，预读可能在只拿到部分字节时就收手，
    /// 这本身就是期望行为。
    #[tokio::test]
    async fn peek_stops_immediately_on_opaque_protocol() {
        let (mut client, mut server) = tokio::io::duplex(256);
        server.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
        // 不 drop server：连接保持打开，模拟「对端还在但不会再发」

        let started = std::time::Instant::now();
        let buf = tokio::time::timeout(
            Duration::from_millis(500),
            read_peek_bounded(&mut client, PEEK_LIMIT, PEEK_TIMEOUT),
        )
        .await
        .expect("未知协议必须立即返回，不能等满 PEEK_TIMEOUT")
        .unwrap();

        assert!(!buf.is_empty(), "至少要读到首字节才能判定协议");
        assert_eq!(Sniffer::sniff(&buf), SniffResult::Unknown);
        assert!(started.elapsed() < Duration::from_millis(500), "耗时 {:?}", started.elapsed());
    }

    #[tokio::test]
    async fn peek_reads_tls_record_to_completion() {
        let hello = build_client_hello(Some(b"example.com"), 0);
        let mut cursor: &[u8] = &hello;
        let buf = read_peek_bounded(&mut cursor, PEEK_LIMIT, PEEK_TIMEOUT).await.unwrap();
        assert_eq!(buf, hello);
        assert_eq!(
            Sniffer::sniff(&buf),
            SniffResult::Tls { sni: "example.com".to_string() }
        );
    }

    /// 读到 `\r\n\r\n` 即停止预读。
    ///
    /// 用 duplex 分两段写：先写请求头、等预读返回、再写 body。这样才能证明
    /// 「预读在头结束处收手」—— 用 `&[u8]` 一次读完的话 body 会跟着进来，
    /// 那是 read 的语义，不是预读的判定。
    #[tokio::test]
    async fn peek_reads_http_headers_to_terminator() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        server
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();

        let buf = read_peek_bounded(&mut client, PEEK_LIMIT, PEEK_TIMEOUT).await.unwrap();
        assert_eq!(buf, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");

        // 头之后才到的 body 不该被这一轮吃掉
        server.write_all(b"BODY").await.unwrap();
        let mut rest = [0u8; 4];
        client.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"BODY");
    }

    /// limit 参数必须真的生效。旧实现里 peek_is_complete 硬编码 PEEK_LIMIT。
    #[tokio::test]
    async fn peek_respects_custom_limit() {
        let hello = build_client_hello(Some(b"example.com"), 0);
        assert!(hello.len() > 16);
        let mut cursor: &[u8] = &hello;
        let buf = read_peek_bounded(&mut cursor, 16, PEEK_TIMEOUT).await.unwrap();
        assert_eq!(buf.len(), 16);
    }

    #[tokio::test]
    async fn peek_returns_empty_on_immediate_eof() {
        let mut cursor: &[u8] = b"";
        let buf = read_peek_bounded(&mut cursor, PEEK_LIMIT, PEEK_TIMEOUT).await.unwrap();
        assert!(buf.is_empty());
    }

    /// 半截首包：对端发了 HTTP 方法前缀就停住，剩下的永远不来。
    ///
    /// 这是 PEEK_TIMEOUT 唯一真正生效的场景。断言两件事：
    /// 1. 会退出（不会挂到天荒地老）；
    /// 2. 退出时刻由 PEEK_TIMEOUT 决定，且已读字节原样带出供降级决策。
    ///
    /// 旧值 2 秒意味着这类连接每条白等 2 秒，而等 2 秒和等 200ms 都拿不到 Host。
    #[tokio::test]
    async fn peek_gives_up_on_stalled_partial_header() {
        let (mut client, mut server) = tokio::io::duplex(256);
        // 只发 "GET"（仍是方法名真前缀 → Undecided → 必须等超时）
        server.write_all(b"GET").await.unwrap();

        let started = std::time::Instant::now();
        let buf = tokio::time::timeout(
            Duration::from_secs(3),
            read_peek_bounded(&mut client, PEEK_LIMIT, PEEK_TIMEOUT),
        )
        .await
        .expect("必须由 PEEK_TIMEOUT 退出，不能无限挂起")
        .unwrap();
        let took = started.elapsed();

        assert_eq!(buf, b"GET", "已读字节必须原样带出");
        // 定时器精度有毫秒级抖动，给 20ms 容差
        assert!(
            took >= PEEK_TIMEOUT - Duration::from_millis(20),
            "不该早于超时退出: {took:?}"
        );
        assert!(took < Duration::from_secs(1), "超时值必须真的生效，实际 {took:?}");
        assert_eq!(Sniffer::sniff(&buf), SniffResult::Unknown);
    }

    /// 正常路径必须是零等待：完整首包一次到齐时，绝不能因为超时逻辑引入延迟。
    #[tokio::test]
    async fn peek_has_no_added_latency_on_complete_first_packet() {
        let hello = build_client_hello(Some(b"example.com"), 0);
        let (mut client, mut server) = tokio::io::duplex(4096);
        server.write_all(&hello).await.unwrap();

        let started = std::time::Instant::now();
        let buf = read_peek_bounded(&mut client, PEEK_LIMIT, PEEK_TIMEOUT).await.unwrap();
        let took = started.elapsed();

        assert_eq!(buf, hello);
        // 完整首包不该等满超时，必须立即返回
        assert!(took < PEEK_TIMEOUT, "完整首包不该等超时: {took:?}");
    }
}
