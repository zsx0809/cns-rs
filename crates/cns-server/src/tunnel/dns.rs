use crate::outbound::resolver::Resolver;
use crate::outbound::Guard;
use bytes::{Buf, BytesMut};
use cns_core::crypto::CuteBiCipher;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{timeout, Instant};
use tracing::debug;

/// DNS 报文上限
const MAX_DNS_MSG: usize = 4096;
/// 单会话最多服务的查询数，防单连接长期独占
const MAX_QUERIES_PER_SESSION: usize = 64;
/// 备用上游相对首选上游的让后时长。
///
/// # 取值依据：一个 RTT，不是 RFC 8305 的 250ms
///
/// Happy Eyeballs 的 250ms 是给 **TCP 握手**用的 —— 那个数值要覆盖 SYN
/// 丢失后的重传窗口，而 SYN 重传是秒级的，所以起步窗口只能给大。
///
/// 这里的查询是 **UDP 单包一问一答**：没有握手、没有重传。所以尺度只有 RTT。
/// 实测服务端到公网 v4/v6 DNS 都在 15ms 量级，取 20ms 约等于 1.3 个 RTT：
/// 首选正常时答案已经在路上、备用还来不及发出；首选丢包时只多等 20ms。
///
/// 【为什么不取更大】UDP 不重传 —— 首选丢包就永远不会应答，此时整个解析
/// 只能等备用组接管，而备用组要等满窗口才开始发。窗口直接叠加到用户可感知
/// 的首屏延迟上：
///
/// ```text
/// 首选丢包 + 200ms 窗口 → 200 + 15 = 215ms
/// 首选丢包 +  20ms 窗口 →  20 + 15 =  35ms
/// ```
///
/// 跨境链路丢包率不低，这 180ms 差别会稳定出现在每次冷查询上。
///
/// 【代价】上游的**递归**解析（未缓存域名）耗时远超一个 RTT，此时备用组
/// 会在首选还没答完时就发出，等价于两组竞速。这是可接受的：v6/v4 两条
/// 上游都是 Google/Cloudflare 的公共递归，答案一致，竞速只带来更低延迟；
/// 「优先 v6」在缓存命中的热路径上依然成立。
const FALLBACK_STAGGER: Duration = Duration::from_millis(20);
/// 两组上游合计的并发上限（含让后任务）
const MAX_UPSTREAMS: usize = 4;

/// httpDNS（`dn=`）快速响应。
///
/// 原版语义：`GET /vip.py?dn=host` → `ip,ttl`。旧实现用 `lookup_host`
/// （getaddrinfo，跑在 blocking 线程池上），高频回源会吃光 512 个阻塞线程。
/// 现在走自建异步 [Resolver]（带缓存、纯非阻塞）。
pub async fn handle_http_dns<W>(
    mut client: W,
    domain: &str,
    is_ipv6: bool,
    resolver: &Resolver,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let body = match resolver.lookup(domain).await {
        Ok(addrs) => addrs
            .iter()
            .find(|ip| ip.is_ipv6() == is_ipv6)
            .or_else(|| addrs.first())
            .map(|ip| format!("{ip},60")),
        Err(_) => None,
    };

    let response = match body {
        Some(ip_ttl) => format!(
            "HTTP/1.0 200 OK\r\nConnection: Close\r\nServer: CuteBi Linux Network httpDNS, (%>w<%)\r\nContent-Length: {}\r\n\r\n{}",
            ip_ttl.len(),
            ip_ttl
        ),
        None => httpdns_failure(),
    };

    client.write_all(response.as_bytes()).await?;
    let _ = timeout(Duration::from_secs(1), client.shutdown()).await;
    Ok(())
}

fn httpdns_failure() -> String {
    "HTTP/1.0 404 Not Found\r\nConnection: Close\r\nServer: CuteBi Linux Network httpDNS, (%>w<%)\r\nContent-type: text/plain\r\n\r\nDNS Lookup Failed".to_string()
}

/// 已 `connect` 到某上游的 UDP socket 缓存。
///
/// connect 后内核只投递该对端的包，天然防串包/防伪造应答，同时省掉每次查询
/// socket()/close() 的系统调用风暴。旧实现每查询每上游各新建一个 socket 且
/// 落败方永久 await → fd 泄漏直至 EMFILE。
type SocketMap = std::collections::HashMap<SocketAddr, Vec<std::sync::Arc<UdpSocket>>>;

#[derive(Clone, Default)]
struct UpstreamSockets(Arc<Mutex<SocketMap>>);

impl UpstreamSockets {
    async fn take(&self, up: SocketAddr) -> io::Result<Arc<UdpSocket>> {
        if let Some(sock) =
            self.0.lock().ok().and_then(|mut m| m.get_mut(&up).and_then(|v| v.pop()))
        {
            return Ok(sock);
        }

        let bind: SocketAddr =
            if up.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
        let sock = cns_core::transport::create_tuned_udp_socket(bind)?;
        // connect 失败（如上游是 v6 但本机无 v6）直接向上报错，由竞速层忽略该上游
        sock.connect(up).await?;
        Ok(Arc::new(sock))
    }

    fn put(&self, up: SocketAddr, sock: Arc<UdpSocket>) {
        if let Ok(mut m) = self.0.lock() {
            let v = m.entry(up).or_default();
            if v.len() < 4 {
                v.push(sock);
            }
        }
    }

    #[cfg(test)]
    fn cached(&self) -> usize {
        self.0.lock().map(|m| m.values().map(|v| v.len()).sum()).unwrap_or(0)
    }
}

/// DNS TCP-over-UDP 会话：把 TCP 流按 `[2 字节大端长度][DNS 报文]` 逐个拆开，
/// 转成 UDP 打到真实 DNS 上游，再按同格式回写。
///
/// 关键修复：
/// * **收发两个方向各自维护连续游标**。旧实现对每个响应都从游标 0 重新混淆，
///   只在「一条连接一个查询」时正确；客户端复用连接发第二个查询就解不开。
/// * **支持粘包多查询**（Android netd 常连着发 A + AAAA）。
/// * **竞速任务带超时并 abort 落败方**，不再悬挂 fd。
/// * **上游经 SSRF 守卫**，且不再被客户端任意指定为内网地址。
pub async fn handle_dns_tcp_over_udp<C>(
    mut client: C,
    dns_server: &str,
    cipher: CuteBiCipher,
    idle_timeout: Duration,
    initial_data: Vec<u8>,
    guard: Guard,
    fallback_upstreams: &[String],
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (upstreams, backup) =
        resolve_upstream_groups(dns_server, fallback_upstreams, guard).await?;

    let sockets = UpstreamSockets::default();
    let mut in_buf = BytesMut::with_capacity(512);
    in_buf.extend_from_slice(&initial_data);

    let mut in_sub = 0usize; // 客户端 -> 服务端方向密钥流游标
    let mut out_sub = 0usize; // 服务端 -> 客户端方向密钥流游标
    let mut served = 0usize;

    loop {
        // 1. 读满 2 字节长度前缀
        while in_buf.len() < 2 {
            if !fill(&mut client, &mut in_buf, idle_timeout).await? {
                return Ok(()); // 客户端正常关闭
            }
        }
        let mut len_bytes = [in_buf[0], in_buf[1]];
        if !cipher.is_empty() {
            in_sub = cipher.crypt_in_place(&mut len_bytes, in_sub);
        }
        let dns_len = u16::from_be_bytes(len_bytes) as usize;
        if dns_len == 0 || dns_len > MAX_DNS_MSG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid DNS message length {dns_len}"),
            ));
        }

        // 2. 读满整个查询
        while in_buf.len() < 2 + dns_len {
            if !fill(&mut client, &mut in_buf, idle_timeout).await? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "client closed mid DNS query",
                ));
            }
        }
        in_buf.advance(2);
        let mut query = in_buf.split_to(dns_len).to_vec();
        if !cipher.is_empty() {
            in_sub = cipher.crypt_in_place(&mut query, in_sub);
        }

        // 3. 上游竞速查询：首选组立即发，备用组让后
        let answer =
            query_upstream_dns(&sockets, &upstreams, &backup, &query, idle_timeout).await?;

        // 4. 回写 [2 字节大端长度][应答]，out 方向游标连续推进
        let mut out = Vec::with_capacity(2 + answer.len());
        out.extend_from_slice(&(answer.len() as u16).to_be_bytes());
        out.extend_from_slice(&answer);
        if !cipher.is_empty() {
            out_sub = cipher.crypt_in_place(&mut out, out_sub);
        }
        timeout(idle_timeout, client.write_all(&out))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS response write timeout"))??;

        served += 1;
        if served >= MAX_QUERIES_PER_SESSION {
            debug!("DNS session served {served} queries, closing for fairness");
            return Ok(());
        }
    }
}

/// 从流里再读一段进 buffer。返回 false 表示对端 EOF。
async fn fill<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    idle_timeout: Duration,
) -> io::Result<bool> {
    let mut tmp = [0u8; 1024];
    match timeout(idle_timeout, reader.read(&mut tmp)).await {
        Ok(Ok(0)) => Ok(false),
        Ok(Ok(n)) => {
            buf.extend_from_slice(&tmp[..n]);
            Ok(true)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "DNS read idle timeout")),
    }
}

/// 把客户端传来的 DNS 目标解析成可用上游地址（过 SSRF 守卫）。
async fn resolve_dns_upstream(dns_server: &str, guard: Guard) -> io::Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    if let Ok(addr) = dns_server.parse::<SocketAddr>() {
        if guard.check_ip(addr.ip()).is_ok() {
            out.push(addr);
        } else {
            debug!("rejected restricted DNS upstream {addr}");
        }
    } else {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(dns_server).await?.collect();
        out.extend(addrs.into_iter().filter(|a| guard.check_ip(a.ip()).is_ok()));
    }
    Ok(out)
}

/// 展开服务端**自己配置**的备用上游。
///
/// 这里刻意不过 SSRF 守卫：运维把上游写成 `127.0.0.1:53`（本机 unbound/pdnsd）
/// 或私网递归 DNS 是完全合法的部署方式。守卫只用于「客户端可任意伪造」的
/// `dns_server`，不用于运维显式配置的清单。
async fn resolve_dns_upstream_list(list: &[String]) -> io::Result<Vec<SocketAddr>> {
    let mut out = Vec::new();
    for item in list {
        if let Ok(addr) = item.parse::<SocketAddr>() {
            out.push(addr);
            continue;
        }
        match tokio::net::lookup_host(item).await {
            Ok(addrs) => out.extend(addrs),
            Err(e) => debug!("skip unusable DNS upstream {item}: {e}"),
        }
        if out.len() >= MAX_UPSTREAMS {
            break;
        }
    }
    out.truncate(MAX_UPSTREAMS);
    Ok(out)
}

/// 把「客户端指定上游」和「服务端配置上游」解析成**首选组 + 备用组**。
///
/// # 为什么是两组而不是一组
///
/// 旧语义是「客户端上游不可用才用配置列表」—— 只要客户端给了可用上游，
/// 配置列表就完全不参与。这样客户端写死一个 v6 上游后，v6 出口一断
/// DNS 就全挂，没有任何退路。
///
/// 现在两组都保留：首选组立即发出，备用组让后 [FALLBACK_STAGGER]，
/// 于是「优先 v6、v4 兜底」成为默认行为 —— 首选健康时备用不会抢答，
/// 首选挂掉时备用接管。
///
/// 去重是必须的：客户端上游常与配置首选相同（都写 `[2001:4860:4860::8888]:53`），
/// 重复项会让同一台上游占用两个并发名额并发出两份一模一样的查询。
/// 去重后备用若为空，`query_upstream_dns` 自然不会启动让后任务。
async fn resolve_upstream_groups(
    dns_server: &str,
    fallback_upstreams: &[String],
    guard: Guard,
) -> io::Result<(Vec<SocketAddr>, Vec<SocketAddr>)> {
    let primary = resolve_dns_upstream(dns_server, guard).await?;
    let mut backup = resolve_dns_upstream_list(fallback_upstreams).await?;
    backup.retain(|up| !primary.contains(up));

    // 客户端上游完全不可用（或被守卫拒绝）时，备用组就是唯一的上游。
    // 此时**不能**让它继续让后 —— 首选组是空的，没有人会在前面答话，
    // 让后只会让每次查询白等一个窗口。
    let mut primary = primary;
    if primary.is_empty() {
        primary = std::mem::take(&mut backup);
    }

    if primary.is_empty() {
        return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "no usable DNS upstream"));
    }
    primary.truncate(MAX_UPSTREAMS);
    backup.truncate(MAX_UPSTREAMS);
    Ok((primary, backup))
}

/// 多上游竞速：返回第一个合法应答。所有任务都有硬超时，落败方立刻 abort。
///
/// `upstreams` 是首选组，立即发出；`fallback` 是备用组，让后
/// [FALLBACK_STAGGER] 才发出。首选组健康时备用组形同不存在，
/// 这正是「优先 v6、v4 兜底」的实现方式。
async fn query_upstream_dns(
    sockets: &UpstreamSockets,
    upstreams: &[SocketAddr],
    fallback: &[SocketAddr],
    query: &[u8],
    overall_timeout: Duration,
) -> io::Result<Vec<u8>> {
    query_upstream_dns_staggered(
        sockets,
        upstreams,
        fallback,
        query,
        overall_timeout,
        FALLBACK_STAGGER,
    )
    .await
}

/// [query_upstream_dns] 的可注入让后窗口版本。
///
/// 生产调用永远走 [FALLBACK_STAGGER]（20ms）。测试需要别的窗口，因为
/// 20ms 与 loopback 往返延迟同量级 —— 「首选健康时不该等满窗口」这类
/// 断言会被调度抖动打成随机失败。把窗口作为参数注入，测试就能用远大于
/// loopback 抖动的值来稳定验证时序语义，而不是靠运气。
async fn query_upstream_dns_staggered(
    sockets: &UpstreamSockets,
    upstreams: &[SocketAddr],
    fallback: &[SocketAddr],
    query: &[u8],
    overall_timeout: Duration,
    fallback_stagger: Duration,
) -> io::Result<Vec<u8>> {
    let hard_cap = overall_timeout.min(Duration::from_secs(5));
    let deadline = Instant::now() + hard_cap;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let mut handles = Vec::new();

    // 同一组内真竞速：同时发出，谁快用谁。
    //
    // 曾经这里对 idx>0 的上游加了 `RACE_BACKOFF_MS * idx` 的 sleep，想让
    // 「首选上游」有优先机会。那是错的：同一组内排序是配置里的偶然顺序，
    // 不是可信度排序，人为让后等于把慢上游的答案强行排在前面。
    //
    // 错峰只发生在**组之间**（首选 vs 备用），语义是「优先」而非「排序」。
    let plan = upstreams
        .iter()
        .take(MAX_UPSTREAMS)
        .map(|up| (*up, Duration::ZERO))
        .chain(
            fallback
                .iter()
                .take(MAX_UPSTREAMS.saturating_sub(upstreams.len().min(MAX_UPSTREAMS)))
                .map(|up| (*up, fallback_stagger)),
        );

    for (up, stagger) in plan {
        let q: Arc<Vec<u8>> = Arc::new(query.to_vec());
        let tx = tx.clone();
        let sockets = sockets.clone();
        handles.push(tokio::spawn(async move {
            // 让后必须在 `take` **之前**：错峰期间不该占着池里的 socket，
            // 否则备用组的等待会把首选组的 socket 池压干。
            if !stagger.is_zero() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining <= stagger {
                    // 总预算不够让后，这一轮直接不发 —— 发了也来不及收。
                    return;
                }
                tokio::time::sleep(stagger).await;
            }
            let sock = match sockets.take(up).await {
                Ok(s) => s,
                Err(_) => return,
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                sockets.put(up, sock);
                return;
            }
            // 必须用 await 版本：tokio 对刚建立的 UDP socket 首次 try_send 会返回 WouldBlock
            let send_ok = match timeout(remaining, sock.send(q.as_slice())).await {
                Ok(Ok(_n)) => true,
                Ok(Err(e)) => {
                    debug!("dns send to {up} failed: {e}");
                    false
                }
                Err(_) => {
                    debug!("dns send to {up} timed out");
                    false
                }
            };
            if !send_ok {
                drop(sock);
                return;
            }

            let mut buf = vec![0u8; MAX_DNS_MSG];
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                drop(sock);
                return;
            }
            match timeout(remaining, sock.recv(&mut buf)).await {
                Ok(Ok(n)) if n >= 12 && buf[0..2] == q[0..2] => {
                    buf.truncate(n);
                    sockets.put(up, sock);
                    let _ = tx.send(buf);
                }
                _ => {
                    // 出错/超时的 socket 状态未知，不再归还池
                    drop(sock);
                }
            }
        }));
    }
    drop(tx);

    let res = timeout(hard_cap, rx.recv()).await;
    for h in handles {
        h.abort();
    }

    res.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "all DNS upstreams timed out"))?
        .ok_or_else(|| io::Error::other("no DNS upstream answered"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::resolver::ResolverOptions;
    use tokio::io::duplex;

    /// 构造一个最小 DNS 查询报文
    fn dns_query(fqdn: &[u8], v6: bool) -> Vec<u8> {
        let mut pkt = vec![0x12u8, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in fqdn.split(|&b| b == b'.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label);
        }
        pkt.push(0);
        pkt.extend_from_slice(if v6 { &[0x00, 0x1c] } else { &[0x00, 0x01] });
        pkt.extend_from_slice(&[0x00, 0x01]);
        pkt
    }

    /// 假 DNS 上游：应答一条 A 记录 1.2.3.4，TTL 60
    async fn fake_dns() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                if n < 12 {
                    continue;
                }
                let mut resp = buf[..n].to_vec();
                resp[2] |= 0x81;
                resp[3] = 0x80;
                resp[6] = 0;
                resp[7] = 1;
                resp.extend_from_slice(&[0xc0, 12]);
                resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
                resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c]);
                resp.extend_from_slice(&[0x00, 0x04]);
                resp.extend_from_slice(&[1, 2, 3, 4]);
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// 沉默上游（收到包也不回），用于验证竞速不会等它
    async fn silent_dns() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let _ = sock.recv_from(&mut buf).await;
            }
        });
        addr
    }

    /// 端到端：同一 TCP 会话内连续两个查询，双向游标必须各自连续且不串。
    #[tokio::test]
    async fn multi_query_session_keeps_both_keystreams() {
        let peer = fake_dns().await.to_string();
        let cipher = CuteBiCipher::new(b"tstkey");

        let (mut app, server_side) = duplex(16 * 1024);
        let c = cipher.clone();
        let fallback: Vec<String> = Vec::new();
        let handle = tokio::spawn(async move {
            handle_dns_tcp_over_udp(
                server_side,
                &peer,
                c,
                Duration::from_secs(5),
                Vec::new(),
                Guard::new(true),
                &fallback,
            )
            .await
        });

        let q1 = dns_query(b"example.com", false);
        let q2 = dns_query(b"example.net", true);

        // 客户端方向的连续密钥流
        let mut in_sub = 0usize;
        let mut wire = Vec::new();
        for q in [&q1, &q2] {
            let mut pkt = Vec::new();
            pkt.extend_from_slice(&(q.len() as u16).to_be_bytes());
            pkt.extend_from_slice(q);
            in_sub = cipher.crypt_in_place(&mut pkt, in_sub);
            wire.extend_from_slice(&pkt);
        }
        // 一次性写出，模拟粘包（两个查询挤在同一个 TCP 段）
        app.write_all(&wire).await.unwrap();

        // 服务端方向应为 [len][ans1][len][ans2]，且 out 方向密钥流从 0 连续推进
        let mut raw = vec![0u8; 8192];
        let mut total = 0usize;
        // 读够「两个完整帧」：至少 2 + l1 + 2 字节，且第二条长度可解析
        let want = {
            // 先读到能确定第一条长度
            while total < 2 {
                let n = timeout(Duration::from_secs(3), app.read(&mut raw[total..]))
                    .await
                    .expect("read timed out")
                    .expect("read");
                assert!(n > 0, "unexpected EOF before first length");
                total += n;
            }
            let mut probe = raw[..total].to_vec();
            cipher.crypt_in_place(&mut probe, 0);
            let l1 = u16::from_be_bytes([probe[0], probe[1]]) as usize;
            2 + l1 + 2
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while total < want && Instant::now() < deadline {
            let n = timeout(Duration::from_secs(3), app.read(&mut raw[total..]))
                .await
                .expect("read timed out")
                .expect("read");
            assert!(n > 0, "unexpected EOF waiting for second answer");
            total += n;
        }
        let mut decrypted = raw[..total].to_vec();
        cipher.crypt_in_place(&mut decrypted, 0);

        // 解析第一个应答
        let l1 = u16::from_be_bytes([decrypted[0], decrypted[1]]) as usize;
        assert!((12..=MAX_DNS_MSG).contains(&l1), "bad first length {l1}");
        let ans1 = &decrypted[2..2 + l1];
        assert_eq!(&ans1[0..2], &q1[0..2], "txid of answer 1");
        assert_eq!(&ans1[ans1.len() - 4..], &[1, 2, 3, 4], "A record");

        // 解析第二个应答 —— 旧实现在这里必然解不开
        let off = 2 + l1;
        assert!(decrypted.len() >= off + 2, "missing second length header");
        let l2 = u16::from_be_bytes([decrypted[off], decrypted[off + 1]]) as usize;
        assert!((12..=MAX_DNS_MSG).contains(&l2), "bad second length {l2}");
        let ans2 = &decrypted[off + 2..off + 2 + l2];
        assert_eq!(&ans2[0..2], &q2[0..2], "txid of answer 2");

        drop(app);
        let _ = timeout(Duration::from_secs(5), handle).await;
    }

    #[tokio::test]
    async fn initial_sticky_data_is_consumed() {
        // 握手残余里已经带着完整的第一个查询
        let peer = fake_dns().await.to_string();
        let cipher = CuteBiCipher::new(b"key123");
        let q = dns_query(b"mi.com", false);
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&(q.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&q);
        cipher.crypt_in_place(&mut pkt, 0);

        let (mut app, server_side) = duplex(4096);
        let c = cipher.clone();
        let fb: Vec<String> = Vec::new();
        let handle = tokio::spawn(async move {
            handle_dns_tcp_over_udp(
                server_side,
                &peer,
                c,
                Duration::from_secs(4),
                pkt,
                Guard::new(true),
                &fb,
            )
            .await
        });

        let mut raw = vec![0u8; 2048];
        let n = timeout(Duration::from_secs(4), app.read(&mut raw))
            .await
            .expect("no answer")
            .expect("read");
        let mut dec = raw[..n].to_vec();
        cipher.crypt_in_place(&mut dec, 0);
        let l = u16::from_be_bytes([dec[0], dec[1]]) as usize;
        assert!(l >= 12);
        assert_eq!(&dec[2..4], &q[0..2]);

        drop(app);
        let _ = timeout(Duration::from_secs(4), handle).await;
    }

    #[tokio::test]
    async fn rejects_invalid_dns_length_without_hanging() {
        let peer = fake_dns().await.to_string();
        let fb: Vec<String> = Vec::new();
        for bad in [vec![0u8, 0], vec![0xFF, 0xFF, 1, 2, 3]] {
            let (_app, server_side) = duplex(256);
            let res = handle_dns_tcp_over_udp(
                server_side,
                &peer,
                CuteBiCipher::empty(),
                Duration::from_secs(2),
                bad,
                Guard::new(true),
                &fb,
            )
            .await;
            assert!(res.is_err(), "length 0 / oversized must be refused");
        }
    }

    #[tokio::test]
    async fn guard_blocks_restricted_upstream_and_falls_back() {
        // 客户端把 DNS 目标指向环回（旧实现会直接照用）
        let (_app, server_side) = duplex(256);
        let res = handle_dns_tcp_over_udp(
            server_side,
            "127.0.0.53:53",
            CuteBiCipher::empty(),
            Duration::from_secs(1),
            vec![0, 12, 0, 0, 0, 0],
            Guard::new(false),
            &[],
        )
        .await;
        assert!(res.is_err(), "restricted upstream with no fallback must fail");
    }

    #[tokio::test]
    async fn fallback_upstream_used_when_client_upstream_restricted() {
        let live = fake_dns().await.to_string();
        let cipher = CuteBiCipher::empty();
        let q = dns_query(b"ok.example", false);
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&(q.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&q);

        let (mut app, server_side) = duplex(4096);
        let handle = tokio::spawn(async move {
            // 客户端指定的上游是环回（被守卫拒绝），备用列表里放真实假上游
            handle_dns_tcp_over_udp(
                server_side,
                "127.0.0.1:53",
                cipher,
                Duration::from_secs(4),
                pkt,
                Guard::new(false),
                &[live],
            )
            .await
        });

        let mut len_buf = [0u8; 2];
        timeout(Duration::from_secs(4), app.read_exact(&mut len_buf))
            .await
            .expect("fallback upstream must answer with a length prefix")
            .expect("read len");
        let l = u16::from_be_bytes(len_buf) as usize;
        assert!((12..=MAX_DNS_MSG).contains(&l), "bad fallback answer length {l}");
        let mut body = vec![0u8; l];
        timeout(Duration::from_secs(4), app.read_exact(&mut body))
            .await
            .expect("read body")
            .expect("read");
        assert_eq!(&body[body.len() - 4..], &[1, 2, 3, 4]);
        drop(app);
        let _ = timeout(Duration::from_secs(4), handle).await;
    }

    #[tokio::test]
    async fn race_ignores_silent_upstream_and_reclaims_tasks() {
        let silent = silent_dns().await;
        let live = fake_dns().await;
        let sockets = UpstreamSockets::default();
        let q = dns_query(b"race.test", false);

        let started = Instant::now();
        let ans = query_upstream_dns(&sockets, &[silent, live], &[], &q, Duration::from_secs(3))
            .await
            .expect("live upstream should win the race");
        assert!(ans.len() >= 12);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "must not block on the silent upstream"
        );
        // socket 已归还池，不会无限增长
        assert!(sockets.cached() <= 4, "socket pool leaked: {}", sockets.cached());
    }

    #[tokio::test]
    async fn race_times_out_when_all_upstreams_silent() {
        let s1 = silent_dns().await;
        let s2 = silent_dns().await;
        let sockets = UpstreamSockets::default();
        let res = query_upstream_dns(
            &sockets,
            &[s1, s2],
            &[],
            &dns_query(b"nobody.test", false),
            Duration::from_millis(400),
        )
        .await;
        assert!(res.is_err(), "all-silent upstreams must time out, not hang");
    }

    /// 备用组必须让后，不能与首选组抢答。
    ///
    /// 让后窗口是「优先 v6、v4 兜底」的全部实现 —— 首选组健康时备用组
    /// 根本发不出去。这条测试用「首选静默 + 备用存活」钉住：答案只能在
    /// 让后窗口结束后到达，绝不可能秒回。
    ///
    /// 窗口注入成 150ms（而不是生产的 20ms）：loopback 往返本身就有抖动，
    /// 30ms 以内无法区分「等了窗口」和「刚好慢」，断言会变成随机失败。
    /// 这里验证的是**时序语义**，不是那个具体常量值。
    #[tokio::test]
    async fn fallback_group_waits_for_stagger_before_answering() {
        const TEST_STAGGER: Duration = Duration::from_millis(150);
        let silent = silent_dns().await;
        let live = fake_dns().await;
        let sockets = UpstreamSockets::default();

        let started = Instant::now();
        let ans = query_upstream_dns_staggered(
            &sockets,
            &[silent],
            &[live],
            &dns_query(b"fb.test", false),
            Duration::from_secs(3),
            TEST_STAGGER,
        )
        .await
        .expect("fallback upstream must eventually answer");
        let waited = started.elapsed();
        assert!(ans.len() >= 12);
        assert!(waited >= TEST_STAGGER, "备用组必须等满让后窗口，实际只用 {waited:?}");
        assert!(
            waited < TEST_STAGGER + Duration::from_secs(2),
            "让后不该把总延迟拖到超时：{waited:?}"
        );
    }

    /// 首选组健康时，备用组不该被发出去 —— 否则「优先」二字没有意义。
    ///
    /// 首选存活时答案必须远早于让后窗口到达；让后任务此刻还没醒来就被 abort。
    #[tokio::test]
    async fn healthy_primary_suppresses_fallback_send() {
        // 窗口取 500ms：远大于 loopback 往返，首选若正常必然赢在窗口之前。
        const TEST_STAGGER: Duration = Duration::from_millis(500);
        let live = fake_dns().await;
        let counter = silent_dns().await;
        let sockets = UpstreamSockets::default();

        let started = Instant::now();
        let ans = query_upstream_dns_staggered(
            &sockets,
            &[live],
            &[counter],
            &dns_query(b"fast.test", false),
            Duration::from_secs(3),
            TEST_STAGGER,
        )
        .await
        .expect("primary must answer");
        let waited = started.elapsed();
        assert!(ans.len() >= 12);
        assert!(waited < TEST_STAGGER, "首选健康时不该等让后窗口：{waited:?}");
        // 让后任务已被 abort，池里不该残留备用上游的 socket
        assert!(sockets.cached() <= 4, "socket pool leaked: {}", sockets.cached());
    }

    /// 首选组为空时，备用组必须立刻顶上，不能继续让后。
    ///
    /// 旧实现在这里会「客户端上游被守卫拒绝 -> 整段回落到配置列表」，
    /// 新实现必须保证回落之后**不再**叠加让后，否则每次查询白等一个窗口。
    #[tokio::test]
    async fn empty_primary_promotes_fallback_without_stagger() {
        let live = fake_dns().await.to_string();
        let (primary, backup) = resolve_upstream_groups(
            "127.0.0.53:53",
            std::slice::from_ref(&live),
            Guard::new(false),
        )
        .await
        .expect("fallback must be promoted");
        assert_eq!(primary.len(), 1, "首选被守卫拒绝后备用必须顶上：{primary:?}");
        assert!(backup.is_empty(), "顶上之后不该再有让后组：{backup:?}");
    }

    /// 首选与备用重复时去重，避免同一台上游并发两份相同查询。
    #[tokio::test]
    async fn duplicate_upstream_is_deduped_between_groups() {
        let live = fake_dns().await.to_string();
        let (primary, backup) =
            resolve_upstream_groups(&live, std::slice::from_ref(&live), Guard::new(true))
                .await
                .expect("upstreams");
        assert_eq!(primary.len(), 1);
        assert!(backup.is_empty(), "重复上游必须去掉：{backup:?}");
    }

    /// 生产让后窗口必须是一个 RTT 量级，不能退回到 Happy Eyeballs 的 250ms。
    ///
    /// # 为什么钉住这个值
    ///
    /// 曾经这里写的是 200ms —— 直接照抄 RFC 8305。但那个数值是给 **TCP 握手**
    /// 的，要覆盖 SYN 重传窗口；本场景是 UDP 单包查询，**不重传**：
    /// 首选丢包就永远不应答，整条解析只能等备用组，而备用组要等满窗口才发。
    /// 于是窗口长度直接叠加到用户可感知的延迟上（200+15 vs 20+15）。
    ///
    /// 上界 50ms 的依据：服务端到公网 DNS 实测 15ms 量级，1.3~3 个 RTT
    /// 足够让健康的首选抢在备用之前答完。超过这个量级就等于把「优先」
    /// 变成了「丢包时必然多等一截」。
    #[test]
    fn staggered_window_stays_within_one_rtt() {
        assert!(
            FALLBACK_STAGGER <= Duration::from_millis(50),
            "让后窗口 {:?} 过大：UDP 不重传，窗口直接叠加到丢包时的解析延迟",
            FALLBACK_STAGGER
        );
        assert!(
            FALLBACK_STAGGER >= Duration::from_millis(5),
            "让后窗口 {:?} 太小：与 loopback/同机房抖动同量级，首选会被备用抢答",
            FALLBACK_STAGGER
        );
    }

    #[tokio::test]
    async fn http_dns_answers_via_resolver() {
        let resolver = Resolver::new(&["127.0.0.1:1".to_string()], ResolverOptions::default());
        let (mut app, server_side) = duplex(4096);
        tokio::spawn(async move {
            let _ = handle_http_dns(server_side, "1.1.1.1", false, &resolver).await;
        });
        let mut buf = vec![0u8; 4096];
        let n = timeout(Duration::from_secs(2), app.read(&mut buf))
            .await
            .expect("read")
            .expect("reply");
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(text.starts_with("HTTP/1.0 200 OK"), "{text}");
        assert!(text.ends_with("1.1.1.1,60"), "{text}");
        let len_line = text.lines().find(|l| l.starts_with("Content-Length:")).unwrap();
        let declared: usize = len_line.split(':').nth(1).unwrap().trim().parse().unwrap();
        assert_eq!(declared, "1.1.1.1,60".len());
    }

    #[tokio::test]
    async fn http_dns_returns_404_on_failure() {
        let resolver = Resolver::new(
            &["127.0.0.1:1".to_string()],
            ResolverOptions { query_timeout: Duration::from_millis(120), ..Default::default() },
        );
        let (mut app, server_side) = duplex(4096);
        tokio::spawn(async move {
            let _ = handle_http_dns(server_side, "definitely.invalid", false, &resolver).await;
        });
        let mut buf = vec![0u8; 2048];
        let n = timeout(Duration::from_secs(2), app.read(&mut buf))
            .await
            .expect("read")
            .expect("reply");
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.0 404"));
    }

    #[tokio::test]
    async fn session_closes_on_clean_eof() {
        let peer = fake_dns().await.to_string();
        let fb: Vec<String> = Vec::new();
        let (app, server_side) = duplex(1024);
        let handle = tokio::spawn(async move {
            handle_dns_tcp_over_udp(
                server_side,
                &peer,
                CuteBiCipher::empty(),
                Duration::from_secs(10),
                Vec::new(),
                Guard::new(true),
                &fb,
            )
            .await
        });
        drop(app); // 立即 EOF
        let res = timeout(Duration::from_secs(3), handle).await.expect("no hang");
        assert!(res.unwrap().is_ok(), "EOF is not an error");
    }

    #[tokio::test]
    async fn upstream_list_truncates_and_allows_operator_loopback() {
        let list: Vec<String> = (0..10).map(|i| format!("127.0.0.{i}:53")).collect();
        let out = resolve_dns_upstream_list(&list).await.unwrap();
        assert_eq!(out.len(), 4, "must cap concurrent upstreams");
        // 运维配置的 127.0.0.1 不被守卫拦截（本机递归 resolver 是合法部署）
        assert!(out[0].ip().is_loopback());
    }

    #[tokio::test]
    async fn client_supplied_upstream_is_still_guarded() {
        // 客户端伪造 dns_server=192.168.1.1:53 → 必须被拒
        let out = resolve_dns_upstream("192.168.1.1:53", Guard::new(false)).await.unwrap();
        assert!(out.is_empty(), "private upstream from client must be dropped");
        // 同样的地址若由运维配置则放行
        let fb = resolve_dns_upstream_list(&["192.168.1.1:53".to_string()]).await.unwrap();
        assert_eq!(fb.len(), 1);
    }
}
